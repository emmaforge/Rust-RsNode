use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, error, info, warn};

use crate::panel::{MachinePanelClient, NodeConfigResponse, PanelUser};
use crate::runtime::{MachineRuntime, WsState, alive_snapshot_due, alive_snapshot_hash};

/// Client protocol ping cadence (xbnode status interval).
const PING_INTERVAL: Duration = Duration::from_secs(10);
/// No inbound frame (pong or push) for 3x the ping interval
/// means the connection is dead even if TCP looks open.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Handshake + first frame deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Device snapshot report cadence while connected.
const DEVICE_REPORT_INTERVAL: Duration = Duration::from_secs(30);
const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;
const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A connection that lived longer than this resets the backoff.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(120);

#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(default)]
    event: String,
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Debug, Deserialize, Default)]
struct SyncNodesData {
    #[serde(default)]
    nodes: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ConfigSyncData {
    node_id: i64,
    config: NodeConfigResponse,
}

#[derive(Debug, Deserialize, Default)]
struct UsersSyncData {
    node_id: i64,
    #[serde(default)]
    users: Vec<PanelUser>,
}

#[derive(Debug, Deserialize, Default)]
struct UserDeltaSyncData {
    node_id: i64,
}

#[derive(Debug, Deserialize, Default)]
struct DevicesSyncData {
    node_id: i64,
    #[serde(default)]
    users: HashMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct ErrorData {
    #[serde(default)]
    message: String,
}

/// Exponential backoff with jitter, xbnode semantics: wait is
/// `backoff + rand(backoff/5)`, then backoff doubles capped at
/// 60s; a connection lasting >2min resets it to 1s.
struct Backoff {
    current: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            current: BACKOFF_INITIAL,
        }
    }

    fn next_wait(&mut self, lived: Duration) -> Duration {
        if lived > BACKOFF_RESET_AFTER {
            self.current = BACKOFF_INITIAL;
        }
        let jitter =
            Duration::from_millis(rand_below((self.current.as_millis() / 5).max(1) as u64));
        let wait = self.current + jitter;
        self.current = (self.current * 2).min(BACKOFF_MAX);
        wait
    }
}

fn rand_below(bound: u64) -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    if bound <= 1 {
        return 0;
    }
    RandomState::new().build_hasher().finish() % bound
}

pub fn spawn_machine_websocket(
    panel: MachinePanelClient,
    ws_url: String,
    runtime: Arc<MachineRuntime>,
    ws_state: Arc<WsState>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ws_url = match panel.websocket_url(&ws_url) {
            Ok(ws_url) => ws_url,
            Err(error) => {
                error!(%error, "build Xboard websocket url failed");
                return;
            }
        };
        let mut backoff = Backoff::new();

        loop {
            let attempt_started = Instant::now();
            run_connection(&panel, &ws_url, &runtime, &ws_state).await;
            ws_state.connected.store(false, Ordering::Relaxed);
            // Cross-node device state is only authoritative while
            // the push channel is up; stale global state must not
            // keep rejecting devices after a disconnect.
            runtime.clear_global_devices();
            // Re-sync over REST so pushes missed while down are
            // not lost until the next poll.
            let sync_runtime = runtime.clone();
            tokio::spawn(async move {
                if let Err(error) = sync_runtime.refresh_machine_nodes().await {
                    warn!(%error, "post-disconnect machine re-sync failed");
                }
            });
            let wait = backoff.next_wait(attempt_started.elapsed());
            debug!(?wait, "reconnecting Xboard websocket after backoff");
            tokio::time::sleep(wait).await;
        }
    })
}

async fn run_connection(
    panel: &MachinePanelClient,
    ws_url: &str,
    runtime: &Arc<MachineRuntime>,
    ws_state: &Arc<WsState>,
) {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE_SIZE);
    config.max_frame_size = Some(MAX_MESSAGE_SIZE);
    let connect = connect_async_with_config(ws_url, Some(config), false);
    let (mut socket, _) = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            warn!(%error, "connect Xboard websocket failed");
            return;
        }
        Err(_) => {
            warn!("connect Xboard websocket timed out");
            return;
        }
    };
    info!(
        binding = %panel.describe(),
        "connected to Xboard websocket"
    );
    ws_state.connected.store(true, Ordering::Relaxed);

    // Re-sync on (re)connect: config/user pushes during the gap
    // are recovered immediately instead of at the next poll.
    let sync_runtime = runtime.clone();
    tokio::spawn(async move {
        if let Err(error) = sync_runtime.refresh_machine_nodes().await {
            warn!(%error, "post-connect machine re-sync failed");
        }
    });

    // Per-connection alive hashes + last confirmed send times:
    // the panel clears node device state on re-auth, so snapshots
    // must be re-sent even when unchanged locally, and unchanged
    // snapshots are force-resent periodically so panel device
    // rows never age out of the panel's online window.
    let mut device_hashes: HashMap<i64, (String, std::time::Instant)> = HashMap::new();
    let mut ping_ticker = tokio::time::interval(PING_INTERVAL);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_ticker.tick().await; // consume immediate tick
    let mut device_ticker = tokio::time::interval(DEVICE_REPORT_INTERVAL);
    device_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First device report goes out promptly after connect.
    let mut read_deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut first_frame = true;

    loop {
        tokio::select! {
            message = socket.next() => {
                let Some(message) = message else {
                    warn!("Xboard websocket closed by panel");
                    return;
                };
                let message = match message {
                    Ok(message) => message,
                    Err(error) => {
                        warn!(%error, "Xboard websocket read failed");
                        return;
                    }
                };
                // Any inbound frame proves liveness.
                read_deadline = Instant::now() + READ_TIMEOUT;
                first_frame = false;
                match message {
                    Message::Ping(data) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            return;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => {
                        warn!("Xboard websocket close frame received");
                        return;
                    }
                    Message::Text(_) | Message::Binary(_) => {
                        let Some(text) = decode_message(message) else {
                            continue;
                        };
                        if !handle_envelope(&text, runtime, &mut socket).await {
                            return;
                        }
                    }
                    _ => {}
                }
            }
            _ = ping_ticker.tick() => {
                if socket
                    .send(Message::Ping(Vec::new().into()))
                    .await
                    .is_err()
                {
                    warn!("Xboard websocket ping failed");
                    return;
                }
            }
            _ = device_ticker.tick() => {
                if !report_devices(runtime, &mut socket, &mut device_hashes).await {
                    return;
                }
            }
            _ = tokio::time::sleep_until(read_deadline) => {
                if first_frame {
                    warn!("Xboard websocket sent no frame before handshake deadline");
                } else {
                    warn!("Xboard websocket read timeout; reconnecting");
                }
                return;
            }
        }
    }
}

/// Push per-node device snapshots (hash-gated with periodic
/// force-resend, empty included so offline state clears
/// panel-side). Returns false when the socket is dead.
async fn report_devices<S>(
    runtime: &Arc<MachineRuntime>,
    socket: &mut S,
    hashes: &mut HashMap<i64, (String, std::time::Instant)>,
) -> bool
where
    S: SinkExt<Message> + Unpin,
    S::Error: std::fmt::Display,
{
    for node in runtime.nodes_snapshot() {
        let alive = node.alive_snapshot().await;
        let hash = alive_snapshot_hash(&alive);
        let last = hashes
            .get(&node.node_id())
            .map(|(hash, at)| (hash.as_str(), *at));
        if !alive_snapshot_due(&hash, last, std::time::Instant::now()) {
            continue;
        }
        let devices: HashMap<String, Vec<String>> = alive
            .into_iter()
            .map(|(uid, ips)| (uid.to_string(), ips))
            .collect();
        let payload = serde_json::json!({
            "event": "report.devices",
            "data": {"node_id": node.node_id(), "devices": devices},
        });
        if let Err(error) = socket.send(Message::Text(payload.to_string().into())).await {
            warn!(%error, "report devices over websocket failed");
            return false;
        }
        hashes.insert(node.node_id(), (hash, std::time::Instant::now()));
    }
    true
}

/// Returns false when the socket should be torn down.
async fn handle_envelope<S>(text: &str, runtime: &Arc<MachineRuntime>, socket: &mut S) -> bool
where
    S: SinkExt<Message> + Unpin,
    S::Error: std::fmt::Display,
{
    let envelope: Envelope = match serde_json::from_str(text) {
        Ok(envelope) => envelope,
        Err(error) => {
            warn!(%error, "decode Xboard websocket event failed");
            return true;
        }
    };

    match envelope.event.as_str() {
        "ping" => {
            if let Err(error) = socket
                .send(Message::Text(r#"{"event":"pong"}"#.into()))
                .await
            {
                warn!(%error, "reply Xboard websocket pong failed");
                return false;
            }
        }
        "auth.success" => {
            debug!("Xboard websocket authenticated");
        }
        "sync.nodes" => {
            let data: SyncNodesData = serde_json::from_value(envelope.data).unwrap_or_default();
            debug!(count = data.nodes.len(), "received sync.nodes");
            if let Err(error) = runtime.handle_sync_nodes().await {
                warn!(%error, "handle websocket sync.nodes failed");
            }
        }
        "sync.config" => {
            let data: ConfigSyncData = match serde_json::from_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    warn!(%error, "decode websocket sync.config failed");
                    return true;
                }
            };
            if let Err(error) = runtime.handle_sync_config(data.node_id, data.config).await {
                warn!(
                    node_id = data.node_id,
                    %error,
                    "apply websocket sync.config failed"
                );
            }
        }
        "sync.users" => {
            let data: UsersSyncData = match serde_json::from_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    warn!(%error, "decode websocket sync.users failed");
                    return true;
                }
            };
            if let Err(error) = runtime.handle_sync_users(data.node_id, data.users).await {
                warn!(
                    node_id = data.node_id,
                    %error,
                    "apply websocket sync.users failed"
                );
            }
        }
        "sync.user.delta" => {
            let data: UserDeltaSyncData = serde_json::from_value(envelope.data).unwrap_or_default();
            if data.node_id == 0 {
                warn!("websocket sync.user.delta missing node_id");
                return true;
            }
            if let Err(error) = runtime.refresh_node_users(data.node_id).await {
                warn!(
                    node_id = data.node_id,
                    %error,
                    "refresh users after websocket sync.user.delta failed"
                );
            }
        }
        "sync.devices" => {
            let data: DevicesSyncData = match serde_json::from_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    warn!(%error, "decode websocket sync.devices failed");
                    return true;
                }
            };
            if let Err(error) = runtime.handle_sync_devices(data.node_id, data.users).await {
                warn!(
                    node_id = data.node_id,
                    %error,
                    "apply websocket sync.devices failed"
                );
            }
        }
        "error" => {
            let data: ErrorData = serde_json::from_value(envelope.data).unwrap_or_default();
            warn!(message = %data.message, "Xboard websocket returned an error");
        }
        other => {
            debug!(event = other, "ignoring unsupported Xboard websocket event")
        }
    }
    true
}

fn decode_message(message: Message) -> Option<String> {
    match message {
        Message::Text(text) => Some(text.to_string()),
        Message::Binary(bytes) => String::from_utf8(bytes.to_vec()).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_caps_and_resets_after_long_connection() {
        let mut backoff = Backoff::new();
        let mut waits = Vec::new();
        for _ in 0..8 {
            waits.push(backoff.next_wait(Duration::from_secs(1)));
        }
        // 1,2,4,8,16,32,60,60 plus jitter < backoff/5.
        let bases = [1, 2, 4, 8, 16, 32, 60, 60];
        for (wait, base) in waits.iter().zip(bases) {
            assert!(*wait >= Duration::from_secs(base), "{wait:?} < {base}s");
            assert!(
                *wait
                    < Duration::from_secs(base)
                        + Duration::from_secs(base) / 5
                        + Duration::from_millis(1),
                "{wait:?} exceeds jitter bound for {base}s"
            );
        }
        let reset = backoff.next_wait(Duration::from_secs(121));
        assert!(reset < Duration::from_millis(1201));
        // Short connection does not reset.
        let mut backoff = Backoff::new();
        let _ = backoff.next_wait(Duration::from_secs(119));
        let second = backoff.next_wait(Duration::from_secs(119));
        assert!(second >= Duration::from_secs(2));
    }

    #[test]
    fn read_timeout_is_three_ping_intervals() {
        assert_eq!(READ_TIMEOUT, PING_INTERVAL * 3);
    }
}
