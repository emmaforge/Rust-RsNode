use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_QUEUE_CAPACITY: usize = 64;
/// Byte budget for queued sync envelopes, in addition to the
/// entry cap. Entries alone did not bound memory: 64 queued
/// messages at the 10 MiB message cap is 640 MiB of raw text,
/// more once parsed. Each envelope is charged the larger of its
/// raw length and an estimate of its parsed `Value` size (see
/// `envelope_charge`), and the worker releases the charge when
/// it picks the envelope up, so queued sync data stays within
/// 32 MiB plus the one envelope being handled (itself bounded
/// by `MAX_MESSAGE_SIZE`). 32 MiB still admits several maximal
/// sync.users/config pushes back to back while a slow apply
/// (route compile, geo fetch, ACME) drains the queue.
const SYNC_QUEUE_MAX_BYTES: usize = 32 * 1024 * 1024;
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

/// One queued sync envelope plus the bytes charged against
/// [`SYNC_QUEUE_MAX_BYTES`] for it, released by the worker on
/// pickup.
struct QueuedEnvelope {
    envelope: Envelope,
    charged_bytes: usize,
}

/// What to do with an envelope that does not fit the sync queue,
/// preserving the entry-cap semantics: coalescable events
/// (sync.nodes / sync.user.delta, whose effect a later event or
/// the REST re-sync reproduces) are dropped; anything else
/// forces a reconnect so the post-connect re-sync recovers it.
#[derive(Debug, PartialEq, Eq)]
enum QueueAdmission {
    Admit,
    DropCoalescable,
    Reconnect,
}

fn queue_admission(
    queued_bytes: usize,
    charged_bytes: usize,
    budget: usize,
    coalescable: bool,
) -> QueueAdmission {
    // An empty queue always admits one envelope: a single
    // legitimate message (bounded by MAX_MESSAGE_SIZE) must not
    // livelock the connection into reconnecting forever just
    // because it alone exceeds the budget.
    if queued_bytes == 0 || queued_bytes.saturating_add(charged_bytes) <= budget {
        QueueAdmission::Admit
    } else if coalescable {
        QueueAdmission::DropCoalescable
    } else {
        QueueAdmission::Reconnect
    }
}

/// Bytes to charge for an envelope: the larger of the raw frame
/// length and an estimate of the parsed `data` tree. Raw length
/// alone undercounts dense JSON (an array of small numbers
/// expands several-fold into `Value`s), so each node is charged
/// a flat overhead plus its string/key bytes. The walk is
/// linear in nodes already allocated by the parse, and depth is
/// bounded by serde_json's own recursion limit.
fn envelope_charge(raw_len: usize, data: &serde_json::Value) -> usize {
    fn value_bytes(value: &serde_json::Value) -> usize {
        const NODE_OVERHEAD: usize = 48;
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                NODE_OVERHEAD
            }
            serde_json::Value::String(text) => NODE_OVERHEAD.saturating_add(text.len()),
            serde_json::Value::Array(items) => items.iter().fold(NODE_OVERHEAD, |total, item| {
                total.saturating_add(value_bytes(item))
            }),
            serde_json::Value::Object(map) => {
                map.iter().fold(NODE_OVERHEAD, |total, (key, item)| {
                    total
                        .saturating_add(NODE_OVERHEAD)
                        .saturating_add(key.len())
                        .saturating_add(value_bytes(item))
                })
            }
        }
    }
    raw_len.max(value_bytes(data))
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
    // Sync handlers (config apply may compile routes / fetch geo /
    // ACME) run on a single bounded ordered worker so they cannot
    // starve ping/device reporting in this loop.
    let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel::<QueuedEnvelope>(SYNC_QUEUE_CAPACITY);
    // Bytes currently charged to queued (not yet picked up)
    // envelopes. Only this read loop reserves; only the worker
    // releases, so the check-then-reserve below cannot overshoot
    // the budget: between the load and the reservation the total
    // can only shrink.
    let sync_queued_bytes = Arc::new(AtomicUsize::new(0));
    let sync_worker_bytes = sync_queued_bytes.clone();
    let sync_worker_runtime = runtime.clone();
    let sync_worker = tokio::spawn(async move {
        while let Some(queued) = sync_rx.recv().await {
            sync_worker_bytes.fetch_sub(queued.charged_bytes, Ordering::Relaxed);
            handle_envelope(queued.envelope, &sync_worker_runtime).await;
        }
    });
    struct AbortOnDrop(JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _sync_worker_guard = AbortOnDrop(sync_worker);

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
                        if !matches!(
                            tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Pong(data))).await,
                            Ok(Ok(()))
                        ) {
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
                        let envelope: Envelope = match serde_json::from_str(&text) {
                            Ok(envelope) => envelope,
                            Err(error) => {
                                warn!(%error, "decode Xboard websocket event failed");
                                continue;
                            }
                        };
                        if envelope.event == "ping" {
                            if !matches!(
                                tokio::time::timeout(
                                    SEND_TIMEOUT,
                                    socket.send(Message::Text(r#"{"event":"pong"}"#.into())),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                return;
                            }
                            continue;
                        }
                        let coalescable = matches!(
                            envelope.event.as_str(),
                            "sync.nodes" | "sync.user.delta"
                        );
                        let charged_bytes = envelope_charge(text.len(), &envelope.data);
                        match queue_admission(
                            sync_queued_bytes.load(Ordering::Relaxed),
                            charged_bytes,
                            SYNC_QUEUE_MAX_BYTES,
                            coalescable,
                        ) {
                            QueueAdmission::Admit => {}
                            QueueAdmission::DropCoalescable => {
                                debug!(
                                    "dropping coalescable websocket sync event; queue byte budget full"
                                );
                                continue;
                            }
                            QueueAdmission::Reconnect => {
                                warn!(
                                    "websocket sync queue byte budget full; reconnecting to resync"
                                );
                                return;
                            }
                        }
                        sync_queued_bytes.fetch_add(charged_bytes, Ordering::Relaxed);
                        match sync_tx.try_send(QueuedEnvelope {
                            envelope,
                            charged_bytes,
                        }) {
                            Ok(()) => {}
                            Err(error) => {
                                sync_queued_bytes.fetch_sub(charged_bytes, Ordering::Relaxed);
                                match error {
                                    tokio::sync::mpsc::error::TrySendError::Full(_)
                                        if coalescable =>
                                    {
                                        debug!(
                                            "dropping coalescable websocket sync event; queue full"
                                        );
                                    }
                                    _ => {
                                        warn!(
                                            "websocket sync queue full/closed; reconnecting to resync"
                                        );
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ = ping_ticker.tick() => {
                if !matches!(
                    tokio::time::timeout(
                        SEND_TIMEOUT,
                        socket.send(Message::Ping(Vec::new().into())),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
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
        match tokio::time::timeout(
            SEND_TIMEOUT,
            socket.send(Message::Text(payload.to_string().into())),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(%error, "report devices over websocket failed");
                return false;
            }
            Err(_) => {
                warn!("report devices over websocket timed out");
                return false;
            }
        }
        hashes.insert(node.node_id(), (hash, std::time::Instant::now()));
    }
    true
}

async fn handle_envelope(envelope: Envelope, runtime: &Arc<MachineRuntime>) {
    match envelope.event.as_str() {
        "ping" => {}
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
                    return;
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
                    return;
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
                return;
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
                    return;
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
    fn sync_queue_byte_budget_admission() {
        let budget = 1024;
        // Fits, exactly fits, and empty-queue single oversize.
        assert_eq!(
            queue_admission(0, 512, budget, false),
            QueueAdmission::Admit
        );
        assert_eq!(
            queue_admission(512, 512, budget, false),
            QueueAdmission::Admit
        );
        assert_eq!(
            queue_admission(0, budget * 4, budget, false),
            QueueAdmission::Admit
        );
        // Over budget: coalescable drops, non-droppable reconnects.
        assert_eq!(
            queue_admission(1024, 1, budget, true),
            QueueAdmission::DropCoalescable
        );
        assert_eq!(
            queue_admission(1024, 1, budget, false),
            QueueAdmission::Reconnect
        );
        assert_eq!(
            queue_admission(1000, 100, budget, true),
            QueueAdmission::DropCoalescable
        );
        // The real budget admits at least one maximal message
        // and is far below the old entry-cap-only worst case
        // (compile-time, so a constants edit cannot regress it).
        const _: () = assert!(SYNC_QUEUE_MAX_BYTES >= MAX_MESSAGE_SIZE);
        const _: () = assert!(SYNC_QUEUE_MAX_BYTES < SYNC_QUEUE_CAPACITY * MAX_MESSAGE_SIZE);
    }

    #[test]
    fn envelope_charge_covers_parsed_expansion() {
        // Dense small-number array: parsed tree is much larger
        // than the raw text, and the charge must reflect that.
        let raw = format!("[{}]", vec!["0"; 1000].join(","));
        let data: serde_json::Value = serde_json::from_str(&raw).expect("parse");
        assert!(envelope_charge(raw.len(), &data) > raw.len() * 4);
        // Long string: raw length dominates / is covered.
        let data = serde_json::json!({"users": [{"uuid": "x".repeat(10_000)}]});
        assert!(envelope_charge(10_100, &data) >= 10_000);
        // Empty data still charges at least the raw frame.
        assert!(envelope_charge(42, &serde_json::Value::Null) >= 42);
    }

    #[test]
    fn read_timeout_is_three_ping_intervals() {
        assert_eq!(READ_TIMEOUT, PING_INTERVAL * 3);
    }
}
