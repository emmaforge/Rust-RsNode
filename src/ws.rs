use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, error, info, warn};

use crate::panel::{MachinePanelClient, NodeConfigResponse, PanelUser, scrub_secrets_for_log};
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

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    event: String,
    #[serde(default)]
    data: serde_json::Value,
}
impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: `data` carries user credentials/keys; only
        // its shape is ever printable.
        let kind = match &self.data {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "bool",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(items) => {
                return f
                    .debug_struct("Envelope")
                    .field("event", &self.event)
                    .field("data", &format_args!("array[{}]", items.len()))
                    .finish();
            }
            serde_json::Value::Object(map) => {
                return f
                    .debug_struct("Envelope")
                    .field("event", &self.event)
                    .field("data", &format_args!("object[{} keys]", map.len()))
                    .finish();
            }
        };
        f.debug_struct("Envelope")
            .field("event", &self.event)
            .field("data", &kind)
            .finish()
    }
}

/// One queued sync envelope plus the bytes charged against
/// [`SYNC_QUEUE_MAX_BYTES`] for it, released by the worker on
/// pickup.
struct QueuedEnvelope {
    envelope: Envelope,
    charged_bytes: usize,
    /// Connection generation that queued it. A worker detached
    /// from a dead connection finishes the envelope it is
    /// applying but skips still-queued older-generation ones:
    /// the post-reconnect direct pull recovers their state, and
    /// applying stale pushes after newer ones could roll state
    /// backwards.
    epoch: u64,
}

/// One outbound frame plus an optional delivery acknowledgement:
/// the writer reports whether the frame actually reached the
/// socket, so device/alive reporting records a snapshot as sent
/// only on confirmed delivery — enqueue success alone used to
/// mark the hash sent even when the writer then died, and the
/// snapshot was never re-sent on that connection.
struct OutboundFrame {
    message: Message,
    ack: Option<tokio::sync::oneshot::Sender<bool>>,
}

impl OutboundFrame {
    fn plain(message: Message) -> Self {
        Self { message, ack: None }
    }
}

/// Outcome of one device-report round.
#[derive(Debug, PartialEq, Eq)]
enum DeviceReportOutcome {
    /// Every due snapshot was confirmed delivered.
    Delivered,
    /// The outbound queue stayed full past the send timeout but
    /// the writer is alive: keep the connection, retry the
    /// unconfirmed snapshots next tick (their hashes were not
    /// recorded).
    Retry,
    /// The writer is gone or a send failed: the connection is
    /// dead even if reads still look open — reconnect so device
    /// reporting (and hash state) restarts on a fresh connection
    /// instead of the device task exiting for the connection's
    /// remaining lifetime.
    Dead,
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

#[derive(Deserialize)]
struct UsersSyncData {
    node_id: i64,
    // Required, not defaulted: a push missing `users`
    // (renamed/truncated/new shape) must fail decode and take
    // the REST-pull recovery path, never decode as an empty
    // set that replace_users would apply by revoking every
    // user. A legitimately empty set is explicit `"users": []`.
    users: Vec<PanelUser>,
}
impl std::fmt::Debug for UsersSyncData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("UsersSyncData").finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Default)]
struct UserDeltaSyncData {
    node_id: i64,
}

#[derive(Deserialize)]
struct DevicesSyncData {
    node_id: i64,
    // Required for the same reason as UsersSyncData: a missing
    // field must not silently clear global device state.
    users: HashMap<String, Vec<String>>,
}
impl std::fmt::Debug for DevicesSyncData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("DevicesSyncData").finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Default)]
struct ErrorData {
    #[serde(default)]
    message: String,
    /// Structured code/status when the panel sends one (number
    /// or string); auth classification prefers it over message
    /// substring matching.
    #[serde(default)]
    code: Option<serde_json::Value>,
    #[serde(default)]
    status: Option<serde_json::Value>,
}

impl ErrorData {
    fn is_auth_error(&self) -> bool {
        for value in [&self.code, &self.status].into_iter().flatten() {
            let text = match value {
                serde_json::Value::Number(number) => number.to_string(),
                serde_json::Value::String(text) => text.to_ascii_lowercase(),
                _ => continue,
            };
            if matches!(text.as_str(), "401" | "403")
                || text.contains("auth")
                || text.contains("token")
                || text.contains("unauthorized")
                || text.contains("forbidden")
            {
                return true;
            }
            // A structured non-auth code is authoritative: do
            // not fall through to message guessing.
            return false;
        }
        let message = self.message.to_ascii_lowercase();
        message.contains("auth")
            || message.contains("token")
            || message.contains("unauthorized")
            || message.contains("forbidden")
    }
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
        let mut backoff = Backoff::new();
        // At most one REST re-sync in flight: connection flapping
        // must not stack unbounded refresh tasks (the runtime
        // reconcile lock would serialize them, but the queue
        // itself is the waste).
        // Connection generation + cross-connection apply lock:
        // a slow apply on a dead connection is never aborted
        // (aborting mid-apply can leave listener/accounting
        // half-committed); it finishes detached, newer
        // connections' applies serialize behind it, and its
        // still-queued envelopes are skipped by epoch. These
        // live in WsState (runtime-level, audit14 L-08) so a
        // shutdown+resume respawn invalidates detached
        // workers from the previous spawn too.
        let refresh_in_flight = &ws_state.refresh_in_flight;
        let epoch = &ws_state.epoch;
        let apply_lock = &ws_state.apply_lock;
        loop {
            let attempt_started = Instant::now();
            // Rebuild (and re-validate) the URL every attempt
            // instead of once at spawn: a build failure is
            // retried with backoff rather than killing the push
            // channel for the process lifetime.
            match panel.websocket_url(&ws_url) {
                Ok(url) => {
                    run_connection(
                        &panel,
                        &url,
                        &runtime,
                        &ws_state,
                        refresh_in_flight,
                        epoch,
                        apply_lock,
                    )
                    .await;
                }
                Err(error) => {
                    error!(error = %scrub_secrets_for_log(&format!("{error:#}")), "build Xboard websocket url failed; retrying after backoff");
                }
            }
            ws_state.connected.store(false, Ordering::Relaxed);
            // Cross-node device state is only authoritative while
            // the push channel is up; stale global state must not
            // keep rejecting devices after a disconnect.
            runtime.clear_global_devices();
            // Re-sync over REST so pushes missed while down are
            // not lost until the next poll.
            spawn_refresh(&runtime, &ws_state, "post-disconnect");
            let wait = backoff.next_wait(attempt_started.elapsed());
            debug!(?wait, "reconnecting Xboard websocket after backoff");
            tokio::time::sleep(wait).await;
        }
    })
}

fn spawn_refresh(runtime: &Arc<MachineRuntime>, ws_state: &Arc<WsState>, when: &'static str) {
    if ws_state.refresh_in_flight.swap(true, Ordering::AcqRel) {
        // audit18 L20: coalesce, don't drop -- the in-flight
        // run repeats once when it finishes.
        ws_state.refresh_dirty.store(true, Ordering::Release);
        debug!(when, "websocket re-sync already in flight; marked dirty");
        return;
    }
    let runtime = runtime.clone();
    let ws_state = ws_state.clone();
    let generation_at_spawn = runtime.background_generation();
    // audit22 L05: RefreshGuard::drop re-spawns here; a spawn
    // panic during runtime shutdown must not double-panic.
    let ws_state_flag = ws_state.clone();
    let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tokio::spawn(async move {
            // RAII flag reset (audit15 L-05): a panic in refresh
            // must not latch refresh_in_flight forever.
            struct RefreshGuard {
                state: Arc<WsState>,
                runtime: Arc<MachineRuntime>,
                generation: u64,
                armed: bool,
            }
            impl Drop for RefreshGuard {
                fn drop(&mut self) {
                    if self.armed {
                        self.state.refresh_in_flight.store(false, Ordering::Release);
                        // audit20 L06: a panic (or early return) with
                        // dirty set must not strand the request until
                        // the next poll -- re-spawn once here. The
                        // generation check keeps shutdown clean; a
                        // repeatedly panicking refresh re-arms only
                        // when new dirty requests arrive.
                        if self.runtime.background_generation() == self.generation
                            && self.state.refresh_dirty.load(Ordering::Acquire)
                        {
                            spawn_refresh(&self.runtime, &self.state, "dirty-retry");
                        }
                    }
                }
            }
            let mut guard = RefreshGuard {
                state: ws_state.clone(),
                runtime: runtime.clone(),
                generation: generation_at_spawn,
                armed: true,
            };
            // Shutdown bumped the background generation after we
            // were spawned: do not run a stale refresh across
            // resume (reconnect alone does not bump it).
            if runtime.background_generation() != generation_at_spawn {
                return;
            }
            // Direct pull, not discovery only: pushes queued on a
            // dead connection are skipped by epoch, so existing
            // nodes' config+users must be re-pulled here.
            loop {
                ws_state.refresh_dirty.store(false, Ordering::Release);
                runtime.refresh_all_nodes_direct().await;
                if runtime.background_generation() != generation_at_spawn {
                    ws_state.refresh_dirty.store(false, Ordering::Release);
                    break;
                }
                if ws_state.refresh_dirty.swap(false, Ordering::AcqRel) {
                    continue;
                }
                // audit19 L07: close the tail race -- a request
                // landing between the dirty check and the guard
                // clearing in_flight used to be swallowed. Release
                // in_flight first, then re-check dirty and re-take
                // ownership if a request slipped in; if a fresh
                // spawn already took it, that task owns the dirty.
                ws_state.refresh_in_flight.store(false, Ordering::Release);
                guard.armed = false;
                if ws_state.refresh_dirty.load(Ordering::Acquire)
                    && !ws_state.refresh_in_flight.swap(true, Ordering::AcqRel)
                {
                    guard.armed = true;
                    continue;
                }
                break;
            }
        })
    }));
    if spawned.is_err() {
        ws_state_flag
            .refresh_in_flight
            .store(false, Ordering::Release);
    }
}

async fn run_connection(
    panel: &MachinePanelClient,
    ws_url: &str,
    runtime: &Arc<MachineRuntime>,
    ws_state: &Arc<WsState>,
    _refresh_in_flight: &AtomicBool,
    epoch: &std::sync::atomic::AtomicU64,
    apply_lock: &Arc<tokio::sync::Mutex<()>>,
) {
    let my_epoch = epoch.fetch_add(1, Ordering::AcqRel) + 1;
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_MESSAGE_SIZE);
    config.max_frame_size = Some(MAX_MESSAGE_SIZE);
    let connect = connect_async_with_config(ws_url, Some(config), false);
    let (socket, _) = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            // Connect errors can embed the full URL, token and
            // all; scrub before logging.
            warn!(
                error = %scrub_secrets_for_log(&error.to_string()),
                "connect Xboard websocket failed"
            );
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
    spawn_refresh(runtime, ws_state, "post-connect");

    let mut ping_ticker = tokio::time::interval(PING_INTERVAL);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_ticker.tick().await; // consume immediate tick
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
    let sync_worker_epoch = ws_state.clone();
    let sync_worker_lock = apply_lock.clone();
    // Detached on purpose (no AbortOnDrop): when this
    // connection dies — including queue-full reconnect — the
    // envelope currently applying runs to completion instead
    // of being aborted mid-apply; closing the channel ends
    // the worker after it, and queued older-epoch envelopes
    // are skipped (recovered by the direct re-pull).
    let _sync_worker = tokio::spawn(async move {
        while let Some(queued) = sync_rx.recv().await {
            sync_worker_bytes.fetch_sub(queued.charged_bytes, Ordering::Relaxed);
            if queued.epoch != sync_worker_epoch.epoch.load(Ordering::Acquire) {
                debug!(
                    event = %queued.envelope.event,
                    "skipping stale websocket sync event from a dead connection"
                );
                continue;
            }
            let _apply_guard = sync_worker_lock.lock().await;
            // Re-check after waiting: a newer connection may
            // have started (and queued fresher pushes) while a
            // slow apply held the lock.
            if queued.epoch != sync_worker_epoch.epoch.load(Ordering::Acquire) {
                continue;
            }
            handle_envelope(queued.envelope, &sync_worker_runtime).await;
        }
    });
    struct AbortOnDrop(JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    // Split the socket: a writer task owns the sink, the read
    // loop and the device reporter enqueue outbound frames.
    // Device reporting (per-node alive snapshots + sends) used
    // to run inside the select loop, where a slow panel could
    // starve ping/read-deadline handling for many seconds.
    let (mut write_half, mut read_half) = socket.split();
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<OutboundFrame>(64);
    let writer = tokio::spawn(async move {
        while let Some(frame) = outbound_rx.recv().await {
            let delivered = matches!(
                tokio::time::timeout(SEND_TIMEOUT, write_half.send(frame.message)).await,
                Ok(Ok(()))
            );
            if let Some(ack) = frame.ack {
                let _ = ack.send(delivered);
            }
            if !delivered {
                break;
            }
        }
    });
    let _writer_guard = AbortOnDrop(writer);
    // Device reports wait briefly for auth.success so the first
    // snapshot is not sent into an unauthenticated session
    // (panels that never send it still get reports after the
    // grace period).
    let authed = Arc::new(AtomicBool::new(false));
    let auth_notify = Arc::new(tokio::sync::Notify::new());
    // Device-report death (writer gone / send failed) forces a
    // reconnect from the read loop: previously the device task
    // simply exited and WS alive reporting stayed dead for the
    // connection's whole remaining lifetime.
    let (device_dead_tx, mut device_dead_rx) = tokio::sync::watch::channel(false);
    let device_task = {
        let runtime = runtime.clone();
        let outbound_tx = outbound_tx.clone();
        let authed = authed.clone();
        let auth_notify = auth_notify.clone();
        tokio::spawn(async move {
            if !authed.load(Ordering::Acquire) {
                // Register the waiter before re-checking, so an
                // auth.success landing between the check and the
                // wait is not a lost wakeup.
                let notified = auth_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if !authed.load(Ordering::Acquire) {
                    let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
                }
            }
            // Per-connection alive hashes + last confirmed send
            // times: the panel clears node device state on
            // re-auth, so snapshots must be re-sent even when
            // unchanged locally, and unchanged snapshots are
            // force-resent periodically so panel device rows
            // never age out of the panel's online window.
            let mut device_hashes: HashMap<i64, (String, std::time::Instant)> = HashMap::new();
            let mut device_ticker = tokio::time::interval(DEVICE_REPORT_INTERVAL);
            device_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                device_ticker.tick().await;
                match report_devices(&runtime, &outbound_tx, &mut device_hashes).await {
                    DeviceReportOutcome::Delivered => {}
                    DeviceReportOutcome::Retry => {
                        // Transient queue pressure: hashes of the
                        // unconfirmed snapshots were not recorded,
                        // so the next tick re-sends them.
                        warn!(
                            "report devices over websocket timed out enqueueing; retrying next tick"
                        );
                    }
                    DeviceReportOutcome::Dead => {
                        warn!("report devices over websocket failed; reconnecting");
                        let _ = device_dead_tx.send(true);
                        break;
                    }
                }
            }
        })
    };
    let _device_guard = AbortOnDrop(device_task);
    loop {
        tokio::select! {
            message = read_half.next() => {
                let Some(message) = message else {
                    warn!("Xboard websocket closed by panel");
                    return;
                };
                let message = match message {
                    Ok(message) => message,
                    Err(error) => {
                        warn!(error = %scrub_secrets_for_log(&error.to_string()), "Xboard websocket read failed");
                        return;
                    }
                };
                match message {
                    Message::Ping(data) => {
                        read_deadline = Instant::now() + READ_TIMEOUT;
                        first_frame = false;
                        // Non-blocking: awaiting queue space here
                        // starved the read deadline for up to
                        // SEND_TIMEOUT. A dropped pong is
                        // harmless; a closed queue is not.
                        match outbound_tx.try_send(OutboundFrame::plain(Message::Pong(data))) {
                            Ok(()) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                debug!("dropping websocket pong; outbound queue full");
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    Message::Pong(_) => {
                        read_deadline = Instant::now() + READ_TIMEOUT;
                        first_frame = false;
                    }
                    Message::Close(_) => {
                        warn!("Xboard websocket close frame received");
                        return;
                    }
                    Message::Text(_) | Message::Binary(_) => {
                        // Malformed/non-UTF8 frames do not prove
                        // liveness: only a decoded, parsed
                        // envelope refreshes the deadline, so a
                        // garbage-spewing peer still times out.
                        let Some(text) = decode_message(message) else {
                            continue;
                        };
                        // audit19 L08: WS frames get the same
                        // duplicate-key warn as REST responses.
                        crate::panel::warn_duplicate_json_key(&text, "panel websocket frame");
                        let envelope: Envelope = match serde_json::from_str(&text) {
                            Ok(envelope) => envelope,
                            Err(error) => {
                                warn!(
                                    error = %scrub_secrets_for_log(&error.to_string()),
                                    "decode Xboard websocket event failed"
                                );
                                continue;
                            }
                        };
                        read_deadline = Instant::now() + READ_TIMEOUT;
                        first_frame = false;
                        if envelope.event == "ping" {
                            match outbound_tx.try_send(OutboundFrame::plain(Message::Text(
                                r#"{"event":"pong"}"#.into(),
                            ))) {
                                Ok(()) => {}
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    debug!("dropping websocket pong; outbound queue full");
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                    return;
                                }
                            }
                            continue;
                        }
                        if envelope.event == "auth.success" {
                            authed.store(true, Ordering::Release);
                            auth_notify.notify_waiters();
                        }
                        if envelope.event == "error" {
                            // An auth error with a still-pinging
                            // panel would otherwise leave a
                            // half-dead connection that never
                            // receives pushes. Reconnect so auth
                            // is retried and REST re-sync runs.
                            let data: ErrorData =
                                serde_json::from_value(envelope.data.clone())
                                    .unwrap_or_default();
                            if data.is_auth_error() {
                                warn!(
                                    message = %scrub_secrets_for_log(&data.message),
                                    "Xboard websocket auth error; reconnecting"
                                );
                                return;
                            }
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
                            epoch: my_epoch,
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
            changed = device_dead_rx.changed() => {
                if changed.is_ok() && *device_dead_rx.borrow() {
                    warn!("websocket device reporting failed; reconnecting");
                    return;
                }
            }
            _ = ping_ticker.tick() => {
                match outbound_tx.try_send(OutboundFrame::plain(Message::Ping(Vec::new().into()))) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        debug!("skipping websocket ping; outbound queue full");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        warn!("Xboard websocket ping failed");
                        return;
                    }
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

/// Enqueue one frame and wait for the writer to confirm it
/// reached the socket. Enqueue timeout is `Retry` (queue full,
/// writer possibly alive behind a burst); a closed queue, a
/// failed send, or a missing ack is `Dead`.
async fn send_frame_confirmed(
    outbound: &tokio::sync::mpsc::Sender<OutboundFrame>,
    message: Message,
    timeout: Duration,
) -> DeviceReportOutcome {
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<bool>();
    let frame = OutboundFrame {
        message,
        ack: Some(ack_tx),
    };
    match tokio::time::timeout(timeout, outbound.send(frame)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return DeviceReportOutcome::Dead,
        Err(_) => return DeviceReportOutcome::Retry,
    }
    // Enqueued is not delivered: only the writer's ack counts.
    match tokio::time::timeout(timeout, ack_rx).await {
        Ok(Ok(true)) => DeviceReportOutcome::Delivered,
        Ok(Ok(false)) | Ok(Err(_)) => DeviceReportOutcome::Dead,
        // Ack timeout alone does not prove the writer dead
        // (it may be queued behind a burst); the hash was not
        // recorded, so retry next tick. Writer death still
        // surfaces as ack=false / channel closed / enqueue
        // closed above.
        Err(_) => DeviceReportOutcome::Retry,
    }
}

/// Push per-node device snapshots (hash-gated with periodic
/// force-resend, empty included so offline state clears
/// panel-side). A snapshot's hash is recorded only after the
/// writer confirms the frame reached the socket.
async fn report_devices(
    runtime: &Arc<MachineRuntime>,
    outbound: &tokio::sync::mpsc::Sender<OutboundFrame>,
    hashes: &mut HashMap<i64, (String, std::time::Instant)>,
) -> DeviceReportOutcome {
    let nodes = runtime.nodes_snapshot();
    let current: std::collections::HashSet<i64> = nodes.iter().map(|node| node.node_id()).collect();
    hashes.retain(|node_id, _| current.contains(node_id));
    for node in nodes {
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
        match send_frame_confirmed(
            outbound,
            Message::Text(payload.to_string().into()),
            SEND_TIMEOUT,
        )
        .await
        {
            DeviceReportOutcome::Delivered => {
                hashes.insert(node.node_id(), (hash, std::time::Instant::now()));
            }
            outcome => return outcome,
        }
    }
    DeviceReportOutcome::Delivered
}

async fn handle_envelope(envelope: Envelope, runtime: &Arc<MachineRuntime>) {
    // Every error logged here is scrubbed: runtime/panel errors
    // can embed URLs with tokens or credential-shaped values.
    fn scrubbed(error: &anyhow::Error) -> String {
        scrub_secrets_for_log(&format!("{error:#}"))
    }
    fn scrubbed_json(error: &serde_json::Error) -> String {
        scrub_secrets_for_log(&error.to_string())
    }
    fn pushed_node_id(data: &serde_json::Value) -> Option<i64> {
        data.get("node_id").and_then(serde_json::Value::as_i64)
    }
    match envelope.event.as_str() {
        "ping" => {}
        "auth.success" => {
            debug!("Xboard websocket authenticated");
        }
        "sync.nodes" => {
            match serde_json::from_value::<SyncNodesData>(envelope.data) {
                Ok(data) => debug!(count = data.nodes.len(), "received sync.nodes"),
                Err(error) => warn!(
                    error = %scrub_secrets_for_log(&error.to_string()),
                    "decode websocket sync.nodes failed; re-syncing over REST"
                ),
            }
            if let Err(error) = runtime.handle_sync_nodes().await {
                warn!(error = %scrubbed(&error), "handle websocket sync.nodes failed");
            }
        }
        "sync.config" => {
            let node_id = pushed_node_id(&envelope.data);
            let data: ConfigSyncData = match crate::panel::decode_panel_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    // Do not silently drop the push: pull this
                    // node's config directly (machine discovery
                    // alone never re-pulls an existing node).
                    warn!(
                        error = %scrubbed_json(&error),
                        "decode websocket sync.config failed; pulling node config over REST"
                    );
                    match node_id {
                        Some(node_id) => runtime.refresh_node_config(node_id).await,
                        None => runtime.refresh_all_nodes_direct().await,
                    }
                    return;
                }
            };
            if let Err(error) = runtime.handle_sync_config(data.node_id, data.config).await {
                warn!(
                    node_id = data.node_id,
                    error = %scrubbed(&error),
                    "apply websocket sync.config failed"
                );
            }
        }
        "sync.users" => {
            let node_id = pushed_node_id(&envelope.data);
            let data: UsersSyncData = match crate::panel::decode_panel_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    warn!(
                        error = %scrubbed_json(&error),
                        "decode websocket sync.users failed; pulling node users over REST"
                    );
                    match node_id {
                        Some(node_id) => {
                            if let Err(error) = runtime.refresh_node_users(node_id).await {
                                warn!(
                                    node_id,
                                    error = %scrubbed(&error),
                                    "direct users pull after sync.users decode failure failed"
                                );
                            }
                        }
                        None => runtime.refresh_all_nodes_direct().await,
                    }
                    return;
                }
            };
            if let Err(error) = runtime.handle_sync_users(data.node_id, data.users).await {
                warn!(
                    node_id = data.node_id,
                    error = %scrubbed(&error),
                    "apply websocket sync.users failed"
                );
            }
        }
        "sync.user.delta" => {
            let data: UserDeltaSyncData = serde_json::from_value(envelope.data).unwrap_or_default();
            if data.node_id == 0 {
                warn!("websocket sync.user.delta missing node_id; re-syncing over REST");
                runtime.refresh_all_nodes_direct().await;
                return;
            }
            if let Err(error) = runtime.refresh_node_users(data.node_id).await {
                warn!(
                    node_id = data.node_id,
                    error = %scrubbed(&error),
                    "refresh users after websocket sync.user.delta failed"
                );
            }
        }
        "sync.devices" => {
            let data: DevicesSyncData = match serde_json::from_value(envelope.data) {
                Ok(data) => data,
                Err(error) => {
                    // No direct-pull equivalent for global device
                    // state; it is rebuilt by panel pushes and
                    // cleared on disconnect. Log scrubbed only.
                    warn!(
                        error = %scrub_secrets_for_log(&error.to_string()),
                        "decode websocket sync.devices failed"
                    );
                    return;
                }
            };
            if let Err(error) = runtime.handle_sync_devices(data.node_id, data.users).await {
                warn!(
                    node_id = data.node_id,
                    error = %scrubbed(&error),
                    "apply websocket sync.devices failed"
                );
            }
        }
        "error" => {
            let data: ErrorData = serde_json::from_value(envelope.data).unwrap_or_default();
            warn!(
                message = %scrub_secrets_for_log(&data.message),
                "Xboard websocket returned an error"
            );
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
    fn envelope_debug_never_prints_data() {
        let envelope: Envelope = serde_json::from_str(
            r#"{"event":"sync.users","data":{"users":[{"uuid":"secret-uuid"}]}}"#,
        )
        .expect("parse envelope");
        let rendered = format!("{envelope:?}");
        assert!(!rendered.contains("secret-uuid"), "{rendered}");
        assert!(rendered.contains("sync.users"), "{rendered}");
    }

    #[test]
    fn error_auth_classification_prefers_structured_code() {
        let by_code: ErrorData =
            serde_json::from_value(serde_json::json!({"code": 401, "message": "nope"}))
                .expect("parse");
        assert!(by_code.is_auth_error());
        let non_auth_code: ErrorData = serde_json::from_value(
            serde_json::json!({"code": 500, "message": "token store unavailable"}),
        )
        .expect("parse");
        assert!(!non_auth_code.is_auth_error());
        let by_message: ErrorData =
            serde_json::from_value(serde_json::json!({"message": "unauthorized"})).expect("parse");
        assert!(by_message.is_auth_error());
    }

    #[test]
    fn sync_users_missing_users_field_fails_decode() {
        // Missing field must not decode as an empty set (that
        // would revoke every user); explicit [] is the only
        // empty set, and decode failure takes the REST pull.
        assert!(
            crate::panel::decode_panel_value::<UsersSyncData>(serde_json::json!({"node_id": 1}))
                .is_err()
        );
        let empty: UsersSyncData =
            crate::panel::decode_panel_value(serde_json::json!({"node_id": 1, "users": []}))
                .expect("explicit empty users");
        assert!(empty.users.is_empty());
        assert!(
            serde_json::from_value::<DevicesSyncData>(serde_json::json!({"node_id": 1})).is_err()
        );
        let empty: DevicesSyncData =
            serde_json::from_value(serde_json::json!({"node_id": 1, "users": {}}))
                .expect("explicit empty devices");
        assert!(empty.users.is_empty());
    }

    #[test]
    fn read_timeout_is_three_ping_intervals() {
        assert_eq!(READ_TIMEOUT, PING_INTERVAL * 3);
    }
    /// M17: device reporting distinguishes delivered / retry /
    /// dead instead of exiting forever on the first failure,
    /// and delivery requires the writer's ack, not enqueue.
    #[tokio::test]
    async fn device_frame_delivery_outcomes() {
        let short = Duration::from_millis(50);
        // Writer confirms delivery.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<OutboundFrame>(1);
        let writer = tokio::spawn(async move {
            if let Some(frame) = rx.recv().await
                && let Some(ack) = frame.ack
            {
                let _ = ack.send(true);
            }
        });
        assert_eq!(
            send_frame_confirmed(&tx, Message::Text("x".into()), short).await,
            DeviceReportOutcome::Delivered
        );
        writer.await.expect("writer");
        // Writer reports send failure: dead, reconnect.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<OutboundFrame>(1);
        let writer = tokio::spawn(async move {
            if let Some(frame) = rx.recv().await
                && let Some(ack) = frame.ack
            {
                let _ = ack.send(false);
            }
        });
        assert_eq!(
            send_frame_confirmed(&tx, Message::Text("x".into()), short).await,
            DeviceReportOutcome::Dead
        );
        writer.await.expect("writer");
        // Writer gone before enqueue: dead.
        let (tx, rx) = tokio::sync::mpsc::channel::<OutboundFrame>(1);
        drop(rx);
        assert_eq!(
            send_frame_confirmed(&tx, Message::Text("x".into()), short).await,
            DeviceReportOutcome::Dead
        );
        // Queue full, writer alive but not draining: retry next
        // tick, do not kill reporting or the connection.
        let (tx, _rx) = tokio::sync::mpsc::channel::<OutboundFrame>(1);
        tx.try_send(OutboundFrame::plain(Message::Text("fill".into())))
            .expect("fill queue");
        assert_eq!(
            send_frame_confirmed(&tx, Message::Text("x".into()), short).await,
            DeviceReportOutcome::Retry
        );
        // Ack timeout (writer alive, never acks): retry, not
        // dead — the hash was not recorded.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<OutboundFrame>(1);
        let holder = tokio::spawn(async move {
            let _frame = rx.recv().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        assert_eq!(
            send_frame_confirmed(&tx, Message::Text("x".into()), short).await,
            DeviceReportOutcome::Retry
        );
        holder.await.expect("holder");
    }
}
