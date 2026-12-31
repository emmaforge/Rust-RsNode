use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tokio::time::{Duration, MissedTickBehavior};
use tracing::{debug, info, warn};

use crate::accounting::Accounting;
use crate::config::{
    AppConfig, BindingMode, RoutingConfig, StandaloneConfig, clamp_interval_seconds,
};
use crate::panel::{
    BaseConfig, CertConfig, FetchState, MachineNodeSummary, MachinePanelClient, NodeConfigResponse,
    NodePanelClient, PanelUser, ReportExtras, TrafficReportError,
};
use crate::protocols::{ProtocolController, ProtocolKind};
use crate::status;
use crate::ws;
use std::path::PathBuf;

const DEFAULT_PANEL_PULL_INTERVAL_SECONDS: u64 = 60;
const DEFAULT_PANEL_PUSH_INTERVAL_SECONDS: u64 = 60;
/// Adaptive reporting: push interval while any user on the node
/// is near quota (<5% remaining per panel hint), so the panel
/// learns about the final bytes — and cuts the user — sooner.
/// Never slower than the configured/panel push interval and
/// never below the 5s floor every interval already has.
const NEAR_QUOTA_PUSH_INTERVAL_SECONDS: u64 = 10;
/// Track tick: checkpoint unreported traffic to disk so a crash
/// loses at most this much unreported traffic (xbnode track
/// interval; its push-only design loses a full push interval).
const TRACK_INTERVAL_SECONDS: u64 = 10;
const DEFAULT_PROTOCOL_ASSET_REFRESH_INTERVAL_SECONDS: u64 = 60;
const DEFAULT_MIN_TRAFFIC_BYTES: u64 = 0;
/// Synthetic node id for the standalone local node (logs/metrics).
const STANDALONE_NODE_ID: i64 = 1;
/// Total budget for one node's shutdown (graceful tasks,
/// controller stop, final traffic report). Without a cap a
/// blackholed panel (each replayed batch can burn its full
/// HTTP timeout) dragged process exit to systemd's SIGKILL,
/// skipping the final flush ordering entirely. On timeout the
/// shutdown reports unconfirmed traffic; persisted recovery
/// records carry the batches to the next start.
const NODE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(45);
/// Total budget for `shutdown_all` across every node plus the
/// final traffic reconciliation.
const MACHINE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);

/// Shared websocket state for metrics (`ws.enabled/connected`).
#[derive(Default)]
pub(crate) struct WsState {
    pub(crate) enabled: AtomicBool,
    pub(crate) connected: AtomicBool,
    /// Runtime-level WS epoch/apply lock/refresh gate
    /// (audit14 L-08): these used to be per-websocket-spawn,
    /// so a detached sync worker from before a
    /// shutdown+resume could not see the new spawn's epoch
    /// and could apply a stale envelope over fresh config.
    pub(crate) epoch: std::sync::atomic::AtomicU64,
    pub(crate) apply_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) refresh_in_flight: AtomicBool,
    /// audit18 L20: refresh requested while one was in flight;
    /// the in-flight run repeats once instead of the request
    /// being dropped until the next poll.
    pub(crate) refresh_dirty: AtomicBool,
}

pub(crate) struct MachineRuntime {
    /// `None` in standalone local mode (no panel is ever contacted).
    panel: Option<MachinePanelClient>,
    mode: RuntimeMode,
    standalone: Option<StandaloneConfig>,
    local_cert: Option<CertConfig>,
    default_pull_interval: u64,
    default_push_interval: u64,
    adaptive_traffic_reporting: bool,
    ws_started: AtomicBool,
    ws_state: Arc<WsState>,
    routing: RoutingConfig,
    geo_dir: PathBuf,
    nodes: RwLock<HashMap<i64, Arc<ManagedNode>>>,
    machine_base_config: RwLock<Option<BaseConfig>>,
    machine_pull_interval: AtomicU64,
    /// ETag of the last machine node list plus the supported
    /// node ids it named. The ids matter: a node whose
    /// initialize failed is retried by the next poll, so the
    /// ETag is only sent while every desired node is actually
    /// running — otherwise a 304 would starve that retry until
    /// the panel list happened to change.
    machine_nodes_etag: Mutex<Option<(String, HashSet<i64>)>>,
    reconcile_lock: AsyncMutex<()>,
    task_handles: Mutex<Vec<JoinHandle<()>>>,
    background_started: AtomicBool,
    /// Incarnation counter for background loops (audit13
    /// L-08): bumped on shutdown so a straggler loop that
    /// survives abort+resume exits instead of double-running
    /// beside its replacement.
    background_generation: AtomicU64,
    /// Set by shutdown_all, cleared by resume: reconcile must
    /// not insert/spawn new nodes after shutdown began, even
    /// when shutdown could not wait for the reconcile lock.
    stopping: AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeMode {
    Machine,
    Node,
    Standalone,
}

pub(crate) struct ManagedNode {
    node_id: i64,
    /// `None` for the standalone local node.
    panel: Option<NodePanelClient>,
    /// Standalone snapshot applied by sync_config/sync_users.
    local_snapshot: Option<(NodeConfigResponse, Vec<PanelUser>)>,
    local_cert: Option<CertConfig>,
    default_pull_interval: u64,
    default_push_interval: u64,
    accounting: Arc<Accounting>,
    controller: ProtocolController,
    machine_base_config: RwLock<Option<BaseConfig>>,
    /// Node-level base_config from the last config apply; wins
    /// over the machine-level one for intervals.
    node_base_config: RwLock<Option<BaseConfig>>,
    pull_interval: AtomicU64,
    push_interval: AtomicU64,
    adaptive_traffic_reporting: bool,
    /// Whether any currently applied user is near quota. A watch
    /// channel so the report loop wakes and re-derives its
    /// deadline the moment a user-sync flips the hint, instead
    /// of sleeping out a stale 60s interval.
    near_quota_tx: watch::Sender<bool>,
    sync_state: AsyncMutex<NodeSyncState>,
    /// Serializes config applies against each other (poll vs WS)
    /// WITHOUT holding `sync_state`: a config apply can spend
    /// minutes in geo download / ACME / route compile, and that
    /// must not block user cutoff (`replace_users`), alive or
    /// metrics, which only need `sync_state` briefly.
    config_apply_lock: AsyncMutex<()>,
    /// Serializes user-set replaces against each other, separate
    /// from `config_apply_lock` for the same reason.
    users_apply_lock: AsyncMutex<()>,
    /// Tombstone for this node incarnation: set when reconcile
    /// removes/restarts the node (before shutdown) so a WS/poll
    /// apply that already grabbed the `Arc<ManagedNode>` cannot
    /// resurrect a deleted node's listener. A re-added node is a
    /// fresh `ManagedNode`; only management resume clears this.
    dead: AtomicBool,
    /// Config/user applies currently inside the controller, so
    /// shutdown can wait (bounded) for one to settle before the
    /// final report instead of racing its listener install.
    applies_in_flight: std::sync::atomic::AtomicUsize,
    ws_state: Arc<WsState>,
    /// Serializes report cycles and track checkpoints so a
    /// checkpoint can never interleave with a report snapshot.
    report_lock: AsyncMutex<()>,
    /// Hash of the last alive snapshot the panel confirmed and
    /// when that send was confirmed; `None` forces the first
    /// snapshot (even empty) out, and the timestamp drives the
    /// periodic force-resend (see `alive_snapshot_due`).
    last_alive_hash: Mutex<Option<(String, std::time::Instant)>>,
    /// Last config/user apply failure, surfaced in metrics until
    /// a successful apply clears it.
    last_apply_error: RwLock<Option<(String, u64)>>,
    /// (at, cumulative upload, cumulative download) drained into
    /// reports, for inbound/outbound speed metrics.
    last_speed_sample: Mutex<Option<(std::time::Instant, u64, u64)>>,
    drained_upload: AtomicU64,
    drained_download: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    task_handles: Mutex<Vec<(JoinHandle<()>, bool)>>,
    /// Fetch generations: a slow stale poll response must not
    /// overwrite a newer WS/poll apply (revoked users reviving).
    config_fetch_gen: AtomicU64,
    users_fetch_gen: AtomicU64,
    background_started: AtomicBool,
    background_generation: AtomicU64,
    /// Anti-flap state for dead-listener respawns on unchanged
    /// config/users (see `RespawnBackoff`).
    respawn_backoff: Mutex<RespawnBackoff>,
}

#[derive(Default)]
struct NodeSyncState {
    config_etag: Option<String>,
    user_etag: Option<String>,
    config: Option<NodeConfigResponse>,
    users: Option<Vec<PanelUser>>,
}

/// Dead-listener respawn anti-flap. Respawn on unchanged
/// config/users re-applies through the controller, which stops
/// the old listener and cancels sessions; a listener that dies
/// shortly after every start (past the startup verify window)
/// therefore flapped once per poll, kicking healthy sessions
/// each time. Consecutive short-lived deaths now back off
/// exponentially (60s, 120s, ... capped at 15min) before the
/// next respawn attempt; a listener observed alive for
/// `RESPAWN_HEALTHY_AFTER` resets the streak. Genuine config/
/// user changes are never gated — they may be the fix.
const RESPAWN_HEALTHY_AFTER: Duration = Duration::from_secs(300);
const RESPAWN_BACKOFF_BASE: Duration = Duration::from_secs(60);
const RESPAWN_BACKOFF_CAP: Duration = Duration::from_secs(900);
const RESPAWN_LOG_THROTTLE: Duration = Duration::from_secs(60);
/// One respawn episode may pass several gates in one poll
/// (sync_config, then apply_remote_config); allow them all
/// without counting the same death repeatedly.
const RESPAWN_ALLOW_WINDOW: Duration = Duration::from_secs(30);

#[derive(Default)]
struct RespawnBackoff {
    short_lived_streak: u32,
    /// When the current listener incarnation was first seen
    /// alive (or its respawn was attempted).
    alive_since: Option<std::time::Instant>,
    /// `alive_since` value whose death was already counted and
    /// is waiting out its backoff.
    counted_death_of: Option<std::time::Instant>,
    next_allowed: Option<std::time::Instant>,
    allow_until: Option<std::time::Instant>,
    last_deny_log: Option<std::time::Instant>,
}

enum RespawnDecision {
    Allow {
        log: bool,
    },
    Deny {
        retry_in: Duration,
        streak: u32,
        log: bool,
    },
}

impl RespawnBackoff {
    fn note_alive(&mut self, now: std::time::Instant) {
        let since = *self.alive_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= RESPAWN_HEALTHY_AFTER {
            self.short_lived_streak = 0;
            self.next_allowed = None;
            self.counted_death_of = None;
        }
    }

    fn try_respawn(&mut self, now: std::time::Instant) -> RespawnDecision {
        if self.allow_until.is_some_and(|until| now < until) {
            return RespawnDecision::Allow { log: false };
        }
        if let Some(until) = self.next_allowed
            && now < until
        {
            let log = self
                .last_deny_log
                .is_none_or(|last| now.saturating_duration_since(last) >= RESPAWN_LOG_THROTTLE);
            if log {
                self.last_deny_log = Some(now);
            }
            return RespawnDecision::Deny {
                retry_in: until.saturating_duration_since(now),
                streak: self.short_lived_streak,
                log,
            };
        }
        // Backoff for this death has elapsed: respawn now,
        // keeping the streak so a further short life escalates.
        if self.counted_death_of.is_some() && self.counted_death_of == self.alive_since {
            self.counted_death_of = None;
            self.next_allowed = None;
            self.alive_since = Some(now);
            self.allow_until = Some(now + RESPAWN_ALLOW_WINDOW);
            return RespawnDecision::Allow { log: true };
        }
        let lifetime = self
            .alive_since
            .map(|since| now.saturating_duration_since(since));
        if lifetime.is_none_or(|life| life >= RESPAWN_HEALTHY_AFTER)
            && !(lifetime.is_none() && self.short_lived_streak > 0)
        {
            // First death ever, or the listener lived a healthy
            // span: respawn immediately, streak reset.
            self.short_lived_streak = 0;
            self.alive_since = Some(now);
            self.allow_until = Some(now + RESPAWN_ALLOW_WINDOW);
            return RespawnDecision::Allow { log: true };
        }
        // Short-lived death (or unknown lifetime mid-streak):
        // count it once and make the respawn wait.
        self.short_lived_streak += 1;
        let shift = (self.short_lived_streak - 1).min(10);
        let delay = (RESPAWN_BACKOFF_BASE * (1u32 << shift)).min(RESPAWN_BACKOFF_CAP);
        let death_marker = *self.alive_since.get_or_insert(now);
        self.counted_death_of = Some(death_marker);
        self.next_allowed = Some(now + delay);
        self.last_deny_log = Some(now);
        RespawnDecision::Deny {
            retry_in: delay,
            streak: self.short_lived_streak,
            log: true,
        }
    }
}

/// Whether the machine node-list ETag may be sent: only when
/// the running node set is EXACTLY the desired set the ETag
/// named. Checking only "desired all present" let an extra
/// (revived/removed) node survive forever behind 304s, because
/// the panel list never changed to trigger a reconcile that
/// would remove it; checking only presence also starved retry
/// of a node whose initialize failed. Both directions matter.
fn machine_etag_gate_allows(desired: &HashSet<i64>, current: &HashSet<i64>) -> bool {
    desired == current
}

/// RAII counter for applies inside the controller (see
/// `ManagedNode::applies_in_flight`).
struct ApplyInFlight<'a>(&'a std::sync::atomic::AtomicUsize);

impl<'a> ApplyInFlight<'a> {
    fn new(counter: &'a std::sync::atomic::AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ApplyInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether a user-set change removes or credential-rotates
/// anyone (the prompt-cutoff trigger). Hint-only churn
/// (near-quota fields updating every poll) must not pay the
/// revoke path's core-user rebuild each round.
fn cutoff_needed(previous: &[PanelUser], users: &[PanelUser]) -> bool {
    let current: HashMap<i64, &PanelUser> = users.iter().map(|user| (user.id, user)).collect();
    previous.iter().any(|old| match current.get(&old.id) {
        None => true,
        Some(new) => new.uuid != old.uuid || new.password != old.password || new.email != old.email,
    })
}

/// User-set equality ignoring the near-quota hint fields
/// (`near_quota` / `remaining_*` / `quota_bytes`), which the
/// panel refreshes on every poll as traffic accrues. The hints
/// only feed `note_near_quota` (adaptive report cadence); they
/// never change credentials or limits, so hint-only churn must
/// read as "same users" — otherwise every poll defeats the
/// same-users short-circuit and pays a full replace (the
/// controller fingerprint already excludes the hints for the
/// same reason). Order-sensitive, matching the previous
/// `Vec<PanelUser>` equality: a reorder still applies.
fn users_equal_ignoring_hints(previous: &[PanelUser], users: &[PanelUser]) -> bool {
    previous.len() == users.len()
        && previous.iter().zip(users).all(|(old, new)| {
            old.id == new.id
                && old.uuid == new.uuid
                && old.password == new.password
                && old.email == new.email
                && old.alter_id == new.alter_id
                && old.speed_limit == new.speed_limit
                && old.device_limit == new.device_limit
                && old.connection_limit == new.connection_limit
        })
}

impl MachineRuntime {
    pub(crate) async fn start(config: AppConfig, geo_dir: PathBuf) -> anyhow::Result<Arc<Self>> {
        let runtime = Arc::new(Self::new(config, geo_dir)?);
        if let Err(error) = runtime.initialize().await {
            let _ = runtime.shutdown_all().await;
            return Err(error);
        }
        runtime.spawn_background_tasks();
        Ok(runtime)
    }

    fn new(config: AppConfig, geo_dir: PathBuf) -> anyhow::Result<Self> {
        let standalone = config.is_standalone();
        let mode = if standalone {
            RuntimeMode::Standalone
        } else {
            match config.panel.mode() {
                BindingMode::Machine => RuntimeMode::Machine,
                BindingMode::Node => RuntimeMode::Node,
            }
        };
        let local_cert =
            match &config.local_cert {
                Some(value) => Some(serde_json::from_value::<CertConfig>(value.clone()).map_err(
                    |_| anyhow::anyhow!("local cert section is not a valid cert config"),
                )?),
                None => None,
            };
        let default_pull_interval = config
            .pull_interval
            .unwrap_or(DEFAULT_PANEL_PULL_INTERVAL_SECONDS)
            .clamp(5, crate::config::MAX_INTERVAL_SECONDS);
        let default_push_interval = config
            .push_interval
            .unwrap_or(DEFAULT_PANEL_PUSH_INTERVAL_SECONDS)
            .clamp(5, crate::config::MAX_INTERVAL_SECONDS);
        Ok(Self {
            panel: if standalone {
                None
            } else {
                Some(MachinePanelClient::new(&config.panel)?)
            },
            mode,
            standalone: config.standalone.clone(),
            local_cert,
            default_pull_interval,
            default_push_interval,
            adaptive_traffic_reporting: config.adaptive_traffic_reporting,
            ws_started: AtomicBool::new(false),
            ws_state: Arc::new(WsState::default()),
            routing: config.routing.clone(),
            geo_dir,
            nodes: RwLock::new(HashMap::new()),
            machine_base_config: RwLock::new(None),
            machine_pull_interval: AtomicU64::new(default_pull_interval),
            machine_nodes_etag: Mutex::new(None),
            reconcile_lock: AsyncMutex::new(()),
            task_handles: Mutex::new(Vec::new()),
            background_started: AtomicBool::new(false),
            background_generation: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        })
    }

    pub(crate) fn panel(&self) -> Option<&MachinePanelClient> {
        self.panel.as_ref()
    }

    async fn initialize(self: &Arc<Self>) -> anyhow::Result<()> {
        match self.mode {
            RuntimeMode::Standalone => return self.initialize_standalone().await,
            RuntimeMode::Machine | RuntimeMode::Node => {}
        }
        let panel = self.panel.clone().expect("panel client in panel modes");
        let handshake = panel.fetch_handshake().await?;
        crate::panel::warn_unknown_panel_fields("handshake", &handshake.extra);
        crate::panel::warn_unknown_panel_fields("handshake.websocket", &handshake.websocket.extra);
        if let Some(settings) = &handshake.settings {
            crate::panel::warn_unknown_panel_fields("handshake.settings", &settings.extra);
        }
        if let Some(settings) = handshake.settings.clone() {
            *self
                .machine_base_config
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(settings);
        }
        match self.mode {
            RuntimeMode::Machine => self.refresh_machine_nodes().await?,
            RuntimeMode::Node => self.initialize_bound_node().await?,
            RuntimeMode::Standalone => unreachable!("handled above"),
        }

        if handshake.websocket.enabled {
            let ws_url = handshake.websocket.ws_url.trim();
            if ws_url.is_empty() {
                warn!("Xboard websocket handshake succeeded but ws_url is empty");
            } else if self.stopping.load(Ordering::Acquire) {
                // Shutdown began during initialize: spawning the
                // push channel now would resurrect it past the
                // shutdown handle snapshot.
                debug!("skipping websocket spawn during shutdown");
            } else if !self.ws_started.swap(true, Ordering::Relaxed) {
                self.ws_state.enabled.store(true, Ordering::Relaxed);
                if !self.register_task(ws::spawn_machine_websocket(
                    panel,
                    ws_url.to_string(),
                    self.clone(),
                    self.ws_state.clone(),
                )) {
                    // register_task aborted it (shutdown raced
                    // in): clear the flags so resume respawns.
                    self.ws_started.store(false, Ordering::Relaxed);
                    self.ws_state.enabled.store(false, Ordering::Relaxed);
                }
            }
        } else {
            info!(mode = ?self.mode, "using HTTP polling for panel sync");
        }

        Ok(())
    }

    /// Node mode: exactly one bound node, synced and reported like
    /// a machine-managed node but discovered from config, not the
    /// panel machine endpoint. Idempotent for resume/re-sync.
    async fn initialize_bound_node(self: &Arc<Self>) -> anyhow::Result<()> {
        let panel = self.panel.clone().expect("panel client in node mode");
        let node_id = panel
            .bound_node_id()
            .ok_or_else(|| anyhow::anyhow!("node mode requires node_id"))?;
        // Probe the node config first to learn the protocol (the
        // machine path gets it from the node summary type).
        let client = panel.node_client(node_id);
        let remote = match client.fetch_node_config(None).await? {
            FetchState::Modified(remote, _) => remote,
            FetchState::NotModified => {
                anyhow::bail!("panel returned 304 for the initial node config fetch")
            }
        };
        let protocol = ProtocolKind::parse(&remote.protocol).ok_or_else(|| {
            anyhow::anyhow!("bound node uses unsupported protocol {}", remote.protocol)
        })?;
        if let Some(node) = self.node(node_id) {
            if node.protocol() == protocol {
                node.apply_remote_config(&remote).await?;
                return node.sync_users(true).await;
            }
            // Panel changed the bound node's protocol: shut the old
            // node down (final traffic report rides shutdown, same
            // as machine-mode reconcile) and recreate it.
            info!(
                node_id,
                current_protocol = node.protocol().as_str(),
                new_protocol = protocol.as_str(),
                "restarting bound node after panel protocol change"
            );
            if let Err(error) = node.shutdown().await {
                warn!(
                    node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "protocol-change node shutdown reported unconfirmed traffic; continuing"
                );
            }
            self.nodes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&node_id);
        }
        let node = Arc::new(ManagedNode::new(
            node_id,
            protocol,
            Some(client),
            None,
            self.machine_base_config(),
            self.routing.clone(),
            self.geo_dir.clone(),
            self.ws_state.clone(),
            self.local_cert.clone(),
            self.default_pull_interval,
            self.default_push_interval,
            self.adaptive_traffic_reporting,
        ));
        node.initialize().await?;
        if !self.insert_node_unless_stopping(node_id, node.clone()) {
            // Shutdown began while initializing: do not
            // resurrect the node past the shutdown snapshot.
            let _ = node.shutdown().await;
            return Ok(());
        }
        node.spawn_background_tasks();
        info!(
            node_id,
            node_type = protocol.as_str(),
            "started bound node (node mode)"
        );
        Ok(())
    }

    /// Standalone local mode: one local node + users, no panel
    /// contact, no reporting (xbnode LocalControlPlane semantics).
    async fn initialize_standalone(self: &Arc<Self>) -> anyhow::Result<()> {
        let standalone = self
            .standalone
            .clone()
            .ok_or_else(|| anyhow::anyhow!("standalone config missing"))?;
        let remote = crate::standalone::node_config(&standalone, None)?;
        let users = crate::standalone::users(&standalone);
        if let Some(node) = self.node(STANDALONE_NODE_ID) {
            node.apply_remote_config(&remote).await?;
            return node.replace_users(&users).await;
        }
        let protocol = ProtocolKind::parse(&remote.protocol).ok_or_else(|| {
            anyhow::anyhow!(
                "standalone node uses unsupported protocol {}",
                remote.protocol
            )
        })?;
        let node = Arc::new(ManagedNode::new(
            STANDALONE_NODE_ID,
            protocol,
            None,
            Some((remote, users)),
            None,
            self.routing.clone(),
            self.geo_dir.clone(),
            self.ws_state.clone(),
            self.local_cert.clone(),
            self.default_pull_interval,
            self.default_push_interval,
            self.adaptive_traffic_reporting,
        ));
        node.initialize().await?;
        if !self.insert_node_unless_stopping(STANDALONE_NODE_ID, node.clone()) {
            let _ = node.shutdown().await;
            return Ok(());
        }
        node.spawn_background_tasks();
        info!(
            node_type = protocol.as_str(),
            "started standalone local node (no panel)"
        );
        Ok(())
    }

    fn spawn_background_tasks(self: &Arc<Self>) {
        if self.stopping.load(Ordering::Acquire) {
            // Do not latch background_started during shutdown:
            // resume must be able to spawn the sync tasks.
            return;
        }
        if self.background_started.swap(true, Ordering::Relaxed) {
            return;
        }
        if self.mode == RuntimeMode::Machine {
            self.spawn_machine_sync_task();
            self.spawn_status_task();
        }
        if self.mode == RuntimeMode::Node {
            // Periodic bound-node resync: picks up protocol changes
            // (recreate) even without a WS push.
            self.spawn_machine_sync_task();
        }
        self.spawn_protocol_asset_refresh_task();
    }

    fn spawn_machine_sync_task(self: &Arc<Self>) {
        let runtime = self.clone();
        let generation = self.background_generation.load(Ordering::SeqCst);
        self.register_task(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(runtime.machine_pull_interval())).await;
                if runtime.background_generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                if let Err(error) = runtime.refresh_machine_nodes().await {
                    warn!(error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "machine node sync failed");
                }
            }
        }));
    }

    fn spawn_status_task(self: &Arc<Self>) {
        let runtime = self.clone();
        let generation = self.background_generation.load(Ordering::SeqCst);
        self.register_task(tokio::spawn(async move {
            loop {
                if runtime.background_generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                // Machine heartbeat at the push interval (xbnode
                // machine status ticker). Per-node status/metrics
                // ride each node's merged report cycle instead of
                // a separate fixed-interval POST.
                let interval = runtime
                    .nodes_snapshot()
                    .iter()
                    .map(|node| node.push_interval())
                    .min()
                    .unwrap_or(DEFAULT_PANEL_PUSH_INTERVAL_SECONDS);
                tokio::time::sleep(Duration::from_secs(interval)).await;
                // Re-check after sleep (audit14 L-09): a
                // shutdown+resume during the sleep must not let
                // this straggler report alongside the new task.
                if runtime.background_generation.load(Ordering::SeqCst) != generation
                    || runtime.stopping.load(Ordering::Acquire)
                {
                    return;
                }
                let payload = status::collect_status();
                let Some(panel) = runtime.panel.clone() else {
                    return;
                };
                if let Err(error) = panel.report_machine_status(&payload).await {
                    warn!(error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "machine status report failed");
                }
            }
        }));
    }

    fn spawn_protocol_asset_refresh_task(self: &Arc<Self>) {
        let runtime = self.clone();
        let generation = self.background_generation.load(Ordering::SeqCst);
        self.register_task(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(
                DEFAULT_PROTOCOL_ASSET_REFRESH_INTERVAL_SECONDS,
            ));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if runtime.background_generation.load(Ordering::SeqCst) != generation {
                    return;
                }
                for node in runtime.nodes_snapshot() {
                    if runtime.background_generation.load(Ordering::SeqCst) != generation {
                        return;
                    }
                    if let Err(error) = node.refresh_runtime_assets().await {
                        warn!(node_id = node.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "protocol runtime refresh failed");
                    }
                }
            }
        }));
    }

    /// Re-sync entry point shared by the poll task and WS
    /// reconnect: machine discovery in machine mode, single-node
    /// config/user refresh in node mode, local re-apply standalone.
    pub(crate) async fn refresh_machine_nodes(self: &Arc<Self>) -> anyhow::Result<()> {
        if self.stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.mode {
            RuntimeMode::Standalone => {
                let _guard = self.reconcile_lock.lock().await;
                if let Some(node) = self.node(STANDALONE_NODE_ID) {
                    node.sync_config(true).await?;
                    return node.sync_users(true).await;
                }
                return Ok(());
            }
            RuntimeMode::Node => {
                // Serialize poll vs WS refresh: concurrent
                // initialize_bound_node could double-create and
                // leak the overwritten node's listener/tasks.
                let _guard = self.reconcile_lock.lock().await;
                return self.initialize_bound_node().await;
            }
            RuntimeMode::Machine => {}
        }
        let _guard = self.reconcile_lock.lock().await;
        let panel = self.panel.clone().expect("panel client in machine mode");
        let etag = {
            let stored = self
                .machine_nodes_etag
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match &*stored {
                Some((etag, desired_ids))
                    if machine_etag_gate_allows(desired_ids, &self.current_node_ids()) =>
                {
                    Some(etag.clone())
                }
                _ => None,
            }
        };
        let (response, new_etag) = match panel.fetch_machine_nodes(etag.as_deref()).await? {
            FetchState::Modified(response, new_etag) => (response, new_etag),
            // Unchanged node list and every desired node running:
            // intervals/base config are unchanged too (they ride
            // the same body), so the reconcile pass is skipped.
            FetchState::NotModified => return Ok(()),
        };
        let desired_ids = response
            .nodes
            .iter()
            .filter(|node| ProtocolKind::parse(&node.node_type).is_some())
            .map(|node| node.id)
            .collect::<HashSet<_>>();
        *self
            .machine_nodes_etag
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = new_etag.map(|etag| (etag, desired_ids));
        crate::panel::warn_unknown_panel_fields("machine nodes response", &response.extra);
        for node in &response.nodes {
            crate::panel::warn_unknown_panel_fields("machine node summary", &node.extra);
        }
        if let Some(base) = &response.base_config {
            crate::panel::warn_unknown_panel_fields("machine base_config", &base.extra);
        }
        let base_config = response.base_config.clone();

        self.machine_pull_interval.store(
            pull_interval_seconds(base_config.as_ref(), self.default_pull_interval),
            Ordering::Relaxed,
        );
        *self
            .machine_base_config
            .write()
            .unwrap_or_else(|e| e.into_inner()) = base_config.clone();

        for node in self.nodes_snapshot() {
            node.set_machine_base_config(base_config.clone());
        }

        self.reconcile_nodes(response.nodes).await
    }

    pub(crate) async fn handle_sync_nodes(self: &Arc<Self>) -> anyhow::Result<()> {
        self.refresh_machine_nodes().await
    }

    /// Direct config pull for one existing node (WS push
    /// undecodable, or queued pushes dropped on reconnect):
    /// machine discovery alone never re-pulls an existing
    /// node's config, so recovery must go through the node's
    /// own sync path.
    pub(crate) async fn refresh_node_config(self: &Arc<Self>, node_id: i64) {
        let node = self.node(node_id);
        let Some(node) = node else {
            let _ = self.refresh_machine_nodes().await;
            return;
        };
        if let Err(error) = node.sync_config(true).await {
            tracing::warn!(
                node_id,
                error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                "direct config pull after websocket push failed"
            );
        }
    }

    /// After a websocket (re)connect or drop: rediscover
    /// machine nodes AND directly pull config+users for every
    /// existing node, so pushes that were queued on the dead
    /// connection (skipped by epoch) or lost in the gap are
    /// recovered now instead of at the next poll.
    pub(crate) fn background_generation(&self) -> u64 {
        self.background_generation.load(Ordering::Acquire)
    }

    pub(crate) async fn refresh_all_nodes_direct(self: &Arc<Self>) {
        let _ = self.refresh_machine_nodes().await;
        if !matches!(self.mode, RuntimeMode::Machine) {
            // Node/standalone refresh already re-pulls the
            // single node's config+users.
            return;
        }
        let nodes: Vec<Arc<ManagedNode>> = self.nodes_snapshot();
        for node in nodes {
            if self.stopping.load(Ordering::Acquire) {
                return;
            }
            if node.is_dead() {
                continue;
            }
            if let Err(error) = node.sync_config(true).await {
                tracing::warn!(
                    node_id = node.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "direct config pull after websocket reconnect failed"
                );
            }
            if let Err(error) = node.sync_users(true).await {
                tracing::warn!(
                    node_id = node.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "direct users pull after websocket reconnect failed"
                );
            }
        }
    }

    pub(crate) async fn handle_sync_config(
        self: &Arc<Self>,
        node_id: i64,
        config: NodeConfigResponse,
    ) -> anyhow::Result<()> {
        let Some(node) = self.node(node_id) else {
            warn!(
                node_id,
                "received sync.config for unknown node; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        };
        if node.is_dead() {
            // Reconcile is removing/restarting this incarnation;
            // applying would resurrect a deleted node. The
            // reconcile (or the next poll) settles the final set.
            warn!(node_id, "ignoring sync.config for removed node");
            return Ok(());
        }
        let Some(remote_protocol) = ProtocolKind::parse(&config.protocol) else {
            warn!(
                node_id,
                remote_protocol = %config.protocol,
                "received sync.config for unsupported protocol; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        };
        if node.protocol() != remote_protocol {
            warn!(
                node_id,
                current_protocol = node.protocol().as_str(),
                remote_protocol = remote_protocol.as_str(),
                "received sync.config with protocol change; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        }
        node.apply_remote_config(&config).await
    }

    pub(crate) async fn handle_sync_users(
        self: &Arc<Self>,
        node_id: i64,
        users: Vec<PanelUser>,
    ) -> anyhow::Result<()> {
        let Some(node) = self.node(node_id) else {
            warn!(
                node_id,
                "received sync.users for unknown node; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        };
        if node.is_dead() {
            warn!(node_id, "ignoring sync.users for removed node");
            return Ok(());
        }
        node.replace_users(&users).await
    }

    pub(crate) async fn refresh_node_users(self: &Arc<Self>, node_id: i64) -> anyhow::Result<()> {
        let Some(node) = self.node(node_id) else {
            warn!(
                node_id,
                "received sync.user.delta for unknown node; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        };
        if node.is_dead() {
            warn!(node_id, "ignoring sync.user.delta for removed node");
            return Ok(());
        }
        node.sync_users(true).await
    }

    pub(crate) async fn handle_sync_devices(
        self: &Arc<Self>,
        node_id: i64,
        users: HashMap<String, Vec<String>>,
    ) -> anyhow::Result<()> {
        let Some(node) = self.node(node_id) else {
            warn!(
                node_id,
                "received sync.devices for unknown node; refreshing machine nodes"
            );
            return self.refresh_machine_nodes().await;
        };
        if node.is_dead() {
            warn!(node_id, "ignoring sync.devices for removed node");
            return Ok(());
        }
        debug!(node_id, users = users.len(), "received sync.devices");
        node.controller.update_global_devices(users);
        Ok(())
    }

    async fn reconcile_nodes(&self, machine_nodes: Vec<MachineNodeSummary>) -> anyhow::Result<()> {
        if self.stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut desired_nodes = Vec::new();
        let mut seen_ids = HashSet::new();
        for node in machine_nodes {
            // Duplicate id is a panel data error, not a
            // first-wins tiebreak: which entry is authoritative
            // is unknowable, and silently keeping one could
            // serve the wrong protocol/port. Fail the whole
            // sync before any mutation; running nodes keep
            // serving and the next poll retries.
            if !seen_ids.insert(node.id) {
                anyhow::bail!(
                    "duplicate machine node id {} in panel list; refusing to reconcile",
                    node.id
                );
            }
            let Some(protocol) = ProtocolKind::parse(&node.node_type) else {
                warn!(
                    node_id = node.id,
                    node_type = %node.node_type,
                    "skipping unsupported panel-managed node type"
                );
                continue;
            };
            desired_nodes.push((node, protocol));
        }

        let desired_ids = desired_nodes
            .iter()
            .map(|(node, _)| node.id)
            .collect::<HashSet<_>>();
        let desired_protocols = desired_nodes
            .iter()
            .map(|(node, protocol)| (node.id, *protocol))
            .collect::<HashMap<_, _>>();
        let (removed, restarted) = {
            let mut guard = self.nodes.write().unwrap_or_else(|e| e.into_inner());
            let current_ids = guard.keys().copied().collect::<Vec<_>>();
            let mut removed = Vec::new();
            let mut restarted = Vec::new();
            for node_id in current_ids {
                if !desired_ids.contains(&node_id) {
                    if let Some(node) = guard.remove(&node_id) {
                        removed.push(node);
                    }
                    continue;
                }

                let should_restart = desired_protocols
                    .get(&node_id)
                    .zip(guard.get(&node_id))
                    .is_some_and(|(desired_protocol, node)| node.protocol() != *desired_protocol);
                if should_restart
                    && let Some(node) = guard.remove(&node_id)
                    && let Some(protocol) = desired_protocols.get(&node_id)
                {
                    restarted.push((node, *protocol));
                }
            }
            (removed, restarted)
        };

        // Tombstone first, before any shutdown await: a WS/poll
        // apply already holding one of these Arcs must fail
        // instead of restarting the listener reconcile is
        // removing.
        for node in removed.iter().chain(restarted.iter().map(|(node, _)| node)) {
            node.mark_dead();
        }

        for node in removed {
            info!(node_id = node.node_id, "stopping node removed by panel");
            if let Err(error) = node.shutdown().await {
                warn!(node_id = node.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "removed node has unconfirmed traffic");
            }
        }

        for (node, protocol) in restarted {
            info!(
                node_id = node.node_id,
                current_protocol = node.protocol().as_str(),
                new_protocol = protocol.as_str(),
                "restarting node after panel protocol change"
            );
            if let Err(error) = node.shutdown().await {
                warn!(
                    node_id = node.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "protocol-change node shutdown reported unconfirmed traffic; continuing reconcile"
                );
            }
        }

        let machine_base_config = self.machine_base_config();
        for (summary, protocol) in desired_nodes {
            if self
                .nodes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&summary.id)
            {
                continue;
            }

            let panel = self.panel.clone().expect("panel client in machine mode");
            let node = Arc::new(ManagedNode::new(
                summary.id,
                protocol,
                Some(panel.node_client(summary.id)),
                None,
                machine_base_config.clone(),
                self.routing.clone(),
                self.geo_dir.clone(),
                self.ws_state.clone(),
                self.local_cert.clone(),
                self.default_pull_interval,
                self.default_push_interval,
                self.adaptive_traffic_reporting,
            ));
            if let Err(error) = node.initialize().await {
                // One node's failure (bad config, occupied port,
                // cert) must not abort the whole reconcile: other
                // nodes keep serving and the next pull retries
                // this node (it is not inserted).
                warn!(
                    node_id = summary.id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "node initialize failed; continuing with other nodes"
                );
                node.record_apply_error(&error);
                let _ = node.shutdown().await;
                continue;
            }
            if !self.insert_node_unless_stopping(summary.id, node.clone()) {
                // Shutdown began while this node initialized:
                // do not resurrect it in the old runtime.
                let _ = node.shutdown().await;
                return Ok(());
            }
            node.spawn_background_tasks();
            info!(
                node_id = summary.id,
                binding = %panel.describe(),
                node_type = protocol.as_str(),
                "started panel-managed node"
            );
        }

        Ok(())
    }

    pub(crate) async fn shutdown_all(&self) -> anyhow::Result<()> {
        // One total deadline across lock wait, machine tasks,
        // every node's shutdown and the final reconciliation:
        // exit must be bounded even when the panel blackholes
        // every report (systemd SIGKILL would skip the final
        // flush ordering; persisted records carry the batches).
        self.stopping.store(true, Ordering::Release);
        self.background_generation.fetch_add(1, Ordering::SeqCst);
        // audit15 L-05: invalidate detached WS sync workers /
        // queued envelopes immediately; epoch was only bumped
        // by the next run_connection, which may never spawn
        // after resume (WS disabled / handshake failing).
        self.ws_state.epoch.fetch_add(1, Ordering::AcqRel);
        // Serialize with insert_node_unless_stopping /
        // register_task: both check `stopping` while holding
        // their lock, so taking each lock once here guarantees
        // a racing insert/register either completed before
        // this point (and is in the snapshots below) or sees
        // stopping=true and aborts itself.
        drop(self.nodes.write().unwrap_or_else(|e| e.into_inner()));
        drop(self.task_handles.lock().unwrap_or_else(|e| e.into_inner()));
        let deadline = tokio::time::Instant::now() + MACHINE_SHUTDOWN_TIMEOUT;
        // Tombstone current nodes before waiting on the
        // reconcile lock, so a concurrent WS/poll apply cannot
        // resurrect one while shutdown queues behind a slow
        // reconcile (geo download / node initialize).
        for node in self.nodes_snapshot() {
            node.mark_dead();
        }
        let _guard = match tokio::time::timeout_at(deadline, self.reconcile_lock.lock()).await {
            Ok(guard) => Some(guard),
            Err(_) => {
                warn!("reconcile lock wait exceeded shutdown budget; proceeding without it");
                None
            }
        };
        let handles =
            std::mem::take(&mut *self.task_handles.lock().unwrap_or_else(|e| e.into_inner()));
        for handle in &handles {
            handle.abort();
        }
        let handles_joined =
            tokio::time::timeout_at(deadline, futures_util::future::join_all(handles))
                .await
                .is_ok();
        let nodes = self.nodes_snapshot();
        let outcomes = match tokio::time::timeout_at(
            deadline,
            futures_util::future::join_all(nodes.iter().map(|node| node.shutdown())),
        )
        .await
        {
            Ok(outcomes) => outcomes,
            Err(_) => {
                self.ws_started.store(false, Ordering::Relaxed);
                if handles_joined {
                    self.background_started.store(false, Ordering::Relaxed);
                }
                anyhow::bail!(
                    "node shutdown exceeded total budget; final traffic unconfirmed,                      persisted records carry the batches"
                );
            }
        };
        let failure = outcomes.into_iter().find_map(Result::err);
        self.ws_started.store(false, Ordering::Relaxed);
        if handles_joined {
            self.background_started.store(false, Ordering::Relaxed);
        }
        match failure {
            Some(error) => Err(error),
            None => match &self.panel {
                Some(panel) => {
                    match tokio::time::timeout_at(deadline, panel.ensure_traffic_reconciled()).await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            anyhow::bail!("final traffic reconciliation exceeded shutdown budget")
                        }
                    }
                }
                None => Ok(()),
            },
        }
    }

    pub(crate) async fn resume(self: &Arc<Self>) -> anyhow::Result<()> {
        self.stopping.store(false, Ordering::Release);
        if self
            .task_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            // shutdown_all took (and aborted) every machine
            // task; if its join timed out it left
            // background_started latched, which would make
            // spawn_background_tasks below a no-op and the
            // resumed runtime would never sync again. The
            // aborted stragglers, if any, serialize on the
            // reconcile lock.
            self.background_started.store(false, Ordering::Relaxed);
        }
        for node in self.nodes_snapshot() {
            // Node shutdown took every task handle; if its
            // graceful-abort join timed out it left the node's
            // background_started latched, which would make the
            // spawn below a no-op and the resumed node would
            // never sync/report again. Mirror the runtime-level
            // reset above (aborted stragglers serialize on the
            // report/config locks).
            if node
                .task_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                node.background_started.store(false, Ordering::Relaxed);
            }
            // Management switch rollback reuses these incarnations:
            // the tombstone shutdown set must not block resume.
            node.dead.store(false, Ordering::Release);
            node.shutdown_tx.send_replace(false);
            let config = node.sync_state.lock().await.config.clone();
            if let Some(config) = config
                && let Err(error) = node.controller.apply_remote_config(&config).await
            {
                warn!(node_id = node.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "resume apply failed; panel refresh will retry");
                node.record_apply_error(&error);
            }
            node.spawn_background_tasks();
        }
        if let Err(error) = self.initialize().await {
            warn!(error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "resumed cached nodes; panel refresh will retry");
        }
        self.spawn_background_tasks();
        Ok(())
    }

    pub(crate) async fn ensure_running(&self) -> anyhow::Result<()> {
        let nodes = self.nodes_snapshot();
        if nodes.is_empty() && self.mode != RuntimeMode::Machine {
            anyhow::bail!("no node is running");
        }
        for node in nodes {
            node.controller.ensure_running().await?;
        }
        Ok(())
    }

    /// Register a machine task unless shutdown has begun.
    /// The stopping check and the push are atomic under the
    /// task_handles lock (shutdown_all barriers on the same
    /// lock after setting stopping), so a task can never slip
    /// in after shutdown took the handle snapshot. Returns
    /// false when the handle was aborted instead.
    fn register_task(&self, handle: JoinHandle<()>) -> bool {
        let mut guard = self.task_handles.lock().unwrap_or_else(|e| e.into_inner());
        if self.stopping.load(Ordering::Acquire) {
            handle.abort();
            return false;
        }
        guard.push(handle);
        true
    }

    /// Insert a freshly initialized node unless shutdown has
    /// begun; check+insert are atomic under the nodes lock
    /// (shutdown_all barriers on it), closing the window
    /// where shutdown snapshotted the node set between a
    /// stopping check and the insert. Returns false when the
    /// caller must shut the node down itself.
    fn insert_node_unless_stopping(&self, node_id: i64, node: Arc<ManagedNode>) -> bool {
        let mut guard = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        if self.stopping.load(Ordering::Acquire) {
            return false;
        }
        guard.insert(node_id, node);
        true
    }

    fn machine_base_config(&self) -> Option<BaseConfig> {
        self.machine_base_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn machine_pull_interval(&self) -> u64 {
        self.machine_pull_interval
            .load(Ordering::Relaxed)
            .clamp(5, crate::config::MAX_INTERVAL_SECONDS)
    }

    fn current_node_ids(&self) -> HashSet<i64> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    fn node(&self, node_id: i64) -> Option<Arc<ManagedNode>> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node_id)
            .cloned()
    }

    pub(crate) fn clear_global_devices(&self) {
        for node in self.nodes_snapshot() {
            node.controller.clear_global_devices();
        }
    }

    pub(crate) fn nodes_snapshot(&self) -> Vec<Arc<ManagedNode>> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

impl ManagedNode {
    #[allow(clippy::too_many_arguments)]
    fn new(
        node_id: i64,
        protocol: ProtocolKind,
        panel: Option<NodePanelClient>,
        local_snapshot: Option<(NodeConfigResponse, Vec<PanelUser>)>,
        machine_base_config: Option<BaseConfig>,
        routing: RoutingConfig,
        geo_dir: PathBuf,
        ws_state: Arc<WsState>,
        local_cert: Option<CertConfig>,
        default_pull_interval: u64,
        default_push_interval: u64,
        adaptive_traffic_reporting: bool,
    ) -> Self {
        let accounting = Accounting::new();
        let controller = ProtocolController::new(protocol, accounting.clone(), routing, geo_dir);
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            node_id,
            panel,
            local_snapshot,
            local_cert,
            default_pull_interval,
            default_push_interval,
            accounting,
            controller,
            machine_base_config: RwLock::new(machine_base_config.clone()),
            node_base_config: RwLock::new(None),
            pull_interval: AtomicU64::new(pull_interval_seconds(
                machine_base_config.as_ref(),
                default_pull_interval,
            )),
            push_interval: AtomicU64::new(push_interval_seconds(
                machine_base_config.as_ref(),
                default_push_interval,
            )),
            adaptive_traffic_reporting,
            near_quota_tx: watch::channel(false).0,
            sync_state: AsyncMutex::new(NodeSyncState::default()),
            config_apply_lock: AsyncMutex::new(()),
            users_apply_lock: AsyncMutex::new(()),
            dead: AtomicBool::new(false),
            applies_in_flight: std::sync::atomic::AtomicUsize::new(0),
            ws_state,
            report_lock: AsyncMutex::new(()),
            last_alive_hash: Mutex::new(None),
            last_apply_error: RwLock::new(None),
            last_speed_sample: Mutex::new(None),
            drained_upload: AtomicU64::new(0),
            drained_download: AtomicU64::new(0),
            shutdown_tx,
            task_handles: Mutex::new(Vec::new()),
            config_fetch_gen: AtomicU64::new(0),
            users_fetch_gen: AtomicU64::new(0),
            background_started: AtomicBool::new(false),
            background_generation: AtomicU64::new(0),
            respawn_backoff: Mutex::new(RespawnBackoff::default()),
        }
    }

    async fn initialize(&self) -> anyhow::Result<()> {
        self.sync_config(true).await?;
        self.sync_users(true).await
    }

    fn spawn_background_tasks(self: &Arc<Self>) {
        if *self.shutdown_tx.borrow() {
            // Node already shut down (shutdown raced the
            // insert): spawning sync/report loops now would
            // resurrect a removed node. Flag stays unlatched
            // so a later resume can spawn for real.
            return;
        }
        if self.background_started.swap(true, Ordering::Relaxed) {
            return;
        }
        let sync_node = self.clone();
        let generation = self.background_generation.load(Ordering::SeqCst);
        let mut sync_shutdown = self.shutdown_tx.subscribe();
        self.register_task(
            tokio::spawn(async move {
                loop {
                    if wait_for_interval_or_shutdown(
                        &mut sync_shutdown,
                        Duration::from_secs(sync_node.pull_interval()),
                    )
                    .await
                    {
                        break;
                    }

                    if sync_node.background_generation.load(Ordering::SeqCst) != generation {
                        break;
                    }
                    if let Err(error) = sync_node.sync_config(false).await {
                        warn!(node_id = sync_node.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "config sync failed");
                    }
                    if sync_node.background_generation.load(Ordering::SeqCst) != generation {
                        break;
                    }
                    if let Err(error) = sync_node.sync_users(false).await {
                        warn!(node_id = sync_node.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "user sync failed");
                    }

                    debug!(
                        node_id = sync_node.node_id,
                        "Aerion core owns online session state; skipping panel alive list fetch"
                    );
                }
            }),
            false,
        );

        let report_node = self.clone();
        let report_generation = self.background_generation.load(Ordering::SeqCst);
        let mut report_shutdown = self.shutdown_tx.subscribe();
        let mut near_quota_rx = self.near_quota_tx.subscribe();
        self.register_task(
            tokio::spawn(async move {
                // Deadline-anchored cadence: the next report is due
                // one effective interval after the previous cycle
                // *started*. A near-quota hint flipping mid-sleep
                // wakes the loop to re-derive the deadline from
                // that same anchor, so 60s -> 10s takes effect
                // immediately (reporting at once if 10s already
                // elapsed) and 10s -> 60s simply extends the wait.
                // Reports can therefore never bunch up: the minimum
                // spacing is one effective interval (>= 5s floor,
                // 10s near quota), however often the hint flaps.
                // The cycle itself (flush, report_id/batch_id
                // idempotency, restore-on-definite-failure) is
                // untouched by cadence changes.
                let mut last_cycle_start = tokio::time::Instant::now();
                loop {
                    let interval = Duration::from_secs(report_node.effective_push_interval());
                    // checked: an absurd interval must never
                    // panic the report task (billing stops).
                    let deadline = last_cycle_start
                        .checked_add(interval)
                        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(60));
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => {}
                        changed = near_quota_rx.changed() => {
                            if changed.is_err() {
                                // Sender lives in ManagedNode; only
                                // gone once the node itself is.
                                break;
                            }
                            continue;
                        }
                        changed = report_shutdown.changed() => {
                            if changed.is_err() || *report_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                    }
                    if *report_shutdown.borrow()
                        || report_node.background_generation.load(Ordering::SeqCst)
                            != report_generation
                    {
                        break;
                    }
                    last_cycle_start = tokio::time::Instant::now();
                    report_node.report_cycle().await;
                    if *report_shutdown.borrow()
                        || report_node.background_generation.load(Ordering::SeqCst)
                            != report_generation
                    {
                        break;
                    }
                }
            }),
            true,
        );

        // Track tick: flush protocol counters and checkpoint the
        // drained deltas to disk every 10s, bounding crash loss
        // of unreported traffic to ~10s instead of a full push
        // interval.
        let track_node = self.clone();
        let track_generation = self.background_generation.load(Ordering::SeqCst);
        let mut track_shutdown = self.shutdown_tx.subscribe();
        self.register_task(
            tokio::spawn(async move {
                loop {
                    if wait_for_interval_or_shutdown(
                        &mut track_shutdown,
                        Duration::from_secs(TRACK_INTERVAL_SECONDS),
                    )
                    .await
                    {
                        break;
                    }
                    if track_node.background_generation.load(Ordering::SeqCst) != track_generation {
                        break;
                    }
                    track_node.track_checkpoint().await;
                    if track_node.background_generation.load(Ordering::SeqCst) != track_generation {
                        break;
                    }
                }
            }),
            true,
        );
    }

    async fn track_checkpoint(&self) {
        let Some(panel) = &self.panel else {
            // Standalone: drain counters so they cannot grow
            // without bound; nothing is reported anywhere.
            if self.flush_protocol_traffic().await.is_ok() {
                let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
                self.note_drained(&traffic);
            }
            return;
        };
        let _guard = self.report_lock.lock().await;
        if let Err(error) = self.flush_protocol_traffic().await {
            warn!(node_id = self.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "track flush failed");
            return;
        }
        let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
        if traffic.is_empty() {
            return;
        }
        if let Err(error) = panel.checkpoint_traffic(&traffic).await {
            self.accounting.restore_traffic(&traffic);
            warn!(node_id = self.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "traffic checkpoint failed; restored counters");
        } else {
            // Only count drained speed after durable success;
            // counting before double-counted on restore+retry.
            self.note_drained(&traffic);
        }
    }

    fn note_drained(&self, traffic: &HashMap<i64, [u64; 2]>) {
        for [upload, download] in traffic.values() {
            self.drained_upload.fetch_add(*upload, Ordering::Relaxed);
            self.drained_download
                .fetch_add(*download, Ordering::Relaxed);
        }
    }

    /// Roll back a `note_drained` whose batch definitely was
    /// not delivered and will be restored + retried: without
    /// this the retry notes the same bytes a second time and
    /// the speed metrics double-count them (billing never
    /// did — restore/retry is the accounting path). The
    /// metrics sample for the failed cycle already included
    /// the bytes once; rolling the cumulative counters back
    /// makes the retry's note land exactly on that sample, so
    /// the total counted speed stays single. Saturating: a
    /// concurrent track-checkpoint note must never wrap the
    /// counters below zero.
    fn unnote_drained(&self, traffic: &HashMap<i64, [u64; 2]>) {
        for [upload, download] in traffic.values() {
            let _ =
                self.drained_upload
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_sub(*upload))
                    });
            let _ =
                self.drained_download
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_sub(*download))
                    });
        }
    }

    /// One merged xbnode-style report: traffic batch (report_id
    /// deduped), alive snapshot when changed or stale (including
    /// empty, which clears offline state; see
    /// `alive_snapshot_due`), online counts, node status
    /// and metrics.
    async fn report_cycle(&self) {
        if self.panel.is_none() {
            // Standalone local mode never reports (xbnode
            // LocalControlPlane); track_checkpoint drains counters.
            return;
        }
        let _guard = self.report_lock.lock().await;
        if let Err(error) = self.flush_protocol_traffic().await {
            warn!(node_id = self.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "protocol traffic snapshot failed");
        }
        let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
        self.note_drained(&traffic);

        let snapshots = self.controller.core_snapshot().await;
        let mut alive: HashMap<i64, Vec<String>> = HashMap::new();
        let mut online: HashMap<i64, u64> = HashMap::new();
        for snapshot in &snapshots {
            let Ok(uid) = snapshot.user_id.parse::<i64>() else {
                continue;
            };
            if snapshot.online_sessions > 0 {
                // Retired + current states can share a uid (user
                // replaced while sessions were live): merge, never
                // let the later entry overwrite the earlier one.
                *online.entry(uid).or_default() += snapshot.online_sessions;
            }
            if !snapshot.online_ip_list.is_empty() {
                let entry = alive.entry(uid).or_default();
                entry.extend(
                    snapshot
                        .online_ip_list
                        .iter()
                        .map(|ip| ::aerion::core::normalize_device_ip_str(ip)),
                );
                entry.sort();
                entry.dedup();
            }
        }
        let alive_hash = alive_snapshot_hash(&alive);
        let alive_changed = {
            let last = self
                .last_alive_hash
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            alive_snapshot_due(
                &alive_hash,
                last.as_ref().map(|(hash, at)| (hash.as_str(), *at)),
                std::time::Instant::now(),
            )
        };

        // One host sampling per report cycle, shared by the status
        // payload and the metrics object (the /proc samplers are
        // delta-based; sampling twice per cycle split the deltas).
        let (mut node_status, host) = status::collect_status_and_host();
        node_status.kernel_status = Some(self.controller.listener_running().await);
        let metrics = self.build_metrics(&snapshots, &online, &host).await;
        let extras = ReportExtras {
            alive: alive_changed.then_some(&alive),
            online: Some(&online),
            status: Some(&node_status),
            metrics: Some(&metrics),
        };
        let panel = self.panel.clone().expect("panel checked above");
        match panel.report_traffic_batch(&traffic, extras).await {
            Ok(()) => {
                if alive_changed {
                    *self
                        .last_alive_hash
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some((alive_hash, std::time::Instant::now()));
                }
            }
            Err(TrafficReportError::Definite(error)) => {
                self.accounting.restore_traffic(&traffic);
                self.unnote_drained(&traffic);
                warn!(
                    node_id = self.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    "traffic report failed before delivery; restored local counters"
                );
            }
            Err(TrafficReportError::Uncertain(error)) => {
                // The batch is persisted with its report_id and
                // retried verbatim; restoring would double-count.
                warn!(
                    node_id = self.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    users = traffic.len(),
                    "traffic report result ambiguous; batch persisted for deduped retry"
                );
            }
            Err(TrafficReportError::Permanent(error)) => {
                warn!(
                    node_id = self.node_id,
                    error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                    users = traffic.len(),
                    "panel permanently rejected traffic batch; dropped to avoid regrowth"
                );
            }
        }
    }

    async fn build_metrics(
        &self,
        snapshots: &[::aerion::core::TrafficSnapshot],
        online: &HashMap<i64, u64>,
        host: &status::HostMetrics,
    ) -> serde_json::Map<String, serde_json::Value> {
        // Count in place: cloning the whole user list (every
        // credential string) per report cycle just to count
        // speed-limited users was the largest reporting alloc.
        let limited_users = self
            .sync_state
            .lock()
            .await
            .users
            .as_ref()
            .map(|users| users.iter().filter(|user| user.speed_limit > 0).count())
            .unwrap_or(0);
        let (api_success, api_failure) = self
            .panel
            .as_ref()
            .map(|panel| panel.api_counters())
            .unwrap_or((0, 0));
        let now = std::time::Instant::now();
        let drained_up = self.drained_upload.load(Ordering::Relaxed);
        let drained_down = self.drained_download.load(Ordering::Relaxed);
        let (inbound_speed, outbound_speed) = {
            let mut sample = self
                .last_speed_sample
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            match sample.replace((now, drained_up, drained_down)) {
                Some((at, prev_up, prev_down)) => {
                    let elapsed = now.saturating_duration_since(at).as_secs_f64();
                    if elapsed > 0.0 {
                        (
                            drained_up.saturating_sub(prev_up) as f64 / elapsed,
                            drained_down.saturating_sub(prev_down) as f64 / elapsed,
                        )
                    } else {
                        (0.0, 0.0)
                    }
                }
                None => (0.0, 0.0),
            }
        };
        let mut metrics = serde_json::Map::new();
        let mut put = |key: &str, value: serde_json::Value| {
            metrics.insert(key.to_string(), value);
        };
        put("uptime", status::process_uptime_secs().into());
        // Panel field name retained from xbnode (Go goroutines);
        // Rust has no equivalent cheap count.
        put("goroutines", 0.into());
        put("active_connections", online.values().sum::<u64>().into());
        put("total_connections", self.controller.total_sessions().into());
        put("active_users", (online.len() as u64).into());
        put(
            "total_users",
            (snapshots
                .iter()
                .map(|snapshot| snapshot.user_id.as_str())
                .collect::<HashSet<_>>()
                .len() as u64)
                .into(),
        );
        put("inbound_speed", inbound_speed.into());
        put("outbound_speed", outbound_speed.into());
        put(
            "cpu_per_core",
            serde_json::Value::Array(
                host.cpu_per_core
                    .iter()
                    .map(|value| serde_json::json!(value))
                    .collect(),
            ),
        );
        put(
            "load",
            serde_json::json!({
                "load1": host.load[0],
                "load5": host.load[1],
                "load15": host.load[2],
            }),
        );
        put(
            "speed_limiter",
            serde_json::json!({
                "has_limits": limited_users > 0,
                "limited_users": limited_users,
            }),
        );
        put("gc", serde_json::json!({"num_gc": 0, "last_pause_ms": 0}));
        put(
            "api",
            serde_json::json!({"success": api_success, "failure": api_failure}),
        );
        put(
            "ws",
            serde_json::json!({
                "enabled": self.ws_state.enabled.load(Ordering::Relaxed),
                "connected": self.ws_state.connected.load(Ordering::Relaxed),
            }),
        );
        put(
            "limits",
            serde_json::json!({
                "device_limit_events": self.controller.device_limit_events(),
                "speed_limited_users": limited_users,
            }),
        );
        put(
            "kernel_status",
            self.controller.listener_running().await.into(),
        );
        if let Some((message, at)) = self
            .last_apply_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            // Extra beyond xbnode: apply/cert failures surfaced to
            // the panel. Current rust-xboard drops unknown metric
            // keys; other/future panels can display it.
            put("last_apply_error", message.into());
            put("last_apply_error_at", at.into());
        }
        metrics
    }

    fn record_apply_error(&self, error: &anyhow::Error) {
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        *self
            .last_apply_error
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some((
            crate::panel::scrub_secrets_for_log(&format!("{error:#}"))
                .chars()
                .take(512)
                .collect(),
            at,
        ));
    }

    fn clear_apply_error(&self) {
        *self
            .last_apply_error
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn note_listener_alive(&self) {
        self.respawn_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .note_alive(std::time::Instant::now());
    }

    /// Gate one dead-listener respawn on unchanged config/users.
    /// Returns true when the respawn may proceed now; logs are
    /// throttled inside the backoff state.
    fn respawn_allowed(&self, what: &str) -> bool {
        let decision = self
            .respawn_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_respawn(std::time::Instant::now());
        match decision {
            RespawnDecision::Allow { log } => {
                if log {
                    warn!(
                        node_id = self.node_id,
                        "listener not running on unchanged {what}; re-applying to respawn"
                    );
                }
                true
            }
            RespawnDecision::Deny {
                retry_in,
                streak,
                log,
            } => {
                if log {
                    warn!(
                        node_id = self.node_id,
                        short_lived_streak = streak,
                        retry_in_secs = retry_in.as_secs(),
                        "listener keeps dying shortly after respawn on unchanged {what}; backing off before next respawn"
                    );
                }
                false
            }
        }
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        // Invalidate in-flight poll fetches too: their apply
        // generation check then fails even if they race the
        // tombstone check.
        self.config_fetch_gen.fetch_add(1, Ordering::Relaxed);
        self.users_fetch_gen.fetch_add(1, Ordering::Relaxed);
    }

    fn ensure_alive(&self, what: &str) -> anyhow::Result<()> {
        if self.is_dead() {
            anyhow::bail!("node {} was removed; refusing {what}", self.node_id);
        }
        Ok(())
    }

    async fn sync_config(&self, force_refresh: bool) -> anyhow::Result<()> {
        if self.panel.is_none() {
            // Standalone: re-apply the local snapshot (deduped by
            // apply_remote_config when unchanged).
            if let Some((remote, _)) = &self.local_snapshot {
                return self.apply_remote_config(remote).await;
            }
            return Ok(());
        }
        let current_etag = {
            let sync_state = self.sync_state.lock().await;
            if force_refresh {
                None
            } else {
                sync_state.config_etag.clone()
            }
        };

        let generation = self.config_fetch_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let panel = self.panel.clone().expect("panel checked above");
        let response = match panel.fetch_node_config(current_etag.as_deref()).await? {
            FetchState::Modified(remote, etag) => Some((remote, etag)),
            FetchState::NotModified => None,
        };

        if self.is_dead() {
            return Ok(());
        }
        if let Some((remote, etag)) = response {
            // The generation is re-checked inside the apply lock:
            // checking only here left a window where a WS apply
            // landed between this check and the poll apply
            // acquiring the lock, and the stale poll then rolled
            // the newer state back.
            if self
                .apply_remote_config_gen(&remote, Some(generation))
                .await?
            {
                // Only an applied (or already-current) config may
                // advance the etag; a stale-skipped fetch must not
                // overwrite the etag of newer state.
                if self.config_fetch_gen.load(Ordering::Relaxed) == generation {
                    self.sync_state.lock().await.config_etag = etag;
                }
            }
        } else if !self.controller.listener_running().await {
            // 304 (config unchanged) but the listener is dead: it
            // exited after startup, and no config change will ever
            // come to revive it. Re-apply the stored config; the
            // controller fingerprint gate still short-circuits the
            // legitimately-stopped empty-user case.
            let stored = self.sync_state.lock().await.config.clone();
            if let Some(remote) = stored
                && self.respawn_allowed("config")
            {
                self.apply_remote_config_gen(&remote, Some(generation))
                    .await?;
            }
        }

        Ok(())
    }

    async fn sync_users(&self, force_refresh: bool) -> anyhow::Result<()> {
        if self.panel.is_none() {
            if let Some((_, users)) = &self.local_snapshot {
                let same = self
                    .sync_state
                    .lock()
                    .await
                    .users
                    .as_deref()
                    .is_some_and(|current| users_equal_ignoring_hints(current, users));
                if same && (users.is_empty() || self.controller.listener_running().await) {
                    self.note_listener_alive();
                    return Ok(());
                }
                // Same set + dead listener = respawn (gated);
                // a changed set always applies immediately.
                if same && !users.is_empty() && !self.respawn_allowed("users") {
                    return Ok(());
                }
                self.replace_users(users).await?;
            }
            return Ok(());
        }
        let current_etag = {
            let sync_state = self.sync_state.lock().await;
            if force_refresh {
                None
            } else {
                sync_state.user_etag.clone()
            }
        };

        let generation = self.users_fetch_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let panel = self.panel.clone().expect("panel checked above");
        let response = match panel.fetch_users(current_etag.as_deref()).await? {
            FetchState::Modified(users, etag) => Some((users.users, etag)),
            FetchState::NotModified => None,
        };

        if self.is_dead() {
            return Ok(());
        }
        if let Some((users, etag)) = response {
            if self.users_fetch_gen.load(Ordering::Relaxed) != generation {
                return Ok(());
            }
            let same_users = self
                .sync_state
                .lock()
                .await
                .users
                .as_deref()
                .is_some_and(|current| users_equal_ignoring_hints(current, &users));
            if same_users && (users.is_empty() || self.controller.listener_running().await) {
                self.note_listener_alive();
                // Re-check the generation before recording etag /
                // quota hint: a WS replace landing in between
                // must not be rolled back by this stale poll.
                if self.users_fetch_gen.load(Ordering::Relaxed) == generation {
                    self.sync_state.lock().await.user_etag = etag;
                    self.note_near_quota(&users);
                }
                return Ok(());
            }
            // Same user set with a dead listener: replace_users
            // is the respawn path, gated by the anti-flap
            // backoff. The etag still advances; the 304 path
            // retries the respawn once the backoff elapses.
            if same_users && !users.is_empty() && !self.respawn_allowed("users") {
                if self.users_fetch_gen.load(Ordering::Relaxed) == generation {
                    self.sync_state.lock().await.user_etag = etag;
                    self.note_near_quota(&users);
                }
                return Ok(());
            }
            if self.replace_users_gen(&users, Some(generation)).await?
                && self.users_fetch_gen.load(Ordering::Relaxed) == generation
            {
                self.sync_state.lock().await.user_etag = etag;
            }
        } else if !self.controller.listener_running().await {
            // 304 (users unchanged) but the listener is dead:
            // re-apply the stored user set to respawn it.
            let stored = self.sync_state.lock().await.users.clone();
            if let Some(users) = stored.filter(|users| !users.is_empty())
                && self.respawn_allowed("users")
            {
                self.replace_users_gen(&users, Some(generation)).await?;
            }
        }

        Ok(())
    }

    async fn apply_remote_config(&self, remote: &NodeConfigResponse) -> anyhow::Result<()> {
        self.apply_remote_config_gen(remote, None).await.map(|_| ())
    }

    /// Apply a remote config. `expected_generation` is the poll
    /// fetch generation: when set, the apply is skipped (returns
    /// `Ok(false)`) if a newer WS/poll apply superseded the fetch
    /// — re-checked inside the apply lock, closing the window
    /// where a stale poll rolled back newer WS state. `None`
    /// (WS push, standalone, initialize) always applies and
    /// invalidates in-flight poll fetches.
    async fn apply_remote_config_gen(
        &self,
        remote: &NodeConfigResponse,
        expected_generation: Option<u64>,
    ) -> anyhow::Result<bool> {
        self.ensure_alive("config apply")?;
        if expected_generation.is_none() {
            self.config_fetch_gen.fetch_add(1, Ordering::Relaxed);
        }
        let Some(remote_protocol) = ProtocolKind::parse(&remote.protocol) else {
            anyhow::bail!("unsupported remote protocol {}", remote.protocol);
        };
        if remote_protocol != self.controller.kind() {
            anyhow::bail!(
                "remote protocol {} does not match managed node protocol {}",
                remote.protocol,
                self.controller.kind().as_str()
            );
        }

        // Operator-local cert settings fill in only when the panel
        // sent none (xbnode local cert config; panel wins).
        let filled;
        let remote = if remote.cert_config.is_none() && self.local_cert.is_some() {
            filled = {
                let mut clone = remote.clone();
                clone.cert_config = self.local_cert.clone();
                clone
            };
            &filled
        } else {
            remote
        };

        // Serialize config applies against each other so
        // concurrent duplicates cannot restart a healthy listener
        // and cancel its active sessions — but hold only the
        // apply lock across the controller call (geo download /
        // ACME / route compile can take minutes), never
        // `sync_state`: user cutoff, alive and metrics must not
        // queue behind a config apply.
        let _apply_guard = self.config_apply_lock.lock().await;
        self.ensure_alive("config apply")?;
        if let Some(generation) = expected_generation
            && self.config_fetch_gen.load(Ordering::Relaxed) != generation
        {
            debug!(
                node_id = self.node_id,
                "skipping stale poll config; newer state already applied"
            );
            return Ok(false);
        }

        if remote.base_config.is_some() {
            *self
                .node_base_config
                .write()
                .unwrap_or_else(|e| e.into_inner()) = remote.base_config.clone();
        }
        let machine_base_config = self.machine_base_config();
        let base_config = remote.base_config.as_ref().or(machine_base_config.as_ref());
        self.pull_interval.store(
            pull_interval_seconds(base_config, self.default_pull_interval),
            Ordering::Relaxed,
        );
        self.push_interval.store(
            push_interval_seconds(base_config, self.default_push_interval),
            Ordering::Relaxed,
        );

        // Brief snapshot under sync_state; the compare itself and
        // the controller apply run outside it.
        let (users_empty, previous) = {
            let sync_state = self.sync_state.lock().await;
            (
                sync_state
                    .users
                    .as_ref()
                    .is_none_or(|users| users.is_empty()),
                sync_state.config.clone(),
            )
        };
        if let Some(mut previous) = previous {
            // Polling cadence is control metadata, omitted by Xboard's WS
            // payload. Apply it above without restarting the data listener.
            previous.base_config = remote.base_config.clone();
            if &previous == remote {
                // Unchanged config is only a no-op while the
                // listener is actually serving (or legitimately
                // stopped for an empty user set). A dead listener
                // falls through to the controller, whose
                // fingerprint gate makes the same distinction and
                // respawns it; gating here on equality alone left
                // a crashed listener down until the panel changed
                // something.
                if users_empty || self.controller.listener_running().await {
                    self.note_listener_alive();
                    return Ok(true);
                }
                if !self.respawn_allowed("config") {
                    // Anti-flap backoff: config is unchanged, so
                    // skipping loses nothing; a later poll (or a
                    // real config change, never gated) retries.
                    return Ok(true);
                }
            }
        }
        let _in_flight = ApplyInFlight::new(&self.applies_in_flight);
        match self.controller.apply_remote_config(remote).await {
            Ok(()) => {
                if self.is_dead() {
                    // Removed while the controller was applying
                    // (geo/ACME): tear down whatever it just
                    // installed instead of leaving a revived
                    // listener on a deleted node.
                    self.controller.shutdown().await;
                    anyhow::bail!(
                        "node {} was removed during config apply; listener torn down",
                        self.node_id
                    );
                }
                self.clear_apply_error();
                self.sync_state.lock().await.config = Some(remote.clone());
                if self.controller.listener_running().await {
                    self.note_listener_alive();
                }
                Ok(true)
            }
            Err(error) => {
                self.record_apply_error(&error);
                Err(error)
            }
        }
    }

    async fn refresh_runtime_assets(&self) -> anyhow::Result<()> {
        // Asset refresh can restart the listener (cert change)
        // or hot-swap the router (geo): on a removed node it
        // must not resurrect anything.
        if self.is_dead() {
            return Ok(());
        }
        let _in_flight = ApplyInFlight::new(&self.applies_in_flight);
        let result = self.controller.refresh_runtime_assets().await;
        if self.is_dead() {
            self.controller.shutdown().await;
        }
        result
    }

    async fn flush_protocol_traffic(&self) -> anyhow::Result<()> {
        self.controller.flush_traffic().await
    }

    async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        self.controller.snapshot_alive().await
    }

    async fn shutdown(&self) -> anyhow::Result<()> {
        self.shutdown_with_budget(NODE_SHUTDOWN_TIMEOUT).await
    }

    async fn shutdown_with_budget(&self, budget: Duration) -> anyhow::Result<()> {
        // Tombstone first: any apply already holding this Arc
        // must fail (or tear down what it installs) rather than
        // resurrect the listener after shutdown.
        self.mark_dead();
        self.background_generation.fetch_add(1, Ordering::SeqCst);
        self.shutdown_tx.send_replace(true);
        // One total deadline for every phase below: graceful
        // tasks, controller stop, final flush/report. Each
        // phase gets whatever budget remains; expiry is reported
        // as unconfirmed traffic (persisted recovery records
        // carry the batches), never silently treated as
        // delivered and never allowed to drag exit to SIGKILL.
        let deadline = tokio::time::Instant::now() + budget;
        let handles = {
            let mut task_handles = self.task_handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *task_handles)
        };
        let mut graceful = Vec::new();
        for (handle, is_graceful) in handles {
            if is_graceful {
                graceful.push(handle);
            } else {
                handle.abort();
                let _ = tokio::time::timeout_at(deadline, handle).await;
            }
        }
        if !graceful.is_empty()
            && tokio::time::timeout_at(
                deadline,
                futures_util::future::join_all(graceful.iter_mut()),
            )
            .await
            .is_err()
        {
            warn!(
                node_id = self.node_id,
                "graceful node tasks exceeded shutdown budget; aborting them"
            );
            for handle in &graceful {
                handle.abort();
            }
            // Only allow resume to respawn once the aborted
            // tasks actually finished; otherwise resume would
            // double-spawn sync/report loops.
            if tokio::time::timeout(
                Duration::from_secs(2),
                futures_util::future::join_all(graceful.iter_mut()),
            )
            .await
            .is_ok()
            {
                self.background_started.store(false, Ordering::Relaxed);
            }
        } else {
            self.background_started.store(false, Ordering::Relaxed);
        }
        // Wait (bounded by the same deadline) for an apply that
        // was inside the controller when shutdown began, so its
        // listener install settles before the controller stop
        // and final report — and its post-apply tombstone check
        // tears the listener down itself.
        while self.applies_in_flight.load(Ordering::Acquire) > 0 {
            if tokio::time::Instant::now() >= deadline {
                warn!(
                    node_id = self.node_id,
                    "config/user apply still in flight at shutdown deadline; proceeding"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        if tokio::time::timeout_at(deadline, self.controller.shutdown())
            .await
            .is_err()
        {
            warn!(
                node_id = self.node_id,
                "controller shutdown exceeded budget"
            );
        }
        match tokio::time::timeout_at(deadline, self.flush_protocol_traffic()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(node_id = self.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "final traffic flush failed; reporting what is drained");
            }
            Err(_) => {
                warn!(
                    node_id = self.node_id,
                    "final traffic flush exceeded shutdown budget"
                );
            }
        }
        let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
        let Some(panel) = &self.panel else {
            // Standalone: no final report exists to deliver.
            return Ok(());
        };
        let report = match tokio::time::timeout_at(deadline, panel.report_final_traffic(&traffic))
            .await
        {
            Ok(report) => report,
            Err(_) => {
                anyhow::bail!(
                    "final traffic report for node {} exceeded shutdown budget;                      batch remains persisted for recovery",
                    self.node_id
                );
            }
        };
        match report {
            Ok(()) => Ok(()),
            Err(TrafficReportError::Definite(error)) => {
                self.accounting.restore_traffic(&traffic);
                Err(error.context("final traffic report was not delivered"))
            }
            Err(TrafficReportError::Uncertain(error)) => {
                Err(error.context("final traffic is unconfirmed; panel migration cancelled"))
            }
            Err(TrafficReportError::Permanent(error)) => {
                warn!(node_id = self.node_id, error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")), "final traffic batch permanently rejected; dropped");
                Ok(())
            }
        }
    }

    async fn replace_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        self.replace_users_gen(users, None).await.map(|_| ())
    }

    /// Replace the user set. Generation/tombstone semantics
    /// mirror `apply_remote_config_gen`: a stale poll fetch is
    /// skipped inside the users apply lock (`Ok(false)`), so it
    /// cannot resurrect users a WS push already removed.
    async fn replace_users_gen(
        &self,
        users: &[PanelUser],
        expected_generation: Option<u64>,
    ) -> anyhow::Result<bool> {
        self.ensure_alive("user replace")?;
        if expected_generation.is_none() {
            self.users_fetch_gen.fetch_add(1, Ordering::Relaxed);
        }
        // Serialize replaces against each other, but hold only
        // the users apply lock across the controller swap —
        // never `sync_state`, and never the config apply lock:
        // quota cutoff must not queue behind a config apply's
        // geo download / ACME / route compile, nor alive/metrics
        // behind this swap.
        let _apply_guard = self.users_apply_lock.lock().await;
        self.ensure_alive("user replace")?;
        if let Some(generation) = expected_generation
            && self.users_fetch_gen.load(Ordering::Relaxed) != generation
        {
            debug!(
                node_id = self.node_id,
                "skipping stale poll users; newer state already applied"
            );
            return Ok(false);
        }
        // Fail-closed cutoff first: revoke removed/rotated users
        // directly in the core before the full replacement,
        // which may still wait on the controller's replace lock
        // behind a config apply (geo/ACME). Cutoff semantics are
        // unchanged — the full replace below re-derives the same
        // removed set and its flush captures the retired
        // counters; this only makes the cutoff prompt.
        let previous = self.sync_state.lock().await.users.clone();
        if let Some(previous) = previous.as_deref()
            && cutoff_needed(previous, users)
        {
            self.controller.revoke_cutoff(previous, users).await;
        }
        let _in_flight = ApplyInFlight::new(&self.applies_in_flight);
        match self.controller.replace_users(users).await {
            Ok(()) => {
                if self.is_dead() {
                    self.controller.shutdown().await;
                    anyhow::bail!(
                        "node {} was removed during user replace; listener torn down",
                        self.node_id
                    );
                }
                self.clear_apply_error();
                // Single funnel for HTTP pull, WS sync.users and
                // standalone applies. Only after a successful
                // apply: on failure the previously applied set is
                // still (fail-closed) in force, so its hint state
                // must stay too.
                self.note_near_quota(users);
                // Sole funnel: WS sync.users, HTTP pull and
                // standalone applies all record the applied set
                // here, so the next poll does not re-apply the
                // same users and metrics stay fresh. Only on
                // success (failure keeps the old applied set).
                self.sync_state.lock().await.users = Some(users.to_vec());
                if !users.is_empty() && self.controller.listener_running().await {
                    self.note_listener_alive();
                }
                Ok(true)
            }
            Err(error) => {
                self.record_apply_error(&error);
                Err(error)
            }
        }
    }

    /// Record whether any user in the latest panel payload is
    /// near quota, waking the report loop only on an actual flip
    /// (send_if_modified). No-op when adaptive reporting is off,
    /// so the cadence stays exactly the fixed push interval.
    fn note_near_quota(&self, users: &[PanelUser]) {
        if !self.adaptive_traffic_reporting {
            return;
        }
        let near_quota = users.iter().any(PanelUser::is_near_quota);
        self.near_quota_tx.send_if_modified(|current| {
            if *current == near_quota {
                false
            } else {
                *current = near_quota;
                true
            }
        });
    }

    pub(crate) fn node_id(&self) -> i64 {
        self.node_id
    }

    pub(crate) async fn alive_snapshot(&self) -> HashMap<i64, Vec<String>> {
        self.snapshot_alive().await.unwrap_or_default()
    }

    fn protocol(&self) -> ProtocolKind {
        self.controller.kind()
    }

    fn set_machine_base_config(&self, base_config: Option<BaseConfig>) {
        *self
            .machine_base_config
            .write()
            .unwrap_or_else(|e| e.into_inner()) = base_config.clone();
        // Node-level base_config (from the node's own config
        // apply) wins over the machine-level one; a machine
        // refresh must not clobber node intervals until the
        // next node sync happens to restore them.
        let node_base = self
            .node_base_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let effective = node_base.as_ref().or(base_config.as_ref());
        self.pull_interval.store(
            pull_interval_seconds(effective, self.default_pull_interval),
            Ordering::Relaxed,
        );
        self.push_interval.store(
            push_interval_seconds(effective, self.default_push_interval),
            Ordering::Relaxed,
        );
    }

    fn machine_base_config(&self) -> Option<BaseConfig> {
        self.machine_base_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn pull_interval(&self) -> u64 {
        self.pull_interval
            .load(Ordering::Relaxed)
            .clamp(5, crate::config::MAX_INTERVAL_SECONDS)
    }

    fn push_interval(&self) -> u64 {
        self.push_interval
            .load(Ordering::Relaxed)
            .clamp(5, crate::config::MAX_INTERVAL_SECONDS)
    }

    /// Report cadence actually in force: the push interval,
    /// accelerated to 10s while any applied user is near quota
    /// (adaptive reporting enabled). The machine-status heartbeat
    /// keeps using the plain push interval.
    fn effective_push_interval(&self) -> u64 {
        effective_push_interval_seconds(
            self.push_interval(),
            self.adaptive_traffic_reporting,
            *self.near_quota_tx.borrow(),
        )
    }

    fn register_task(&self, handle: JoinHandle<()>, graceful: bool) {
        let mut guard = self.task_handles.lock().unwrap_or_else(|e| e.into_inner());
        if *self.shutdown_tx.borrow() {
            // Shutdown already took the handle snapshot; a
            // late-registered loop would outlive the node.
            handle.abort();
            return;
        }
        guard.push((handle, graceful));
    }
}

async fn wait_for_interval_or_shutdown(
    shutdown: &mut watch::Receiver<bool>,
    interval: Duration,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(interval) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

/// Deterministic hash of an alive snapshot (sorted uid/IPs), the
/// gate for sending changed snapshots including the empty one.
/// How long an unchanged alive snapshot may go unreported before
/// it is force-resent. The panel only counts device rows refreshed
/// within its 300s online window, so hash-skipping a stable
/// connection (same users, same IPs) forever makes it age out
/// panel-side: dashboard online users/devices drop to zero, user
/// online_count is cleared, and the device limit stops counting,
/// even though traffic keeps flowing. 120s leaves ample margin
/// inside the panel's 300s window. Applies to both report paths
/// (WS device report and REST report).
pub(crate) const ALIVE_FORCE_RESEND_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(120);

/// Whether the snapshot with `hash` must be (re)sent: it changed
/// since the last confirmed send, was never sent, or the last
/// confirmed send is at least `ALIVE_FORCE_RESEND_INTERVAL` old.
pub(crate) fn alive_snapshot_due(
    hash: &str,
    last: Option<(&str, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    match last {
        None => true,
        Some((last_hash, _)) if last_hash != hash => true,
        Some((_, sent_at)) => now.saturating_duration_since(sent_at) >= ALIVE_FORCE_RESEND_INTERVAL,
    }
}

pub(crate) fn alive_snapshot_hash(snapshot: &HashMap<i64, Vec<String>>) -> String {
    use std::hash::{Hash, Hasher};
    let mut uids: Vec<i64> = snapshot.keys().copied().collect();
    uids.sort_unstable();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // Length-prefixed throughout: a plain uid/IP concatenation
    // let different snapshots collide structurally (uid 1 + IP
    // "23" vs uid 12 + IP "3"), which could suppress an alive
    // update until the 120s force-resend.
    uids.len().hash(&mut hasher);
    for uid in uids {
        uid.hash(&mut hasher);
        let mut ips: Vec<&String> = snapshot[&uid].iter().collect();
        ips.sort();
        ips.len().hash(&mut hasher);
        for ip in ips {
            ip.len().hash(&mut hasher);
            ip.hash(&mut hasher);
        }
    }
    format!("{:016x}", hasher.finish())
}

pub(crate) fn pull_interval_seconds(base_config: Option<&BaseConfig>, default: u64) -> u64 {
    clamp_interval_seconds(
        base_config
            .and_then(BaseConfig::pull_interval_seconds)
            .unwrap_or(default),
    )
}

pub(crate) fn push_interval_seconds(base_config: Option<&BaseConfig>, default: u64) -> u64 {
    clamp_interval_seconds(
        base_config
            .and_then(BaseConfig::push_interval_seconds)
            .unwrap_or(default),
    )
}

/// Adaptive cadence selection. Near quota only ever accelerates
/// (a panel/operator push interval already below 10s is kept),
/// disabling adaptive reporting restores the fixed push interval
/// exactly, and the 5s floor matches every other interval.
pub(crate) fn effective_push_interval_seconds(
    push_interval: u64,
    adaptive_enabled: bool,
    any_near_quota: bool,
) -> u64 {
    if adaptive_enabled && any_near_quota {
        push_interval.min(NEAR_QUOTA_PUSH_INTERVAL_SECONDS)
    } else {
        push_interval
    }
    .clamp(5, crate::config::MAX_INTERVAL_SECONDS)
}

#[cfg(test)]
mod respawn_backoff_tests {
    use super::*;

    fn at(base: std::time::Instant, secs: u64) -> std::time::Instant {
        base + Duration::from_secs(secs)
    }

    fn allow(decision: &RespawnDecision) -> bool {
        matches!(decision, RespawnDecision::Allow { .. })
    }

    #[test]
    fn short_lived_respawns_back_off_exponentially() {
        let base = std::time::Instant::now();
        let mut backoff = RespawnBackoff::default();
        backoff.note_alive(base);
        // Healthy span then death: immediate respawn.
        assert!(allow(&backoff.try_respawn(at(base, 600))));
        // Dies 30s after respawn: first short life, wait 60s.
        match backoff.try_respawn(at(base, 630)) {
            RespawnDecision::Deny {
                retry_in,
                streak,
                log,
            } => {
                assert_eq!(retry_in, Duration::from_secs(60));
                assert_eq!(streak, 1);
                assert!(log);
            }
            _ => panic!("short-lived death must back off"),
        }
        // Still inside the wait: denied, log throttled.
        match backoff.try_respawn(at(base, 660)) {
            RespawnDecision::Deny { log, .. } => assert!(!log, "deny log throttled"),
            _ => panic!("must stay denied inside backoff"),
        }
        // Wait elapsed: respawn allowed (streak kept).
        assert!(allow(&backoff.try_respawn(at(base, 691))));
        // Dies short again: escalates to 120s.
        match backoff.try_respawn(at(base, 722)) {
            RespawnDecision::Deny {
                retry_in, streak, ..
            } => {
                assert_eq!(retry_in, Duration::from_secs(120));
                assert_eq!(streak, 2);
            }
            _ => panic!("second short life must escalate"),
        }
    }

    #[test]
    fn healthy_life_resets_streak_and_first_death_is_immediate() {
        let base = std::time::Instant::now();
        let mut backoff = RespawnBackoff::default();
        // No alive observation yet (first death): immediate.
        assert!(allow(&backoff.try_respawn(base)));
        // Short death -> backoff; respawn after wait; then the
        // listener lives past the healthy threshold.
        assert!(!allow(&backoff.try_respawn(at(base, 40))));
        assert!(allow(&backoff.try_respawn(at(base, 101))));
        backoff.note_alive(at(base, 101 + 301));
        // Death after a healthy life respawns immediately again.
        assert!(allow(&backoff.try_respawn(at(base, 101 + 302))));
        // And a short death after that starts from 60s, not 120s.
        match backoff.try_respawn(at(base, 101 + 342)) {
            RespawnDecision::Deny {
                retry_in, streak, ..
            } => {
                assert_eq!(retry_in, Duration::from_secs(60));
                assert_eq!(streak, 1);
            }
            _ => panic!("streak must have reset after healthy life"),
        }
    }

    #[test]
    fn same_episode_gates_do_not_double_count() {
        let base = std::time::Instant::now();
        let mut backoff = RespawnBackoff::default();
        backoff.note_alive(base);
        assert!(allow(&backoff.try_respawn(at(base, 600))));
        // Second gate seconds later (sync_config -> apply path)
        // is the same respawn episode, not a new short death.
        match backoff.try_respawn(at(base, 605)) {
            RespawnDecision::Allow { log } => assert!(!log),
            _ => panic!("same-episode gate must allow"),
        }
    }
}

#[cfg(test)]
mod tests;
