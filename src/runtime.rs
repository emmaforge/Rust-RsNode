use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tokio::time::{Duration, MissedTickBehavior};
use tracing::{debug, info, warn};

use crate::accounting::Accounting;
use crate::config::{AppConfig, BindingMode, RoutingConfig, StandaloneConfig};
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

/// Shared websocket state for metrics (`ws.enabled/connected`).
#[derive(Default)]
pub(crate) struct WsState {
    pub(crate) enabled: AtomicBool,
    pub(crate) connected: AtomicBool,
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
    pull_interval: AtomicU64,
    push_interval: AtomicU64,
    adaptive_traffic_reporting: bool,
    /// Whether any currently applied user is near quota. A watch
    /// channel so the report loop wakes and re-derives its
    /// deadline the moment a user-sync flips the hint, instead
    /// of sleeping out a stale 60s interval.
    near_quota_tx: watch::Sender<bool>,
    sync_state: AsyncMutex<NodeSyncState>,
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
}

#[derive(Default)]
struct NodeSyncState {
    config_etag: Option<String>,
    user_etag: Option<String>,
    config: Option<NodeConfigResponse>,
    users: Option<Vec<PanelUser>>,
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
            .max(5);
        let default_push_interval = config
            .push_interval
            .unwrap_or(DEFAULT_PANEL_PUSH_INTERVAL_SECONDS)
            .max(5);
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
        if self.machine_base_config().is_none()
            && let Some(settings) = handshake.settings.clone()
        {
            *self
                .machine_base_config
                .write()
                .expect("machine base config lock poisoned") = Some(settings);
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
            } else if !self.ws_started.swap(true, Ordering::Relaxed) {
                self.ws_state.enabled.store(true, Ordering::Relaxed);
                self.register_task(ws::spawn_machine_websocket(
                    panel,
                    ws_url.to_string(),
                    self.clone(),
                    self.ws_state.clone(),
                ));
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
                    %error,
                    "protocol-change node shutdown reported unconfirmed traffic; continuing"
                );
            }
            self.nodes
                .write()
                .expect("nodes lock poisoned")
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
        node.spawn_background_tasks();
        self.nodes
            .write()
            .expect("nodes lock poisoned")
            .insert(node_id, node);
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
        node.spawn_background_tasks();
        self.nodes
            .write()
            .expect("nodes lock poisoned")
            .insert(STANDALONE_NODE_ID, node);
        info!(
            node_type = protocol.as_str(),
            "started standalone local node (no panel)"
        );
        Ok(())
    }

    fn spawn_background_tasks(self: &Arc<Self>) {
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
        self.register_task(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(runtime.machine_pull_interval())).await;
                if let Err(error) = runtime.refresh_machine_nodes().await {
                    warn!(%error, "machine node sync failed");
                }
            }
        }));
    }

    fn spawn_status_task(self: &Arc<Self>) {
        let runtime = self.clone();
        self.register_task(tokio::spawn(async move {
            loop {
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
                let payload = status::collect_status();
                let Some(panel) = runtime.panel.clone() else {
                    return;
                };
                if let Err(error) = panel.report_machine_status(&payload).await {
                    warn!(%error, "machine status report failed");
                }
            }
        }));
    }

    fn spawn_protocol_asset_refresh_task(self: &Arc<Self>) {
        let runtime = self.clone();
        self.register_task(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(
                DEFAULT_PROTOCOL_ASSET_REFRESH_INTERVAL_SECONDS,
            ));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                for node in runtime.nodes_snapshot() {
                    if let Err(error) = node.refresh_runtime_assets().await {
                        warn!(node_id = node.node_id, %error, "protocol runtime refresh failed");
                    }
                }
            }
        }));
    }

    /// Re-sync entry point shared by the poll task and WS
    /// reconnect: machine discovery in machine mode, single-node
    /// config/user refresh in node mode, local re-apply standalone.
    pub(crate) async fn refresh_machine_nodes(self: &Arc<Self>) -> anyhow::Result<()> {
        match self.mode {
            RuntimeMode::Standalone => {
                if let Some(node) = self.node(STANDALONE_NODE_ID) {
                    node.sync_config(true).await?;
                    return node.sync_users(true).await;
                }
                return Ok(());
            }
            RuntimeMode::Node => {
                // Probe + apply; recreates the node on protocol
                // change, creates it if missing.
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
                .expect("machine nodes etag lock poisoned");
            match &*stored {
                Some((etag, desired_ids))
                    if desired_ids.iter().all(|id| self.node(*id).is_some()) =>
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
            .expect("machine nodes etag lock poisoned") = new_etag.map(|etag| (etag, desired_ids));
        let base_config = response.base_config.clone();

        self.machine_pull_interval.store(
            pull_interval_seconds(base_config.as_ref(), self.default_pull_interval),
            Ordering::Relaxed,
        );
        *self
            .machine_base_config
            .write()
            .expect("machine base config lock poisoned") = base_config.clone();

        for node in self.nodes_snapshot() {
            node.set_machine_base_config(base_config.clone());
        }

        self.reconcile_nodes(response.nodes).await
    }

    pub(crate) async fn handle_sync_nodes(self: &Arc<Self>) -> anyhow::Result<()> {
        self.refresh_machine_nodes().await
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
        debug!(node_id, users = users.len(), "received sync.devices");
        node.controller.update_global_devices(users);
        Ok(())
    }

    async fn reconcile_nodes(&self, machine_nodes: Vec<MachineNodeSummary>) -> anyhow::Result<()> {
        let mut desired_nodes = Vec::new();
        for node in machine_nodes {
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
            let mut guard = self.nodes.write().expect("nodes lock poisoned");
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

        for node in removed {
            info!(node_id = node.node_id, "stopping node removed by panel");
            if let Err(error) = node.shutdown().await {
                warn!(node_id = node.node_id, %error, "removed node has unconfirmed traffic");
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
                    %error,
                    "protocol-change node shutdown reported unconfirmed traffic; continuing reconcile"
                );
            }
        }

        let machine_base_config = self.machine_base_config();
        for (summary, protocol) in desired_nodes {
            if self
                .nodes
                .read()
                .expect("nodes lock poisoned")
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
                    error = %format!("{error:#}"),
                    "node initialize failed; continuing with other nodes"
                );
                node.record_apply_error(&error);
                let _ = node.shutdown().await;
                continue;
            }
            node.spawn_background_tasks();
            self.nodes
                .write()
                .expect("nodes lock poisoned")
                .insert(summary.id, node);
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
        let _guard = self.reconcile_lock.lock().await;
        let handles = std::mem::take(
            &mut *self
                .task_handles
                .lock()
                .expect("machine task lock poisoned"),
        );
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
        let nodes = self.nodes_snapshot();
        let outcomes =
            futures_util::future::join_all(nodes.iter().map(|node| node.shutdown())).await;
        let failure = outcomes.into_iter().find_map(Result::err);
        self.ws_started.store(false, Ordering::Relaxed);
        match failure {
            Some(error) => Err(error),
            None => match &self.panel {
                Some(panel) => panel.ensure_traffic_reconciled().await,
                None => Ok(()),
            },
        }
    }

    pub(crate) async fn resume(self: &Arc<Self>) -> anyhow::Result<()> {
        for node in self.nodes_snapshot() {
            node.shutdown_tx.send_replace(false);
            let config = node.sync_state.lock().await.config.clone();
            if let Some(config) = config
                && let Err(error) = node.controller.apply_remote_config(&config).await
            {
                warn!(node_id = node.node_id, %error, "resume apply failed; panel refresh will retry");
                node.record_apply_error(&error);
            }
            node.spawn_background_tasks();
        }
        if let Err(error) = self.initialize().await {
            warn!(%error, "resumed cached nodes; panel refresh will retry");
        }
        self.spawn_background_tasks();
        Ok(())
    }

    pub(crate) async fn ensure_running(&self) -> anyhow::Result<()> {
        for node in self.nodes_snapshot() {
            node.controller.ensure_running().await?;
        }
        Ok(())
    }

    fn register_task(&self, handle: JoinHandle<()>) {
        self.task_handles
            .lock()
            .expect("machine task lock poisoned")
            .push(handle);
    }

    fn machine_base_config(&self) -> Option<BaseConfig> {
        self.machine_base_config
            .read()
            .expect("machine base config lock poisoned")
            .clone()
    }

    fn machine_pull_interval(&self) -> u64 {
        self.machine_pull_interval.load(Ordering::Relaxed).max(5)
    }

    fn node(&self, node_id: i64) -> Option<Arc<ManagedNode>> {
        self.nodes
            .read()
            .expect("nodes lock poisoned")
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
            .expect("nodes lock poisoned")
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
            ws_state,
            report_lock: AsyncMutex::new(()),
            last_alive_hash: Mutex::new(None),
            last_apply_error: RwLock::new(None),
            last_speed_sample: Mutex::new(None),
            drained_upload: AtomicU64::new(0),
            drained_download: AtomicU64::new(0),
            shutdown_tx,
            task_handles: Mutex::new(Vec::new()),
        }
    }

    async fn initialize(&self) -> anyhow::Result<()> {
        self.sync_config(true).await?;
        self.sync_users(true).await
    }

    fn spawn_background_tasks(self: &Arc<Self>) {
        let sync_node = self.clone();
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

                    if let Err(error) = sync_node.sync_config(false).await {
                        warn!(node_id = sync_node.node_id, error = %format!("{error:#}"), "config sync failed");
                    }

                    if let Err(error) = sync_node.sync_users(false).await {
                        warn!(node_id = sync_node.node_id, error = %format!("{error:#}"), "user sync failed");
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
                    let deadline = last_cycle_start + interval;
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
                    if *report_shutdown.borrow() {
                        break;
                    }
                    last_cycle_start = tokio::time::Instant::now();
                    report_node.report_cycle().await;
                }
            }),
            true,
        );

        // Track tick: flush protocol counters and checkpoint the
        // drained deltas to disk every 10s, bounding crash loss
        // of unreported traffic to ~10s instead of a full push
        // interval.
        let track_node = self.clone();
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
                    track_node.track_checkpoint().await;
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
        if panel.is_pxboard() {
            // PxBoard has no checkpoint record; its durable outbox
            // is fed from accounting at report time, so draining
            // here would lose traffic.
            return;
        }
        let _guard = self.report_lock.lock().await;
        if let Err(error) = self.flush_protocol_traffic().await {
            warn!(node_id = self.node_id, %error, "track flush failed");
            return;
        }
        let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
        if traffic.is_empty() {
            return;
        }
        self.note_drained(&traffic);
        if let Err(error) = panel.checkpoint_traffic(&traffic).await {
            self.accounting.restore_traffic(&traffic);
            warn!(node_id = self.node_id, %error, "traffic checkpoint failed; restored counters");
        }
    }

    fn note_drained(&self, traffic: &HashMap<i64, [u64; 2]>) {
        for [upload, download] in traffic.values() {
            self.drained_upload.fetch_add(*upload, Ordering::Relaxed);
            self.drained_download
                .fetch_add(*download, Ordering::Relaxed);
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
            warn!(node_id = self.node_id, %error, "protocol traffic snapshot failed");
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
                online.insert(uid, snapshot.online_sessions);
            }
            if !snapshot.online_ip_list.is_empty() {
                let mut ips = snapshot
                    .online_ip_list
                    .iter()
                    .map(|ip| ::aerion::core::normalize_device_ip_str(ip))
                    .collect::<Vec<_>>();
                ips.sort();
                ips.dedup();
                alive.insert(uid, ips);
            }
        }
        let alive_hash = alive_snapshot_hash(&alive);
        let alive_changed = {
            let last = self
                .last_alive_hash
                .lock()
                .expect("alive hash lock poisoned");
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
                        .expect("alive hash lock poisoned") =
                        Some((alive_hash, std::time::Instant::now()));
                }
            }
            Err(TrafficReportError::Definite(error)) => {
                self.accounting.restore_traffic(&traffic);
                warn!(
                    node_id = self.node_id,
                    %error,
                    "traffic report failed before delivery; restored local counters"
                );
            }
            Err(TrafficReportError::Uncertain(error)) => {
                // The batch is persisted with its report_id and
                // retried verbatim; restoring would double-count.
                warn!(
                    node_id = self.node_id,
                    %error,
                    users = traffic.len(),
                    "traffic report result ambiguous; batch persisted for deduped retry"
                );
            }
            Err(TrafficReportError::Permanent(error)) => {
                warn!(
                    node_id = self.node_id,
                    %error,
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
                .expect("speed sample lock poisoned");

            match sample.replace((now, drained_up, drained_down)) {
                Some((at, prev_up, prev_down)) => {
                    let elapsed = now.duration_since(at).as_secs_f64();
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
        put("total_users", (snapshots.len() as u64).into());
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
            .expect("apply error lock poisoned")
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
            .expect("apply error lock poisoned") = Some((format!("{error:#}"), at));
    }

    fn clear_apply_error(&self) {
        *self
            .last_apply_error
            .write()
            .expect("apply error lock poisoned") = None;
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

        let panel = self.panel.clone().expect("panel checked above");
        let response = match panel.fetch_node_config(current_etag.as_deref()).await? {
            FetchState::Modified(remote, etag) => Some((remote, etag)),
            FetchState::NotModified => None,
        };

        if let Some((remote, etag)) = response {
            self.apply_remote_config(&remote).await?;
            self.sync_state.lock().await.config_etag = etag;
        }

        Ok(())
    }

    async fn sync_users(&self, force_refresh: bool) -> anyhow::Result<()> {
        if self.panel.is_none() {
            if let Some((_, users)) = &self.local_snapshot {
                if self.sync_state.lock().await.users.as_ref() == Some(users) {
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

        let panel = self.panel.clone().expect("panel checked above");
        let response = match panel.fetch_users(current_etag.as_deref()).await? {
            FetchState::Modified(users, etag) => Some((users.users, etag)),
            FetchState::NotModified => None,
        };

        if let Some((users, etag)) = response {
            if self.sync_state.lock().await.users.as_ref() == Some(&users) {
                self.sync_state.lock().await.user_etag = etag;
                self.note_near_quota(&users);
                return Ok(());
            }
            self.replace_users(&users).await?;
            self.sync_state.lock().await.user_etag = etag;
        }

        Ok(())
    }

    async fn apply_remote_config(&self, remote: &NodeConfigResponse) -> anyhow::Result<()> {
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

        // HTTP polling and websocket replay share the last successfully applied
        // config. Serialize both paths so concurrent duplicates cannot restart
        // a healthy listener and cancel its active sessions.
        let mut sync_state = self.sync_state.lock().await;
        if let Some(previous) = sync_state.config.as_mut() {
            // Polling cadence is control metadata, omitted by Xboard's WS
            // payload. Apply it above without restarting the data listener.
            let previous_base =
                std::mem::replace(&mut previous.base_config, remote.base_config.clone());
            if &*previous == remote {
                return Ok(());
            }
            previous.base_config = previous_base;
        }
        match self.controller.apply_remote_config(remote).await {
            Ok(()) => {
                self.clear_apply_error();
                sync_state.config = Some(remote.clone());
                Ok(())
            }
            Err(error) => {
                self.record_apply_error(&error);
                Err(error)
            }
        }
    }

    async fn refresh_runtime_assets(&self) -> anyhow::Result<()> {
        self.controller.refresh_runtime_assets().await
    }

    async fn flush_protocol_traffic(&self) -> anyhow::Result<()> {
        self.controller.flush_traffic().await
    }

    async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        self.controller.snapshot_alive().await
    }

    async fn shutdown(&self) -> anyhow::Result<()> {
        self.shutdown_tx.send_replace(true);
        let handles = {
            let mut task_handles = self.task_handles.lock().expect("task handle lock poisoned");
            std::mem::take(&mut *task_handles)
        };
        for (handle, graceful) in handles {
            if !graceful {
                handle.abort();
            }
            let _ = handle.await;
        }

        self.controller.shutdown().await;
        self.flush_protocol_traffic().await?;
        let traffic = self.accounting.snapshot_traffic(DEFAULT_MIN_TRAFFIC_BYTES);
        let Some(panel) = &self.panel else {
            // Standalone: no final report exists to deliver.
            return Ok(());
        };
        match panel.report_final_traffic(&traffic).await {
            Ok(()) => Ok(()),
            Err(TrafficReportError::Definite(error)) => {
                self.accounting.restore_traffic(&traffic);
                Err(error.context("final traffic report was not delivered"))
            }
            Err(TrafficReportError::Uncertain(error)) => {
                Err(error.context("final traffic is unconfirmed; panel migration cancelled"))
            }
            Err(TrafficReportError::Permanent(error)) => {
                warn!(node_id = self.node_id, %error, "final traffic batch permanently rejected; dropped");
                Ok(())
            }
        }
    }

    async fn replace_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        match self.controller.replace_users(users).await {
            Ok(()) => {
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
                Ok(())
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
            .expect("machine base config lock poisoned") = base_config.clone();
        self.pull_interval.store(
            pull_interval_seconds(base_config.as_ref(), self.default_pull_interval),
            Ordering::Relaxed,
        );
        self.push_interval.store(
            push_interval_seconds(base_config.as_ref(), self.default_push_interval),
            Ordering::Relaxed,
        );
    }

    fn machine_base_config(&self) -> Option<BaseConfig> {
        self.machine_base_config
            .read()
            .expect("machine base config lock poisoned")
            .clone()
    }

    fn pull_interval(&self) -> u64 {
        self.pull_interval.load(Ordering::Relaxed).max(5)
    }

    fn push_interval(&self) -> u64 {
        self.push_interval.load(Ordering::Relaxed).max(5)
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
        self.task_handles
            .lock()
            .expect("task handle lock poisoned")
            .push((handle, graceful));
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
        Some((_, sent_at)) => now.duration_since(sent_at) >= ALIVE_FORCE_RESEND_INTERVAL,
    }
}

pub(crate) fn alive_snapshot_hash(alive: &HashMap<i64, Vec<String>>) -> String {
    use sha2::{Digest, Sha256};
    let mut entries: Vec<(&i64, &Vec<String>)> = alive.iter().collect();
    entries.sort_by_key(|(uid, _)| **uid);
    let mut hasher = Sha256::new();
    for (uid, ips) in entries {
        hasher.update(uid.to_le_bytes());
        // Sort references, not cloned strings: this runs every
        // report/device tick even when nothing changed.
        let mut sorted: Vec<&String> = ips.iter().collect();
        sorted.sort_unstable();
        for ip in sorted {
            hasher.update(ip.as_bytes());
            hasher.update(b"\n");
        }
    }
    format!("{:x}", hasher.finalize())
}

pub(crate) fn pull_interval_seconds(base_config: Option<&BaseConfig>, default: u64) -> u64 {
    base_config
        .and_then(BaseConfig::pull_interval_seconds)
        .unwrap_or(default)
        .max(5)
}

pub(crate) fn push_interval_seconds(base_config: Option<&BaseConfig>, default: u64) -> u64 {
    base_config
        .and_then(BaseConfig::push_interval_seconds)
        .unwrap_or(default)
        .max(5)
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
    .max(5)
}

#[cfg(test)]
mod tests;
