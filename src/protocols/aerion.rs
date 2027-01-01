use anyhow::{Context, bail, ensure};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tracing::{error, info, warn};

mod flux;
mod runner;
mod shadowsocks;
mod users;

use crate::accounting::Accounting;
use crate::acme;
use crate::config::RoutingConfig;
use crate::panel::{NodeConfigResponse, PanelUser};
use crate::protocols::ProtocolKind;

use super::shared::{EffectiveTlsConfig, aerion_ech_keys, effective_listen_ip, tls};

use runner::{RunningServer, spawn_running_server};
use users::{core_users, credentials_for_server, mieru_identity, split_primary};

type WatchedTlsFiles = Vec<(PathBuf, Option<[u8; 32]>)>;

pub struct ServerController {
    protocol: ProtocolKind,
    accounting: Arc<Accounting>,
    core: ::aerion::core::ProxyCore,
    flux_state: Option<::aerion::FluxServerState>,
    users: RwLock<Vec<PanelUser>>,
    /// Last successfully applied remote config. A failed apply
    /// (bind error, bad cert) must not replace it: the old
    /// listener keeps serving and the next sync retries.
    remote: RwLock<Option<NodeConfigResponse>>,
    /// (remote, users) of the listener currently serving, for
    /// rollback when a replacement listener fails to start.
    applied: RwLock<Option<(NodeConfigResponse, Vec<PanelUser>)>>,
    last_traffic: Mutex<HashMap<String, TrafficBaseline>>,
    /// Serializes traffic flushes: snapshot + baseline update must
    /// be atomic, otherwise two concurrent flushes can both diff
    /// against the same baseline and double-count.
    flush_lock: AsyncMutex<()>,
    /// Serializes user-set replacement against config application:
    /// a WS push and a poll landing concurrently must not let the
    /// older list win and resurrect a removed (quota-exhausted)
    /// user until the next sync.
    replace_lock: AsyncMutex<()>,
    watched_tls_files: Mutex<WatchedTlsFiles>,
    /// Fingerprint of the last config that applied successfully
    /// and is still serving. Re-applying the identical config
    /// (WS replay, resume, poll/WS race) used to restart the
    /// listener and cancel live sessions; the runtime-level
    /// equality gate does not cover every entry point (resume
    /// calls the controller directly). Cleared whenever the
    /// listener stops, so a dead/stopped listener is never
    /// gated away from recovery.
    applied_config_fingerprint: Mutex<Option<String>>,
    /// Fingerprint of the last user set that replaced
    /// successfully. A duplicate sync.users used to clone the
    /// whole previous set, flush traffic twice and rebuild core
    /// users for no change. Only recorded on success: a failed
    /// replacement must retry in full (fail-closed revocation
    /// state included), never be gated as "already applied".
    applied_users_fingerprint: Mutex<Option<String>>,
    inner: AsyncMutex<Option<RunningServer>>,
    routing: RoutingConfig,
    geo_dir: PathBuf,
    outbound_tasks: Mutex<Option<Arc<crate::task_registry::TaskRegistry>>>,
    /// Replaced router trees still draining. Capped: a burst of
    /// hot swaps must not stack unbounded grace trees (each
    /// holds listeners/connections for the full grace); the
    /// oldest is aborted when the cap is exceeded.
    draining_tasks: Mutex<std::collections::VecDeque<Arc<crate::task_registry::TaskRegistry>>>,
    last_geo_check: Mutex<Option<Instant>>,
}

struct AerionTlsIdentity {
    cert_path: PathBuf,
    key_path: PathBuf,
    certificates: Vec<String>,
    key: Option<String>,
}

enum BuiltServerConfig {
    Anytls(::aerion::ServerConfig),
    Flux(::aerion::FluxServerConfig),
    Hysteria(::aerion::HysteriaServerConfig),
    Hysteria2(::aerion::Hysteria2ServerConfig),
    Mieru(::aerion::MieruServerConfig),
    Sudoku(::aerion::SudokuServerConfig),
    Naive(::aerion::NaiveServerConfig),
    Shadowsocks(::aerion::ShadowsocksServerConfig),
    Socks(::aerion::SocksServerConfig),
    Http(::aerion::HttpServerConfig),
    Trojan(::aerion::TrojanServerConfig),
    Tuic(::aerion::TuicServerConfig),
    Vless(::aerion::VlessServerConfig),
    Vmess(::aerion::VmessServerConfig),
}

impl ServerController {
    pub fn new(
        protocol: ProtocolKind,
        accounting: Arc<Accounting>,
        routing: RoutingConfig,
        geo_dir: PathBuf,
    ) -> Self {
        let core = ::aerion::core::ProxyCore::empty();
        Self {
            protocol,
            accounting,
            flux_state: (protocol == ProtocolKind::Flux)
                .then(|| ::aerion::FluxServerState::new(core.clone(), true)),
            core,
            users: RwLock::new(Vec::new()),
            remote: RwLock::new(None),
            applied: RwLock::new(None),
            last_traffic: Mutex::new(HashMap::new()),
            flush_lock: AsyncMutex::new(()),
            replace_lock: AsyncMutex::new(()),
            watched_tls_files: Mutex::new(Vec::new()),
            applied_config_fingerprint: Mutex::new(None),
            applied_users_fingerprint: Mutex::new(None),
            inner: AsyncMutex::new(None),
            routing,
            geo_dir,
            outbound_tasks: Mutex::new(None),
            draining_tasks: Mutex::new(std::collections::VecDeque::new()),
            last_geo_check: Mutex::new(None),
        }
    }

    pub fn protocol(&self) -> ProtocolKind {
        self.protocol
    }

    pub async fn apply_remote_config(&self, remote: &NodeConfigResponse) -> anyhow::Result<()> {
        let _replace_guard = self.replace_lock.lock().await;
        reject_unimplemented_security_config(self.protocol.as_str(), remote)?;
        ignore_unmapped_fallbacks(self.protocol.as_str(), remote);
        // Fingerprint gate: identical config already serving ->
        // no listener restart, no session cancellation. The
        // listener must actually be running (or legitimately
        // stopped for an empty user set); a dead listener falls
        // through to a full restart attempt.
        let fingerprint = config_fingerprint(remote);
        let already_applied = self
            .applied_config_fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(fingerprint.as_str());
        if already_applied && (self.listener_running().await || self.users.read().await.is_empty())
        {
            return Ok(());
        }
        // Stored only after a successful apply (inside restart):
        // a bind/cert failure leaves the old config serving and
        // reported as failure, never success.
        self.restart_with(remote.clone()).await
    }

    /// Panel `sync.devices`: cross-node device state for the
    /// device-limit gate.
    pub fn update_global_devices(&self, users: HashMap<String, Vec<String>>) {
        self.core.update_global_devices(users);
    }

    pub fn clear_global_devices(&self) {
        self.core.clear_global_devices();
    }

    pub async fn core_snapshot(&self) -> Vec<::aerion::core::TrafficSnapshot> {
        self.core.snapshot().await
    }

    pub fn total_sessions(&self) -> u64 {
        self.core.total_sessions()
    }

    pub fn device_limit_events(&self) -> u64 {
        self.core.device_limit_events()
    }

    pub async fn listener_running(&self) -> bool {
        let inner = self.inner.lock().await;
        inner
            .as_ref()
            .is_some_and(|server| !server.handles.iter().any(|handle| handle.is_finished()))
    }

    pub async fn replace_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        for user in users {
            crate::panel::warn_unknown_panel_fields("panel user", &user.extra);
        }
        let _replace_guard = self.replace_lock.lock().await;
        // Fingerprint gate before cloning the previous set:
        // duplicate syncs (WS replay + poll) skip the clone, the
        // double traffic flush and the core rebuild. Billing is
        // unaffected — the periodic track flush still runs, and
        // shutdown flushes separately. A non-empty set with no
        // listener running is NOT gated: replacement is also the
        // recovery path that respawns it.
        let fingerprint = users_fingerprint(users);
        let already_applied = self
            .applied_users_fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(fingerprint.as_str());
        if already_applied && (users.is_empty() || self.listener_running().await) {
            return Ok(());
        }
        let previous_users = self.users.read().await.clone();
        let active = users
            .iter()
            .map(|user| user.id.to_string())
            .collect::<HashSet<_>>();
        // Users the panel no longer lists (quota exhausted / expired
        // / banned) plus retained users whose credential rotated.
        // If applying the new set fails for any reason, these are
        // revoked from the core directly: cutoff must not wait for
        // an unrelated malformed entry to be fixed at the panel.
        let removed_ids = previous_users
            .iter()
            .map(|user| user.id.to_string())
            .filter(|id| !active.contains(id))
            .collect::<Vec<_>>();

        if let Err(error) = self.flush_traffic().await {
            warn!(
                protocol = self.protocol.as_str(),
                %error,
                "traffic flush before user replacement failed; revoking removed users anyway"
            );
            self.revoke_cutoff_users(&previous_users, users, &removed_ids)
                .await;
            // Best-effort final-counter capture for the revoked
            // users; the original error still propagates so the
            // caller retries the full replacement on the next sync.
            let _ = self.flush_traffic().await;
            return Err(error);
        }
        // Candidate state is NOT committed before the apply:
        // accounting limits, the desired user set and traffic
        // baselines commit only on success below. Committing
        // first meant a failed apply left bookkeeping claiming
        // the new set, so the retry diffed against it, found
        // nothing to change, and the failure became permanent
        // (new users never served, removed limits already gone).
        let result = self.apply_replaced_users(&previous_users, users).await;
        if let Err(error) = &result {
            warn!(
                protocol = self.protocol.as_str(),
                error = %crate::panel::scrub_secrets_for_log(&format!("{error:#}")),
                "applying replaced user set failed; revoking removed/rotated users fail-closed"
            );
            self.revoke_cutoff_users(&previous_users, users, &removed_ids)
                .await;
        }
        // Second flush: captures the final counters of removed
        // users (retired states in the core), including any chunk a
        // relay recorded while the removal was being applied, so
        // traffic forwarded just before cutoff is still billed.
        if let Err(error) = self.flush_traffic().await {
            warn!(
                protocol = self.protocol.as_str(),
                %error,
                "traffic flush after user replacement failed"
            );
        }
        if result.is_ok() {
            self.accounting.replace_users(users);
            *self.users.write().await = users.to_vec();
            self.last_traffic
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|uid, _| active.contains(uid));
            *self
                .applied_users_fingerprint
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(fingerprint);
        }
        // On failure the previous set/accounting/baselines stay
        // committed, so the next sync re-derives the full diff
        // and retries; removed/rotated users were revoked
        // fail-closed above and their final counters flushed.
        result
    }

    async fn apply_replaced_users(
        &self,
        previous_users: &[PanelUser],
        users: &[PanelUser],
    ) -> anyhow::Result<()> {
        let remote = self.remote.read().await.clone();
        let Some(remote) = remote else {
            return Ok(());
        };
        let core_users = core_users(self.protocol, &remote, users)?;
        let mut inner = self.inner.lock().await;
        if users.is_empty() {
            self.stop_locked(&mut inner).await;
            self.core.replace_users(Vec::new())?;
            return Ok(());
        }
        if inner
            .as_ref()
            .is_some_and(|server| server.handles.iter().any(|handle| handle.is_finished()))
        {
            // The listener died after startup (verify_started only
            // watches the first 600ms). Same-user syncs are a
            // recovery path: respawn instead of only swapping core
            // users behind a dead listener.
            info!(
                protocol = self.protocol.as_str(),
                "listener is not running; respawning on user sync"
            );
            drop(inner);
            return self.restart_with_users(users).await;
        }
        if inner.is_some() {
            if protocol_requires_listener_user_reload(self.protocol)
                && credentials_changed_from(
                    self.protocol,
                    &remote,
                    previous_users,
                    users,
                    &core_users,
                )
            {
                info!(
                    protocol = self.protocol.as_str(),
                    "user credentials changed for protocol requiring listener restart; restarting runtime"
                );
                drop(inner);
                return self.restart_with_users(users).await;
            }
            self.core.replace_users(core_users)?;
            return Ok(());
        }
        drop(inner);
        self.restart_with_users(users).await
    }

    /// Prompt fail-closed cutoff ahead of a full user
    /// replacement: revoke users removed (or credential-rotated)
    /// between `previous_users` and `users` directly in the
    /// core, WITHOUT taking `replace_lock`. The runtime calls
    /// this before `replace_users` so quota cutoff does not
    /// queue behind a config apply holding that lock through
    /// geo download / ACME / route compile. The full replacement
    /// still runs afterwards and re-derives the same removed
    /// set; its flush captures the retired counters, so billing
    /// semantics are unchanged.
    pub async fn revoke_cutoff(&self, previous_users: &[PanelUser], users: &[PanelUser]) {
        let active = users
            .iter()
            .map(|user| user.id.to_string())
            .collect::<HashSet<_>>();
        let removed_ids = previous_users
            .iter()
            .map(|user| user.id.to_string())
            .filter(|id| !active.contains(id))
            .collect::<Vec<_>>();
        self.revoke_cutoff_users(previous_users, users, &removed_ids)
            .await;
    }

    /// Fail-closed cutoff: revoke removed users and retained users
    /// whose credential set changed, directly in the core, when the
    /// full replacement could not be applied. Their live sessions
    /// are terminated and new authentications rejected even though
    /// the listener may still hold a stale credential snapshot
    /// (every protocol authenticates through the core).
    async fn revoke_cutoff_users(
        &self,
        previous_users: &[PanelUser],
        users: &[PanelUser],
        removed_ids: &[String],
    ) {
        let mut revoke: Vec<String> = removed_ids.to_vec();
        if let Some(remote) = self.remote.read().await.clone()
            && let (Ok(old), Ok(new)) = (
                core_users(self.protocol, &remote, previous_users),
                core_users(self.protocol, &remote, users),
            )
        {
            let mut old_by_id: HashMap<&str, HashSet<&str>> = HashMap::new();
            for entry in &old {
                old_by_id
                    .entry(entry.id.as_str())
                    .or_default()
                    .insert(entry.credential.as_str());
            }
            let mut new_by_id: HashMap<&str, HashSet<&str>> = HashMap::new();
            for entry in &new {
                new_by_id
                    .entry(entry.id.as_str())
                    .or_default()
                    .insert(entry.credential.as_str());
            }
            for (id, old_credentials) in old_by_id {
                if let Some(new_credentials) = new_by_id.get(id)
                    && old_credentials != *new_credentials
                {
                    revoke.push(id.to_string());
                }
            }
        }
        if !revoke.is_empty() {
            let count = self.core.revoke_users(&revoke);
            if count > 0 {
                info!(
                    protocol = self.protocol.as_str(),
                    count, "revoked removed/rotated users fail-closed"
                );
            }
        }
    }

    pub async fn refresh_runtime_assets(&self) -> anyhow::Result<()> {
        // Serialize with replace_users/apply_remote_config: a
        // restart here must not resurrect a stale user set over
        // a concurrent replacement.
        let _replace_guard = self.replace_lock.lock().await;
        let remote = self.remote.read().await.clone();
        if let Some(remote) = remote
            && let Ok(tls) = EffectiveTlsConfig::from_remote(&remote)
            && let tls::TlsMaterialSource::Acme {
                cert_path,
                key_path,
                config,
            } = &tls.source
        {
            acme::ensure_certificate(config, cert_path, key_path)
                .await
                .context("refresh ACME certificate")?;
        }
        self.refresh_geo_data().await;
        let watched = self
            .watched_tls_files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if watched.is_empty() {
            return Ok(());
        }
        for (path, previous) in &watched {
            if file_fingerprint(path).await != *previous {
                info!(
                    protocol = self.protocol.as_str(),
                    path = %path.display(),
                    "certificate file changed on disk; reloading runtime"
                );
                return self.restart().await;
            }
        }
        Ok(())
    }

    /// Weekly geo refresh: checked at most hourly from the asset
    /// refresh tick; data files older than 7 days are re-downloaded
    /// inside `build_router`, and the router is hot-swapped (no
    /// listener restart) only when content actually changed. The
    /// fingerprint gate (`geo_refresh_due`) skips the rebuild
    /// entirely while every loaded file is unchanged and fresh.
    async fn refresh_geo_data(&self) {
        {
            let mut last = self
                .last_geo_check
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|at| at.elapsed() < Duration::from_secs(3600)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let Some(remote) = self.remote.read().await.clone() else {
            return;
        };
        // Skip the full recompile when every geo file the build
        // would load is unchanged, fresh, and loaded cleanly last
        // time: the rebuilt table would be identical and aborted.
        if !crate::routing::geo_refresh_due(&remote, &self.routing, &self.geo_dir).await {
            return;
        }
        match crate::routing::build_router(&remote, &self.routing, &self.geo_dir, false).await {
            Ok(built) => {
                if built.geo_changed {
                    info!(
                        protocol = self.protocol.as_str(),
                        "geo data changed; hot-swapping routing table"
                    );
                    self.install_router(built);
                } else {
                    built.abort();
                }
            }
            Err(error) => {
                warn!(
                    protocol = self.protocol.as_str(),
                    %error,
                    "geo refresh failed; keeping current routing table"
                );
                // Retry in ~5 minutes, not after the full hour:
                // the check timestamp was stamped before the
                // attempt, so a transient failure otherwise
                // delays fresh geo data by an hour.
                *self
                    .last_geo_check
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Instant::now().checked_sub(Duration::from_secs(55 * 60));
            }
        }
    }

    fn install_router(&self, mut built: crate::routing::BuiltRouter) {
        // audit18 L19: installed tree must survive BuiltRouter
        // drop; disarm the drop-abort.
        built.disarm();
        self.core.set_server_router(Some(built.router.clone()));
        let old = self
            .outbound_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(built.tasks.clone());
        // Drain the replaced router's task tree instead of
        // aborting it: established chain/dns connections finish
        // within a bounded grace (new flows already use the new
        // router), so a geo/config hot swap does not sever every
        // chained connection at once. `clear_router` (shutdown /
        // rollback failure) still aborts immediately.
        if let Some(old) = old {
            old.drain_all(crate::task_registry::ROUTER_DRAIN_GRACE);
            const MAX_DRAINING_TREES: usize = 2;
            let mut draining = self
                .draining_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            draining.push_back(old);
            while draining.len() > MAX_DRAINING_TREES {
                if let Some(oldest) = draining.pop_front() {
                    tracing::warn!("router drain cap reached; aborting oldest draining tree");
                    oldest.abort_all();
                }
            }
        }
    }

    fn clear_router(&self) {
        // Never fall back to unfiltered direct dialling: keep
        // the private/reserved block while no full router is
        // installed (shutdown / rollback window).
        self.core.set_server_router(Some(Arc::new(
            aerion::server_routing::private_block_router(),
        )));
        let old = std::mem::take(
            &mut *self
                .outbound_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        if let Some(old) = old {
            old.abort_all();
        }
        let draining: Vec<_> = self
            .draining_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for tree in draining {
            tree.abort_all();
        }
    }

    pub async fn flush_traffic(&self) -> anyhow::Result<()> {
        // Snapshot and baseline diff are one critical section.
        // Taking the snapshot before the baseline lock let two
        // concurrent flushes diff the same cumulative counters
        // against the same baseline and double-count.
        let _flush_guard = self.flush_lock.lock().await;
        let snapshots = self.core.take_traffic_snapshot().await;
        let mut last = self.last_traffic.lock().unwrap_or_else(|e| e.into_inner());
        account_traffic_snapshots(&snapshots, &mut last, |uid, upload, download| {
            self.accounting.record_traffic(uid, upload, download);
        })
    }

    pub async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        let mut alive: HashMap<i64, Vec<String>> = HashMap::new();
        for snapshot in self.core.snapshot().await {
            if snapshot.online_ip_list.is_empty() {
                continue;
            }
            // One unparseable user id must not drag down the
            // whole alive report (traffic accounting already
            // records parseable users first); skip and log it.
            let uid = match snapshot.user_id.parse::<i64>() {
                Ok(uid) => uid,
                Err(_) => {
                    tracing::warn!(
                        "skipping alive snapshot with unparseable user id {}",
                        snapshot.user_id
                    );
                    continue;
                }
            };
            let mut ips = snapshot
                .online_ip_list
                .into_iter()
                .map(|ip| ::aerion::core::normalize_device_ip_str(&ip))
                .collect::<Vec<_>>();
            ips.sort();
            ips.dedup();
            // Retired + current entries can share a uid; merge
            // rather than letting the later (possibly empty-
            // filtered) entry overwrite the other's IPs.
            let entry = alive.entry(uid).or_default();
            entry.extend(ips);
            entry.sort();
            entry.dedup();
        }
        Ok(alive)
    }

    pub async fn shutdown(&self) {
        if let Err(error) = self.flush_traffic().await {
            error!(protocol = self.protocol.as_str(), %error, "flush Aerion traffic before shutdown failed");
        }
        self.stop().await;
        self.core.cancel_all_sessions();
    }

    pub async fn ensure_running(&self) -> anyhow::Result<()> {
        let inner = self.inner.lock().await;
        if inner.is_none() && !self.users.read().await.is_empty() {
            anyhow::bail!("protocol listener is not running");
        }
        if let Some(server) = inner.as_ref() {
            ensure!(
                !server.handles.iter().any(|handle| handle.is_finished()),
                "protocol listener exited during configuration change"
            );
        }
        Ok(())
    }

    async fn restart(&self) -> anyhow::Result<()> {
        let users = self.users.read().await.clone();
        self.restart_with_users(&users).await
    }

    /// Restart with an explicit candidate user set (not yet
    /// committed to `self.users`): user replacement applies
    /// first and commits bookkeeping only on success.
    async fn restart_with_users(&self, users: &[PanelUser]) -> anyhow::Result<()> {
        let remote = self.remote.read().await.clone();
        let Some(remote) = remote else {
            return Ok(());
        };
        let mut inner = self.inner.lock().await;
        self.apply_locked(&mut inner, remote, users.to_vec()).await
    }

    async fn restart_with(&self, remote: NodeConfigResponse) -> anyhow::Result<()> {
        let users = self.users.read().await.clone();
        let mut inner = self.inner.lock().await;
        self.apply_locked(&mut inner, remote, users).await
    }

    /// Apply (remote, users) as the serving listener. Everything
    /// fallible that can be checked before disturbing the old
    /// listener is checked first (config compile, routing,
    /// core users, bind probe on a changed address). If the new
    /// listener still fails to start, the previously applied
    /// config is respawned and the original error returned: a
    /// failed apply is reported as failure with the old listener
    /// serving, never as success with nothing bound.
    async fn apply_locked(
        &self,
        inner: &mut Option<RunningServer>,
        remote: NodeConfigResponse,
        users: Vec<PanelUser>,
    ) -> anyhow::Result<()> {
        if users.is_empty() {
            self.stop_locked(inner).await;
            self.watched_tls_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.core.replace_users(Vec::new())?;
            *self
                .applied_config_fingerprint
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(config_fingerprint(&remote));
            *self.remote.write().await = Some(remote);
            *self.applied.write().await = None;
            return Ok(());
        }

        let config =
            build_server_config(self.protocol, &remote, &users, !self.routing.block_private)
                .await?;
        // Compile routing before touching the running listener: a
        // bad panel route fails apply with the old config serving.
        let built_router =
            crate::routing::build_router(&remote, &self.routing, &self.geo_dir, false)
                .await
                .context("compile panel routing")?;
        let watched = collect_watched_tls_files(&config).await;
        let core_users = match core_users(self.protocol, &remote, &users) {
            Ok(users) => users,
            Err(error) => {
                built_router.abort();
                return Err(error);
            }
        };
        // Bind probe for listen targets the running listener
        // does not already hold: an occupied new port fails
        // here, before the old listener is stopped. Flux has
        // many targets, so probe the set difference; other
        // protocols probe when the listen address changes.
        let applied = self.applied.read().await.clone();
        // Probe on first start too (applied = None probes every
        // target): an occupied port then fails before router /
        // core users are swapped, not in verify_started after.
        if let Err(error) = probe_bind(
            self.protocol,
            &remote,
            applied.as_ref().map(|(applied_remote, _)| applied_remote),
        )
        .await
        {
            built_router.abort();
            return Err(error.context("new listen address is not bindable; keeping old listener"));
        }

        // Install router + core users BEFORE spawning the new
        // listener: replace_users failing after spawn orphaned
        // the listener (port held, rollback bind fails, node
        // down until restart), and spawning first opened an
        // auth window of new listener + old credentials. The
        // old listener is stopped first so no connection can
        // authenticate against the half-swapped state; on
        // failure rollback re-installs the old users/router.
        self.stop_listeners_locked(inner, self.protocol == ProtocolKind::Flux)
            .await;
        self.install_router(built_router);
        let spawn_result = self.core.replace_users(core_users).and_then(|()| {
            spawn_running_server(
                self.protocol,
                config,
                self.core.clone(),
                self.flux_state.clone(),
            )
        });
        let mut server = match spawn_result {
            Ok(server) => server,
            Err(error) => {
                self.rollback_locked(inner, applied).await;
                return Err(error);
            }
        };
        if let Err(error) = verify_started(&mut server).await {
            // New listener died during startup (bind race, TLS
            // load, ...): tear it down and restore the old one.
            let mut failed = Some(server);
            self.stop_listeners_locked(&mut failed, false).await;
            self.rollback_locked(inner, applied).await;
            return Err(error.context("new listener failed to start; old listener restored"));
        }
        *inner = Some(server);
        *self
            .watched_tls_files
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = watched;
        *self
            .applied_config_fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(config_fingerprint(&remote));
        *self.remote.write().await = Some(remote.clone());
        *self.applied.write().await = Some((remote, users));
        info!(
            protocol = self.protocol.as_str(),
            "Aerion protocol runtime task started"
        );
        Ok(())
    }

    /// Respawn the previously applied listener after a failed
    /// apply. Best-effort: if rollback itself fails, nothing is
    /// serving and `applied` is cleared so state stays truthful.
    async fn rollback_locked(
        &self,
        inner: &mut Option<RunningServer>,
        applied: Option<(NodeConfigResponse, Vec<PanelUser>)>,
    ) {
        let Some((remote, users)) = applied else {
            self.clear_router();
            let _ = self.core.replace_users(Vec::new());
            return;
        };
        let rebuilt = async {
            let config =
                build_server_config(self.protocol, &remote, &users, !self.routing.block_private)
                    .await?;
            let built_router =
                crate::routing::build_router(&remote, &self.routing, &self.geo_dir, false)
                    .await
                    .context("compile panel routing for rollback")?;
            let watched = collect_watched_tls_files(&config).await;
            let core_users = match core_users(self.protocol, &remote, &users) {
                Ok(users) => users,
                Err(error) => {
                    built_router.abort();
                    return Err(error);
                }
            };
            self.install_router(built_router);
            self.core.replace_users(core_users)?;
            let mut server = spawn_running_server(
                self.protocol,
                config,
                self.core.clone(),
                self.flux_state.clone(),
            )?;
            verify_started(&mut server).await?;
            Ok::<_, anyhow::Error>((server, watched))
        }
        .await;
        match rebuilt {
            Ok((server, watched)) => {
                *inner = Some(server);
                *self
                    .watched_tls_files
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = watched;
                // Serving users are the applied ones again; reset
                // desired-state bookkeeping so the next sync
                // retries the failed change instead of diffing
                // against users that never took effect.
                *self
                    .applied_users_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(users_fingerprint(&users));
                *self.users.write().await = users;
                *self
                    .applied_config_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(config_fingerprint(&remote));
                error!(
                    protocol = self.protocol.as_str(),
                    "config apply failed; previous listener restored"
                );
            }
            Err(error) => {
                error!(
                    protocol = self.protocol.as_str(),
                    %error,
                    "config apply failed and rollback also failed; node is down until next sync"
                );
                *self.applied.write().await = None;
                *self
                    .applied_config_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                *self
                    .applied_users_fingerprint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                self.clear_router();
            }
        }
    }

    async fn stop(&self) {
        let mut inner = self.inner.lock().await;
        self.stop_locked(&mut inner).await;
    }

    async fn stop_locked(&self, inner: &mut Option<RunningServer>) {
        self.stop_listeners_locked(inner, false).await;
        *self
            .applied_config_fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_router();
    }

    async fn stop_listeners_locked(
        &self,
        inner: &mut Option<RunningServer>,
        preserve_sessions: bool,
    ) {
        let old = inner.take();
        if let Some(mut old) = old {
            if let Some(stop) = &old.stop {
                stop.stop();
            }
            if !preserve_sessions {
                self.core.cancel_all_sessions();
            }
            // Join handles in parallel: serial 2s timeouts made
            // stop take 2s per listener.
            let has_stop = old.stop.is_some();
            let mut joins = tokio::task::JoinSet::new();
            for mut handle in std::mem::take(&mut old.handles) {
                joins.spawn(async move {
                    if has_stop
                        && let Ok(res) =
                            tokio::time::timeout(Duration::from_secs(2), &mut handle).await
                    {
                        return Some(res);
                    }
                    handle.abort();
                    Some(handle.await)
                });
            }
            while let Some(joined) = joins.join_next().await {
                match joined {
                    Ok(Some(Ok(Err(error)))) => {
                        error!(protocol = self.protocol.as_str(), %error, "Aerion server exited with error");
                    }
                    Ok(Some(Err(error))) if !error.is_cancelled() => {
                        error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                    }
                    Err(error) if !error.is_cancelled() => {
                        error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                    }
                    _ => {}
                }
            }
        }
    }
}

/// SHA-256 over the structured JSON serialization of the whole
/// `NodeConfigResponse`, streamed into the hasher so no full-size
/// string is allocated and secret fields (REALITY private key,
/// inline cert key material) enter the hash but never a log line.
///
/// This must NOT go back to hashing `Debug`: the Debug impl is
/// hand-written to redact secrets and only prints protocol /
/// server_port / server_name, so a Debug-based fingerprint made
/// every other panel change (transport, REALITY keys, cert,
/// routes, listen_ip, cipher, ...) look "already applied" and the
/// listener kept serving the old config forever. The Serialize
/// derive covers every field, including fields added later.
/// Ordering nondeterminism inside `Value` maps can only cause a
/// false "changed" (one extra restart), never a false "same".
fn config_fingerprint(remote: &NodeConfigResponse) -> String {
    use sha2::{Digest, Sha256};
    struct HasherWriter(Sha256);
    impl std::io::Write for HasherWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HasherWriter(Sha256::new());
    // Serializing this struct tree into a hasher cannot fail
    // (plain data, infallible writer). If it ever did, return a
    // never-repeating fingerprint so the config is re-applied
    // instead of being gated away as "same".
    if serde_json::to_writer(&mut writer, remote).is_err() {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        return format!("unserializable-{nonce}");
    }
    format!("{:x}", writer.0.finalize())
}

/// SHA-256 over every user field that can affect the core or
/// accounting, hashed field-by-field without cloning the set.
/// Order-sensitive on purpose: a reordered list is treated as
/// changed (full replacement), the safe direction. The
/// near-quota hints (`near_quota`, `remaining_*`, `quota_bytes`)
/// are deliberately excluded: they change on every poll as
/// traffic accrues, affect neither credentials nor limits, and
/// reach the runtime through `note_near_quota` — including
/// them defeated the duplicate-sync gate and forced a double
/// flush + full core replace per poll.
fn users_fingerprint(users: &[PanelUser]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update((users.len() as u64).to_le_bytes());
    for user in users {
        hasher.update(user.id.to_le_bytes());
        for text in [&user.uuid, &user.password, &user.email] {
            hasher.update((text.len() as u64).to_le_bytes());
            hasher.update(text.as_bytes());
        }
        for number in [
            user.alter_id,
            user.speed_limit,
            user.device_limit,
            user.connection_limit,
        ] {
            hasher.update(number.to_le_bytes());
        }
        // Unknown fields feed the fingerprint (audit14 M-G):
        // a new panel limit field must trigger re-apply.
        // serde_json::Map without preserve_order is key-sorted,
        // so serialization is deterministic.
        if !user.extra.is_empty() {
            hasher.update(serde_json::to_vec(&user.extra).unwrap_or_default());
        }
    }
    format!("{:x}", hasher.finalize())
}

/// Per-uid billing baseline for `account_traffic_snapshots`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TrafficBaseline {
    /// Generation of the live state `counters` belong to;
    /// 0 = no live baseline (never seen, or settled as retired).
    generation: u64,
    counters: [u64; 2],
    /// Last retired generation already settled, so accounting
    /// the same drained snapshot twice cannot re-bill its
    /// retired final counters after the baseline was cleared.
    settled_retired_generation: u64,
}

/// Account one drained traffic snapshot against the baselines.
///
/// Every user id is parsed BEFORE any accounting happens. The
/// snapshot is drained from the core (`take_traffic_snapshot`),
/// so a parse failure part-way through the old loop aborted the
/// flush and permanently lost every entry after the bad one —
/// including retired users' final counters, which never appear
/// again. Now unparseable ids are collected and reported after
/// every parseable entry has been accounted in snapshot order
/// (order matters: a retired final followed by the same user's
/// fresh state must diff sequentially). Baselines advance only
/// for accounted entries, so a caller retrying the flush after
/// the error re-diffs against the new baselines and cannot
/// double-count; the unparseable entry's bytes are the only
/// loss, and they are named in the returned error.
///
/// Retired/re-added disambiguation is explicit, never guessed
/// from counter movement: a retired entry settles against the
/// baseline of its own generation and then clears it, and an
/// entry whose generation differs from the baseline's is a
/// fresh state whose whole cumulative value is new traffic.
/// (The old magnitude guess undercounted whenever a re-added
/// user's fresh total already exceeded the retired final:
/// retired 100 + fresh 1500 billed only 1400.)
fn account_traffic_snapshots(
    snapshots: &[::aerion::core::TrafficSnapshot],
    last: &mut HashMap<String, TrafficBaseline>,
    mut record: impl FnMut(i64, u64, u64),
) -> anyhow::Result<()> {
    // Parse/validate all ids up front, before touching
    // baselines or accounting.
    let parsed: Vec<Result<i64, String>> = snapshots
        .iter()
        .map(|snapshot| {
            snapshot
                .user_id
                .parse::<i64>()
                .map_err(|_| snapshot.user_id.clone())
        })
        .collect();
    // Borrowed active set: cloning every user id string per
    // flush (10s track tick) was pure allocation churn. A
    // retired-only uid stays in the map for one extra cycle so
    // its settled-generation marker survives a duplicate
    // accounting of the same snapshot; it is pruned by the
    // first snapshot that no longer mentions the uid.
    let active = snapshots
        .iter()
        .map(|snapshot| snapshot.user_id.as_str())
        .collect::<HashSet<_>>();
    let mut errors: Vec<String> = Vec::new();
    for (snapshot, uid) in snapshots.iter().zip(parsed) {
        let uid = match uid {
            Ok(uid) => uid,
            Err(user_id) => {
                // The retired bytes are lost either way; clear a
                // matching baseline so a later fresh state is
                // billed in full instead of diffed against a
                // final total that never landed.
                if snapshot.retired
                    && let Some(baseline) = last.get_mut(&snapshot.user_id)
                    && baseline.generation == snapshot.generation
                {
                    baseline.generation = 0;
                    baseline.counters = [0, 0];
                }
                errors.push(format!(
                    "parse Aerion user id {user_id} ({} upload / {} download bytes unaccounted)",
                    snapshot.upload_bytes, snapshot.download_bytes
                ));
                continue;
            }
        };
        let baseline = match last.get_mut(&snapshot.user_id) {
            Some(baseline) => baseline,
            None => last.entry(snapshot.user_id.clone()).or_default(),
        };
        if snapshot.retired
            && snapshot.generation != 0
            && baseline.settled_retired_generation == snapshot.generation
        {
            // Same drained snapshot accounted twice: this
            // retired final already landed. Record zero and
            // leave any fresh baseline untouched.
            record(uid, 0, 0);
            continue;
        }
        let (upload, download) = if baseline.generation == snapshot.generation {
            (
                counter_delta(snapshot.upload_bytes, baseline.counters[0]),
                counter_delta(snapshot.download_bytes, baseline.counters[1]),
            )
        } else {
            // Fresh state (remove + re-add, possibly with the
            // retired final in this same snapshot): the whole
            // cumulative value is new traffic, however it
            // compares to the retired final.
            (snapshot.upload_bytes, snapshot.download_bytes)
        };
        if snapshot.retired {
            // Settled: clear the live baseline so the next
            // state for this uid starts from zero, and remember
            // the generation against duplicate accounting.
            baseline.generation = 0;
            baseline.counters = [0, 0];
            baseline.settled_retired_generation = snapshot.generation;
        } else {
            baseline.generation = snapshot.generation;
            baseline.counters = [snapshot.upload_bytes, snapshot.download_bytes];
        }
        record(uid, upload, download);
    }
    last.retain(|uid, _| active.contains(uid.as_str()));
    if errors.is_empty() {
        Ok(())
    } else {
        bail!(
            "traffic flush accounted all parseable users but {} user id(s) failed: {}",
            errors.len(),
            errors.join("; ")
        )
    }
}

/// Delta between cumulative counters of one state. A decrease
/// within one generation is a write-failure refund (cross-state
/// resets are handled by generation in
/// `account_traffic_snapshots`): billing the whole current
/// value again would double-count, so it contributes zero and
/// the baseline re-anchors at the lower value.
fn counter_delta(current: u64, previous: u64) -> u64 {
    current.saturating_sub(previous)
}

/// Try binding the candidate listen targets that the currently
/// applied config does not already hold, without disturbing the
/// running listener. Every transport the new config will bind
/// is probed (SS tcp+udp, Mieru tcp-or-udp, Socks tcp+udp, all
/// Flux channel ports): probing only one left an occupied UDP
/// port to fail after the old listener was already stopped
/// (rollback covered it, but the node flapped).
async fn probe_bind(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    applied: Option<&NodeConfigResponse>,
) -> anyhow::Result<()> {
    let targets = probe_targets(protocol, remote)?;
    let held = match applied {
        Some(applied) => probe_targets(protocol, applied).unwrap_or_default(),
        None => Vec::new(),
    };
    for (ip, port, udp) in targets {
        if held.contains(&(ip, port, udp)) {
            continue;
        }
        let addr = SocketAddr::new(ip, port);
        if udp {
            tokio::net::UdpSocket::bind(addr)
                .await
                .with_context(|| format!("bind udp {addr}"))?;
        } else {
            tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind tcp {addr}"))?;
        }
    }
    Ok(())
}

/// (ip, port, is_udp) set a config will bind.
fn probe_targets(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
) -> anyhow::Result<Vec<(IpAddr, u16, bool)>> {
    if protocol == ProtocolKind::Flux {
        return flux::probe_targets(remote);
    }
    let ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| format!("parse listen ip {}", effective_listen_ip(remote)))?;
    let (tcp, udp) = match protocol {
        ProtocolKind::Hysteria | ProtocolKind::Tuic => (false, true),
        ProtocolKind::Shadowsocks => {
            // Mirror shadowsocks::parse_networks: empty = both.
            let network = remote.network.trim();
            if network.is_empty() {
                (true, true)
            } else {
                let mut tcp = false;
                let mut udp = false;
                for item in network.split(|ch: char| {
                    matches!(ch, ',' | '/' | '|' | ';') || ch.is_ascii_whitespace()
                }) {
                    if item.eq_ignore_ascii_case("tcp") {
                        tcp = true;
                    } else if item.eq_ignore_ascii_case("udp") {
                        udp = true;
                    }
                }
                (tcp, udp)
            }
        }
        ProtocolKind::Mieru => match mieru_underlay(remote)? {
            ::aerion::MieruTransport::Udp => (false, true),
            _ => (true, false),
        },
        ProtocolKind::Socks => proxy_inbound_networks(remote, "socks").unwrap_or((true, true)),
        // Naive binds TCP (h2) and, with QUIC enabled, UDP (h3)
        // on the same port: probe both or a taken UDP port only
        // fails after the old listener stopped.
        ProtocolKind::Naive => (true, naive_quic_enabled(remote).unwrap_or(true)),
        _ => (true, false),
    };
    let mut targets = Vec::new();
    if tcp {
        targets.push((ip, remote.server_port, false));
    }
    if udp {
        targets.push((ip, remote.server_port, true));
    }
    Ok(targets)
}

/// A freshly spawned listener that is going to fail (bind race,
/// TLS material, bad option) does so immediately; poll briefly
/// and surface its error instead of reporting success.
async fn verify_started(server: &mut RunningServer) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    loop {
        if let Some(index) = server.handles.iter().position(|h| h.is_finished()) {
            let handle = server.handles.swap_remove(index);
            return match handle.await {
                Ok(Ok(())) => Err(anyhow::anyhow!("listener exited during startup")),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(anyhow::Error::new(error).context("listener task failed")),
            };
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn build_server_config(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    match protocol {
        ProtocolKind::Anytls => build_anytls_config(remote, users, allow_private).await,
        ProtocolKind::Flux => flux::build_config(remote, users, allow_private).await,
        ProtocolKind::Hysteria => build_hysteria_config(remote, users, allow_private).await,
        ProtocolKind::Mieru => build_mieru_config(remote, users, allow_private),
        ProtocolKind::Sudoku => {
            let mut settings = remote
                .sudoku
                .clone()
                .context("Sudoku node is missing sudoku settings")?;
            // audit19 L13: unknown panel settings keys were
            // silently dropped (Flux panel settings already
            // deny unknown fields). SudokuOptions itself is
            // flattened in the mihomo shape, where
            // deny_unknown_fields cannot go, so check here.
            if let Some(object) = settings.as_object() {
                for (key, value) in object {
                    // audit21 L06: placeholder-valued unknown
                    // keys are absent, like ensure_no_extra_fields.
                    if !crate::routing::value_has_data_pub(value) {
                        continue;
                    }
                    ensure!(
                        matches!(
                            key.as_str(),
                            "aead"
                                | "aead-method"
                                | "table_type"
                                | "table-type"
                                | "ascii"
                                | "padding_min"
                                | "padding-min"
                                | "padding_max"
                                | "padding-max"
                                | "enable_pure_downlink"
                                | "enable-pure-downlink"
                                | "custom_table"
                                | "custom-table"
                                | "custom_tables"
                                | "custom-tables"
                                | "multiplex"
                                | "http-mask-multiplex"
                                | "http_mask"
                                | "http-mask"
                                | "http_mask_mode"
                                | "http-mask-mode"
                                | "http_mask_tls"
                                | "http-mask-tls"
                                | "http_mask_host"
                                | "http-mask-host"
                                | "path_root"
                                | "path-root"
                        ),
                        "Sudoku settings field {:?} (len {}) is not supported",
                        key.chars().take(64).collect::<String>(),
                        key.len()
                    );
                }
            }
            // audit22 L06: alias double-write (padding_min +
            // padding-min) coalesces like the mihomo surface.
            if let Some(object) = settings.as_object_mut() {
                crate::routing::coalesce_json_aliases(
                    object,
                    &[
                        ("aead", &["aead", "aead-method"]),
                        ("table_type", &["table_type", "table-type", "ascii"]),
                        ("padding_min", &["padding_min", "padding-min"]),
                        ("padding_max", &["padding_max", "padding-max"]),
                        (
                            "enable_pure_downlink",
                            &["enable_pure_downlink", "enable-pure-downlink"],
                        ),
                        ("custom_table", &["custom_table", "custom-table"]),
                        ("custom_tables", &["custom_tables", "custom-tables"]),
                        ("multiplex", &["multiplex", "http-mask-multiplex"]),
                        ("http_mask", &["http_mask", "http-mask"]),
                        ("http_mask_mode", &["http_mask_mode", "http-mask-mode"]),
                        ("http_mask_tls", &["http_mask_tls", "http-mask-tls"]),
                        ("http_mask_host", &["http_mask_host", "http-mask-host"]),
                        ("path_root", &["path_root", "path-root"]),
                    ],
                )?;
            }
            let options = serde_json::from_value::<::aerion::SudokuOptions>(settings)?;
            options.validate()?;
            let (key, users) = split_primary(credentials_for_server(protocol, users)?)?;
            Ok(BuiltServerConfig::Sudoku(::aerion::SudokuServerConfig {
                allow_private_destinations: allow_private,
                listen: effective_listen_ip(remote)
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, remote.server_port))?,
                key,
                users,
                options,
            }))
        }
        ProtocolKind::Naive => build_naive_config(remote, users, allow_private).await,
        ProtocolKind::Shadowsocks => shadowsocks::build_config(remote, users, allow_private),
        ProtocolKind::Socks => build_socks_config(remote, users, allow_private),
        ProtocolKind::Http => build_http_config(remote, users, allow_private).await,
        ProtocolKind::Trojan => build_trojan_config(remote, users, allow_private).await,
        ProtocolKind::Tuic => build_tuic_config(remote, users, allow_private).await,
        ProtocolKind::Vless => build_vless_config(remote, users, allow_private).await,
        ProtocolKind::Vmess => build_vmess_config(remote, users, allow_private).await,
    }
}

async fn build_anytls_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    require_tcp_network(remote, "AnyTLS")?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "REALITY settings are not valid for AnyTLS nodes"
    );
    ignore_unsupported_field("anytls", "alpn", !tls.alpn.is_empty());
    let multiplex = parse_anytls_multiplex(remote)?;
    let identity = aerion_tls_identity(&tls, "AnyTLS").await?;
    Ok(BuiltServerConfig::Anytls(::aerion::ServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Anytls, users)?,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        padding_scheme: if remote.padding_scheme.is_empty() {
            ::aerion::padding::PaddingScheme::default_lines()
        } else {
            remote.padding_scheme.clone()
        },
        heartbeat_interval_secs: heartbeat_interval_secs(remote)?,
        ech: aerion_ech_keys(&tls, false)?,
        multiplex,
    }))
}

/// Panel protocol `hysteria`: `version` selects the wire protocol
/// (1 = Hysteria v1, 2/absent = Hysteria2). The `hysteria2`/`hy2`
/// and `hysteria1`/`hy1` protocol spellings pin the version; a
/// contradicting `version` field is a config error, never a silent
/// downgrade to the other protocol.
fn hysteria_version(remote: &NodeConfigResponse) -> anyhow::Result<u64> {
    let normalized: String = remote
        .protocol
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let pinned = match normalized.as_str() {
        "hysteria2" | "hy2" => Some(2),
        "hysteria1" | "hy1" => Some(1),
        _ => None,
    };
    let version = match &remote.version {
        Some(value) => Some(value_to_u64(value).context("parse hysteria version")?),
        None => None,
    };
    if let (Some(pinned), Some(version)) = (pinned, version) {
        ensure!(
            pinned == version,
            "protocol {} pins hysteria version {pinned} but node config version is {version}",
            remote.protocol.trim()
        );
    }
    let version = version.or(pinned).unwrap_or(2);
    ensure!(
        matches!(version, 1 | 2),
        "hysteria version {version} is not supported (expected 1 or 2)"
    );
    Ok(version)
}

async fn build_hysteria_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    match hysteria_version(remote)? {
        1 => build_hysteria1_config(remote, users, allow_private).await,
        _ => build_hysteria2_config(remote, users, allow_private).await,
    }
}

async fn build_hysteria1_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_hysteria1_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "Hysteria v1 does not support REALITY TLS mode"
    );
    let identity = aerion_tls_identity(&tls, "Hysteria").await?;
    Ok(BuiltServerConfig::Hysteria(
        ::aerion::HysteriaServerConfig {
            allow_private_destinations: allow_private,
            listen: listen_addr(remote)?,
            password: String::new(),
            users: credentials_for_server(ProtocolKind::Hysteria, users)?,
            cert_path: identity.cert_path,
            key_path: identity.key_path,
            certificates: identity.certificates,
            key: identity.key,
            obfs_password: hysteria1_obfs_password(remote)?,
            upload_bandwidth: remote.up_mbps.as_ref().map(value_to_u64).transpose()?,
            download_bandwidth: remote.down_mbps.as_ref().map(value_to_u64).transpose()?,
            udp: !is_disabled(&remote.udp_relay_mode),
            auth_timeout: hysteria_auth_timeout(remote)?,
        },
    ))
}

async fn build_hysteria2_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_hysteria2_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "HY2 does not support REALITY TLS mode"
    );
    let ech = aerion_ech_keys(&tls, false)?;
    let identity = aerion_tls_identity(&tls, "Hysteria2").await?;
    let (obfs, obfs_password) = hysteria2_obfs(remote)?;
    let masquerade = match &remote.masquerade {
        Some(value) => {
            ::aerion::parse_masquerade_value(value).context("parse Hysteria2 masquerade")?
        }
        None => None,
    };
    Ok(BuiltServerConfig::Hysteria2(
        ::aerion::Hysteria2ServerConfig {
            allow_private_destinations: allow_private,
            listen: listen_addr(remote)?,
            password: String::new(),
            users: credentials_for_server(ProtocolKind::Hysteria, users)?,
            cert_path: identity.cert_path,
            key_path: identity.key_path,
            certificates: identity.certificates,
            key: identity.key,
            obfs,
            obfs_password,
            upload_bandwidth: remote.up_mbps.as_ref().map(value_to_u64).transpose()?,
            udp: hysteria2_udp_enabled(&remote.udp_relay_mode),
            cc_rx: hysteria2_cc_rx(remote.up_mbps.as_ref(), remote.ignore_client_bandwidth)?,
            congestion_control: remote.congestion_control.clone(),
            auth_timeout: hysteria_auth_timeout(remote)?,
            masquerade,
            alpn_protocols: tls.alpn.clone(),
            ech,
        },
    ))
}

fn hysteria_auth_timeout(remote: &NodeConfigResponse) -> anyhow::Result<Duration> {
    let auth_timeout = remote.auth_timeout.trim();
    let auth_timeout = if auth_timeout.is_empty() {
        ::aerion::config::default_hy2_auth_timeout_secs()
    } else {
        auth_timeout
            .strip_suffix('s')
            .unwrap_or(auth_timeout)
            .parse::<u64>()
            .context("parse hysteria auth timeout seconds")?
    };
    ensure!(
        (1..=3600).contains(&auth_timeout),
        "hysteria auth timeout must be between 1 and 3600 seconds"
    );
    Ok(Duration::from_secs(auth_timeout))
}

/// Hysteria v1 obfs is the xplus password itself: the panel sends
/// it as the `obfs` string (protocol_settings `obfs.password`
/// flattened by the panel) or null. Object shapes carrying a
/// `password` field and the separate `obfs_password` field are
/// accepted too; conflicting values fail loudly. The password is
/// never included in errors.
fn hysteria1_obfs_password(remote: &NodeConfigResponse) -> anyhow::Result<Option<String>> {
    let mut password: Option<String> = None;
    let mut consider = |candidate: &str| -> anyhow::Result<()> {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            return Ok(());
        }
        if let Some(existing) = &password {
            ensure!(
                existing == candidate,
                "Hysteria v1 obfs password is set inconsistently (obfs vs obfs_password)"
            );
        } else {
            password = Some(candidate.to_string());
        }
        Ok(())
    };
    match &remote.obfs {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::String(text)) => {
            // Standalone configs may spell obfs="xplus" (the type)
            // with the password in obfs_password, Hy2-style; a bare
            // "xplus" with no separate password is the password
            // itself (xbnode sing-box v1 shape).
            let is_type_marker = text.trim().eq_ignore_ascii_case("xplus")
                && !remote.obfs_password.is_empty()
                && !remote.obfs_password.eq_ignore_ascii_case("xplus");
            if !is_type_marker {
                consider(text)?;
            }
        }
        Some(Value::Object(object)) => {
            if let Some(kind) = object.get("type").and_then(Value::as_str) {
                ensure!(
                    kind.trim().is_empty() || kind.trim().eq_ignore_ascii_case("xplus"),
                    "Hysteria v1 obfs type must be xplus"
                );
            }
            let open = object
                .get("open")
                .or_else(|| object.get("enabled"))
                .map(crate::panel::json_value_is_enabled)
                .unwrap_or(true);
            if open {
                match object.get("password") {
                    Some(Value::String(text)) => consider(text)?,
                    Some(Value::Null) | None => {}
                    Some(_) => bail!("Hysteria v1 obfs.password must be a string"),
                }
            }
        }
        Some(_) => bail!("Hysteria v1 obfs must be a password string or object"),
    }
    consider(&remote.obfs_password)?;
    if remote.is_obfs {
        ensure!(
            password.is_some(),
            "Hysteria v1 is_obfs requires an obfs password"
        );
    }
    Ok(password)
}

fn build_mieru_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    ignore_mieru_unused_fields(remote);
    let users = users
        .iter()
        .map(|user| {
            let identity = mieru_identity(user).ok_or_else(|| {
                anyhow::anyhow!("Mieru user {} is missing password/uuid", user.id)
            })?;
            Ok(::aerion::MieruUser::password(identity, identity))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(BuiltServerConfig::Mieru(::aerion::MieruServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        username: String::new(),
        password: String::new(),
        users,
        mtu: 0,
        user_hint_mandatory: false,
        transport: mieru_underlay(remote)?,
        traffic_pattern: mieru_traffic_pattern(remote)?,
    }))
}

async fn build_naive_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_naive_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "REALITY settings are not valid for Naive nodes"
    );
    let identity = aerion_tls_identity(&tls, "Naive").await?;
    let (primary, extra) = split_primary(credentials_for_server(ProtocolKind::Naive, users)?)?;
    let (username, password) = primary
        .split_once(':')
        .with_context(|| "Naive primary credential must be username:password".to_string())?;
    Ok(BuiltServerConfig::Naive(::aerion::NaiveServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        username: username.to_string(),
        password: password.to_string(),
        users: extra,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        udp_over_tcp: !is_disabled(&remote.udp_relay_mode),
        tcp: true,
        quic: naive_quic_enabled(remote)?,
        quic_congestion_control: if remote.congestion_control.trim().is_empty() {
            ::aerion::naive::default_naive_quic_congestion_control()
        } else {
            remote.congestion_control.clone()
        },
    }))
}

async fn build_trojan_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_trojan_remote(remote)?;
    let transport = vless_transport(remote)?;
    let tls = tls_config(remote)?;
    // tls_mode=2 is REALITY: no certificate identity, unauthenticated
    // ClientHellos fall back to the REALITY dest. ECH cannot combine
    // with REALITY (aerion_ech_keys rejects that combination).
    let (identity, reality) = if tls.reality.is_some() {
        (
            AerionTlsIdentity {
                cert_path: PathBuf::new(),
                key_path: PathBuf::new(),
                certificates: Vec::new(),
                key: None,
            },
            Some(reality_config(&tls, &transport)?),
        )
    } else {
        (aerion_tls_identity(&tls, "Trojan").await?, None)
    };
    let has_reality = reality.is_some();
    Ok(BuiltServerConfig::Trojan(::aerion::TrojanServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Trojan, users)?,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        transport,
        ech: aerion_ech_keys(&tls, has_reality)?,
        reality,
        fallback: ::aerion::TrojanServerConfig::default_fallback(),
        multiplex: parse_multiplex(remote)?,
    }))
}

/// SOCKS5 proxy inbound (panel `socks`): username == password ==
/// user UUID, TCP CONNECT + UDP ASSOCIATE like xbnode's sing-box /
/// xray inbounds. There is no TLS variant in Aerion (or xbnode), so
/// a TLS/Reality socks node fails loudly instead of running plain
/// while subscription clients wrap TLS.
fn build_socks_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    ensure!(
        remote.tls_mode() == 0,
        "SOCKS nodes do not support TLS/Reality (tls mode {}); refusing to run plain",
        remote.tls_mode()
    );
    ignore_unsupported_field(
        "socks",
        "realitySettings",
        remote.reality_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        "socks",
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    let (tcp, udp) = proxy_inbound_networks(remote, "socks")?;
    let udp = udp && !is_disabled(&remote.udp_relay_mode);
    ensure!(
        tcp || udp,
        "SOCKS node enables neither TCP CONNECT nor UDP ASSOCIATE"
    );
    Ok(BuiltServerConfig::Socks(::aerion::SocksServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Socks, users)?,
        user_pairs: Vec::new(),
        tcp,
        udp,
        allow_no_auth: false,
    }))
}

/// HTTP proxy inbound (panel `http`): username == password == user
/// UUID; tls_mode=1 is the HTTPS proxy variant (xbnode applies TLS
/// to http inbounds), Reality is not a thing for HTTP proxies.
async fn build_http_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    ensure!(
        matches!(remote.tls_mode(), 0 | 1),
        "HTTP proxy nodes support tls mode 0/1, not {} (Reality)",
        remote.tls_mode()
    );
    ignore_unsupported_field(
        "http",
        "realitySettings",
        remote.reality_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        "http",
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    let (tcp, _) = proxy_inbound_networks(remote, "http")?;
    ensure!(tcp, "HTTP proxy nodes require TCP");
    let (tls, identity) = if remote.tls_mode() == 1 {
        let tls = tls_config(remote)?;
        ensure!(
            tls.reality.is_none(),
            "HTTP proxy nodes do not support REALITY TLS mode"
        );
        let identity = aerion_tls_identity(&tls, "HTTP").await?;
        (true, identity)
    } else {
        (
            false,
            AerionTlsIdentity {
                cert_path: PathBuf::new(),
                key_path: PathBuf::new(),
                certificates: Vec::new(),
                key: None,
            },
        )
    };
    Ok(BuiltServerConfig::Http(::aerion::HttpServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        password: String::new(),
        users: credentials_for_server(ProtocolKind::Http, users)?,
        user_pairs: Vec::new(),
        allow_no_auth: false,
        tls,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
    }))
}

/// Panel `network` for proxy inbounds: empty means TCP+UDP (the
/// xbnode inbound shape); explicit `tcp`/`udp` lists narrow it.
/// Anything else (ws/grpc/...) is a config error.
fn proxy_inbound_networks(
    remote: &NodeConfigResponse,
    protocol: &str,
) -> anyhow::Result<(bool, bool)> {
    let network = remote.network.trim().to_ascii_lowercase();
    if network.is_empty() || network == "raw" {
        return Ok((true, true));
    }
    let mut tcp = false;
    let mut udp = false;
    for item in
        network.split(|ch: char| matches!(ch, ',' | '/' | '|' | ';') || ch.is_ascii_whitespace())
    {
        match item {
            "" => {}
            "tcp" => tcp = true,
            "udp" => udp = true,
            other => bail!("{protocol} network {other} is not supported (expected tcp/udp)"),
        }
    }
    ensure!(tcp || udp, "{protocol} network enables neither tcp nor udp");
    Ok((tcp, udp))
}

async fn build_tuic_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_tuic_remote(remote)?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "TUIC does not support REALITY TLS mode"
    );
    let ech = aerion_ech_keys(&tls, false)?;
    let identity = aerion_tls_identity(&tls, "TUIC").await?;
    let users = users
        .iter()
        .map(|user| {
            let uuid = user.uuid.trim();
            let password = user.password.as_str();
            ensure!(!uuid.is_empty(), "TUIC user {} is missing uuid", user.id);
            ensure!(
                !password.is_empty(),
                "TUIC user {} is missing password",
                user.id
            );
            Ok(format!("{uuid}:{password}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(BuiltServerConfig::Tuic(::aerion::TuicServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        uuid: String::new(),
        password: String::new(),
        users,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        certificates: identity.certificates,
        key: identity.key,
        udp: !is_disabled(&remote.udp_relay_mode),
        congestion_control: remote.congestion_control.clone(),
        alpn_protocols: tls.alpn.clone(),
        heartbeat_interval_secs: heartbeat_interval_secs(remote)?,
        ech,
    }))
}

async fn build_vless_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_vless_remote(remote)?;
    let credentials = credentials_for_server(ProtocolKind::Vless, users)?;
    let (user_id, rest) = split_primary(credentials)?;
    let transport = vless_transport(remote)?;
    let tls = if vless_tls_enabled(remote) {
        Some(tls_config(remote)?)
    } else {
        None
    };
    let (cert_path, key_path, certificates, key, reality) = match tls.as_ref() {
        Some(tls) if tls.reality.is_some() => (
            PathBuf::new(),
            PathBuf::new(),
            Vec::new(),
            None,
            Some(reality_config(tls, &transport)?),
        ),
        Some(tls) => {
            let identity = aerion_tls_identity(tls, "VLESS").await?;
            (
                identity.cert_path,
                identity.key_path,
                identity.certificates,
                identity.key,
                None,
            )
        }
        None => (PathBuf::new(), PathBuf::new(), Vec::new(), None, None),
    };
    let has_reality = reality.is_some();
    Ok(BuiltServerConfig::Vless(::aerion::VlessServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        user_id,
        users: rest,
        tls: tls.is_some() && !has_reality,
        cert_path,
        key_path,
        certificates,
        key,
        flow: remote.flow.trim().to_string(),
        reality,
        transport,
        ech: match tls.as_ref() {
            Some(tls) => aerion_ech_keys(tls, has_reality)?,
            None => None,
        },
        decryption: remote.decryption.clone(),
        multiplex: parse_multiplex(remote)?,
    }))
}

async fn build_vmess_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
    allow_private: bool,
) -> anyhow::Result<BuiltServerConfig> {
    validate_vmess_remote(remote, users)?;
    let credentials = credentials_for_server(ProtocolKind::Vmess, users)?;
    let (user_id, rest) = split_primary(credentials)?;
    let transport = vless_transport(remote)?;
    let tls = if remote.tls_mode() == 1 {
        Some(tls_config(remote)?)
    } else {
        None
    };
    let (cert_path, key_path, certificates, key) = if let Some(tls) = tls.as_ref() {
        let identity = aerion_tls_identity(tls, "VMess").await?;
        (
            Some(identity.cert_path),
            Some(identity.key_path),
            identity.certificates,
            identity.key,
        )
    } else {
        (None, None, Vec::new(), None)
    };
    Ok(BuiltServerConfig::Vmess(::aerion::VmessServerConfig {
        allow_private_destinations: allow_private,
        listen: listen_addr(remote)?,
        user_id,
        users: rest,
        tls: remote.tls_mode() == 1,
        cert_path,
        key_path,
        certificates,
        key,
        transport,
        ech: match tls.as_ref() {
            Some(tls) => aerion_ech_keys(tls, false)?,
            None => None,
        },
        multiplex: parse_multiplex(remote)?,
    }))
}

fn ignore_mieru_unused_fields(remote: &NodeConfigResponse) {
    const PROTOCOL: &str = "mieru";
    ignore_unsupported_field(PROTOCOL, "tls", remote.tls_mode() != 0);
    ignore_unsupported_field(
        PROTOCOL,
        "tlsSettings",
        remote.tls_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "realitySettings",
        remote.reality_settings.is_configured(),
    );
    ignore_unsupported_field(PROTOCOL, "cert_config", remote.cert_config.is_some());
    ignore_unsupported_field(
        PROTOCOL,
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    ignore_unsupported_field(
        PROTOCOL,
        "multiplex",
        configured_value(remote.multiplex.as_ref()),
    );
}

/// Panel config this build cannot honor must fail loudly instead of
/// warn-and-run-unprotected. Routing landed in Batch 2, VLESS
/// Encryption (ML-KEM) in Batch 1, and sing-mux multiplex (smux/
/// yamux/h2mux server) in Batch 3. Remaining stopgaps: a decryption
/// string on a non-VLESS protocol, multiplex on a protocol the panel
/// does not carry it on (only VLESS/VMess/Trojan), multiplex combined
/// with the Vision flow, and TCP Brutal.
/// cert_config.extra keys consumed by panel::cert lookups
/// (legacy aliases, dns_env blocks, provider credentials).
const CERT_CONFIG_KNOWN_EXTRA_KEYS: &[&str] = &[
    "auto_tls",
    "autoTls",
    "http_port",
    "httpPort",
    "dns_env",
    "env",
    "environment_variables",
    "credentials",
    "acme",
    "acme_challenge",
    "acme_challenge_type",
    "challenge",
    "challenge_type",
    "dns",
    "dns_provider",
    "acme_dns_provider",
    "provider",
    "dns_domains",
    "domains",
    "domain_list",
    "domain",
    "domain_name",
    "host",
    "hostname",
    "server_name",
    "root_domain",
    "dns_zone",
    "zone",
    "zone_name",
    "dns_zone_id",
    "zone_id",
    "cloudflare_zone_id",
    "dns_ttl",
    "ttl",
    "record_ttl",
    "dns_propagation_timeout",
    "propagation_timeout",
    "propagation_timeout_secs",
    "dns_propagation_interval",
    "propagation_interval",
    "propagation_interval_secs",
    "cloudflare",
    "cf",
    "alidns",
    "aliyun",
    "token",
    "api_token",
    "dns_api_token",
    "api_key",
    "dns_api_key",
    "api_email",
    "cloudflare_api_token",
    "cloudflare_api_key",
    "cloudflare_email",
    "access_key_id",
    "access_key_secret",
    "alidns_access_key_id",
    "alidns_access_key_secret",
    "aliyun_access_key_id",
    "aliyun_access_key_secret",
    "ali_access_key_id",
    "ali_access_key_secret",
    "cert",
    "certificate",
    "cert_content",
    "certificate_pem",
    "cert_file",
    "cert_path",
    "certificate_path",
    "fullchain",
    "fullchain_path",
    "key",
    "private_key",
    "key_content",
    "private_key_pem",
    "key_file",
    "key_path",
    "private_key_path",
    "privkey",
    "privkey_path",
    "content",
    "inline",
    "files",
    "email",
    "CF_API_TOKEN",
    "CF_DNS_API_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_DNS_API_TOKEN",
    "CF_API_KEY",
    "CLOUDFLARE_API_KEY",
    "CF_API_EMAIL",
    "CLOUDFLARE_API_EMAIL",
    "ALIDNS_ACCESS_KEY_ID",
    "ALIDNS_ACCESS_KEY_SECRET",
    "ALICLOUD_ACCESS_KEY_ID",
    "ALICLOUD_ACCESS_KEY_SECRET",
    "ALIYUN_ACCESS_KEY_ID",
    "ALIYUN_ACCESS_KEY_SECRET",
    "ALI_ACCESS_KEY_ID",
    "ALI_ACCESS_KEY_SECRET",
];

/// SudokuOptions field names + serde aliases (Aerion sudoku.rs).
const SUDOKU_KNOWN_KEYS: &[&str] = &[
    "aead",
    "aead-method",
    "table_type",
    "table-type",
    "ascii",
    "padding_min",
    "padding-min",
    "padding_max",
    "padding-max",
    "enable_pure_downlink",
    "enable-pure-downlink",
    "custom_table",
    "custom-table",
    "custom_tables",
    "custom-tables",
    "multiplex",
    "http-mask-multiplex",
    "http_mask",
    "http-mask",
    "http_mask_mode",
    "http-mask-mode",
    "http_mask_tls",
    "http-mask-tls",
    "http_mask_host",
    "http-mask-host",
    "path_root",
    "path-root",
];

fn reject_unimplemented_security_config(
    protocol: &str,
    remote: &NodeConfigResponse,
) -> anyhow::Result<()> {
    // Stale cross-protocol leftovers: xbnode never forwards these
    // into other protocols' inbounds, so warn-ignore, don't kill node.
    ignore_unsupported_field(
        protocol,
        "decryption",
        protocol != "vless"
            && !remote.decryption.trim().is_empty()
            && !remote.decryption.eq_ignore_ascii_case("none"),
    );
    ignore_unsupported_field(
        protocol,
        "masquerade",
        protocol != "hysteria" && configured_value(remote.masquerade.as_ref()),
    );
    for (field, value) in &remote.extra {
        // `encryption`/`encryption_settings` are the client-side
        // mirror of the consumed `decryption` string on VLESS PQ
        // nodes; known-redundant, warning every apply only buries
        // genuinely unknown fields.
        if matches!(field.as_str(), "encryption" | "encryption_settings") {
            continue;
        }
        // Placeholder-aware, not enabled-aware: an unknown field
        // carrying real content next to `enabled:false` must warn.
        ignore_unsupported_field(protocol, field, !finalmask_is_placeholder(value));
    }
    // Nested unknown panel fields (audit13 M-G): tls/reality/
    // ech/base/routes objects used to drop unknown keys in
    // serde with no warning and no fingerprint change — the
    // finalmask shape. Warn by dotted path, placeholder-aware
    // like the top level.
    for (path, extra) in [
        ("tls_settings", &remote.tls_settings.extra),
        ("tls_settings.ech", &remote.tls_settings.ech.extra),
        ("reality_settings", &remote.reality_settings.extra),
    ] {
        for (field, value) in extra {
            ignore_unsupported_field(
                protocol,
                &format!("{path}.{field}"),
                !finalmask_is_placeholder(value),
            );
        }
    }
    if let Some(base) = &remote.base_config {
        for (field, value) in &base.extra {
            ignore_unsupported_field(
                protocol,
                &format!("base_config.{field}"),
                !finalmask_is_placeholder(value),
            );
        }
    }
    for route in &remote.routes {
        for (field, value) in &route.extra {
            ignore_unsupported_field(
                protocol,
                &format!("routes[].{field}"),
                !finalmask_is_placeholder(value),
            );
        }
    }
    // cert_config unknown keys (audit14 M-G): extra carries
    // many consumed legacy/DNS keys; warn only the rest.
    if let Some(cert) = &remote.cert_config {
        for (field, value) in &cert.extra {
            // audit15 L-21: lookups normalize keys (strip
            // _/-, lowercase), so dnsEnv/DNS_ENV/auto-tls are
            // consumed spellings; compare normalized too.
            let normalized_field: String = field
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric())
                .map(|ch| ch.to_ascii_lowercase())
                .collect();
            if CERT_CONFIG_KNOWN_EXTRA_KEYS.iter().any(|known| {
                known
                    .chars()
                    .filter(|ch| ch.is_ascii_alphanumeric())
                    .map(|ch| ch.to_ascii_lowercase())
                    .collect::<String>()
                    == normalized_field
            }) {
                continue;
            }
            ignore_unsupported_field(
                protocol,
                &format!("cert_config.{field}"),
                !finalmask_is_placeholder(value),
            );
        }
    }
    // Sudoku settings unknown keys (audit14 M-G): the options
    // struct is flattened into mihomo proxies, so it cannot
    // deny_unknown_fields; whitelist-warn at the panel edge.
    if let Some(sudoku) = remote.sudoku.as_ref().and_then(Value::as_object) {
        for (field, value) in sudoku {
            if SUDOKU_KNOWN_KEYS.contains(&field.as_str()) {
                continue;
            }
            ignore_unsupported_field(
                protocol,
                &format!("sudoku.{field}"),
                !finalmask_is_placeholder(value),
            );
        }
    }
    validate_finalmask(protocol, remote)?;
    let multiplex = parse_multiplex(remote)?;
    if multiplex.enabled {
        ignore_unsupported_field(
            protocol,
            "multiplex",
            !matches!(protocol, "vless" | "vmess" | "trojan" | "anytls"),
        );
        ensure!(
            !(protocol == "vless" && remote.flow.to_ascii_lowercase().contains("vision")),
            "VLESS node combines Vision flow with multiplex, which cannot be combined; refusing to start"
        );
    }
    Ok(())
}

/// Parse the panel `multiplex` object into Aerion server options.
///
/// Panel shape (rust-xboard `protocol_settings.multiplex`, forwarded
/// verbatim to the node and into sing-box/mihomo subscriptions):
/// `{enabled, protocol: smux|yamux|h2mux, max_connections,
/// min_streams, max_streams, padding, brutal: {enabled, up_mbps,
/// down_mbps}}`. The protocol and stream/connection counts are
/// client-side tuning only — the server auto-negotiates the mux
/// protocol from the session preface, exactly like a sing-box
/// inbound — so they are validated here and not forwarded. Unknown
/// fields and malformed values fail loudly rather than being
/// silently dropped.
fn parse_multiplex(
    remote: &NodeConfigResponse,
) -> anyhow::Result<::aerion::MultiplexServerOptions> {
    let mut options = ::aerion::MultiplexServerOptions::default();
    let Some(value) = remote.multiplex.as_ref() else {
        return Ok(options);
    };
    match value {
        Value::Null | Value::Bool(false) => return Ok(options),
        Value::Bool(true) => {
            options.enabled = true;
            return Ok(options);
        }
        Value::Object(_) => {}
        other => bail!("multiplex must be an object or boolean, got {other}"),
    }
    let object = value.as_object().expect("checked object");
    for key in object.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "enabled"
                    | "protocol"
                    | "max_connections"
                    | "min_streams"
                    | "max_streams"
                    | "padding"
                    | "brutal"
            ),
            "multiplex field {key} is not supported"
        );
    }
    let bool_field = |name: &str| -> anyhow::Result<bool> {
        match object.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            Some(other) => bail!("multiplex.{name} must be a boolean, got {other}"),
        }
    };
    options.enabled = bool_field("enabled")?;
    options.padding = bool_field("padding")?;
    if let Some(protocol) = object.get("protocol").filter(|value| !value.is_null()) {
        let protocol = protocol
            .as_str()
            .with_context(|| format!("multiplex.protocol must be a string, got {protocol}"))?
            .trim()
            .to_ascii_lowercase();
        ensure!(
            matches!(protocol.as_str(), "" | "smux" | "yamux" | "h2mux"),
            "multiplex.protocol {protocol} is not supported (expected smux, yamux or h2mux)"
        );
    }
    for field in ["max_connections", "min_streams", "max_streams"] {
        if let Some(value) = object.get(field) {
            if value.is_null() {
                continue;
            }
            let number = value
                .as_i64()
                .with_context(|| format!("multiplex.{field} must be an integer, got {value}"))?;
            ensure!(number >= 0, "multiplex.{field} must not be negative");
        }
    }
    if let Some(brutal) = object.get("brutal")
        && !brutal.is_null()
    {
        let brutal = brutal
            .as_object()
            .with_context(|| format!("multiplex.brutal must be an object, got {brutal}"))?;
        for key in brutal.keys() {
            ensure!(
                matches!(key.as_str(), "enabled" | "up_mbps" | "down_mbps"),
                "multiplex.brutal field {key} is not supported"
            );
        }
        options.brutal_enabled = match brutal.get("enabled") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(other) => {
                bail!("multiplex.brutal.enabled must be a boolean, got {other}")
            }
        };
        for (field, slot) in [
            ("up_mbps", &mut options.brutal_up_mbps),
            ("down_mbps", &mut options.brutal_down_mbps),
        ] {
            if let Some(value) = brutal.get(field) {
                if value.is_null() {
                    continue;
                }
                let number = value.as_i64().with_context(|| {
                    format!("multiplex.brutal.{field} must be an integer, got {value}")
                })?;
                ensure!(
                    (0..=u32::MAX as i64).contains(&number),
                    "multiplex.brutal.{field} is out of range"
                );
                *slot = number as u32;
            }
        }
    }
    if options.enabled {
        options.validate()?;
    } else {
        ensure!(
            !options.padding && !options.brutal_enabled,
            "multiplex padding/brutal is set while multiplex is disabled"
        );
        // Brutal rates without brutal enabled (audit14 L-16):
        // warn like the other disabled-state tuning fields.
        if options.brutal_up_mbps > 0 || options.brutal_down_mbps > 0 {
            tracing::warn!(
                "multiplex.brutal up/down rates are set while multiplex is disabled; ignoring them"
            );
        }
        // Disabled multiplex carrying tuning fields used to be
        // silently accepted (audit13 L-14); warn by name like
        // the compat surfaces, without rejecting panel shapes
        // that always send defaults.
        for field in ["protocol", "max_connections", "min_streams", "max_streams"] {
            if let Some(value) = object.get(field)
                && !finalmask_is_placeholder(value)
            {
                tracing::warn!("multiplex.{field} is set while multiplex is disabled; ignoring it");
            }
        }
    }
    Ok(options)
}

/// Panel multiplex switch for AnyTLS: the wire protocol
/// multiplexes natively, so `enabled` + `max_streams` map to
/// the server's per-connection stream cap and the client
/// pool policy carried in subscriptions. sing-mux tuning
/// fields (protocol/padding/min_streams/max_connections)
/// have no server-side AnyTLS counterpart: validated by
/// `parse_multiplex`, then named in a warning. Brutal fails
/// validation there, as for sing-mux protocols.
fn parse_anytls_multiplex(
    remote: &NodeConfigResponse,
) -> anyhow::Result<::aerion::AnyTlsMultiplexOptions> {
    let options = parse_multiplex(remote)?;
    let mut max_streams = 0u32;
    if let Some(object) = remote.multiplex.as_ref().and_then(Value::as_object) {
        // Disabled state: do not read/clamp max_streams or warn
        // about tuning fields (audit14 L-16); placeholder
        // values never warn either.
        if options.enabled
            && let Some(value) = object.get("max_streams").and_then(Value::as_i64)
        {
            max_streams = u32::try_from(value).unwrap_or(u32::MAX);
        }
        let tuning_set = |field: &str| {
            object
                .get(field)
                .is_some_and(|value| !finalmask_is_placeholder(value))
        };
        if options.enabled
            && (tuning_set("protocol")
                || options.padding
                || tuning_set("min_streams")
                || tuning_set("max_connections"))
        {
            tracing::warn!(
                "anytls multiplex protocol/padding/min_streams/max_connections are sing-mux tuning and do not apply server-side; enabled/max_streams honoured (max_connections/max_streams also tune clients via subscription)"
            );
        }
    }
    if max_streams > 1024 {
        tracing::warn!(
            "anytls multiplex max_streams {max_streams} exceeds the per-connection protocol limit; capping at 1024"
        );
        max_streams = 1024;
    }
    let anytls = ::aerion::AnyTlsMultiplexOptions {
        enabled: options.enabled,
        max_connections: 0,
        max_streams,
    };
    anytls.validate()?;
    Ok(anytls)
}

fn ignore_unmapped_fallbacks(protocol: &str, remote: &NodeConfigResponse) {
    ignore_unsupported_field(
        protocol,
        "fallback",
        configured_value(remote.fallback.as_ref())
            || configured_value(remote.fallbacks.as_ref())
            || configured_value(remote.fallback_for_alpn.as_ref()),
    );
}

fn require_tcp_network(remote: &NodeConfigResponse, protocol: &str) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        protocol,
        "network",
        !network.is_empty() && network != "tcp" && network != "raw",
    );
    ignore_unsupported_field(
        protocol,
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    ignore_unsupported_field(
        protocol,
        "transport",
        configured_value(remote.transport.as_ref()),
    );
    Ok(())
}

fn validate_hysteria2_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        "hysteria2",
        "network",
        !network.is_empty()
            && !matches!(
                network.as_str(),
                "udp" | "quic" | "hysteria" | "hysteria2" | "hy2"
            ),
    );
    ignore_unsupported_field("hysteria2", "udp_over_stream", remote.udp_over_stream);
    // Aerion's Hy2 server has no node-level download cap (the
    // per-user speed limit still applies); warn instead of
    // silently dropping a configured down_mbps.
    ignore_unsupported_field(
        "hysteria2",
        "down_mbps",
        remote
            .down_mbps
            .as_ref()
            .is_some_and(|value| value_to_u64(value).is_ok_and(|mbps| mbps > 0)),
    );
    Ok(())
}

fn validate_hysteria1_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        "hysteria",
        "network",
        !network.is_empty()
            && !matches!(
                network.as_str(),
                "udp" | "quic" | "hysteria" | "hysteria1" | "hy1"
            ),
    );
    ignore_unsupported_field("hysteria", "udp_over_stream", remote.udp_over_stream);
    // Masquerade is an HTTP/3 (Hy2) feature; a v1 node carrying one
    // would silently lose its camouflage page, so fail loudly.
    ignore_unsupported_field(
        "hysteria",
        "masquerade",
        configured_value(remote.masquerade.as_ref()),
    );
    ignore_unsupported_field(
        "hysteria",
        "congestion_control",
        !remote.congestion_control.trim().is_empty(),
    );
    Ok(())
}

fn validate_naive_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ensure!(
        network.is_empty()
            || matches!(
                network.as_str(),
                "tcp" | "raw" | "http" | "https" | "h2" | "quic" | "h3" | "http3"
            ),
        "Naive network must be empty, tcp/raw/http/https/h2 or quic/h3/http3"
    );
    ignore_unsupported_field("naive", "udp_over_stream", remote.udp_over_stream);
    ignore_unsupported_field(
        "naive",
        "networkSettings",
        configured_value(remote.network_settings.as_ref()),
    );
    Ok(())
}

fn validate_trojan_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    ensure!(
        matches!(remote.tls_mode(), 0..=2),
        "Xboard tls mode {} is not supported for Trojan nodes",
        remote.tls_mode()
    );
    ignore_unsupported_field(
        "trojan",
        "realitySettings",
        remote.tls_mode() != 2
            && (remote.reality_settings.is_configured()
                || remote.tls_settings.has_reality_key_material()),
    );
    Ok(())
}

fn validate_tuic_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let network = remote.network.trim().to_ascii_lowercase();
    ignore_unsupported_field(
        "tuic",
        "network",
        !network.is_empty() && !matches!(network.as_str(), "udp" | "quic" | "tuic"),
    );
    ignore_unsupported_field("tuic", "udp_over_stream", remote.udp_over_stream);
    ignore_unsupported_field("tuic", "zero_rtt_handshake", remote.zero_rtt_handshake);
    Ok(())
}

fn validate_vless_remote(remote: &NodeConfigResponse) -> anyhow::Result<()> {
    if !matches!(remote.tls_mode(), 0..=2) {
        bail!(
            "Xboard tls mode {} is not supported for VLESS nodes",
            remote.tls_mode()
        );
    }
    ignore_unsupported_field(
        "vless",
        "tlsSettings",
        remote.tls_mode() == 0 && remote.tls_settings.is_configured(),
    );
    let packet_encoding = remote.packet_encoding.trim();
    ensure!(
        packet_encoding.is_empty()
            || packet_encoding.eq_ignore_ascii_case("none")
            || packet_encoding.eq_ignore_ascii_case("xudp")
            || packet_encoding.eq_ignore_ascii_case("packetaddr"),
        "unsupported VLESS packet_encoding {packet_encoding}"
    );
    // Validate the decryption string at config-apply time so a malformed
    // ML-KEM config fails loudly instead of at first connection. Key
    // material is never included in the error.
    ::aerion::vless_encryption::VlessEncryptionServer::parse(&remote.decryption)
        .context("invalid VLESS decryption (ML-KEM) configuration")?;
    Ok(())
}

fn validate_vmess_remote(remote: &NodeConfigResponse, users: &[PanelUser]) -> anyhow::Result<()> {
    if !matches!(remote.tls_mode(), 0 | 1) {
        bail!(
            "Xboard tls mode {} is not supported for VMess nodes",
            remote.tls_mode()
        );
    }
    ignore_unsupported_field(
        "vmess",
        "realitySettings",
        remote.reality_settings.is_configured() || remote.tls_settings.has_reality_key_material(),
    );
    ignore_unsupported_field(
        "vmess",
        "tlsSettings",
        remote.tls_mode() == 0 && remote.tls_settings.is_configured(),
    );
    ignore_unsupported_field(
        "vmess",
        "alterId",
        users.iter().any(|user| user.alter_id > 0),
    );
    Ok(())
}

fn tls_config(remote: &NodeConfigResponse) -> anyhow::Result<EffectiveTlsConfig> {
    EffectiveTlsConfig::from_remote(remote)
}

async fn aerion_tls_identity(
    config: &EffectiveTlsConfig,
    protocol: &str,
) -> anyhow::Result<AerionTlsIdentity> {
    match &config.source {
        tls::TlsMaterialSource::Files {
            cert_path,
            key_path,
        } => Ok(AerionTlsIdentity {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            certificates: Vec::new(),
            key: None,
        }),
        tls::TlsMaterialSource::Acme {
            cert_path,
            key_path,
            config,
        } => {
            acme::ensure_certificate(config, cert_path, key_path)
                .await
                .context("ensure ACME certificate")?;
            Ok(AerionTlsIdentity {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                certificates: Vec::new(),
                key: None,
            })
        }
        tls::TlsMaterialSource::Inline { .. } | tls::TlsMaterialSource::SelfSigned { .. } => {
            let (cert_pem, key_pem) = tls::load_source_materials(&config.source).await?;
            Ok(AerionTlsIdentity {
                cert_path: PathBuf::new(),
                key_path: PathBuf::new(),
                certificates: vec![
                    String::from_utf8(cert_pem).with_context(|| {
                        format!("{protocol} certificate PEM is not valid UTF-8")
                    })?,
                ],
                key: Some(
                    String::from_utf8(key_pem).with_context(|| {
                        format!("{protocol} private key PEM is not valid UTF-8")
                    })?,
                ),
            })
        }
    }
}

fn reality_config(
    tls: &EffectiveTlsConfig,
    transport: &::aerion::vless_transport::VlessTransportConfig,
) -> anyhow::Result<::aerion::RealityServerConfig> {
    let Some(reality) = tls.reality.as_ref() else {
        bail!("REALITY config is missing");
    };
    Ok(::aerion::RealityServerConfig {
        server_name: reality.server_name.clone(),
        server_port: reality.server_port,
        server_names: reality.server_names.clone(),
        private_key: reality.private_key,
        short_ids: reality.short_ids.clone(),
        alpn_protocols: transport.alpn_protocols(),
        max_time_diff_secs: reality.max_time_diff_secs,
        min_client_version: reality.min_client_version,
        max_client_version: reality.max_client_version,
        fallback_limit: ::aerion::RealityFallbackLimit::default(),
    })
}

fn vless_transport(
    remote: &NodeConfigResponse,
) -> anyhow::Result<::aerion::vless_transport::VlessTransportConfig> {
    // network_settings shape validation (audit14 M-F): a
    // non-object form used to read as empty, silently losing
    // path/host; unknown keys and wrong-typed known keys were
    // dropped without a trace. Fail/warn loudly instead.
    let parsed_settings;
    let object = match remote.network_settings.as_ref() {
        None | Some(Value::Null) => None,
        Some(Value::Object(object)) => Some(object),
        Some(Value::Array(items)) if items.is_empty() => None,
        Some(Value::String(text)) if text.trim().is_empty() => None,
        Some(Value::String(text)) => {
            // audit19 L08: embedded JSON strings get the same
            // duplicate-key warn as panel responses.
            crate::panel::warn_duplicate_json_key(text, "network_settings string");
            parsed_settings = serde_json::from_str::<Value>(text)
                .context("parse network_settings JSON string")?;
            match &parsed_settings {
                Value::Object(object) => Some(object),
                _ => bail!("network_settings must be a JSON object"),
            }
        }
        Some(other) => bail!("network_settings must be an object, got {other}"),
    };
    if let Some(object) = object {
        for (field, value) in object {
            if !matches!(
                field.as_str(),
                "path"
                    | "host"
                    | "Host"
                    | "headers"
                    | "serviceName"
                    | "service_name"
                    | "mode"
                    | "extra"
                    | "header"
            ) {
                ignore_unsupported_field(
                    "vless",
                    &format!("network_settings.{field}"),
                    !finalmask_is_placeholder(value),
                );
            }
        }
        for field in [
            "path",
            "host",
            "Host",
            "serviceName",
            "service_name",
            "mode",
        ] {
            if let Some(value) = object.get(field)
                && !value.is_null()
                && !value.is_string()
            {
                // audit16 L04: bool/number no longer silently
                // stringified (path:123, host:true, mode:0).
                bail!("network_settings.{field} must be a string, got {value}");
            }
        }
        if let Some(headers) = object.get("headers")
            && !headers.is_null()
            && !headers.is_object()
        {
            bail!("network_settings.headers must be an object, got {headers}");
        }
    }
    let path = string_field(object, &["path"]);
    let explicit_host =
        string_field(object, &["host", "Host"]).or_else(|| header_value(object, "host"));
    let host = explicit_host.clone().or_else(|| {
        let host = remote.host.trim();
        (!host.is_empty()).then(|| host.to_string())
    });
    let headers = headers(object);
    let network = remote.network.trim();
    let normalized = network.to_ascii_lowercase().replace(['-', '_'], "");
    if let Some(object) = object {
        // audit15 L-18: host/Host double-write conflict and
        // known-but-misplaced keys were silent.
        let host_a = string_field(Some(object), &["host"]);
        let host_b = string_field(Some(object), &["Host"]);
        if let (Some(a), Some(b)) = (&host_a, &host_b)
            && a != b
        {
            warn!("network_settings host and Host differ; host wins");
        }
        // audit16 L04: serviceName/service_name and top-level
        // host vs headers Host double-writes warn too.
        let svc_a = string_field(Some(object), &["serviceName"]);
        let svc_b = string_field(Some(object), &["service_name"]);
        if let (Some(a), Some(b)) = (&svc_a, &svc_b)
            && a != b
        {
            warn!("network_settings serviceName and service_name differ; serviceName wins");
        }
        if let Some(top) = host_a.as_ref().or(host_b.as_ref())
            && let Some(header_host) = header_value(Some(object), "host")
            && *top != header_host
        {
            warn!("network_settings host differs from headers Host; host wins");
        }
        let misplaced: &[&str] = match normalized.as_str() {
            "xhttp" | "splithttp" => &["serviceName", "service_name"],
            "grpc" => &["extra", "mode", "path"],
            "ws" | "websocket" | "httpupgrade" | "h2" | "http" | "http2" => {
                &["extra", "mode", "serviceName", "service_name"]
            }
            "" | "tcp" | "raw" => &[
                "extra",
                "mode",
                "serviceName",
                "service_name",
                "path",
                "host",
                "Host",
                "headers",
            ],
            _ => &["extra", "mode", "serviceName", "service_name"],
        };
        for field in misplaced {
            if let Some(value) = object.get(*field) {
                ignore_unsupported_field(
                    "vless",
                    &format!("network_settings.{field} for network {network}"),
                    !finalmask_is_placeholder(value),
                );
            }
        }
    }
    // TCP + HTTP header camouflage: panel `network: "tcp"` with
    // `network_settings.header {type: "http", request, response}`
    // (Xray tcpSettings.header). The header object is authoritative
    // for path/method/headers; top-level host/path belong to other
    // transports and are not consulted (Aerion validates the
    // request path only, like Xray). A header on a non-TCP network
    // is a config error rather than a silent drop.
    if let Some(header) = object.and_then(|object| object.get("header")) {
        let options = ::aerion::TcpHttpHeaderOptions::parse_xray_header(header)
            .context("parse network_settings.header")?;
        if let Some(options) = options {
            ensure!(
                matches!(normalized.as_str(), "" | "tcp" | "raw"),
                "network_settings.header http camouflage requires network tcp, not {network}"
            );
            return ::aerion::vless_transport::VlessTransportConfig::tcp_http_header(options);
        }
    }
    match normalized.as_str() {
        "xhttp" | "splithttp" => {
            // Panel `extra` arrives as an object, a JSON-encoded
            // string (some panels), or an empty array (PHP's empty
            // object). Anything else is a config error, never a
            // silent drop: extra carries mode-critical settings
            // (session/seq/uplink placements, padding, xmux,
            // downloadSettings).
            let extra = match object.and_then(|object| object.get("extra")) {
                None | Some(Value::Null) => None,
                Some(Value::Object(_)) => object.and_then(|object| object.get("extra")).cloned(),
                Some(Value::Array(items)) if items.is_empty() => None,
                Some(Value::String(text)) if text.trim().is_empty() => None,
                Some(Value::String(text)) => {
                    crate::panel::warn_duplicate_json_key(text, "xhttp extra string");
                    Some(
                        serde_json::from_str::<Value>(text)
                            .context("parse XHTTP network_settings.extra JSON string")?,
                    )
                }
                Some(_) => {
                    bail!("XHTTP network_settings.extra must be a JSON object")
                }
            };
            // Only an explicitly configured host is enforced
            // (Xray 404s on Host mismatch); remote.host is the
            // connect address and must not false-reject clients
            // sending a CDN/camouflage Host.
            ::aerion::vless_transport::VlessTransportConfig::xhttp_with_extra(
                path,
                explicit_host,
                headers,
                string_field(object, &["mode"]),
                extra.as_ref(),
            )
            .map(|transport| transport.for_server())
        }
        _ => {
            let service_name = string_field(object, &["serviceName", "service_name"]);
            let path = if normalized == "grpc" {
                service_name
            } else {
                path
            };
            ::aerion::vless_transport::VlessTransportConfig::from_network(
                network, path, host, headers,
            )
        }
    }
}

fn string_field(object: Option<&Map<String, Value>>, names: &[&str]) -> Option<String> {
    let object = object?;
    for name in names {
        if let Some(value) = object.get(*name).and_then(value_to_string) {
            return Some(value);
        }
    }
    None
}

fn headers(object: Option<&Map<String, Value>>) -> Vec<(String, String)> {
    headers_inner(object, true)
}

fn headers_inner(object: Option<&Map<String, Value>>, warn: bool) -> Vec<(String, String)> {
    let Some(headers) = object
        .and_then(|object| object.get("headers"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    // audit16 L04: Host/host double-write inside headers --
    // warn on conflict, deterministic winner (first spelling
    // in map order), never both downstream.
    let mut seen_keys: Vec<String> = Vec::new();
    headers
        .iter()
        .filter_map(|(key, value)| {
            let lowered = key.to_ascii_lowercase();
            if seen_keys.contains(&lowered) {
                if warn {
                    warn!(header = ?key, "dropping duplicate transport header (case-insensitive)");
                }
                return None;
            }
            // audit17 L02: mark seen only after the value
            // validates, so an invalid first Host does not
            // block a valid second spelling.
            // audit15 L-03: non-string header values were
            // silently dropped (object/array) or silently
            // stringified (bool/number), losing e.g. a Host
            // constraint without a trace. Warn and drop.
            let Some(value) = value.as_str().map(|text| text.trim().to_string()) else {
                if warn && !value.is_null() {
                    warn!(header = ?key, "dropping transport header with non-string value");
                }
                return None;
            };
            if value.is_empty() {
                return None;
            }
            if key.is_empty()
                || !key.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#'
                                | b'$'
                                | b'%'
                                | b'&'
                                | b'\''
                                | b'*'
                                | b'+'
                                | b'-'
                                | b'.'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                })
                || !value
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
            {
                if warn {
                    warn!(header = ?key, "dropping transport header with invalid name/value");
                }
                return None;
            }
            seen_keys.push(lowered);
            Some((key.clone(), value))
        })
        .collect()
}

fn header_value(object: Option<&Map<String, Value>>, name: &str) -> Option<String> {
    // Quiet: headers() at transport build already warned.
    headers_inner(object, false)
        .into_iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.trim().to_string()).filter(|text| !text.is_empty()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn listen_addr(remote: &NodeConfigResponse) -> anyhow::Result<SocketAddr> {
    let ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| format!("parse listen_ip {}", effective_listen_ip(remote)))?;
    Ok(SocketAddr::new(ip, remote.server_port))
}

fn heartbeat_interval_secs(remote: &NodeConfigResponse) -> anyhow::Result<u64> {
    let heartbeat = remote.heartbeat.trim();
    if heartbeat.is_empty() {
        return Ok(::aerion::config::default_heartbeat_interval_secs());
    }
    // Panel sends "30s" (and plain seconds in other shapes).
    let heartbeat = heartbeat
        .strip_suffix("sec")
        .or_else(|| heartbeat.strip_suffix('s'))
        .unwrap_or(heartbeat)
        .trim();
    let heartbeat = heartbeat
        .parse::<u64>()
        .context("parse heartbeat interval seconds")?;
    ensure!(
        (1..=3600).contains(&heartbeat),
        "heartbeat interval must be between 1 and 3600 seconds"
    );
    Ok(heartbeat)
}

/// Panel finalmask handling. The one shape RsNode can honour is
/// the xray salamander UDP mask on a Hysteria2 node (mapped to
/// salamander obfs in `hysteria2_obfs`). Every other configured
/// mask would change the wire format clients dial with, so it
/// fails loudly at apply time (old config keeps serving)
/// instead of being silently dropped. Placeholder/empty shapes
/// the panel emits for unmasked nodes are accepted.
///
/// Xray finalmask has no `enabled` field, so placeholder
/// detection must NOT reuse the generic enabled-predicate: an
/// object like `{"type":"fragment","enabled":false}` is a real
/// mask a client will apply, not a placeholder. Only genuinely
/// empty shapes (null/false/empty string/empty containers, or
/// containers whose every value is itself empty) count.
fn finalmask_is_placeholder(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::Bool(true) => false,
        Value::Number(number) => {
            number.as_i64() == Some(0) || number.as_u64() == Some(0) || number.as_f64() == Some(0.0)
        }
        Value::String(text) => text.trim().is_empty(),
        Value::Array(items) => items.iter().all(finalmask_is_placeholder),
        Value::Object(object) => object.values().all(finalmask_is_placeholder),
    }
}

fn finalmask_salamander_password(remote: &NodeConfigResponse) -> anyhow::Result<Option<String>> {
    let Some(mask) = remote.finalmask.as_ref() else {
        return Ok(None);
    };
    if finalmask_is_placeholder(mask) {
        return Ok(None);
    }
    let object = mask.as_object().context("finalmask must be an object")?;
    for key in object.keys() {
        ensure!(
            matches!(key.as_str(), "tcp" | "udp" | "quicParams" | "quic_params"),
            "unsupported finalmask field {key}"
        );
    }
    if let Some(tcp) = object.get("tcp") {
        ensure!(
            finalmask_is_placeholder(tcp),
            "finalmask tcp masks are not supported"
        );
    }
    // Both spellings are validated; a non-placeholder copy under
    // either name must not hide behind the other.
    let quic_camel = object.get("quicParams");
    let quic_snake = object.get("quic_params");
    if let (Some(camel), Some(snake)) = (quic_camel, quic_snake) {
        ensure!(
            finalmask_is_placeholder(camel) || finalmask_is_placeholder(snake),
            "finalmask quicParams and quic_params are both configured; keep only one"
        );
    }
    for quic in [quic_camel, quic_snake].into_iter().flatten() {
        validate_finalmask_quic_params(quic)?;
    }
    let Some(udp) = object.get("udp") else {
        return Ok(None);
    };
    if finalmask_is_placeholder(udp) {
        return Ok(None);
    }
    let masks = udp.as_array().context("finalmask udp must be an array")?;
    let active: Vec<&Value> = masks
        .iter()
        .filter(|mask| !finalmask_is_placeholder(mask))
        .collect();
    ensure!(
        active.len() <= 1,
        "finalmask with multiple udp masks is not supported"
    );
    let Some(mask) = active.first() else {
        return Ok(None);
    };
    let mask = mask
        .as_object()
        .context("finalmask udp mask must be an object")?;
    for key in mask.keys() {
        ensure!(
            matches!(key.as_str(), "type" | "settings"),
            "unsupported finalmask udp mask field {key}"
        );
    }
    let mask_type = mask
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    ensure!(
        mask_type == "salamander",
        "unsupported finalmask udp mask type {mask_type}"
    );
    let settings = mask
        .get("settings")
        .and_then(Value::as_object)
        .context("finalmask salamander mask requires settings.password")?;
    for key in settings.keys() {
        ensure!(
            key == "password",
            "unsupported finalmask salamander settings field {key}"
        );
    }
    // Verbatim: clients derive the salamander key from the exact
    // password bytes, leading/trailing spaces included.
    let password = settings
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    ensure!(
        !password.is_empty(),
        "finalmask salamander mask requires settings.password"
    );
    Ok(Some(password))
}

fn validate_finalmask_quic_params(quic: &Value) -> anyhow::Result<()> {
    if finalmask_is_placeholder(quic) {
        return Ok(());
    }
    let object = quic
        .as_object()
        .context("finalmask quicParams must be an object")?;
    for (key, value) in object {
        match key.as_str() {
            // Congestion/brutal are expressed through the node's
            // own congestion fields; warn if the mask carries a
            // divergent copy rather than guessing precedence.
            "congestion" | "brutalDown" | "brutalUp" => {
                ignore_unsupported_field(
                    "hysteria2",
                    &format!("finalmask.quicParams.{key}"),
                    !finalmask_is_placeholder(value),
                );
            }
            "udpHop" | "udp_hop" => ensure!(
                finalmask_is_placeholder(value),
                "finalmask quicParams.udpHop (port hopping) is not supported"
            ),
            "bbrProfile" | "bbr_profile" => {
                if finalmask_is_placeholder(value) {
                    continue;
                }
                let profile = value
                    .as_str()
                    .context("finalmask quicParams.bbrProfile must be a string")?
                    .trim();
                ensure!(
                    profile.is_empty() || profile.eq_ignore_ascii_case("standard"),
                    "finalmask quicParams.bbrProfile {profile} is not supported"
                );
            }
            "debug" => ensure!(
                finalmask_is_placeholder(value),
                "finalmask quicParams.debug is not supported"
            ),
            other => bail!("unsupported finalmask quicParams field {other}"),
        }
    }
    Ok(())
}

fn validate_finalmask(protocol: &str, remote: &NodeConfigResponse) -> anyhow::Result<()> {
    // Parses (and rejects unsupported shapes) for every
    // protocol; the salamander password is only honoured on
    // Hysteria2, which is where clients apply the mask.
    if finalmask_salamander_password(remote)?.is_some() {
        ensure!(
            protocol == "hysteria" && hysteria_version(remote)? == 2,
            "finalmask salamander udp mask is only supported on hysteria2 nodes, not {protocol}"
        );
    }
    Ok(())
}

fn hysteria2_obfs(remote: &NodeConfigResponse) -> anyhow::Result<(Option<String>, Option<String>)> {
    let mask_password = finalmask_salamander_password(remote)?;
    let (obfs, password) = hysteria2_obfs_inner(remote)?;
    match (mask_password, obfs, password) {
        (Some(mask), Some(kind), Some(existing)) => {
            ensure!(
                mask == existing,
                "finalmask salamander password conflicts with the node obfs password"
            );
            Ok((Some(kind), Some(existing)))
        }
        (Some(mask), None, None) => Ok((Some("salamander".to_string()), Some(mask))),
        (_, obfs, password) => Ok((obfs, password)),
    }
}

fn hysteria2_obfs_inner(
    remote: &NodeConfigResponse,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let xboard_obfs = remote.is_obfs;
    let Some(obfs) = remote.obfs.as_ref() else {
        if xboard_obfs {
            let mut password = remote.obfs_password.as_str();
            if password.is_empty() {
                password = remote.server_key.as_str();
            }
            ensure!(
                !password.is_empty(),
                "HY2 salamander obfs password is required"
            );
            return Ok((Some("salamander".to_string()), Some(password.to_string())));
        }
        ensure!(
            remote.obfs_password.is_empty(),
            "HY2 obfs password requires salamander obfs"
        );
        return Ok((None, None));
    };
    if !crate::panel::json_value_is_enabled(obfs) {
        ensure!(!xboard_obfs, "HY2 is_obfs requires salamander obfs");
        ensure!(
            remote.obfs_password.is_empty(),
            "HY2 obfs password requires salamander obfs"
        );
        return Ok((None, None));
    }
    let obfs_type = match obfs {
        Value::String(text) => text.trim(),
        Value::Object(object) => object
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default(),
        _ => "",
    };
    ensure!(
        obfs_type.eq_ignore_ascii_case("salamander"),
        "HY2 obfs must be salamander"
    );
    let mut password = remote.obfs_password.as_str();
    if password.is_empty() {
        password = remote.server_key.as_str();
    }
    ensure!(
        !password.is_empty(),
        "HY2 salamander obfs password is required"
    );
    Ok((Some("salamander".to_string()), Some(password.to_string())))
}

fn hysteria2_udp_enabled(value: &str) -> bool {
    !is_disabled(value)
}

fn naive_quic_enabled(remote: &NodeConfigResponse) -> anyhow::Result<bool> {
    let network = remote.network.trim().to_ascii_lowercase();
    if matches!(network.as_str(), "quic" | "h3" | "http3") {
        return Ok(true);
    }
    if network.is_empty() || matches!(network.as_str(), "tcp" | "raw" | "http" | "https" | "h2") {
        return Ok(false);
    }
    bail!("unsupported Naive network {network}")
}

fn hysteria2_cc_rx(value: Option<&Value>, ignore_client_bandwidth: bool) -> anyhow::Result<String> {
    if ignore_client_bandwidth {
        return Ok("auto".to_string());
    }
    let Some(value) = value else {
        return Ok("0".to_string());
    };
    Ok(value_to_u64(value)?.saturating_mul(125_000).to_string())
}

fn mieru_underlay(remote: &NodeConfigResponse) -> anyhow::Result<::aerion::MieruTransport> {
    // audit18 L27: an unsupported transport/network rejects
    // the node config (old config keeps serving) instead of
    // silently serving TCP while clients dial something else.
    match parse_mieru_transport_value(remote.transport.as_ref()) {
        MieruTransportParse::Tcp | MieruTransportParse::Udp => {
            // Panel shape: `network` is the generic node field
            // (default "tcp") and `transport` is the
            // mieru-specific one, so transport wins here --
            // rejecting network=tcp + transport=udp would break
            // serving panel nodes. (User-authored mihomo config
            // double-writes do bail; see config_compat.)
            let transport_udp = matches!(
                parse_mieru_transport_value(remote.transport.as_ref()),
                MieruTransportParse::Udp
            );
            return Ok(if transport_udp {
                ::aerion::MieruTransport::Udp
            } else {
                ::aerion::MieruTransport::Tcp
            });
        }
        MieruTransportParse::Absent => {}
        MieruTransportParse::Unsupported => {
            anyhow::bail!("mieru transport is not supported (expected tcp or udp)");
        }
    }
    match remote.network.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Ok(::aerion::MieruTransport::Tcp),
        "udp" => Ok(::aerion::MieruTransport::Udp),
        // Known xboard network spellings are panel leftovers
        // on a mieru node (mieru underlay is tcp/udp only and
        // clients are generated from the mieru type); warn on
        // every sync instead of rejecting a serving node.
        "ws" | "grpc" | "httpupgrade" | "xhttp" | "http" | "h2" => {
            tracing::warn!(
                network = %remote.network.trim(),
                "mieru node carries an xboard network field; serving mieru over TCP"
            );
            Ok(::aerion::MieruTransport::Tcp)
        }
        _ => anyhow::bail!("mieru network is not supported (expected tcp or udp)"),
    }
}

enum MieruTransportParse {
    Absent,
    Tcp,
    Udp,
    Unsupported,
}

fn parse_mieru_transport_value(value: Option<&Value>) -> MieruTransportParse {
    if value.is_some_and(|value| !crate::panel::json_value_is_enabled(value)) {
        return MieruTransportParse::Absent;
    }
    match value {
        None | Some(Value::Null) => MieruTransportParse::Absent,
        // audit19 L09: "raw" is TCP, same as the network field.
        Some(Value::String(text))
            if text.trim().is_empty()
                || text.trim().eq_ignore_ascii_case("tcp")
                || text.trim().eq_ignore_ascii_case("raw") =>
        {
            MieruTransportParse::Tcp
        }
        Some(Value::String(text)) if text.trim().eq_ignore_ascii_case("udp") => {
            MieruTransportParse::Udp
        }
        Some(Value::Object(object)) => {
            // audit19 L09: object shape must name its type and
            // carry no unknown keys; {mode: udp} silently
            // reading as TCP changed the transport.
            // audit20 L07: placeholder-valued extra keys
            // ({type:"tcp", extra:null}) are absent, not unknown.
            if object
                .iter()
                .any(|(key, value)| key != "type" && crate::panel::json_value_is_enabled(value))
            {
                return MieruTransportParse::Unsupported;
            }
            match object
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "tcp" | "raw" => MieruTransportParse::Tcp,
                "udp" => MieruTransportParse::Udp,
                _ => MieruTransportParse::Unsupported,
            }
        }
        Some(_) => MieruTransportParse::Unsupported,
    }
}

fn mieru_traffic_pattern(
    remote: &NodeConfigResponse,
) -> anyhow::Result<Option<::aerion::MieruTrafficPattern>> {
    ::aerion::MieruTrafficPattern::parse_pair(
        Some(remote.traffic_pattern.trim()).filter(|value| !value.is_empty()),
        Some(remote.nonce_pattern.trim()).filter(|value| !value.is_empty()),
    )
    .context("parse Mieru traffic pattern")
}

fn value_to_u64(value: &Value) -> anyhow::Result<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .context("value must be a non-negative integer"),
        Value::String(text) => text.trim().parse::<u64>().context("parse decimal integer"),
        _ => bail!("value must be a number or decimal string"),
    }
}

pub(super) fn ignore_unsupported_field(protocol: &str, field: &str, configured: bool) {
    // Warn once per (protocol, field) per process (audit14
    // L-17): reject_unimplemented runs before the fingerprint
    // gate on every sync, so unchanged configs re-warned the
    // same fields every poll.
    use std::collections::HashSet;
    use std::sync::Mutex;
    static WARNED: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);
    if !configured {
        return;
    }
    // audit20 L08: bounded field identity.
    let field_id = if field.len() > 128 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        field.hash(&mut hasher);
        format!(
            "{}…(len {}, hash {:016x})",
            field.chars().take(64).collect::<String>(),
            field.len(),
            hasher.finish()
        )
    } else {
        field.to_string()
    };
    let field = field_id.as_str();
    // audit21 L07: warn after dropping the lock.
    let action = {
        let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
        let set = warned.get_or_insert_with(HashSet::new);
        if set.len() >= 1024 && !set.contains(&(protocol.to_string(), field.to_string())) {
            if set.insert(("__cap__".to_string(), "__cap__".to_string())) {
                1
            } else {
                0
            }
        } else if set.insert((protocol.to_string(), field.to_string())) {
            2
        } else {
            0
        }
    };
    match action {
        1 => warn!("unsupported panel field warn dedupe cap reached; further fields suppressed"),
        2 => warn!(protocol, field, "ignoring unsupported panel field"),
        _ => {}
    }
}

fn configured_value(value: Option<&Value>) -> bool {
    value.is_some_and(crate::panel::json_value_is_enabled)
}

/// Explicit disable spellings only: an absent/empty
/// `udp_relay_mode` means UDP relay is on (panel default, xbnode
/// inbound shape, and the flux builder's convention).
fn is_disabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no" | "none" | "disabled" | "disable"
    )
}

fn vless_tls_enabled(remote: &NodeConfigResponse) -> bool {
    remote.tls_mode() != 0
}

pub(super) fn protocol_requires_listener_user_reload(protocol: ProtocolKind) -> bool {
    matches!(
        protocol,
        ProtocolKind::Mieru
            | ProtocolKind::Naive
            | ProtocolKind::Shadowsocks
            | ProtocolKind::Socks
            | ProtocolKind::Http
            | ProtocolKind::Tuic
            | ProtocolKind::Vmess
    )
}

#[cfg(test)]
pub(super) fn credentials_changed(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    previous_users: &[PanelUser],
    current_users: &[PanelUser],
) -> bool {
    let new_creds = match core_users(protocol, remote, current_users) {
        Ok(users) => users,
        Err(_) => return true,
    };
    credentials_changed_from(protocol, remote, previous_users, current_users, &new_creds)
}

/// Same check with the new core-user set already computed by the
/// caller, so a user sync does not derive every credential
/// (Shadowsocks key material included) twice.
fn credentials_changed_from(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    previous_users: &[PanelUser],
    current_users: &[PanelUser],
    new_creds: &[::aerion::core::CoreUser],
) -> bool {
    // TUIC's core credential is only the uuid, but the listener
    // config carries uuid:password — a password-only rotation
    // must still reload the listener or the old password stays
    // valid indefinitely.
    if protocol == ProtocolKind::Tuic {
        let pairs = |users: &[PanelUser]| {
            let mut pairs: Vec<(i64, String, String)> = users
                .iter()
                .map(|u| (u.id, u.uuid.trim().to_string(), u.password.clone()))
                .collect();
            pairs.sort();
            pairs
        };
        if pairs(previous_users) != pairs(current_users) {
            return true;
        }
    }
    let old_creds = match core_users(protocol, remote, previous_users) {
        Ok(users) => users,
        Err(_) => return true,
    };
    if old_creds.len() != new_creds.len() {
        return true;
    }
    let mut old_pairs: Vec<(&str, &str)> = old_creds
        .iter()
        .map(|u| (u.id.as_str(), u.credential.as_str()))
        .collect();
    let mut new_pairs: Vec<(&str, &str)> = new_creds
        .iter()
        .map(|u| (u.id.as_str(), u.credential.as_str()))
        .collect();
    old_pairs.sort_unstable();
    new_pairs.sort_unstable();
    old_pairs != new_pairs
}

async fn file_fingerprint(path: &std::path::Path) -> Option<[u8; 32]> {
    // Content hash, not (len, mtime): a same-length cert swap
    // with preserved mtime (cp -p / tar restore) must reload.
    // Cert/key files are small and this runs on the asset tick.
    use sha2::{Digest, Sha256};
    // audit23 L14: capped regular-file read like the cert/key
    // load itself -- a huge file or FIFO at this path must not
    // be read whole / block the refresh tick.
    // audit24 L06: oversize files fingerprint by (len, capped
    // prefix) instead of None, so swapping two different
    // oversize files still triggers a reload attempt (the load
    // itself stays capped and rejects them).
    let (len, bytes) = crate::file_read::read_prefix_capped(path, crate::file_read::MAX_CERT_BYTES)
        .await
        .ok()?;
    let mut hasher = Sha256::new();
    hasher.update(len.to_be_bytes());
    hasher.update(&bytes);
    Some(hasher.finalize().into())
}

async fn collect_watched_tls_files(config: &BuiltServerConfig) -> Vec<(PathBuf, Option<[u8; 32]>)> {
    // File-backed identities must be watched for every TLS listener. Inline and
    // generated identities have empty paths and are deliberately excluded.
    let mut paths = Vec::new();
    let mut add_pair = |cert: Option<&PathBuf>, key: Option<&PathBuf>| {
        for path in [cert, key].into_iter().flatten() {
            if !path.as_os_str().is_empty() && !paths.contains(path) {
                paths.push(path.clone());
            }
        }
    };
    match config {
        BuiltServerConfig::Anytls(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Hysteria(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Hysteria2(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Http(cfg) if cfg.tls => {
            add_pair(Some(&cfg.cert_path), Some(&cfg.key_path));
        }
        BuiltServerConfig::Naive(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Trojan(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Tuic(cfg) => add_pair(Some(&cfg.cert_path), Some(&cfg.key_path)),
        BuiltServerConfig::Vless(cfg) if cfg.tls => {
            add_pair(Some(&cfg.cert_path), Some(&cfg.key_path));
        }
        BuiltServerConfig::Vmess(cfg) if cfg.tls => {
            add_pair(cfg.cert_path.as_ref(), cfg.key_path.as_ref());
        }
        BuiltServerConfig::Flux(cfg) => {
            for listener in &cfg.listeners {
                if let Some(material) = &listener.tls_material {
                    add_pair(material.cert_path.as_ref(), material.key_path.as_ref());
                }
            }
        }
        BuiltServerConfig::Mieru(_)
        | BuiltServerConfig::Shadowsocks(_)
        | BuiltServerConfig::Socks(_)
        | BuiltServerConfig::Http(_)
        | BuiltServerConfig::Sudoku(_)
        | BuiltServerConfig::Vless(_)
        | BuiltServerConfig::Vmess(_) => {}
    }
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let fp = file_fingerprint(&path).await;
        out.push((path, fp));
    }
    out
}

#[cfg(test)]
mod tests;
