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

type WatchedTlsFiles = Vec<(PathBuf, Option<(u64, SystemTime)>)>;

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
    last_traffic: Mutex<HashMap<String, [u64; 2]>>,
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
            .expect("config fingerprint lock poisoned")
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
            .expect("users fingerprint lock poisoned")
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
        self.accounting.replace_users(users);
        {
            let mut guard = self.users.write().await;
            *guard = users.to_vec();
        }

        let result = self.apply_replaced_users(&previous_users, users).await;
        if let Err(error) = &result {
            warn!(
                protocol = self.protocol.as_str(),
                error = %format!("{error:#}"),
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
        self.last_traffic
            .lock()
            .expect("Aerion traffic lock poisoned")
            .retain(|uid, _| active.contains(uid));
        if result.is_ok() {
            *self
                .applied_users_fingerprint
                .lock()
                .expect("users fingerprint lock poisoned") = Some(fingerprint);
        }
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
        if inner.is_some() {
            if protocol_requires_listener_user_reload(self.protocol)
                && credentials_changed_from(self.protocol, &remote, previous_users, &core_users)
            {
                info!(
                    protocol = self.protocol.as_str(),
                    "user credentials changed for protocol requiring listener restart; restarting runtime"
                );
                drop(inner);
                return self.restart().await;
            }
            self.core.replace_users(core_users)?;
            return Ok(());
        }
        drop(inner);
        self.restart().await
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
            .expect("watched TLS files lock poisoned")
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
            let mut last = self.last_geo_check.lock().expect("geo check lock poisoned");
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
            }
        }
    }

    fn install_router(&self, built: crate::routing::BuiltRouter) {
        self.core.set_server_router(Some(built.router));
        let old = self
            .outbound_tasks
            .lock()
            .expect("outbound tasks lock poisoned")
            .replace(built.tasks);
        // Abort the replaced router's whole task tree, in-flight
        // per-connection children included (see TaskRegistry).
        if let Some(old) = old {
            old.abort_all();
        }
    }

    fn clear_router(&self) {
        self.core.set_server_router(None);
        let old = std::mem::take(
            &mut *self
                .outbound_tasks
                .lock()
                .expect("outbound tasks lock poisoned"),
        );
        if let Some(old) = old {
            old.abort_all();
        }
    }

    pub async fn flush_traffic(&self) -> anyhow::Result<()> {
        // Snapshot and baseline diff are one critical section.
        // Taking the snapshot before the baseline lock let two
        // concurrent flushes diff the same cumulative counters
        // against the same baseline and double-count.
        let _flush_guard = self.flush_lock.lock().await;
        let snapshots = self.core.take_traffic_snapshot().await;
        let mut last = self
            .last_traffic
            .lock()
            .expect("Aerion traffic lock poisoned");
        account_traffic_snapshots(&snapshots, &mut last, |uid, upload, download| {
            self.accounting.record_traffic(uid, upload, download);
        })
    }

    pub async fn snapshot_alive(&self) -> anyhow::Result<HashMap<i64, Vec<String>>> {
        let mut alive = HashMap::new();
        for snapshot in self.core.snapshot().await {
            if snapshot.online_ip_list.is_empty() {
                continue;
            }
            let uid = snapshot
                .user_id
                .parse::<i64>()
                .with_context(|| format!("parse Aerion user id {}", snapshot.user_id))?;
            let mut ips = snapshot
                .online_ip_list
                .into_iter()
                .map(|ip| ::aerion::core::normalize_device_ip_str(&ip))
                .collect::<Vec<_>>();
            ips.sort();
            ips.dedup();
            alive.insert(uid, ips);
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
        if let Some(server) = inner.as_ref() {
            ensure!(
                !server.handles.iter().any(|handle| handle.is_finished()),
                "protocol listener exited during configuration change"
            );
        }
        Ok(())
    }

    async fn restart(&self) -> anyhow::Result<()> {
        let remote = self.remote.read().await.clone();
        let Some(remote) = remote else {
            return Ok(());
        };
        let users = self.users.read().await.clone();
        let mut inner = self.inner.lock().await;
        self.apply_locked(&mut inner, remote, users).await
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
                .expect("watched TLS files lock poisoned")
                .clear();
            self.core.replace_users(Vec::new())?;
            *self
                .applied_config_fingerprint
                .lock()
                .expect("config fingerprint lock poisoned") = Some(config_fingerprint(&remote));
            *self.remote.write().await = Some(remote);
            *self.applied.write().await = None;
            return Ok(());
        }

        let config = build_server_config(self.protocol, &remote, &users).await?;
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
        // Bind probe when the listen address changes: an occupied
        // new port fails here, before the old listener is stopped.
        let applied = self.applied.read().await.clone();
        if let Some((applied_remote, _)) = &applied
            && listen_key(applied_remote) != listen_key(&remote)
            && let Err(error) = probe_bind(self.protocol, &remote).await
        {
            built_router.abort();
            return Err(error.context("new listen address is not bindable; keeping old listener"));
        }

        self.stop_listeners_locked(inner, self.protocol == ProtocolKind::Flux)
            .await;
        let spawn_result = spawn_running_server(
            self.protocol,
            config,
            self.core.clone(),
            self.flux_state.clone(),
        )
        .and_then(|server| {
            // Install router/users only around a spawned listener;
            // verification below decides whether it stays.
            self.install_router(built_router);
            self.core.replace_users(core_users)?;
            Ok(server)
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
            .expect("watched TLS files lock poisoned") = watched;
        *self
            .applied_config_fingerprint
            .lock()
            .expect("config fingerprint lock poisoned") = Some(config_fingerprint(&remote));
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
            let config = build_server_config(self.protocol, &remote, &users).await?;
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
            let mut server = spawn_running_server(
                self.protocol,
                config,
                self.core.clone(),
                self.flux_state.clone(),
            )?;
            self.install_router(built_router);
            self.core.replace_users(core_users)?;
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
                    .expect("watched TLS files lock poisoned") = watched;
                // Serving users are the applied ones again; reset
                // desired-state bookkeeping so the next sync
                // retries the failed change instead of diffing
                // against users that never took effect.
                *self
                    .applied_users_fingerprint
                    .lock()
                    .expect("users fingerprint lock poisoned") = Some(users_fingerprint(&users));
                *self.users.write().await = users;
                *self
                    .applied_config_fingerprint
                    .lock()
                    .expect("config fingerprint lock poisoned") = Some(config_fingerprint(&remote));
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
                    .expect("config fingerprint lock poisoned") = None;
                *self
                    .applied_users_fingerprint
                    .lock()
                    .expect("users fingerprint lock poisoned") = None;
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
            .expect("config fingerprint lock poisoned") = None;
        self.clear_router();
    }

    async fn stop_listeners_locked(
        &self,
        inner: &mut Option<RunningServer>,
        preserve_sessions: bool,
    ) {
        let old = inner.take();
        if let Some(old) = old {
            if let Some(stop) = &old.stop {
                stop.stop();
            }
            if !preserve_sessions {
                self.core.cancel_all_sessions();
            }
            for mut handle in old.handles {
                if old.stop.is_some()
                    && let Ok(res) = tokio::time::timeout(Duration::from_secs(2), &mut handle).await
                {
                    match res {
                        Err(error) if !error.is_cancelled() => {
                            error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                        }
                        Ok(Err(error)) => {
                            error!(protocol = self.protocol.as_str(), %error, "Aerion server exited with error");
                        }
                        _ => {}
                    }
                    continue;
                }
                handle.abort();
                if let Err(error) = handle.await
                    && !error.is_cancelled()
                {
                    error!(protocol = self.protocol.as_str(), %error, "Aerion server task join failed during stop");
                }
            }
        }
    }
}

/// SHA-256 over the `Debug` rendering, streamed into the
/// hasher so no full-size string is allocated. `NodeConfigResponse`
/// has no `Serialize` derive; Debug covers every field, and any
/// ordering nondeterminism inside `Value` maps can only cause a
/// false "changed" (one extra restart), never a false "same".
fn config_fingerprint(remote: &NodeConfigResponse) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    struct HasherWriter(Sha256);
    impl std::fmt::Write for HasherWriter {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0.update(text.as_bytes());
            Ok(())
        }
    }
    let mut writer = HasherWriter(Sha256::new());
    let _ = write!(writer, "{remote:?}");
    format!("{:x}", writer.0.finalize())
}

/// SHA-256 over every user field that can affect the core or
/// accounting, hashed field-by-field without cloning the set.
/// Order-sensitive on purpose: a reordered list is treated as
/// changed (full replacement), the safe direction.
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
        for hint in [
            &user.near_quota,
            &user.remaining_bytes,
            &user.quota_bytes,
            &user.remaining_ratio,
            &user.remaining_percent,
        ] {
            match hint {
                Some(value) => {
                    hasher.update([1u8]);
                    hasher.update(value.to_string().as_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
    }
    format!("{:x}", hasher.finalize())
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
fn account_traffic_snapshots(
    snapshots: &[::aerion::core::TrafficSnapshot],
    last: &mut HashMap<String, [u64; 2]>,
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
    // flush (10s track tick) was pure allocation churn.
    let active = snapshots
        .iter()
        .map(|snapshot| snapshot.user_id.as_str())
        .collect::<HashSet<_>>();
    let mut errors: Vec<String> = Vec::new();
    for (snapshot, uid) in snapshots.iter().zip(parsed) {
        let uid = match uid {
            Ok(uid) => uid,
            Err(user_id) => {
                errors.push(format!(
                    "parse Aerion user id {user_id} ({} upload / {} download bytes unaccounted)",
                    snapshot.upload_bytes, snapshot.download_bytes
                ));
                continue;
            }
        };
        let previous = match last.get_mut(&snapshot.user_id) {
            Some(previous) => previous,
            None => last.entry(snapshot.user_id.clone()).or_insert([0, 0]),
        };
        // Counter reset (user removed and re-added with a fresh
        // state, or retired final followed by the new state in
        // the same snapshot): the whole current value is new
        // traffic, not zero.
        let upload = counter_delta(snapshot.upload_bytes, previous[0]);
        let download = counter_delta(snapshot.download_bytes, previous[1]);
        previous[0] = snapshot.upload_bytes;
        previous[1] = snapshot.download_bytes;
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

/// Delta between cumulative counters, treating a decrease as a
/// counter reset (fresh user state): the whole current value is
/// new traffic.
fn counter_delta(current: u64, previous: u64) -> u64 {
    if current >= previous {
        current - previous
    } else {
        current
    }
}

fn listen_key(remote: &NodeConfigResponse) -> (String, u16) {
    (effective_listen_ip(remote), remote.server_port)
}

/// Try binding the candidate listen address without disturbing
/// the running listener. Only called when the address changed,
/// so the old listener cannot be the thing occupying it.
async fn probe_bind(protocol: ProtocolKind, remote: &NodeConfigResponse) -> anyhow::Result<()> {
    let ip = effective_listen_ip(remote)
        .parse::<IpAddr>()
        .with_context(|| format!("parse listen ip {}", effective_listen_ip(remote)))?;
    let addr = SocketAddr::new(ip, remote.server_port);
    let udp = matches!(protocol, ProtocolKind::Hysteria | ProtocolKind::Tuic)
        || (protocol == ProtocolKind::Shadowsocks && remote.network.eq_ignore_ascii_case("udp"));
    if protocol == ProtocolKind::Flux {
        return Ok(()); // multi-listener; rollback covers failures
    }
    if udp {
        tokio::net::UdpSocket::bind(addr)
            .await
            .with_context(|| format!("bind udp {addr}"))?;
    } else {
        tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind tcp {addr}"))?;
    }
    Ok(())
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
) -> anyhow::Result<BuiltServerConfig> {
    match protocol {
        ProtocolKind::Anytls => build_anytls_config(remote, users).await,
        ProtocolKind::Flux => flux::build_config(remote, users).await,
        ProtocolKind::Hysteria => build_hysteria_config(remote, users).await,
        ProtocolKind::Mieru => build_mieru_config(remote, users),
        ProtocolKind::Sudoku => {
            let options = serde_json::from_value::<::aerion::SudokuOptions>(
                remote
                    .sudoku
                    .clone()
                    .context("Sudoku node is missing sudoku settings")?,
            )?;
            options.validate()?;
            let (key, users) = split_primary(credentials_for_server(protocol, users)?)?;
            Ok(BuiltServerConfig::Sudoku(::aerion::SudokuServerConfig {
                listen: effective_listen_ip(remote)
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, remote.server_port))?,
                key,
                users,
                options,
            }))
        }
        ProtocolKind::Naive => build_naive_config(remote, users).await,
        ProtocolKind::Shadowsocks => shadowsocks::build_config(remote, users),
        ProtocolKind::Socks => build_socks_config(remote, users),
        ProtocolKind::Http => build_http_config(remote, users).await,
        ProtocolKind::Trojan => build_trojan_config(remote, users).await,
        ProtocolKind::Tuic => build_tuic_config(remote, users).await,
        ProtocolKind::Vless => build_vless_config(remote, users).await,
        ProtocolKind::Vmess => build_vmess_config(remote, users).await,
    }
}

async fn build_anytls_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
) -> anyhow::Result<BuiltServerConfig> {
    require_tcp_network(remote, "AnyTLS")?;
    let tls = tls_config(remote)?;
    ensure!(
        tls.reality.is_none(),
        "REALITY settings are not valid for AnyTLS nodes"
    );
    ignore_unsupported_field("anytls", "alpn", !tls.alpn.is_empty());
    let identity = aerion_tls_identity(&tls, "AnyTLS").await?;
    Ok(BuiltServerConfig::Anytls(::aerion::ServerConfig {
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
) -> anyhow::Result<BuiltServerConfig> {
    match hysteria_version(remote)? {
        1 => build_hysteria1_config(remote, users).await,
        _ => build_hysteria2_config(remote, users).await,
    }
}

async fn build_hysteria1_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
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
    ensure!(auth_timeout > 0, "hysteria auth timeout must be positive");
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
                && !remote.obfs_password.trim().is_empty()
                && !remote.obfs_password.trim().eq_ignore_ascii_case("xplus");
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
        listen: listen_addr(remote)?,
        username: String::new(),
        password: String::new(),
        users,
        mtu: 0,
        user_hint_mandatory: false,
        transport: mieru_underlay(remote),
        traffic_pattern: mieru_traffic_pattern(remote)?,
    }))
}

async fn build_naive_config(
    remote: &NodeConfigResponse,
    users: &[PanelUser],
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
    for item in network.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()) {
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
            let password = user.password.trim();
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
    let multiplex = parse_multiplex(remote)?;
    if multiplex.enabled {
        ignore_unsupported_field(
            protocol,
            "multiplex",
            !matches!(protocol, "vless" | "vmess" | "trojan"),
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
    }
    Ok(options)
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
    let object = remote.network_settings.as_ref().and_then(Value::as_object);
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
                Some(Value::String(text)) => Some(
                    serde_json::from_str::<Value>(text)
                        .context("parse XHTTP network_settings.extra JSON string")?,
                ),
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
    let Some(headers) = object
        .and_then(|object| object.get("headers"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    headers
        .iter()
        .filter_map(|(key, value)| value_to_string(value).map(|value| (key.clone(), value)))
        .collect()
}

fn header_value(object: Option<&Map<String, Value>>, name: &str) -> Option<String> {
    headers(object)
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
    let heartbeat = heartbeat
        .parse::<u64>()
        .context("parse heartbeat interval seconds")?;
    ensure!(heartbeat > 0, "heartbeat interval must be positive");
    Ok(heartbeat)
}

fn hysteria2_obfs(remote: &NodeConfigResponse) -> anyhow::Result<(Option<String>, Option<String>)> {
    let xboard_obfs = remote.is_obfs;
    let Some(obfs) = remote.obfs.as_ref() else {
        if xboard_obfs {
            let mut password = remote.obfs_password.trim();
            if password.is_empty() {
                password = remote.server_key.trim();
            }
            ensure!(
                !password.is_empty(),
                "HY2 salamander obfs password is required"
            );
            return Ok((Some("salamander".to_string()), Some(password.to_string())));
        }
        ensure!(
            remote.obfs_password.trim().is_empty(),
            "HY2 obfs password requires salamander obfs"
        );
        return Ok((None, None));
    };
    if !crate::panel::json_value_is_enabled(obfs) {
        ensure!(!xboard_obfs, "HY2 is_obfs requires salamander obfs");
        ensure!(
            remote.obfs_password.trim().is_empty(),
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
    let mut password = remote.obfs_password.trim();
    if password.is_empty() {
        password = remote.server_key.trim();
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

fn mieru_underlay(remote: &NodeConfigResponse) -> ::aerion::MieruTransport {
    match parse_mieru_transport_value(remote.transport.as_ref()) {
        MieruTransportParse::Tcp => return ::aerion::MieruTransport::Tcp,
        MieruTransportParse::Udp => return ::aerion::MieruTransport::Udp,
        MieruTransportParse::Absent => {}
        MieruTransportParse::Unsupported => {
            ignore_unsupported_field("mieru", "transport", true);
        }
    }
    match remote.network.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => ::aerion::MieruTransport::Tcp,
        "udp" => ::aerion::MieruTransport::Udp,
        _ => {
            ignore_unsupported_field("mieru", "network", true);
            ::aerion::MieruTransport::Tcp
        }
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
        Some(Value::String(text))
            if text.trim().is_empty() || text.trim().eq_ignore_ascii_case("tcp") =>
        {
            MieruTransportParse::Tcp
        }
        Some(Value::String(text)) if text.trim().eq_ignore_ascii_case("udp") => {
            MieruTransportParse::Udp
        }
        Some(Value::Object(object)) => match object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "tcp" => MieruTransportParse::Tcp,
            "udp" => MieruTransportParse::Udp,
            _ => MieruTransportParse::Unsupported,
        },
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
    if configured {
        warn!(protocol, field, "ignoring unsupported panel field");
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
        "0" | "false" | "off" | "no" | "none" | "disabled"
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
    credentials_changed_from(protocol, remote, previous_users, &new_creds)
}

/// Same check with the new core-user set already computed by the
/// caller, so a user sync does not derive every credential
/// (Shadowsocks key material included) twice.
fn credentials_changed_from(
    protocol: ProtocolKind,
    remote: &NodeConfigResponse,
    previous_users: &[PanelUser],
    new_creds: &[::aerion::core::CoreUser],
) -> bool {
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

async fn file_fingerprint(path: &std::path::Path) -> Option<(u64, SystemTime)> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    Some((meta.len(), modified))
}

async fn collect_watched_tls_files(
    config: &BuiltServerConfig,
) -> Vec<(PathBuf, Option<(u64, SystemTime)>)> {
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
