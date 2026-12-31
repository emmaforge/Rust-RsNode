//! Authenticated panel configuration updates and recoverable panel migration.
use crate::{
    config::{AppConfig, PanelConfig},
    panel::MachinePanelClient,
    protocols::ProtocolKind,
    runtime::MachineRuntime,
};
use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{fs, io::AsyncWriteExt};
use tracing::{error, info, warn};

#[derive(Clone, Deserialize)]
pub struct ManagedConfiguration {
    pub revision: u64,
    pub config: AppConfig,
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    source: PanelConfig,
    revision: u64,
    status: String,
    message: String,
}

/// Durable highest-applied managed revision, persisted next to
/// the instance config (`<config>.managed-revision.json`, 0600;
/// sources are stored as key-less identities, see
/// `same_revision_source`). The receipt alone was not
/// enough: once delivered it is deleted, so after a restart an
/// old revision replayed by the panel (with a different
/// candidate) applied again. This file is never deleted on
/// delivery; it only moves forward.
///
/// One floor PER SOURCE panel binding: migrating A -> B -> A
/// must not forget A's floor (the single-source form overwrote
/// it, so a replayed old A revision applied again after the
/// round trip). The legacy `source`/`highest_applied` fields
/// mirror the most recent entry so an older binary still reads
/// a usable single floor; `entries` is authoritative here.
#[derive(Serialize, Deserialize)]
struct RevisionState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<PanelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    highest_applied: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<RevisionEntry>,
}

#[derive(Serialize, Deserialize)]
struct RevisionEntry {
    source: PanelConfig,
    highest_applied: u64,
}

/// Bound on remembered source bindings; panel migrations are
/// rare, so 16 floors is generous. Oldest evicted first.
const MAX_REVISION_SOURCES: usize = 16;

/// Source identity for revision floors: panel type + normalized
/// API endpoint + machine/node binding — deliberately NOT the
/// panel key. Keying floors on the full `PanelConfig` meant a
/// panel token rotation silently reset replay protection (the
/// rotated binding no longer matched its floor), and the
/// persisted state file carried the key in plaintext. The
/// receipt still carries the full binding (it must deliver
/// after a migration); only floors use this identity.
fn same_revision_source(a: &PanelConfig, b: &PanelConfig) -> bool {
    a.panel_type == b.panel_type
        && a.machine_id == b.machine_id
        && a.node_id == b.node_id
        && normalized_panel_api(&a.api) == normalized_panel_api(&b.api)
}

/// audit29 L04: percent-encoded unreserved characters decode
/// (%7e == ~, %41 == A in a path; host letters lowercase),
/// reserved escapes stay encoded with uppercase hex -- the
/// same rule the shell instance-id normalization applies.
fn decode_unreserved_escapes(input: &str, lowercase_decoded: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            let ch = (hi * 16 + lo) as u8 as char;
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '~') {
                out.push(if lowercase_decoded {
                    ch.to_ascii_lowercase()
                } else {
                    ch
                });
            } else {
                out.push('%');
                out.push_str(&format!("{:02X}", hi * 16 + lo));
            }
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn normalized_panel_api(api: &str) -> String {
    let trimmed = api.trim().trim_end_matches('/');
    match reqwest::Url::parse(trimmed) {
        Ok(url) => {
            let mut normalized = format!("{}://", url.scheme());
            if let Some(host) = url.host_str() {
                // audit28 L01: trailing-dot host spelling must
                // not fork the revision floor.
                let host = decode_unreserved_escapes(
                    host.to_ascii_lowercase().trim_end_matches('.'),
                    true,
                );
                normalized.push_str(&host);
            }
            if let Some(port) = url.port() {
                normalized.push_str(&format!(":{port}"));
            }
            // Collapse duplicate slashes; Url already removed
            // dot segments and userinfo.
            let mut path = String::new();
            for segment in url.path().split('/').filter(|s| !s.is_empty()) {
                path.push('/');
                path.push_str(&decode_unreserved_escapes(segment, false));
            }
            normalized.push_str(&path);
            normalized
        }
        // audit29 L04: parse failure must not lowercase the
        // whole string (path case is significant; /API and
        // /api are different panels and must not share a
        // floor). Lowercase scheme+host only.
        Err(_) => match trimmed.split_once("://") {
            Some((scheme, rest)) => {
                let (host, path) = match rest.split_once('/') {
                    Some((h, p)) => (h, format!("/{p}")),
                    None => (rest, String::new()),
                };
                format!(
                    "{}://{}{}",
                    scheme.to_ascii_lowercase(),
                    host.to_ascii_lowercase().trim_end_matches('.'),
                    path
                )
            }
            None => trimmed.to_string(),
        },
    }
}

/// The binding as persisted in revision state: identity fields
/// only, key cleared so the state file holds no secret.
fn revision_source_identity(source: &PanelConfig) -> PanelConfig {
    PanelConfig {
        key: String::new(),
        node_type: String::new(),
        allow_insecure_panel: false,
        ..source.clone()
    }
}

/// A persisted floor source is usable if its identity fields
/// name exactly one binding; the key is not part of identity
/// (older state files carry one, newer ones do not).
fn revision_source_usable(source: &PanelConfig) -> bool {
    !source.api.trim().is_empty()
        && (source.machine_id > 0) != source.node_id.is_some_and(|id| id > 0)
}

async fn load_revision_state(path: &Path) -> Vec<(PanelConfig, u64)> {
    let raw = match crate::file_read::read_capped(path, crate::file_read::MAX_RECEIPT_BYTES).await {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            error!(%error, "managed revision state unreadable; replay floor not restored");
            return Vec::new();
        }
    };
    let state = match serde_json::from_slice::<RevisionState>(&raw) {
        Ok(state) => state,
        Err(error) => {
            error!(%error, "managed revision state corrupt; replay floor not restored");
            return Vec::new();
        }
    };
    let mut floors: Vec<(PanelConfig, u64)> = Vec::new();
    let mut push = |source: PanelConfig, highest: u64| {
        if !revision_source_usable(&source) {
            warn!("ignoring invalid source in managed revision state");
            return;
        }
        if let Some((_, existing)) = floors
            .iter_mut()
            .find(|(panel, _)| same_revision_source(panel, &source))
        {
            *existing = (*existing).max(highest);
        } else {
            floors.push((source, highest));
        }
    };
    // Legacy single-source form first; entries then merge over it.
    if let (Some(source), Some(highest)) = (state.source, state.highest_applied) {
        push(source, highest);
    }
    for entry in state.entries {
        push(entry.source, entry.highest_applied);
    }
    floors
}

/// Persist every source floor. Returns success so the caller
/// can escalate and retry: a silently unwritten floor means
/// replay protection is process-local, and a restart in that
/// window re-admits old revisions.
async fn save_revision_state(path: &Path, floors: &[(PanelConfig, u64)]) -> bool {
    let state = RevisionState {
        source: floors
            .last()
            .map(|(source, _)| revision_source_identity(source)),
        highest_applied: floors.last().map(|(_, highest)| *highest),
        entries: floors
            .iter()
            .map(|(source, highest)| RevisionEntry {
                source: revision_source_identity(source),
                highest_applied: *highest,
            })
            .collect(),
    };
    match serde_json::to_vec(&state) {
        Ok(bytes) => match write_atomic_private(path, &bytes).await {
            Ok(()) => true,
            Err(error) => {
                warn!(%error, "could not persist managed revision state; replay protection is process-local until this succeeds");
                false
            }
        },
        Err(error) => {
            warn!(%error, "could not serialize managed revision state");
            false
        }
    }
}

/// Escalation for revision-state persistence failures: first
/// failure warns, repeated failures log at error level (and
/// keep retrying every sync tick via `pending`) instead of one
/// warn that scrolls away while the floor stays unwritten.
#[derive(Default)]
struct RevisionPersist {
    pending: bool,
    consecutive_failures: u32,
}

impl RevisionPersist {
    /// Record one save attempt; returns the log severity to
    /// emit (`None` = stay quiet this attempt).
    fn note_result(&mut self, success: bool) -> Option<PersistLog> {
        if success {
            let recovered = self.consecutive_failures > 0;
            self.pending = false;
            self.consecutive_failures = 0;
            return recovered.then_some(PersistLog::Recovered);
        }
        self.pending = true;
        self.consecutive_failures += 1;
        match self.consecutive_failures {
            1 => Some(PersistLog::Warn),
            // Escalate once persistence is clearly stuck, then
            // re-alarm every 10 ticks (~5min) without spamming.
            n if n == 3 || n % 10 == 0 => Some(PersistLog::Error),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PersistLog {
    Warn,
    Error,
    Recovered,
}

fn log_persist_result(persist: &mut RevisionPersist, success: bool) {
    match persist.note_result(success) {
        Some(PersistLog::Warn) => {
            warn!("managed revision floor not durable; will retry every sync tick")
        }
        Some(PersistLog::Error) => error!(
            failures = persist.consecutive_failures,
            "managed revision floor STILL not durable; replay protection is process-local and a restart re-admits old revisions — fix the config directory writability"
        ),
        Some(PersistLog::Recovered) => {
            info!("managed revision floor persisted again; replay protection durable")
        }
        None => {}
    }
}

/// Remembers which managed-configuration revision this process
/// has already applied (and which revision it already warned
/// about for YAML configs), keyed by the source panel binding.
///
/// Without this, the sync loop re-applied the panel's desired
/// revision every 30s forever: once the receipt was delivered
/// and deleted, nothing recorded that the revision was done, so
/// each tick found candidate == current, logged "panel
/// configuration applied and saved", rewrote the receipt and
/// redelivered it. A revision is only skipped while the
/// candidate still matches the running configuration — if the
/// operator edits the local config afterwards, the same
/// revision is applied again instead of being gated away. A
/// NEW revision always applies. Failed revisions are not
/// recorded: they keep retrying on the next tick.
#[derive(Default)]
struct ManagedRevisionTracker {
    applied: Option<(PanelConfig, u64)>,
    yaml_warned: Option<(PanelConfig, u64)>,
    /// Highest revision ever applied per source binding: older
    /// revisions are replays/rollbacks and must not re-apply.
    /// One floor per source — recording panel B must not erase
    /// panel A's floor.
    highest_applied: Vec<(PanelConfig, u64)>,
    /// Failed revision + attempt count + earliest retry. A bad
    /// revision previously re-ran switch() every 30s, shutting
    /// down every node each time (traffic flap forever).
    failed: Option<(PanelConfig, u64, u32, std::time::Instant)>,
    /// Hash of a local edit that failed to apply; skipped until
    /// the file content changes (same anti-flap reason).
    failed_local: Option<(String, u32, std::time::Instant)>,
}

fn retry_delay(attempts: u32) -> Duration {
    // 30s, 60s, 120s, ... capped at 30min.
    Duration::from_secs((30u64 << attempts.min(6)).min(1800))
}

impl ManagedRevisionTracker {
    fn already_applied(
        &self,
        source: &PanelConfig,
        revision: u64,
        candidate_matches_current: bool,
    ) -> bool {
        candidate_matches_current
            && self.applied.as_ref().is_some_and(|(panel, applied)| {
                same_revision_source(panel, source) && *applied == revision
            })
    }

    fn record_applied(&mut self, source: PanelConfig, revision: u64) {
        self.raise_floor(source.clone(), revision);
        self.applied = Some((source, revision));
        self.failed = None;
    }

    /// Seed the replay floor from durable state (receipt or the
    /// persisted revision file) without marking the revision as
    /// the currently-applied one: after a restart the panel may
    /// legitimately re-send the highest revision itself, but
    /// anything older is a replay.
    fn seed_highest(&mut self, source: PanelConfig, revision: u64) {
        self.raise_floor(source, revision);
    }

    fn raise_floor(&mut self, source: PanelConfig, revision: u64) {
        if let Some((_, highest)) = self
            .highest_applied
            .iter_mut()
            .find(|(panel, _)| same_revision_source(panel, &source))
        {
            *highest = (*highest).max(revision);
            return;
        }
        self.highest_applied.push((source, revision));
        while self.highest_applied.len() > MAX_REVISION_SOURCES {
            self.highest_applied.remove(0);
        }
    }

    fn highest_applied(&self) -> &[(PanelConfig, u64)] {
        &self.highest_applied
    }

    fn is_replay(&self, source: &PanelConfig, revision: u64) -> bool {
        self.highest_applied
            .iter()
            .any(|(panel, highest)| same_revision_source(panel, source) && revision < *highest)
    }

    fn failure_backoff_active(&self, source: &PanelConfig, revision: u64) -> bool {
        self.failed
            .as_ref()
            .is_some_and(|(panel, failed, _, retry_at)| {
                same_revision_source(panel, source)
                    && *failed == revision
                    && std::time::Instant::now() < *retry_at
            })
    }

    fn record_failed(&mut self, source: PanelConfig, revision: u64) {
        let attempts = match &self.failed {
            Some((panel, failed, attempts, _))
                if same_revision_source(panel, &source) && *failed == revision =>
            {
                attempts + 1
            }
            _ => 1,
        };
        let retry_at = std::time::Instant::now() + retry_delay(attempts);
        self.failed = Some((source, revision, attempts, retry_at));
    }

    fn local_failure_backoff_active(&self, raw_hash: &str) -> bool {
        self.failed_local
            .as_ref()
            .is_some_and(|(hash, _, retry_at)| {
                hash == raw_hash && std::time::Instant::now() < *retry_at
            })
    }

    fn record_local_failed(&mut self, raw_hash: String) {
        let attempts = match &self.failed_local {
            Some((hash, attempts, _)) if *hash == raw_hash => attempts + 1,
            _ => 1,
        };
        let retry_at = std::time::Instant::now() + retry_delay(attempts);
        self.failed_local = Some((raw_hash, attempts, retry_at));
    }

    /// True the first time a revision is seen for a YAML local
    /// config (log it), false for repeats of the same revision
    /// (stay quiet instead of warning every 30s).
    fn should_warn_yaml(&mut self, source: &PanelConfig, revision: u64) -> bool {
        let already = self.yaml_warned.as_ref().is_some_and(|(panel, warned)| {
            same_revision_source(panel, source) && *warned == revision
        });
        if !already {
            self.yaml_warned = Some((source.clone(), revision));
        }
        !already
    }
}

#[derive(Debug)]
struct RollbackFailed(anyhow::Error);

impl std::fmt::Display for RollbackFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "source runtime could not be restored: {}",
            self.0
        )
    }
}

impl std::error::Error for RollbackFailed {}

fn geo_dir_for(path: &Path, config: &AppConfig) -> PathBuf {
    match &config.routing.geo_data_dir {
        Some(dir) if !dir.trim().is_empty() => {
            let dir = PathBuf::from(dir.trim());
            // Relative geo dir resolves against the config
            // directory, same as custom_config (service CWD
            // is not the config directory).
            if dir.is_relative()
                && let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                parent.join(dir)
            } else {
                dir
            }
        }
        _ => crate::routing::default_geo_dir(path),
    }
}

fn raw_hash(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}

/// Resolve operator-local relative paths (custom_config) against
/// the instance config file's directory, so services with a
/// different working directory still find them.
fn resolve_local_paths(config: &mut AppConfig, path: &Path) {
    if let Some(custom) = &config.routing.custom_config {
        let custom_path = Path::new(custom);
        if custom_path.is_relative()
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            config.routing.custom_config =
                Some(parent.join(custom_path).to_string_lossy().into_owned());
        }
    }
}

pub async fn run(path: &Path, mut config: AppConfig) -> anyhow::Result<()> {
    resolve_local_paths(&mut config, path);
    crate::acme::set_cert_state_dir(crate::acme::default_cert_dir(path));
    let mut raw =
        crate::file_read::read_to_string_capped(path, crate::file_read::MAX_CONFIG_BYTES).await?;
    let mut runtime = MachineRuntime::start(config.clone(), geo_dir_for(path, &config)).await?;
    let receipt_path = suffixed(path, ".configuration-status.json");
    let revision_state_path = suffixed(path, ".managed-revision.json");
    // A corrupt/oversize/planted receipt must not take the node
    // down (runtime already started) nor make it report to an
    // arbitrary panel: validate and drop it with a warning.
    let mut receipt: Option<Receipt> =
        match crate::file_read::read_capped(&receipt_path, crate::file_read::MAX_RECEIPT_BYTES)
            .await
        {
            Ok(raw) => match serde_json::from_slice::<Receipt>(&raw) {
                Ok(receipt)
                    if matches!(receipt.status.as_str(), "applied" | "failed")
                        && receipt.source.validate().is_ok()
                        && receipt.message.len() <= 512 =>
                {
                    Some(receipt)
                }
                Ok(_) => {
                    warn!("ignoring invalid configuration status receipt");
                    None
                }
                Err(error) => {
                    warn!(%error, "ignoring corrupt configuration status receipt");
                    None
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                warn!(%error, "ignoring unreadable configuration status receipt");
                None
            }
        };
    // Seed from a persisted receipt: a revision applied before
    // a restart (receipt not yet delivered) must not be
    // re-applied/receipted again once delivery succeeds. The
    // candidate-matches-current check in the loop keeps this
    // from gating a config that no longer matches.
    let mut revisions = ManagedRevisionTracker::default();
    if let Some(result) = &receipt
        && result.status == "applied"
    {
        revisions.record_applied(result.source.clone(), result.revision);
    }
    // Durable replay floor: survives receipt delivery/deletion
    // and process restarts. Seeding from the receipt above is
    // folded into the file too, so a receipt delivered (and
    // deleted) in this run still protects the next one.
    for (source, highest) in load_revision_state(&revision_state_path).await {
        revisions.seed_highest(source, highest);
    }
    let mut revision_persist = RevisionPersist::default();
    if !revisions.highest_applied().is_empty() {
        let saved = save_revision_state(&revision_state_path, revisions.highest_applied()).await;
        log_persist_result(&mut revision_persist, saved);
    }
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let signal = shutdown_signal();
    tokio::pin!(signal);
    info!("RsNode is running; managed configuration sync is active");

    loop {
        tokio::select! {
            result = &mut signal => {
                result?;
                return runtime.shutdown_all().await;
            }
            _ = ticker.tick() => {}
        }
        if revision_persist.pending {
            let saved =
                save_revision_state(&revision_state_path, revisions.highest_applied()).await;
            log_persist_result(&mut revision_persist, saved);
        }
        if let Some(result) = &receipt
            && deliver_receipt(result).await.is_ok()
        {
            if let Err(error) = fs::remove_file(&receipt_path).await {
                warn!(%error, "could not remove delivered configuration receipt");
            }
            receipt = None;
        }

        let local_raw =
            match crate::file_read::read_to_string_capped(path, crate::file_read::MAX_CONFIG_BYTES)
                .await
            {
                Ok(raw) => raw,
                Err(error) => {
                    warn!(%error, "cannot read local configuration; keeping active configuration");
                    continue;
                }
            };
        let mut local_config: AppConfig = match AppConfig::parse(path, &local_raw) {
            Ok(config) => config,
            Err(_) => {
                warn!("invalid local configuration; keeping active configuration");
                continue;
            }
        };
        resolve_local_paths(&mut local_config, path);
        if local_config != config && revisions.local_failure_backoff_active(&raw_hash(&local_raw)) {
            continue;
        }
        let (candidate, candidate_raw, revision) = if local_config != config {
            (local_config, local_raw, None)
        } else {
            let Some(panel) = runtime.panel() else {
                // Standalone local mode: no panel to sync from.
                continue;
            };
            let desired = match panel.managed_configuration().await {
                Ok(Some(desired)) => desired,
                Ok(None) => continue,
                Err(error) => {
                    warn!(%error, "managed configuration sync failed; keeping active configuration");
                    continue;
                }
            };
            if receipt
                .as_ref()
                .is_some_and(|r| r.source == config.panel && r.revision == desired.revision)
            {
                continue;
            }
            if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                })
            {
                // Never overwrite an operator YAML config with a
                // rendered TOML managed candidate. Warn once per
                // revision, not every 30s tick.
                if revisions.should_warn_yaml(&config.panel, desired.revision) {
                    warn!(
                        revision = desired.revision,
                        "panel managed configuration ignored for YAML local config; convert the instance config to TOML to enable managed sync"
                    );
                }
                continue;
            }
            let desired_revision = desired.revision;
            if revisions.is_replay(&config.panel, desired_revision) {
                warn!(
                    revision = desired_revision,
                    "ignoring replayed/rolled-back managed configuration revision"
                );
                continue;
            }
            if revisions.failure_backoff_active(&config.panel, desired_revision) {
                continue;
            }
            let mut desired_config = desired.config;
            // A panel push must never move the node into
            // standalone mode: it would cut the panel link
            // irreversibly (no way to receive a fix remotely).
            if desired_config.is_standalone() && !config.is_standalone() {
                warn!(
                    revision = desired_revision,
                    "panel managed configuration tried to enable standalone mode; ignoring that field"
                );
            }
            desired_config.standalone = config.standalone.clone();
            // Operator-local fields are never panel-owned: routing
            // toggles/custom_config and the health port survive a
            // managed-configuration push.
            desired_config.routing = config.routing.clone();
            desired_config.health_port = config.health_port;
            desired_config.local_cert = config.local_cert.clone();
            desired_config.push_interval = config.push_interval;
            desired_config.pull_interval = config.pull_interval;
            desired_config.adaptive_traffic_reporting = config.adaptive_traffic_reporting;
            resolve_local_paths(&mut desired_config, path);
            // Same revision already applied and still the running
            // configuration: skip re-apply, receipt and log spam.
            // A new revision, a different source panel, or a
            // candidate that no longer matches (operator edited
            // the local config) falls through and applies.
            if revisions.already_applied(&config.panel, desired_revision, desired_config == config)
            {
                continue;
            }
            let candidate_raw = match toml::to_string_pretty(&desired_config) {
                Ok(raw) => raw,
                Err(error) => {
                    warn!(%error, "could not render managed configuration; keeping active configuration");
                    revisions.record_failed(config.panel.clone(), desired_revision);
                    continue;
                }
            };
            (desired_config, candidate_raw, Some(desired_revision))
        };
        // A shutdown signal that arrived while this tick was
        // fetching/reading must not start a switch: switch is
        // not safely abortable mid-flight (old runtime down,
        // candidate half-started), so the check belongs before
        // it starts. A signal arriving during switch itself is
        // acted on at the top of the next loop iteration, after
        // the switch settles into a coherent runtime.
        if let Some(result) = signal_ready(&mut signal).await {
            result?;
            return runtime.shutdown_all().await;
        }
        let source = config.panel.clone();
        let outcome = if candidate == config {
            Ok(runtime.clone())
        } else {
            switch(&runtime, &candidate, path, &raw, &candidate_raw).await
        };
        let mut fatal_error = None;
        let (status, message) = match outcome {
            Ok(next) => {
                runtime = next;
                config = candidate;
                raw = candidate_raw;
                info!("panel configuration applied and saved");
                ("applied", "configuration applied and saved")
            }
            Err(error) => {
                warn!(%error, "configuration change failed; previous configuration retained");
                if revision.is_none() {
                    // Local edit: NEVER overwrite the operator's
                    // file with the old config (their edit was
                    // silently destroyed). Keep the file, back
                    // off, retry when it changes or after delay.
                    revisions.record_local_failed(raw_hash(&candidate_raw));
                } else if let Err(write_error) = write_atomic(path, raw.as_bytes()).await {
                    warn!(%write_error, "could not restore previous configuration file");
                }
                if error.is::<RollbackFailed>() {
                    fatal_error = Some(error);
                }
                (
                    "failed",
                    "configuration could not be applied; previous configuration retained; inspect RsNode logs",
                )
            }
        };
        if let Some(revision) = revision {
            if status != "applied" {
                revisions.record_failed(source.clone(), revision);
            }
            if status == "applied" {
                // Remember locally before the receipt is written/
                // delivered: delivery deletes the receipt, and
                // this record is what stops the next tick from
                // re-applying the same revision. Failures are
                // deliberately not recorded, so they retry.
                revisions.record_applied(source.clone(), revision);
                // Persist the replay floor before the receipt can
                // be delivered and deleted: after a restart an
                // older revision must still be rejected even
                // though no receipt remains.
                let saved =
                    save_revision_state(&revision_state_path, revisions.highest_applied()).await;
                log_persist_result(&mut revision_persist, saved);
            }
            let result = Receipt {
                source,
                revision,
                status: status.into(),
                message: message.into(),
            };
            // Receipt carries the panel key (needed to deliver
            // after a binding migration): always 0600, never
            // inherit a wider mode from a pre-existing file.
            match serde_json::to_vec(&result) {
                Ok(bytes) => {
                    if let Err(error) = write_atomic_private(&receipt_path, &bytes).await {
                        warn!(%error, "could not write configuration receipt");
                    }
                }
                Err(error) => warn!(%error, "could not serialize configuration receipt"),
            }
            if fatal_error.is_none() && deliver_receipt(&result).await.is_ok() {
                if let Err(error) = fs::remove_file(&receipt_path).await {
                    warn!(%error, "could not remove delivered configuration receipt");
                }
            } else {
                receipt = Some(result);
            }
        }
        if let Some(error) = fatal_error {
            // Exit after restoring the source file so the service manager can
            // restart it, instead of leaving a partially resumed runtime idle.
            return Err(error);
        }
    }
}

/// Poll the shutdown signal without blocking: `Some` once it
/// has fired (or failed), `None` while still pending. The
/// future stays usable after a `None` poll.
async fn signal_ready<F>(signal: &mut std::pin::Pin<&mut F>) -> Option<anyhow::Result<()>>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    tokio::time::timeout(Duration::ZERO, signal.as_mut())
        .await
        .ok()
}

async fn shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("wait for interrupt signal"),
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .context("wait for interrupt signal")
}

async fn deliver_receipt(result: &Receipt) -> anyhow::Result<()> {
    MachinePanelClient::new(&result.source)?
        .configuration_status(result.revision, &result.status, &result.message)
        .await
}

async fn switch(
    current: &Arc<MachineRuntime>,
    candidate: &AppConfig,
    path: &Path,
    previous: &str,
    next: &str,
) -> anyhow::Result<Arc<MachineRuntime>> {
    validate_target(candidate).await?;
    backup(path, previous.as_bytes()).await?;
    if let Err(error) = current.shutdown_all().await {
        resume_source(current).await?;
        return Err(error);
    }
    let next_runtime =
        match MachineRuntime::start(candidate.clone(), geo_dir_for(path, candidate)).await {
            Ok(runtime) => runtime,
            Err(error) => {
                resume_source(current).await?;
                return Err(error.context("target runtime could not initialize"));
            }
        };
    // Aerion starts listeners asynchronously. Check that none exited immediately.
    tokio::time::sleep(Duration::from_millis(250)).await;
    if let Err(error) = next_runtime.ensure_running().await {
        let _ = next_runtime.shutdown_all().await;
        resume_source(current).await?;
        return Err(error);
    }
    if let Err(error) = write_atomic(path, next.as_bytes()).await {
        let _ = next_runtime.shutdown_all().await;
        resume_source(current).await?;
        return Err(error);
    }
    Ok(next_runtime)
}

async fn resume_source(current: &Arc<MachineRuntime>) -> anyhow::Result<()> {
    let result = async {
        current.resume().await?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        current.ensure_running().await
    }
    .await;
    result.map_err(|error| anyhow::Error::new(RollbackFailed(error)))
}

async fn validate_target(config: &AppConfig) -> anyhow::Result<()> {
    config.validate()?;
    if config.is_standalone() {
        let standalone = config.standalone.as_ref().expect("standalone checked");
        let remote = crate::standalone::node_config(standalone, config.local_cert.as_ref())?;
        ensure!(
            ProtocolKind::parse(&remote.protocol).is_some(),
            "standalone node uses unsupported protocol {}",
            remote.protocol
        );
        return Ok(());
    }
    let panel = &config.panel;
    let client = MachinePanelClient::new(panel)?;
    client
        .fetch_handshake()
        .await
        .context("authenticate target panel binding")?;
    match panel.mode() {
        crate::config::BindingMode::Node => {
            let node_id = panel.node_id.unwrap_or_default();
            let node_client = client.node_client(node_id);
            let remote = match node_client.fetch_node_config(None).await? {
                crate::panel::FetchState::Modified(remote, _) => remote,
                crate::panel::FetchState::NotModified => {
                    bail!("panel returned 304 for the initial node config fetch")
                }
            };
            ensure!(
                ProtocolKind::parse(&remote.protocol).is_some(),
                "bound node uses unsupported protocol {}",
                remote.protocol
            );
            node_client
                .fetch_users(None)
                .await
                .context("fetch bound node users")?;
        }
        crate::config::BindingMode::Machine => {
            let nodes = match client.fetch_machine_nodes(None).await? {
                crate::panel::FetchState::Modified(nodes, _) => nodes,
                crate::panel::FetchState::NotModified => {
                    bail!("panel returned 304 for the initial machine node fetch")
                }
            };
            for node in nodes.nodes {
                if ProtocolKind::parse(&node.node_type).is_none() {
                    bail!("target node {} uses unsupported protocol", node.id);
                }
                let node_client = client.node_client(node.id);
                let remote = match node_client
                    .fetch_node_config(None)
                    .await
                    .context("fetch target node configuration")?
                {
                    crate::panel::FetchState::Modified(remote, _) => remote,
                    crate::panel::FetchState::NotModified => {
                        bail!("panel returned 304 for the initial node config fetch")
                    }
                };
                ensure!(
                    ProtocolKind::parse(&remote.protocol).is_some(),
                    "target node {} uses unsupported protocol {}",
                    node.id,
                    remote.protocol
                );
                node_client
                    .fetch_users(None)
                    .await
                    .context("fetch target node users")?;
            }
        }
    }
    Ok(())
}

pub async fn migrate_file(current: &Path, target: &Path) -> anyhow::Result<()> {
    // Both sides are instance configs: cap at the config limit
    // before either is allocated whole or backed up.
    let raw = crate::file_read::read_capped(current, crate::file_read::MAX_CONFIG_BYTES).await?;
    let target_raw =
        crate::file_read::read_capped(target, crate::file_read::MAX_CONFIG_BYTES).await?;
    let config = AppConfig::parse(target, std::str::from_utf8(&target_raw)?)?;
    validate_target(&config).await?;
    let backup_path = backup(current, &raw).await?;
    // A YAML target migrated onto a TOML instance path (or the
    // reverse) is re-rendered in the destination format so the
    // running agent can parse it by extension.
    let ext = |path: &Path| {
        path.extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase())
            .unwrap_or_default()
    };
    let (current_ext, target_ext) = (ext(current), ext(target));
    let is_yaml = |ext: &str| ext == "yaml" || ext == "yml";
    if is_yaml(&current_ext) == is_yaml(&target_ext) {
        write_atomic(current, &target_raw).await?;
    } else if is_yaml(&current_ext) {
        // Rendering TOML into a .yaml/.yml path would leave an
        // unparseable instance config; refuse instead.
        bail!(
            "cannot migrate a TOML config onto YAML instance path {}; convert the instance config to TOML first",
            current.display()
        );
    } else {
        write_atomic(current, toml::to_string_pretty(&config)?.as_bytes()).await?;
    }
    println!(
        "Target authenticated; configuration saved. Backup: {}",
        backup_path.display()
    );
    println!(
        "A running RsNode with managed configuration support reloads within 30 seconds. Otherwise restart the existing service."
    );
    Ok(())
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

async fn backup(path: &Path, raw: &[u8]) -> anyhow::Result<PathBuf> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let target = suffixed(path, &format!(".backup-{nonce}"));
    write_private(&target, raw).await?;
    // Retain only the newest few backups per config path.
    if let Some(parent) = path.parent() {
        let prefix = format!(
            "{}.backup-",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        if let Ok(entries) = std::fs::read_dir(parent) {
            let mut backups: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|candidate| {
                    candidate.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        // Only our own `<config>.backup-<nonce>`
                        // files are pruned, never operator files
                        // that merely share the prefix.
                        name.strip_prefix(&prefix).is_some_and(|suffix| {
                            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
                        })
                    })
                })
                .collect();
            backups.sort();
            while backups.len() > 5 {
                let oldest = backups.remove(0);
                let _ = std::fs::remove_file(oldest);
            }
        }
    }
    Ok(target)
}

async fn write_private(path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).await?;
    file.write_all(raw).await?;
    file.sync_all().await?;
    Ok(())
}

async fn write_atomic(path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    write_atomic_inner(path, raw).await
}

/// Like `write_atomic` but the result is always 0600 (receipts
/// and anything else carrying the panel key).
async fn write_atomic_private(path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    write_atomic_inner(path, raw).await
}

async fn write_atomic_inner(path: &Path, raw: &[u8]) -> anyhow::Result<()> {
    // Deployment symlinks: write through to the target instead
    // of replacing the symlink with a regular file (the target
    // would silently stop being the live config).
    let resolved;
    let path = match fs::symlink_metadata(path).await {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            resolved = fs::canonicalize(path)
                .await
                .unwrap_or_else(|_| path.to_path_buf());
            &resolved
        }
        _ => path,
    };
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = suffixed(
        path,
        &format!(".tmp-{}-{unique}-{nonce}", std::process::id()),
    );
    write_private(&temporary, raw).await?;
    // Always 0600: these configs carry the panel key, and the
    // service reads them as owner. Preserving a group-readable
    // mode kept the key readable by the whole group.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).await?;
    }
    if let Err(error) = fs::rename(&temporary, path).await {
        let _ = fs::remove_file(&temporary).await;
        return Err(error.into());
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(directory) = std::fs::File::open(parent)
        && let Err(error) = directory.sync_all()
    {
        // Rename already succeeded; a dir-fsync failure must not
        // make the caller believe the write failed and roll
        // back a live runtime.
        warn!(%error, "config directory fsync failed after rename");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(api: &str) -> PanelConfig {
        PanelConfig {
            api: api.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn same_applied_revision_is_skipped_new_revision_applies() {
        let source = panel("https://panel.example");
        let mut revisions = ManagedRevisionTracker::default();
        // Nothing applied yet: first sight of a revision applies
        // even if it already matches the running config (the
        // panel still gets its one receipt).
        assert!(!revisions.already_applied(&source, 5, true));
        revisions.record_applied(source.clone(), 5);
        // Same revision, still running: skip re-apply/receipt/log.
        assert!(revisions.already_applied(&source, 5, true));
        assert!(revisions.already_applied(&source, 5, true));
        // New revision applies.
        assert!(!revisions.already_applied(&source, 6, true));
        assert!(!revisions.already_applied(&source, 6, false));
        revisions.record_applied(source.clone(), 6);
        assert!(revisions.already_applied(&source, 6, true));
        // Same revision number from a different panel binding is
        // not the applied revision.
        let other = panel("https://other.example");
        assert!(!revisions.already_applied(&other, 6, true));
    }

    #[test]
    fn applied_revision_reapplies_when_candidate_no_longer_matches() {
        // Operator edited the local config after revision 5 was
        // applied: the panel candidate no longer matches the
        // running config, so it must not be gated away.
        let source = panel("https://panel.example");
        let mut revisions = ManagedRevisionTracker::default();
        revisions.record_applied(source.clone(), 5);
        assert!(!revisions.already_applied(&source, 5, false));
    }

    #[tokio::test]
    async fn migrate_file_refuses_oversize_config_before_touching_current() {
        let dir =
            std::env::temp_dir().join(format!("rsnode-management-migrate-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let current = dir.join("current.toml");
        let target = dir.join("target.toml");
        tokio::fs::write(&current, b"original")
            .await
            .expect("write");
        tokio::fs::write(&target, vec![b'x'; crate::file_read::MAX_CONFIG_BYTES + 1])
            .await
            .expect("write oversize target");
        let error = migrate_file(&current, &target)
            .await
            .expect_err("oversize target must be refused");
        assert!(error.to_string().contains("exceeding"), "{error}");
        // Refused before backup/write: current is untouched.
        assert_eq!(
            tokio::fs::read(&current).await.expect("read back"),
            b"original"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn failed_revision_backs_off_and_replay_is_rejected() {
        let source = panel("https://panel.example");
        let mut revisions = ManagedRevisionTracker::default();
        revisions.record_failed(source.clone(), 7);
        assert!(revisions.failure_backoff_active(&source, 7));
        assert!(!revisions.failure_backoff_active(&source, 8));
        revisions.record_applied(source.clone(), 7);
        assert!(!revisions.failure_backoff_active(&source, 7));
        assert!(revisions.is_replay(&source, 6));
        assert!(!revisions.is_replay(&source, 7));
        assert!(!revisions.is_replay(&source, 8));
        revisions.record_local_failed("abc".to_string());
        assert!(revisions.local_failure_backoff_active("abc"));
        assert!(!revisions.local_failure_backoff_active("def"));
    }

    #[test]
    fn yaml_warning_fires_once_per_revision() {
        let source = panel("https://panel.example");
        let mut revisions = ManagedRevisionTracker::default();
        assert!(revisions.should_warn_yaml(&source, 5));
        assert!(!revisions.should_warn_yaml(&source, 5));
        assert!(!revisions.should_warn_yaml(&source, 5));
        // A new revision warns again; another panel does too.
        assert!(revisions.should_warn_yaml(&source, 6));
        assert!(!revisions.should_warn_yaml(&source, 6));
        assert!(revisions.should_warn_yaml(&panel("https://other.example"), 6));
    }
    #[tokio::test]
    async fn highest_applied_revision_survives_restart_without_receipt() {
        // M7: receipt delivery deletes the receipt; the durable
        // revision state must still reject an older revision
        // after a restart.
        let dir =
            std::env::temp_dir().join(format!("rsnode-management-revision-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let state_path = dir.join("config.toml.managed-revision.json");
        let source = PanelConfig {
            api: "https://panel.example".to_string(),
            key: "test-key".to_string(),
            machine_id: 3,
            ..Default::default()
        };

        assert!(load_revision_state(&state_path).await.is_empty());
        assert!(save_revision_state(&state_path, &[(source.clone(), 9)]).await);

        // Simulated restart: fresh tracker, no receipt, only the
        // persisted state.
        let floors = load_revision_state(&state_path).await;
        assert_eq!(floors.len(), 1);
        // Persisted source is the key-less identity.
        assert!(same_revision_source(&floors[0].0, &source) && floors[0].1 == 9);
        assert!(floors[0].0.key.is_empty(), "state file holds no panel key");
        // Key rotation does not reset the floor.
        let rotated = PanelConfig {
            key: "rotated-key".to_string(),
            ..source.clone()
        };
        let mut rotated_tracker = ManagedRevisionTracker::default();
        rotated_tracker.seed_highest(floors[0].0.clone(), floors[0].1);
        assert!(rotated_tracker.is_replay(&rotated, 8));
        let mut revisions = ManagedRevisionTracker::default();
        for (panel, highest) in floors {
            revisions.seed_highest(panel, highest);
        }
        assert!(revisions.is_replay(&source, 8), "old revision rejected");
        assert!(!revisions.is_replay(&source, 9), "current revision allowed");
        assert!(!revisions.is_replay(&source, 10), "new revision allowed");
        // A different panel binding is not gated by this floor.
        assert!(!revisions.is_replay(&panel("https://other.example"), 1));

        // Corrupt state is ignored, never fatal.
        tokio::fs::write(&state_path, b"{not json")
            .await
            .expect("write corrupt");
        assert!(load_revision_state(&state_path).await.is_empty());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn revision_floors_are_per_source_and_survive_round_trip() {
        // A -> B -> A migration: B's floor must not erase A's,
        // in memory or on disk (single-source form replayed old
        // A revisions after the round trip).
        let dir = std::env::temp_dir().join(format!(
            "rsnode-management-revision-multi-{}",
            std::process::id()
        ));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let state_path = dir.join("config.toml.managed-revision.json");
        let valid = |api: &str, machine_id: i64| PanelConfig {
            api: api.to_string(),
            key: "test-key".to_string(),
            machine_id,
            ..Default::default()
        };
        let a = valid("https://a.example", 1);
        let b = valid("https://b.example", 2);

        let mut revisions = ManagedRevisionTracker::default();
        revisions.record_applied(a.clone(), 9);
        revisions.record_applied(b.clone(), 3);
        assert!(revisions.is_replay(&a, 8), "A floor kept after B applied");
        assert!(revisions.is_replay(&b, 2));
        assert!(!revisions.is_replay(&a, 9));
        // Floors only move forward per source.
        revisions.seed_highest(a.clone(), 4);
        assert!(revisions.is_replay(&a, 8));

        assert!(save_revision_state(&state_path, revisions.highest_applied()).await);
        let mut restarted = ManagedRevisionTracker::default();
        for (source, highest) in load_revision_state(&state_path).await {
            restarted.seed_highest(source, highest);
        }
        assert!(restarted.is_replay(&a, 8), "A floor durable");
        assert!(restarted.is_replay(&b, 2), "B floor durable");

        // Legacy single-source file (pre-multi-source builds)
        // still loads as one floor.
        let legacy = serde_json::json!({
            "source": serde_json::to_value(&a).expect("serialize source"),
            "highest_applied": 11,
        });
        tokio::fs::write(&state_path, legacy.to_string())
            .await
            .expect("write legacy");
        let floors = load_revision_state(&state_path).await;
        assert_eq!(floors.len(), 1);
        assert!(floors[0].0 == a && floors[0].1 == 11);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn revision_persist_failure_escalates_and_recovers() {
        let mut persist = RevisionPersist::default();
        assert_eq!(persist.note_result(true), None);
        assert_eq!(persist.note_result(false), Some(PersistLog::Warn));
        assert!(persist.pending, "failed save stays pending for retry");
        assert_eq!(persist.note_result(false), None);
        assert_eq!(
            persist.note_result(false),
            Some(PersistLog::Error),
            "third consecutive failure escalates"
        );
        for _ in 0..6 {
            assert_eq!(persist.note_result(false), None);
        }
        assert_eq!(
            persist.note_result(false),
            Some(PersistLog::Error),
            "re-alarms every 10 failures"
        );
        assert_eq!(persist.note_result(true), Some(PersistLog::Recovered));
        assert!(!persist.pending);
        assert_eq!(persist.note_result(true), None);
    }
}
