//! Crash-safe, idempotent traffic reporting.
//!
//! Every flushed batch gets a UUIDv4 `report_id` (sent as both
//! `report_id`, xbnode parity, and `batch_id`, which the
//! rust-xboard panel dedupes transactionally). The batch payload is
//! persisted to disk BEFORE the first send attempt and is immutable
//! from that moment:
//!
//! - success: record deleted, ID retired;
//! - definitely-not-delivered (connect error, 401/403/429 and
//!   other non-ambiguous 4xx, unfollowed 3xx): record deleted,
//!   caller restores the deltas to local counters, and the ID is
//!   retained in memory so the merged retry reuses it (safe: the
//!   panel provably never saw this batch);
//! - ambiguous (timeout, 408, 409 conflict/dedup, 5xx, reset
//!   after send): record kept and retried verbatim with the same
//!   ID on later cycles and after restart; panel dedup makes the
//!   retry exactly-once. New traffic accumulates in local
//!   counters meanwhile, so at most one ambiguous batch per node
//!   is ever outstanding — the file set cannot regrow while the
//!   panel is down;
//! - permanent rejection (400/404/405/410/413/422): batch dropped
//!   with a log line. Retrying a payload the panel definitively
//!   refuses would block all later traffic forever.
//!
//! A persisted record that still cannot be delivered after
//! [`MAX_RECORD_AGE_SECS`] is dropped with an error log instead
//! of wedging reporting forever (e.g. a panel that always
//! answers 409 to a duplicate it already counted). Alive/status
//! extras are sent best-effort even when a traffic batch is
//! stuck, so panel device rows do not age out behind it.
//!
//! Between push cycles a track tick checkpoints drained counters
//! into a mergeable `checkpoint` record (never attempted, so
//! merging more deltas under its ID is safe). This bounds crash
//! loss to one track interval (~10s) instead of a full push
//! interval (~60s), which is xbnode's loss window. Merging
//! refreshes the checkpoint's age and the poison-batch clock
//! starts at the first delivery attempt, so a long panel outage
//! cannot make fresh merged traffic look a week old.
//!
//! Records live in a dedicated state directory:
//! `$RSNODE_STATE_DIR` when set (explicit, cwd is then never
//! scanned), otherwise `.rsnode-recovery/` under the working
//! directory (the service state dir under systemd/OpenRC).
//! Legacy records written directly into the working directory
//! by older versions are still read and drain in place when no
//! explicit state dir is configured.
//!
//! Legacy `unconfirmed` records (written before report_id existed)
//! are never auto-retried: they may already have landed and carry
//! no dedup key. They block panel migration until reconciled by
//! hand, exactly as before.
use super::{MachinePanelClient, NodePanelClient, TrafficReportError};
use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{fs, io::AsyncWriteExt};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Per-record read cap. One record is one node's traffic batch
/// (a uid -> [up, down] map); 32 MiB holds well over half a
/// million account entries, far beyond one flush. Oversize (or
/// non-regular, e.g. a FIFO planted at a record name, which an
/// uncapped read would block on forever) is quarantined like
/// any other unparseable record instead of being allocated
/// whole or wedging every later report.
const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;

/// Age after which an undeliverable persisted batch is dropped
/// (error-logged) rather than blocking all later traffic
/// forever. A week of panel downtime already means the deltas
/// are stale for quota purposes; exactly-once is preserved for
/// every batch the panel accepted within the window.
const MAX_RECORD_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// In-memory per-node report state (see module docs).
#[derive(Default)]
pub struct ReportState {
    /// ID of a batch that definitely never reached the panel; the
    /// next flushed batch (restored deltas merged with new ones)
    /// reuses it.
    retained_report_id: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
struct RecoveryRecord {
    panel: String,
    machine_id: i64,
    node_id: i64,
    traffic: HashMap<i64, [u64; 2]>,
    /// `checkpoint` (never attempted, mergeable), `pending`
    /// (attempted, immutable), or legacy `unconfirmed`.
    status: String,
    #[serde(default)]
    report_id: String,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    created_at: u64,
    /// First delivery attempt (unix secs); 0 while a checkpoint
    /// has never been attempted. The poison-batch age limit
    /// runs from here, not from `created_at`: a checkpoint may
    /// merge fresh traffic for longer than the limit during a
    /// panel outage, and that traffic must not be dropped as
    /// stale on its first failed attempt. Legacy records have
    /// no such field and fall back to `created_at`.
    #[serde(default)]
    first_attempt_at: u64,
}

impl RecoveryRecord {
    fn matches_machine(&self, machine: &MachinePanelClient) -> bool {
        self.panel == machine.base_url && self.machine_id == machine.machine_id
    }

    fn is_retryable(&self) -> bool {
        matches!(self.status.as_str(), "checkpoint" | "pending") && !self.report_id.is_empty()
    }
}

impl NodePanelClient {
    /// Send one flushed batch with full idempotency handling.
    /// The batch is borrowed: it is cloned only into the durable
    /// record, never at the call site,
    /// where the caller still needs it to restore counters on a
    /// definite failure.
    /// Pending/checkpoint records from earlier cycles (or a
    /// previous process) are replayed first; if one cannot be
    /// delivered, the new batch is NOT sent and `Definite` is
    /// returned so the caller restores it to local counters
    /// (bounded accumulation while the panel is unreachable).
    pub async fn report_traffic_batch(
        &self,
        traffic: &HashMap<i64, [u64; 2]>,
        extras: super::ReportExtras<'_>,
    ) -> Result<(), TrafficReportError> {
        let mut state = self.report_state.lock().await;
        if let Err(error) = self.replay_pending_locked(&mut state).await {
            // A stuck batch must not starve alive/online/status:
            // panel device rows expire after ~300s, which is the
            // exact failure the 120s alive force-resend exists to
            // prevent. Extras carry no traffic, so sending them
            // ahead of the stuck batch cannot double-count.
            self.send_extras_best_effort(&extras).await;
            return Err(error);
        }
        if traffic.is_empty() {
            // Still deliver alive/online/status/metrics: an idle
            // node must refresh last_push_at and clear stale alive
            // state (empty alive snapshot included).
            if extras.is_empty() {
                return Ok(());
            }
            return self
                .send_xboard_report(None, traffic, &extras)
                .await
                .map_err(|error| match error {
                    TrafficReportError::Permanent(error) => TrafficReportError::Definite(error),
                    other => other,
                });
        }
        let report_id = state
            .retained_report_id
            .take()
            .unwrap_or_else(new_report_id);
        let path = new_record_path("xboard-traffic", self.node_id)
            .await
            .map_err(TrafficReportError::Definite)?;
        let mut record = self.recovery_record(traffic.clone(), "pending", report_id.clone());
        record.attempts = 1;
        if let Err(error) = write_record(&path, &record).await {
            // Nothing was sent; retain the ID and let the caller
            // restore the deltas. If the record actually landed on
            // disk despite the error, replay will deliver it and
            // the restored deltas would double-count — check.
            state.retained_report_id = Some(report_id);
            return Err(if fs::try_exists(&path).await.unwrap_or(true) {
                TrafficReportError::Uncertain(error)
            } else {
                TrafficReportError::Definite(error)
            });
        }
        match self
            .send_xboard_report(Some(&report_id), traffic, &extras)
            .await
        {
            Ok(()) => {
                remove_record(&path).await;
                Ok(())
            }
            Err(TrafficReportError::Definite(error)) => {
                // Provably undelivered: drop the record, retain the
                // ID for the merged retry, caller restores deltas.
                // The extras rode the rejected payload, so resend
                // them alone to keep alive rows fresh.
                remove_record(&path).await;
                state.retained_report_id = Some(report_id);
                self.send_extras_best_effort(&extras).await;
                Err(TrafficReportError::Definite(error))
            }
            Err(TrafficReportError::Permanent(error)) => {
                tracing::error!(
                    node_id = self.node_id,
                    report_id = %report_id,
                    %error,
                    "panel permanently rejected traffic batch; dropping it so later traffic is not blocked"
                );
                remove_record(&path).await;
                self.send_extras_best_effort(&extras).await;
                Err(TrafficReportError::Permanent(error))
            }
            Err(uncertain) => Err(uncertain),
        }
    }

    /// Send alive/online/status/metrics without traffic,
    /// logging (not propagating) failure: used when the traffic
    /// batch itself is stuck or rejected.
    async fn send_extras_best_effort(&self, extras: &super::ReportExtras<'_>) {
        if extras.is_empty() {
            return;
        }
        let empty = HashMap::new();
        if let Err(error) = self.send_xboard_report(None, &empty, extras).await {
            let message = match &error {
                TrafficReportError::Definite(error)
                | TrafficReportError::Uncertain(error)
                | TrafficReportError::Permanent(error) => {
                    super::scrub_secrets_for_log(&format!("{error:#}"))
                }
            };
            tracing::warn!(
                node_id = self.node_id,
                %message,
                "alive/status extras report failed while traffic batch is stuck"
            );
        }
    }

    /// Checkpoint drained counters between push cycles. Merges
    /// into the node's existing never-attempted checkpoint record
    /// when present. On error the caller should restore the deltas
    /// to local counters (nothing was persisted).
    pub async fn checkpoint_traffic(&self, traffic: &HashMap<i64, [u64; 2]>) -> anyhow::Result<()> {
        if traffic.is_empty() {
            return Ok(());
        }
        let _state = self.report_state.lock().await;
        let records = read_records_for_node(self.node_id).await?;
        for (path, mut record) in records {
            if record.matches_machine(&self.machine)
                && record.node_id == self.node_id
                && record.status == "checkpoint"
                && !record.report_id.is_empty()
            {
                merge_checkpoint(&mut record, traffic, now_secs());
                return write_record(&path, &record).await;
            }
        }
        let path = new_record_path("xboard-traffic", self.node_id).await?;
        let record = self.recovery_record(traffic.clone(), "checkpoint", new_report_id());
        write_record(&path, &record).await
    }

    /// Replay every retryable record for this node. Returns
    /// `Definite` (meaning: do not send new traffic this cycle,
    /// restore it locally) when a record cannot be delivered yet.
    async fn replay_pending_locked(
        &self,
        _state: &mut ReportState,
    ) -> Result<(), TrafficReportError> {
        let records = read_records_for_node(self.node_id)
            .await
            .map_err(TrafficReportError::Definite)?;
        for (path, mut record) in records {
            if !record.matches_machine(&self.machine) {
                // Panel URL/machine changed since this batch was
                // persisted: it will never replay against the new
                // panel. Warn once per process instead of
                // silently stranding the deltas.
                warn_orphaned_record_once(&path, &record, &self.machine);
                continue;
            }
            if record.node_id != self.node_id || !record.is_retryable() {
                continue;
            }
            // Freeze before sending: from here the payload is
            // immutable and checkpoint merges must not touch it.
            if record.status == "checkpoint" {
                record.status = "pending".into();
            }
            if record.first_attempt_at == 0 {
                record.first_attempt_at = now_secs();
            }
            record.attempts = record.attempts.saturating_add(1);
            write_record(&path, &record)
                .await
                .map_err(TrafficReportError::Definite)?;
            let extras = super::ReportExtras::default();
            match self
                .send_xboard_report(Some(&record.report_id), &record.traffic, &extras)
                .await
            {
                Ok(()) => remove_record(&path).await,
                Err(TrafficReportError::Permanent(error)) => {
                    tracing::error!(
                        node_id = self.node_id,
                        report_id = %record.report_id,
                        attempts = record.attempts,
                        %error,
                        "panel permanently rejected persisted traffic batch; dropping it"
                    );
                    remove_record(&path).await;
                }
                Err(error) => {
                    let message = match &error {
                        TrafficReportError::Definite(error)
                        | TrafficReportError::Uncertain(error)
                        | TrafficReportError::Permanent(error) => {
                            super::scrub_secrets_for_log(&format!("{error:#}"))
                        }
                    };
                    if record_age_secs(&record) > MAX_RECORD_AGE_SECS {
                        // Poison-batch exit: after a week of
                        // failed verbatim retries (e.g. a panel
                        // that 409s duplicates forever, or a
                        // permanently broken route), drop the
                        // record so later traffic flows again.
                        tracing::error!(
                            node_id = self.node_id,
                            report_id = %record.report_id,
                            attempts = record.attempts,
                            age_secs = record_age_secs(&record),
                            %message,
                            "dropping persisted traffic batch that could not be delivered within the age limit; its deltas are lost"
                        );
                        remove_record(&path).await;
                        continue;
                    }
                    if matches!(record.attempts, 10 | 100 | 500 | 1000) {
                        tracing::warn!(
                            node_id = self.node_id,
                            report_id = %record.report_id,
                            attempts = record.attempts,
                            %message,
                            "persisted traffic batch still undelivered"
                        );
                    }
                    // Definite or Uncertain: the record stays for
                    // the next cycle. Either way new traffic must
                    // not overtake it this cycle.
                    return Err(TrafficReportError::Definite(anyhow::anyhow!(
                        "persisted traffic batch {} not yet delivered: {message}",
                        record.report_id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Final report at shutdown: persist the last deltas, then
    /// deliver everything outstanding. Records that cannot be
    /// delivered stay on disk for the next start; the error tells
    /// the caller shutdown accounting is incomplete. Deltas are
    /// owned by the records once persisted, so the caller must not
    /// restore them except on a `Definite` persist failure.
    pub async fn report_final_traffic(
        &self,
        traffic: &HashMap<i64, [u64; 2]>,
    ) -> Result<(), TrafficReportError> {
        let mut state = self.report_state.lock().await;
        if !traffic.is_empty() {
            // Merge into a never-attempted checkpoint if one
            // exists; otherwise persist as its own batch, reusing
            // a retained ID when the deltas include that batch.
            let records = read_records_for_node(self.node_id)
                .await
                .map_err(TrafficReportError::Definite)?;
            let mut merged = false;
            for (path, mut record) in records {
                if record.matches_machine(&self.machine)
                    && record.node_id == self.node_id
                    && record.status == "checkpoint"
                    && !record.report_id.is_empty()
                {
                    merge_checkpoint(&mut record, traffic, now_secs());
                    // A failed merge write leaves the original
                    // checkpoint untouched on disk (rename is the
                    // only publishing step and nothing after it
                    // can fail), so the merged deltas provably
                    // did not land: Definite lets the caller
                    // restore them instead of losing them.
                    write_record(&path, &record)
                        .await
                        .map_err(TrafficReportError::Definite)?;
                    merged = true;
                    break;
                }
            }
            if !merged {
                let report_id = state
                    .retained_report_id
                    .take()
                    .unwrap_or_else(new_report_id);
                let path = new_record_path("xboard-traffic", self.node_id)
                    .await
                    .map_err(TrafficReportError::Definite)?;
                let record = self.recovery_record(traffic.clone(), "pending", report_id);
                if let Err(error) = write_record(&path, &record).await {
                    return Err(if fs::try_exists(&path).await.unwrap_or(true) {
                        TrafficReportError::Uncertain(error)
                    } else {
                        TrafficReportError::Definite(error)
                    });
                }
            }
        }
        self.replay_pending_locked(&mut state)
            .await
            .map_err(|error| match error {
                TrafficReportError::Definite(error) => TrafficReportError::Uncertain(error),
                other => other,
            })
    }

    fn recovery_record(
        &self,
        traffic: HashMap<i64, [u64; 2]>,
        status: &str,
        report_id: String,
    ) -> RecoveryRecord {
        let created_at = now_secs();
        RecoveryRecord {
            panel: self.machine.base_url.clone(),
            machine_id: self.machine.machine_id,
            node_id: self.node_id,
            traffic,
            status: status.into(),
            report_id,
            attempts: 0,
            created_at,
            // A record born `pending` is attempted immediately;
            // a checkpoint's clock starts at its freeze.
            first_attempt_at: if status == "pending" { created_at } else { 0 },
        }
    }
}

impl MachinePanelClient {
    /// Deliver every outstanding batch for this machine (including
    /// removed nodes) before panel migration. Legacy unconfirmed
    /// records block migration until manually reconciled.
    pub async fn ensure_traffic_reconciled(&self) -> anyhow::Result<()> {
        let records = read_records().await?;
        let mut pending_nodes = HashSet::new();
        for (path, record) in records {
            if record.status == "resolved" {
                continue;
            }
            if !record.matches_machine(self) {
                // A batch persisted against another panel/machine
                // (URL changed, machine re-bound) can never be
                // delivered by this client. Block migration with
                // the path instead of silently stranding it.
                bail!(
                    "Xboard traffic record {} belongs to panel {} machine {} (current panel {} machine {}); reconcile it manually before panel migration",
                    path.display(),
                    record.panel,
                    record.machine_id,
                    self.base_url,
                    self.machine_id
                );
            }
            if !record.is_retryable() {
                bail!(
                    "Xboard traffic must be reconciled before panel migration: {}",
                    path.display()
                );
            }
            pending_nodes.insert(record.node_id);
        }
        for node_id in pending_nodes {
            let client = self.node_client(node_id);
            let mut state = client.report_state.lock().await;
            client
                .replay_pending_locked(&mut state)
                .await
                .map_err(|error| match error {
                    TrafficReportError::Definite(error)
                    | TrafficReportError::Uncertain(error)
                    | TrafficReportError::Permanent(error) => error,
                })?;
        }
        Ok(())
    }
}

/// Random UUIDv4 identifying one flushed batch (xbnode
/// `newReportID`). Falls back to a hashed time/pid/counter value
/// if the OS RNG is unavailable rather than sending no ID.
pub(crate) fn new_report_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| {
            use std::io::Read;
            file.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        use sha2::{Digest, Sha256};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let digest = Sha256::digest(
            format!(
                "{nonce}-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            )
            .as_bytes(),
        );
        bytes.copy_from_slice(&digest[..16]);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Merge deltas into a never-attempted checkpoint and refresh
/// its age: the merged traffic is fresh, and the checkpoint
/// has not been attempted, so refreshing cannot break
/// idempotency (same report_id, payload only grows before the
/// first send). Without the refresh, a panel outage longer
/// than the poison-batch limit made the whole accumulated
/// checkpoint — including traffic merged that day — droppable
/// on its first failed attempt.
fn merge_checkpoint(record: &mut RecoveryRecord, traffic: &HashMap<i64, [u64; 2]>, now: u64) {
    for (uid, [upload, download]) in traffic {
        let entry = record.traffic.entry(*uid).or_insert([0, 0]);
        entry[0] = entry[0].saturating_add(*upload);
        entry[1] = entry[1].saturating_add(*download);
    }
    record.created_at = now;
}

/// Record directories to scan, in order. An explicit
/// `$RSNODE_STATE_DIR` is the only directory trusted (a planted
/// record in a writable cwd must not replay). Without it, new
/// records go to `.rsnode-recovery/` under the working
/// directory and legacy records in the working directory itself
/// are still read so an upgrade cannot strand billed traffic.
pub(crate) fn record_dirs(state_dir_env: Option<std::ffi::OsString>, cwd: &Path) -> Vec<PathBuf> {
    // audit21 L07: blank (" ") means unset, not a relative
    // directory named space.
    match state_dir_env.filter(|value| value.to_str().is_none_or(|text| !text.trim().is_empty())) {
        Some(dir) => vec![PathBuf::from(dir)],
        None => vec![cwd.join(".rsnode-recovery"), cwd.to_path_buf()],
    }
}

fn scan_dirs() -> anyhow::Result<Vec<PathBuf>> {
    // Tests must not write recovery records into the source tree.
    #[cfg(test)]
    if std::env::var_os("RSNODE_STATE_DIR").is_none() {
        return Ok(vec![
            std::env::temp_dir().join(format!("rsnode-test-recovery-{}", std::process::id())),
        ]);
    }
    Ok(record_dirs(
        std::env::var_os("RSNODE_STATE_DIR"),
        &std::env::current_dir()?,
    ))
}

/// Directory new records are written to, created private
/// (0700) on first use: records carry per-user traffic.
async fn ensure_record_dir() -> anyhow::Result<PathBuf> {
    let dir = scan_dirs()?
        .into_iter()
        .next()
        .expect("record_dirs always yields a write directory");
    fs::create_dir_all(&dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await;
    }
    Ok(dir)
}

async fn new_record_path(prefix: &str, node_id: i64) -> anyhow::Result<PathBuf> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(ensure_record_dir().await?.join(format!(
        "{prefix}-node-{node_id}-{nonce}-{}-{}.json",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )))
}

async fn read_records() -> anyhow::Result<Vec<(PathBuf, RecoveryRecord)>> {
    read_records_filtered(None).await
}

/// Per-node records only: filename carries the node id for current
/// records; legacy final/unconfirmed names are still read (their
/// format predates node-id filenames and migration checks need
/// them discoverable).
async fn read_records_for_node(node_id: i64) -> anyhow::Result<Vec<(PathBuf, RecoveryRecord)>> {
    read_records_filtered(Some(node_id)).await
}

fn is_record_name(name: &str) -> bool {
    name.starts_with("xboard-traffic-")
        || name.starts_with("xboard-final-")
        || name.starts_with("xboard-unconfirmed-")
}

/// Own expired residue safe to delete during a scan: orphaned
/// write temporaries (crash mid-write; a live write finishes in
/// far under an hour) and quarantined corrupt records kept for
/// a month of manual inspection. Only ever applied to regular
/// files with our own record prefixes — never symlinks, never
/// foreign files, never a live `.json` record.
fn expired_own_residue(name: &str, age_secs: u64) -> bool {
    if !is_record_name(name) {
        return false;
    }
    if name.contains(".tmp-") {
        age_secs > 60 * 60
    } else if name.contains(".json.corrupt") {
        age_secs > 30 * 24 * 60 * 60
    } else {
        false
    }
}

async fn read_records_filtered(
    node_id: Option<i64>,
) -> anyhow::Result<Vec<(PathBuf, RecoveryRecord)>> {
    let mut records = Vec::new();
    for dir in scan_dirs()? {
        let mut entries = match fs::read_dir(&dir).await {
            Ok(entries) => entries,
            // State subdir not created yet (no record ever
            // written): nothing to read there.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !is_record_name(&name) {
                continue;
            }
            if !name.ends_with(".json") {
                // Residue cleanup (tmp/corrupt): regular files
                // only, age-gated, best-effort.
                let is_file = entry
                    .file_type()
                    .await
                    .map(|kind| kind.is_file())
                    .unwrap_or(false);
                if is_file
                    && let Ok(metadata) = entry.metadata().await
                    && let Ok(modified) = metadata.modified()
                    && let Ok(age) = SystemTime::now().duration_since(modified)
                    && expired_own_residue(&name, age.as_secs())
                {
                    let path = entry.path();
                    if fs::remove_file(&path).await.is_ok() {
                        tracing::info!(
                            path = %path.display(),
                            "removed expired traffic-record residue"
                        );
                    }
                }
                continue;
            }
            if let Some(node_id) = node_id
                && name.starts_with("xboard-traffic-")
                && !name.starts_with(&format!("xboard-traffic-node-{node_id}-"))
            {
                continue;
            }
            let path = entry.path();
            let parsed = match crate::file_read::read_capped(&path, MAX_RECORD_BYTES).await {
                Ok(raw) => serde_json::from_slice(&raw).map_err(anyhow::Error::from),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                // Oversize / non-regular: same quarantine path as an
                // unparseable record below.
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    Err(anyhow::Error::from(error))
                }
                Err(error) => return Err(error.into()),
            };
            let record = match parsed {
                Ok(record) => record,
                Err(error) => {
                    // Records are written by atomic rename, so an
                    // unparseable file is external damage or a foreign
                    // file. Quarantine it instead of letting one bad
                    // file block all traffic reporting forever. The
                    // quarantine name is unique per quarantine event:
                    // a fixed `.json.corrupt` rename overwrote the
                    // previous corrupt evidence.
                    let quarantine = path.with_extension(format!(
                        "json.corrupt-{}-{}",
                        std::process::id(),
                        SEQUENCE.fetch_add(1, Ordering::Relaxed)
                    ));
                    tracing::error!(
                        path = %path.display(),
                        quarantine = %quarantine.display(),
                        %error,
                        "quarantining unparseable traffic record; inspect it manually"
                    );
                    let _ = fs::rename(&path, &quarantine).await;
                    continue;
                }
            };
            records.push((path, record));
        }
    }
    records.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(records)
}

async fn remove_record(path: &Path) {
    if let Err(error) = fs::remove_file(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        // A leftover record replays with the same report_id; panel
        // dedup makes that harmless.
        tracing::warn!(path = %path.display(), %error, "remove delivered traffic record failed; replay will dedupe");
        return;
    }
    let _ = sync_directory(path.parent().unwrap_or(Path::new("."))).await;
}

async fn write_record(path: &Path, record: &RecoveryRecord) -> anyhow::Result<()> {
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let write_result = async {
        let mut file = options.open(&temporary).await?;
        file.write_all(&serde_json::to_vec(record)?).await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(&temporary, path).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(error) = write_result {
        // Do not accumulate orphaned tmp files on every failed
        // write; the record was not published.
        let _ = fs::remove_file(&temporary).await;
        return Err(error);
    }
    // Directory sync is crash-durability only. Its failure must
    // not turn a persisted record into an error: callers restore
    // deltas on error, which would double-count a record that
    // actually landed. After the rename the record is visible to
    // replay regardless.
    let _ = sync_directory(path.parent().unwrap_or(Path::new("."))).await;
    Ok(())
}

fn record_age_secs(record: &RecoveryRecord) -> u64 {
    record_age_at(record, now_secs())
}

/// Poison-batch age: from the first delivery attempt when
/// known, else (legacy records) from creation. A checkpoint
/// that merged for weeks during an outage therefore gets the
/// full limit of failed attempts after its freeze instead of
/// being dropped with its freshest traffic on attempt one.
fn record_age_at(record: &RecoveryRecord, now: u64) -> u64 {
    let since = if record.first_attempt_at != 0 {
        record.first_attempt_at
    } else {
        record.created_at
    };
    if since == 0 {
        return 0;
    }
    now.saturating_sub(since)
}

/// Warn once per process per orphaned record path (replay runs
/// every push cycle; repeating the warning would flood logs).
fn warn_orphaned_record_once(path: &Path, record: &RecoveryRecord, machine: &MachinePanelClient) {
    static WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(HashSet::new()));
    // audit21 L07: warn after dropping the lock.
    let first = {
        let mut warned = warned.lock().unwrap_or_else(|error| error.into_inner());
        warned.insert(path.to_path_buf())
    };
    if first {
        tracing::warn!(
            path = %path.display(),
            record_panel = %record.panel,
            record_machine_id = record.machine_id,
            current_panel = %machine.base_url,
            current_machine_id = machine.machine_id,
            "persisted traffic record belongs to another panel/machine and will not replay; reconcile it manually"
        );
    }
}

async fn sync_directory(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    fs::File::open(path).await?.sync_all().await?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_ids_are_uuidv4_and_unique() {
        let first = new_report_id();
        let second = new_report_id();
        assert_ne!(first, second);
        for id in [first, second] {
            assert_eq!(id.len(), 36);
            assert_eq!(&id[14..15], "4", "version nibble: {id}");
            assert!(
                matches!(&id[19..20], "8" | "9" | "a" | "b"),
                "variant: {id}"
            );
        }
    }

    #[test]
    fn record_age_uses_created_at() {
        let mut record: RecoveryRecord = serde_json::from_value(serde_json::json!({
            "panel": "https://panel.example.com",
            "machine_id": 1,
            "node_id": 2,
            "traffic": {"3": [10, 20]},
            "status": "pending",
            "report_id": "x",
            "created_at": 1
        }))
        .expect("record parses");
        assert!(record_age_secs(&record) > MAX_RECORD_AGE_SECS);
        record.created_at = 0;
        assert_eq!(record_age_secs(&record), 0);
    }

    #[test]
    fn checkpoint_merge_refreshes_age_and_poison_clock_starts_at_attempt() {
        // M1: a checkpoint merging fresh traffic during a long
        // panel outage must not become droppable as a poison
        // batch on its first failed attempt.
        let mut record: RecoveryRecord = serde_json::from_value(serde_json::json!({
            "panel": "https://panel.example.com",
            "machine_id": 1,
            "node_id": 2,
            "traffic": {"3": [10, 20]},
            "status": "checkpoint",
            "report_id": "x",
            "created_at": 1_000
        }))
        .expect("record parses");
        let merge_at = 1_000 + MAX_RECORD_AGE_SECS + 86_400;
        merge_checkpoint(
            &mut record,
            &HashMap::from([(3, [5, 7]), (4, [1, 2])]),
            merge_at,
        );
        assert_eq!(record.traffic.get(&3), Some(&[15, 27]));
        assert_eq!(record.traffic.get(&4), Some(&[1, 2]));
        assert_eq!(record.created_at, merge_at, "merge refreshes age");
        assert_eq!(record_age_at(&record, merge_at), 0);

        // Even without a merge, the poison clock runs from the
        // first attempt (freeze), not from checkpoint creation.
        record.created_at = 1_000;
        record.first_attempt_at = merge_at;
        assert_eq!(record_age_at(&record, merge_at + 60), 60);
        assert!(record_age_at(&record, merge_at + MAX_RECORD_AGE_SECS + 1) > MAX_RECORD_AGE_SECS);
    }

    #[test]
    fn record_dirs_explicit_state_dir_never_scans_cwd() {
        let cwd = Path::new("/srv/state");
        assert_eq!(
            record_dirs(Some("/var/lib/rsnode".into()), cwd),
            vec![PathBuf::from("/var/lib/rsnode")]
        );
        assert_eq!(
            record_dirs(None, cwd),
            vec![cwd.join(".rsnode-recovery"), cwd.to_path_buf()],
            "no explicit dir: state subdir first, legacy cwd still drained"
        );
        assert_eq!(
            record_dirs(Some("".into()), cwd),
            vec![cwd.join(".rsnode-recovery"), cwd.to_path_buf()],
            "empty env counts as unset"
        );
    }

    #[test]
    fn expired_residue_cleanup_only_own_old_tmp_and_corrupt() {
        assert!(expired_own_residue(
            "xboard-traffic-node-1-9-2-3.tmp-2-3",
            3_601
        ));
        assert!(!expired_own_residue(
            "xboard-traffic-node-1-9-2-3.tmp-2-3",
            60
        ));
        assert!(expired_own_residue(
            "xboard-traffic-node-1-9-2-3.json.corrupt-2-3",
            31 * 24 * 60 * 60
        ));
        assert!(!expired_own_residue(
            "xboard-traffic-node-1-9-2-3.json.corrupt-2-3",
            24 * 60 * 60
        ));
        // Live records and foreign files are never residue.
        assert!(!expired_own_residue(
            "xboard-traffic-node-1-9-2-3.json",
            u64::MAX / 2
        ));
        assert!(!expired_own_residue("other.tmp-1", u64::MAX / 2));
        assert!(!expired_own_residue("notes.json.corrupt", u64::MAX / 2));
    }

    #[test]
    fn legacy_unconfirmed_records_are_not_retryable() {
        let record: RecoveryRecord = serde_json::from_value(serde_json::json!({
            "panel": "https://panel.example.com",
            "machine_id": 1,
            "node_id": 2,
            "traffic": {"3": [10, 20]},
            "status": "unconfirmed"
        }))
        .expect("legacy record parses");
        assert!(!record.is_retryable());
    }
}
