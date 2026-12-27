//! Crash-safe, idempotent traffic reporting.
//!
//! Every flushed batch gets a UUIDv4 `report_id` (sent as both
//! `report_id`, xbnode parity, and `batch_id`, which the
//! rust-xboard panel dedupes transactionally). The batch payload is
//! persisted to disk BEFORE the first send attempt and is immutable
//! from that moment:
//!
//! - success: record deleted, ID retired;
//! - definitely-not-delivered (connect error, retryable 4xx such
//!   as 401/403/429): record deleted, caller restores the deltas
//!   to local counters, and the ID is retained in memory so the
//!   merged retry reuses it (safe: the panel provably never saw
//!   this batch);
//! - ambiguous (timeout, 5xx, reset after send): record kept and
//!   retried verbatim with the same ID on later cycles and after
//!   restart; panel dedup makes the retry exactly-once. New
//!   traffic accumulates in local counters meanwhile, so at most
//!   one ambiguous batch per node is ever outstanding — the file
//!   set cannot regrow while the panel is down;
//! - permanent rejection (400/404/405/410/422): batch dropped with
//!   a log line. Retrying a payload the panel definitively refuses
//!   would block all later traffic forever.
//!
//! Between push cycles a track tick checkpoints drained counters
//! into a mergeable `checkpoint` record (never attempted, so
//! merging more deltas under its ID is safe). This bounds crash
//! loss to one track interval (~10s) instead of a full push
//! interval (~60s), which is xbnode's loss window.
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
    /// record (or the PxBoard outbox), never at the call site,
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
        if let Some(panel) = &self.machine.pxboard {
            // PxBoard has its own durable outbox; alive/status ride
            // their own RPCs there.
            if let Some(alive) = extras.alive {
                panel
                    .alive(self.node_id, alive.clone())
                    .await
                    .map_err(TrafficReportError::Definite)?;
            }
            return panel.traffic(self.node_id, traffic.clone()).await;
        }
        let mut state = self.report_state.lock().await;
        self.replay_pending_locked(&mut state).await?;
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
        let path =
            record_path("xboard-traffic", self.node_id).map_err(TrafficReportError::Definite)?;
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
                remove_record(&path).await;
                state.retained_report_id = Some(report_id);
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
                Err(TrafficReportError::Permanent(error))
            }
            Err(uncertain) => Err(uncertain),
        }
    }

    /// Checkpoint drained counters between push cycles. Merges
    /// into the node's existing never-attempted checkpoint record
    /// when present. On error the caller should restore the deltas
    /// to local counters (nothing was persisted).
    pub async fn checkpoint_traffic(&self, traffic: &HashMap<i64, [u64; 2]>) -> anyhow::Result<()> {
        if self.machine.pxboard.is_some() || traffic.is_empty() {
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
                for (uid, [upload, download]) in traffic {
                    let entry = record.traffic.entry(*uid).or_insert([0, 0]);
                    entry[0] = entry[0].saturating_add(*upload);
                    entry[1] = entry[1].saturating_add(*download);
                }
                return write_record(&path, &record).await;
            }
        }
        let path = record_path("xboard-traffic", self.node_id)?;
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
            if !record.matches_machine(&self.machine)
                || record.node_id != self.node_id
                || !record.is_retryable()
            {
                continue;
            }
            // Freeze before sending: from here the payload is
            // immutable and checkpoint merges must not touch it.
            if record.status == "checkpoint" {
                record.status = "pending".into();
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
                    // Definite or Uncertain: the record stays for
                    // the next cycle. Either way new traffic must
                    // not overtake it this cycle.
                    let message = match &error {
                        TrafficReportError::Definite(error)
                        | TrafficReportError::Uncertain(error)
                        | TrafficReportError::Permanent(error) => format!("{error:#}"),
                    };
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
        if let Some(panel) = &self.machine.pxboard {
            return panel.traffic(self.node_id, traffic.clone()).await;
        }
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
                    for (uid, [upload, download]) in traffic {
                        let entry = record.traffic.entry(*uid).or_insert([0, 0]);
                        entry[0] = entry[0].saturating_add(*upload);
                        entry[1] = entry[1].saturating_add(*download);
                    }
                    write_record(&path, &record)
                        .await
                        .map_err(TrafficReportError::Uncertain)?;
                    merged = true;
                    break;
                }
            }
            if !merged {
                let report_id = state
                    .retained_report_id
                    .take()
                    .unwrap_or_else(new_report_id);
                let path = record_path("xboard-traffic", self.node_id)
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
        RecoveryRecord {
            panel: self.machine.base_url.clone(),
            machine_id: self.machine.machine_id,
            node_id: self.node_id,
            traffic,
            status: status.into(),
            report_id,
            attempts: 0,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
        }
    }
}

impl MachinePanelClient {
    /// Deliver every outstanding batch for this machine (including
    /// removed nodes) before panel migration. Legacy unconfirmed
    /// records block migration until manually reconciled.
    pub async fn ensure_traffic_reconciled(&self) -> anyhow::Result<()> {
        if let Some(panel) = &self.pxboard {
            return panel.drain_outboxes().await;
        }
        let records = read_records().await?;
        let mut pending_nodes = HashSet::new();
        for (path, record) in records {
            if !record.matches_machine(self) || record.status == "resolved" {
                continue;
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

fn record_path(prefix: &str, node_id: i64) -> anyhow::Result<PathBuf> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(std::env::current_dir()?.join(format!(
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

async fn read_records_filtered(
    node_id: Option<i64>,
) -> anyhow::Result<Vec<(PathBuf, RecoveryRecord)>> {
    let mut entries = fs::read_dir(std::env::current_dir()?).await?;
    let mut records = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".json")
            || !(name.starts_with("xboard-traffic-")
                || name.starts_with("xboard-final-")
                || name.starts_with("xboard-unconfirmed-"))
        {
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
                // file block all traffic reporting forever.
                let quarantine = path.with_extension("json.corrupt");
                tracing::error!(
                    path = %path.display(),
                    %error,
                    "quarantining unparseable traffic record; inspect it manually"
                );
                let _ = fs::rename(&path, &quarantine).await;
                continue;
            }
        };
        records.push((path, record));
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
    let mut file = options.open(&temporary).await?;
    file.write_all(&serde_json::to_vec(record)?).await?;
    file.sync_all().await?;
    drop(file);
    fs::rename(&temporary, path).await?;
    // Directory sync is crash-durability only. Its failure must
    // not turn a persisted record into an error: callers restore
    // deltas on error, which would double-count a record that
    // actually landed. After the rename the record is visible to
    // replay regardless.
    let _ = sync_directory(path.parent().unwrap_or(Path::new("."))).await;
    Ok(())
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
