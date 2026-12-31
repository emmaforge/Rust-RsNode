//! Tracing setup, overridable via `RUST_LOG`.
//!
//! Formatted events go through a bounded non-blocking queue to a
//! dedicated writer thread instead of being written to stdout
//! synchronously on the data-plane task that logged them. Under a
//! connection-failure / scan storm, synchronous stdout (a pipe to
//! systemd-journal or a file) can block a tokio worker and turn a
//! logging burst into tail latency for real traffic. With the
//! queue, logging a line costs one formatting pass plus a
//! `try_send`; if the writer falls behind by more than
//! [`LOG_QUEUE_CAPACITY`] lines or [`LOG_QUEUE_MAX_BYTES`]
//! queued bytes, further lines are dropped and counted, and
//! the writer emits a single summary line when it catches up. Logs are the one data stream where dropping under
//! overload is the right trade: the alternative is dropping or
//! delaying proxied traffic instead.
//!
//! `RSNODE_LOG_BLOCKING=1` restores the old synchronous stdout
//! writer (e.g. when debugging with output that must survive an
//! immediate `process::exit`).

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::{EnvFilter, Registry, fmt, prelude::*};

/// Default filter when `RUST_LOG` is unset.
pub const DEFAULT_ENV_FILTER: &str = "info";

/// Lines buffered between logging tasks and the writer thread.
/// At ~200 bytes/line this absorbs bursts far beyond
/// steady-state log volume; the byte budget below is what
/// actually bounds queued memory.
const LOG_QUEUE_CAPACITY: usize = 8192;
/// Per-line byte cap. On its own this did NOT bound the queue:
/// 8192 lines x 16 KiB is 128 MiB of queued log data under a
/// scan/failure storm with long lines.
const LOG_LINE_MAX_BYTES: usize = 16 * 1024;
/// Total bytes buffered between logging tasks and the writer
/// thread, enforced in addition to the line cap. A line is
/// admitted only if its bytes fit the remaining budget, so
/// queued log memory stays at or under 4 MiB (plus one
/// in-flight line per logging thread being formatted) no
/// matter how long the lines are — well under the old 128 MiB
/// worst case, while still holding ~20k typical lines' worth
/// of burst (the 8192-line cap binds first for short lines).
const LOG_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Owns the writer thread for the process lifetime. Dropping it
/// (end of `main`) gives the writer a bounded moment to flush the
/// queue before exit; it never blocks shutdown on a stuck stdout.
pub struct LogGuard {
    queued: Arc<AtomicUsize>,
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        // The fmt layer holds a sender clone for the process
        // lifetime, so the writer thread never sees the queue
        // close; instead wait (bounded) until it has written
        // everything queued so far. A stuck stdout must not block
        // shutdown, hence the deadline.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while self.queued.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

pub fn init() -> LogGuard {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|error| {
        if std::env::var_os("RUST_LOG").is_some() {
            eprintln!("rsnode: invalid RUST_LOG ({error}); falling back to {DEFAULT_ENV_FILTER}");
        }
        EnvFilter::new(DEFAULT_ENV_FILTER)
    });

    // audit18 L25: same boolean spellings as elsewhere;
    // "false" used to read as enable. Unknown warns.
    // Spelling table mirrors Aerion io_util::parse_env_bool
    // (audit19 L12: keep in sync; empty = unset, non-Unicode
    // warns instead of silently defaulting).
    let log_blocking = match std::env::var("RSNODE_LOG_BLOCKING") {
        Err(std::env::VarError::NotPresent) => false,
        Err(std::env::VarError::NotUnicode(_)) => {
            eprintln!("rsnode: non-Unicode RSNODE_LOG_BLOCKING value; using non-blocking");
            false
        }
        Ok(value) if value.trim().is_empty() => false,
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => {
                let bounded: String = value.chars().take(64).collect();
                eprintln!(
                    "rsnode: unrecognized RSNODE_LOG_BLOCKING value {bounded:?}; using non-blocking"
                );
                false
            }
        },
    };
    if log_blocking {
        Registry::default()
            .with(env_filter)
            .with(SuppressRoutineAerion)
            .with(fmt::layer())
            .init();
        return LogGuard {
            queued: Arc::new(AtomicUsize::new(0)),
        };
    }

    let (writer, guard) = NonBlockingWriter::spawn(LOG_QUEUE_CAPACITY, LOG_QUEUE_MAX_BYTES);
    Registry::default()
        .with(env_filter)
        .with(SuppressRoutineAerion)
        .with(fmt::layer().with_writer(writer))
        .init();
    guard
}

/// `MakeWriter` that hands each formatted event to the writer
/// thread. The fmt layer creates one writer per event and writes
/// the whole line into it, so buffering until drop preserves line
/// atomicity without locking on the logging task.
#[derive(Clone)]
struct NonBlockingWriter {
    sender: mpsc::SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
    queued: Arc<AtomicUsize>,
    /// Bytes currently reserved by queued (not yet written)
    /// lines. A producer reserves its line's bytes before
    /// enqueueing and the writer releases them after writing,
    /// so the sum of queued line lengths never exceeds
    /// `byte_budget`.
    queued_bytes: Arc<AtomicUsize>,
    byte_budget: usize,
}

impl NonBlockingWriter {
    fn spawn(capacity: usize, byte_budget: usize) -> (Self, LogGuard) {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let queued = Arc::new(AtomicUsize::new(0));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let writer_dropped = dropped.clone();
        let writer_queued = queued.clone();
        let writer_queued_bytes = queued_bytes.clone();
        std::thread::Builder::new()
            .name("rsnode-log-writer".to_string())
            .spawn(move || run_writer(receiver, writer_dropped, writer_queued, writer_queued_bytes))
            .expect("spawn log writer thread");
        let guard = LogGuard {
            queued: queued.clone(),
        };
        (
            Self {
                sender,
                dropped,
                queued,
                queued_bytes,
                byte_budget,
            },
            guard,
        )
    }
}

fn run_writer(
    receiver: mpsc::Receiver<Vec<u8>>,
    dropped: Arc<AtomicU64>,
    queued: Arc<AtomicUsize>,
    queued_bytes: Arc<AtomicUsize>,
) {
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut reported_dropped = 0u64;
    loop {
        // recv_timeout so a dropped-lines summary is emitted
        // even when no further log line ever arrives.
        let line = match receiver.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let total_dropped = dropped.load(Ordering::Relaxed);
                if total_dropped > reported_dropped {
                    let _ = writeln!(
                        out,
                        "rsnode: dropped {} log line(s) (log queue full)",
                        total_dropped - reported_dropped
                    );
                    reported_dropped = total_dropped;
                    let _ = out.flush();
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut batch = 1usize;
        let mut batch_bytes = line.len();
        let _ = out.write_all(&line);
        // Drain whatever else is already queued before flushing,
        // so a burst costs one write batch, not one per line.
        while let Ok(line) = receiver.try_recv() {
            batch_bytes += line.len();
            let _ = out.write_all(&line);
            batch += 1;
        }
        let total_dropped = dropped.load(Ordering::Relaxed);
        if total_dropped > reported_dropped {
            let _ = writeln!(
                out,
                "rsnode: dropped {} log line(s) (log queue full)",
                total_dropped - reported_dropped
            );
            reported_dropped = total_dropped;
        }
        let _ = out.flush();
        // Release the batch's byte reservation only after the
        // lines are written: until then they still occupy the
        // budget, whether sitting in the channel or in this
        // thread's batch.
        queued_bytes.fetch_sub(batch_bytes, Ordering::Relaxed);
        queued.fetch_sub(batch, Ordering::Relaxed);
    }
    let _ = out.flush();
}

struct QueuedLineWriter {
    buffer: Vec<u8>,
    truncated: bool,
    sender: mpsc::SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
    queued: Arc<AtomicUsize>,
    queued_bytes: Arc<AtomicUsize>,
    byte_budget: usize,
}

impl std::io::Write for QueuedLineWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let room = LOG_LINE_MAX_BYTES.saturating_sub(self.buffer.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        self.buffer
            .extend_from_slice(&bytes[..room.min(bytes.len())]);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for QueuedLineWriter {
    fn drop(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let mut line = std::mem::take(&mut self.buffer);
        if self.truncated {
            // Mark truncation and never split a UTF-8 sequence.
            while !line.is_empty() && std::str::from_utf8(&line).is_err() {
                line.pop();
            }
            line.extend_from_slice(b" ...[truncated]\n");
        }
        // Reserve this line's bytes against the byte budget
        // before enqueueing. `fetch_add` returns the previous
        // total: the line is admitted only if it fits whole, so
        // the sum of admitted (queued) line lengths never
        // exceeds the budget even with concurrent producers —
        // over-budget reservations are rolled back and the line
        // dropped and counted, exactly like a full line queue.
        let line_bytes = line.len();
        let reserved_before = self.queued_bytes.fetch_add(line_bytes, Ordering::Relaxed);
        if reserved_before.saturating_add(line_bytes) > self.byte_budget {
            self.queued_bytes.fetch_sub(line_bytes, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.queued.fetch_add(1, Ordering::Relaxed);
        if self.sender.try_send(line).is_err() {
            // Line queue full (or writer gone): drop, never
            // block the logging task, and release the byte
            // reservation so it cannot leak budget.
            self.queued.fetch_sub(1, Ordering::Relaxed);
            self.queued_bytes.fetch_sub(line_bytes, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl<'a> MakeWriter<'a> for NonBlockingWriter {
    type Writer = QueuedLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        QueuedLineWriter {
            buffer: Vec::with_capacity(256),
            truncated: false,
            sender: self.sender.clone(),
            dropped: self.dropped.clone(),
            queued: self.queued.clone(),
            queued_bytes: self.queued_bytes.clone(),
            byte_budget: self.byte_budget,
        }
    }
}

struct SuppressRoutineAerion;

impl<S> Layer<S> for SuppressRoutineAerion
where
    S: Subscriber,
{
    fn event_enabled(&self, event: &Event<'_>, _ctx: Context<'_, S>) -> bool {
        if *event.metadata().level() != Level::WARN {
            return true;
        }
        let target = event.metadata().target();
        if !target.starts_with("aerion") {
            return true;
        }
        let mut visitor = WarnFieldsVisitor::default();
        event.record(&mut visitor);
        !visitor.routine
    }
}

/// Streaming marker check: each field is formatted into one reused
/// buffer and tested immediately, stopping at the first routine
/// marker. The previous version collected every field into a
/// `Vec<String>` and joined them, so even suppressed warnings paid
/// a full set of allocations.
#[derive(Default)]
struct WarnFieldsVisitor {
    scratch: String,
    joined: String,
    routine: bool,
}

impl WarnFieldsVisitor {
    fn check(&mut self, text: &str) {
        if self.routine {
            return;
        }
        if is_routine_aerion_warn(text) {
            self.routine = true;
            return;
        }
        // Markers split across fields: check the joined text too
        // (bounded).
        if self.joined.len() < 4096 {
            self.joined.push_str(text);
            self.joined.push(' ');
            if is_routine_aerion_warn(&self.joined) {
                self.routine = true;
            }
        }
    }
}

impl Visit for WarnFieldsVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if self.routine {
            return;
        }
        self.scratch.clear();
        // Markers live inside a single field's text in practice
        // (message/error are single fields), so per-field checking
        // is equivalent for the marker set below.
        let _ = write!(self.scratch, "{}={value:?}", field.name());
        let scratch = std::mem::take(&mut self.scratch);
        self.check(&scratch);
        self.scratch = scratch;
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if self.routine {
            return;
        }
        self.check(value);
        if !self.routine {
            self.check(field.name());
        }
    }
}

fn is_routine_aerion_warn(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "Broken pipe",
        "early eof",
        "Connection reset",
        "Connection aborted",
        "BadCertificate",
        "EncryptedClientHelloRequired",
        "UOT request is empty",
    ];
    MARKERS.iter().any(|marker| text.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_common_disconnect_and_probe_warnings() {
        assert!(is_routine_aerion_warn(
            "message=client 1.2.3.4:1 failed: write Aerion frame error=Broken pipe (os error 32)"
        ));
        assert!(is_routine_aerion_warn(
            "message=open stream failed: UOT request is empty"
        ));
        assert!(is_routine_aerion_warn(
            "message=client 1.2.3.4:1 failed: accept TLS client error=received fatal alert: BadCertificate"
        ));
    }

    #[test]
    fn keeps_unexpected_aerion_warnings() {
        assert!(!is_routine_aerion_warn(
            "message=client 1.2.3.4:1 failed: client did not send settings before SYN"
        ));
    }

    fn test_writer(
        capacity: usize,
        byte_budget: usize,
    ) -> (
        NonBlockingWriter,
        mpsc::Receiver<Vec<u8>>,
        Arc<AtomicU64>,
        Arc<AtomicUsize>,
    ) {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let writer = NonBlockingWriter {
            sender,
            dropped: dropped.clone(),
            queued: Arc::new(AtomicUsize::new(0)),
            queued_bytes: queued_bytes.clone(),
            byte_budget,
        };
        (writer, receiver, dropped, queued_bytes)
    }

    #[test]
    fn queued_writer_drops_instead_of_blocking_when_full() {
        // Capacity 1 with nobody draining: first line queues, the
        // rest drop and are counted (simulating a stuck stdout).
        // The byte reservations of line-cap drops must be
        // released, not leaked against the budget.
        let (writer, _receiver, dropped, queued_bytes) = test_writer(1, LOG_QUEUE_MAX_BYTES);
        for _ in 0..10 {
            let mut line = writer.make_writer();
            line.write_all(b"log line\n").expect("write to queue");
            drop(line);
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 9);
        assert_eq!(queued_bytes.load(Ordering::Relaxed), b"log line\n".len());
    }

    #[test]
    fn queued_writer_preserves_whole_lines() {
        let (writer, receiver, _dropped, _queued_bytes) = test_writer(4, LOG_QUEUE_MAX_BYTES);
        let mut line = writer.make_writer();
        line.write_all(b"part one ").expect("write");
        line.write_all(b"part two\n").expect("write");
        drop(line);
        assert_eq!(
            receiver.recv().expect("queued line"),
            b"part one part two\n"
        );
    }

    #[test]
    fn queued_writer_enforces_byte_budget_in_addition_to_line_cap() {
        // Line cap is generous; the byte budget must bind first:
        // 100-byte lines against a 250-byte budget admit exactly
        // two, the rest drop and are counted.
        let (writer, receiver, dropped, queued_bytes) = test_writer(1024, 250);
        for _ in 0..10 {
            let mut line = writer.make_writer();
            line.write_all(&[b'x'; 100]).expect("write to queue");
            drop(line);
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 8);
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 200);
        assert!(queued_bytes.load(Ordering::Relaxed) <= 250);
        // A line that fits the remaining 50 bytes is still
        // admitted; one byte over is not.
        let mut line = writer.make_writer();
        line.write_all(&[b'y'; 50]).expect("write");
        drop(line);
        let mut line = writer.make_writer();
        line.write_all(b"z").expect("write");
        drop(line);
        assert_eq!(dropped.load(Ordering::Relaxed), 9);
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 250);
        let mut received = 0;
        while receiver.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 3);
    }

    #[test]
    fn queued_writer_byte_budget_bounds_worst_case_well_under_128_mib() {
        // The production constants: even max-length lines cannot
        // queue more than the byte budget, where the line cap
        // alone allowed 8192 x 16 KiB = 128 MiB.
        const {
            assert!(LOG_QUEUE_CAPACITY * LOG_LINE_MAX_BYTES == 128 * 1024 * 1024);
            assert!(LOG_QUEUE_MAX_BYTES <= 8 * 1024 * 1024);
        }
        let (writer, _receiver, dropped, queued_bytes) =
            test_writer(LOG_QUEUE_CAPACITY, LOG_QUEUE_MAX_BYTES);
        let max_line = vec![b'x'; LOG_LINE_MAX_BYTES];
        for _ in 0..LOG_QUEUE_CAPACITY {
            let mut line = writer.make_writer();
            line.write_all(&max_line).expect("write to queue");
            drop(line);
        }
        assert_eq!(
            queued_bytes.load(Ordering::Relaxed),
            LOG_QUEUE_MAX_BYTES,
            "queued bytes must stop exactly at the budget"
        );
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            (LOG_QUEUE_CAPACITY - LOG_QUEUE_MAX_BYTES / LOG_LINE_MAX_BYTES) as u64
        );
    }
}
