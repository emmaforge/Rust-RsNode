//! JoinSet-backed registry for detached tasks owned by one
//! router build.
//!
//! Previously every listener/relay was a bare `tokio::spawn`
//! whose `JoinHandle` was kept (or, for per-connection children,
//! dropped entirely). Aborting a replaced router's listener
//! handles did not touch those children: dns-direct connections,
//! chain-relay connections and chain UDP peer associations kept
//! running against the old router's DNS/outbound configuration
//! until they happened to idle out — a slow-loris client could
//! pin one forever.
//!
//! Now every task a router build spawns — listeners, relays and
//! their per-connection children — registers in one
//! `TaskRegistry`. Discarding a router (failed build, node
//! shutdown) calls `abort_all`, which cancels the whole tree,
//! children included. Replacing a serving router on a geo/config
//! hot swap calls `drain_all` instead: established chain/dns
//! connections finish naturally within a bounded grace, then
//! the tree is aborted — a weekly geo refresh must not sever
//! every chained connection at once. Finished tasks are reaped
//! on each spawn so the set cannot grow without bound under
//! connection churn.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::task::{AbortHandle, JoinSet};

#[derive(Default)]
pub(crate) struct TaskRegistry {
    set: Mutex<JoinSet<()>>,
    /// Set by `abort_all`: a listener racing the abort must not
    /// register a fresh child into the dead registry afterwards
    /// (it would escape cancellation while holding the registry
    /// alive through its own clone).
    closed: AtomicBool,
    /// Set by `drain_all`: a grace timer is already running for
    /// this registry, so a second drain must not stack timers.
    draining: AtomicBool,
    /// Abort handles of listener tasks, aborted the moment a
    /// drain starts so the old tree stops accepting new work
    /// while established children finish.
    listeners: Mutex<Vec<AbortHandle>>,
    reaper_started: AtomicBool,
    /// Self weak reference so the trait-object spawn path
    /// (only `&self`) can kick the reaper (audit13 L-06).
    weak_self: Mutex<Weak<Self>>,
}

/// Bounded grace a replaced router's task tree gets to finish
/// established connections before `drain_all` aborts it.
pub(crate) const ROUTER_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(120);

impl TaskRegistry {
    pub(crate) fn new() -> Arc<Self> {
        let registry = Arc::new(Self::default());
        *registry.weak_self.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&registry);
        registry
    }

    /// Reap finished children, logging failures AFTER the set
    /// lock is dropped (audit13 L-06: log I/O under the lock
    /// blocked concurrent drain/abort registration).
    fn reap_finished(&self) {
        let failures: Vec<tokio::task::JoinError> = {
            let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
            let mut failures = Vec::new();
            while let Some(result) = set.try_join_next() {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    failures.push(error);
                }
            }
            failures
        };
        for error in failures {
            tracing::warn!("registered task failed: {error:?}");
        }
    }

    /// Spawn `future` as a registered child. Panics outside a
    /// Tokio runtime, exactly like `tokio::spawn`.
    /// Returns false when the registry is already closed and
    /// the future was dropped instead of spawned, so callers
    /// that care can tell the listener never started.
    pub(crate) fn spawn<F>(self: &Arc<Self>, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        self.reap_finished();
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        set.spawn(future);
        drop(set);
        self.ensure_reaper();
        true
    }

    /// Spawn a listener task: like `spawn`, but `drain_all`
    /// aborts it immediately instead of letting it accept new
    /// connections for the whole grace period.
    pub(crate) fn spawn_listener<F>(self: &Arc<Self>, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        self.reap_finished();
        // Lock order listeners -> set everywhere both are held.
        let mut listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        listeners.retain(|handle| !handle.is_finished());
        listeners.push(set.spawn(future));
        drop(set);
        drop(listeners);
        self.ensure_reaper();
        true
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self.reaper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            self.reaper_started.store(false, Ordering::SeqCst);
            return;
        }
        // audit18 L19: weak hold -- a forgotten registry
        // (no abort_all) must still drop, aborting its
        // JoinSet, instead of the reaper pinning it forever.
        let registry = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let Some(registry) = registry.upgrade() else {
                    return;
                };
                // Final reap even when closed so abort_all
                // entries do not linger until registry drop.
                registry.reap_finished();
                if registry.closed.load(Ordering::SeqCst) {
                    return;
                }
            }
        });
    }

    /// Cancel every registered task, listeners and in-flight
    /// per-connection children alike. Cancellation is delivered
    /// at each task's next await point; the set itself is
    /// dropped with the registry, which aborts anything still
    /// registered at that point.
    /// Drain instead of aborting: established per-connection
    /// children keep running (new flows already use the
    /// replacement router; only in-flight dials to this tree's
    /// loopback listeners can still land here) and the whole
    /// tree is aborted when `grace` elapses. Idempotent, and a
    /// later `abort_all` still cancels immediately.
    pub(crate) fn drain_all(self: &Arc<Self>, grace: std::time::Duration) {
        if self.closed.load(Ordering::SeqCst) || self.draining.swap(true, Ordering::SeqCst) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            // No runtime to run the grace timer on: fall back to
            // the immediate abort rather than leaking the tree.
            self.abort_all();
            return;
        }
        // Stop accepting new work at once; established children
        // keep the grace period. `spawn` also refuses while
        // draining, so a listener that somehow survives cannot
        // register fresh children into the old tree.
        {
            let mut listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            for handle in listeners.drain(..) {
                handle.abort();
            }
        }
        let registry = self.clone();
        // Timer lives in the registry set, not a bare spawn:
        // abort_all cancels it with everything else. Recheck
        // `closed` under the set lock: an abort racing the
        // drain must not leave a timer in a dead registry.
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        set.spawn(async move {
            tokio::time::sleep(grace).await;
            registry.abort_all();
        });
    }

    pub(crate) fn abort_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        {
            let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
            set.abort_all();
        }
        self.reap_finished();
        // Aborted tasks finish asynchronously; one delayed
        // reap clears their entries instead of pinning them
        // until the registry itself drops (audit13 L-06).
        if let Some(registry) = self
            .weak_self
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                registry.reap_finished();
            });
        }
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Ambient spawner handle for Aerion client listeners:
    /// every task an outbound client spawns (per-connection,
    /// session readers/heartbeats, relay directions) registers
    /// in this tree instead of detaching from the listener.
    pub(crate) fn client_spawner(
        self: &Arc<Self>,
    ) -> Arc<dyn ::aerion::client_tasks::ClientTaskSpawner> {
        self.clone()
    }
}

impl ::aerion::client_tasks::ClientTaskSpawner for TaskRegistry {
    fn spawn_boxed(
        &self,
        future: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> tokio::task::JoinHandle<()> {
        // The inner task is gated on registration confirmation
        // (audit13 M-D): it does not poll `future` until the
        // wrapper is registered in the tree, so a refused spawn
        // (draining/closed) drops the future with zero side
        // effects — previously the inner task was spawned first
        // and could dial/send on another worker before the
        // refusal abort landed.
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let inner = tokio::spawn(async move {
            if go_rx.await.is_ok() {
                future.await;
            }
            // Refused: `future` drops here unpolled.
            let _ = done_tx.send(());
        });
        let abort = inner.abort_handle();
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let guard = AbortOnDrop(abort);
        // Registration goes through the raw set: this trait
        // method only has &self, and `spawn` needs Arc<Self>
        // for the reaper. The wrapper finishes with the inner
        // task (oneshot), so finished entries reap normally;
        // aborting the wrapper drops the guard, which aborts
        // the inner task.
        let registered = self.spawn_registered(async move {
            let _guard = guard;
            let _ = done_rx.await;
        });
        if registered {
            let _ = go_tx.send(());
        } else {
            // Drop the go sender: inner wakes, drops the future
            // unpolled, and finishes as a clean no-op. Abort it
            // too so the returned handle resolves cancelled
            // promptly rather than Ok.
            drop(go_tx);
            inner.abort();
        }
        inner
    }
}

impl TaskRegistry {
    /// Register a future without an `Arc<Self>` (trait-object
    /// spawn path). Same closed/draining refusal, reaping and
    /// reaper kick as `spawn`.
    fn spawn_registered<F>(&self, future: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        self.reap_finished();
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst) {
            return false;
        }
        set.spawn(future);
        drop(set);
        if let Some(registry) = self
            .weak_self
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
        {
            registry.ensure_reaper();
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.set.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn abort_all_cancels_children_not_just_listeners() {
        let registry = TaskRegistry::new();
        let child_ran = Arc::new(AtomicBool::new(false));
        let child_cancelled = Arc::new(AtomicBool::new(false));
        // A "listener" that spawns a long-lived child into the
        // same registry, mirroring dns-direct / chain relays.
        let inner = registry.clone();
        let ran = child_ran.clone();
        let cancelled = child_cancelled.clone();
        registry.spawn(async move {
            inner.spawn(async move {
                ran.store(true, Ordering::SeqCst);
                struct Guard(Arc<AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = Guard(cancelled);
                std::future::pending::<()>().await;
            });
            std::future::pending::<()>().await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(child_ran.load(Ordering::SeqCst));
        registry.abort_all();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            child_cancelled.load(Ordering::SeqCst),
            "child task must be cancelled with its registry"
        );
    }

    #[tokio::test]
    async fn client_spawner_tasks_abort_with_tree() {
        // Outbound client shape: listener scoped with the
        // registry spawner, connection task spawned through
        // Aerion's spawn_client_task path (here via the trait
        // directly, as Aerion's helper is crate-private).
        let registry = TaskRegistry::new();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let spawner = registry.client_spawner();
        let handle = spawner.spawn_boxed(Box::pin(async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(flag);
            std::future::pending::<()>().await;
        }));
        tokio::time::sleep(Duration::from_millis(30)).await;
        registry.abort_all();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            cancelled.load(Ordering::SeqCst),
            "client task aborted with tree"
        );
        assert!(handle.await.is_err(), "inner handle resolves cancelled");
    }

    #[tokio::test]
    async fn spawn_after_abort_is_refused() {
        let registry = TaskRegistry::new();
        registry.abort_all();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        registry.spawn(async move {
            flag.store(true, Ordering::SeqCst);
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!ran.load(Ordering::SeqCst));
        assert_eq!(registry.len(), 0);
    }

    #[tokio::test]
    async fn finished_tasks_are_reaped_on_spawn() {
        let registry = TaskRegistry::new();
        for _ in 0..16 {
            registry.spawn(async {});
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        registry.spawn(std::future::pending::<()>());
        assert_eq!(registry.len(), 1, "finished entries must be reaped");
        registry.abort_all();
    }
    #[tokio::test]
    async fn drain_all_lets_established_child_finish_then_aborts_tree() {
        let registry = TaskRegistry::new();
        let finished = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        registry.spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            done.store(true, Ordering::SeqCst);
        });
        let guard_flag = cancelled.clone();
        registry.spawn(async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(guard_flag);
            std::future::pending::<()>().await;
        });
        registry.drain_all(Duration::from_millis(120));
        // Established child is not severed by the drain itself.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            finished.load(Ordering::SeqCst),
            "short child finishes in grace"
        );
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "long child still alive during grace"
        );
        // After the bounded grace the tree is aborted.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(cancelled.load(Ordering::SeqCst), "tree aborted after grace");
        // Spawn after the drain deadline is refused like abort.
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        assert!(!registry.spawn(async move {
            flag.store(true, Ordering::SeqCst);
        }));
    }

    #[tokio::test]
    async fn drain_aborts_listener_and_refuses_new_spawns() {
        let registry = TaskRegistry::new();
        let listener_cancelled = Arc::new(AtomicBool::new(false));
        let flag = listener_cancelled.clone();
        assert!(registry.spawn_listener(async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(flag);
            std::future::pending::<()>().await;
        }));
        let child_done = Arc::new(AtomicBool::new(false));
        let done = child_done.clone();
        assert!(registry.spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            done.store(true, Ordering::SeqCst);
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        registry.drain_all(Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            listener_cancelled.load(Ordering::SeqCst),
            "listener aborted at drain start"
        );
        assert!(
            child_done.load(Ordering::SeqCst),
            "established child finishes during grace"
        );
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        assert!(!registry.spawn(async move {
            flag.store(true, Ordering::SeqCst);
        }));
        assert!(!registry.spawn_listener(async {}));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!ran.load(Ordering::SeqCst));
        registry.abort_all();
    }

    #[tokio::test]
    async fn abort_all_during_drain_cancels_immediately() {
        let registry = TaskRegistry::new();
        let started = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let started_flag = started.clone();
        let flag = cancelled.clone();
        registry.spawn(async move {
            struct Guard(Arc<AtomicBool>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _guard = Guard(flag);
            started_flag.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        });
        // Wait until the child actually runs: aborting before
        // its first poll drops the future without the guard
        // ever existing.
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        registry.drain_all(Duration::from_secs(60));
        registry.abort_all();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(cancelled.load(Ordering::SeqCst));
    }
}
