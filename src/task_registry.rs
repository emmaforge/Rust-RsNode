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
//! `TaskRegistry`. Replacing or discarding the router calls
//! `abort_all`, which cancels the whole tree, children included.
//! Finished tasks are reaped on each spawn so the set cannot
//! grow without bound under connection churn.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinSet;

#[derive(Default)]
pub(crate) struct TaskRegistry {
    set: Mutex<JoinSet<()>>,
    /// Set by `abort_all`: a listener racing the abort must not
    /// register a fresh child into the dead registry afterwards
    /// (it would escape cancellation while holding the registry
    /// alive through its own clone).
    closed: AtomicBool,
}

impl TaskRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Spawn `future` as a registered child. Panics outside a
    /// Tokio runtime, exactly like `tokio::spawn`.
    pub(crate) fn spawn<F>(&self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut set = self.set.lock().expect("task registry lock poisoned");
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        // Reap finished children so a long-lived registry does
        // not accumulate one JoinSet entry per past connection.
        while set.try_join_next().is_some() {}
        set.spawn(future);
    }

    /// Cancel every registered task, listeners and in-flight
    /// per-connection children alike. Cancellation is delivered
    /// at each task's next await point; the set itself is
    /// dropped with the registry, which aborts anything still
    /// registered at that point.
    pub(crate) fn abort_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut set = self.set.lock().expect("task registry lock poisoned");
        set.abort_all();
        while set.try_join_next().is_some() {}
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.set.lock().expect("task registry lock poisoned").len()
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
}
