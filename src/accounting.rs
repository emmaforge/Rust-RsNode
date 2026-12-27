use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::panel::PanelUser;

#[derive(Debug, Default)]
pub struct UsageCounter {
    upload: AtomicU64,
    download: AtomicU64,
}

impl UsageCounter {
    pub fn record_upload(&self, bytes: u64) {
        if bytes > 0 {
            self.upload.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn record_download(&self, bytes: u64) {
        if bytes > 0 {
            self.download.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn snapshot_if_ready(&self, min_traffic_bytes: u64) -> Option<[u64; 2]> {
        let upload = self.upload.swap(0, Ordering::AcqRel);
        let download = self.download.swap(0, Ordering::AcqRel);
        let total = upload + download;
        if total == 0 {
            return None;
        }
        if total < min_traffic_bytes {
            self.restore(upload, download);
            return None;
        }
        Some([upload, download])
    }

    fn is_zero(&self) -> bool {
        self.upload.load(Ordering::Relaxed) == 0 && self.download.load(Ordering::Relaxed) == 0
    }

    fn restore(&self, upload: u64, download: u64) {
        if upload > 0 {
            self.upload.fetch_add(upload, Ordering::Release);
        }
        if download > 0 {
            self.download.fetch_add(download, Ordering::Release);
        }
    }
}

#[derive(Debug, Default)]
pub struct Accounting {
    traffic: RwLock<HashMap<i64, Arc<UsageCounter>>>,
    active: RwLock<Option<HashSet<i64>>>,
}

fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}
fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

impl Accounting {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn replace_users(&self, users: &[PanelUser]) {
        let active: HashSet<i64> = users.iter().map(|u| u.id).collect();
        let mut traffic = write_lock(&self.traffic);
        for user in users {
            traffic
                .entry(user.id)
                .or_insert_with(|| Arc::new(UsageCounter::default()));
        }
        // Removed users keep counters only while unreported usage
        // remains; snapshot drains them at min=0 and the next
        // replace reclaims the entry (no unbounded churn growth).
        traffic.retain(|uid, counter| active.contains(uid) || !counter.is_zero());
        drop(traffic);
        *write_lock(&self.active) = Some(active);
    }

    pub fn traffic_counter(&self, uid: i64) -> Arc<UsageCounter> {
        if let Some(counter) = self
            .traffic
            .read()
            .expect("traffic lock poisoned")
            .get(&uid)
            .cloned()
        {
            return counter;
        }
        let mut guard = write_lock(&self.traffic);
        guard
            .entry(uid)
            .or_insert_with(|| Arc::new(UsageCounter::default()))
            .clone()
    }

    /// Record flushed deltas without cloning the counter `Arc`
    /// out of the map (the flush path runs per user per tick).
    pub fn record_traffic(&self, uid: i64, upload: u64, download: u64) {
        if upload == 0 && download == 0 {
            return;
        }
        if let Some(counter) = self
            .traffic
            .read()
            .expect("traffic lock poisoned")
            .get(&uid)
        {
            counter.record_upload(upload);
            counter.record_download(download);
            return;
        }
        let counter = self.traffic_counter(uid);
        counter.record_upload(upload);
        counter.record_download(download);
    }

    pub fn snapshot_traffic(&self, min_traffic_bytes: u64) -> HashMap<i64, [u64; 2]> {
        // Drain under the read lock: counters are atomics and the
        // swap loop takes no other lock, so writers (new-user
        // inserts only) wait microseconds. This avoids collecting
        // a Vec of cloned counter Arcs on every report/checkpoint
        // tick.
        let counters = read_lock(&self.traffic);
        let active = read_lock(&self.active);
        let mut snapshot = HashMap::new();
        for (uid, counter) in counters.iter() {
            // Deleted users drain fully (even below the report
            // threshold) so their counters can be reclaimed.
            let min = match &*active {
                Some(set) if !set.contains(uid) => 0,
                _ => min_traffic_bytes,
            };
            if let Some(usage) = counter.snapshot_if_ready(min) {
                snapshot.insert(*uid, usage);
            }
        }
        snapshot
    }

    pub fn restore_traffic(&self, traffic: &HashMap<i64, [u64; 2]>) {
        for (uid, [upload, download]) in traffic {
            self.traffic_counter(*uid).restore(*upload, *download);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_users_preserves_unreported_counters() {
        let accounting = Accounting::new();
        accounting.replace_users(&[PanelUser {
            id: 1,
            ..Default::default()
        }]);
        accounting.traffic_counter(1).record_upload(100);

        accounting.replace_users(&[PanelUser {
            id: 2,
            ..Default::default()
        }]);

        assert_eq!(accounting.snapshot_traffic(0).get(&1), Some(&[100, 0]));
        accounting.traffic_counter(2).record_download(40);
        assert_eq!(accounting.snapshot_traffic(0).get(&2), Some(&[0, 40]));
    }

    #[test]
    fn deleted_user_small_usage_drains_and_reclaims() {
        let accounting = Accounting::new();
        accounting.replace_users(&[PanelUser {
            id: 1,
            ..Default::default()
        }]);
        accounting.traffic_counter(1).record_upload(5);
        accounting.replace_users(&[PanelUser {
            id: 2,
            ..Default::default()
        }]);
        // Below a large threshold, deleted user still drains.
        assert_eq!(
            accounting.snapshot_traffic(1_000_000).get(&1),
            Some(&[5, 0])
        );
        accounting.replace_users(&[PanelUser {
            id: 2,
            ..Default::default()
        }]);
        assert!(!read_lock(&accounting.traffic).contains_key(&1));
    }

    #[test]
    fn restores_traffic_after_failed_push() {
        let accounting = Accounting::new();
        let counter = accounting.traffic_counter(1);
        counter.record_upload(100);
        counter.record_download(40);

        let snapshot = accounting.snapshot_traffic(0);
        assert_eq!(snapshot.get(&1), Some(&[100, 40]));
        assert!(accounting.snapshot_traffic(0).is_empty());

        accounting.restore_traffic(&snapshot);
        assert_eq!(accounting.snapshot_traffic(0).get(&1), Some(&[100, 40]));
    }

    #[test]
    fn concurrent_snapshot_restore_conserves_bytes() {
        let accounting = Accounting::new();
        let counter = accounting.traffic_counter(1);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let accounting = accounting.clone();
            let counter = counter.clone();
            handles.push(std::thread::spawn(move || {
                let mut taken = 0u64;
                for _ in 0..1000 {
                    counter.record_upload(3);
                    let snapshot = accounting.snapshot_traffic(0);
                    if let Some([upload, _]) = snapshot.get(&1) {
                        taken += upload;
                    }
                    // Restore half the time: bytes must exist in
                    // exactly one place at all times.
                    if taken % 2 == 0 {
                        accounting.restore_traffic(&snapshot);
                        taken -= snapshot.get(&1).map(|[u, _]| *u).unwrap_or(0);
                    }
                }
                taken
            }));
        }
        let taken: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        let remaining = accounting
            .snapshot_traffic(0)
            .get(&1)
            .map(|[u, _]| *u)
            .unwrap_or(0);
        assert_eq!(taken + remaining, 8 * 1000 * 3);
    }

    #[test]
    fn keeps_small_traffic_until_threshold_is_met() {
        let accounting = Accounting::new();
        let counter = accounting.traffic_counter(1);
        counter.record_upload(10);
        counter.record_download(5);

        assert!(accounting.snapshot_traffic(20).is_empty());
        counter.record_upload(5);
        assert_eq!(accounting.snapshot_traffic(20).get(&1), Some(&[15, 5]));
    }
}
