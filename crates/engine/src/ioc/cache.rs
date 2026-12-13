//! The verdict cache: content digests by file identity, so an unchanged
//! file is not hashed again (OVERVIEW.md, verdict cache).
//!
//! The cache stores the digest, not the verdict: the verdict is the
//! digest looked up in the set the caller holds now. So a list update can
//! never leave a stale verdict behind (a removed false positive stops
//! matching at once, a new indicator matches a file hashed before the
//! update), and it costs no rehashing; there is nothing to flush.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use antimalware_common::Sha256;

use crate::ioc::hash::FileIdentity;
use crate::ioc::limits::RACY_WINDOW;

/// What [`VerdictCache::insert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// The digest is stored (an older entry may have been evicted).
    Stored,
    /// Refused: the file changed less than
    /// [`RACY_WINDOW`] before now, or its times
    /// are in the future, so a later same-size rewrite could keep the
    /// identity.
    TooRecent,
    /// Refused: the cache has capacity 0.
    Disabled,
}

/// The cache's counters since it was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStats {
    /// Lookups that found a digest.
    pub hits: u64,
    /// Lookups that found none.
    pub misses: u64,
    /// Digests stored.
    pub inserts: u64,
    /// Entries removed to make room.
    pub evictions: u64,
    /// Inserts refused as too recent.
    pub refused_recent: u64,
    /// Entries now.
    pub len: usize,
    /// The bound on entries.
    pub capacity: usize,
}

#[derive(Debug)]
struct Slot {
    key: FileIdentity,
    digest: Sha256,
    referenced: bool,
}

#[derive(Debug)]
struct Inner {
    index: HashMap<FileIdentity, usize>,
    slots: Vec<Slot>,
    hand: usize,
    stats: CacheStats,
}

/// Digests by [`FileIdentity`], bounded, safe to share between worker
/// threads.
///
/// - Bound: at most `capacity` entries; about 200 bytes each with the
///   index (`memory_bytes`).
/// - Eviction: CLOCK (second chance). A hit marks its entry; when the
///   cache is full the hand sweeps the slots, clears marks and evicts the
///   first unmarked entry. New entries start unmarked, so a flood of new
///   files evicts other unreferenced entries first, and an entry used at
///   least once per sweep stays. An attacker who makes the agent hash
///   many files can only evict entries and cause rehashes; eviction never
///   gives a wrong verdict.
/// - Racy timestamps: an insert for a file whose mtime or ctime is within
///   [`RACY_WINDOW`] of now (or in the future)
///   is refused (DETECTION.md, caching, residual risks).
/// - Locking: one mutex around the map, held for a lookup or an insert
///   only; hashing happens outside it.
#[derive(Debug)]
pub struct VerdictCache {
    inner: Mutex<Inner>,
    capacity: usize,
}

impl VerdictCache {
    /// A cache of at most `capacity` entries. Memory is reserved as
    /// entries arrive.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                index: HashMap::new(),
                slots: Vec::new(),
                hand: 0,
                stats: CacheStats {
                    capacity,
                    ..CacheStats::default()
                },
            }),
            capacity,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // No operation panics with the lock held; a poisoned lock still
        // holds consistent data.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The digest stored for exactly this identity, if any.
    pub fn get(&self, key: &FileIdentity) -> Option<Sha256> {
        let mut inner = self.lock();
        let found = inner.index.get(key).copied();
        let digest = found.and_then(|i| {
            let slot = inner.slots.get_mut(i)?;
            slot.referenced = true;
            Some(slot.digest)
        });
        if digest.is_some() {
            inner.stats.hits += 1;
        } else {
            inner.stats.misses += 1;
        }
        digest
    }

    /// Stores the digest of a completed hash of an unchanged file, read at
    /// `key`. `now` is the wall clock after the read.
    pub fn insert(&self, key: FileIdentity, digest: Sha256, now: SystemTime) -> Insert {
        if self.capacity == 0 {
            return Insert::Disabled;
        }
        let now_ns = match now.duration_since(UNIX_EPOCH) {
            Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
            Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
        };
        let window = i128::try_from(RACY_WINDOW.as_nanos()).unwrap_or(i128::MAX);
        let mut inner = self.lock();
        if key.mtime_ns().max(key.ctime_ns()) > now_ns.saturating_sub(window) {
            inner.stats.refused_recent += 1;
            return Insert::TooRecent;
        }
        inner.stats.inserts += 1;
        if let Some(&i) = inner.index.get(&key) {
            if let Some(slot) = inner.slots.get_mut(i) {
                slot.digest = digest;
            }
            return Insert::Stored;
        }
        let slot = Slot {
            key,
            digest,
            referenced: false,
        };
        if inner.slots.len() < self.capacity {
            let i = inner.slots.len();
            inner.slots.push(slot);
            inner.index.insert(key, i);
        } else {
            let i = inner.victim();
            if let Some(old) = inner.slots.get_mut(i) {
                let old_key = std::mem::replace(old, slot).key;
                inner.index.remove(&old_key);
                inner.index.insert(key, i);
                inner.stats.evictions += 1;
            }
        }
        inner.stats.len = inner.slots.len();
        Insert::Stored
    }

    /// The counters.
    pub fn stats(&self) -> CacheStats {
        self.lock().stats
    }

    /// Approximate heap bytes for `entries` entries: the slot and the
    /// index entry (with the hash table's load factor).
    pub const fn memory_bytes(entries: usize) -> usize {
        entries * (size_of::<Slot>() + (size_of::<(FileIdentity, usize)>() + 1) * 8 / 7)
    }
}

impl Inner {
    /// The slot to evict: CLOCK, at most two sweeps.
    fn victim(&mut self) -> usize {
        let len = self.slots.len();
        for _ in 0..2 * len {
            let i = self.hand % len.max(1);
            self.hand = (i + 1) % len.max(1);
            match self.slots.get_mut(i) {
                Some(slot) if slot.referenced => slot.referenced = false,
                _ => return i,
            }
        }
        self.hand
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const SEC: i128 = 1_000_000_000;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }

    /// An identity changed an hour before [`now`].
    fn id(ino: u64) -> FileIdentity {
        let old = i128::from(NOW - 3600) * SEC;
        FileIdentity::new(1, ino, 10, old, old)
    }

    fn digest(n: u8) -> Sha256 {
        Sha256::from_bytes([n; 32])
    }

    #[test]
    fn hit_after_store_and_miss_for_any_other_identity() {
        let cache = VerdictCache::new(4);
        assert_eq!(cache.get(&id(1)), None);
        assert_eq!(cache.insert(id(1), digest(1), now()), Insert::Stored);
        assert_eq!(cache.get(&id(1)), Some(digest(1)));
        let base = id(1);
        for other in [
            FileIdentity::new(2, 1, 10, base.mtime_ns(), base.ctime_ns()),
            FileIdentity::new(1, 1, 11, base.mtime_ns(), base.ctime_ns()),
            FileIdentity::new(1, 1, 10, base.mtime_ns() + 1, base.ctime_ns()),
            // Timestomp: mtime restored, ctime moved.
            FileIdentity::new(1, 1, 10, base.mtime_ns(), base.ctime_ns() + 1),
        ] {
            assert_eq!(cache.get(&other), None, "{other:?}");
        }
        let stats = cache.stats();
        assert_eq!((stats.hits, stats.misses, stats.inserts), (1, 5, 1));
    }

    #[test]
    fn recent_or_future_files_are_refused() {
        let cache = VerdictCache::new(4);
        let now_ns = i128::from(NOW) * SEC;
        let old = now_ns - 3600 * SEC;
        let window = i128::try_from(RACY_WINDOW.as_nanos()).unwrap();
        for (mtime, ctime) in [
            (old, now_ns),
            (now_ns, old),
            (old, now_ns - window + 1),
            (now_ns + 3600 * SEC, old),
        ] {
            let key = FileIdentity::new(1, 1, 1, mtime, ctime);
            assert_eq!(cache.insert(key, digest(1), now()), Insert::TooRecent);
            assert_eq!(cache.get(&key), None);
        }
        let edge = FileIdentity::new(1, 1, 1, old, now_ns - window);
        assert_eq!(cache.insert(edge, digest(1), now()), Insert::Stored);
        assert_eq!(cache.stats().refused_recent, 4);
        assert_eq!(
            VerdictCache::new(0).insert(edge, digest(1), now()),
            Insert::Disabled
        );
    }

    #[test]
    fn eviction_keeps_the_bound_and_spares_referenced_entries() {
        let cache = VerdictCache::new(8);
        for n in 0..8 {
            cache.insert(id(n), digest(1), now());
        }
        // Entries 0 to 3 are in use.
        for n in 0..4 {
            assert!(cache.get(&id(n)).is_some());
        }
        // A flood of new files evicts the unreferenced ones first.
        for n in 100..104 {
            cache.insert(id(n), digest(2), now());
        }
        for n in 0..4 {
            assert!(cache.get(&id(n)).is_some(), "{n}");
        }
        for n in 4..8 {
            assert!(cache.get(&id(n)).is_none(), "{n}");
        }
        // A longer flood evicts everything not used again, never more.
        for n in 200..1000 {
            cache.insert(id(n), digest(3), now());
            assert!(cache.stats().len <= 8);
        }
        let stats = cache.stats();
        assert_eq!(stats.len, 8);
        assert_eq!(stats.evictions, 4 + 800);
    }

    #[test]
    fn concurrent_use_keeps_the_bound() {
        let cache = Arc::new(VerdictCache::new(64));
        let workers: Vec<_> = (0..8u64)
            .map(|t| {
                let cache = Arc::clone(&cache);
                thread::spawn(move || {
                    for n in 0..2000u64 {
                        let key = id(t * 10_000 + n % 100);
                        if cache.get(&key).is_none() {
                            cache.insert(key, digest(u8::try_from(t).unwrap()), now());
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let stats = cache.stats();
        assert_eq!(stats.len, 64);
        assert_eq!(stats.hits + stats.misses, 8 * 2000);
        assert_eq!(stats.inserts, stats.misses);
        assert!(VerdictCache::memory_bytes(1) > 0);
    }

    #[test]
    fn a_clock_before_the_epoch_still_refuses_recent_files() {
        // The wall clock 10 s before the epoch: a file changed 5 s before
        // the epoch is in the future, one changed 20 s before is old.
        let cache = VerdictCache::new(4);
        let before_epoch = UNIX_EPOCH - Duration::from_secs(10);
        let future = FileIdentity::new(1, 1, 1, -5 * SEC, -5 * SEC);
        assert_eq!(
            cache.insert(future, digest(1), before_epoch),
            Insert::TooRecent
        );
        let old = FileIdentity::new(1, 2, 1, -20 * SEC, -20 * SEC);
        assert_eq!(cache.insert(old, digest(1), before_epoch), Insert::Stored);
        assert_eq!(cache.stats().refused_recent, 1);
    }

    #[test]
    fn memory_is_a_slot_and_an_index_bucket_per_entry() {
        // Per entry: the slot, and one hash table bucket (key, index and a
        // control byte) at a load factor of 7/8.
        let bucket = size_of::<(FileIdentity, usize)>() + 1;
        let per_entry = size_of::<Slot>() + bucket * 8 / 7;
        assert_eq!(VerdictCache::memory_bytes(0), 0);
        assert_eq!(VerdictCache::memory_bytes(1), per_entry);
        assert_eq!(VerdictCache::memory_bytes(1000), 1000 * per_entry);
        // "About 200 bytes each with the index" (the type's docs).
        assert!((150..=260).contains(&per_entry), "{per_entry}");
    }
}
