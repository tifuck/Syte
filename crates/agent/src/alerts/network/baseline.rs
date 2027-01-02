//! Per-image learning has no history reader. The consumer offers only verified
//! projections, after live detection. The store worker publishes a snapshot
//! only after commit; neither disk nor a busy publication can stall detection.

use syte_common::NetworkRecord;
use syte_engine::network::PriorProfile;
use syte_store::{BASELINE_BATCH_MAX, NetworkBaselines, NetworkObservation};

use super::*;

pub(super) type Sample = (u64, NetworkObservation);

const MINUTE: u64 = 60_000_000_000;

#[derive(Default)]
struct Pending {
    generation: u64,
    batch: NetworkBaselines,
    partial: Vec<u64>,
    dirty: bool,
}

impl Pending {
    fn sync(&mut self, generation: u64) {
        if self.generation != generation {
            *self = Self {
                generation,
                ..Self::default()
            };
        }
    }

    fn mark(&mut self, minute: u64) {
        if !self.partial.contains(&minute) {
            if self.partial.len() == BASELINE_BATCH_MAX {
                self.partial.remove(0);
            }
            self.partial.push(minute);
            self.dirty = true;
        }
    }
}

pub(super) struct Learning {
    configured: bool,
    pending: Mutex<Pending>,
    pub(super) enabled: AtomicBool,
    reset: AtomicBool,
    failed: AtomicBool,
    lost: AtomicU64,
    current: Mutex<Option<(u64, Arc<NetworkBaselines>)>>,
}

impl Learning {
    pub(super) fn new(enabled: bool) -> (Self, Writer) {
        let learning = Self {
            configured: enabled,
            pending: Mutex::default(),
            enabled: AtomicBool::new(enabled),
            reset: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            lost: AtomicU64::default(),
            current: Mutex::default(),
        };
        let writer = Writer {
            recover: true,
            enabled,
            generation: 0,
            retry: None,
            write_at: Instant::now(),
        };
        (learning, writer)
    }

    /// A pause/resume pair can fall entirely between two store turns.
    pub(super) fn withdraw(&self, permanent: bool) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        if permanent {
            self.enabled.store(false, Ordering::Release);
        }
        self.reset.store(true, Ordering::Release);
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    pub(super) fn prepare(
        &self,
        link: &Link,
        generation: Option<u64>,
        record: &NetworkRecord,
        now: Option<WallTime>,
    ) -> (Option<Sample>, Option<PriorProfile>) {
        if !self.enabled.load(Ordering::Acquire)
            || self.reset.load(Ordering::Acquire)
            || !link.store_available()
        {
            return (None, None);
        }
        let (Some(generation), Some(op)) = (generation, NetworkObservation::from_live(record))
        else {
            return (None, None);
        };
        let Some(now) = now else {
            self.offer((generation, op), true);
            return (None, None);
        };
        let snapshot = match self.current.try_lock() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                bump(&self.lost);
                None
            }
        };
        let prior = snapshot
            .filter(|(g, _)| *g == generation)
            .and_then(|(_, profiles)| profiles.prior(&op, now))
            .map(|p| PriorProfile {
                samples: p.samples,
                peer_seen: p.peer_seen,
                service_seen: p.service_seen,
                typical_sent: p.typical_sent,
                typical_received: p.typical_received,
            });
        (Some((generation, op)), prior)
    }

    pub(super) fn offer(&self, (generation, op): Sample, rejected: bool) {
        if self.enabled.load(Ordering::Acquire) && !self.reset.load(Ordering::Acquire) {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.sync(generation);
            if rejected || !pending.batch.stage(&op) {
                bump(&self.lost);
                pending.batch.mark_partial_sample(&op);
                pending.dirty = true;
            }
        }
    }

    /// Tickets can already be several seconds old. Without a trustworthy
    /// identity, cover both sides of a minute boundary and any missed polls.
    pub(super) fn loss(&self, generation: u64, last_poll: Option<WallTime>, now: WallTime) {
        if self.enabled.load(Ordering::Acquire) && !self.reset.load(Ordering::Acquire) {
            bump(&self.lost);
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.sync(generation);
            let current = now.as_unix_nanos() / MINUTE;
            let last = last_poll.unwrap_or(now).as_unix_nanos() / MINUTE;
            let first = last.clamp(current.saturating_sub(4), current.saturating_sub(1));
            for minute in first..=current {
                pending.mark(minute);
            }
        }
    }

    pub(super) fn health(&self, paused: bool, available: bool) -> Option<IndicatorState> {
        let enabled = self.enabled.load(Ordering::Acquire);
        if self.failed.load(Ordering::Acquire) {
            return Some(if enabled && !self.reset.load(Ordering::Acquire) {
                ("unavailable", "baseline_store_failed")
            } else {
                ("degraded", "baseline_purge_failed")
            });
        }
        if !self.configured {
            return None;
        }
        Some(if !enabled {
            ("off", "disabled")
        } else if paused {
            ("paused", "collection_paused")
        } else if !available {
            ("unavailable", "store_stopped")
        } else if self.lost.load(Ordering::Relaxed) != 0 {
            ("degraded", "loss_since_start")
        } else if self.reset.load(Ordering::Acquire)
            || self
                .current
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        {
            ("unknown", "awaiting_baseline")
        } else {
            ("unknown", "learning")
        })
    }
}

pub(super) struct Writer {
    recover: bool,
    enabled: bool,
    generation: u64,
    retry: Option<Instant>,
    write_at: Instant,
}

impl Writer {
    pub(super) fn wake(&self) -> Option<Instant> {
        self.retry.or_else(|| self.enabled.then_some(self.write_at))
    }

    /// Called ahead of ordinary requests, for startup, expiry and revocation
    /// only. A pending purge keeps the worker attached even with history off.
    pub(super) fn maintain(
        &mut self,
        link: &Link,
        store: &mut Store,
        now: WallTime,
        max_bytes: u64,
        due: bool,
        (scope, generation): (&NetworkCoverage, u64),
    ) -> bool {
        let learning = &link.learning;
        let enabled = learning.enabled.load(Ordering::Acquire);
        let changed = self.enabled != enabled || self.generation != generation;
        if !changed && self.retry.is_some_and(|at| at > Instant::now()) {
            return false;
        }
        let reset = learning.reset.load(Ordering::Acquire);
        if !due && !changed && !reset && self.retry.is_none() {
            return true;
        }
        if reset {
            learning
                .current
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            *learning
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Pending::default();
            learning.reset.store(false, Ordering::Release);
        }
        // An initial UDP verification admits a scope; later host transitions
        // can include a loss of verification, even if it has already returned.
        let host_loss = generation != self.generation && generation > 1;
        self.enabled = enabled;
        self.generation = generation;
        let purge = !enabled || scope.paused || reset || host_loss;
        let result = if purge {
            store.network_baselines(&[], None, now, max_bytes)
        } else {
            // Apply losses before republishing after a failed batch, even if
            // disk headroom is still too small for new observations.
            let (markers, partial) = {
                let mut pending = learning
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                pending.sync(generation);
                let markers = if self.recover {
                    NetworkBaselines::recover()
                } else {
                    pending.batch.markers_since(0)
                };
                (markers, pending.partial.clone())
            };
            store.commit_baselines(markers, &partial, Some(scope), now, max_bytes)
        };
        if result.is_ok() {
            self.recover = false;
        }
        self.publish(link, result, 0, purge);
        self.retry.is_none()
    }

    /// One paced low-priority transaction; an empty queue does no disk work.
    pub(super) fn flush(&mut self, link: &Link, store: &mut Store, now: WallTime, max_bytes: u64) {
        self.write_at = Instant::now() + history::POLL;
        let learning = &link.learning;
        let (scope, generation) = link.scope();
        if generation != self.generation
            || !learning.enabled.load(Ordering::Acquire)
            || learning.reset.load(Ordering::Acquire)
            || self.retry.is_some()
            || scope.paused
        {
            return;
        }
        self.write(link, store, now, max_bytes, &scope, false);
    }

    fn write(
        &mut self,
        link: &Link,
        store: &mut Store,
        now: WallTime,
        max_bytes: u64,
        scope: &NetworkCoverage,
        abandon: bool,
    ) {
        let learning = &link.learning;
        // Swap under a short lock; no store I/O on the consumer's lock.
        let (batch, partial) = {
            let mut pending = learning
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.sync(self.generation);
            if !abandon && pending.batch.staged() == 0 && !pending.dirty {
                return;
            }
            let batch = std::mem::take(&mut pending.batch);
            let keep = (now.as_unix_nanos() / MINUTE).saturating_sub(1);
            pending.batch = batch.markers_since(keep);
            let partial = pending.partial.clone();
            pending.partial.retain(|&m| m >= keep);
            pending.dirty = false;
            (batch, partial)
        };
        let count = batch.staged();
        let mut affected = NetworkBaselines::default();
        affected.mark_dropped(&batch);
        let batch = if abandon {
            add(&learning.lost, count);
            std::mem::take(&mut affected)
        } else {
            batch
        };
        let result =
            store.commit_baselines(batch.live(abandon), &partial, Some(scope), now, max_bytes);
        if result.is_err() && !abandon {
            let mut pending = learning
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if pending.generation == self.generation {
                pending.batch.mark_dropped(&affected);
                for minute in partial {
                    pending.mark(minute);
                }
                pending.dirty = true;
            }
        }
        self.publish(link, result, count, false);
    }

    fn publish(
        &mut self,
        link: &Link,
        result: syte_store::Result<NetworkBaselines>,
        count: usize,
        purge: bool,
    ) -> usize {
        let learning = &link.learning;
        let mut current = learning
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *current = None;
        match result {
            Ok(profiles) if profiles.purge_pending => {
                // Keep revocation in force even if collection resumes between batches.
                learning.reset.store(true, Ordering::Release);
                self.retry = Some(Instant::now() + history::POLL);
                profiles.removed
            }
            Ok(profiles) => {
                self.retry = None;
                learning.failed.store(false, Ordering::Release);
                add(&learning.lost, profiles.lost);
                if profiles.incomplete() {
                    learning.lost.fetch_max(1, Ordering::Relaxed);
                }
                let removed = profiles.removed;
                if learning.enabled.load(Ordering::Acquire)
                    && !learning.reset.load(Ordering::Acquire)
                {
                    *current = Some((self.generation, Arc::new(profiles)));
                }
                removed
            }
            Err(error) => {
                if !learning.failed.swap(true, Ordering::AcqRel) {
                    log::warn!("network baselines: store operation failed; retry pending: {error}");
                }
                add(&learning.lost, count);
                if purge {
                    learning.reset.store(true, Ordering::Release);
                }
                self.retry = Some(Instant::now() + history::PRUNE_SOON);
                0
            }
        }
    }

    pub(super) fn yield_room(&mut self, link: &Link, store: &mut Store, now: WallTime) -> bool {
        let (scope, _) = link.scope();
        let purge = !link.learning.enabled.load(Ordering::Acquire)
            || scope.paused
            || link.learning.reset.load(Ordering::Acquire);
        let result = store.network_baselines(&[], (!purge).then_some(&scope), now, 0);
        self.publish(link, result, 0, purge) != 0
    }

    pub(super) fn abandon(
        &mut self,
        link: &Link,
        store: &mut Store,
        now: WallTime,
        max_bytes: u64,
    ) {
        let (scope, generation) = link.scope();
        if self.enabled
            && !self.recover
            && generation == self.generation
            && !scope.paused
            && !link.learning.reset.load(Ordering::Acquire)
        {
            self.write(link, store, now, max_bytes, &scope, true);
        }
    }
}
