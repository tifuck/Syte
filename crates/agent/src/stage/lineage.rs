//! Consumer-local process state. Only counters, check times, the startup
//! snapshot and a bounded immutable view for readers cross thread boundaries.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use syte_common::{
    BootId, CheckHistory, CheckScope, CheckTimes, Counter, Event, EventPayload, Ident, List,
    MonoTime, ProcessKey, ProcessList, Text,
};
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::limits::WINDOW_MAX;
use syte_sensor_linux::procfs::SeedRecord;

use crate::control::tap::Hub;
use crate::pipeline::CounterSource;

pub(crate) mod startup;
use startup::Startup;

// Count includes retained exits; bytes include the tree's estimates for
// images and indexes, not collection or allocator overhead.
const MAX_PROCESSES: usize = 16_384;
const MAX_BYTES: usize = 16 << 20;
const IDLE_SWEEP: Duration = Duration::from_secs(1);
const SEED_BATCH: usize = 16;

#[derive(Debug, Default)]
struct Totals {
    successes: CheckHistory,
    live_events: AtomicU64,
    exit_visible: AtomicU64,
    expired: AtomicU64,
    evicted: AtomicU64,
    refused: AtomicU64,
    seeded: AtomicU64,
    seeds_rejected: AtomicU64,
    guard_overflow: AtomicU64,
    seed_pending: AtomicU64,
    seed_incomplete: AtomicU64,
}

impl CounterSource for Totals {
    fn successes(&self, times: &mut CheckTimes) {
        times.include(&self.successes);
    }

    fn counters(&self, out: &mut Vec<Counter>) {
        for (name, total) in [
            ("tree.live_events", &self.live_events),
            ("tree.exit_visible", &self.exit_visible),
            ("tree.expired", &self.expired),
            ("tree.evicted", &self.evicted),
            ("tree.refused", &self.refused),
            ("tree.seeded", &self.seeded),
            ("tree.seeds_rejected", &self.seeds_rejected),
            ("tree.guard_overflow", &self.guard_overflow),
            ("tree.seed_pending", &self.seed_pending),
            ("tree.seed_incomplete", &self.seed_incomplete),
        ] {
            if let Ok(name) = Ident::new(name) {
                out.push(Counter {
                    name,
                    value: total.load(Ordering::Relaxed),
                });
            }
        }
    }
}

struct Pending {
    startup: Arc<Startup>,
    records: std::vec::IntoIter<SeedRecord>,
    observed_at: MonoTime,
}

struct View {
    hub: Arc<Hub>,
    boot_id: BootId,
    next: Instant,
    dirty: bool,
    no_seed: bool,
    published_keys: Vec<ProcessKey>,
}

impl View {
    // A dirty page may just repeat a stale or unrelated event. Date only
    // changes to the live identities in a complete publication, not changes
    // to displayed fields. Keep at most one page of keys, not another tree.
    fn changed_keys(&self, list: &ProcessList, identity_gap: bool) -> Option<Vec<ProcessKey>> {
        let rows = list.processes.items();
        if identity_gap
            || list.seeding
            || list.incomplete
            || list.processes.is_truncated()
            || rows.iter().any(|p| {
                p.name.as_ref().is_some_and(Text::is_truncated)
                    || p.exe.as_ref().is_some_and(Text::is_truncated)
                    || p.tty.as_ref().is_some_and(Text::is_truncated)
            })
        {
            return None;
        }
        let keys = rows.iter().map(|p| p.key);
        self.published_keys
            .iter()
            .copied()
            .ne(keys.clone())
            .then(|| keys.collect())
    }
}

pub(crate) struct Lineage {
    pub(super) tree: ProcessTree,
    view: Option<View>,
    totals: Arc<Totals>,
    latest_exit: Option<MonoTime>,
    pending: Option<Pending>,
    identity_gap: bool,
}

impl Lineage {
    pub(crate) fn new(startup: Option<Arc<Startup>>) -> Self {
        Self::bounded(MAX_PROCESSES, MAX_BYTES, startup)
    }

    fn bounded(max_processes: usize, max_bytes: usize, startup: Option<Arc<Startup>>) -> Self {
        let mut tree = ProcessTree::new(max_processes, max_bytes);
        let totals = Arc::new(Totals::default());
        if startup.is_none() {
            tree.finish_seeding();
        } else {
            totals.seed_pending.store(1, Ordering::Relaxed);
        }
        Self {
            tree,
            view: None,
            totals,
            identity_gap: false,
            pending: startup.map(|startup| Pending {
                startup,
                records: Default::default(),
                observed_at: MonoTime::from_nanos(u64::MAX),
            }),
            latest_exit: None,
        }
    }

    pub(crate) fn with_view(mut self, hub: Arc<Hub>, boot_id: BootId) -> Self {
        let no_seed = self.pending.is_none();
        let dirty = !hub.publish_processes(ProcessList {
            boot_id,
            seeding: !no_seed,
            incomplete: no_seed,
            processes: List::new(),
        });
        self.view = Some(View {
            hub,
            boot_id,
            next: Instant::now(),
            dirty,
            no_seed,
            published_keys: Vec::new(),
        });
        self
    }

    pub(crate) fn stats(&self) -> Arc<dyn CounterSource> {
        self.totals.clone()
    }

    pub(super) fn batch_consumed(&self) {
        self.totals
            .successes
            .record(CheckScope::Consumer, crate::alerts::boot_ns());
    }

    pub(super) fn observe(&mut self, event: &Event) {
        self.tree.observe(event);
        if let Some(view) = &mut self.view {
            view.dirty = true;
        }
        if self.pending.is_some() && self.tree.counters().guard_overflow != 0 {
            self.totals.guard_overflow.store(1, Ordering::Relaxed);
            self.finish();
        }
        self.totals.live_events.fetch_add(1, Ordering::Relaxed);
        if let EventPayload::ProcessExit(_) = &event.payload
            && let Some(actor) = &event.proc
        {
            let at = event.ts_mono_ns;
            self.latest_exit = self.latest_exit.max(Some(at));
            // Count exit events visible by key after observation, not an
            // occupancy gauge: a delayed exit may already have a successor.
            if self.tree.get(actor.key).and_then(|p| p.exited_at) == Some(at) {
                self.totals.exit_visible.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.publish();
    }

    // Called after each event and on every wake, never before observing
    // a dequeued event. Retry immediately only while records remain.
    pub(super) fn seed_batch(&mut self) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        if let Some((records, incomplete, identity_gap)) = pending.startup.take() {
            self.identity_gap |= identity_gap;
            // One BOOTTIME upper bound for the whole walk, including parent
            // links across batches. Queued events can predate its publication.
            pending.observed_at = crate::alerts::health_clock().0;
            pending.records = records.into_iter();
            self.totals
                .seed_incomplete
                .store(u64::from(incomplete), Ordering::Relaxed);
        } else if pending.records.len() == 0 {
            return;
        }
        if let Some(view) = &mut self.view {
            view.dirty = true;
        }
        for record in pending.records.by_ref().take(SEED_BATCH) {
            let accepted = !record.zombie
                && self.tree.seed(
                    pending.observed_at,
                    record.key,
                    record.snapshot,
                    record.exec,
                );
            if accepted {
                self.totals.seeded.fetch_add(1, Ordering::Relaxed);
            } else {
                self.identity_gap = true;
                self.totals.seeds_rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
        if pending.records.len() == 0 {
            self.close_seed();
        }
    }

    fn close_seed(&mut self) {
        self.pending = None;
        self.tree.finish_seeding();
        self.totals.seed_pending.store(0, Ordering::Relaxed);
    }

    pub(super) fn finish(&mut self) {
        if let Some(pending) = &self.pending {
            pending.startup.cancel();
            self.totals.seed_incomplete.store(1, Ordering::Relaxed);
            self.close_seed();
        }
    }

    fn publish(&self) {
        let counts = self.tree.counters();
        self.totals.expired.store(counts.expired, Ordering::Relaxed);
        self.totals.evicted.store(counts.evicted, Ordering::Relaxed);
        self.totals.refused.store(counts.refused, Ordering::Relaxed);
    }

    pub(super) fn idle(&mut self, now: MonoTime) {
        let Some(last) = self.latest_exit else {
            return;
        };
        let before = self.tree.counters().expired;
        self.tree.expire(now);
        self.publish();
        // Expiry is batched. Stop waking only after the last possible
        // retention window and a pass with no more records to reclaim.
        let age = Duration::from_nanos(now.as_nanos().saturating_sub(last.as_nanos()));
        if age > WINDOW_MAX && self.tree.counters().expired == before {
            self.latest_exit = None;
        }
    }

    // Coalesce bursts, including the final update when the queue goes idle.
    // Project at most the list limit plus one row. For the sampler only,
    // copy any remaining live keys (tree-bounded), never retained exits.
    fn refresh(&mut self) -> Option<Duration> {
        let view = self.view.as_mut().filter(|v| v.dirty)?;
        let now = Instant::now();
        if now >= view.next {
            let counts = self.tree.counters();
            let list = ProcessList {
                boot_id: view.boot_id,
                seeding: self.pending.is_some(),
                incomplete: view.no_seed
                    || self.totals.seed_incomplete.load(Ordering::Relaxed) != 0
                    || counts.evicted != 0
                    || counts.refused != 0
                    || counts.seeds_rejected != 0,
                processes: List::from_items(self.tree.live_processes()),
            };
            let keys = view.changed_keys(&list, self.identity_gap);
            let overflow = self
                .tree
                .live_keys()
                .skip(list.processes.items().len())
                .collect();
            view.dirty = !view
                .hub
                .publish_process_view(list, overflow, self.identity_gap);
            if !view.dirty
                && let Some(keys) = keys
            {
                view.published_keys = keys;
                self.totals
                    .successes
                    .record(CheckScope::ProcessTree, crate::alerts::boot_ns());
            }
            view.next = now + Duration::from_secs(1);
        }
        view.dirty.then(|| view.next.saturating_duration_since(now))
    }

    pub(super) fn wait(&mut self, mut health: Option<Duration>) -> Option<Duration> {
        if let Some(wait) = self.refresh() {
            health = Some(health.map_or(wait, |gate| gate.min(wait)));
        }
        if self.pending.as_ref().is_some_and(|p| p.records.len() != 0) {
            return Some(Duration::ZERO);
        }
        if self.latest_exit.is_some() {
            Some(health.map_or(IDLE_SWEEP, |gate| gate.min(IDLE_SWEEP)))
        } else {
            health
        }
    }
}

impl Drop for Lineage {
    fn drop(&mut self) {
        // Also release a waiting worker if the consumer unwinds.
        self.finish();
    }
}

#[cfg(test)]
mod tests;
