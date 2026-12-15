//! Consumer-local process state. Only the counters cross thread boundaries.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use antimalware_common::{Counter, Event, EventPayload, Ident, MonoTime};
use antimalware_engine::process_tree::ProcessTree;
use antimalware_engine::rules::limits::WINDOW_MAX;

use crate::pipeline::CounterSource;

// Count includes retained exits; bytes include the tree's estimates for
// images and indexes, not collection or allocator overhead.
const MAX_PROCESSES: usize = 16_384;
const MAX_BYTES: usize = 16 << 20;
const IDLE_SWEEP: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Totals {
    live_events: AtomicU64,
    exit_visible: AtomicU64,
    expired: AtomicU64,
    evicted: AtomicU64,
    refused: AtomicU64,
}

impl CounterSource for Totals {
    fn counters(&self, out: &mut Vec<Counter>) {
        for (name, total) in [
            ("tree.live_events", &self.live_events),
            ("tree.exit_visible", &self.exit_visible),
            ("tree.expired", &self.expired),
            ("tree.evicted", &self.evicted),
            ("tree.refused", &self.refused),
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

pub(crate) struct Lineage {
    pub(super) tree: ProcessTree,
    totals: Arc<Totals>,
    latest_exit: Option<MonoTime>,
}

impl Lineage {
    pub(crate) fn new() -> Self {
        Self::bounded(MAX_PROCESSES, MAX_BYTES)
    }

    fn bounded(max_processes: usize, max_bytes: usize) -> Self {
        let mut tree = ProcessTree::new(max_processes, max_bytes);
        // A live-only consumer has no startup records to guard against.
        tree.finish_seeding();
        Self {
            tree,
            totals: Arc::default(),
            latest_exit: None,
        }
    }

    pub(crate) fn stats(&self) -> Arc<dyn CounterSource> {
        self.totals.clone()
    }

    pub(super) fn observe(&mut self, event: &Event) {
        self.tree.observe(event);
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

    pub(super) fn wait(&self, health: Option<Duration>) -> Option<Duration> {
        if self.latest_exit.is_some() {
            Some(health.map_or(IDLE_SWEEP, |gate| gate.min(IDLE_SWEEP)))
        } else {
            health
        }
    }
}

#[cfg(test)]
mod tests;
