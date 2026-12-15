use antimalware_common::{
    Argv, BootId, EventStamper, Exec, HostId, Priority, ProcessKey, ProcessRef, ProcessSnapshot,
};

use super::*;
use crate::alerts::HealthFlags;
use crate::stage::{Consumer, Observed, Observer};
use crate::test_support::event;

fn stamper() -> EventStamper {
    EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]))
}

fn counter(source: &dyn CounterSource, name: &str) -> u64 {
    let mut counters = Vec::new();
    source.counters(&mut counters);
    counters
        .iter()
        .find(|c| c.name.as_str() == name)
        .unwrap()
        .value
}

struct Tap(Arc<dyn CounterSource>);

impl Observer for Tap {
    fn observe(&mut self, event: &Event) {
        assert_eq!(
            counter(&*self.0, "tree.live_events"),
            event.event_id.get() + 1
        );
    }
}

const CREATOR: ProcessKey = ProcessKey::new(2, 0);
const CHILD: ProcessKey = ProcessKey::new(3, 0);
const REAPER: ProcessKey = ProcessKey::new(1, 0);

struct Inspect;

impl Consumer for Inspect {
    fn consume(&mut self, _: Event) {
        panic!("the consumer needs the updated tree");
    }

    fn consume_with_tree(&mut self, event: Event, tree: &ProcessTree) {
        let actor = event.proc.unwrap().key;
        assert!(tree.get(actor).is_some());
        if matches!(event.payload, EventPayload::ProcessExec(_)) {
            let parent = tree.ancestors(actor).next().unwrap();
            if actor == CHILD {
                assert_eq!(parent.key, CREATOR);
                assert_eq!(parent.exited_at, Some(MonoTime::from_nanos(4)));
                assert_eq!(tree.get(CREATOR).unwrap().exited_at, None);
            } else {
                assert_eq!(parent.key, REAPER, "no fork: use snapshot parent");
            }
        }
    }
}

#[test]
fn observe_before_tap_and_forward_the_same_lifetime_aware_tree() {
    let lineage = Lineage::new();
    let tap = Tap(lineage.stats());
    let mut consumer = Observed::new(Inspect)
        .with_lineage(lineage)
        .with(Box::new(tap));
    let mut ids = stamper();
    // A non-lifecycle event supplies the reaper's image.
    let mut reaper = event(Priority::High, 1);
    reaper.proc = Some(ProcessRef::with_snapshot(REAPER, Arc::default()));
    consumer.consume(ids.stamp(reaper).unwrap());
    for (priority, at) in [
        (Priority::Low, 3),
        (Priority::Normal, 4),
        (Priority::Low, 5),
    ] {
        let mut e = event(priority, at);
        e.proc = Some(ProcessRef::new(CREATOR));
        consumer.consume(ids.stamp(e).unwrap());
    }
    for actor in [CHILD, ProcessKey::new(3, 5)] {
        let mut e = event(Priority::High, 6);
        e.proc = Some(ProcessRef::with_snapshot(
            actor,
            Arc::new(ProcessSnapshot {
                parent: Some(REAPER),
                ..ProcessSnapshot::default()
            }),
        ));
        e.payload = EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["worker"]),
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        });
        consumer.consume(ids.stamp(e).unwrap());
    }
}

#[test]
fn idle_expiry_is_inclusive_batched_and_stops_waking_after_the_last_batch() {
    let mut lineage = Lineage::new();
    let stats = lineage.stats();
    let mut ids = stamper();
    assert_eq!(lineage.wait(None), None);
    for pid in 1..=65 {
        let mut exit = event(Priority::Normal, 1);
        exit.proc = Some(ProcessRef::new(ProcessKey::new(pid, 0)));
        lineage.observe(&ids.stamp(exit).unwrap());
    }
    let edge = 1 + u64::try_from(WINDOW_MAX.as_nanos()).unwrap();
    lineage.idle(MonoTime::from_nanos(edge));
    assert_eq!(counter(&*stats, "tree.exit_visible"), 65);
    assert_eq!(counter(&*stats, "tree.expired"), 0);
    for expired in [64, 65] {
        assert_eq!(lineage.wait(None), Some(IDLE_SWEEP));
        lineage.idle(MonoTime::from_nanos(edge + 1));
        assert_eq!(counter(&*stats, "tree.expired"), expired);
        assert!(lineage.tree.get(ProcessKey::new(65, 0)).is_none());
    }
    lineage.idle(MonoTime::from_nanos(edge + 2));
    assert_eq!(lineage.wait(None), None);
}

#[test]
fn pressure_is_reported_without_holding_a_live_only_seed_guard() {
    for (bytes, evicted, refused) in [(MAX_BYTES, 1, 0), (0, 0, 2)] {
        let mut lineage = Lineage::bounded(1, bytes);
        let mut ids = stamper();
        lineage.observe(&ids.stamp(event(Priority::Low, 2)).unwrap());
        let stats = lineage.stats();
        assert_eq!(counter(&*stats, "tree.evicted"), evicted);
        assert_eq!(counter(&*stats, "tree.refused"), refused);
        assert_eq!(lineage.tree.counters().guard_overflow, 0);
    }
}

struct Gated(Duration);

impl Consumer for Gated {
    fn consume(&mut self, _: Event) {}

    fn health(&mut self, _: &HealthFlags, _: &mut EventStamper) -> Option<Duration> {
        Some(self.0)
    }
}

#[test]
fn the_earlier_of_health_and_retention_wins() {
    let flags = HealthFlags::default();
    let mut ids = stamper();
    for gate in [IDLE_SWEEP / 2, IDLE_SWEEP * 2] {
        let mut consumer = Observed::new(Gated(gate)).with_lineage(Lineage::new());
        assert_eq!(consumer.health(&flags, &mut ids), Some(gate));
        consumer.consume(ids.stamp(event(Priority::Normal, 1)).unwrap());
        assert_eq!(
            consumer.health(&flags, &mut ids),
            Some(gate.min(IDLE_SWEEP))
        );
    }
}
