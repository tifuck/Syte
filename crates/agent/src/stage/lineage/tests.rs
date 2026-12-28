use syte_common::{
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
    let lineage = Lineage::new(None);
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
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        });
        consumer.consume(ids.stamp(e).unwrap());
    }
}

fn successes(stats: &dyn CounterSource) -> CheckTimes {
    let mut times = CheckTimes::default();
    stats.successes(&mut times);
    times
}

#[test]
fn consumer_check_needs_a_completed_batch_of_stamped_events() {
    use crate::queue::Queue;
    use crate::stage::{CONSUMER_BATCH, ConsumerStage};
    use crate::test_support::WAIT;

    let scope = CheckScope::Consumer;
    let burst = CONSUMER_BATCH + 1;
    for (count, fail) in [(0, false), (1, true), (1, false), (burst, false)] {
        let lineage = Lineage::new(None);
        let stats = lineage.stats();
        let seen = Arc::clone(&stats);
        let consumer = Observed::new(move |event: Event| {
            let prior = successes(&*seen).age_s(scope, u64::MAX);
            let full_batch = event.event_id.get() == CONSUMER_BATCH as u64;
            assert_eq!(prior.is_some(), full_batch);
            assert!(!fail, "injected consumer panic");
        })
        .with_lineage(lineage);
        let queue = Arc::new(Queue::new(count, 1));
        for _ in 0..count {
            queue.try_send(0, event(Priority::High, 1)).unwrap();
        }
        queue.wake();
        queue.close();
        let before = crate::alerts::boot_ns();
        let consumer = Box::new(consumer);
        let stage = ConsumerStage::start(&queue, stamper(), consumer, Box::new(|| {})).unwrap();
        let state = stage.stats();
        assert!(stage.join(Instant::now() + WAIT));
        assert_eq!(state.failed(), fail);
        let times = successes(&*stats);
        if count == 0 || fail {
            assert_eq!(times, CheckTimes::default());
        } else {
            assert_eq!(times.age_s(scope, before.saturating_sub(1)), None);
            assert!(times.age_s(scope, crate::alerts::boot_ns()).is_some());
            assert_eq!(times.age_s(CheckScope::ProcessTree, u64::MAX), None);
        }
    }
}

fn with_view(startup: Option<Arc<Startup>>) -> Lineage {
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    Lineage::new(startup).with_view(hub, BootId::from_bytes([1; 16]))
}

fn refresh(lineage: &mut Lineage) -> CheckTimes {
    lineage.view.as_mut().unwrap().next = Instant::now();
    assert_eq!(lineage.refresh(), None);
    successes(&*lineage.stats())
}

#[test]
fn only_a_changed_complete_publication_dates_the_tree() {
    let startup = Arc::<Startup>::default();
    let mut lineage = with_view(Some(Arc::clone(&startup)));
    let mut ids = stamper();
    lineage.observe(&ids.stamp(event(Priority::Low, 3)).unwrap());
    assert_eq!(refresh(&mut lineage), CheckTimes::default()); // Seeding.
    publish(&startup, vec![]);
    lineage.seed_batch();
    assert_eq!(successes(&*lineage.stats()), CheckTimes::default());
    let first = refresh(&mut lineage);
    let now = crate::alerts::boot_ns();
    assert!(first.age_s(CheckScope::ProcessTree, now).is_some());
    assert_eq!(first.age_s(CheckScope::Consumer, now), None);

    // A key-only non-lifecycle event and a pre-birth exit both dirty the view.
    let mut stale = event(Priority::Normal, 2);
    stale.proc = Some(ProcessRef::new(CHILD));
    for e in [event(Priority::High, 4), stale] {
        lineage.observe(&ids.stamp(e).unwrap());
        assert_eq!(refresh(&mut lineage), first);
    }
}

#[test]
fn empty_incomplete_and_truncated_pages_are_not_tree_successes() {
    let mut long = seed(CREATOR);
    long.snapshot.exe = Some(syte_common::PathText::from_bytes(&[b'a'; 193]));
    let many = (1..=513).map(|pid| seed(ProcessKey::new(pid, 0))).collect();
    for records in [vec![], vec![long], many] {
        let startup = Arc::<Startup>::default();
        let mut lineage = with_view(Some(Arc::clone(&startup)));
        let batches = records.len().div_ceil(SEED_BATCH).max(1);
        publish(&startup, records);
        for _ in 0..batches {
            lineage.seed_batch();
        }
        assert!(lineage.pending.is_none());
        assert_eq!(refresh(&mut lineage), CheckTimes::default());
    }
    let mut lineage = with_view(None);
    lineage.observe(&stamper().stamp(event(Priority::Low, 3)).unwrap());
    assert_eq!(refresh(&mut lineage), CheckTimes::default());
}

#[test]
fn a_retained_seed_cannot_hide_a_skipped_identity_or_zombie() {
    use syte_sensor_linux::procfs::{Counters, SeedSnapshot};

    for (denied, failed, zombie) in [(1, 0, false), (0, 1, false), (0, 0, true)] {
        let startup = Arc::<Startup>::default();
        let mut lineage = with_view(Some(Arc::clone(&startup)));
        let mut processes = vec![seed(CREATOR)];
        if zombie {
            let mut skipped = seed(CHILD);
            skipped.zombie = true;
            processes.push(skipped);
        }
        let read = 1 + u64::from(zombie);
        startup.attached();
        startup.publish(SeedSnapshot {
            processes,
            counters: Counters {
                seen: read + denied, // A failed directory entry has no known pid.
                read,
                denied,
                failed,
                ..Counters::default()
            },
            limit: None,
        });
        lineage.seed_batch();
        let stats = lineage.stats();
        assert_eq!(counter(&*stats, "tree.seeded"), 1);
        assert_eq!(counter(&*stats, "tree.seeds_rejected"), u64::from(zombie));
        assert_eq!(counter(&*stats, "tree.seed_incomplete"), 0);
        assert_eq!(refresh(&mut lineage), CheckTimes::default());
        lineage.observe(&stamper().stamp(event(Priority::Low, 9)).unwrap());
        assert_eq!(refresh(&mut lineage), CheckTimes::default());
    }
}

#[test]
fn processes_final_update_schedules_one_idle_refresh() {
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let mut lineage = Lineage::new(None).with_view(hub, BootId::from_bytes([1; 16]));
    let mut ids = stamper();
    lineage.observe(&ids.stamp(event(Priority::Low, 7)).unwrap());
    assert_eq!(lineage.wait(None), None);
    lineage.view.as_mut().unwrap().next = Instant::now() + Duration::from_secs(60);
    lineage.observe(&ids.stamp(event(Priority::Low, 8)).unwrap());
    assert!(lineage.wait(None).is_some());
    assert_eq!(lineage.wait(Some(Duration::ZERO)), Some(Duration::ZERO));
    lineage.view.as_mut().unwrap().next = Instant::now();
    assert_eq!(lineage.wait(None), None);
    assert!(!lineage.view.as_ref().unwrap().dirty);
}

#[test]
fn idle_expiry_is_inclusive_batched_and_stops_waking_after_the_last_batch() {
    let mut lineage = Lineage::new(None);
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
        let mut lineage = Lineage::bounded(1, bytes, None);
        let mut ids = stamper();
        lineage.observe(&ids.stamp(event(Priority::Low, 2)).unwrap());
        let stats = lineage.stats();
        assert_eq!(counter(&*stats, "tree.evicted"), evicted);
        assert_eq!(counter(&*stats, "tree.refused"), refused);
        assert_eq!(lineage.tree.counters().guard_overflow, 0);
    }
}

fn seed(key: ProcessKey) -> SeedRecord {
    SeedRecord {
        key,
        snapshot: ProcessSnapshot::default(),
        exec: Exec {
            argv: Argv::from_args(["seed"]),
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        },
        zombie: false,
    }
}

fn publish(startup: &Startup, processes: Vec<SeedRecord>) {
    startup.attached();
    startup.publish(syte_sensor_linux::procfs::SeedSnapshot {
        processes,
        ..Default::default()
    });
}

#[test]
fn live_traffic_interleaves_batches_without_spending_ids_or_overwriting_unknown_exits() {
    let startup = Arc::<Startup>::default();
    let lineage = Lineage::new(Some(Arc::clone(&startup)));
    let stats = lineage.stats();
    let mut consumer = Observed::new(Gated(IDLE_SWEEP)).with_lineage(lineage);
    let mut ids = stamper();
    let flags = HealthFlags::default();
    assert_eq!(consumer.health(&flags, &mut ids), Some(IDLE_SWEEP));
    let mut records: Vec<_> = (10..)
        .take(SEED_BATCH)
        .map(|pid| seed(ProcessKey::new(pid, 0)))
        .collect();
    records.extend([seed(CHILD), seed(CREATOR)]);
    publish(&startup, records);
    publish(&startup, vec![]); // A duplicate cannot replace the first publication.
    for (id, key) in [CHILD, CREATOR].into_iter().enumerate() {
        let mut exit = event(Priority::Normal, 1);
        exit.proc = Some(ProcessRef::new(key));
        let stamped = ids.stamp(exit).unwrap();
        assert_eq!(stamped.event_id.get(), id as u64);
        consumer.consume(stamped);
        let retry = consumer.health(&flags, &mut ids);
        assert_eq!(
            retry,
            Some(if id == 0 { Duration::ZERO } else { IDLE_SWEEP })
        );
        assert_eq!(counter(&*stats, "tree.seeded"), SEED_BATCH as u64);
        assert_eq!(counter(&*stats, "tree.seed_pending"), u64::from(id == 0));
    }
    let tree = &consumer.lineage.as_ref().unwrap().tree;
    for key in [CHILD, CREATOR] {
        let process = tree.get(key).unwrap();
        assert_eq!(process.exited_at, Some(MonoTime::from_nanos(1)));
        assert!(process.exec.is_none() && process.snapshot.is_none());
    }
    assert_eq!(counter(&*stats, "tree.seeds_rejected"), 2);
}

#[test]
fn a_published_seed_is_not_visible_to_earlier_queued_events() {
    use syte_engine::rules::{EventFields, Field, FieldValue};

    let startup = Arc::<Startup>::default();
    let mut lineage = Lineage::new(Some(Arc::clone(&startup)));
    let mut ids = stamper();
    publish(&startup, vec![seed(CREATOR)]);
    lineage.seed_batch();
    let after = crate::alerts::health_clock().0;
    let mut fork = event(Priority::Low, 3);
    fork.proc = Some(ProcessRef::new(CREATOR));
    lineage.observe(&ids.stamp(fork).unwrap());
    for (at, visible) in [(MonoTime::from_nanos(4), false), (after, true)] {
        let mut child = event(Priority::High, 4);
        child.ts_mono_ns = at;
        child.proc = Some(ProcessRef::new(CHILD));
        child.payload = EventPayload::ProcessExec(seed(CHILD).exec);
        let child = ids.stamp(child).unwrap();
        lineage.observe(&child);
        let fields = EventFields::new(&child, &lineage.tree).unwrap();
        assert_eq!(
            fields.values(Field::ProcessParentKey).next().unwrap(),
            Some(FieldValue::ProcKey(CREATOR))
        );
        assert_eq!(
            fields.values(Field::ParentArgs).next().unwrap().is_some(),
            visible
        );
    }
}

#[test]
fn a_stale_fork_still_guards_both_keys_after_the_child_exit_expires() {
    let startup = Arc::<Startup>::default();
    let mut lineage = Lineage::new(Some(Arc::clone(&startup)));
    let mut ids = stamper();
    let mut exit = event(Priority::Normal, 10);
    exit.proc = Some(ProcessRef::new(CHILD));
    lineage.observe(&ids.stamp(exit).unwrap());
    let mut stale = event(Priority::Low, 3);
    stale.proc = Some(ProcessRef::new(CREATOR));
    lineage.observe(&ids.stamp(stale).unwrap());
    lineage.idle(MonoTime::from_nanos(u64::MAX));
    publish(&startup, vec![seed(CHILD), seed(CREATOR), seed(REAPER)]);
    lineage.seed_batch();
    assert!(lineage.tree.get(CHILD).is_none());
    assert!(lineage.tree.get(CREATOR).is_none());
    assert!(lineage.tree.get(REAPER).is_some());
    assert_eq!(counter(&*lineage.stats(), "tree.seeds_rejected"), 2);
    let late = seed(ProcessKey::new(100, 0));
    assert!(
        !lineage
            .tree
            .seed(MonoTime::from_nanos(20), late.key, late.snapshot, late.exec)
    );
}

#[test]
fn cancellation_during_a_drain_discards_the_tail_and_clears_the_retry() {
    let startup = Arc::<Startup>::default();
    let mut lineage = Lineage::new(Some(Arc::clone(&startup)));
    assert_eq!(lineage.wait(None), None);
    let records = (10..)
        .take(SEED_BATCH + 1)
        .map(|pid| seed(ProcessKey::new(pid, 0)))
        .collect();
    publish(&startup, records);
    lineage.seed_batch();
    assert_eq!(lineage.wait(None), Some(Duration::ZERO));
    startup.cancel();
    lineage.seed_batch();
    assert_eq!(lineage.wait(None), None);
    let stats = lineage.stats();
    assert_eq!(counter(&*stats, "tree.seeded"), SEED_BATCH as u64);
    assert_eq!(counter(&*stats, "tree.seed_pending"), 0);
    assert_eq!(counter(&*stats, "tree.seed_incomplete"), 1);
}

#[test]
fn guard_overflow_after_a_batch_discards_the_tail_even_after_eviction() {
    let startup = Arc::<Startup>::default();
    let mut lineage = Lineage::bounded(2, MAX_BYTES, Some(Arc::clone(&startup)));
    let mut ids = stamper();
    let mut exit = event(Priority::Normal, 1);
    exit.proc = Some(ProcessRef::new(CHILD));
    lineage.observe(&ids.stamp(exit).unwrap());
    let mut records: Vec<_> = (10..)
        .take(SEED_BATCH)
        .map(|pid| seed(ProcessKey::new(pid, 0)))
        .collect();
    records.extend([seed(CHILD), seed(REAPER)]);
    publish(&startup, records);
    lineage.seed_batch();
    assert_eq!(lineage.wait(None), Some(Duration::ZERO));
    for key in [CREATOR, ProcessKey::new(4, 0)] {
        let mut exit = event(Priority::Normal, 2);
        exit.proc = Some(ProcessRef::new(key));
        lineage.observe(&ids.stamp(exit).unwrap());
        assert!(lineage.tree.get(CHILD).is_none());
    }
    assert!(startup.cancelled());
    lineage.idle(MonoTime::from_nanos(u64::MAX));
    lineage.seed_batch();
    assert!(lineage.tree.get(CHILD).is_none());
    assert!(lineage.tree.get(REAPER).is_none());
    let stats = lineage.stats();
    assert_eq!(counter(&*stats, "tree.seeded"), 1);
    assert_eq!(
        counter(&*stats, "tree.seeds_rejected"),
        SEED_BATCH as u64 - 1
    );
    assert_eq!(counter(&*stats, "tree.guard_overflow"), 1);
    assert_eq!(counter(&*stats, "tree.seed_pending"), 0);
    assert_eq!(counter(&*stats, "tree.seed_incomplete"), 1);
}

#[test]
fn guard_overflow_cancels_a_walk_and_rejects_late_publication() {
    let startup = Arc::<Startup>::default();
    let mut lineage = Lineage::bounded(1, MAX_BYTES, Some(Arc::clone(&startup)));
    lineage.observe(&stamper().stamp(event(Priority::Low, 3)).unwrap());
    assert!(startup.cancelled());
    publish(&startup, vec![seed(REAPER)]);
    lineage.seed_batch();
    assert!(lineage.tree.get(REAPER).is_none());
    assert_eq!(lineage.wait(None), None);
    let stats = lineage.stats();
    assert_eq!(counter(&*stats, "tree.guard_overflow"), 1);
    assert_eq!(counter(&*stats, "tree.seed_pending"), 0);
    assert_eq!(counter(&*stats, "tree.seed_incomplete"), 1);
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
        let mut consumer = Observed::new(Gated(gate)).with_lineage(Lineage::new(None));
        assert_eq!(consumer.health(&flags, &mut ids), Some(gate));
        consumer.consume(ids.stamp(event(Priority::Normal, 1)).unwrap());
        assert_eq!(
            consumer.health(&flags, &mut ids),
            Some(gate.min(IDLE_SWEEP))
        );
    }
}
