use syte_common::{
    Argv, EventPayload as P, Exec, Exit, FileEvent, NameText, PathText, ProcessRef,
    ProcessSnapshot, WallTime,
};

use super::*;
use crate::process_tree::ProcessTree;
use crate::rules::Form;
use crate::rules::compile::tests::{load, rule};

fn sequence(by: &str, steps: &str) -> Sequence {
    let body = format!("sequence:\n  window: 1s\n  by: [{by}]\n  steps:\n{steps}");
    let set = load(&rule("CHAIN", &body));
    let Form::Sequence(sequence) = set.rules()[0].form() else {
        unreachable!()
    };
    sequence.clone()
}

fn pair(by: &str) -> Sequence {
    sequence(by, "    - event: file.create\n    - event: file.create")
}

fn event(id: u64, nanos: u64, start: u64) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(nanos),
        ts_wall: WallTime::from_unix_nanos(1),
        proc: Some(ProcessRef::new(ProcessKey::new(3, start))),
        payload: P::FileCreate(FileEvent {
            path: PathText::from_bytes(b"example"),
            id: None,
            meta: None,
        }),
    }
}

fn exec(id: u64) -> Event {
    Event {
        payload: P::ProcessExec(Exec {
            argv: Argv::from_args(["example"]),
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
        ..event(id, id, 1)
    }
}

fn feed(
    state: &mut SequenceState,
    sequence: &Sequence,
    event: &Event,
    mask: u8,
) -> Option<Vec<Arc<Event>>> {
    let tree = ProcessTree::new(0, 0);
    let fields = EventFields::new(event, &tree).unwrap();
    state.set_horizon(if sequence.by().contains(&Field::ProcessKey) {
        sequence.window()
    } else {
        Duration::ZERO
    });
    if !state.begin(event) {
        return None;
    }
    state.advance(0, sequence, event, |_| fields, mask)
}

#[test]
fn repeated_starts_refresh_one_deadline_and_late_events_cannot_rewind_it() {
    let mut state = SequenceState::default();
    let seq = pair("process.key");
    for id in 1..=100 {
        feed(&mut state, &seq, &event(id, id, 1), 1);
    }
    feed(&mut state, &seq, &event(101, 99, 1), 3);
    assert_eq!(state.len(), 1);
    assert_eq!(state.deadlines.len(), 1);
    assert_eq!(state.history[&0].entries.len(), 1);
    let last = event(102, 1_000_000_100, 1);
    let hit = feed(&mut state, &seq, &last, 2).unwrap();
    assert_eq!(*hit[0], event(100, 100, 1));
    assert!(state.is_empty());
    feed(&mut state, &seq, &event(103, u64::MAX - 1, 1), 1);
    state.expire(MonoTime::from_nanos(u64::MAX));
    assert!(feed(&mut state, &seq, &event(104, u64::MAX, 1), 2).is_some());
}

#[test]
fn late_intermediate_hit_keeps_both_the_source_and_newer_destination() {
    let seq = sequence("process.key", &"    - event: file.create\n".repeat(3));
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &event(1, 1, 1), 1);
    feed(&mut state, &seq, &event(2, 10, 1), 2);
    feed(&mut state, &seq, &event(3, 2, 1), 1);
    feed(&mut state, &seq, &event(4, 5, 1), 2);
    assert_eq!(state.len(), 2);
    let first = feed(&mut state, &seq, &event(5, 11, 1), 4).unwrap();
    assert_eq!(*first[0], event(1, 1, 1));
    assert_eq!(*first[1], event(2, 10, 1));
    feed(&mut state, &seq, &event(6, 12, 1), 2);
    let second = feed(&mut state, &seq, &event(7, 13, 1), 4).unwrap();
    assert_eq!(*second[0], event(3, 2, 1));
    assert_eq!(*second[1], event(6, 12, 1));
}

#[test]
fn process_lifetime_host_boot_and_generation_isolate_replay_history() {
    let mut state = SequenceState::default();
    let seq = pair("process.key");
    let first = event(1, 2, 1);
    feed(&mut state, &seq, &first, 1);
    assert!(feed(&mut state, &seq, &event(2, 2, 2), 2).is_none());
    assert!(feed(&mut state, &seq, &event(1, u64::MAX, 1), 2).is_none());
    assert!(feed(&mut state, &seq, &event(3, 2, 1), 2).is_some());
    assert!(!state.begin(&first));
    state.clear();
    feed(&mut state, &seq, &first, 1);
    assert_eq!(state.len(), 1);
    let mut other = first.clone();
    other.host_id = HostId::from_bytes([3; 16]);
    assert!(feed(&mut state, &seq, &other, 3).is_none());
    assert_eq!(state.len(), 1);
    other.boot_id = BootId::from_bytes([4; 16]);
    assert!(feed(&mut state, &seq, &other, 2).is_none());
    assert!(state.is_empty());
}

#[test]
fn overlapping_eight_steps_use_distinct_events_and_the_first_deadline() {
    let mut state = SequenceState::default();
    let seq = sequence("", &"    - event: file.create\n".repeat(8));
    for id in 1..8 {
        assert!(feed(&mut state, &seq, &event(id, 1, 1), u8::MAX).is_none());
    }
    let hit = feed(&mut state, &seq, &event(8, 1, 1), u8::MAX).unwrap();
    let ids: Vec<_> = hit.iter().map(|e| e.event_id.get()).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(state.len(), 7);
    state.expire(MonoTime::from_nanos(1_000_000_002));
    assert!(state.is_empty());
    assert!(state.deadlines.is_empty());
    assert!(state.history.is_empty());
    assert!(state.sizes.is_empty());
    assert!(state.byte_sizes.is_empty());
    assert_eq!(state.bytes, 0);
    assert_eq!(state.evicted(), 0);
}

#[test]
fn ref_indexes_full_file_identity_and_missing_values_do_not_join() {
    let seq = sequence(
        "",
        "    - as: create
      event: file.create
    - event: process.exec
      match:
        process.exe_id: {ref: create.file.id}",
    );
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &event(1, 1, 1), 1);
    assert!(state.is_empty());
    let wanted = FileId::new(2, (1 << 100) + 1);
    for (id, file) in [(2, wanted), (3, FileId::new(2, 1)), (4, FileId::new(3, 1))] {
        let mut create = event(id, id, 1);
        if let P::FileCreate(f) = &mut create.payload {
            f.id = Some(file);
        }
        feed(&mut state, &seq, &create, 1);
    }
    assert!(feed(&mut state, &seq, &exec(5), 2).is_none());
    assert_eq!(state.len(), 3);
    let mut last = exec(6);
    last.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(7, 1),
        Arc::new(ProcessSnapshot {
            exe_id: Some(wanted),
            ..Default::default()
        }),
    ));
    let hit = feed(&mut state, &seq, &last, 2).unwrap();
    assert_eq!(hit[0].event_id, EventId::new(2));
    assert_eq!(state.len(), 2);
}

#[test]
fn grouping_is_byte_exact_and_never_uses_a_truncated_prefix() {
    let seq = pair("process.name");
    let mut state = SequenceState::default();
    let named = |id, name| Event {
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(3, 1),
            Arc::new(ProcessSnapshot {
                name: Some(name),
                ..Default::default()
            }),
        )),
        ..event(id, id, 1)
    };
    let partial = named(1, NameText::from_partial_bytes(&[0xff]));
    feed(&mut state, &seq, &partial, 1);
    assert!(state.is_empty());
    feed(
        &mut state,
        &seq,
        &named(2, NameText::from_bytes(&[0xff])),
        1,
    );
    let other = named(3, NameText::from_bytes(&[0xfe]));
    assert!(feed(&mut state, &seq, &other, 2).is_none());
    let same = named(4, NameText::from_bytes(&[0xff]));
    assert!(feed(&mut state, &seq, &same, 2).is_some());
}

#[test]
fn intervening_reexec_and_exit_invalidate_only_the_same_image() {
    let seq = sequence(
        "process.key",
        "    - event: process.exec
    - event: process.exec
    - event: file.create",
    );
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &exec(1), 3);
    assert_eq!(state.len(), 1);
    feed(&mut state, &seq, &exec(2), 3);
    assert_eq!(state.len(), 2);
    let hit = feed(&mut state, &seq, &event(3, 3, 1), 4).unwrap();
    assert_eq!(*hit[0], exec(1));
    assert_eq!(*hit[1], exec(2));
    feed(&mut state, &seq, &exec(4), 0);
    assert!(state.is_empty());
    feed(&mut state, &seq, &exec(5), 1);
    let mut exit = event(6, 6, 2);
    exit.payload = P::ProcessExit(Exit::default());
    feed(&mut state, &seq, &exit, 0);
    assert_eq!(state.len(), 1);
    exit.event_id = EventId::new(7);
    exit.proc = exec(5).proc;
    feed(&mut state, &seq, &exit, 0);
    assert!(state.is_empty());
    assert!(state.images.is_empty());
}

#[test]
fn late_starts_cannot_cross_an_exec_but_other_lifetimes_can_arrive_late() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &exec(9), 0);
    feed(&mut state, &seq, &event(10, 8, 1), 1);
    assert!(state.is_empty());
    feed(&mut state, &seq, &event(11, 8, 2), 1);
    assert!(feed(&mut state, &seq, &event(12, 12, 1), 2).is_none());
    let hit = feed(&mut state, &seq, &event(13, 10, 2), 2).unwrap();
    assert_eq!(*hit[0], event(11, 8, 2));
    let mut old_exec = exec(14);
    old_exec.ts_mono_ns = MonoTime::from_nanos(7);
    feed(&mut state, &seq, &old_exec, 0);
    feed(&mut state, &seq, &event(15, 8, 1), 1);
    assert!(state.is_empty());
    feed(&mut state, &seq, &event(16, 9, 1), 1);
    assert!(feed(&mut state, &seq, &event(17, 12, 1), 2).is_some());
}

#[test]
fn exit_is_terminal_until_history_is_cleared() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    let mut exit = event(1, 9, 1);
    exit.payload = P::ProcessExit(Exit::default());
    feed(&mut state, &seq, &exit, 0);
    feed(&mut state, &seq, &event(2, 8, 1), 1);
    feed(&mut state, &seq, &event(3, 10, 1), 1);
    feed(&mut state, &seq, &exec(11), 0);
    feed(&mut state, &seq, &event(12, 12, 1), 1);
    assert!(state.is_empty());
    state.clear();
    feed(&mut state, &seq, &event(1, 8, 1), 1);
    assert_eq!(state.len(), 1);
}

#[test]
fn configured_horizon_survives_a_boot_change_and_zero_prunes_history() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &exec(9), 0);
    let mut next = exec(1);
    next.boot_id = BootId::from_bytes([4; 16]);
    feed(&mut state, &seq, &next, 0);
    assert_eq!(state.horizon, seq.window());
    assert_eq!(state.barrier_order.len(), 1);
    state.set_horizon(Duration::ZERO);
    state.expire(next.ts_mono_ns);
    assert!(state.barriers.is_empty());
    assert!(state.barrier_order.is_empty());
    assert_eq!(state.barrier_evicted(), 0);
}

#[test]
fn lifetime_index_replaces_expires_and_counts_capacity_evictions() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    for id in 1..=10 {
        feed(&mut state, &seq, &exec(id), 0);
    }
    assert_eq!(state.barrier_order.len(), 1);
    let mut input = exec(11);
    for start in 2..=u64::try_from(BARRIERS_MAX + 1).unwrap() {
        input.event_id = EventId::new(10 + start);
        input.proc = Some(ProcessRef::new(ProcessKey::new(3, start)));
        feed(&mut state, &seq, &input, 0);
    }
    assert_eq!(state.barriers.len(), BARRIERS_MAX);
    assert_eq!(state.barrier_order.len(), BARRIERS_MAX);
    assert!(!state.barriers.contains_key(&ProcessKey::new(3, 1)));
    assert_eq!(state.evicted(), 0);
    assert_eq!(state.barrier_evicted(), 1);
    let next = input.event_id.get() + 1;
    feed(&mut state, &seq, &event(next, 9, 1), 1);
    assert!(state.is_empty());
    let boundary = 11 + u64::try_from(seq.window().as_nanos()).unwrap();
    state.expire(MonoTime::from_nanos(boundary));
    assert_eq!(state.barriers.len(), BARRIERS_MAX);
    state.expire(MonoTime::from_nanos(boundary + 1));
    assert!(state.barriers.is_empty());
    assert!(state.barrier_order.is_empty());
    assert_eq!(state.evicted(), 0);
    assert_eq!(state.barrier_evicted(), 1);
    state.clear();
    assert_eq!(state.barrier_evicted(), 1);
    feed(&mut state, &seq, &event(1, 9, 1), 1);
    assert_eq!(state.len(), 1);
}

#[test]
fn file_starts_cross_only_an_explicit_exec_step() {
    let seq = sequence(
        "process.key",
        "    - event: file.create
    - event: process.exec
    - event: file.create",
    );
    let mut state = SequenceState::default();
    feed(&mut state, &seq, &event(1, 1, 1), 1);
    feed(&mut state, &seq, &exec(2), 0);
    assert!(state.is_empty());
    feed(&mut state, &seq, &event(3, 3, 1), 1);
    feed(&mut state, &seq, &exec(4), 2);
    let hit = feed(&mut state, &seq, &event(5, 5, 1), 4).unwrap();
    assert_eq!(*hit[0], event(3, 3, 1));
    assert_eq!(*hit[1], exec(4));
    assert!(state.images.is_empty());
}

#[test]
fn count_pressure_evicts_oldest_in_rule_then_from_largest_rule() {
    let mut state = SequenceState::default();
    let seq = pair("process.key");
    let tree = ProcessTree::new(0, 0);
    state.set_horizon(seq.window());
    for i in 0..=SEQUENCE_PARTIALS_MAX {
        let id = u64::try_from(i).unwrap() + 1;
        let input = event(id, id, id);
        let fields = EventFields::new(&input, &tree).unwrap();
        assert!(state.begin(&input));
        let rule = i / SEQUENCE_PARTIALS_PER_RULE_MAX;
        state.advance(rule, &seq, &input, |_| fields, 1);
        if i == SEQUENCE_PARTIALS_PER_RULE_MAX {
            state.advance(0, &seq, &input, |_| fields, 1);
            let oldest = state.history[&0].entries.first().unwrap();
            assert_eq!(oldest.start, EventId::new(2));
            assert_eq!(state.evicted(), 1);
        }
    }
    assert_eq!(state.len(), SEQUENCE_PARTIALS_MAX);
    assert_eq!(state.deadlines.len(), state.len());
    assert_eq!(state.history[&4].entries.len(), 1);
    assert_eq!(state.evicted(), 2);
    state.clear();
    assert!(state.is_empty());
    assert_eq!(state.evicted(), 2);
}

#[test]
fn byte_pressure_evicts_the_largest_byte_owner_not_the_most_entries() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    let small = u64::try_from(SEQUENCE_PARTIALS_PER_RULE_MAX).unwrap();
    for id in 1..=small {
        feed(&mut state, &seq, &event(id, id, id), 1);
    }
    let mut large = event(small + 1, small + 1, 1);
    if let P::FileCreate(file) = &mut large.payload {
        file.path = PathText::from_bytes(&[b'x'; 4096]);
    }
    let capacity = (EVIDENCE_BYTES_MAX - state.bytes) / large.size_estimate();
    assert!(capacity + 1 < SEQUENCE_PARTIALS_PER_RULE_MAX);
    let tree = ProcessTree::new(0, 0);
    for id in 1..=u64::try_from(capacity + 1).unwrap() {
        large.event_id = EventId::new(small + id);
        large.proc = Some(ProcessRef::new(ProcessKey::new(3, id)));
        let fields = EventFields::new(&large, &tree).unwrap();
        assert!(state.begin(&large));
        state.advance(1, &seq, &large, |_| fields, 1);
    }
    assert_eq!(
        state.history[&0].entries.len(),
        SEQUENCE_PARTIALS_PER_RULE_MAX
    );
    assert_eq!(state.history[&1].entries.len(), capacity);
    assert!(state.history[&1].bytes > state.history[&0].bytes);
    assert_eq!(state.evicted(), 1);
    assert_eq!(state.rule_evictions[&1], 1);
    assert!(state.bytes <= EVIDENCE_BYTES_MAX);
}

#[test]
fn retained_evidence_is_byte_bounded_before_count_pressure() {
    let seq = pair("process.key");
    let mut state = SequenceState::default();
    let mut input = event(1, 1, 1);
    if let P::FileCreate(file) = &mut input.payload {
        file.path = PathText::from_bytes(&[b'x'; 4096]);
    }
    let capacity = EVIDENCE_BYTES_MAX / input.size_estimate();
    assert!(capacity < SEQUENCE_PARTIALS_PER_RULE_MAX);
    for id in 1..=u64::try_from(capacity + 1).unwrap() {
        input.event_id = EventId::new(id);
        input.proc = Some(ProcessRef::new(ProcessKey::new(3, id)));
        feed(&mut state, &seq, &input, 1);
    }
    assert_eq!(state.len(), capacity);
    assert!(state.bytes <= EVIDENCE_BYTES_MAX);
    assert_eq!(state.rule_evictions[&0], 1);
}
