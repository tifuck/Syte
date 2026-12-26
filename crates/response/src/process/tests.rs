//! Synthetic policy inputs only. No process or signal operations.

use std::num::NonZeroU32;
use std::sync::Arc;

use syte_common::{
    Alert, Category, Confidence, EventId, EventKey, Evidence, FileId, HostId, MonoTime, NameText,
    ProcessEvidence, ProcessKey, ProcessRef, ProcessSnapshot, Severity, TitleText, WallTime,
};

use super::*;

fn params() -> RespondParams {
    RespondParams {
        alert: EventKey {
            boot_id: BootId::from_bytes([1; 16]),
            event_id: EventId::new(10),
        },
        action: ManualAction::Suspend,
        apply: None,
        receipt: None,
        force: false,
    }
}

fn process(pid: u32) -> ManualProcess {
    ManualProcess {
        key: ProcessKey::new(pid, 10_000_000),
        exe_id: FileId::from_dev_inode(1, 2),
    }
}

#[test]
fn requires_subject_executable_not_just_a_path_or_pid() {
    let params = params();
    let member = process(42);
    let mut event = Event {
        boot_id: params.alert.boot_id,
        event_id: params.alert.event_id,
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(20_000_000),
        ts_wall: WallTime::from_unix_nanos(100),
        proc: Some(ProcessRef::new(member.key)),
        payload: EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("test"),
            title: TitleText::from("test"),
            category: Category::Behavior,
            severity: Severity::High,
            confidence: Confidence::High,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        }),
    };
    assert_eq!(subject(&params, &event), None);
    let mut snapshot = ProcessSnapshot {
        exe: Some("/usr/bin/example".into()),
        ..Default::default()
    };
    event.proc = Some(ProcessRef::with_snapshot(
        member.key,
        Arc::new(snapshot.clone()),
    ));
    assert_eq!(subject(&params, &event), None);
    snapshot.exe_id = Some(member.exe_id);
    let image = Arc::new(snapshot);
    event.proc = Some(ProcessRef::with_snapshot(member.key, Arc::clone(&image)));
    assert_eq!(subject(&params, &event), Some(member));
    event.proc = Some(ProcessRef::new(member.key));
    let actor = ProcessEvidence {
        key: member.key,
        snapshot: Some(image),
        argv: None,
        provenance: None,
    };
    let other = ProcessEvidence {
        key: ProcessKey::new(member.key.pid(), 20_000_000),
        ..actor.clone()
    };
    for (chain, expected) in [
        (vec![other.clone()], None),
        (vec![actor.clone(), other], None),
        (vec![actor.clone(), actor.clone()], None),
        (vec![actor], Some(member)),
    ] {
        let EventPayload::AlertRaise(body) = &mut event.payload else {
            unreachable!();
        };
        body.evidence.processes = List::from_items(chain);
        assert_eq!(subject(&params, &event), expected);
    }
    event.event_id = EventId::new(11);
    assert_eq!(subject(&params, &event), None);
}

#[test]
fn recovery_requires_exact_boot_action_sequence_and_members() {
    let boot = BootId::from_bytes([3; 16]);
    let request = RespondParams {
        action: ManualAction::Resume,
        receipt: Some(7),
        ..params()
    };
    let mut effect = ManualReceipt {
        seq: 7,
        alert: request.alert,
        action: ManualAction::SuspendTree,
        target: ManualTarget::Processes {
            boot,
            members: List::from_items([process(42), process(43)]),
        },
    };
    assert_eq!(
        recovery(&request, &effect, boot),
        Some((&process(42), true))
    );
    assert_eq!(recovery(&request, &effect, request.alert.boot_id), None);
    effect.action = ManualAction::KillTree;
    assert_eq!(recovery(&request, &effect, boot), None);
    effect.action = ManualAction::Suspend;
    assert_eq!(recovery(&request, &effect, boot), None);
    effect.action = ManualAction::SuspendTree;
    effect.seq += 1;
    assert_eq!(recovery(&request, &effect, boot), None);
    effect.seq -= 1;
    effect.target = ManualTarget::Processes {
        boot,
        members: List::from_items((2..35).map(process)),
    };
    assert_eq!(recovery(&request, &effect, boot), None);
}

#[test]
fn no_partial_suspension_or_resume_without_member_receipts() {
    for action in [
        ManualAction::Suspend,
        ManualAction::SuspendTree,
        ManualAction::Resume,
    ] {
        assert!(check_count(action, 1).is_ok());
        for count in [0, 2, LIMIT, LIMIT + 1] {
            assert_eq!(
                check_count(action, count),
                Err(refused("process_selection"))
            );
        }
    }
    assert!(check_count(ManualAction::KillTree, LIMIT).is_ok());
    assert!(check_count(ManualAction::KillTree, LIMIT + 1).is_err());
}

#[test]
fn start_tick_must_have_ended_while_pinned() {
    let end = 2 * NS_PER_TICK;
    assert!(!closed_tick(NS_PER_TICK, Duration::from_nanos(end - 1)));
    assert!(closed_tick(NS_PER_TICK, Duration::from_nanos(end)));
    assert!(!closed_tick(NS_PER_TICK - 1, Duration::from_nanos(end)));
    assert!(!closed_tick(u64::MAX, Duration::MAX));
}

#[test]
fn delayed_stop_does_not_block_or_repeat_other_cleanups() {
    let mut pending = vec![43, 42];
    cleanup_pass(&mut pending, |&pid| pid == 42);
    assert_eq!(pending, [43]);
    cleanup_pass(&mut pending, |_| false);
    assert_eq!(pending, [43]);
    cleanup_pass(&mut pending, |&pid| pid == 43);
    assert!(pending.is_empty());
}

#[test]
fn failure_audit_lists_all_uncertain_members_even_after_partial_kill() {
    let pids = (0..32).map(|offset| u32::MAX - offset);
    let ActionOutcome::Failed { reason } = rollback_outcome(pids.clone(), true) else {
        panic!("cleanup uncertainty must fail the operation");
    };
    assert!(!reason.is_truncated());
    let detail = reason.as_str().unwrap();
    assert!(detail.contains("partial kill"));
    for pid in pids {
        assert!(detail.contains(&pid.to_string()));
    }
}

#[test]
fn rejects_duplicate_cycle_init_and_oversized_tree() {
    let mut queue = vec![(42, None)];
    assert!(enqueue(&mut queue, 42, &[42]).is_none());
    assert!(enqueue(&mut queue, 42, &[1]).is_none());
    assert!(enqueue(&mut queue, 42, &[43, 44]).is_some());
    assert!(enqueue(&mut queue, 43, &[44]).is_none());
    for pid in 45..74 {
        assert!(enqueue(&mut queue, 43, &[pid]).is_some());
    }
    assert_eq!(queue.len(), LIMIT);
    assert!(enqueue(&mut queue, 43, &[74]).is_none());
}
