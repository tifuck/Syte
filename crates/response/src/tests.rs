//! Synthetic policy inputs only. No positive dispatch to a platform executor.

use std::num::NonZeroU32;

use syte_common::{
    Alert, BootId, EventId, EventKey, EventPayload, Evidence, FileId, HostId, List, ManualProcess,
    PathText, ProcessKey, ProcessRef, Sha256, WallTime,
};

use super::*;

fn key(n: u64) -> EventKey {
    EventKey {
        boot_id: BootId::from_bytes([1; 16]),
        event_id: EventId::new(n),
    }
}

fn params(action: ManualAction) -> RespondParams {
    RespondParams {
        alert: key(2),
        action,
        apply: None,
        receipt: None,
        force: false,
    }
}

fn event() -> Event {
    Event {
        boot_id: key(2).boot_id,
        event_id: key(2).event_id,
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(5),
        ts_wall: WallTime::from_unix_nanos(5),
        proc: None,
        payload: EventPayload::AlertRaise(Alert {
            rule_id: "TEST-1".into(),
            title: "test".into(),
            category: Category::Behavior,
            severity: Severity::High,
            confidence: Confidence::High,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence {
                events: List::from_items([key(1)]),
                ..Evidence::default()
            },
        }),
    }
}

#[test]
fn preview_does_not_require_protect_but_never_overrides_an_exemption() {
    let e = event();
    let mut p = params(ManualAction::Kill);
    for mode in [Mode::Off, Mode::Audit, Mode::Protect] {
        assert_eq!(
            validate(&p, Some(&e), None, mode, false),
            Ok(Some(e.ts_mono_ns))
        );
        assert_eq!(
            validate(&p, Some(&e), None, mode, true),
            Err(refused("allowlist"))
        );
    }
    p.apply = Some(key(3));
    for mode in [Mode::Off, Mode::Audit] {
        assert_eq!(
            validate(&p, Some(&e), None, mode, false),
            Err(refused("protect_required"))
        );
    }
    let check = |p: &RespondParams| validate(p, Some(&e), None, Mode::Protect, false);
    assert!(check(&p).is_ok());
    p.receipt = Some(1);
    assert_eq!(check(&p), Err(refused("unexpected_receipt")));
    p.receipt = None;
    p.force = true;
    assert_eq!(check(&p), Err(refused("invalid_force")));
    p.action = ManualAction::Quarantine;
    assert!(check(&p).is_ok());
    p.apply = Some(key(0));
    assert_eq!(check(&p), Err(refused("invalid_preview")));
}

#[test]
fn only_strong_event_backed_alerts_are_eligible() {
    let p = params(ManualAction::Suspend);
    let check = |e: &Event| validate(&p, Some(e), None, Mode::Audit, false);
    let changes: [fn(&mut Alert); 8] = [
        |a: &mut Alert| a.rule_id = "agent:health".into(),
        |a: &mut Alert| a.category = Category::Anomaly,
        |a: &mut Alert| a.category = Category::Pua,
        |a: &mut Alert| a.category = Category::Integrity,
        |a: &mut Alert| a.confidence = Confidence::Low,
        |a: &mut Alert| a.severity = Severity::Medium,
        |a: &mut Alert| a.evidence.events = List::new(),
        |a: &mut Alert| a.evidence.events = List::from_items([key(2)]),
    ];
    for change in changes {
        let mut e = event();
        let EventPayload::AlertRaise(body) = &mut e.payload else {
            panic!("expected alert")
        };
        change(body);
        assert!(matches!(check(&e), Err(ActionOutcome::Refused { .. })));
    }
    let mut other = event();
    other.event_id = EventId::new(3);
    assert_eq!(check(&other), Err(refused("alert_mismatch")));
}

#[test]
fn medium_confidence_allows_only_reversible_manual_forward_selections() {
    use ManualAction::*;

    for category in [Category::Behavior, Category::Malware] {
        let mut e = event();
        let EventPayload::AlertRaise(body) = &mut e.payload else {
            panic!("expected alert")
        };
        body.category = category;
        body.confidence = Confidence::Medium;
        for apply in [None, Some(key(3))] {
            let check = |action| {
                let p = RespondParams {
                    apply,
                    ..params(action)
                };
                validate(&p, Some(&e), None, Mode::Protect, false)
            };
            for action in [Suspend, SuspendTree, Quarantine, BlockIp] {
                assert_eq!(check(action), Ok(Some(e.ts_mono_ns)));
            }
            for action in [Kill, KillTree] {
                assert_eq!(check(action), Err(refused("ineligible_alert")));
            }
        }
    }
}

#[test]
fn block_preview_discloses_scope_beyond_the_evidence() {
    let summary = describe(&params(ManualAction::BlockIp), &address()).unwrap();
    assert_eq!(
        summary.as_str(),
        Some(
            "block_ip 192.0.2.1: conntrack NEW traffic only, all protocols (not just the observed \
             TCP connection); input, output and forward, including container transit. Excludes \
             established, related, invalid and untracked traffic; expires in 10 minutes"
        )
    );
}

#[test]
fn only_a_block_binds_the_exact_alert_process_lifetime() {
    use ManualAction::{BlockIp, Unblock};

    let mut alert = event();
    let missing = Err(refused("network_evidence"));
    assert_eq!(network_actor(BlockIp, None), missing);
    assert_eq!(network_actor(BlockIp, Some(&alert)), missing);
    for apply in [None, Some(key(3))] {
        let request = RespondParams {
            apply,
            ..params(BlockIp)
        };
        let result = Policy::default().prepare(
            &request,
            Some(&alert),
            None,
            0,
            Mode::Protect,
            false,
            Path::new(""),
            Instant::now(),
        );
        assert_eq!(result.err(), Some(refused("network_evidence")));
    }
    for key in [ProcessKey::new(1, 9), ProcessKey::new(42, 0)] {
        alert.proc = Some(ProcessRef::new(key));
        assert_eq!(network_actor(BlockIp, Some(&alert)), missing);
    }
    for key in [ProcessKey::new(42, 9), ProcessKey::new(42, 10)] {
        alert.proc = Some(ProcessRef::new(key));
        assert_eq!(network_actor(BlockIp, Some(&alert)), Ok(Some(key)));
        assert_eq!(network_actor(Unblock, Some(&alert)), Ok(None));
    }
    assert_eq!(network_actor(Unblock, None), Ok(None));
}

fn address() -> ManualTarget {
    ManualTarget::Address {
        ip: [192, 0, 2, 1].into(),
    }
}

#[test]
fn recovery_needs_the_original_effect_even_after_a_mode_or_boot_change() {
    let mut p = params(ManualAction::Unblock);
    p.apply = Some(EventKey {
        boot_id: BootId::from_bytes([3; 16]),
        event_id: EventId::new(8),
    });
    p.receipt = Some(7);
    let check = |r: Option<&ManualReceipt>| validate(&p, None, r, Mode::Off, false);
    let mut effect = ManualReceipt {
        seq: 7,
        alert: p.alert,
        action: ManualAction::BlockIp,
        target: address(),
    };
    assert_eq!(check(None), Err(refused("receipt_required")));
    assert_eq!(check(Some(&effect)), Ok(None));
    effect.action = ManualAction::Kill;
    assert_eq!(check(Some(&effect)), Err(refused("receipt_mismatch")));
    effect.action = ManualAction::BlockIp;
    effect.seq = 6;
    assert_eq!(check(Some(&effect)), Err(refused("receipt_mismatch")));
    effect.seq = 7;
    effect.alert = key(4);
    assert_eq!(check(Some(&effect)), Err(refused("receipt_mismatch")));
}

#[test]
fn preview_and_missing_or_reused_audit_sequence_stop_before_platform_checks() {
    let mut policy = Policy::default();
    let plan = |apply| Plan {
        params: RespondParams {
            apply,
            ..params(ManualAction::BlockIp)
        },
        target: address(),
        summary: "test".into(),
        operator_pid: 0,
        state_dir: PathBuf::new(),
        deadline: Instant::now(),
        forward_stamp: Some(MonoTime::from_nanos(5)),
        network_actor: Some(ProcessKey::new(123, 4)),
        process_binding: None,
    };
    let mut preview = plan(None);
    assert!(preview.take_process_binding().is_none());
    assert!(plan(Some(key(3))).confirms_process(None));
    assert_eq!(policy.execute(plan(None), 4), refused("preview_only"));
    for (preview, seq) in [(3, 0), (3, 3), (0, 4)] {
        let outcome = policy.execute(plan(Some(key(preview))), seq);
        assert_eq!(outcome, refused("audit_sequence"));
    }
    let mut missing = plan(Some(key(3)));
    missing.network_actor = None;
    assert_eq!(policy.execute(missing, 4), refused("network_evidence"));
    let mut unexpected = plan(Some(key(3)));
    unexpected.params.action = ManualAction::Unblock;
    unexpected.params.receipt = Some(1);
    unexpected.forward_stamp = None;
    assert_eq!(policy.execute(unexpected, 4), refused("network_evidence"));
    policy.last_seq = 4;
    assert_eq!(
        policy.execute(plan(Some(key(3))), 4),
        refused("audit_sequence")
    );
    assert_eq!(policy.execute(plan(Some(key(3))), 5), refused("deadline"));
    let mut no_peer = plan(Some(key(3)));
    no_peer.deadline += Duration::from_secs(60);
    assert_eq!(policy.execute(no_peer, 5), refused("operator_pid"));
    assert!(policy.attempts.is_empty());
}

#[test]
fn an_exact_process_target_without_live_pins_cannot_confirm_or_execute() {
    use ManualAction::*;

    let mut policy = Policy::default();
    for action in [Kill, KillTree, Suspend, SuspendTree, Resume] {
        let mut plan = Plan {
            params: RespondParams {
                apply: Some(key(3)),
                receipt: action.is_recovery().then_some(1),
                ..params(action)
            },
            target: ManualTarget::Processes {
                boot: key(1).boot_id,
                members: List::from_items([ManualProcess {
                    key: ProcessKey::new(42, 9),
                    exe_id: FileId::new(1, 2),
                }]),
            },
            summary: "test".into(),
            operator_pid: 0,
            state_dir: PathBuf::new(),
            deadline: Instant::now(),
            forward_stamp: (!action.is_recovery()).then_some(MonoTime::from_nanos(5)),
            network_actor: None,
            process_binding: None,
        };
        assert!(plan.take_process_binding().is_none());
        assert!(!plan.confirms_process(None));
        assert_eq!(policy.execute(plan, 4), refused("process_binding"));
    }
    assert_eq!(policy.last_seq, 0);
    assert!(policy.attempts.is_empty());
}

#[test]
fn age_and_rolling_budget_fail_closed_at_the_boundary() {
    let stamp = MonoTime::from_nanos(5);
    assert!(!fresh(stamp, Duration::from_nanos(4)));
    assert!(fresh(stamp, Duration::from_nanos(5)));
    assert!(!fresh(stamp, MAX_AGE + Duration::from_nanos(5)));
    let now = Instant::now();
    let mut policy = Policy::default();
    for _ in 0..5 {
        assert_eq!(policy.budget(now), Ok(()));
        policy.attempts.push(now);
    }
    assert_eq!(
        policy.budget(now + Duration::from_secs(59)),
        Err(refused("rate_limit"))
    );
    assert_eq!(policy.budget(now + Duration::from_secs(60)), Ok(()));
}

#[test]
fn preview_names_every_process_and_never_displays_a_partial_file_name() {
    let target = ManualTarget::Processes {
        boot: key(1).boot_id,
        members: List::from_items([10, 11].map(|pid| ManualProcess {
            key: ProcessKey::new(pid, 20),
            exe_id: FileId::new(1, 2),
        })),
    };
    let text = describe(&params(ManualAction::KillTree), &target).unwrap();
    let text = text.as_str().unwrap();
    assert!(text.contains("irreversible") && text.contains("10@20,11@20"));
    assert!(describe(&params(ManualAction::Kill), &target).is_err());

    let file = |path| ManualTarget::File {
        path,
        id: FileId::new(1, 2),
        sha256: Sha256::from_bytes([0; 32]),
        mode: 0o644,
    };
    let p = params(ManualAction::Quarantine);
    let escaped = describe(&p, &file(PathText::from("/example\n"))).unwrap();
    assert!(escaped.as_str().unwrap().contains("/example\\n"));
    let long = PathText::from_bytes(&[b'/'; 600]);
    assert_eq!(describe(&p, &file(long)), Err(refused("target_too_long")));
}
