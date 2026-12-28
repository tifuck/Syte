use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use syte_common::WallTime;

use crate::test_support::TempDir;

fn key(seq: u64) -> EventKey {
    EventKey {
        boot_id: BootId::from_bytes([1; 16]),
        event_id: EventId::new(seq),
    }
}

fn params() -> RespondParams {
    RespondParams {
        alert: key(7),
        action: ManualAction::BlockIp,
        apply: None,
        receipt: None,
        force: false,
    }
}

fn address(last: u8) -> ManualTarget {
    ManualTarget::Address {
        ip: [192, 0, 2, last].into(),
    }
}

fn preview(now: Duration, seq: u64) -> Preview {
    Preview {
        token: key(seq),
        params: params(),
        generation: 3,
        changed: Some(9),
        target: address(1),
        binding: None,
        until: now + VALID_FOR,
    }
}

fn interlocked() -> Failure {
    (
        ErrorCode::Unavailable,
        "manual response unavailable: portable update interlock".to_owned(),
    )
}

fn private_state(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn portable_lock_excludes_the_installer_in_both_directions() {
    let tmp = TempDir::new("portable-lock");
    let root = tmp.path();
    let state = root.join("var/lib/syte");
    let alias = root.join("alias");
    private_state(&state);
    symlink(&state, &alias).unwrap();
    let public = File::open(root).unwrap();
    public.try_lock().unwrap();
    let installer = File::open(&state).unwrap();
    let guard = portable_guard(root, &alias).unwrap();
    assert!(portable_guard(root, &state).is_ok());
    let attempt = installer.try_lock();
    assert!(matches!(attempt, Err(fs::TryLockError::WouldBlock)));
    drop(guard);
    installer.try_lock().unwrap();
    assert_eq!(portable_guard(root, &state).unwrap_err(), interlocked());
    assert_eq!(portable_guard(root, &alias).unwrap_err(), interlocked());
    let custom = root.join("custom");
    private_state(&custom);
    assert!(portable_guard(root, &custom).is_ok());
    drop(installer);
    assert!(portable_guard(root, &state).is_ok());
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(portable_guard(root, &state).unwrap_err(), interlocked());
}

#[test]
fn portable_interlock_rejects_dangling_links_files_and_lookup_errors() {
    let tmp = TempDir::new("portable-marker");
    let root = tmp.path();
    let state = root.join("custom");
    private_state(&state);
    let backup = root.join("var/lib/syte.portable-old");
    let parent = root.join("var/lib");
    private_state(&backup);
    assert_eq!(portable_guard(root, &backup).unwrap_err(), interlocked());
    let alias = root.join("backup-alias");
    symlink(&backup, &alias).unwrap();
    assert_eq!(portable_guard(root, &alias).unwrap_err(), interlocked());
    fs::remove_dir(&backup).unwrap();
    symlink("missing", &backup).unwrap();
    assert_eq!(portable_guard(root, &state).unwrap_err(), interlocked());
    fs::remove_file(&backup).unwrap();
    fs::write(&backup, b"").unwrap();
    assert_eq!(portable_guard(root, &state).unwrap_err(), interlocked());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = portable_guard(root, &state);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(denied.unwrap_err(), interlocked());
    fs::remove_file(&backup).unwrap();
    fs::remove_dir(&parent).unwrap();
    fs::write(&parent, b"").unwrap();
    assert_eq!(portable_guard(root, &state).unwrap_err(), interlocked());
}

#[test]
fn portable_interlock_blocks_every_action_and_recovery_across_restart() {
    use crate::alerts::{AlertService, KEEP_ALL};

    let tmp = TempDir::new("portable-restart");
    let root = tmp.path();
    let state = root.join("var/lib/syte");
    let backup = root.join("var/lib/syte.portable-old");
    private_state(&state);
    let blocked = |boot_id| {
        let (service, _path) = AlertService::start(&state, KEEP_ALL).unwrap();
        let mut worker = Worker {
            alerts: service.client(None),
            config: Arc::new(ConfigState::new(
                syte_common::Config::default(),
                syte_trusted_files::config_file::Origin::File,
                crate::rules::Rules::empty(),
            )),
            boot_id,
            state_dir: state.clone(),
            scanner: None,
            gate: Arc::new(Gate::default()),
            policy: Policy::default(),
            previews: Previews::default(),
        };
        for &action in ManualAction::ALL {
            for apply in [None, Some(key(10))] {
                if apply.is_some() {
                    worker.previews.insert(preview(boottime(), 10));
                }
                let job = Job {
                    params: RespondParams {
                        action,
                        apply,
                        receipt: action.is_recovery().then_some(5),
                        ..params()
                    },
                    uid: 0,
                    pid: 42,
                    operator: None,
                    socket: None,
                    deadline: Instant::now() + WAIT,
                    answer: mpsc::sync_channel(1).0,
                };
                assert_eq!(worker.respond(&job, root).unwrap_err(), interlocked());
                assert!(worker.previews.0.is_empty());
            }
        }
        let actions = ClientRequest::Actions(None);
        let history = ask(&worker.alerts, actions, Instant::now() + WAIT);
        assert!(matches!(history, Some(ClientAnswer::Actions(Ok(rows))) if rows.is_empty()));
        assert!(service.shutdown(Instant::now() + WAIT));
    };
    let installer = File::open(&state).unwrap();
    installer.try_lock().unwrap();
    blocked(key(7).boot_id);
    // An interrupted activation releases the lock but leaves the backup.
    fs::create_dir(&backup).unwrap();
    drop(installer);
    blocked(BootId::from_bytes([2; 16]));
    fs::remove_dir(&backup).unwrap();
    assert!(portable_guard(root, &state).is_ok());
}

#[test]
fn only_the_exact_review_can_be_confirmed_once() {
    let now = Duration::from_secs(42);
    let mut cache = Previews::default();
    cache.insert(preview(now, 10));
    let apply = RespondParams {
        apply: Some(key(10)),
        ..params()
    };
    let reviewed = cache.take(apply, 3, now).unwrap();
    assert!(reviewed.matches(Some(9), &address(1)));
    assert!(!reviewed.matches(Some(8), &address(1)));
    assert!(!reviewed.matches(None, &address(1)));
    assert!(!reviewed.matches(Some(9), &address(2)));
    assert!(cache.take(apply, 3, now).is_none());

    for (attempt, generation, at) in [
        (apply, 3, now + Duration::from_secs(60)),
        (apply, 4, now),
        (
            RespondParams {
                alert: key(8),
                ..apply
            },
            3,
            now,
        ),
        (
            RespondParams {
                force: true,
                ..apply
            },
            3,
            now,
        ),
        (
            RespondParams {
                receipt: Some(5),
                ..apply
            },
            3,
            now,
        ),
        (
            RespondParams {
                action: ManualAction::Kill,
                ..apply
            },
            3,
            now,
        ),
    ] {
        cache.insert(preview(now, 10));
        assert!(cache.take(attempt, generation, at).is_none());
        assert!(cache.take(apply, 3, now).is_none());
    }
}

#[test]
fn preview_cache_is_bounded_and_boot_specific() {
    let now = Duration::from_secs(42);
    let mut cache = Previews::default();
    for seq in 1..=33 {
        cache.insert(preview(now, seq));
    }
    let apply = |token| RespondParams {
        apply: Some(token),
        ..params()
    };
    assert_eq!(cache.0.len(), 32);
    assert!(cache.take(apply(key(1)), 3, now).is_none());
    let mut foreign = key(33);
    foreign.boot_id = BootId::from_bytes([2; 16]);
    assert!(cache.take(apply(foreign), 3, now).is_none());
    assert!(cache.take(apply(key(33)), 3, now).is_some());
}

#[test]
fn expiry_discards_all_obsolete_tokens_even_on_an_unrelated_request() {
    let mut cache = Previews::default();
    let start = Duration::from_secs(10);
    cache.insert(preview(start, 1));
    cache.insert(preview(start, 2));
    cache.insert(preview(start + Duration::from_secs(1), 3));
    cache.expire(start + VALID_FOR);
    assert_eq!(cache.0.len(), 1);
    assert_eq!(cache.0[0].token, key(3));
    cache.expire(start + VALID_FOR + Duration::from_secs(1));
    assert!(cache.0.is_empty());
}

#[test]
fn both_tree_actions_require_tree_allowlist_review() {
    use ManualAction::{BlockIp, Kill, KillTree, Quarantine, Suspend, SuspendTree};

    for (action, tree) in [
        (Kill, false),
        (KillTree, true),
        (Suspend, false),
        (SuspendTree, true),
        (Quarantine, false),
        (BlockIp, false),
    ] {
        let request = RespondParams { action, ..params() };
        assert_eq!(review(request), ClientRequest::ManualReview(key(7), tree));
    }
}

#[test]
fn recovery_binds_the_original_alert_sequence_and_action() {
    let recovery = RespondParams {
        action: ManualAction::Unblock,
        receipt: Some(5),
        ..params()
    };
    let mut receipt = ManualReceipt {
        seq: 5,
        alert: recovery.alert,
        action: ManualAction::BlockIp,
        target: address(1),
    };
    assert!(matches_receipt(recovery, &receipt));
    receipt.seq = 6;
    assert!(!matches_receipt(recovery, &receipt));
    receipt.seq = 5;
    receipt.alert = key(8);
    assert!(!matches_receipt(recovery, &receipt));
    receipt.alert = recovery.alert;
    receipt.action = ManualAction::Suspend;
    assert!(!matches_receipt(recovery, &receipt));
}

fn intent() -> ManualLog {
    ManualLog {
        alert: params().alert,
        action: params().action,
        by: User {
            id: Some(UserId::from_uid(0)),
            name: None,
        },
        at: WallTime::from_unix_nanos(1),
        target: Some(address(1)),
        receipt: None,
        dry_run: false,
        outcome: None,
    }
}

fn no_restore(_: u64, _: &ManualTarget) {
    panic!("unexpected restore rescan");
}

#[test]
fn operator_identity_requires_one_complete_matching_pid() {
    assert!(reports_peer("Pid:\t42\nNSpid:\t42\n", 42));
    for info in [
        "Pid: 43\n",
        "Pid: -1\n",
        "Pid: 42",
        "NSpid: 42\n",
        "Pid: 42\nPid: 42\n",
    ] {
        assert!(!reports_peer(info, 42));
    }
    assert!(!reports_peer("Pid: 0\n", 0));
}

#[test]
fn suspended_time_can_expire_a_confirmation_during_intent_commit() {
    let now = Instant::now();
    let boot = Duration::from_secs(42);
    let limit = Deadline {
        request: now + WAIT,
        confirmation: Some(boot + VALID_FOR),
    };
    assert!(limit.valid(now, boot));
    assert!(!limit.valid(now + WAIT, boot));
    let send = |request| match request {
        ClientRequest::ManualRecord { .. } => Some(ClientAnswer::ManualRecord(Ok(11))),
        ClientRequest::ManualFinish { seq: 11, outcome } => {
            assert_eq!(outcome, refused("stale_review"));
            Some(ClientAnswer::ManualFinish(Ok(())))
        }
        _ => panic!("unexpected store request"),
    };
    let result = commit(
        send,
        intent(),
        Some(9),
        || limit.valid(now, boot + VALID_FOR),
        |_| panic!("expired effect"),
        no_restore,
    );
    assert_eq!(result.unwrap(), (11, refused("stale_review")));
}

#[test]
fn preview_rechecks_revision_and_audits_stale_without_confirming() {
    let mut log = intent();
    log.dry_run = true;
    let mut calls = 0;
    let send = |request| {
        calls += 1;
        let ClientRequest::ManualRecord { log, expected } = request else {
            panic!("unexpected store request");
        };
        assert!(log.dry_run);
        if calls == 1 {
            assert_eq!(expected, Some(9));
            assert_eq!(log.outcome, Some(ActionOutcome::Simulated));
            Some(ClientAnswer::Stale)
        } else {
            assert_eq!(expected, None);
            assert_eq!(log.outcome, Some(refused("stale_alert")));
            assert!(log.target.is_none());
            Some(ClientAnswer::ManualRecord(Ok(11)))
        }
    };
    assert_eq!(
        record_preview(send, log, Some(9)).unwrap(),
        (11, refused("stale_alert"))
    );
    assert_eq!(calls, 2);
}

#[test]
fn receipt_preview_needs_no_alert_revision_but_still_requires_a_live_operator() {
    let params = RespondParams {
        action: ManualAction::Unblock,
        receipt: Some(5),
        ..params()
    };
    let job = Job {
        params,
        uid: 0,
        pid: 42,
        operator: None,
        socket: None,
        deadline: Instant::now() + WAIT,
        answer: mpsc::sync_channel(1).0,
    };
    assert!(!job.live());
    let log = ManualLog {
        action: params.action,
        receipt: params.receipt,
        dry_run: true,
        ..intent()
    };
    let send = |request| {
        let ClientRequest::ManualRecord { log, expected } = request else {
            panic!("unexpected store request");
        };
        assert_eq!(expected, None);
        assert_eq!(log.receipt, Some(5));
        assert_eq!(log.outcome, Some(ActionOutcome::Simulated));
        Some(ClientAnswer::ManualRecord(Ok(11)))
    };
    assert_eq!(
        record_preview(send, log, None).unwrap(),
        (11, ActionOutcome::Simulated)
    );
}

#[test]
fn stale_store_recheck_is_audited_as_a_refusal_not_an_effect() {
    let mut calls = 0;
    let send = |request| {
        calls += 1;
        let ClientRequest::ManualRecord { log, expected } = request else {
            panic!("no intent to finish");
        };
        if calls == 1 {
            assert_eq!(expected, Some(9));
            assert_eq!(*log, intent());
            Some(ClientAnswer::Stale)
        } else {
            assert_eq!(expected, None);
            assert_eq!(log.outcome, Some(refused("stale_alert")));
            assert!(log.target.is_none());
            Some(ClientAnswer::ManualRecord(Ok(11)))
        }
    };
    let answer = commit(
        send,
        intent(),
        Some(9),
        || true,
        |_| panic!("no effect"),
        no_restore,
    );
    assert_eq!(calls, 2);
    assert_eq!(answer.unwrap(), (11, refused("stale_alert")));
}

#[test]
fn lost_intent_ack_or_late_disconnect_never_executes() {
    let missing = commit(
        |_| None,
        intent(),
        Some(9),
        || true,
        |_| panic!("no effect"),
        no_restore,
    );
    assert!(missing.is_err());
    let send = |request| match request {
        ClientRequest::ManualRecord { .. } => Some(ClientAnswer::ManualRecord(Ok(11))),
        ClientRequest::ManualFinish { seq: 11, outcome } => {
            assert_eq!(outcome, refused("stale_review"));
            Some(ClientAnswer::ManualFinish(Ok(())))
        }
        _ => panic!("unexpected store request"),
    };
    let late = commit(
        send,
        intent(),
        Some(9),
        || false,
        |_| panic!("no effect"),
        no_restore,
    );
    assert_eq!(late.unwrap(), (11, refused("stale_review")));
}

#[test]
fn lost_finish_ack_never_reports_success_or_retries() {
    let mut calls = 0;
    let send = |request| {
        calls += 1;
        match request {
            ClientRequest::ManualRecord { .. } => Some(ClientAnswer::ManualRecord(Ok(11))),
            ClientRequest::ManualFinish {
                seq: 11,
                outcome: ActionOutcome::Done,
            } => None,
            _ => panic!("unexpected store request"),
        }
    };
    let result = commit(
        send,
        intent(),
        Some(9),
        || true,
        |seq| {
            assert_eq!(seq, 11);
            ActionOutcome::Done
        },
        no_restore,
    );
    assert_eq!(calls, 2);
    assert_eq!(result.unwrap_err().0, ErrorCode::Internal);
}

#[test]
fn completed_restore_still_rescans_on_lost_finish_ack() {
    let target = ManualTarget::File {
        path: syte_common::PathText::from("/tmp/example"),
        id: syte_common::FileId::from_dev_inode(1, 2),
        sha256: syte_common::Sha256::from_bytes([3; 32]),
        mode: 0o600,
    };
    let log = ManualLog {
        action: ManualAction::Restore,
        target: Some(target.clone()),
        receipt: Some(5),
        ..intent()
    };
    let send = |request| match request {
        ClientRequest::ManualRecord { expected: None, .. } => {
            Some(ClientAnswer::ManualRecord(Ok(11)))
        }
        ClientRequest::ManualFinish {
            seq: 11,
            outcome: ActionOutcome::Done,
        } => None,
        _ => panic!("unexpected store request"),
    };
    let mut scheduled = false;
    let result = commit(
        send,
        log,
        None,
        || true,
        |_| ActionOutcome::Done,
        |seq, restored| {
            assert_eq!(seq, 11);
            assert_eq!(*restored, target);
            scheduled = true;
        },
    );
    assert!(scheduled);
    assert_eq!(result.unwrap_err().0, ErrorCode::Internal);
}
