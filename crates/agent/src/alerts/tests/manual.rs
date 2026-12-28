use syte_common::{
    ActionOutcome, FileEvidence, List, ManualAction, ManualProcess, ManualTarget, PathText,
};
use syte_store::ManualLog;

use super::*;

fn subject() -> ManualProcess {
    ManualProcess {
        key: ProcessKey::new(4242, 1),
        exe_id: FileId::new(3, 4),
    }
}

fn critical() -> Event {
    let mut event = write_alert(&mut stamper(), 1);
    event.event_id = EventId::new(2);
    let EventPayload::AlertRaise(alert) = &mut event.payload else {
        panic!("expected alert");
    };
    alert.severity = Severity::Critical;
    let exe = PathText::from("/opt/tool/run");
    let snapshot = Arc::new(ProcessSnapshot {
        exe: Some(exe.clone()),
        exe_id: Some(subject().exe_id),
        ..ProcessSnapshot::default()
    });
    event.proc = Some(ProcessRef::with_snapshot(subject().key, snapshot.clone()));
    let mut process = alert.evidence.processes.items().last().unwrap().clone();
    process.snapshot = Some(snapshot);
    alert.evidence.processes = List::from_items([process]);
    alert.evidence.files = List::from_items([
        FileEvidence {
            path: exe,
            id: Some(subject().exe_id),
            sha256: Some(Sha256::from_bytes([1; 32])),
        },
        FileEvidence {
            path: PathText::from("/srv/app/log"),
            id: Some(FileId::new(5, 6)),
            sha256: Some(Sha256::from_bytes([2; 32])),
        },
    ]);
    event
}

fn review(worker: &mut Worker, alert: EventKey, tree: bool) -> (u64, bool) {
    let ClientAnswer::ManualReview(Ok(Some((stored, blocked)))) =
        ask(worker, ClientRequest::ManualReview(alert, tree))
    else {
        panic!("manual review");
    };
    assert_eq!(stored.event.key(), alert);
    (stored.changed.get(), blocked)
}

fn intent(alert: EventKey, action: ManualAction, expected: Option<u64>) -> ClientRequest {
    ClientRequest::ManualRecord {
        log: Box::new(ManualLog {
            alert,
            action,
            by: operator(),
            at: wall(3),
            target: Some(match action {
                ManualAction::BlockIp => ManualTarget::Address {
                    ip: "192.0.2.5".parse().unwrap(),
                },
                _ => ManualTarget::Processes {
                    boot: BootId::from_bytes([8; 16]),
                    members: List::from_items([subject()]),
                },
            }),
            receipt: None,
            dry_run: false,
            outcome: None,
        }),
        expected,
    }
}

#[test]
fn a_critical_alert_checks_each_file_and_missing_evidence() {
    let event = critical();
    let blocked = |scope: &str, value: &[u8]| {
        Entry::parse(EntryId::new(1), scope, value, None, None)
            .unwrap()
            .blocks_manual(&event)
    };
    assert!(blocked("rule", b"LOCAL-WRITE"));
    assert!(blocked("path", b"/srv/app/"));
    assert!(blocked("hash", "02".repeat(32).as_bytes()));
    assert!(blocked("user", b"1000"));
    assert!(blocked("lineage", b"/bin/sh\0/opt/tool/run"));
    assert!(!blocked("path", b"/srv/other/"));
    assert!(!blocked("hash", "03".repeat(32).as_bytes()));
}

#[test]
fn writer_snapshot_checks_expiry_and_all_pages_before_the_final_intent() {
    let tmp = TempDir::new("manual-entries");
    let (mut worker, _) = worker(&tmp);
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    assert!(review(&mut worker, key, false).1, "not loaded");
    allow(&mut worker.store, "rule", b"LOCAL-WRITE", Some(wall(3)));
    worker.refresh_allowlist(wall(1));
    worker.clock = || (mono(2), wall(2));
    assert!(review(&mut worker, key, false).1);
    worker.clock = || (mono(3), wall(3));
    let (revision, blocked) = review(&mut worker, key, false);
    assert!(!blocked);
    assert_eq!(review(&mut worker, key, true), (revision, false));
    // Change the writer's set without a consumer swap or alert revision.
    let add = ClientRequest::AllowlistAdd {
        scope: "path".into(),
        value: b"/srv/app/log".to_vec(),
        rule: None,
        expires: None,
        reason: "test".into(),
        by: operator(),
        at: wall(3),
    };
    assert!(matches!(
        ask(&mut worker, add),
        ClientAnswer::AllowlistAdd(Ok(Ok(_)))
    ));
    assert!(review(&mut worker, key, false).1);
    let limit = syte_store::ALLOWLIST_PAGE_MAX;
    for i in 1..limit {
        let rule = format!("OTHER-{i}");
        allow(&mut worker.store, "rule", rule.as_bytes(), None);
    }
    assert_eq!(allowlist_rows(&worker.store, limit).unwrap().len(), limit);
    allow(&mut worker.store, "rule", b"EXTRA", None);
    assert!(matches!(
        allowlist_rows(&worker.store, limit),
        Err(syte_store::Error::AllowlistFull)
    ));
    worker.refresh_allowlist(wall(3));
    let set = worker.manual_allowlist.as_ref().unwrap();
    assert_eq!(set.entries().len(), limit + 1);
    let offered = worker.shared.allowlist.lock().unwrap().take().unwrap();
    assert!(Arc::ptr_eq(set, &offered));
    let request = intent(key, ManualAction::Suspend, Some(revision));
    assert!(matches!(ask(&mut worker, request), ClientAnswer::Stale));
    assert_eq!(review(&mut worker, key, false), (revision, true));
}

#[test]
fn an_invalid_refresh_revokes_the_last_good_manual_snapshot_until_repaired() {
    let tmp = TempDir::new("manual-invalid");
    let (mut worker, _) = worker(&tmp);
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, blocked) = review(&mut worker, key, false);
    assert!(!blocked);
    allow(&mut worker.store, "user", b"0", None);
    worker.refresh_allowlist(wall(2));
    assert!(worker.manual_allowlist.is_none());
    assert!(review(&mut worker, key, false).1);
    let request = intent(key, ManualAction::Suspend, Some(revision));
    assert!(matches!(ask(&mut worker, request), ClientAnswer::Stale));
    let remove = ClientRequest::AllowlistRemove {
        id: 1,
        by: operator(),
        at: wall(3),
    };
    assert!(matches!(
        ask(&mut worker, remove),
        ClientAnswer::AllowlistRemove(Ok(Some(_)))
    ));
    assert_eq!(review(&mut worker, key, false), (revision, false));
}

#[test]
fn a_forward_intent_needs_the_open_revision_and_tree_wide_clearance() {
    let tmp = TempDir::new("manual-revision");
    let (mut worker, _) = worker(&tmp);
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    allow(&mut worker.store, "rule", b"OTHER", None);
    worker.refresh_allowlist(wall(1));
    let (revision, blocked) = review(&mut worker, key, false);
    assert!(!blocked);
    assert_eq!(review(&mut worker, key, true), (revision, true));
    let tree = intent(key, ManualAction::SuspendTree, Some(revision));
    assert!(matches!(ask(&mut worker, tree), ClientAnswer::Stale));
    let unguarded = intent(key, ManualAction::Suspend, None);
    assert!(matches!(ask(&mut worker, unguarded), ClientAnswer::Stale));
    let mut nonroot = intent(key, ManualAction::Suspend, Some(revision));
    if let ClientRequest::ManualRecord { log, .. } = &mut nonroot {
        log.by.id = Some(UserId::from_uid(1000));
    }
    assert!(matches!(ask(&mut worker, nonroot), ClientAnswer::Stale));
    worker.run(Request::Update(update(key, 2)));
    let stale = intent(key, ManualAction::Suspend, Some(revision));
    assert!(matches!(ask(&mut worker, stale), ClientAnswer::Stale));
    acknowledge(&mut worker, key, operator(), wall(3)).unwrap();
    let (acked, _) = review(&mut worker, key, false);
    let request = intent(key, ManualAction::Suspend, Some(acked));
    assert!(matches!(ask(&mut worker, request), ClientAnswer::Stale));
}

#[test]
fn a_manual_intent_and_its_outcome_share_one_receipt() {
    let tmp = TempDir::new("manual-receipt");
    let (mut worker, _) = worker(&tmp);
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(&mut worker, key, false);
    let request = intent(key, ManualAction::BlockIp, Some(revision));
    let ClientAnswer::ManualRecord(Ok(seq)) = ask(&mut worker, request) else {
        panic!("pending intent");
    };
    let lookup = ClientRequest::ManualReceipt(seq);
    let ClientAnswer::ManualReceipt(Ok(Some(original))) = ask(&mut worker, lookup.clone()) else {
        panic!("pending receipt");
    };
    assert_eq!(original.alert, key);
    assert_eq!(original.seq, seq);
    let finish = ClientRequest::ManualFinish {
        seq,
        outcome: ActionOutcome::Done,
    };
    assert!(matches!(
        ask(&mut worker, finish),
        ClientAnswer::ManualFinish(Ok(()))
    ));
    let ClientAnswer::ManualReceipt(Ok(done)) = ask(&mut worker, lookup) else {
        panic!("completed receipt");
    };
    assert_eq!(done, Some(original));
}

#[test]
fn an_unclaimed_intent_is_refused_even_if_the_receiver_still_exists() {
    let tmp = TempDir::new("manual-late");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(&mut worker, key, false);
    let request = intent(key, ManualAction::BlockIp, Some(revision));
    // The worker wins the scheduling race, or the caller's wait has expired.
    for timed_out in [false, true] {
        let pending = client.request(request.clone()).unwrap();
        if timed_out {
            assert!(pending.wait(Duration::ZERO).is_none());
        }
        worker.run(receiver.try_recv().unwrap());
        assert!(matches!(pending.try_take(), Some(Err(Refused::Stopped))));
        let rows = worker.store.list_action_audit(None, 1).unwrap();
        assert_eq!(rows[0].outcome, "refused");
        assert!(worker.store.manual_receipt(rows[0].seq).unwrap().is_none());
        assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
    }
    let mut preview = request;
    if let ClientRequest::ManualRecord { log, expected } = &mut preview {
        *expected = None;
        log.dry_run = true;
        log.outcome = Some(ActionOutcome::Simulated);
    }
    let pending = client.request(preview).unwrap();
    worker.run(receiver.try_recv().unwrap());
    assert!(matches!(
        pending.try_take(),
        Some(Ok(ClientAnswer::ManualRecord(Ok(_))))
    ));
    let rows = worker.store.list_action_audit(None, 3).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].outcome, "simulated");
}

#[test]
fn a_dropped_resume_request_releases_the_completed_suspension_claim() {
    let tmp = TempDir::new("manual-claim");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(&mut worker, key, false);
    let request = intent(key, ManualAction::Suspend, Some(revision));
    let ClientAnswer::ManualRecord(Ok(seq)) = ask(&mut worker, request) else {
        panic!("pending suspension");
    };
    assert!(worker.store.manual_receipt(seq).unwrap().is_none());
    let finish = ClientRequest::ManualFinish {
        seq,
        outcome: ActionOutcome::Done,
    };
    assert!(matches!(
        ask(&mut worker, finish),
        ClientAnswer::ManualFinish(Ok(()))
    ));
    let original = worker.store.manual_receipt(seq).unwrap().unwrap();
    assert_eq!(original.alert, key);
    assert_eq!(original.seq, seq);
    let mut resume = intent(key, ManualAction::Resume, None);
    if let ClientRequest::ManualRecord { log, .. } = &mut resume {
        log.receipt = Some(seq);
    }
    drop(client.request(resume).unwrap());
    worker.run(receiver.try_recv().unwrap());
    let rows = worker.store.list_action_audit(None, 2).unwrap();
    assert_eq!(rows[0].outcome, "refused");
    assert_eq!(rows[1].outcome, "done");
    assert_eq!(worker.store.manual_receipt(seq).unwrap(), Some(original));
    assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
}

#[test]
fn suspension_finishes_at_read_capacity_and_only_its_sequence_can_claim_the_slot() {
    let tmp = TempDir::new("manual-saturated");
    let (_, client, receiver, _) = detached();
    let shared = &client.shared;
    let (mut worker, _) = worker_with(&tmp, Arc::clone(shared));
    let event = critical();
    let key = event.key();
    store(&mut worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(&mut worker, key, false);
    let request = intent(key, ManualAction::Suspend, Some(revision));
    let ClientAnswer::ManualRecord(Ok(seq)) = ask(&mut worker, request.clone()) else {
        panic!("pending suspension");
    };
    assert_eq!(shared.finish.load(Ordering::Acquire), seq);
    assert_eq!(client.request(request.clone()).err(), Some(Refused::Busy));
    // A second intent already in the channel must fail at the writer too.
    assert!(matches!(
        ask(&mut worker, request.clone()),
        ClientAnswer::Stale
    ));
    let finish = |seq| ClientRequest::ManualFinish {
        seq,
        outcome: ActionOutcome::Done,
    };
    assert_eq!(client.request(finish(seq + 1)).err(), Some(Refused::Busy));
    let reads: Vec<_> = (0..READS_MAX)
        .map(|_| client.request(ClientRequest::Get(key)).unwrap())
        .collect();
    let pending = client.request(finish(seq)).unwrap();
    assert_eq!(client.request(finish(seq)).err(), Some(Refused::Busy));
    assert_eq!(shared.reads_queued.load(Ordering::Acquire), READS_MAX);
    assert_eq!(shared.reads_held.load(Ordering::Acquire), READS_MAX);
    for queued in receiver.try_iter() {
        worker.run(queued);
    }
    assert_eq!(shared.reads_queued.load(Ordering::Acquire), 0);
    assert!(matches!(
        pending.try_take(),
        Some(Ok(ClientAnswer::ManualFinish(Ok(()))))
    ));
    assert!(worker.store.manual_receipt(seq).unwrap().is_some());
    drop(reads);
    assert_eq!(shared.reads_held.load(Ordering::Acquire), 0);
    assert_eq!(client.request(request.clone()).err(), Some(Refused::Busy));
    drop(pending);
    assert_eq!(shared.finish.load(Ordering::Acquire), 0);

    // An abandoned finish answer cannot free a still-queued retry.
    drop(client.request(finish(seq)).unwrap());
    assert_eq!(client.request(request).err(), Some(Refused::Busy));
    worker.run(receiver.try_recv().unwrap());
    assert_eq!(shared.finish.load(Ordering::Acquire), 0);
    assert_eq!(worker.store.list_action_audit(None, 2).unwrap().len(), 1);
}

#[test]
fn a_failed_intent_or_disconnected_channel_returns_the_finish_reserve() {
    let tmp = TempDir::new("manual-reserve");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let missing_receipt = intent(key(1), ManualAction::Resume, None);
    assert!(matches!(
        ask(&mut worker, missing_receipt),
        ClientAnswer::ManualRecord(Err(_))
    ));
    assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
    let finish = ClientRequest::ManualFinish {
        seq: 1,
        outcome: ActionOutcome::Done,
    };
    let pending = client.request(finish.clone()).unwrap();
    worker.run(receiver.try_recv().unwrap());
    assert!(matches!(
        pending.try_take(),
        Some(Ok(ClientAnswer::ManualFinish(Err(_))))
    ));
    drop(pending);
    assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
    drop(receiver);
    for request in [finish, ClientRequest::Get(key(1))] {
        assert_eq!(client.request(request).err(), Some(Refused::Stopped));
        assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
        assert_eq!(client.shared.reads_queued.load(Ordering::Acquire), 0);
        assert_eq!(client.shared.reads_held.load(Ordering::Acquire), 0);
    }
}

fn reserved_suspension(worker: &mut Worker) -> (ClientRequest, u64) {
    let event = critical();
    store(worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(worker, event.key(), false);
    let request = intent(event.key(), ManualAction::Suspend, Some(revision));
    let ClientAnswer::ManualRecord(Ok(seq)) = ask(worker, request.clone()) else {
        panic!("pending suspension");
    };
    (request, seq)
}

fn done(seq: u64) -> ClientRequest {
    ClientRequest::ManualFinish {
        seq,
        outcome: ActionOutcome::Done,
    }
}

fn guarded_suspension(worker: &mut Worker, tmp: &TempDir) -> (ClientRequest, File, File) {
    let event = critical();
    store(worker, &event);
    worker.refresh_allowlist(wall(1));
    let (revision, _) = review(worker, event.key(), false);
    let request = intent(event.key(), ManualAction::Suspend, Some(revision));
    let state = tmp.path().join("state");
    let installer = File::open(&state).unwrap();
    let lock = File::open(&state).unwrap();
    lock.try_lock_shared().unwrap();
    (request, installer, lock)
}

#[test]
fn portable_guard_outlives_a_timed_out_intent_until_the_writer_cancels_it() {
    let tmp = TempDir::new("manual-queued-guard");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let (request, installer, lock) = guarded_suspension(&mut worker, &tmp);
    let pending = client.with_manual_guard(lock).request(request).unwrap();
    assert!(pending.wait(Duration::ZERO).is_none());
    drop(pending);
    let attempt = installer.try_lock();
    assert!(matches!(attempt, Err(fs::TryLockError::WouldBlock)));
    worker.run(receiver.try_recv().unwrap());
    installer.try_lock().unwrap();
    let rows = worker.store.list_action_audit(None, 2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "refused");
}

#[test]
fn portable_guard_survives_a_late_finish_and_failed_reconciliation() {
    let tmp = TempDir::new("manual-finish-guard");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let (request, installer, lock) = guarded_suspension(&mut worker, &tmp);
    let answer = ask_with_guard(&mut worker, request, Some(Arc::new(lock)));
    let ClientAnswer::ManualRecord(Ok(seq)) = answer else {
        panic!("pending suspension");
    };
    // Only the writer's flight owns the lock. The finish caller times out.
    let pending = client.request(done(seq)).unwrap();
    assert!(pending.wait(Duration::ZERO).is_none());
    drop(pending);
    let attempt = installer.try_lock();
    assert!(matches!(attempt, Err(fs::TryLockError::WouldBlock)));
    let empty = Store::open(&tmp.path().join("empty")).unwrap();
    let original = std::mem::replace(&mut worker.store, empty);
    worker.run(receiver.try_recv().unwrap());
    worker.reconcile_manual();
    let attempt = installer.try_lock();
    assert!(matches!(attempt, Err(fs::TryLockError::WouldBlock)));
    worker.store = original;
    worker.reconcile_manual();
    installer.try_lock().unwrap();
    let rows = worker.store.list_action_audit(None, 2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "done");
    assert!(worker.store.manual_receipt(seq).unwrap().is_some());
}

#[test]
fn shutdown_waits_for_the_exact_owner_not_for_its_answer_to_drop() {
    let tmp = TempDir::new("manual-drain");
    let (_, client, receiver, _) = detached();
    let shared = &client.shared;
    let (mut worker, _) = worker_with(&tmp, Arc::clone(shared));
    let (request, seq) = reserved_suspension(&mut worker);
    shared
        .shutdown_deadline
        .set(Instant::now() + WAIT * 2)
        .unwrap();
    client.requests.try_send(Request::Stop).unwrap();
    // The queued read is answered only after the writer enters the drain.
    let barrier = client.request(ClientRequest::Get(key(2))).unwrap();
    let writer = thread::spawn(move || serve(worker, receiver));
    assert!(matches!(answer(&barrier), ClientAnswer::Get(Ok(Some(_)))));
    assert_eq!(client.request(request).err(), Some(Refused::Stopped));
    assert_eq!(client.request(done(seq + 1)).err(), Some(Refused::Stopped));
    let pending = client.request(done(seq)).unwrap();
    test_support::join_within(writer, "manual finish delivered");
    assert_eq!(shared.finish.load(Ordering::Acquire), 0);
    assert!(matches!(
        answer(&pending),
        ClientAnswer::ManualFinish(Ok(()))
    ));
    assert_eq!(client.request(done(seq)).err(), Some(Refused::Stopped));
    let store = Store::open(&tmp.path().join("state")).unwrap();
    assert!(store.manual_receipt(seq).unwrap().is_some());
}

#[test]
fn shutdown_rejects_idle_replays_before_the_receiver_closes() {
    let (_, client, receiver, _) = detached();
    let shared = &client.shared;
    shared.shutdown_deadline.set(Instant::now() + WAIT).unwrap();
    shared.stopping.store(true, Ordering::Release);
    assert_eq!(client.request(done(1)).err(), Some(Refused::Stopped));
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn an_expired_shutdown_never_infers_an_outcome_or_accepts_a_late_finish() {
    let tmp = TempDir::new("manual-expired");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    let (_, seq) = reserved_suspension(&mut worker);
    client.shared.shutdown_deadline.set(Instant::now()).unwrap();
    client.shared.stopping.store(true, Ordering::Release);
    assert_eq!(client.request(done(seq)).err(), Some(Refused::Stopped));
    client.requests.try_send(Request::Stop).unwrap();
    test_support::within("expired drain", move || serve(worker, receiver));
    let store = Store::open(&tmp.path().join("state")).unwrap();
    assert!(store.manual_receipt(seq).unwrap().is_none());
    let rows = store.list_action_audit(None, 1).unwrap();
    assert_eq!(rows[0].outcome, "pending");
}

#[test]
fn unresolved_outcomes_hold_the_gate_until_the_identical_update_succeeds() {
    for cancel in [false, true] {
        let tmp = TempDir::new("manual-reconcile");
        let (_, client, receiver, _) = detached();
        let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
        let (request, seq) = reserved_suspension(&mut worker);
        // A second empty synthetic store cannot finalize this intent.
        let empty = Store::open(&tmp.path().join("empty")).unwrap();
        let original = std::mem::replace(&mut worker.store, empty);
        if cancel {
            worker.cancel_intent(seq);
        } else {
            assert!(matches!(
                ask(&mut worker, done(seq)),
                ClientAnswer::ManualFinish(Err(_))
            ));
        }
        worker.reconcile_manual();
        assert!(client.shared.unresolved.load(Ordering::Acquire));
        assert_eq!(client.request(done(seq)).err(), Some(Refused::Busy));
        assert_eq!(client.request(request.clone()).err(), Some(Refused::Busy));
        worker.store = original;
        assert!(matches!(ask(&mut worker, request), ClientAnswer::Stale));
        let read = client.request(ClientRequest::Get(key(2))).unwrap();
        worker.run(receiver.try_recv().unwrap());
        assert!(matches!(answer(&read), ClientAnswer::Get(Ok(Some(_)))));
        assert!(worker.store.manual_receipt(seq).unwrap().is_none());
        if cancel {
            client.requests.try_send(Request::Stop).unwrap();
            test_support::within("retry cancellation on drain", move || {
                serve(worker, receiver)
            });
            let store = Store::open(&tmp.path().join("state")).unwrap();
            let rows = store.list_action_audit(None, 2).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].outcome, "refused");
            assert!(store.manual_receipt(seq).unwrap().is_none());
        } else {
            worker.reconcile_manual();
            assert!(worker.store.manual_receipt(seq).unwrap().is_some());
            assert!(worker.manual.is_none());
        }
        assert!(!client.shared.unresolved.load(Ordering::Acquire));
    }
}

#[test]
fn only_transient_finish_errors_get_one_retry() {
    let transient = || syte_store::Error::Io {
        path: PathBuf::new(),
        source: io::ErrorKind::Interrupted.into(),
    };
    let mut attempts = 0;
    retry_finish(|| {
        attempts += 1;
        if attempts == 1 {
            return Err(transient());
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts, 2);
    attempts = 0;
    let result = retry_finish(|| {
        attempts += 1;
        Err(transient())
    });
    assert!(result.is_err());
    assert_eq!(attempts, 2);
    attempts = 0;
    let result = retry_finish(|| {
        attempts += 1;
        Err(syte_store::Error::Malformed("action_audit.manual"))
    });
    assert!(result.is_err());
    assert_eq!(attempts, 1);
}
