use syte_common::PathText;
use syte_store::ExecIntent;

use super::*;

fn intent() -> ExecIntent {
    ExecIntent {
        at: wall(2),
        process: ProcessKey::new(4242, 1),
        file_id: FileId::new(3, 4),
        path: PathText::from("/opt/tool/run"),
        digest: Sha256::from_bytes([1; 32]),
        list: NameText::from("local-test"),
    }
}

#[test]
fn only_a_confirmed_claim_finishes_as_done_and_never_uses_the_manual_slot() {
    let tmp = TempDir::new("preexec-claim");
    let (mut worker, _) = worker(&tmp);
    worker.refresh_allowlist(wall(1));
    let deadline = Instant::now() + WAIT;
    let manual = FinishSlot::claim(&worker.shared, 7).unwrap();
    for claimed in [false, true] {
        for denied in [false, true] {
            let permit = worker.begin_preexec(&intent(), deadline).unwrap();
            assert!(worker.begin_preexec(&intent(), deadline).is_none());
            let rows = worker.store.list_action_audit(None, 1).unwrap();
            assert_eq!(rows[0].outcome, "pending");
            assert!(worker.store.manual_receipt(rows[0].seq).unwrap().is_none());
            if claimed {
                assert!(permit.claim());
                assert!(!permit.claim());
            }
            permit.finish(denied);
            assert_eq!(worker.sweep_preexec(Instant::now()), None);
            let rows = worker.store.list_action_audit(None, 1).unwrap();
            let expected = if claimed && denied { "done" } else { "failed" };
            assert_eq!(rows[0].outcome, expected);
        }
    }
    assert_eq!(worker.shared.finish.load(Ordering::Acquire), FINISH_BUSY);
    drop(manual);
}

#[test]
fn back_to_back_client_intents_persist_the_previous_result_before_admission() {
    let tmp = TempDir::new("preexec-consecutive");
    let (_, client, receiver, _) = detached();
    let (mut worker, _) = worker_with(&tmp, Arc::clone(&client.shared));
    worker.refresh_allowlist(wall(1));
    let analysis = thread::spawn(move || {
        for denied in [true, false] {
            let permit = client.preexec(intent(), Instant::now() + WAIT).unwrap();
            assert!(permit.claim());
            permit.finish(denied);
        }
        client.preexec(intent(), Instant::now() + WAIT).unwrap()
    });
    // Dispatch directly so no idle sweep can hide a stale slot.
    for _ in 0..3 {
        worker.run(receiver.recv_timeout(WAIT).unwrap());
    }
    let _last = test_support::join_within(analysis, "consecutive pre-exec intents");
    let rows = worker.store.list_action_audit(None, 3).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].outcome, "pending");
    assert_eq!(rows[1].outcome, "failed");
    assert_eq!(rows[2].outcome, "done");
}

#[test]
fn any_live_entry_or_incomplete_snapshot_blocks_and_changes_revoke_an_offer() {
    let tmp = TempDir::new("preexec-entries");
    let (mut worker, _) = worker(&tmp);
    let deadline = Instant::now() + WAIT;
    worker.clock = || (mono(2), wall(2));
    assert!(worker.begin_preexec(&intent(), deadline).is_none());
    worker.refresh_allowlist(wall(1));
    let permit = worker.begin_preexec(&intent(), deadline).unwrap();
    let add = ClientRequest::AllowlistAdd {
        scope: "rule".into(),
        value: b"UNRELATED".to_vec(),
        rule: None,
        expires: Some(wall(3)),
        reason: "test".into(),
        by: operator(),
        at: wall(2),
    };
    assert!(matches!(
        ask(&mut worker, add),
        ClientAnswer::AllowlistAdd(Ok(Ok(_)))
    ));
    assert!(!permit.claim());
    assert_eq!(worker.sweep_preexec(Instant::now()), None);
    assert!(worker.preexec.is_none());
    assert!(worker.begin_preexec(&intent(), deadline).is_none());
    worker.clock = || (mono(3), wall(3));
    let current = worker.begin_preexec(&intent(), deadline).unwrap();
    allow(&mut worker.store, "user", b"0", None);
    worker.refresh_allowlist(wall(3));
    assert!(!current.claim());
    assert_eq!(worker.sweep_preexec(Instant::now()), None);
    assert!(worker.begin_preexec(&intent(), deadline).is_none());
}

#[test]
fn stale_or_lost_offers_cancel_but_a_lost_claim_never_infers_a_result() {
    let tmp = TempDir::new("preexec-lost");
    let (mut worker, _) = worker(&tmp);
    worker.refresh_allowlist(wall(1));
    let deadline = Instant::now() + WAIT;
    let mut invalid = intent();
    invalid.list = NameText::from("invalid");
    assert!(worker.begin_preexec(&invalid, deadline).is_none());
    assert!(worker.begin_preexec(&intent(), Instant::now()).is_none());
    drop(worker.begin_preexec(&intent(), deadline).unwrap());
    assert_eq!(worker.sweep_preexec(Instant::now()), None);
    let stale = worker.begin_preexec(&intent(), deadline).unwrap();
    assert_eq!(worker.sweep_preexec(Instant::now()), Some(deadline));
    assert_eq!(worker.sweep_preexec(deadline), None);
    let current = worker.begin_preexec(&intent(), deadline).unwrap();
    assert!(!stale.claim());
    stale.finish(true);
    assert!(current.claim());
    drop(current);
    let until = deadline + FINISH_RETRY;
    assert_eq!(worker.sweep_preexec(deadline), Some(until));
    assert_eq!(worker.sweep_preexec(until), None);
    assert!(worker.begin_preexec(&intent(), deadline).is_none());
    let rows = worker.store.list_action_audit(None, 4).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].outcome, "pending");
    assert_eq!(rows[1].outcome, "failed");
    assert_eq!(rows[2].outcome, "failed");
}

#[test]
fn a_failed_finalization_closes_only_the_preexec_slot() {
    let tmp = TempDir::new("preexec-finish");
    let (mut worker, _) = worker(&tmp);
    worker.refresh_allowlist(wall(1));
    let deadline = Instant::now() + WAIT;
    let permit = worker.begin_preexec(&intent(), deadline).unwrap();
    assert!(permit.claim());
    permit.finish(true);
    let empty = Store::open(&tmp.path().join("empty")).unwrap();
    let original = std::mem::replace(&mut worker.store, empty);
    assert_eq!(worker.sweep_preexec(Instant::now()), None);
    worker.store = original;
    assert_eq!(worker.sweep_preexec(Instant::now()), None);
    assert!(worker.begin_preexec(&intent(), deadline).is_none());
    assert!(FinishSlot::claim(&worker.shared, 7).is_some());
    let rows = worker.store.list_action_audit(None, 2).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "pending");
}

#[test]
fn client_respects_read_capacity_and_shutdown_cancels_a_live_offer() {
    let fx = Fixture::new("preexec-shutdown");
    let client = fx.client();
    let deadline = Instant::now() + WAIT;
    let reads: Vec<_> = (0..READS_MAX)
        .map(|_| client.request(list_all()).unwrap())
        .collect();
    assert!(client.preexec(intent(), deadline).is_none());
    for read in reads {
        assert!(matches!(answer(&read), ClientAnswer::List(Ok(_))));
    }
    let permit = client.preexec(intent(), deadline).unwrap();
    let (_tmp, state) = fx.shutdown();
    assert!(!permit.claim());
    assert!(client.preexec(intent(), deadline).is_none());
    assert_eq!(client.shared.reads_held.load(Ordering::Acquire), 0);
    assert_eq!(client.shared.reads_queued.load(Ordering::Acquire), 0);
    let rows = Store::open(&state)
        .unwrap()
        .list_action_audit(None, 2)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "failed");
}
