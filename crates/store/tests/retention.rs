//! Retention and the size cap (P5.3.3): what `prune` removes and keeps,
//! and a populated database whose open, start-up calls, pages and pruning
//! stay bounded.
#![cfg(test)]

mod support;

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use support::TempDir;
use syte_common::{
    ActionOutcome, Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload,
    Evidence, FileEvent, FileId, Guard, HostId, List, ManualAction, ManualProcess, ManualTarget,
    MessageText, MonoTime, NameText, PathText, ProcessKey, ProcessRef, Severity, Sha256, TitleText,
    User, UserId, WallTime,
};
use syte_store::{
    ACK_HEADROOM_BYTES, AlertChangeQuery, AlertQuery, AuditedAction, ConditionalAck, Error,
    IncidentClose, IncidentRecord, ManualLog, NewAllowlistEntry, PRUNE_BATCH_MAX, Pruned,
    Retention, Store,
};

const BOOT: BootId = BootId::from_bytes([6; 16]);
const SEC: u64 = 1_000_000_000;
const DAY: Duration = Duration::from_secs(86_400);

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn wall(secs: u64) -> WallTime {
    WallTime::from_unix_nanos(1_765_584_000 * SEC + secs * SEC)
}

fn days(n: u64) -> u64 {
    n * 86_400
}

fn event(id: u64, payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([9; 16]),
        ts_mono_ns: MonoTime::from_nanos(id),
        ts_wall: wall(0),
        proc: Some(ProcessRef::new(ProcessKey::new(4242, id))),
        payload,
    }
}

fn file_event(id: u64) -> Event {
    event(
        id,
        EventPayload::FileWriteClose(FileEvent {
            path: PathText::from_bytes(b"/etc/passwd"),
            id: None,
            meta: None,
        }),
    )
}

fn alert(id: u64, cites: &[u64]) -> Event {
    event(
        id,
        EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("LNX-TEST-0001"),
            title: TitleText::from("Test alert"),
            category: Category::Behavior,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence {
                events: List::from_items(cites.iter().map(|&id| key(id))),
                ..Evidence::default()
            },
        }),
    )
}

fn operator() -> User {
    User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from("admin")),
    }
}

/// Alerts acknowledged more than `age` days ago go, so do audit records
/// older than `audit` days; no cap.
fn retention(age: u64, audit: u64) -> Retention {
    Retention {
        max_age: DAY * u32::try_from(age).unwrap(),
        audit_max_age: DAY * u32::try_from(audit).unwrap(),
        max_bytes: u64::MAX,
    }
}

fn incident(id: u64, closed: Option<u64>) -> IncidentRecord {
    IncidentRecord {
        id: key(id),
        severity: Severity::Medium,
        first_seen: wall(0),
        last_seen: wall(0),
        root: Some(ProcessKey::new(4242, id)),
        session: None,
        closed: closed.map(|secs| IncidentClose {
            at: wall(secs),
            reason: "idle".to_owned(),
        }),
    }
}

struct Fixture {
    _tmp: TempDir,
    dir: PathBuf,
    store: Store,
}

fn fixture() -> Fixture {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let store = Store::open(&dir).unwrap();
    Fixture {
        _tmp: tmp,
        dir,
        store,
    }
}

fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn count(dir: &Path, table: &str) -> i64 {
    // Test-only: the table name is a literal from the test itself.
    raw(dir)
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn pragma(dir: &Path, name: &str) -> i64 {
    raw(dir)
        .pragma_query_value(None, name, |row| row.get(0))
        .unwrap()
}

fn ack(f: &mut Fixture, id: u64, secs: u64) {
    assert!(
        f.store
            .acknowledge_alert(key(id), &operator(), wall(secs))
            .unwrap()
    );
}

fn stored(f: &Fixture, id: u64) -> bool {
    f.store.get_alert(key(id)).unwrap().is_some()
}

#[test]
fn a_new_store_gives_free_pages_back_incrementally() {
    let f = fixture();
    assert_eq!(pragma(&f.dir, "auto_vacuum"), 2, "incremental");
}

#[test]
fn acknowledged_alerts_age_out_with_their_events_and_closed_incidents() {
    let mut f = fixture();
    // Alerts 1 and 2 share event 101; 1 and 2 form a closed incident, 3
    // an open one; 4 has none (a health alert); 5 is never acknowledged.
    f.store
        .store_alert(&alert(1, &[101]), &[file_event(101)])
        .unwrap();
    f.store
        .store_alert(&alert(2, &[101, 102]), &[file_event(101), file_event(102)])
        .unwrap();
    f.store
        .store_alert(&alert(3, &[103]), &[file_event(103)])
        .unwrap();
    f.store.store_alert(&alert(4, &[]), &[]).unwrap();
    f.store.store_alert(&alert(5, &[]), &[]).unwrap();
    for id in [1, 2] {
        f.store
            .record_incident(&incident(1, Some(10)), Some(key(id)))
            .unwrap();
    }
    f.store
        .record_incident(&incident(3, None), Some(key(3)))
        .unwrap();
    ack(&mut f, 1, 0);
    ack(&mut f, 3, 0);
    ack(&mut f, 4, days(5));
    ack(&mut f, 2, days(2));
    let thirty = retention(30, 30);

    // Before the age nothing goes.
    let none = f.store.prune(&thirty, wall(days(30)), 64).unwrap();
    assert_eq!((none.expired, none.audit, none.more), (0, 0, false));

    // Alert 1 goes; 3 stays for its open incident; the walk stops at 4,
    // acknowledged too recently, so 2 waits although old enough.
    let done = f.store.prune(&thirty, wall(days(31)), 64).unwrap();
    assert_eq!(
        (
            done.expired,
            done.events,
            done.incidents,
            done.audit,
            done.capped
        ),
        (1, 0, 0, 1, 0),
        "event 101 is still cited by 2, the incident still holds 2"
    );
    assert!(!done.more);
    assert!(!stored(&f, 1) && stored(&f, 2) && stored(&f, 3));
    let first = f.store.get_incident(key(1)).unwrap().unwrap();
    assert_eq!(first.alerts, [key(2)]);
    assert_eq!(count(&f.dir, "events"), 3);

    // Later 4 and 2 go: the closed incident has no alert left and goes,
    // and so do events 101 and 102. 3 still waits for its incident.
    let done = f.store.prune(&thirty, wall(days(40)), 64).unwrap();
    assert_eq!(
        (done.expired, done.events, done.incidents, done.audit),
        (2, 2, 1, 2)
    );
    assert_eq!(f.store.get_incident(key(1)).unwrap(), None);
    assert!(stored(&f, 3) && !stored(&f, 4));

    // Once its incident closes, 3 goes with its incident and event.
    f.store
        .record_incident(&incident(3, Some(days(40))), None)
        .unwrap();
    let done = f.store.prune(&thirty, wall(days(40)), 64).unwrap();
    assert_eq!(
        (done.expired, done.events, done.incidents, done.audit),
        (1, 1, 1, 1)
    );

    // The unacknowledged alert never ages out.
    let far = f.store.prune(&thirty, wall(days(10_000)), 64).unwrap();
    assert_eq!(far.expired, 0);
    assert!(stored(&f, 5));
    for table in [
        "events",
        "alert_events",
        "incidents",
        "incident_alerts",
        "action_audit",
    ] {
        assert_eq!(count(&f.dir, table), 0, "{table}");
    }
    assert_eq!(count(&f.dir, "alerts"), 1);
}

fn quarantine() -> ManualLog {
    ManualLog {
        alert: key(1),
        action: ManualAction::Quarantine,
        by: operator(),
        at: wall(1),
        target: Some(ManualTarget::File {
            path: PathText::from("/opt/private"),
            id: FileId::new(1, 9),
            sha256: Sha256::from_bytes([3; 32]),
            mode: 0o100_600,
        }),
        receipt: None,
        dry_run: false,
        outcome: None,
    }
}

#[test]
fn restart_and_pruning_keep_exact_receipts_until_one_successful_recovery() {
    for pending in [true, false] {
        let mut f = fixture();
        let log = quarantine();
        f.store
            .store_alert(&alert(1, &[101]), &[file_event(101)])
            .unwrap();
        let id = f.store.record_manual(&log).unwrap();
        if !pending {
            f.store.finish_manual(id, &ActionOutcome::Done).unwrap();
            f.store.finish_manual(id, &ActionOutcome::Done).unwrap();
        }
        ack(&mut f, 1, 2);
        let history = f.store.alert_history(key(1), 8).unwrap().unwrap();
        assert_eq!(history.records.len(), 1);
        assert!(!history.reopened);
        f.store.store_alert(&alert(2, &[]), &[]).unwrap();
        let mut limits = retention(0, 0);
        limits.max_bytes = 0;
        let pruned = f.store.prune(&limits, wall(3), 8).unwrap();
        assert_eq!((pruned.expired, pruned.capped, pruned.audit), (1, 1, 1));
        assert!(!stored(&f, 1) && !stored(&f, 2));
        drop(f.store);
        f.store = Store::open(&f.dir).unwrap();
        let receipt = f.store.manual_receipt(id).unwrap().unwrap();
        assert_eq!((receipt.seq, receipt.alert), (id, key(1)));
        assert_eq!(receipt.action, log.action);
        assert_eq!(Some(receipt.target), log.target);
        let undo = ManualLog {
            action: ManualAction::Restore,
            receipt: Some(id),
            ..log
        };
        let preview = ManualLog {
            dry_run: true,
            outcome: Some(ActionOutcome::Simulated),
            ..undo.clone()
        };
        let preview_id = f.store.record_manual(&preview).unwrap();
        assert!(f.store.manual_receipt(preview_id).unwrap().is_none());
        assert!(
            f.store
                .finish_manual(preview_id, &ActionOutcome::Done)
                .is_err()
        );
        let attempt = f.store.record_manual(&undo).unwrap();
        drop(f.store);
        f.store = Store::open(&f.dir).unwrap();
        assert!(f.store.manual_receipt(id).unwrap().is_none());
        assert!(f.store.record_manual(&undo).is_err());
        let failure = ActionOutcome::Failed {
            reason: MessageText::from("private failure"),
        };
        f.store.finish_manual(attempt, &failure).unwrap();
        assert!(
            f.store
                .finish_manual(attempt, &ActionOutcome::Done)
                .is_err()
        );
        assert!(f.store.manual_receipt(id).unwrap().is_some());
        let retry = f.store.record_manual(&undo).unwrap();
        f.store.finish_manual(retry, &ActionOutcome::Done).unwrap();
        f.store.finish_manual(retry, &ActionOutcome::Done).unwrap();
        assert!(f.store.manual_receipt(id).unwrap().is_none());
        assert!(f.store.record_manual(&undo).is_err());
        let rows = f.store.list_action_audit(None, 8).unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows[0].action,
            AuditedAction::Manual {
                action: undo.action,
                alert: key(1)
            }
        );
        assert_eq!(rows[0].outcome, "done");
        assert_eq!(rows[1].outcome, "failed");
        assert_eq!(rows[2].outcome, "simulated");
        assert_eq!(rows[3].outcome, if pending { "pending" } else { "done" });
        assert!(!format!("{rows:?}").contains("private"));
        assert!(!format!("{rows:?}").contains("admin"));
        let pruned = f.store.prune(&limits, wall(4), 8).unwrap();
        assert_eq!((pruned.expired, pruned.audit), (0, 4));
        assert!(f.store.manual_receipt(id).unwrap().is_none());
    }
}

#[test]
fn manual_receipts_require_a_real_reversible_intent_and_matching_recovery() {
    let mut f = fixture();
    let log = quarantine();
    assert!(f.store.record_manual(&log).is_err());
    for n in [1, 2] {
        f.store.store_alert(&alert(n, &[]), &[]).unwrap();
    }
    let member = ManualProcess {
        key: ProcessKey::new(42, 99),
        exe_id: FileId::new(2, 3),
    };
    let mut process = ManualLog {
        action: ManualAction::SuspendTree,
        ..log.clone()
    };
    for n in [0, 2, 33] {
        process.target = Some(ManualTarget::Processes {
            boot: BOOT,
            members: List::from_items(std::iter::repeat_n(member, n)),
        });
        assert!(f.store.record_manual(&process).is_err());
    }
    process.target = Some(ManualTarget::Processes {
        boot: BOOT,
        members: List::from_items([member]),
    });
    let seq = f.store.record_manual(&process).unwrap();
    let refused = ActionOutcome::Refused {
        guard: Guard::CriticalProcess,
    };
    f.store.finish_manual(seq, &refused).unwrap();
    assert!(f.store.manual_receipt(seq).unwrap().is_none());
    process.action = ManualAction::Kill;
    let seq = f.store.record_manual(&process).unwrap();
    f.store.finish_manual(seq, &ActionOutcome::Done).unwrap();
    assert!(f.store.manual_receipt(seq).unwrap().is_none());
    let id = f.store.record_manual(&log).unwrap();
    assert!(
        f.store
            .finish_manual(id, &ActionOutcome::Simulated)
            .is_err()
    );
    let mut undo = ManualLog {
        action: ManualAction::Restore,
        receipt: Some(id),
        ..log.clone()
    };
    for bad in [
        ManualLog {
            target: None,
            ..log.clone()
        },
        ManualLog {
            dry_run: true,
            ..log.clone()
        },
        ManualLog {
            outcome: Some(ActionOutcome::Done),
            ..log.clone()
        },
        ManualLog {
            action: ManualAction::BlockIp,
            ..log.clone()
        },
        ManualLog {
            receipt: Some(id),
            ..log
        },
        ManualLog {
            receipt: None,
            ..undo.clone()
        },
        ManualLog {
            receipt: Some(seq),
            ..undo.clone()
        },
        ManualLog {
            alert: key(2),
            ..undo.clone()
        },
    ] {
        assert!(f.store.record_manual(&bad).is_err());
    }
    if let Some(ManualTarget::File { mode, .. }) = &mut undo.target {
        *mode = 0o100_777;
    }
    assert!(f.store.record_manual(&undo).is_err());
    assert_eq!(count(&f.dir, "action_audit"), 3);
    assert!(f.store.manual_receipt(id).unwrap().is_some());
}

#[test]
fn manual_operator_must_be_root_on_write_and_read() {
    let mut f = fixture();
    f.store.store_alert(&alert(1, &[]), &[]).unwrap();
    let mut log = quarantine();
    for id in [None, Some(UserId::from_uid(1000))] {
        log.by.id = id;
        assert!(f.store.record_manual(&log).is_err());
    }
    assert_eq!(count(&f.dir, "action_audit"), 0);
    let seq = f.store.record_manual(&quarantine()).unwrap();
    raw(&f.dir)
        .execute(
            "UPDATE action_audit SET actor_user = ?1",
            [serde_json::to_string(&log.by).unwrap()],
        )
        .unwrap();
    assert!(f.store.manual_receipt(seq).is_err());
    assert!(f.store.finish_manual(seq, &ActionOutcome::Done).is_err());
    assert!(f.store.list_action_audit(None, 1).is_err());
}

#[test]
fn a_pending_suspension_stays_auditable_but_cannot_authorize_resume() {
    for action in [ManualAction::Suspend, ManualAction::SuspendTree] {
        let mut f = fixture();
        f.store.store_alert(&alert(1, &[]), &[]).unwrap();
        let log = ManualLog {
            action,
            target: Some(ManualTarget::Processes {
                boot: BOOT,
                members: List::from_items([ManualProcess {
                    key: ProcessKey::new(42, 99),
                    exe_id: FileId::new(2, 3),
                }]),
            }),
            ..quarantine()
        };
        let seq = f.store.record_manual(&log).unwrap();
        let resume = ManualLog {
            action: ManualAction::Resume,
            receipt: Some(seq),
            ..log
        };
        ack(&mut f, 1, 2);
        f.store.prune(&retention(0, 0), wall(days(2)), 8).unwrap();
        assert_eq!(
            f.store.list_action_audit(None, 1).unwrap()[0].outcome,
            "pending"
        );
        assert!(f.store.manual_receipt(seq).unwrap().is_none());
        assert!(f.store.record_manual(&resume).is_err());
        let preview = ManualLog {
            dry_run: true,
            outcome: Some(ActionOutcome::Simulated),
            ..resume.clone()
        };
        assert!(f.store.record_manual(&preview).is_err());
        f.store.finish_manual(seq, &ActionOutcome::Done).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_some());
        f.store.record_manual(&preview).unwrap();
        let undo = f.store.record_manual(&resume).unwrap();
        f.store.finish_manual(undo, &ActionOutcome::Done).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_none());
    }
}

fn block() -> ManualLog {
    ManualLog {
        action: ManualAction::BlockIp,
        target: Some(ManualTarget::Address {
            ip: "192.0.2.1".parse().unwrap(),
        }),
        ..quarantine()
    }
}

fn unknown_commit() -> ActionOutcome {
    ActionOutcome::Failed {
        reason: MessageText::from("nft transaction unsuccessful or result unknown"),
    }
}

#[test]
fn only_the_exact_uncertain_nft_result_on_a_real_block_allows_recovery() {
    let mut f = fixture();
    f.store.store_alert(&alert(1, &[]), &[]).unwrap();
    let early = ManualLog {
        outcome: Some(unknown_commit()),
        ..block()
    };
    assert!(f.store.record_manual(&early).is_err());
    let seq = f.store.record_manual(&quarantine()).unwrap();
    f.store.finish_manual(seq, &unknown_commit()).unwrap();
    assert!(f.store.manual_receipt(seq).unwrap().is_none());
    let seq = f.store.record_manual(&block()).unwrap();
    let other = ActionOutcome::Failed {
        reason: MessageText::from("nft transaction unsuccessful or result unknown."),
    };
    f.store.finish_manual(seq, &other).unwrap();
    assert!(f.store.manual_receipt(seq).unwrap().is_none());
    let mut undo = ManualLog {
        action: ManualAction::Unblock,
        receipt: Some(seq),
        ..block()
    };
    assert!(f.store.record_manual(&undo).is_err());
    let id = f.store.record_manual(&block()).unwrap();
    f.store.finish_manual(id, &unknown_commit()).unwrap();
    undo.receipt = Some(id);
    ack(&mut f, 1, 2);
    f.store.prune(&retention(0, 0), wall(600), 8).unwrap();
    assert!(f.store.manual_receipt(id).unwrap().is_some());
    let claim = f.store.record_manual(&undo).unwrap();
    f.store.prune(&retention(0, 0), wall(days(2)), 8).unwrap();
    assert_eq!(count(&f.dir, "action_audit"), 2);
    assert!(f.store.manual_receipt(id).unwrap().is_none());
    f.store.finish_manual(claim, &ActionOutcome::Done).unwrap();
    assert!(f.store.manual_receipt(id).unwrap().is_none());
    assert!(f.store.record_manual(&undo).is_err());
    assert_eq!(
        f.store.list_action_audit(None, 2).unwrap()[1].outcome,
        "failed"
    );
    f.store.prune(&retention(0, 0), wall(days(3)), 8).unwrap();
    assert_eq!(count(&f.dir, "action_audit"), 0);
}

#[test]
fn expired_unclaimed_blocks_still_observe_the_normal_audit_retention() {
    for outcome in [None, Some(ActionOutcome::Done), Some(unknown_commit())] {
        let mut f = fixture();
        f.store.store_alert(&alert(1, &[]), &[]).unwrap();
        let seq = f.store.record_manual(&block()).unwrap();
        if let Some(result) = outcome {
            f.store.finish_manual(seq, &result).unwrap();
        }
        ack(&mut f, 1, 2);
        f.store.prune(&retention(0, 0), wall(1_201), 8).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_some());
        f.store.prune(&retention(0, 1), wall(1_202), 8).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_some());
        f.store.prune(&retention(0, 0), wall(1_202), 8).unwrap();
        // Advancing the wall clock alone cannot establish expiry, even
        // after a restart. Confirmed recovery can still retire the block.
        assert!(f.store.manual_receipt(seq).unwrap().is_some());
        drop(f.store);
        f.store = Store::open(&f.dir).unwrap();
        f.store.prune(&retention(0, 0), wall(days(30)), 8).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_some());
        let undo = ManualLog {
            action: ManualAction::Unblock,
            receipt: Some(seq),
            ..block()
        };
        let claim = f.store.record_manual(&undo).unwrap();
        f.store.finish_manual(claim, &ActionOutcome::Done).unwrap();
        f.store.prune(&retention(0, 0), wall(days(31)), 8).unwrap();
        assert!(f.store.manual_receipt(seq).unwrap().is_none());
        assert_eq!(count(&f.dir, "action_audit"), 0);
    }
}

#[test]
fn early_refusals_and_failures_are_audited_without_a_target_or_live_alert() {
    let mut f = fixture();
    for dry_run in [true, false] {
        for outcome in [
            ActionOutcome::Refused {
                guard: Guard::Allowlist,
            },
            ActionOutcome::Failed {
                reason: MessageText::from("private reason"),
            },
        ] {
            let log = ManualLog {
                target: None,
                dry_run,
                outcome: Some(outcome.clone()),
                ..quarantine()
            };
            let seq = f.store.record_manual(&log).unwrap();
            let row = f.store.list_action_audit(None, 1).unwrap()[0];
            assert_eq!(row.seq, seq);
            assert_eq!(row.actor_kind, "operator");
            assert_eq!((row.dry_run, row.outcome), (dry_run, outcome.as_str()));
            assert!(!format!("{row:?}").contains("private"));
            assert!(f.store.manual_receipt(seq).unwrap().is_none());
            assert!(f.store.finish_manual(seq, &ActionOutcome::Done).is_err());
        }
    }
}

#[test]
fn hostile_manual_data_neither_issues_receipts_nor_leaks_into_history() {
    let mut f = fixture();
    f.store.store_alert(&alert(1, &[]), &[]).unwrap();
    let conn = raw(&f.dir);
    for sql in [
        "UPDATE action_audit SET target = hex(zeroblob(16385))",
        "UPDATE action_audit SET target = NULL",
        "UPDATE action_audit SET target = json_object('address',json_object('ip','192.0.2.1'))",
        "UPDATE action_audit SET detail = '[1,null,null]'",
        "UPDATE action_audit SET actor_user = '{}'",
        "UPDATE action_audit SET actor_rule = X'01'",
        "UPDATE action_audit SET outcome = 'done'",
        "UPDATE action_audit SET dry_run = 1",
        "UPDATE action_audit SET actor_kind = 'rule'",
    ] {
        let id = f.store.record_manual(&quarantine()).unwrap();
        conn.execute(sql, []).unwrap();
        let err = f.store.manual_receipt(id).unwrap_err();
        assert!(!format!("{err:?}").contains("private"));
        assert!(f.store.finish_manual(id, &ActionOutcome::Done).is_err());
    }
    assert!(f.store.list_action_audit(None, 1).is_err());
}

#[test]
fn the_audit_keeps_the_records_of_stored_alerts() {
    let mut f = fixture();
    let entry = NewAllowlistEntry {
        scope: "path",
        value: b"/opt/tool",
        rule: None,
        expires: None,
        reason: "build tool",
    };
    let id = f
        .store
        .add_allowlist_entry(&entry, &operator(), wall(0))
        .unwrap();
    f.store.store_alert(&alert(1, &[]), &[]).unwrap();
    ack(&mut f, 1, 1);
    // A repeat reopens it: its reopened state is read from the audit.
    f.store
        .update_alert(key(1), NonZeroU32::new(2).unwrap(), wall(2))
        .unwrap()
        .unwrap();
    f.store
        .remove_allowlist_entry(id, &operator(), wall(3))
        .unwrap()
        .unwrap();
    assert_eq!(count(&f.dir, "action_audit"), 4);

    // The audit age, not the alert age, applies to the audit.
    let done = f
        .store
        .prune(&retention(1, 30), wall(days(10)), 64)
        .unwrap();
    assert_eq!((done.audit, done.expired), (0, 0));
    let done = f.store.prune(&retention(1, 7), wall(days(10)), 64).unwrap();
    assert_eq!(done.audit, 2, "the two allowlist records");
    let history = f.store.alert_history(key(1), 16).unwrap().unwrap();
    assert!(history.reopened);
    let actions: Vec<String> = history.records.into_iter().map(|r| r.action).collect();
    assert_eq!(actions, ["alert.acknowledge", "alert.reopen"]);
}

#[test]
fn a_batch_bounds_one_call() {
    let mut f = fixture();
    for id in 1..=5 {
        f.store.store_alert(&alert(id, &[]), &[]).unwrap();
        ack(&mut f, id, id);
    }
    let now = wall(days(2));
    let calls: Vec<(usize, usize, bool)> = (0..3)
        .map(|_| {
            let done = f.store.prune(&retention(1, 1), now, 2).unwrap();
            (done.expired, done.audit, done.more)
        })
        .collect();
    assert_eq!(calls, [(2, 2, true), (2, 2, true), (1, 1, false)]);
    assert_eq!(count(&f.dir, "alerts"), 0);
    // A batch of 0 is raised to 1.
    f.store.store_alert(&alert(6, &[]), &[]).unwrap();
    ack(&mut f, 6, 6);
    let done = f.store.prune(&retention(1, 1), now, 0).unwrap();
    assert_eq!(done.expired, 1);
}

/// Adds alerts 1 to `n` to an empty store in one transaction instead of
/// one commit per alert through the API. Alert `i` (seq and change
/// position `i`, first seen `wall(i)`) cites event `i` and belongs to the
/// closed incident `(i + 9) / 10`; every even one was acknowledged at
/// `wall(i)`, with its audit record. Every row copies one alert's JSON.
fn populate(dir: &Path, n: u64) {
    let alert_json = serde_json::to_string(&alert(1, &[1])).unwrap();
    let event_json = serde_json::to_string(&file_event(1)).unwrap();
    let by = serde_json::to_string(&operator()).unwrap();
    let boot = &BOOT.as_bytes()[..];
    // Column forms: a u64 `v` below 2^63 is stored as `v + i64::MIN`.
    let zero = i64::MIN;
    let start = zero + i64::try_from(wall(0).as_unix_nanos()).unwrap();
    let sec = i64::try_from(SEC).unwrap();
    let n = i64::try_from(n).unwrap();
    let incidents = (n + 9) / 10;
    let mut conn = raw(dir);
    let tx = conn.transaction().unwrap();
    let numbers = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) ";
    let run = |sql: &str, values: &[&dyn rusqlite::ToSql]| {
        tx.execute(&format!("{numbers}{sql}"), values).unwrap();
    };
    run(
        "INSERT INTO alerts (seq, boot_id, event_id, rule_id, title, category, severity, \
         confidence, count, pid, proc_start_ns, first_seen_ns, last_seen_ns, acked_at_ns, \
         acked_by, event, changed_seq) SELECT i, ?2, ?3 + i, CAST('LNX-TEST-0001' AS BLOB), \
         CAST('Test alert' AS BLOB), 'behavior', 2, 1, 1, 4242, ?3 + i, ?4 + i * ?5, \
         ?4 + i * ?5, CASE WHEN i % 2 = 0 THEN ?4 + i * ?5 END, \
         CASE WHEN i % 2 = 0 THEN ?6 END, ?7, i FROM n",
        params![n, boot, zero, start, sec, by, alert_json],
    );
    run(
        "INSERT INTO events (boot_id, event_id, kind, ts_mono_ns, ts_wall_ns, pid, \
         proc_start_ns, event) SELECT ?2, ?3 + i, 'file.write_close', ?3 + i, ?4 + i * ?5, \
         4242, ?3 + i, ?6 FROM n",
        params![n, boot, zero, start, sec, event_json],
    );
    run(
        "INSERT INTO alert_events (alert_seq, boot_id, event_id, position) \
         SELECT i, ?2, ?3 + i, 0 FROM n",
        params![n, boot, zero],
    );
    run(
        "INSERT INTO incidents (seq, boot_id, event_id, severity, first_seen_ns, \
         last_seen_ns, closed_ns, close_reason, changed_seq) SELECT i, ?2, ?3 + i * 10 - 9, \
         2, ?4 + (i * 10 - 9) * ?5, ?4 + i * 10 * ?5, ?4 + i * 10 * ?5, 'idle', ?6 + i FROM n",
        params![incidents, boot, zero, start, sec, n],
    );
    run(
        "INSERT INTO incident_alerts (alert_seq, incident_seq) SELECT i, (i + 9) / 10 FROM n",
        params![n],
    );
    run(
        "INSERT INTO action_audit (at_ns, action, alert_boot_id, alert_event_id, actor_kind, \
         actor_user, outcome, dry_run) SELECT ?4 + i * ?5, 'alert.acknowledge', ?2, ?3 + i, \
         'operator', ?6, 'ok', 0 FROM n WHERE i % 2 = 0",
        params![n, boot, zero, start, sec, by],
    );
    tx.execute(
        "UPDATE alert_change_counter SET last_seq = ?1",
        [n + incidents],
    )
    .unwrap();
    tx.commit().unwrap();
}

/// Opens a store populated with `n` alerts.
fn populated(n: u64) -> Fixture {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    populate(&dir, n);
    let store = Store::open(&dir).unwrap();
    Fixture {
        _tmp: tmp,
        dir,
        store,
    }
}

fn page_bytes(dir: &Path) -> u64 {
    let pages = pragma(dir, "page_count") - pragma(dir, "freelist_count");
    u64::try_from(pages * pragma(dir, "page_size")).unwrap()
}

/// Real overflow pages, using bounded, non-UTF-8 file evidence.
fn large_alert(id: u64, first: u64, n: usize) -> (Event, Vec<Event>) {
    let ids: Vec<_> = (first..).take(n).collect();
    let files = ids
        .iter()
        .map(|&id| {
            event(
                id,
                EventPayload::FileWriteClose(FileEvent {
                    path: PathText::from_bytes(&[0xff; PathText::MAX_BYTES]),
                    id: None,
                    meta: None,
                }),
            )
        })
        .collect();
    (alert(id, &ids), files)
}

/// With no eligible rows left, only free pages can justify another batch.
/// Each call must give back at least one, so the initial count bounds the walk.
fn finish_vacuum(f: &mut Fixture, limits: &Retention, now: WallTime, mut done: Pruned) {
    let initial = pragma(&f.dir, "freelist_count");
    let mut free = initial;
    assert_eq!(done.more, free > 0);
    for _ in 0..initial {
        if !done.more {
            break;
        }
        done = f.store.prune_acknowledged(limits, now, 1).unwrap();
        assert_eq!((done.expired, done.capped, done.audit), (0, 0, 0));
        assert_eq!((done.incidents, done.events), (0, 0));
        let left = pragma(&f.dir, "freelist_count");
        assert!(left < free, "vacuum stalled at {free} free pages");
        free = left;
        assert_eq!(done.more, free > 0);
    }
    assert_eq!((free, done.more), (0, false));
}

#[test]
fn bounded_insert_checks_the_whole_transaction_and_accepts_the_exact_cap() {
    let (raised, files) = large_alert(1, 101, syte_common::limits::ALERT_EVENTS_MAX);
    let mut reference = fixture();
    reference.store.store_alert(&raised, &files).unwrap();
    let live = page_bytes(&reference.dir);
    let fits = live + ACK_HEADROOM_BYTES;
    let mut f = fixture();
    let empty = page_bytes(&f.dir);
    assert!(empty < live - 1);
    for cap in [live - 1, live, fits - 1] {
        let err = f
            .store
            .store_alert_bounded(&raised, &files, cap)
            .unwrap_err();
        assert!(matches!(err, Error::Capacity), "{err}");
        assert_eq!(page_bytes(&f.dir), empty);
    }
    drop(f.store);
    f.store = Store::open(&f.dir).unwrap();
    assert_eq!(page_bytes(&f.dir), empty);
    assert_eq!(f.store.last_change().unwrap().get(), 0);
    for table in ["alerts", "events", "alert_events", "action_audit"] {
        assert_eq!(count(&f.dir, table), 0, "{table}");
    }

    // Create reusable pages without changing alert data. The allocated
    // database now exceeds the cap even though the live insert fits.
    raw(&f.dir)
        .execute_batch(
            "INSERT INTO scan_history (profile, started_ns, detail) \
             VALUES ('test', 0, hex(zeroblob(262144))); DELETE FROM scan_history;",
        )
        .unwrap();
    let allocated = pragma(&f.dir, "page_count") * pragma(&f.dir, "page_size");
    assert!(u64::try_from(allocated).unwrap() > fits);
    assert_eq!(page_bytes(&f.dir), empty);
    let seq = f.store.store_alert_bounded(&raised, &files, fits).unwrap();
    assert_eq!(seq.get(), 1);
    assert_eq!(page_bytes(&f.dir), live);
    assert_eq!(fits - page_bytes(&f.dir), ACK_HEADROOM_BYTES);
    let detail = f.store.get_alert(key(1)).unwrap().unwrap();
    assert_eq!(detail.alert.event, raised);
    assert_eq!(detail.events, files);
    let err = f.store.store_alert_bounded(&raised, &[], 0).unwrap_err();
    assert!(matches!(err, Error::DuplicateAlert(k) if k == key(1)));
    assert_eq!(f.store.last_change().unwrap().get(), 1);
}

#[test]
fn validation_and_link_failures_are_not_capacity_or_partial_writes() {
    let mut f = fixture();
    let raised = alert(1, &[101]);
    let oversized = vec![file_event(101); syte_common::limits::ALERT_EVENTS_MAX + 1];
    assert!(matches!(
        f.store.store_alert_bounded(&raised, &oversized, 0),
        Err(Error::Encode)
    ));
    assert!(matches!(
        f.store.store_alert_bounded(&raised, &[file_event(102)], 0),
        Err(Error::EventNotCited(k)) if k == key(102)
    ));
    // Duplicate link fails after the alert, event and first link were written.
    assert!(matches!(
        f.store.store_alert_bounded(&raised, &oversized[..2], 0),
        Err(Error::Database(_))
    ));
    assert_eq!(f.store.last_change().unwrap().get(), 0);
    for table in ["alerts", "events", "alert_events"] {
        assert_eq!(count(&f.dir, table), 0, "{table}");
    }
}

#[test]
fn disconnected_cursor_replays_unseen_alert_once_after_size_pruning_and_restart() {
    for restart in [false, true] {
        let mut f = fixture();
        let limits = Retention {
            max_bytes: page_bytes(&f.dir),
            ..retention(30, 30)
        };
        let (old, evidence) = large_alert(1, 101, 16);
        f.store
            .store_alert_bounded(&old, &evidence, u64::MAX)
            .unwrap();
        ack(&mut f, 1, 0);
        f.store
            .record_incident(&incident(1, None), Some(key(1)))
            .unwrap();
        let cursor = f.store.last_change().unwrap();

        // The client disconnects. Both alerts cite event 116.
        let (unseen, files) = large_alert(2, 116, 8);
        f.store
            .store_alert_bounded(&unseen, &files, 1 << 20)
            .unwrap();
        f.store
            .record_incident(&incident(1, Some(2)), Some(key(2)))
            .unwrap();
        let end = f.store.last_change().unwrap();
        let before = page_bytes(&f.dir);
        let done = f.store.prune_acknowledged(&limits, wall(3), 1).unwrap();
        assert_eq!((done.capped, done.events), (1, 15));
        finish_vacuum(&mut f, &limits, wall(3), done);
        assert!(limits.max_bytes < done.bytes && done.bytes < before);
        assert_eq!(done.bytes, page_bytes(&f.dir));
        assert!(!stored(&f, 1));
        assert!(matches!(
            f.store
                .store_alert_bounded(&alert(3, &[]), &[], limits.max_bytes),
            Err(Error::Capacity)
        ));
        if restart {
            drop(f.store);
            f.store = Store::open(&f.dir).unwrap();
        }
        let again = f.store.prune_acknowledged(&limits, wall(4), 1).unwrap();
        assert_eq!((again.expired, again.capped, again.more), (0, 0, false));
        assert_eq!(f.store.last_change().unwrap(), end);
        let linked = f.store.get_incident(key(1)).unwrap().unwrap();
        assert_eq!(linked.alerts, [key(2)]);
        assert_eq!(f.store.get_alert(key(2)).unwrap().unwrap().events, files);
        for acknowledged in [None, Some(false)] {
            let mut query = AlertChangeQuery {
                after: Some(cursor),
                acknowledged,
                limit: 1,
            };
            let page = f.store.list_alert_change_page(&query).unwrap();
            assert_eq!(page.alerts.len(), 1);
            assert_eq!(page.alerts[0].alert.event, unseen);
            assert_eq!(page.next, page.alerts[0].alert.changed);
            assert!(cursor < page.next && page.next < end);
            query.after = Some(page.next);
            let tail = f.store.list_alert_change_page(&query).unwrap();
            assert!(tail.alerts.is_empty());
            assert_eq!(tail.next, end, "the last change was to the incident");
        }
    }
}

#[test]
fn capacity_below_the_cap_recovers_only_after_acknowledgement() {
    for (spare, first, removed) in [(0, 201, 16), (1, 201, 16), (4, 116, 15)] {
        retry_large_insert(spare, first, removed);
    }
}

fn retry_large_insert(spare: u64, first: u64, removed: usize) {
    let mut f = fixture();
    let (old, evidence) = large_alert(1, 101, 16);
    f.store.store_alert(&old, &evidence).unwrap();
    let page = u64::try_from(pragma(&f.dir, "page_size")).unwrap();
    let limits = Retention {
        max_bytes: page_bytes(&f.dir) + ACK_HEADROOM_BYTES + spare * page,
        ..retention(30, 30)
    };
    // Starting at 116 shares the last event with the row being reclaimed.
    let (next, files) = large_alert(2, first, 8);
    assert!(matches!(
        f.store.store_alert_bounded(&next, &files, limits.max_bytes),
        Err(Error::Capacity)
    ));
    let blocked = f.store.prune_acknowledged(&limits, wall(1), 1).unwrap();
    assert!(blocked.bytes < limits.max_bytes);
    assert_eq!(
        blocked.bytes + ACK_HEADROOM_BYTES + spare * page,
        limits.max_bytes
    );
    assert_eq!((blocked.capped, blocked.more), (0, false));
    assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap().events, evidence);
    assert!(!stored(&f, 2));
    ack(&mut f, 1, 2);
    let cursor = f.store.last_change().unwrap();
    assert!(page_bytes(&f.dir) <= limits.max_bytes);
    let idle = f.store.prune_acknowledged(&limits, wall(3), 1).unwrap();
    assert_eq!((idle.capped, idle.events, idle.more), (0, 0, false));
    assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap().events, evidence);
    assert_eq!(f.store.last_change().unwrap(), cursor);
    let seq = f
        .store
        .store_alert_bounded(&next, &files, limits.max_bytes)
        .unwrap();
    assert_eq!(seq.get(), 2);
    assert_eq!(f.store.last_change().unwrap().get(), cursor.get() + 1);
    assert!(page_bytes(&f.dir) + ACK_HEADROOM_BYTES <= limits.max_bytes);
    assert_eq!(f.store.get_alert(key(2)).unwrap().unwrap().events, files);
    assert!(!stored(&f, 1), "only the successful retry can reclaim it");
    let done = f.store.prune_acknowledged(&limits, wall(4), 1).unwrap();
    assert_eq!((done.capped, done.events), (1, removed));
    finish_vacuum(&mut f, &limits, wall(4), done);
    let again = f.store.prune_acknowledged(&limits, wall(5), 1).unwrap();
    assert_eq!((again.capped, again.events, again.more), (0, 0, false));
}

#[test]
fn abandoned_inserts_do_not_reclaim_acknowledged_data_under_budget() {
    // The first insert could never fit. The second could fit if the old
    // row were removed. Neither remains pending once refused.
    for n in [syte_common::limits::ALERT_EVENTS_MAX, 8] {
        abandon_insert(n);
    }
}

fn abandon_insert(n: usize) {
    let mut f = fixture();
    let (old, evidence) = large_alert(1, 101, 8);
    f.store.store_alert(&old, &evidence).unwrap();
    let page = u64::try_from(pragma(&f.dir, "page_size")).unwrap();
    let limits = Retention {
        max_bytes: page_bytes(&f.dir) + ACK_HEADROOM_BYTES + 4 * page,
        ..retention(30, 30)
    };
    let (raised, files) = large_alert(2, 201, n);
    let result = f
        .store
        .store_alert_bounded(&raised, &files, limits.max_bytes);
    assert!(matches!(result, Err(Error::Capacity)));
    let done = f.store.prune_acknowledged(&limits, wall(1), 1).unwrap();
    assert_eq!((done.capped, done.more), (0, false));
    ack(&mut f, 1, 2);
    let kept = f.store.get_alert(key(1)).unwrap().unwrap();
    if n == syte_common::limits::ALERT_EVENTS_MAX {
        // Even reclaiming everything eligible cannot make this write fit.
        let cursor = f.store.last_change().unwrap();
        let retry = f
            .store
            .store_alert_bounded(&raised, &files, limits.max_bytes);
        assert!(matches!(retry, Err(Error::Capacity)));
        assert_eq!(f.store.last_change().unwrap(), cursor);
        assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap(), kept);
        assert_eq!(count(&f.dir, "events"), 8);
    }
    let done = f.store.prune_acknowledged(&limits, wall(3), 1).unwrap();
    assert_eq!((done.capped, done.more), (0, false));
    let seq = f
        .store
        .store_alert_bounded(&alert(3, &[]), &[], limits.max_bytes)
        .unwrap();
    assert_eq!(seq.get(), 2);
    for _ in 0..3 {
        let done = f.store.prune_acknowledged(&limits, wall(4), 1).unwrap();
        assert_eq!((done.capped, done.expired, done.more), (0, 0, false));
        assert!(done.bytes + ACK_HEADROOM_BYTES + page <= limits.max_bytes);
    }
    assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap(), kept);
    assert!(!stored(&f, 2));
    assert!(stored(&f, 3));
}

#[test]
fn admission_rolls_back_if_reclaim_would_exceed_its_row_or_link_limit() {
    // The only large row is ninth, or success would require 40 links.
    let cases: &[(&[usize], usize)] = &[(&[0, 0, 0, 0, 0, 0, 0, 0, 16], 8), (&[20, 20], 32)];
    for &(sizes, incoming) in cases {
        let mut f = fixture();
        for (id, &n) in (1u64..).zip(sizes) {
            let (raised, files) = large_alert(id, 100 * id, n);
            f.store.store_alert(&raised, &files).unwrap();
            ack(&mut f, id, 0);
        }
        let before = page_bytes(&f.dir);
        let cursor = f.store.last_change().unwrap();
        let limits = Retention {
            max_bytes: before + ACK_HEADROOM_BYTES,
            ..retention(30, 30)
        };
        let (next, files) = large_alert(10, 1000, incoming);
        assert!(matches!(
            f.store.store_alert_bounded(&next, &files, limits.max_bytes),
            Err(Error::Capacity)
        ));
        assert_eq!(f.store.last_change().unwrap(), cursor);
        assert_eq!(page_bytes(&f.dir), before);
        assert!(!stored(&f, 10));
        for (id, &n) in (1u64..).zip(sizes) {
            let detail = f.store.get_alert(key(id)).unwrap().unwrap();
            assert!(detail.alert.acknowledged.is_some());
            assert_eq!(detail.events.len(), n);
        }
        let done = f.store.prune_acknowledged(&limits, wall(1), 8).unwrap();
        assert_eq!((done.capped, done.events, done.more), (0, 0, false));
    }
}

#[test]
fn admission_does_not_delete_oversized_existing_evidence() {
    let mut f = fixture();
    f.store
        .store_alert(&alert(1, &[101]), &[file_event(101)])
        .unwrap();
    ack(&mut f, 1, 1);
    // Simulate a large existing event without making the admission path
    // decode it. Trailing JSON whitespace preserves the event.
    raw(&f.dir)
        .execute(
            "UPDATE events SET event = event || printf('%*s', 1048576, '')",
            [],
        )
        .unwrap();
    let cap = page_bytes(&f.dir) + ACK_HEADROOM_BYTES;
    let (raised, files) = large_alert(2, 201, 8);
    let result = f.store.store_alert_bounded(&raised, &files, cap);
    assert!(matches!(result, Err(Error::Capacity)));
    let detail = f.store.get_alert(key(1)).unwrap().unwrap();
    assert_eq!(detail.events, [file_event(101)]);
    assert!(!stored(&f, 2));
    assert_eq!(page_bytes(&f.dir) + ACK_HEADROOM_BYTES, cap);
}

#[test]
fn reclaim_for_reopen_never_removes_the_target_or_shared_evidence() {
    let mut f = fixture();
    let (old, evidence) = large_alert(1, 101, 16);
    let (target, files) = large_alert(2, 116, 8);
    f.store.store_alert(&old, &evidence).unwrap();
    f.store.store_alert(&target, &files).unwrap();
    f.store
        .store_alert(&alert(3, &[115]), &evidence[14..15])
        .unwrap();
    f.store
        .record_incident(&incident(1, Some(1)), Some(key(1)))
        .unwrap();
    ack(&mut f, 2, 2); // The update target was the oldest acknowledgement.
    ack(&mut f, 1, 3);
    let cursor = f.store.last_change().unwrap();
    let previous = f.store.get_alert(key(2)).unwrap().unwrap();
    let open = f.store.get_alert(key(3)).unwrap().unwrap();
    let two = NonZeroU32::new(2).unwrap();
    let page = u64::try_from(pragma(&f.dir, "page_size")).unwrap();
    let limits = Retention {
        max_bytes: page_bytes(&f.dir) + ACK_HEADROOM_BYTES - 4 * page,
        ..retention(30, 30)
    };
    // Impossible even with the eligible row gone: undo its incident and
    // evidence deletion, the reopen, its audit record and the cursor.
    let impossible = ACK_HEADROOM_BYTES + 1;
    let failed = f
        .store
        .update_alert_bounded(key(2), two, wall(4), impossible);
    assert!(matches!(failed, Err(Error::Capacity)));
    assert_eq!(f.store.last_change().unwrap(), cursor);
    assert_eq!(f.store.get_alert(key(2)).unwrap().unwrap(), previous);
    assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap().events, evidence);
    assert!(f.store.get_incident(key(1)).unwrap().is_some());
    assert_eq!(count(&f.dir, "action_audit"), 2);

    let change = f
        .store
        .update_alert_bounded(key(2), two, wall(4), limits.max_bytes)
        .unwrap()
        .unwrap();
    assert!(change.reopened);
    assert_eq!(change.changed.get(), cursor.get() + 1);
    assert!(page_bytes(&f.dir) + ACK_HEADROOM_BYTES <= limits.max_bytes);
    assert!(!stored(&f, 1));
    assert!(f.store.get_incident(key(1)).unwrap().is_none());
    assert_eq!(f.store.get_alert(key(2)).unwrap().unwrap().events, files);
    assert_eq!(f.store.get_alert(key(3)).unwrap().unwrap(), open);
    assert_eq!(count(&f.dir, "action_audit"), 3);
    let replay = f.store.list_alert_changes(Some(cursor), 2).unwrap();
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].event.key(), key(2));
    assert!(replay[0].acknowledged.is_none());
    let done = f.store.prune_acknowledged(&limits, wall(5), 1).unwrap();
    assert_eq!((done.capped, done.events, done.incidents), (1, 14, 1));
    finish_vacuum(&mut f, &limits, wall(5), done);
}

#[test]
fn bounded_reopens_stop_at_saturation_and_replay_only_committed_revisions() {
    let mut f = fixture();
    f.store
        .store_alert(&alert(1, &[101]), &[file_event(101)])
        .unwrap();
    let cap = page_bytes(&f.dir) + ACK_HEADROOM_BYTES;
    let initial = f.store.get_alert(key(1)).unwrap().unwrap();
    let two = NonZeroU32::new(2).unwrap();
    assert!(matches!(
        f.store.update_alert_bounded(key(1), two, wall(1), cap - 1),
        Err(Error::Capacity)
    ));
    assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap(), initial);
    assert_eq!(f.store.last_change().unwrap(), initial.alert.changed);

    // Reopens fit in existing pages at first. Audit growth must eventually
    // hit the boundary even though no new alert is inserted.
    for n in 2..=512u32 {
        let at = 2 * u64::from(n);
        ack(&mut f, 1, at);
        let before = f.store.get_alert(key(1)).unwrap().unwrap();
        let cursor = before.alert.changed;
        let audit = count(&f.dir, "action_audit");
        let bytes = page_bytes(&f.dir);
        assert!(bytes <= cap, "acknowledgement has headroom");
        let repeats = NonZeroU32::new(n).unwrap();
        let seen = wall(at + 1);
        match f.store.update_alert_bounded(key(1), repeats, seen, cap) {
            Ok(Some(change)) => {
                assert!(change.reopened);
                assert_eq!(change.changed.get(), cursor.get() + 1);
                assert!(page_bytes(&f.dir) + ACK_HEADROOM_BYTES <= cap);
                continue;
            }
            Err(Error::Capacity) => assert!(n > 2),
            other => panic!("unexpected update result: {other:?}"),
        }
        drop(f.store);
        f.store = Store::open(&f.dir).unwrap();
        assert_eq!(page_bytes(&f.dir), bytes);
        assert_eq!(f.store.get_alert(key(1)).unwrap().unwrap(), before);
        assert_eq!(count(&f.dir, "action_audit"), audit);
        assert_eq!(f.store.last_change().unwrap(), cursor);
        let failed = f.store.list_alert_changes(Some(cursor), 1).unwrap();
        assert!(failed.is_empty());
        let stale = NonZeroU32::new(n - 1).unwrap();
        let no_op = f.store.update_alert_bounded(key(1), stale, seen, 0);
        assert_eq!(no_op.unwrap(), None);
        let change = f
            .store
            .update_alert_bounded(key(1), repeats, seen, cap + ACK_HEADROOM_BYTES)
            .unwrap()
            .unwrap();
        assert!(change.reopened);
        assert_eq!(change.changed.get(), cursor.get() + 1);
        assert_eq!(count(&f.dir, "action_audit"), audit + 1);
        let replay = f.store.list_alert_changes(Some(cursor), 2).unwrap();
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].changed, change.changed);
        assert_eq!(replay[0].alert().unwrap().count, repeats);
        assert!(replay[0].acknowledged.is_none());
        assert!(f.store.alert_history(key(1), 2).unwrap().unwrap().reopened);
        return;
    }
    panic!("unbounded reopen audit growth");
}

#[test]
fn reopened_alert_and_recovery_receipt_survive_zero_budget() {
    let mut f = fixture();
    f.store
        .store_alert(&alert(1, &[101]), &[file_event(101)])
        .unwrap();
    let receipt = f.store.record_manual(&quarantine()).unwrap();
    f.store
        .finish_manual(receipt, &ActionOutcome::Done)
        .unwrap();
    ack(&mut f, 1, 2);
    let cursor = f.store.last_change().unwrap();
    let repeat = f
        .store
        .update_alert(key(1), NonZeroU32::new(2).unwrap(), wall(3))
        .unwrap()
        .unwrap();
    assert!(repeat.reopened);
    let limits = Retention {
        max_bytes: 0,
        ..retention(0, 0)
    };
    let done = f.store.prune_acknowledged(&limits, wall(4), 8).unwrap();
    assert_eq!((done.expired, done.capped, done.audit), (0, 0, 0));
    assert!(!done.more);
    drop(f.store);
    f.store = Store::open(&f.dir).unwrap();
    let page = f
        .store
        .list_alert_change_page(&AlertChangeQuery {
            after: Some(cursor),
            acknowledged: Some(false),
            limit: 8,
        })
        .unwrap();
    assert_eq!(page.alerts.len(), 1);
    assert!(page.alerts[0].reopened);
    assert_eq!(page.alerts[0].alert.alert().unwrap().count.get(), 2);
    assert_eq!(page.next, repeat.changed);
    let history = f.store.alert_history(key(1), 8).unwrap().unwrap();
    assert!(history.reopened);
    assert_eq!(history.records.len(), 2);
    for (revision, expected) in [
        (cursor, ConditionalAck::Stale),
        (page.next, ConditionalAck::Acknowledged),
    ] {
        let result = f
            .store
            .acknowledge_alert_if(key(1), revision, &operator(), wall(5))
            .unwrap();
        assert_eq!(result, expected);
    }
    let done = f.store.prune_acknowledged(&limits, wall(6), 8).unwrap();
    assert_eq!((done.expired, done.events, done.audit), (1, 1, 3));
    assert!(!stored(&f, 1));
    assert!(f.store.manual_receipt(receipt).unwrap().is_some());
    let restore = ManualLog {
        action: ManualAction::Restore,
        receipt: Some(receipt),
        at: wall(7),
        ..quarantine()
    };
    let claim = f.store.record_manual(&restore).unwrap();
    f.store.finish_manual(claim, &ActionOutcome::Done).unwrap();
    assert!(f.store.manual_receipt(receipt).unwrap().is_none());
    assert!(f.store.record_manual(&restore).is_err());
}

#[test]
fn age_and_audit_pages_pass_pinned_and_recent_prefixes_without_spinning() {
    let mut f = fixture();
    for id in 1..=3 {
        f.store.store_alert(&alert(id, &[]), &[]).unwrap();
    }
    f.store
        .record_incident(&incident(1, None), Some(key(1)))
        .unwrap();
    ack(&mut f, 1, 0);
    ack(&mut f, 2, days(1));
    ack(&mut f, 3, 1);
    let keep = retention(1, 1);
    let now = wall(days(2));
    // First held by its incident, second exactly at the cutoff. Neither
    // warrants immediate retry or prevents the next periodic page.
    for _ in 0..2 {
        let done = f.store.prune_acknowledged(&keep, now, 1).unwrap();
        assert_eq!((done.expired, done.audit, done.more), (0, 0, false));
        assert!(stored(&f, 3));
    }
    let done = f.store.prune_acknowledged(&keep, now, 1).unwrap();
    assert_eq!((done.expired, done.audit, done.more), (1, 1, false));
    assert!(stored(&f, 1) && stored(&f, 2) && !stored(&f, 3));
    f.store
        .record_incident(&incident(1, Some(days(2))), None)
        .unwrap();
    let done = f.store.prune_acknowledged(&keep, now, 2).unwrap();
    assert_eq!((done.expired, done.audit, done.incidents), (1, 1, 1));
    assert!(stored(&f, 2));
}

#[test]
fn cap_work_is_bounded_and_stops_on_only_unacknowledged_rows() {
    let remaining = i64::try_from(PRUNE_BATCH_MAX + 1).unwrap();
    let mut f = populated(u64::try_from(remaining * 2).unwrap());
    let limits = Retention {
        max_bytes: 0,
        ..retention(30, 30)
    };
    let first = f
        .store
        .prune_acknowledged(&limits, wall(0), usize::MAX)
        .unwrap();
    assert_eq!(first.capped, PRUNE_BATCH_MAX);
    assert!(first.more);
    let last = f.store.prune_acknowledged(&limits, wall(0), 0).unwrap();
    assert_eq!(last.capped, 1);
    finish_vacuum(&mut f, &limits, wall(0), last);
    assert_eq!(count(&f.dir, "alerts"), remaining);
    assert_eq!(count(&f.dir, "events"), remaining);
    assert_eq!(count(&f.dir, "incident_alerts"), remaining);
    assert_eq!(count(&f.dir, "action_audit"), remaining);
    let blocked = f.store.prune_acknowledged(&limits, wall(0), 1).unwrap();
    assert_eq!((blocked.capped, blocked.more), (0, false));
    assert_eq!(blocked.bytes, page_bytes(&f.dir));
}

/// Prunes until nothing is left to do, adding up what was removed.
fn prune_all(f: &mut Fixture, retention: &Retention, now: WallTime) -> Pruned {
    let mut total = Pruned::default();
    for _ in 0..10_000 {
        let done = f.store.prune(retention, now, 256).unwrap();
        total.expired += done.expired;
        total.capped += done.capped;
        total.incidents += done.incidents;
        total.events += done.events;
        total.audit += done.audit;
        total.bytes = done.bytes;
        if !done.more {
            return total;
        }
    }
    panic!("prune did not finish");
}

#[test]
fn the_size_cap_removes_the_least_recently_changed_alerts_acknowledged_first() {
    let mut f = populated(4000);
    let before = page_bytes(&f.dir);
    let cap = before / 3;
    let keep = Retention {
        max_bytes: cap,
        ..retention(10_000, 10_000)
    };
    let done = prune_all(&mut f, &keep, wall(0));
    assert!(done.bytes <= cap, "{} > {cap}", done.bytes);
    assert_eq!(done.bytes, page_bytes(&f.dir));
    assert_eq!(done.expired, 0, "nothing is old enough");
    let left = count(&f.dir, "alerts");
    assert_eq!(done.capped, 4000 - usize::try_from(left).unwrap());
    assert!(done.capped > 2000, "more than the acknowledged alerts");
    // Every acknowledged alert went first, then the oldest open ones: the
    // newest open alerts are left.
    let alerts = f
        .store
        .list_alerts(&AlertQuery {
            limit: 500,
            ..AlertQuery::default()
        })
        .unwrap();
    assert!(alerts.iter().all(|a| a.acknowledged.is_none()));
    assert_eq!(alerts[0].seq.get(), 3999);
    let oldest: i64 = raw(&f.dir)
        .query_row("SELECT min(seq) FROM alerts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count(&f.dir, "alerts"), (3999 - oldest) / 2 + 1);
    // Events, links and incidents went with their alerts; an incident with
    // an alert left keeps it.
    assert_eq!(count(&f.dir, "events"), left);
    assert_eq!(count(&f.dir, "alert_events"), left);
    assert_eq!(count(&f.dir, "incident_alerts"), left);
    let empty: i64 = raw(&f.dir)
        .query_row(
            "SELECT count(*) FROM incidents AS i WHERE NOT EXISTS \
             (SELECT 1 FROM incident_alerts AS l WHERE l.incident_seq = i.seq)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(empty, 0);
    assert_eq!(
        i64::try_from(done.incidents).unwrap(),
        400 - count(&f.dir, "incidents")
    );
    // Free pages were given back: the file holds only pages in use.
    assert_eq!(pragma(&f.dir, "freelist_count"), 0);
    assert!(
        u64::try_from(pragma(&f.dir, "page_count") * pragma(&f.dir, "page_size")).unwrap() <= cap
    );
    // At the cap, nothing more goes.
    let again = f.store.prune(&keep, wall(0), 256).unwrap();
    assert_eq!((again.capped, again.more), (0, false));
}

#[test]
fn a_cap_below_what_alerts_free_removes_every_alert_and_stops() {
    let mut f = populated(50);
    let done = prune_all(
        &mut f,
        &Retention {
            max_bytes: 0,
            ..retention(10_000, 10_000)
        },
        wall(0),
    );
    assert_eq!(done.capped, 50);
    assert_eq!(count(&f.dir, "alerts"), 0);
    assert!(done.bytes > 0, "the schema itself");
}

/// How long the populated tests allow, generous for unoptimized builds on
/// a loaded CI runner. Open (`quick_check`) and the start-up recovery read
/// every row, so theirs is per 100k alerts; a page or a prune batch is not
/// allowed to grow with the store.
const OPEN_MAX: Duration = Duration::from_secs(10);
const START_MAX: Duration = Duration::from_secs(2);
const STEP_MAX: Duration = Duration::from_millis(500);

fn timed<T>(what: &str, max: Duration, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let value = f();
    let took = start.elapsed();
    eprintln!("{what}: {took:?}");
    assert!(took < max, "{what} took {took:?}");
    value
}

/// Store open, the agent's start-up calls, each kind of page and one prune
/// batch on a store of `n` alerts. Paging plans are checked on their own
/// (`src/alerts.rs`, `src/retention.rs`); no statistics are gathered, so
/// SQLite plans the same for a full store as for an empty one.
fn populated_store_stays_bounded(n: u64) {
    let start = Instant::now();
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    populate(&dir, n);
    eprintln!(
        "{n} alerts, {} MiB: {:?}",
        page_bytes(&dir) >> 20,
        start.elapsed()
    );
    let scale = u32::try_from(n.div_ceil(100_000)).unwrap();
    let mut store = timed("open", OPEN_MAX * scale, || Store::open(&dir).unwrap());
    timed("start-up", START_MAX * scale, || {
        let recovered = store.recover_unlinked_alerts(wall(n), 4096).unwrap();
        assert_eq!(
            (recovered.linked, recovered.split, recovered.left),
            (0, 0, 0)
        );
        assert_eq!(store.close_open_incidents(wall(n)).unwrap(), 0);
    });
    let mid = n / 2;
    let change = |after: u64, acknowledged: Option<bool>| {
        let query = AlertChangeQuery {
            after: Some(syte_store::ChangeSeq::new(after)),
            acknowledged,
            limit: 100,
        };
        timed("change page", STEP_MAX, || {
            let page = store.list_alert_change_page(&query).unwrap();
            assert_eq!(page.alerts.len(), 100);
        });
    };
    for after in [0, mid, n - 200] {
        for acknowledged in [None, Some(false), Some(true)] {
            change(after, acknowledged);
        }
    }
    timed("newest page", STEP_MAX, || {
        let page = store
            .list_alerts(&AlertQuery {
                limit: 100,
                ..AlertQuery::default()
            })
            .unwrap();
        assert_eq!(page[0].seq.get(), n);
    });
    timed("one alert", STEP_MAX, || {
        let detail = store.get_alert(key(mid)).unwrap().unwrap();
        assert_eq!(detail.events.len(), 1);
        let history = store.alert_history(key(mid), 16).unwrap().unwrap();
        assert_eq!(history.records.len(), 1);
    });
    timed("incident page", STEP_MAX, || {
        let page = store
            .list_incident_changes(Some(syte_store::ChangeSeq::new(n + mid / 10)), 100)
            .unwrap();
        assert_eq!(page.len(), 100);
        assert_eq!(page[0].alerts.len(), 10);
    });
    timed("audit page", STEP_MAX, || {
        let page = store.list_action_audit(Some(mid / 2), 64).unwrap();
        assert_eq!(page.len(), 64);
    });
    timed("prune batch", STEP_MAX, || {
        let done = store
            .prune(&retention(1, 1), wall(n + days(2)), 256)
            .unwrap();
        assert_eq!((done.expired, done.events, done.audit), (256, 256, 256));
        assert!(done.more);
    });
}

#[test]
fn a_store_of_100k_alerts_opens_pages_and_prunes_in_bounded_time() {
    populated_store_stays_bounded(100_000);
}

#[test]
#[ignore = "heavy: about a gigabyte in the temp directory; run by hand"]
fn a_store_of_1m_alerts_opens_pages_and_prunes_in_bounded_time() {
    populated_store_stays_bounded(1_000_000);
}
