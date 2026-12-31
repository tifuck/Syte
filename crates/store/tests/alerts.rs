//! The alert API: store, list, get, acknowledge.
#![cfg(test)]

mod support;

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::slice;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use support::TempDir;
use syte_common::{
    Alert, Argv, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence,
    Exec, FileEvent, FileEvidence, HostId, List, MonoTime, NameText, PathText, ProcessKey,
    ProcessRef, Severity, TitleText, User, UserId, WallTime,
};
use syte_store::{ALERT_PAGE_MAX, AlertQuery, AlertSeq, Error, Store};

const BOOT: BootId = BootId::from_bytes([7; 16]);

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn event(id: u64, payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([9; 16]),
        ts_mono_ns: MonoTime::from_nanos(id),
        ts_wall: WallTime::from_unix_nanos(id),
        proc: Some(ProcessRef::new(ProcessKey::new(4242, id))),
        payload,
    }
}

fn file_event(id: u64, path: &[u8]) -> Event {
    event(
        id,
        EventPayload::FileWriteClose(FileEvent {
            path: PathText::from_bytes(path),
            id: None,
            meta: None,
        }),
    )
}

fn alert_payload(severity: Severity, cites: &[u64]) -> Alert {
    Alert {
        rule_id: NameText::from("LNX-TEST-0001"),
        title: TitleText::from("Test alert"),
        category: Category::Behavior,
        severity,
        confidence: Confidence::Medium,
        attack: List::new(),
        count: NonZeroU32::new(1).unwrap(),
        evidence: Evidence {
            events: List::from_items(cites.iter().map(|&id| key(id))),
            ..Evidence::default()
        },
    }
}

fn alert_event(id: u64, severity: Severity, cites: &[u64]) -> Event {
    event(id, EventPayload::AlertRaise(alert_payload(severity, cites)))
}

fn operator(name: &str) -> User {
    User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from(name)),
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

fn seqs(alerts: &[syte_store::StoredAlert]) -> Vec<u64> {
    alerts.iter().map(|a| a.seq.get()).collect()
}

#[test]
fn stores_and_gets_an_alert_with_its_events() {
    let mut f = fixture();
    let events = [file_event(1, b"/etc/passwd"), file_event(2, b"/etc/shadow")];
    let alert = alert_event(10, Severity::High, &[2, 1, 3]);
    // Passed out of citation order; event 3 left the window and is missing.
    let seq = f.store.store_alert(&alert, &events).unwrap();

    let detail = f.store.get_alert(key(10)).unwrap().unwrap();
    assert_eq!(detail.alert.seq, seq);
    assert_eq!(detail.alert.event, alert);
    assert_eq!(
        detail.alert.alert(),
        Some(&alert_payload(Severity::High, &[2, 1, 3]))
    );
    assert_eq!(detail.alert.first_seen, alert.ts_wall);
    assert_eq!(detail.alert.last_seen, alert.ts_wall);
    assert_eq!(detail.alert.acknowledged, None);
    assert_eq!(detail.events, [events[1].clone(), events[0].clone()]);

    assert!(f.store.get_alert(key(11)).unwrap().is_none());
    assert!(
        f.store.get_alert(key(1)).unwrap().is_none(),
        "events are not alerts"
    );
}

#[test]
fn busy_inserts_and_updates_leave_time_for_both_retries() {
    let mut f = fixture();
    let alert = alert_event(1, Severity::High, &[]);
    let mut other = raw(&f.dir);
    let two = NonZeroU32::new(2).unwrap();
    let seen = WallTime::from_unix_nanos(2);
    let mut contend = |write: &mut dyn FnMut() -> Result<u64, Error>| {
        let lock = other
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let start = Instant::now();
        for _ in 0..2 {
            let Error::Database(db) = write().unwrap_err() else {
                panic!("expected SQLite lock contention");
            };
            assert_eq!(
                db.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
        }
        drop(lock);
        assert!(start.elapsed() < Duration::from_secs(1));
        write().unwrap()
    };
    let insert = contend(&mut || {
        f.store
            .store_alert_bounded(&alert, &[], u64::MAX)
            .map(AlertSeq::get)
    });
    assert_eq!(insert, 1);
    let update = contend(&mut || {
        f.store
            .update_alert_bounded(key(1), two, seen, u64::MAX)
            .map(|change| change.unwrap().changed.get())
    });
    assert_eq!(update, 2);
    assert_eq!(f.store.last_change().unwrap().get(), 2);
}

#[test]
fn an_event_cited_by_two_alerts_is_stored_once() {
    let mut f = fixture();
    let shared = file_event(1, b"/tmp/x");
    f.store
        .store_alert(
            &alert_event(10, Severity::Low, &[1]),
            slice::from_ref(&shared),
        )
        .unwrap();
    f.store
        .store_alert(
            &alert_event(11, Severity::Low, &[1]),
            slice::from_ref(&shared),
        )
        .unwrap();
    assert_eq!(count(&f.dir, "events"), 1);
    assert_eq!(count(&f.dir, "alert_events"), 2);
    for id in [10, 11] {
        let detail = f.store.get_alert(key(id)).unwrap().unwrap();
        assert_eq!(detail.events, slice::from_ref(&shared));
    }
}

#[test]
fn rejects_what_is_not_an_alert_or_not_cited() {
    let mut f = fixture();
    let err = f.store.store_alert(&file_event(1, b"/x"), &[]).unwrap_err();
    assert!(matches!(err, Error::NotAnAlert), "{err}");
    let err = f
        .store
        .store_alert(
            &alert_event(10, Severity::Low, &[1]),
            &[file_event(2, b"/y")],
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::EventNotCited(k) if k == key(2)),
        "{err}"
    );
    assert_eq!(count(&f.dir, "alerts"), 0);
}

#[test]
fn a_duplicate_alert_key_is_rejected_and_changes_nothing() {
    let mut f = fixture();
    let alert = alert_event(10, Severity::Low, &[1]);
    f.store
        .store_alert(&alert, &[file_event(1, b"/a")])
        .unwrap();
    let mut again = alert_event(10, Severity::Critical, &[1, 2]);
    again.ts_wall = WallTime::from_unix_nanos(99);
    let err = f
        .store
        .store_alert(&again, &[file_event(2, b"/b")])
        .unwrap_err();
    assert!(
        matches!(err, Error::DuplicateAlert(k) if k == key(10)),
        "{err}"
    );
    let detail = f.store.get_alert(key(10)).unwrap().unwrap();
    assert_eq!(detail.alert.event, alert);
    assert_eq!(count(&f.dir, "events"), 1);
    assert_eq!(count(&f.dir, "alert_events"), 1);
}

#[test]
fn a_failure_midway_stores_nothing() {
    let mut f = fixture();
    let one = file_event(1, b"/a");
    // The second link row collides with the first after the alert row and
    // the first event row were written.
    let err = f
        .store
        .store_alert(
            &alert_event(10, Severity::Low, &[1, 2]),
            &[one.clone(), file_event(2, b"/b"), one],
        )
        .unwrap_err();
    assert!(matches!(err, Error::Database(_)), "{err}");
    for table in ["alerts", "events", "alert_events", "action_audit"] {
        assert_eq!(count(&f.dir, table), 0, "{table}");
    }
    // The store is still usable.
    f.store
        .store_alert(
            &alert_event(10, Severity::Low, &[1]),
            &[file_event(1, b"/a")],
        )
        .unwrap();
}

/// The column form of a u64 (src/sql.rs): top bit flipped, as i64.
fn u64_sql(value: u64) -> i64 {
    (value ^ (1 << 63)).cast_signed()
}

#[test]
fn process_key_columns_hold_the_pid_and_start_time() {
    let mut f = fixture();
    let cited = file_event(1, b"/a");
    let mut anonymous = file_event(2, b"/b");
    anonymous.proc = None;
    let mut alert = alert_event(10, Severity::Low, &[1, 2]);
    alert.proc = Some(ProcessRef::new(ProcessKey::new(77, u64::MAX - 3)));
    f.store.store_alert(&alert, &[cited, anonymous]).unwrap();

    let conn = raw(&f.dir);
    let columns: (Option<i64>, Option<i64>) = conn
        .query_row("SELECT pid, proc_start_ns FROM alerts", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(columns, (Some(77), Some(u64_sql(u64::MAX - 3))));
    let mut stmt = conn
        .prepare("SELECT event_id, pid, proc_start_ns FROM events ORDER BY event_id")
        .unwrap();
    let rows: Vec<(i64, Option<i64>, Option<i64>)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        rows,
        [
            (u64_sql(1), Some(4242), Some(u64_sql(1))),
            (u64_sql(2), None, None),
        ]
    );
}

#[test]
fn a_failed_audit_write_leaves_the_alert_unacknowledged() {
    let mut f = fixture();
    f.store
        .store_alert(&alert_event(10, Severity::High, &[]), &[])
        .unwrap();
    raw(&f.dir)
        .execute_batch("DROP TABLE action_audit;")
        .unwrap();
    let err = f
        .store
        .acknowledge_alert(key(10), &operator("admin"), WallTime::from_unix_nanos(5))
        .unwrap_err();
    assert!(matches!(err, Error::Database(_)), "{err}");
    assert!(std::error::Error::source(&err).is_some());
    let detail = f.store.get_alert(key(10)).unwrap().unwrap();
    assert_eq!(detail.alert.acknowledged, None);
    let acked: Option<i64> = raw(&f.dir)
        .query_row("SELECT acked_at_ns FROM alerts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(acked, None);
}

#[test]
fn lists_newest_first_with_paging_and_filters() {
    let mut f = fixture();
    let severities = [
        Severity::Info,
        Severity::Critical,
        Severity::Low,
        Severity::High,
        Severity::Medium,
        Severity::High,
    ];
    let mut stored = Vec::new();
    for (i, &severity) in (100u64..).zip(&severities) {
        stored.push(
            f.store
                .store_alert(&alert_event(i, severity, &[]), &[])
                .unwrap()
                .get(),
        );
    }
    assert!(stored.windows(2).all(|w| w[0] < w[1]));
    let newest_first: Vec<u64> = stored.iter().rev().copied().collect();

    let all = f.store.list_alerts(&AlertQuery::default()).unwrap();
    assert_eq!(seqs(&all), newest_first);
    assert_eq!(all[0].event, alert_event(105, Severity::High, &[]));

    // Pages of two, walking backwards with `before`.
    let mut pages = Vec::new();
    let mut query = AlertQuery {
        limit: 2,
        ..AlertQuery::default()
    };
    loop {
        let page = f.store.list_alerts(&query).unwrap();
        let Some(last) = page.last() else { break };
        query.before = Some(last.seq);
        pages.push(seqs(&page));
    }
    assert_eq!(pages.concat(), newest_first);
    assert!(pages.iter().all(|p| p.len() == 2));

    // Catching up: everything after the third stored alert.
    let after = f
        .store
        .list_alerts(&AlertQuery {
            after: Some(AlertSeq::new(stored[2])),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(seqs(&after), &newest_first[..3]);

    let high = f
        .store
        .list_alerts(&AlertQuery {
            min_severity: Some(Severity::High),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(seqs(&high), [stored[5], stored[3], stored[1]]);

    let k = key(103);
    assert!(
        f.store
            .acknowledge_alert(k, &operator("root"), WallTime::from_unix_nanos(5))
            .unwrap()
    );
    let acked = f
        .store
        .list_alerts(&AlertQuery {
            acknowledged: Some(true),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(seqs(&acked), [stored[3]]);
    let open = f
        .store
        .list_alerts(&AlertQuery {
            acknowledged: Some(false),
            min_severity: Some(Severity::High),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(seqs(&open), [stored[5], stored[1]]);

    let none = f
        .store
        .list_alerts(&AlertQuery {
            limit: 0,
            ..AlertQuery::default()
        })
        .unwrap();
    assert!(none.is_empty());
    let beyond = f
        .store
        .list_alerts(&AlertQuery {
            after: Some(AlertSeq::new(u64::MAX)),
            ..AlertQuery::default()
        })
        .unwrap();
    assert!(beyond.is_empty());
    let below_all = f
        .store
        .list_alerts(&AlertQuery {
            before: Some(AlertSeq::new(u64::MAX)),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(seqs(&below_all), newest_first);
}

#[test]
fn page_size_is_capped() {
    let mut f = fixture();
    for id in 0..=u64::try_from(ALERT_PAGE_MAX).unwrap() {
        f.store
            .store_alert(&alert_event(id, Severity::Low, &[]), &[])
            .unwrap();
    }
    let page = f
        .store
        .list_alerts(&AlertQuery {
            limit: usize::MAX,
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(page.len(), ALERT_PAGE_MAX);
}

#[test]
fn acknowledge_is_idempotent_and_audited_once() {
    let mut f = fixture();
    f.store
        .store_alert(&alert_event(10, Severity::High, &[]), &[])
        .unwrap();
    let by = operator("admin");
    let at = WallTime::from_unix_nanos(1_765_584_000_000_000_000);
    assert!(f.store.acknowledge_alert(key(10), &by, at).unwrap());
    assert!(
        !f.store
            .acknowledge_alert(key(10), &operator("other"), WallTime::from_unix_nanos(7))
            .unwrap()
    );
    let ack = f
        .store
        .get_alert(key(10))
        .unwrap()
        .unwrap()
        .alert
        .acknowledged
        .unwrap();
    assert_eq!(ack.at, at);
    assert_eq!(ack.by, by);

    let audit: (String, Vec<u8>, String, String, String, i64) = raw(&f.dir)
        .query_row(
            "SELECT action, alert_boot_id, actor_kind, actor_user, outcome, dry_run \
             FROM action_audit",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(audit.0, "alert.acknowledge");
    assert_eq!(audit.1, BOOT.as_bytes());
    assert_eq!(audit.2, "operator");
    assert_eq!(audit.3, r#"{"id":"0","name":"admin"}"#);
    assert_eq!(audit.4, "ok");
    assert_eq!(audit.5, 0);
    assert_eq!(count(&f.dir, "action_audit"), 1);

    let err = f.store.acknowledge_alert(key(11), &by, at).unwrap_err();
    assert!(matches!(err, Error::NotFound(k) if k == key(11)), "{err}");
    assert_eq!(count(&f.dir, "action_audit"), 1);
}

#[test]
fn non_utf8_text_round_trips_and_is_queryable_by_exact_bytes() {
    let mut f = fixture();
    let path: &[u8] = b"/tmp/\xff\xfe/x\x00y";
    let mut payload = alert_payload(Severity::Medium, &[1]);
    payload.rule_id = NameText::from_bytes(b"R-\xc3\x28");
    payload.title = TitleText::from_bytes(b"title \x80");
    payload.evidence.files = List::from_items([FileEvidence {
        path: PathText::from_bytes(path),
        id: None,
        sha256: None,
    }]);
    let alert = event(10, EventPayload::AlertRaise(payload));
    let cited = file_event(1, path);
    f.store
        .store_alert(&alert, slice::from_ref(&cited))
        .unwrap();

    let detail = f.store.get_alert(key(10)).unwrap().unwrap();
    assert_eq!(detail.alert.event, alert);
    assert_eq!(detail.events, [cited]);

    let conn = raw(&f.dir);
    let exact: i64 = conn
        .query_row(
            "SELECT count(*) FROM alerts WHERE rule_id = ?1 AND title = ?2",
            [&b"R-\xc3\x28"[..], &b"title \x80"[..]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(exact, 1);
    let lossy: i64 = conn
        .query_row(
            "SELECT count(*) FROM alerts WHERE rule_id = ?1",
            ["R-\u{fffd}("],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(lossy, 0);
}

#[test]
fn hostile_strings_are_stored_verbatim() {
    let hostile = [
        "'; DROP TABLE alerts; --",
        "\" OR 1=1 --",
        "a\0b",
        "x'); DELETE FROM events; SELECT ('",
        "?1 ?2 :name @x $y",
        "\\' \\\" %s %n {}",
    ];
    let mut f = fixture();
    for (id, text) in (10u64..).zip(hostile) {
        let mut payload = alert_payload(Severity::High, &[id + 100]);
        payload.rule_id = NameText::from(text);
        payload.title = TitleText::from(text);
        let alert = event(id, EventPayload::AlertRaise(payload));
        let cited = event(
            id + 100,
            EventPayload::ProcessExec(Exec {
                argv: Argv::from_args([text, text]),
                requested_path: None,
                cwd: Some(PathText::from(text)),
                env: None,
                stdio: None,
                fileless: None,
                caps: None,
            }),
        );
        f.store
            .store_alert(&alert, slice::from_ref(&cited))
            .unwrap();
        let by = User {
            id: None,
            name: Some(NameText::from(text)),
        };
        f.store
            .acknowledge_alert(key(id), &by, WallTime::from_unix_nanos(id))
            .unwrap();
        let detail = f.store.get_alert(key(id)).unwrap().unwrap();
        assert_eq!(detail.alert.event, alert, "{text:?}");
        assert_eq!(detail.events, [cited], "{text:?}");
        assert_eq!(detail.alert.acknowledged.unwrap().by, by, "{text:?}");
    }
    assert_eq!(
        f.store.list_alerts(&AlertQuery::default()).unwrap().len(),
        hostile.len()
    );
    assert_eq!(count(&f.dir, "events"), 6);
}

#[test]
fn u64_boundaries_round_trip() {
    let mut f = fixture();
    let ids = [0, (1 << 63) - 1, 1 << 63, u64::MAX - 1];
    for &id in &ids {
        let mut cited = file_event(u64::MAX, b"/b");
        cited.boot_id = BootId::from_bytes([id.to_le_bytes()[0]; 16]);
        cited.ts_mono_ns = MonoTime::from_nanos(u64::MAX);
        cited.proc = Some(ProcessRef::new(ProcessKey::new(u32::MAX, u64::MAX)));
        let mut payload = alert_payload(Severity::Low, &[]);
        payload.evidence.events = List::from_items([cited.key()]);
        let mut alert = event(id, EventPayload::AlertRaise(payload));
        alert.ts_wall = WallTime::from_unix_nanos(id);
        alert.ts_mono_ns = MonoTime::from_nanos(u64::MAX - id);
        f.store
            .store_alert(&alert, slice::from_ref(&cited))
            .unwrap();
        let detail = f.store.get_alert(key(id)).unwrap().unwrap();
        assert_eq!(detail.alert.event, alert);
        assert_eq!(detail.alert.first_seen, WallTime::from_unix_nanos(id));
        assert_eq!(detail.events, [cited]);
    }
    let conn = raw(&f.dir);
    let mut stmt = conn
        .prepare("SELECT first_seen_ns FROM alerts ORDER BY first_seen_ns")
        .unwrap();
    let order: Vec<i64> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(|v| v.unwrap())
        .collect();
    assert_eq!(order.len(), ids.len());
    assert!(order.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(order[0], i64::MIN);
}

#[test]
fn tampered_rows_are_errors_that_name_the_column() {
    fn malformed<T>(result: Result<T, Error>, column: &str) {
        let err = result.err().unwrap();
        assert!(matches!(err, Error::Malformed(c) if c == column), "{err}");
    }
    let mut f = fixture();
    f.store
        .store_alert(
            &alert_event(10, Severity::Low, &[1]),
            &[file_event(1, b"/a")],
        )
        .unwrap();
    let conn = raw(&f.dir);
    let list = |f: &Fixture| f.store.list_alerts(&AlertQuery::default());

    conn.execute("UPDATE alerts SET event = 'not json'", [])
        .unwrap();
    malformed(list(&f), "alerts.event");
    malformed(f.store.get_alert(key(10)), "alerts.event");
    // Valid JSON of an event that is not an alert.
    let other = serde_json::to_string(&file_event(10, b"/x")).unwrap();
    conn.execute("UPDATE alerts SET event = ?1", [&other])
        .unwrap();
    malformed(list(&f), "alerts.event");

    let alert = serde_json::to_string(&alert_event(10, Severity::Low, &[1])).unwrap();
    conn.execute("UPDATE alerts SET event = ?1", [&alert])
        .unwrap();
    assert_eq!(list(&f).unwrap().len(), 1);
    // Half an acknowledgement (the schema's CHECK refuses it; whoever
    // edits the file can switch that off), then an acknowledger that does
    // not decode.
    conn.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    conn.execute("UPDATE alerts SET acked_at_ns = 0", [])
        .unwrap();
    malformed(list(&f), "alerts.acked_by");
    conn.execute("UPDATE alerts SET acked_by = '[1]'", [])
        .unwrap();
    malformed(list(&f), "alerts.acked_by");
    conn.execute("UPDATE alerts SET acked_at_ns = NULL, acked_by = NULL", [])
        .unwrap();

    conn.execute("UPDATE events SET event = '{}'", []).unwrap();
    malformed(f.store.get_alert(key(10)), "events.event");
}

#[test]
fn a_damaged_database_is_an_error_not_a_panic() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let mut store = Store::open(&dir).unwrap();
    for id in 0..50 {
        store
            .store_alert(
                &alert_event(id, Severity::Low, &[id + 1000]),
                &[file_event(id + 1000, b"/x")],
            )
            .unwrap();
    }
    drop(store);
    let db = dir.join("store.db");
    let mut bytes = fs::read(&db).unwrap();
    assert!(bytes.len() > 3 * 4096);
    for b in &mut bytes[4096..] {
        *b ^= 0xa5;
    }
    fs::write(&db, bytes).unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(matches!(err, Error::Corrupt), "{err}");
}
