//! Dedupe updates and catching up by change: `update_alert`,
//! `list_alert_changes` and the change position on every alert write.
#![cfg(test)]

mod support;

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use antimalware_common::{
    Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence, HostId,
    List, MonoTime, NameText, ProcessKey, ProcessRef, Severity, TitleText, User, UserId, WallTime,
};
use antimalware_store::{AlertChange, AlertQuery, ChangeSeq, Error, Store, StoredAlert};
use rusqlite::Connection;
use support::TempDir;

const BOOT: BootId = BootId::from_bytes([7; 16]);

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn alert_event(id: u64, evidence: Evidence) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([9; 16]),
        ts_mono_ns: MonoTime::from_nanos(id),
        ts_wall: WallTime::from_unix_nanos(1_000 + id),
        proc: Some(ProcessRef::new(ProcessKey::new(4242, id))),
        payload: EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("LNX-TEST-0001"),
            title: TitleText::from("Test alert"),
            category: Category::Behavior,
            severity: Severity::High,
            confidence: Confidence::Medium,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence,
        }),
    }
}

/// An alert as the engine builds it: first and last seen set.
fn built(id: u64) -> Event {
    let at = WallTime::from_unix_nanos(1_000 + id);
    alert_event(
        id,
        Evidence {
            first_seen: Some(at),
            last_seen: Some(at),
            ..Evidence::default()
        },
    )
}

fn count(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

fn wall(ns: u64) -> WallTime {
    WallTime::from_unix_nanos(ns)
}

fn operator() -> User {
    User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from("admin")),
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

fn stored(f: &Fixture, id: u64) -> StoredAlert {
    f.store.get_alert(key(id)).unwrap().unwrap().alert
}

/// The column form of a u64 (src/sql.rs): top bit flipped, as i64.
fn u64_sql(value: u64) -> i64 {
    (value ^ (1 << 63)).cast_signed()
}

/// Count and last seen as the columns hold them and as the stored JSON
/// holds them.
fn columns_and_json(dir: &Path, id: u64) -> ((i64, i64), (u32, Option<WallTime>)) {
    let (count, last, json): (i64, i64, String) = raw(dir)
        .query_row(
            "SELECT count, last_seen_ns, event FROM alerts WHERE event_id = ?1",
            [u64_sql(id)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let event: Event = serde_json::from_str(&json).unwrap();
    let alert = event.alert().unwrap();
    ((count, last), (alert.count.get(), alert.evidence.last_seen))
}

fn changes(f: &Fixture, after: Option<u64>) -> Vec<(u64, u32)> {
    f.store
        .list_alert_changes(after.map(ChangeSeq::new), 100)
        .unwrap()
        .iter()
        .map(|a| (a.event.event_id.get(), a.alert().unwrap().count.get()))
        .collect()
}

#[test]
fn an_update_sets_count_and_last_seen_in_json_and_columns() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let before = stored(&f, 10);
    let change = f
        .store
        .update_alert(key(10), count(4), wall(5_000))
        .unwrap()
        .unwrap();
    assert!(change.changed > before.changed);
    assert!(!change.reopened);

    let after = stored(&f, 10);
    assert_eq!(after.changed, change.changed);
    assert_eq!(after.seq, before.seq, "store order does not change");
    assert_eq!(after.first_seen, wall(1_010));
    assert_eq!(after.last_seen, wall(5_000));
    let alert = after.alert().unwrap();
    assert_eq!(alert.count, count(4));
    assert_eq!(alert.evidence.first_seen, Some(wall(1_010)));
    assert_eq!(alert.evidence.last_seen, Some(wall(5_000)));
    // Nothing else in the event changed.
    let mut expected = built(10);
    if let EventPayload::AlertRaise(a) = &mut expected.payload {
        a.count = count(4);
        a.evidence.last_seen = Some(wall(5_000));
    }
    assert_eq!(after.event, expected);
    assert_eq!(
        columns_and_json(&f.dir, 10),
        ((4, u64_sql(5_000)), (4, Some(wall(5_000))))
    );
}

#[test]
fn an_update_of_an_unknown_alert_is_not_found() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let err = f
        .store
        .update_alert(key(11), count(2), wall(1))
        .unwrap_err();
    assert!(matches!(err, Error::NotFound(k) if k == key(11)), "{err}");
}

#[test]
fn a_stale_update_changes_nothing_and_uses_no_position() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let first = f
        .store
        .update_alert(key(10), count(3), wall(3_000))
        .unwrap()
        .unwrap();
    for stale in [count(3), count(2), NonZeroU32::MIN] {
        assert_eq!(
            f.store.update_alert(key(10), stale, wall(9_000)).unwrap(),
            None
        );
    }
    let alert = stored(&f, 10);
    assert_eq!(alert.changed, first.changed);
    assert_eq!(alert.last_seen, wall(3_000));
    assert_eq!(alert.alert().unwrap().count, count(3));
    // The next write takes the very next position.
    f.store.store_alert(&built(11), &[]).unwrap();
    assert_eq!(stored(&f, 11).changed.get(), first.changed.get() + 1);
}

#[test]
fn an_alert_stored_before_dedupe_gets_its_first_seen_in_the_json() {
    let mut f = fixture();
    // No first or last seen in the evidence: both are ts_wall.
    f.store
        .store_alert(&alert_event(10, Evidence::default()), &[])
        .unwrap();
    let alert = stored(&f, 10);
    assert_eq!(
        (alert.first_seen, alert.last_seen),
        (wall(1_010), wall(1_010))
    );
    f.store
        .update_alert(key(10), count(2), wall(2_000))
        .unwrap()
        .unwrap();
    let evidence = stored(&f, 10).alert().unwrap().evidence.clone();
    assert_eq!(evidence.first_seen, Some(wall(1_010)));
    assert_eq!(evidence.last_seen, Some(wall(2_000)));
}

#[test]
fn first_and_last_seen_come_from_the_evidence() {
    let mut f = fixture();
    let event = alert_event(
        10,
        Evidence {
            first_seen: Some(wall(5)),
            last_seen: Some(wall(9)),
            ..Evidence::default()
        },
    );
    f.store.store_alert(&event, &[]).unwrap();
    let alert = stored(&f, 10);
    assert_eq!((alert.first_seen, alert.last_seen), (wall(5), wall(9)));
    let columns: (i64, i64) = raw(&f.dir)
        .query_row(
            "SELECT first_seen_ns, last_seen_ns FROM alerts",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(columns, (u64_sql(5), u64_sql(9)));
}

#[test]
fn a_reader_sees_the_json_and_the_columns_change_together() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let reader = raw(&f.dir);
    reader.execute_batch("BEGIN").unwrap();
    let before = columns_and_json_on(&reader, 10);
    assert_eq!(before, ((1, u64_sql(1_010)), (1, Some(wall(1_010)))));
    f.store
        .update_alert(key(10), count(2), wall(2_000))
        .unwrap()
        .unwrap();
    // Inside its read transaction the reader keeps the old snapshot, both
    // parts of it.
    assert_eq!(columns_and_json_on(&reader, 10), before);
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(
        columns_and_json_on(&reader, 10),
        ((2, u64_sql(2_000)), (2, Some(wall(2_000))))
    );
}

fn columns_and_json_on(conn: &Connection, id: u64) -> ((i64, i64), (u32, Option<WallTime>)) {
    let (count, last, json): (i64, i64, String) = conn
        .query_row(
            "SELECT count, last_seen_ns, event FROM alerts WHERE event_id = ?1",
            [u64_sql(id)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let event: Event = serde_json::from_str(&json).unwrap();
    let alert = event.alert().unwrap();
    ((count, last), (alert.count.get(), alert.evidence.last_seen))
}

#[test]
fn a_failed_update_changes_nothing() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    f.store
        .acknowledge_alert(key(10), &operator(), wall(1_500))
        .unwrap();
    let before = stored(&f, 10);
    // The reopen record cannot be written: the whole update rolls back.
    raw(&f.dir)
        .execute_batch("DROP TABLE action_audit;")
        .unwrap();
    let err = f
        .store
        .update_alert(key(10), count(2), wall(2_000))
        .unwrap_err();
    assert!(matches!(err, Error::Database(_)), "{err}");
    assert_eq!(stored(&f, 10), before);
    assert_eq!(
        columns_and_json(&f.dir, 10),
        ((1, u64_sql(1_010)), (1, Some(wall(1_010))))
    );
    let counter: i64 = raw(&f.dir)
        .query_row("SELECT last_seq FROM alert_change_counter", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        counter.cast_unsigned(),
        before.changed.get(),
        "no position used"
    );
}

#[test]
fn a_tampered_alert_row_is_malformed() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let conn = raw(&f.dir);
    conn.execute("UPDATE alerts SET event = 'not json'", [])
        .unwrap();
    let err = f
        .store
        .update_alert(key(10), count(2), wall(1))
        .unwrap_err();
    assert!(matches!(err, Error::Malformed("alerts.event")), "{err}");
    let other = serde_json::to_string(&Event {
        payload: EventPayload::ProcessFork(antimalware_common::Fork {
            child: ProcessKey::new(1, 1),
        }),
        ..built(10)
    })
    .unwrap();
    conn.execute("UPDATE alerts SET event = ?1", [&other])
        .unwrap();
    let err = f
        .store
        .update_alert(key(10), count(2), wall(1))
        .unwrap_err();
    assert!(matches!(err, Error::Malformed("alerts.event")), "{err}");
    conn.execute("UPDATE alerts SET changed_seq = -1", [])
        .unwrap();
    let err = f.store.list_alert_changes(None, 10).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err}");
}

#[test]
fn catching_up_by_change_lists_an_updated_alert_once() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    f.store.store_alert(&built(11), &[]).unwrap();
    f.store.store_alert(&built(12), &[]).unwrap();
    assert_eq!(changes(&f, None), [(10, 1), (11, 1), (12, 1)]);
    let cursor = stored(&f, 12).changed.get();

    // A client has everything up to the cursor; then alert 10 repeats
    // twice and alert 13 arrives.
    f.store
        .update_alert(key(10), count(2), wall(2_000))
        .unwrap();
    f.store.store_alert(&built(13), &[]).unwrap();
    f.store
        .update_alert(key(10), count(3), wall(3_000))
        .unwrap();
    assert_eq!(changes(&f, Some(cursor)), [(13, 1), (10, 3)]);
    assert_eq!(changes(&f, None), [(11, 1), (12, 1), (13, 1), (10, 3)]);
    let last = stored(&f, 10).changed.get();
    assert!(changes(&f, Some(last)).is_empty());
    assert!(changes(&f, Some(u64::MAX)).is_empty());

    // Paging by change position.
    let page = f.store.list_alert_changes(None, 2).unwrap();
    assert_eq!(page.len(), 2);
    let rest = f
        .store
        .list_alert_changes(Some(page[1].changed), 100)
        .unwrap();
    assert_eq!(rest.len(), 2);
    assert!(f.store.list_alert_changes(None, 0).unwrap().is_empty());
    let capped = f.store.list_alert_changes(None, usize::MAX).unwrap();
    assert_eq!(capped.len(), 4);

    // The newest-first list by store order is unchanged.
    let by_seq: Vec<u64> = f
        .store
        .list_alerts(&AlertQuery::default())
        .unwrap()
        .iter()
        .map(|a| a.event.event_id.get())
        .collect();
    assert_eq!(by_seq, [13, 12, 11, 10]);
}

#[test]
fn change_positions_never_repeat_across_deletes_and_reopening() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let mut store = Store::open(&dir).unwrap();
    store.store_alert(&built(10), &[]).unwrap();
    store.store_alert(&built(11), &[]).unwrap();
    store.update_alert(key(10), count(2), wall(2_000)).unwrap();
    let newest = store.get_alert(key(10)).unwrap().unwrap().alert.changed;
    drop(store);
    // Retention deletes the most recently changed alert.
    raw(&dir)
        .execute("DELETE FROM alerts WHERE event_id = ?1", [u64_sql(10)])
        .unwrap();
    let mut store = Store::open(&dir).unwrap();
    store.store_alert(&built(12), &[]).unwrap();
    let next = store.get_alert(key(12)).unwrap().unwrap().alert.changed;
    assert_eq!(next.get(), newest.get() + 1);
    store.update_alert(key(11), count(5), wall(5)).unwrap();
    let after = store.get_alert(key(11)).unwrap().unwrap().alert.changed;
    assert_eq!(after.get(), next.get() + 1);
}

#[test]
fn a_repeat_reopens_an_acknowledged_alert() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    let stored_at = stored(&f, 10).changed;
    assert!(
        f.store
            .acknowledge_alert(key(10), &operator(), wall(1_500))
            .unwrap()
    );
    let acked = stored(&f, 10);
    assert!(acked.acknowledged.is_some());
    assert!(acked.changed > stored_at, "acknowledging is a change");
    // An idempotent second acknowledgement is not.
    assert!(
        !f.store
            .acknowledge_alert(key(10), &operator(), wall(1_600))
            .unwrap()
    );
    assert_eq!(stored(&f, 10).changed, acked.changed);

    let change = f
        .store
        .update_alert(key(10), count(2), wall(2_000))
        .unwrap()
        .unwrap();
    assert_eq!(
        change,
        AlertChange {
            changed: ChangeSeq::new(acked.changed.get() + 1),
            reopened: true,
        }
    );
    let reopened = stored(&f, 10);
    assert_eq!(reopened.acknowledged, None);
    let open = f
        .store
        .list_alerts(&AlertQuery {
            acknowledged: Some(false),
            ..AlertQuery::default()
        })
        .unwrap();
    assert_eq!(open.len(), 1);

    let audit: Vec<(String, String, Option<String>, i64)> = {
        let conn = raw(&f.dir);
        let mut stmt = conn
            .prepare("SELECT action, actor_kind, actor_user, at_ns FROM action_audit ORDER BY seq")
            .unwrap();
        stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
    };
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].0, "alert.acknowledge");
    assert_eq!(
        (
            audit[1].0.as_str(),
            audit[1].1.as_str(),
            audit[1].2.clone(),
            audit[1].3
        ),
        ("alert.reopen", "agent", None, u64_sql(2_000))
    );

    // A repeat of an open alert writes no audit record.
    let change = f
        .store
        .update_alert(key(10), count(3), wall(3_000))
        .unwrap()
        .unwrap();
    assert!(!change.reopened);
    let records: i64 = raw(&f.dir)
        .query_row("SELECT count(*) FROM action_audit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(records, 2);
    // It can be acknowledged again.
    assert!(
        f.store
            .acknowledge_alert(key(10), &operator(), wall(4_000))
            .unwrap()
    );
}

#[test]
fn the_largest_count_is_stored() {
    let mut f = fixture();
    f.store.store_alert(&built(10), &[]).unwrap();
    f.store
        .update_alert(key(10), NonZeroU32::MAX, wall(2))
        .unwrap()
        .unwrap();
    assert_eq!(stored(&f, 10).alert().unwrap().count, NonZeroU32::MAX);
    assert_eq!(
        f.store
            .update_alert(key(10), NonZeroU32::MAX, wall(3))
            .unwrap(),
        None
    );
}
