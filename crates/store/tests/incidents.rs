//! Incidents: `record_incident` (insert, merge, link), the shared change
//! counter, `close_open_incidents`, reading back and tampered rows.
#![cfg(test)]

mod support;

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use support::TempDir;
use syte_common::{
    Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence, HostId,
    List, MonoTime, NameText, ProcessKey, ProcessRef, Severity, TitleText, User, UserId, WallTime,
};
use syte_store::{
    AlertChangeQuery, ChangeSeq, Error, INCIDENT_PAGE_MAX, IncidentClose, IncidentRecord,
    RECOVERED_REASON, RESTART_REASON, Store, StoredIncident, UnlinkedRecovery,
};

const BOOT: BootId = BootId::from_bytes([8; 16]);

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn wall(ns: u64) -> WallTime {
    WallTime::from_unix_nanos(ns)
}

fn alert(id: u64) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([9; 16]),
        ts_mono_ns: MonoTime::from_nanos(id),
        ts_wall: wall(1_000 + id),
        proc: Some(ProcessRef::new(ProcessKey::new(4242, id))),
        payload: EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("LNX-TEST-0001"),
            title: TitleText::from("Test alert"),
            category: Category::Behavior,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        }),
    }
}

/// An open incident opened by alert `id`.
fn incident(id: u64) -> IncidentRecord {
    IncidentRecord {
        id: key(id),
        severity: Severity::Medium,
        first_seen: wall(1_000),
        last_seen: wall(2_000),
        root: Some(ProcessKey::new(u32::MAX, u64::MAX)),
        session: Some(ProcessKey::new(500, 0)),
        closed: None,
    }
}

fn closed(at: u64, reason: &str) -> Option<IncidentClose> {
    Some(IncidentClose {
        at: wall(at),
        reason: reason.to_owned(),
    })
}

struct Fixture {
    _tmp: TempDir,
    dir: PathBuf,
    store: Store,
}

/// A store with alerts 1 to 5.
fn fixture() -> Fixture {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let mut store = Store::open(&dir).unwrap();
    for id in 1..=5 {
        store.store_alert(&alert(id), &[]).unwrap();
    }
    Fixture {
        _tmp: tmp,
        dir,
        store,
    }
}

fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn get(f: &Fixture, id: u64) -> StoredIncident {
    f.store.get_incident(key(id)).unwrap().unwrap()
}

fn counter(dir: &Path) -> u64 {
    raw(dir)
        .query_row("SELECT last_seq FROM alert_change_counter", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        .cast_unsigned()
}

#[test]
fn a_new_incident_is_stored_with_its_alert() {
    let mut f = fixture();
    let changed = f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    assert_eq!(changed, Some(ChangeSeq::new(6)), "after the 5 alerts");
    let stored = get(&f, 1);
    assert_eq!(
        stored,
        StoredIncident {
            changed: ChangeSeq::new(6),
            incident: incident(1),
            alerts: vec![key(1)],
        }
    );
    assert_eq!(f.store.get_incident(key(2)).unwrap(), None);
    // Without a link and closed from the start (an overflow incident).
    let mut alone = incident(2);
    alone.root = None;
    alone.session = None;
    alone.closed = closed(3_000, "overflow");
    f.store.record_incident(&alone, None).unwrap().unwrap();
    let stored = get(&f, 2);
    assert_eq!((stored.incident, stored.alerts), (alone, vec![]));
}

#[test]
fn a_retried_record_changes_nothing() {
    let mut f = fixture();
    let first = f
        .store
        .record_incident(&incident(1), Some(key(1)))
        .unwrap()
        .unwrap();
    assert_eq!(
        f.store.record_incident(&incident(1), Some(key(1))).unwrap(),
        None
    );
    assert_eq!(f.store.record_incident(&incident(1), None).unwrap(), None);
    assert_eq!(get(&f, 1).changed, first);
    assert_eq!(counter(&f.dir), first.get(), "no position used");
}

#[test]
fn state_only_moves_one_way() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    let mut grown = incident(1);
    grown.severity = Severity::High;
    grown.first_seen = wall(500);
    grown.last_seen = wall(3_000);
    let changed = f.store.record_incident(&grown, None).unwrap().unwrap();
    assert_eq!(get(&f, 1).incident, grown);
    assert_eq!(get(&f, 1).changed, changed);

    // A stale or foreign state lowers nothing and moves no key.
    let mut stale = incident(1);
    stale.severity = Severity::Info;
    stale.first_seen = wall(900);
    stale.last_seen = wall(100);
    stale.root = None;
    stale.session = Some(ProcessKey::new(1, 1));
    assert_eq!(f.store.record_incident(&stale, None).unwrap(), None);
    assert_eq!(get(&f, 1).incident, grown);

    // Each field alone is a change.
    for change in [
        |r: &mut IncidentRecord| r.severity = Severity::Critical,
        |r: &mut IncidentRecord| r.first_seen = wall(1),
        |r: &mut IncidentRecord| r.last_seen = wall(9_000),
    ] {
        let mut next = get(&f, 1).incident;
        change(&mut next);
        let before = get(&f, 1).changed;
        let after = f.store.record_incident(&next, None).unwrap().unwrap();
        assert!(after > before);
        assert_eq!(get(&f, 1).incident, next);
    }
}

#[test]
fn a_close_is_final() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    let mut done = incident(1);
    done.closed = closed(5_000, "idle");
    f.store.record_incident(&done, None).unwrap().unwrap();
    assert_eq!(get(&f, 1).incident.closed, closed(5_000, "idle"));
    // An open state or another close does not undo it.
    assert_eq!(f.store.record_incident(&incident(1), None).unwrap(), None);
    let mut other = incident(1);
    other.closed = closed(6_000, "full");
    assert_eq!(f.store.record_incident(&other, None).unwrap(), None);
    assert_eq!(get(&f, 1).incident.closed, closed(5_000, "idle"));
}

#[test]
fn a_new_link_is_a_change_and_an_alert_keeps_its_incident() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    let before = get(&f, 1).changed;
    let after = f
        .store
        .record_incident(&incident(1), Some(key(3)))
        .unwrap()
        .unwrap();
    assert!(after > before);
    assert_eq!(get(&f, 1).alerts, [key(1), key(3)]);
    // Alert 3 cannot move to incident 2.
    f.store.record_incident(&incident(2), Some(key(2))).unwrap();
    assert_eq!(
        f.store.record_incident(&incident(2), Some(key(3))).unwrap(),
        None
    );
    assert_eq!(get(&f, 2).alerts, [key(2)]);
    assert_eq!(get(&f, 1).alerts, [key(1), key(3)]);
}

#[test]
fn linking_an_unknown_alert_writes_nothing() {
    let mut f = fixture();
    let err = f
        .store
        .record_incident(&incident(1), Some(key(99)))
        .unwrap_err();
    assert!(matches!(err, Error::NotFound(k) if k == key(99)), "{err}");
    assert_eq!(f.store.get_incident(key(1)).unwrap(), None);
    assert_eq!(counter(&f.dir), 5);
}

#[test]
fn one_cursor_catches_up_on_alerts_and_incidents() {
    let mut f = fixture();
    let cursor = ChangeSeq::new(5);
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    f.store.record_incident(&incident(2), Some(key(2))).unwrap();
    f.store
        .update_alert(key(4), NonZeroU32::new(2).unwrap(), wall(9_000))
        .unwrap();
    f.store.record_incident(&incident(1), Some(key(3))).unwrap();
    let ids = |list: Vec<StoredIncident>| {
        list.iter()
            .map(|i| (i.incident.id.event_id.get(), i.changed.get()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(f.store.list_incident_changes(Some(cursor), 100).unwrap()),
        [(2, 7), (1, 9)]
    );
    assert_eq!(
        ids(f.store.list_incident_changes(None, 100).unwrap()),
        [(2, 7), (1, 9)]
    );
    let alerts: Vec<u64> = f
        .store
        .list_alert_changes(Some(cursor), 100)
        .unwrap()
        .iter()
        .map(|a| a.changed.get())
        .collect();
    assert_eq!(alerts, [8]);
    assert_eq!(
        ids(f
            .store
            .list_incident_changes(Some(ChangeSeq::new(7)), 100)
            .unwrap()),
        [(1, 9)]
    );
    // The listed incident carries its alerts.
    let listed = f.store.list_incident_changes(None, 1).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].alerts, [key(2)]);
    assert!(f.store.list_incident_changes(None, 0).unwrap().is_empty());
    assert!(
        f.store
            .list_incident_changes(Some(ChangeSeq::new(u64::MAX)), 10)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_page_holds_at_most_the_page_maximum() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let mut store = Store::open(&dir).unwrap();
    let total = u64::try_from(INCIDENT_PAGE_MAX).unwrap() + 1;
    for id in 1..=total {
        store.record_incident(&incident(id), None).unwrap();
    }
    let page = store.list_incident_changes(None, usize::MAX).unwrap();
    assert_eq!(page.len(), INCIDENT_PAGE_MAX);
    let rest = store
        .list_incident_changes(Some(page[INCIDENT_PAGE_MAX - 1].changed), usize::MAX)
        .unwrap();
    assert_eq!(rest.len(), 1);
}

#[test]
fn a_restart_closes_the_open_incidents() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    let mut done = incident(2);
    done.closed = closed(3_000, "idle");
    f.store.record_incident(&done, Some(key(2))).unwrap();
    f.store.record_incident(&incident(3), Some(key(3))).unwrap();
    let before = counter(&f.dir);
    assert_eq!(f.store.close_open_incidents(wall(7_000)).unwrap(), 2);
    assert_eq!(counter(&f.dir), before + 2);
    for id in [1, 3] {
        let stored = get(&f, id);
        assert_eq!(stored.incident.closed, closed(7_000, RESTART_REASON));
        assert!(stored.changed.get() > before);
    }
    assert_eq!(get(&f, 2).incident.closed, closed(3_000, "idle"));
    assert_eq!(f.store.close_open_incidents(wall(8_000)).unwrap(), 0);
    assert_eq!(counter(&f.dir), before + 2);
}

#[test]
fn alerts_that_lost_their_incident_get_one_back_and_health_alerts_none() {
    let mut f = fixture();
    // 1 opened incident 1 and 2 joined it; only 1's link is stored.
    let mut opened = incident(1);
    opened.severity = Severity::High;
    f.store.record_incident(&opened, Some(key(1))).unwrap();
    // 3 opened incident 3, whose link was lost.
    f.store.record_incident(&incident(3), None).unwrap();
    // 4's incident write never happened; 5 is linked.
    f.store.record_incident(&incident(5), Some(key(5))).unwrap();
    let mut health = alert(6);
    if let EventPayload::AlertRaise(a) = &mut health.payload {
        a.rule_id = NameText::from("agent:queue-loss");
    }
    f.store.store_alert(&health, &[]).unwrap();
    let before = counter(&f.dir);

    let done = f.store.recover_unlinked_alerts(wall(9_000), 2).unwrap();
    assert_eq!(
        done,
        UnlinkedRecovery {
            linked: 1,
            split: 1,
            left: 1,
        },
        "oldest first, at most 2: alert 2 split, alert 3 relinked, 4 left"
    );
    let done = f.store.recover_unlinked_alerts(wall(9_000), 2).unwrap();
    assert_eq!(
        done,
        UnlinkedRecovery {
            linked: 0,
            split: 1,
            left: 0,
        }
    );
    assert_eq!(get(&f, 3).alerts, [key(3)]);
    assert_eq!(get(&f, 3).incident, incident(3), "only the link changed");
    assert_eq!(get(&f, 1).alerts, [key(1)], "2 does not join by guess");
    assert_eq!(get(&f, 1).incident, opened);
    for id in [2, 4] {
        let own = get(&f, id);
        let stored = f.store.get_alert(key(id)).unwrap().unwrap().alert;
        assert_eq!(own.alerts, [key(id)]);
        assert_eq!(
            own.incident,
            IncidentRecord {
                id: key(id),
                severity: Severity::Medium,
                first_seen: stored.first_seen,
                last_seen: stored.last_seen,
                root: Some(ProcessKey::new(4242, id)),
                session: None,
                closed: closed(9_000, RECOVERED_REASON),
            }
        );
    }
    assert!(f.store.get_incident(key(6)).unwrap().is_none());
    assert_eq!(counter(&f.dir), before + 3, "one position per alert");
    assert_eq!(
        f.store.recover_unlinked_alerts(wall(9_500), 10).unwrap(),
        UnlinkedRecovery::default()
    );
    assert_eq!(counter(&f.dir), before + 3);
    // The relinked incident was open: the restart close follows.
    assert_eq!(f.store.close_open_incidents(wall(9_000)).unwrap(), 3);
}

#[test]
fn deleting_an_alert_drops_its_link_only() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    f.store.record_incident(&incident(1), Some(key(2))).unwrap();
    let conn = raw(&f.dir);
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute(
        "DELETE FROM alerts WHERE event_id = ?1",
        [(1_u64 ^ (1 << 63)).cast_signed()],
    )
    .unwrap();
    assert_eq!(get(&f, 1).alerts, [key(2)]);
}

#[test]
fn tampered_incident_rows_are_malformed() {
    let mut f = fixture();
    f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    for (sql, column) in [
        (
            "UPDATE incidents SET changed_seq = -1",
            "incidents.changed_seq",
        ),
        ("UPDATE incidents SET root_pid = -1", "incidents.root_pid"),
        (
            "UPDATE incidents SET root_start_ns = NULL",
            "incidents.root_pid",
        ),
        (
            "UPDATE incidents SET session_pid = 4294967296",
            "incidents.session_pid",
        ),
        ("UPDATE incidents SET severity = 5", "incidents.severity"),
        ("UPDATE incidents SET severity = -1", "incidents.severity"),
        (
            "UPDATE incidents SET close_reason = 'idle'",
            "incidents.closed_ns",
        ),
        ("UPDATE incidents SET boot_id = x'00'", "incidents.boot_id"),
    ] {
        let conn = raw(&f.dir);
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(sql, []).unwrap();
        // A changed id is not found by id; the list still reads it.
        if column != "incidents.boot_id" {
            let err = f.store.get_incident(key(1)).unwrap_err();
            assert!(
                matches!(err, Error::Malformed(c) if c == column),
                "{sql}: {err}"
            );
        }
        let err = f.store.list_incident_changes(None, 10).unwrap_err();
        assert!(
            matches!(err, Error::Malformed(c) if c == column),
            "{sql}: {err}"
        );
        // Put the row back for the next case.
        conn.execute("DELETE FROM incidents", []).unwrap();
        f.store.record_incident(&incident(1), Some(key(1))).unwrap();
    }
}

/// The alert's latest change position, as stored.
fn changed(store: &Store, id: u64) -> ChangeSeq {
    store.get_alert(key(id)).unwrap().unwrap().alert.changed
}

/// The `next` of an unfiltered page after `after` that lists no alert.
fn end_after(store: &Store, after: Option<ChangeSeq>) -> ChangeSeq {
    let page = store
        .list_alert_change_page(&AlertChangeQuery {
            after,
            acknowledged: None,
            limit: 10,
        })
        .unwrap();
    assert!(page.alerts.is_empty(), "no alert after {after:?}");
    page.next
}

#[test]
fn last_change_is_the_shared_counter_through_every_kind_of_change() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    let mut store = Store::open(&dir).unwrap();
    let empty = store.last_change().unwrap();
    assert_eq!(empty.get(), counter(&dir));
    assert_eq!(end_after(&store, None), empty);

    store.store_alert(&alert(1), &[]).unwrap();
    let stored = changed(&store, 1);
    assert!(stored > empty);
    assert_eq!(store.last_change().unwrap(), stored);

    // An incident change: a gap in the alerts' positions.
    let incident_at = store.record_incident(&incident(1), Some(key(1))).unwrap();
    let incident_at = incident_at.expect("the incident changed");
    assert!(incident_at > stored);
    assert_eq!(store.last_change().unwrap(), incident_at);
    assert_eq!(changed(&store, 1), stored, "the alert did not change");
    assert_eq!(end_after(&store, Some(stored)), incident_at);

    let by = User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from("admin")),
    };
    assert!(store.acknowledge_alert(key(1), &by, wall(3_000)).unwrap());
    let acked = changed(&store, 1);
    assert!(acked > incident_at);
    assert_eq!(store.last_change().unwrap(), acked);
    // Acknowledging again changes nothing and takes no position.
    assert!(!store.acknowledge_alert(key(1), &by, wall(4_000)).unwrap());
    assert_eq!(store.last_change().unwrap(), acked);
    assert_eq!(changed(&store, 1), acked);

    let reopen = store
        .update_alert(key(1), NonZeroU32::new(2).unwrap(), wall(5_000))
        .unwrap()
        .unwrap();
    assert!(reopen.reopened);
    assert!(reopen.changed > acked);
    assert_eq!(changed(&store, 1), reopen.changed);
    assert_eq!(store.last_change().unwrap(), reopen.changed);
    assert_eq!(store.last_change().unwrap().get(), counter(&dir));

    drop(store);
    let store = Store::open(&dir).unwrap();
    assert_eq!(store.last_change().unwrap(), reopen.changed, "persisted");
}
