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
    Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence,
    FileEvent, HostId, List, MonoTime, NameText, PathText, ProcessKey, ProcessRef, Severity,
    TitleText, User, UserId, WallTime,
};
use syte_store::{
    AlertChangeQuery, AlertQuery, IncidentClose, IncidentRecord, NewAllowlistEntry, Pruned,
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
