//! Alert state queries: change pages filtered by acknowledgement, the
//! reopened state and the bounded audit history of one alert.
#![cfg(test)]

mod support;

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use antimalware_common::{
    Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence, HostId,
    List, MonoTime, NameText, ProcessKey, ProcessRef, Severity, TitleText, User, UserId, WallTime,
};
use antimalware_store::{
    ALERT_AUDIT_MAX, ALERT_PAGE_MAX, AlertChangeQuery, AlertHistory, ChangeSeq, ConditionalAck,
    Error, Store,
};
use rusqlite::{Connection, params};
use support::TempDir;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

fn key_on(boot: BootId, id: u64) -> EventKey {
    EventKey {
        boot_id: boot,
        event_id: EventId::new(id),
    }
}

fn key(id: u64) -> EventKey {
    key_on(BOOT, id)
}

fn alert_event(boot: BootId, id: u64) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: boot,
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
            evidence: Evidence::default(),
        }),
    }
}

fn wall(ns: u64) -> WallTime {
    WallTime::from_unix_nanos(ns)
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

/// The column form of a u64 (src/sql.rs): top bit flipped, as i64.
fn u64_sql(value: u64) -> i64 {
    (value ^ (1 << 63)).cast_signed()
}

fn store(f: &mut Fixture, k: EventKey) {
    f.store
        .store_alert(&alert_event(k.boot_id, k.event_id.get()), &[])
        .unwrap();
}

fn ack(f: &mut Fixture, k: EventKey, by: &str, at: u64) -> bool {
    f.store
        .acknowledge_alert(k, &operator(by), wall(at))
        .unwrap()
}

/// A dedupe repeat; whether it reopened the alert.
fn repeat(f: &mut Fixture, k: EventKey, count: u32, at: u64) -> bool {
    f.store
        .update_alert(k, NonZeroU32::new(count).unwrap(), wall(at))
        .unwrap()
        .unwrap()
        .reopened
}

/// One page as (event id, acknowledged, reopened) and its next cursor.
fn page(
    f: &Fixture,
    after: Option<ChangeSeq>,
    acknowledged: Option<bool>,
    limit: usize,
) -> (Vec<(u64, bool, bool)>, ChangeSeq) {
    let page = f
        .store
        .list_alert_change_page(&AlertChangeQuery {
            after,
            acknowledged,
            limit,
        })
        .unwrap();
    let items = page
        .alerts
        .iter()
        .map(|a| {
            (
                a.alert.event.event_id.get(),
                a.alert.acknowledged.is_some(),
                a.reopened,
            )
        })
        .collect();
    (items, page.next)
}

/// The history as (action, actor kind, user name, at) and the flags.
fn history(f: &Fixture, k: EventKey, limit: usize) -> Option<(Vec<Record>, bool, bool)> {
    let AlertHistory {
        reopened,
        records,
        truncated,
    } = f.store.alert_history(k, limit).unwrap()?;
    assert!(records.windows(2).all(|w| w[0].seq < w[1].seq));
    let records = records
        .into_iter()
        .map(|r| {
            let name = r
                .actor_user
                .and_then(|u| u.name)
                .map(|n| n.to_string_lossy().into_owned());
            (r.action, r.actor_kind, name, r.at.as_unix_nanos())
        })
        .collect();
    Some((records, reopened, truncated))
}

type Record = (String, String, Option<String>, u64);

fn acked_by(name: &str, at: u64) -> Record {
    (
        "alert.acknowledge".into(),
        "operator".into(),
        Some(name.into()),
        at,
    )
}

fn reopen_at(at: u64) -> Record {
    ("alert.reopen".into(), "agent".into(), None, at)
}

#[test]
fn a_filter_applies_before_the_limit_and_the_cursor_passes_skipped_alerts() {
    let mut f = fixture();
    for id in 10..15 {
        store(&mut f, key(id));
    }
    assert!(ack(&mut f, key(10), "admin", 100));
    assert!(ack(&mut f, key(11), "admin", 101));
    assert!(repeat(&mut f, key(10), 2, 200));
    // Change order now: 12, 13, 14, 11 (acknowledged), 10 (reopened).

    let (all, last) = page(&f, None, None, 100);
    assert_eq!(
        all,
        [
            (12, false, false),
            (13, false, false),
            (14, false, false),
            (11, true, false),
            (10, false, true),
        ]
    );
    let old: Vec<u64> = f
        .store
        .list_alert_changes(None, 100)
        .unwrap()
        .iter()
        .map(|a| a.event.event_id.get())
        .collect();
    assert_eq!(old, [12, 13, 14, 11, 10]);
    let changed: Vec<ChangeSeq> = f
        .store
        .list_alert_change_page(&AlertChangeQuery::default())
        .unwrap()
        .alerts
        .iter()
        .map(|a| a.alert.changed)
        .collect();
    assert_eq!(last, changed[4]);

    // Three unacknowledged alerts come first; a page of one still finds 11.
    let (acked, next) = page(&f, None, Some(true), 1);
    assert_eq!(acked, [(11, true, false)]);
    assert_eq!(next, changed[3]);
    // Nothing acknowledged after it; the cursor moves past alert 10.
    let (rest, next) = page(&f, Some(next), Some(true), 1);
    assert!(rest.is_empty());
    assert_eq!(next, last);

    let (open, next) = page(&f, None, Some(false), 2);
    assert_eq!(open, [(12, false, false), (13, false, false)]);
    assert_eq!(next, changed[1]);
    let (open, next) = page(&f, Some(next), Some(false), 2);
    assert_eq!(open, [(14, false, false), (10, false, true)]);
    assert_eq!(next, changed[4]);
    let (open, next) = page(&f, Some(next), Some(false), 2);
    assert!(open.is_empty());
    assert_eq!(next, last);

    // A limit of 0 reads nothing and keeps the cursor; a cursor beyond
    // every position never moves back.
    let (none, next) = page(&f, Some(changed[1]), Some(false), 0);
    assert!(none.is_empty());
    assert_eq!(next, changed[1]);
    let beyond = ChangeSeq::new(u64::MAX);
    let (none, next) = page(&f, Some(beyond), None, 10);
    assert!(none.is_empty());
    assert_eq!(next, beyond);
}

#[test]
fn filtered_paging_lists_every_match_once_in_change_order() {
    let mut f = fixture();
    for id in 0..30 {
        store(&mut f, key(id));
    }
    for id in (0..30).step_by(3) {
        assert!(ack(&mut f, key(id), "admin", 100 + id));
    }
    for id in (0..30).step_by(6) {
        assert!(repeat(&mut f, key(id), 2, 200 + id));
    }
    let (all, _) = page(&f, None, None, 100);
    let expected: Vec<(u64, bool, bool)> = all.iter().copied().filter(|a| !a.1).collect();
    assert_eq!(expected.len(), 25);

    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let (items, next) = page(&f, after, Some(false), 4);
        assert!(items.len() <= 4);
        if items.is_empty() {
            break;
        }
        seen.extend(items);
        after = Some(next);
    }
    assert_eq!(seen, expected);
    assert_eq!(seen.iter().filter(|a| a.2).count(), 5);
}

#[test]
fn a_filtered_page_is_capped() {
    let mut f = fixture();
    for id in 0..=u64::try_from(ALERT_PAGE_MAX).unwrap() {
        store(&mut f, key(id));
    }
    let page = f
        .store
        .list_alert_change_page(&AlertChangeQuery {
            after: None,
            acknowledged: Some(false),
            limit: usize::MAX,
        })
        .unwrap();
    assert_eq!(page.alerts.len(), ALERT_PAGE_MAX);
    assert_eq!(page.next, page.alerts.last().unwrap().alert.changed);
}

#[test]
fn acknowledge_reopen_and_reacknowledge_are_audited_transitions() {
    let mut f = fixture();
    store(&mut f, key(10));
    assert_eq!(history(&f, key(10), 16), Some((vec![], false, false)));

    assert!(ack(&mut f, key(10), "admin", 500));
    assert!(!ack(&mut f, key(10), "other", 501), "idempotent");
    assert_eq!(
        history(&f, key(10), 16),
        Some((vec![acked_by("admin", 500)], false, false))
    );

    // A stale repeat changes nothing; a new one reopens. The reopen is at
    // an earlier wall time than the acknowledgement: order is the audit's.
    assert_eq!(
        f.store
            .update_alert(key(10), NonZeroU32::MIN, wall(900))
            .unwrap(),
        None
    );
    assert!(repeat(&mut f, key(10), 2, 200));
    assert!(!repeat(&mut f, key(10), 3, 300), "already open");
    assert_eq!(
        history(&f, key(10), 16),
        Some((vec![acked_by("admin", 500), reopen_at(200)], true, false))
    );
    assert_eq!(page(&f, None, None, 10).0, [(10, false, true)]);
    assert_eq!(page(&f, None, Some(false), 10).0, [(10, false, true)]);
    assert!(page(&f, None, Some(true), 10).0.is_empty());

    assert!(ack(&mut f, key(10), "other", 400), "re-acknowledged");
    assert!(!ack(&mut f, key(10), "admin", 401));
    let expected = vec![
        acked_by("admin", 500),
        reopen_at(200),
        acked_by("other", 400),
    ];
    assert_eq!(history(&f, key(10), 16), Some((expected, false, false)));
    assert_eq!(page(&f, None, Some(true), 10).0, [(10, true, false)]);
    let by = f
        .store
        .get_alert(key(10))
        .unwrap()
        .unwrap()
        .alert
        .acknowledged;
    assert_eq!(by.unwrap().by, operator("other"));
}

fn stale(f: &mut Fixture, k: EventKey, expected: ChangeSeq) {
    let before = f.store.get_alert(k).unwrap().unwrap();
    let last = f.store.last_change().unwrap();
    let audit = f.store.list_action_audit(None, 16).unwrap();
    assert_eq!(
        f.store
            .acknowledge_alert_if(k, expected, &operator("other"), wall(900))
            .unwrap(),
        ConditionalAck::Stale
    );
    assert_eq!(f.store.get_alert(k).unwrap().unwrap(), before);
    assert_eq!(f.store.last_change().unwrap(), last);
    assert_eq!(page(f, Some(last), None, 10), (vec![], last));
    assert_eq!(f.store.list_action_audit(None, 16).unwrap(), audit);
}

#[test]
fn conditional_ack_checks_the_exact_key_before_taking_a_position() {
    let mut f = fixture();
    let k = key(10);
    store(&mut f, k);
    let reviewed = f.store.last_change().unwrap();
    let other = key_on(OTHER_BOOT, 10);
    store(&mut f, other);
    // Give the last alert the final SQLite integer position. Even an
    // attempted increment followed by rollback would fail in the STRICT table.
    raw(&f.dir)
        .execute(
            "UPDATE alert_change_counter SET last_seq = ?1",
            [i64::MAX - 1],
        )
        .unwrap();
    store(&mut f, key(11));
    stale(&mut f, other, reviewed);
    stale(&mut f, key(11), reviewed);
    stale(&mut f, k, ChangeSeq::new(u64::MAX));
    stale(&mut f, key(11), ChangeSeq::new(u64::MAX));
    let missing = key(12);
    let err = f
        .store
        .acknowledge_alert_if(missing, reviewed, &operator("admin"), wall(100))
        .unwrap_err();
    assert!(matches!(err, Error::NotFound(k) if k == missing));
    assert!(f.store.list_action_audit(None, 1).unwrap().is_empty());
}

#[test]
fn conditional_ack_rejects_a_repeat_prior_ack_and_reopen() {
    let mut f = fixture();
    let k = key(10);
    store(&mut f, k);
    let initial = f.store.last_change().unwrap();
    assert!(!repeat(&mut f, k, 2, 100));
    stale(&mut f, k, initial);
    let reviewed = f.store.last_change().unwrap();
    assert!(ack(&mut f, k, "admin", 200));
    stale(&mut f, k, reviewed);
    let acknowledged = f.store.last_change().unwrap();
    stale(&mut f, k, acknowledged);
    assert!(repeat(&mut f, k, 3, 300));
    stale(&mut f, k, reviewed);
    assert_eq!(
        history(&f, k, 16),
        Some((vec![acked_by("admin", 200), reopen_at(300)], true, false))
    );
}

#[test]
fn conditional_ack_uses_the_alert_revision_and_records_one_change() {
    let mut f = fixture();
    let k = key(10);
    store(&mut f, k);
    let reviewed = f.store.last_change().unwrap();
    store(&mut f, key(11));
    let last = f.store.last_change().unwrap();
    stale(&mut f, k, last);
    assert_eq!(
        f.store
            .acknowledge_alert_if(k, reviewed, &operator("admin"), wall(100))
            .unwrap(),
        ConditionalAck::Acknowledged
    );
    stale(&mut f, k, reviewed);
    assert!(!ack(&mut f, k, "other", 200));
    let next = ChangeSeq::new(last.get() + 1);
    let changes = page(&f, Some(last), None, 10);
    assert_eq!(changes, (vec![(10, true, false)], next));
    let alert = f.store.get_alert(k).unwrap().unwrap().alert;
    assert_eq!(alert.changed, next);
    let ack = alert.acknowledged.unwrap();
    assert_eq!(ack.by, operator("admin"));
    assert_eq!(ack.at, wall(100));
    assert_eq!(
        history(&f, k, 16),
        Some((vec![acked_by("admin", 100)], false, false))
    );
}

#[test]
fn history_keeps_the_latest_records_and_reopened_reads_the_whole_audit() {
    let mut f = fixture();
    store(&mut f, key(10));
    let cycles = u32::try_from(ALERT_AUDIT_MAX).unwrap() / 2 + 8;
    for n in 0..cycles {
        let at = u64::from(n) * 10;
        assert!(ack(&mut f, key(10), "admin", at));
        assert!(repeat(&mut f, key(10), n + 2, at + 5));
    }
    let total = usize::try_from(cycles).unwrap() * 2;

    let (records, reopened, truncated) = history(&f, key(10), usize::MAX).unwrap();
    assert_eq!(records.len(), ALERT_AUDIT_MAX);
    assert!(reopened && truncated);
    // The latest ALERT_AUDIT_MAX of `total`, oldest first.
    let skipped = u64::try_from(total - ALERT_AUDIT_MAX).unwrap();
    for (i, record) in (skipped..).zip(&records) {
        let at = i / 2 * 10;
        let want = if i % 2 == 0 {
            acked_by("admin", at)
        } else {
            reopen_at(at + 5)
        };
        assert_eq!(*record, want, "record {i}");
    }

    let last = u64::from(cycles - 1) * 10 + 5;
    assert_eq!(
        history(&f, key(10), 1),
        Some((vec![reopen_at(last)], true, true))
    );
    assert_eq!(history(&f, key(10), 0), Some((vec![], true, true)));

    // Reopened is false once acknowledged again, also with a short window.
    assert!(ack(&mut f, key(10), "admin", 1));
    assert_eq!(
        history(&f, key(10), 1),
        Some((vec![acked_by("admin", 1)], false, true))
    );

    store(&mut f, key(11));
    assert!(ack(&mut f, key(11), "admin", 7));
    assert!(repeat(&mut f, key(11), 2, 8));
    assert!(!history(&f, key(11), 2).unwrap().2, "exactly the limit");
    assert!(history(&f, key(11), 1).unwrap().2);
}

#[test]
fn a_history_of_16_is_the_latest_16_oldest_first() {
    let mut f = fixture();
    store(&mut f, key(10));
    // 18 records: acknowledgements at 0, 10, ..., reopens 5 after each.
    for n in 0..9 {
        let at = u64::from(n) * 10;
        assert!(ack(&mut f, key(10), "admin", at));
        assert!(repeat(&mut f, key(10), n + 2, at + 5));
    }
    let all = history(&f, key(10), 18).unwrap();
    assert_eq!(all.0.len(), 18);
    assert!(all.1 && !all.2, "all 18 fit, not truncated");
    let latest = history(&f, key(10), 16).unwrap();
    assert_eq!(latest.0, all.0[2..]);
    assert_eq!(latest.0[0], acked_by("admin", 10));
    assert_eq!(latest.0[15], reopen_at(85));
    assert!(latest.1 && latest.2, "reopened, truncated");
}

#[test]
fn history_and_reopened_state_are_isolated_by_exact_alert_key() {
    let mut f = fixture();
    let (mine, other_boot, other_id) = (key(10), key_on(OTHER_BOOT, 10), key(11));
    for k in [mine, other_boot, other_id] {
        store(&mut f, k);
    }
    assert!(ack(&mut f, mine, "admin", 1));
    assert!(ack(&mut f, other_boot, "other", 2));
    assert!(repeat(&mut f, other_boot, 2, 3));
    assert!(ack(&mut f, other_id, "third", 4));

    // Records with no alert, of another action, or of an alert not stored.
    let conn = raw(&f.dir);
    let insert = "INSERT INTO action_audit (at_ns, action, alert_boot_id, alert_event_id, \
                  actor_kind, outcome, dry_run) VALUES (?1, ?2, ?3, ?4, 'agent', 'ok', 0)";
    conn.execute(
        insert,
        params![u64_sql(5), "allowlist.add", None::<Vec<u8>>, None::<i64>],
    )
    .unwrap();
    conn.execute(
        insert,
        params![
            u64_sql(6),
            "process.kill",
            &BOOT.as_bytes()[..],
            u64_sql(10)
        ],
    )
    .unwrap();
    conn.execute(
        insert,
        params![
            u64_sql(7),
            "alert.reopen",
            &BOOT.as_bytes()[..],
            u64_sql(12)
        ],
    )
    .unwrap();

    assert_eq!(
        history(&f, mine, 16),
        Some((vec![acked_by("admin", 1)], false, false))
    );
    assert_eq!(
        history(&f, other_boot, 16),
        Some((vec![acked_by("other", 2), reopen_at(3)], true, false))
    );
    assert_eq!(
        history(&f, other_id, 16),
        Some((vec![acked_by("third", 4)], false, false))
    );
    assert_eq!(history(&f, key(12), 16), None, "no alert, no history");

    let reopened: Vec<(u64, bool)> = f
        .store
        .list_alert_change_page(&AlertChangeQuery::default())
        .unwrap()
        .alerts
        .iter()
        .map(|a| (a.alert.event.event_id.get(), a.reopened))
        .collect();
    assert_eq!(reopened, [(10, false), (10, true), (11, false)]);
}

#[test]
fn a_tampered_audit_user_is_malformed() {
    let mut f = fixture();
    store(&mut f, key(10));
    assert!(ack(&mut f, key(10), "admin", 1));
    raw(&f.dir)
        .execute("UPDATE action_audit SET actor_user = '[1]'", [])
        .unwrap();
    let err = f.store.alert_history(key(10), 16).unwrap_err();
    assert!(
        matches!(err, Error::Malformed("action_audit.actor_user")),
        "{err}"
    );
}
