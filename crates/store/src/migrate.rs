//! Schema migrations.
//!
//! The schema version is `PRAGMA user_version`, a 32-bit field in the
//! database header. It needs no table, so it can be read before any schema
//! exists, and it is written inside the migration's own transaction: the
//! schema change and the new version commit together or not at all. A
//! version table would hold the same number with one more thing to keep
//! consistent.
//!
//! `PRAGMA application_id` marks the file as a store database, set with the
//! first migration. A file with another application id, or with tables but
//! no version, is refused as [`Error::NotAStore`].
//!
//! Migration `n` (1-based) is `MIGRATIONS[n - 1]` and moves the schema from
//! version `n - 1` to `n`. Each runs once, in order, in its own `IMMEDIATE`
//! transaction that first re-reads the version, so two processes opening the
//! same file cannot both apply it. A migration that fails is rolled back and
//! the database keeps the previous version. A database with a version above
//! `MIGRATIONS.len()` was written by a newer build: it is refused as
//! [`Error::TooNew`] before anything writes to it.
//!
//! Migrations are append-only once merged to `main`: never edit or reorder
//! one; change the schema with a new migration. A migration must not
//! contain transaction control (`BEGIN`, `COMMIT`, `SAVEPOINT`) or pragmas
//! that do not work inside a transaction (`journal_mode`, `foreign_keys`).

use rusqlite::{Connection, TransactionBehavior};

use crate::{Error, Result};

/// The `application_id` of a store database: `amst` in ASCII. Never change
/// it.
pub(crate) const APPLICATION_ID: i32 = 0x616d_7374;

/// The migrations, oldest first. Append-only.
pub(crate) const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_initial.sql"),
    include_str!("../migrations/0002_alert_changes.sql"),
    include_str!("../migrations/0003_allowlist_rule.sql"),
    include_str!("../migrations/0004_incidents.sql"),
    include_str!("../migrations/0005_alert_ack_change.sql"),
    include_str!("../migrations/0006_network.sql"),
];

/// The schema version of the database. Refuses a file that is not a store
/// database and one newer than `known` migrations. Only reads.
pub(crate) fn version(conn: &Connection, known: usize) -> Result<u32> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if app != i64::from(APPLICATION_ID) {
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if app != 0 || version != 0 || objects != 0 {
            return Err(Error::NotAStore);
        }
        return Ok(0);
    }
    let version = u32::try_from(version).map_err(|_| Error::NotAStore)?;
    let known = u32::try_from(known).unwrap_or(u32::MAX);
    if version > known {
        return Err(Error::TooNew {
            found: version,
            known,
        });
    }
    Ok(version)
}

/// Applies the migrations the database does not have yet, each in its own
/// transaction.
pub(crate) fn migrate(conn: &mut Connection, migrations: &[&str]) -> Result<()> {
    let current = version(conn, migrations.len())?;
    for (target, sql) in (1u32..).zip(migrations) {
        if target <= current {
            continue;
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if version(&tx, migrations.len())? >= target {
            continue;
        }
        tx.execute_batch(sql).map_err(|source| Error::Migration {
            version: target,
            source,
        })?;
        if target == 1 {
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        }
        tx.pragma_update(None, "user_version", target)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::Store;
    use crate::support::TempDir;

    const M1: &str = "CREATE TABLE t1 (x INTEGER NOT NULL) STRICT; INSERT INTO t1 VALUES (1);";
    const M2: &str = "CREATE TABLE t2 (y TEXT) STRICT; ALTER TABLE t1 ADD COLUMN z INTEGER;";
    const FAILS: &str = "CREATE TABLE t3 (y TEXT) STRICT; INSERT INTO missing VALUES (1);";

    fn raw(dir: &Path) -> Connection {
        Connection::open(dir.join("store.db")).unwrap()
    }

    fn pragma(dir: &Path, name: &str) -> i64 {
        raw(dir)
            .pragma_query_value(None, name, |row| row.get(0))
            .unwrap()
    }

    fn tables(dir: &Path) -> Vec<String> {
        let conn = raw(dir);
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .map(|name| name.unwrap())
            .collect()
    }

    #[test]
    fn a_fresh_database_reaches_the_latest_version() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        assert_eq!(pragma(&dir, "user_version"), 2);
        assert_eq!(pragma(&dir, "application_id"), i64::from(APPLICATION_ID));
        assert_eq!(tables(&dir), ["t1", "t2"]);
    }

    #[test]
    fn reopening_applies_nothing() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        let rows: i64 = raw(&dir)
            .query_row("SELECT count(*) FROM t1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "M1 ran once");
        assert_eq!(pragma(&dir, "user_version"), 2);
    }

    #[test]
    fn an_older_database_migrates_and_keeps_its_data() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[M1]).unwrap());
        raw(&dir).execute("INSERT INTO t1 VALUES (7)", []).unwrap();
        assert_eq!(pragma(&dir, "user_version"), 1);
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        assert_eq!(pragma(&dir, "user_version"), 2);
        let sum: i64 = raw(&dir)
            .query_row("SELECT sum(x) FROM t1 WHERE z IS NULL", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(sum, 8);
    }

    #[test]
    fn a_newer_database_is_refused_and_not_modified() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        let before = fs::read(dir.join("store.db")).unwrap();
        let err = Store::open_with(&dir, &[M1]).unwrap_err();
        assert!(matches!(err, Error::TooNew { found: 2, known: 1 }), "{err}");
        assert_eq!(fs::read(dir.join("store.db")).unwrap(), before);
        assert_eq!(pragma(&dir, "user_version"), 2);
    }

    #[test]
    fn a_failing_migration_rolls_back() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        let err = Store::open_with(&dir, &[M1, FAILS]).unwrap_err();
        assert!(matches!(err, Error::Migration { version: 2, .. }), "{err}");
        assert_eq!(pragma(&dir, "user_version"), 1);
        assert_eq!(tables(&dir), ["t1"]);
        drop(Store::open_with(&dir, &[M1, M2]).unwrap());
        assert_eq!(pragma(&dir, "user_version"), 2);
    }

    #[test]
    fn a_failing_first_migration_leaves_an_empty_database() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        let err = Store::open_with(&dir, &[FAILS]).unwrap_err();
        assert!(matches!(err, Error::Migration { version: 1, .. }), "{err}");
        assert_eq!(pragma(&dir, "user_version"), 0);
        assert_eq!(pragma(&dir, "application_id"), 0);
        assert!(tables(&dir).is_empty());
    }

    mod real {
        use std::num::NonZeroU32;

        use syte_common::{
            Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence,
            HostId, List, MonoTime, NameText, ProcessKey, ProcessRef, Severity, TitleText, User,
            WallTime,
        };

        use super::*;
        use crate::sql::u64_to_sql;
        use crate::{AlertChangePage, AlertChangeQuery, ChangeSeq, Store};

        const BOOT: BootId = BootId::from_bytes([5; 16]);

        fn key(id: u64) -> EventKey {
            EventKey {
                boot_id: BOOT,
                event_id: EventId::new(id),
            }
        }

        fn alert(id: u64) -> Event {
            Event {
                event_id: EventId::new(id),
                boot_id: BOOT,
                host_id: HostId::from_bytes([6; 16]),
                ts_mono_ns: MonoTime::from_nanos(id),
                ts_wall: WallTime::from_unix_nanos(100 + id),
                proc: Some(ProcessRef::new(ProcessKey::new(1, id))),
                payload: EventPayload::AlertRaise(Alert {
                    rule_id: NameText::from("LNX-TEST-0001"),
                    title: TitleText::from("t"),
                    category: Category::Behavior,
                    severity: Severity::Low,
                    confidence: Confidence::Low,
                    attack: List::new(),
                    count: NonZeroU32::MIN,
                    evidence: Evidence::default(),
                }),
            }
        }

        /// Writes an alert row as the version 1 store did.
        fn insert_v1(dir: &Path, id: u64) {
            let json = serde_json::to_string(&alert(id)).unwrap();
            let seen = u64_to_sql(100 + id);
            raw(dir)
                .execute(
                    "INSERT INTO alerts (boot_id, event_id, rule_id, title, category, severity, \
                     confidence, count, pid, proc_start_ns, first_seen_ns, last_seen_ns, event) \
                     VALUES (?1, ?2, CAST('LNX-TEST-0001' AS BLOB), CAST('t' AS BLOB), 'behavior', 1, 0, 1, 1, ?3, ?4, ?4, ?5)",
                    rusqlite::params![
                        &BOOT.as_bytes()[..],
                        u64_to_sql(id),
                        u64_to_sql(id),
                        seen,
                        json
                    ],
                )
                .unwrap();
        }

        /// A version 1 database made by the real migration 1, with alerts
        /// 1 and 2 and a deleted alert 3.
        fn version_1(dir: &Path) {
            drop(Store::open_with(dir, &MIGRATIONS[..1]).unwrap());
            for id in 1..=3 {
                insert_v1(dir, id);
            }
            raw(dir)
                .execute("DELETE FROM alerts WHERE event_id = ?1", [u64_to_sql(3)])
                .unwrap();
            assert_eq!(pragma(dir, "user_version"), 1);
        }

        fn counter(dir: &Path) -> i64 {
            raw(dir)
                .query_row("SELECT last_seq FROM alert_change_counter", [], |row| {
                    row.get(0)
                })
                .unwrap()
        }

        fn columns(dir: &Path) -> Vec<String> {
            let conn = raw(dir);
            let mut stmt = conn
                .prepare("SELECT name FROM pragma_table_info('alerts') ORDER BY cid")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|name| name.unwrap())
                .collect()
        }

        #[test]
        fn a_version_1_database_with_alerts_migrates() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            version_1(&dir);
            let mut store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            assert_eq!(counter(&dir), 3, "above the deleted alert's seq");

            let listed = store.list_alert_changes(None, 10).unwrap();
            let rows: Vec<(u64, u64, u64)> = listed
                .iter()
                .map(|a| (a.seq.get(), a.changed.get(), a.event.event_id.get()))
                .collect();
            assert_eq!(
                rows,
                [(1, 1, 1), (2, 2, 2)],
                "changed_seq backfilled from seq"
            );
            for (stored, id) in listed.iter().zip(1..) {
                assert_eq!(stored.event, alert(id));
                assert_eq!(stored.first_seen, WallTime::from_unix_nanos(100 + id));
                assert_eq!(stored.last_seen, WallTime::from_unix_nanos(100 + id));
            }

            // New writes continue above every old position.
            store.store_alert(&alert(4), &[]).unwrap();
            let new = store.get_alert(key(4)).unwrap().unwrap().alert;
            assert_eq!((new.seq.get(), new.changed.get()), (4, 4));
            let change = store
                .update_alert(
                    key(1),
                    NonZeroU32::new(2).unwrap(),
                    WallTime::from_unix_nanos(500),
                )
                .unwrap()
                .unwrap();
            assert_eq!(change.changed, ChangeSeq::new(5));
            let by = User {
                id: None,
                name: Some(NameText::from("root")),
            };
            assert!(
                store
                    .acknowledge_alert(key(2), &by, WallTime::from_unix_nanos(600))
                    .unwrap()
            );
            assert_eq!(
                store.get_alert(key(2)).unwrap().unwrap().alert.changed,
                ChangeSeq::new(6)
            );
            drop(store);

            // Reopening applies nothing.
            drop(Store::open(&dir).unwrap());
            assert_eq!(pragma(&dir, "user_version"), 6);
            assert_eq!(counter(&dir), 6);
        }

        #[test]
        fn an_empty_version_1_database_starts_changes_at_1() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            drop(Store::open_with(&dir, &MIGRATIONS[..1]).unwrap());
            let mut store = Store::open(&dir).unwrap();
            assert_eq!(counter(&dir), 0);
            store.store_alert(&alert(1), &[]).unwrap();
            assert_eq!(
                store.get_alert(key(1)).unwrap().unwrap().alert.changed,
                ChangeSeq::new(1)
            );
        }

        #[test]
        fn a_version_5_store_gains_empty_history_without_losing_alerts() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            let mut old = Store::open_with(&dir, &MIGRATIONS[..5]).unwrap();
            old.store_alert(&alert(1), &[]).unwrap();
            let pages = change_pages(&old);
            drop(old);
            assert_eq!(pragma(&dir, "user_version"), 5);
            assert!(!tables(&dir).iter().any(|name| name == "network_history"));

            let store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            assert_eq!(change_pages(&store), pages);
            let count: i64 = raw(&dir)
                .query_row("SELECT count(*) FROM network_history", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0);
        }

        #[test]
        fn a_version_7_database_is_refused_and_not_modified() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            let future = [
                MIGRATIONS[0],
                MIGRATIONS[1],
                MIGRATIONS[2],
                MIGRATIONS[3],
                MIGRATIONS[4],
                MIGRATIONS[5],
                "CREATE TABLE t7 (x INTEGER) STRICT;",
            ];
            drop(Store::open_with(&dir, &future).unwrap());
            let before = fs::read(dir.join("store.db")).unwrap();
            let err = Store::open(&dir).unwrap_err();
            assert!(matches!(err, Error::TooNew { found: 7, known: 6 }), "{err}");
            assert_eq!(fs::read(dir.join("store.db")).unwrap(), before);
        }

        #[test]
        fn a_version_3_database_gains_incidents_on_the_shared_counter() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            let mut old = Store::open_with(&dir, &MIGRATIONS[..3]).unwrap();
            old.store_alert(&alert(1), &[]).unwrap();
            drop(old);
            let mut store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            let incident = crate::IncidentRecord {
                id: key(1),
                severity: Severity::Low,
                first_seen: WallTime::from_unix_nanos(101),
                last_seen: WallTime::from_unix_nanos(101),
                root: Some(ProcessKey::new(1, 1)),
                session: None,
                closed: None,
            };
            let changed = store.record_incident(&incident, Some(key(1))).unwrap();
            assert_eq!(changed, Some(ChangeSeq::new(2)), "after the alert's 1");
            let stored = store.get_incident(key(1)).unwrap().unwrap();
            assert_eq!((stored.incident, stored.alerts), (incident, vec![key(1)]));
        }

        fn alert_indices(dir: &Path) -> Vec<String> {
            let conn = raw(dir);
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_schema WHERE type = 'index' \
                     AND tbl_name = 'alerts' AND sql IS NOT NULL ORDER BY name",
                )
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|name| name.unwrap())
                .collect()
        }

        /// Unfiltered, unacknowledged and acknowledged change pages.
        fn change_pages(store: &Store) -> Vec<AlertChangePage> {
            [None, Some(false), Some(true)]
                .into_iter()
                .map(|acknowledged| {
                    store
                        .list_alert_change_page(&AlertChangeQuery {
                            after: None,
                            acknowledged,
                            limit: 10,
                        })
                        .unwrap()
                })
                .collect()
        }

        #[test]
        fn a_version_4_database_keeps_alerts_and_audit_and_gains_the_ack_index() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            let mut old = Store::open_with(&dir, &MIGRATIONS[..4]).unwrap();
            for id in 1..=4 {
                old.store_alert(&alert(id), &[]).unwrap();
            }
            let by = User {
                id: None,
                name: Some(NameText::from("root")),
            };
            for (id, at) in [(1, 600), (2, 601)] {
                assert!(
                    old.acknowledge_alert(key(id), &by, WallTime::from_unix_nanos(at))
                        .unwrap()
                );
            }
            let change = old
                .update_alert(
                    key(1),
                    NonZeroU32::new(2).unwrap(),
                    WallTime::from_unix_nanos(700),
                )
                .unwrap()
                .unwrap();
            assert!(change.reopened);
            let pages = change_pages(&old);
            let history = old.alert_history(key(1), 16).unwrap().unwrap();
            drop(old);
            assert_eq!(pragma(&dir, "user_version"), 4);
            assert!(!alert_indices(&dir).contains(&"alerts_by_ack_change".to_owned()));

            let store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            assert_eq!(
                alert_indices(&dir),
                ["alerts_by_ack_change", "alerts_by_change"]
            );
            assert_eq!(change_pages(&store), pages);
            assert_eq!(store.alert_history(key(1), 16).unwrap().unwrap(), history);
            let ids = |page: &AlertChangePage| -> Vec<(u64, bool)> {
                page.alerts
                    .iter()
                    .map(|a| (a.alert.event.event_id.get(), a.reopened))
                    .collect()
            };
            assert_eq!(
                ids(&pages[0]),
                [(3, false), (4, false), (2, false), (1, true)]
            );
            assert_eq!(ids(&pages[1]), [(3, false), (4, false), (1, true)]);
            assert_eq!(ids(&pages[2]), [(2, false)]);
            assert!(pages.iter().all(|p| p.next == ChangeSeq::new(7)));
            let actions: Vec<String> = history.records.into_iter().map(|r| r.action).collect();
            assert_eq!(actions, ["alert.acknowledge", "alert.reopen"]);
            let audit: i64 = raw(&dir)
                .query_row("SELECT count(*) FROM action_audit", [], |row| row.get(0))
                .unwrap();
            assert_eq!(audit, 3);
        }

        #[test]
        fn a_version_2_allowlist_entry_applies_to_every_rule_after_3() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            drop(Store::open_with(&dir, &MIGRATIONS[..2]).unwrap());
            raw(&dir)
                .execute(
                    "INSERT INTO allowlists (scope, value, expires_ns, added_ns, added_by, reason) \
                     VALUES ('path', CAST('/opt/tool' AS BLOB), NULL, ?1, '{\"id\":\"0\"}', 'r')",
                    [u64_to_sql(7)],
                )
                .unwrap();
            let store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            let listed = store.list_allowlist_entries().unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].value, b"/opt/tool");
            assert_eq!(listed[0].rule, None);
            assert_eq!(listed[0].added, WallTime::from_unix_nanos(7));
        }

        #[test]
        fn an_interrupted_migration_2_leaves_version_1_intact() {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            version_1(&dir);
            let failing = format!("{}\nINSERT INTO missing VALUES (1);", MIGRATIONS[1]);
            let err = Store::open_with(&dir, &[MIGRATIONS[0], failing.as_str()]).unwrap_err();
            assert!(matches!(err, Error::Migration { version: 2, .. }), "{err}");
            assert_eq!(pragma(&dir, "user_version"), 1);
            assert!(!columns(&dir).contains(&"changed_seq".to_owned()));
            assert!(!tables(&dir).contains(&"alert_change_counter".to_owned()));
            let alerts: i64 = raw(&dir)
                .query_row("SELECT count(*) FROM alerts", [], |row| row.get(0))
                .unwrap();
            assert_eq!(alerts, 2);
            // The real migration still applies afterwards.
            let store = Store::open(&dir).unwrap();
            assert_eq!(pragma(&dir, "user_version"), 6);
            assert_eq!(store.list_alert_changes(None, 10).unwrap().len(), 2);
        }
    }

    #[test]
    fn a_foreign_database_is_refused() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[]).unwrap());
        raw(&dir).execute_batch("CREATE TABLE other (a);").unwrap();
        let err = Store::open_with(&dir, &[M1]).unwrap_err();
        assert!(matches!(err, Error::NotAStore), "{err}");

        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open_with(&dir, &[]).unwrap());
        raw(&dir)
            .pragma_update(None, "application_id", 0x1234)
            .unwrap();
        let err = Store::open_with(&dir, &[M1]).unwrap_err();
        assert!(matches!(err, Error::NotAStore), "{err}");
    }
}
