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
pub(crate) const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_initial.sql")];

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
