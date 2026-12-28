//! Opening the database: the state directory, file permissions and the
//! connection configuration.

use std::fs::{self, DirBuilder, Metadata, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

use crate::{Error, Result};

/// The database file name in the state directory.
pub(crate) const DB_FILE: &str = "store.db";

/// Files SQLite keeps next to the database: the write-ahead log, the
/// shared-memory index and the rollback journal (only used before WAL mode
/// is set).
const SIDE_FILES: [&str; 3] = ["store.db-wal", "store.db-shm", "store.db-journal"];

/// How long a statement waits for a lock another connection holds before it
/// fails with "database is locked".
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Creates the state directory and the database file if missing and checks
/// both, plus any side files, for owner and permissions. Returns the
/// database path.
///
/// Rule: the directory must be a directory, the files regular files (not
/// symlinks), all owned by the effective uid and with no permission bit for
/// group or others. Anything else is an error, never repaired: a wider mode
/// or a foreign owner on a root-only directory means misconfiguration or
/// tampering, which an administrator must look at.
///
/// Only the last path component is created (mode `0700`); its parent must
/// exist. The database file is created with `O_CREAT | O_EXCL` and mode
/// `0600`, then set to exactly `0600` through the open descriptor, so a
/// umask cannot widen it and the file never exists with a wider mode. SQLite
/// creates the `-wal` and `-shm` files with the mode of the database file
/// (`findCreateFileMode` and `robust_open` in its unix VFS), so they are
/// `0600` as well.
pub(crate) fn prepare(dir: &Path) -> Result<PathBuf> {
    let euid = rustix::process::geteuid().as_raw();
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => set_mode(dir, 0o700)?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error(dir, source)),
    }
    let meta = fs::metadata(dir).map_err(|e| io_error(dir, e))?;
    if !meta.is_dir() {
        return Err(Error::NotADirectory(dir.to_path_buf()));
    }
    check_access(dir, &meta, euid)?;

    let db = dir.join(DB_FILE);
    check_transition(&db)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&db)
    {
        Ok(file) => file
            .set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| io_error(&db, e))?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io_error(&db, source)),
    }
    check_file(&db, euid)?;
    for name in SIDE_FILES {
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            check_file(&path, euid)?;
        }
    }
    Ok(db)
}

// An interrupted portable switch can leave SQLite files from different
// generations. Only confirmed absence permits creation or SQLite recovery.
fn check_transition(db: &Path) -> Result<()> {
    match fs::symlink_metadata(db.with_file_name(".portable-transition")) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::PortableTransitionCheckFailed),
        Ok(_) => Err(Error::PortableTransition),
    }
}

/// Checks one database file: a regular file (not followed if a symlink),
/// owned by `euid`, no access for group or others.
fn check_file(path: &Path, euid: u32) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_error(path, e))?;
    if !meta.file_type().is_file() {
        return Err(Error::NotAFile(path.to_path_buf()));
    }
    check_access(path, &meta, euid)
}

fn check_access(path: &Path, meta: &Metadata, euid: u32) -> Result<()> {
    if meta.uid() != euid {
        return Err(Error::Owner {
            path: path.to_path_buf(),
            owner: meta.uid(),
            expected: euid,
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Error::Permissions {
            path: path.to_path_buf(),
            mode: meta.mode() & 0o7777,
        });
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|e| io_error(path, e))
}

fn io_error(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Opens the prepared database file and applies the settings that must be
/// in place before anything reads the schema.
///
/// - `SQLITE_OPEN_NOFOLLOW`: the database path must not be a symlink.
/// - `SQLITE_DBCONFIG_DEFENSIVE`: SQL cannot corrupt the file on purpose
///   (writable schema, journal off, direct writes to shadow tables).
/// - `SQLITE_DBCONFIG_TRUSTED_SCHEMA` off: SQL functions and virtual tables
///   with side effects cannot run from inside the schema (views, triggers,
///   defaults, `CHECK`), so a swapped or crafted file cannot run them
///   through the store's own statements.
/// - Triggers and views off: the schema uses neither, so a file that
///   gained one is not executed.
/// - Double-quoted string literals off: a misspelled column name in the
///   store's own SQL is an error, not a string.
///
/// These protect against a damaged or swapped file and against mistakes,
/// not against root: whoever can write the file as root can change anything
/// in it. Then the busy timeout and an integrity check (`quick_check`); a
/// failed check is [`Error::Corrupt`].
pub(crate) fn connect(db: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    check_transition(db)?;
    let conn = Connection::open_with_flags(db, flags)?;
    for (config, on) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
    ] {
        if conn.set_db_config(config, on)? != on {
            return Err(Error::Pragma("db_config"));
        }
    }
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let check: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(Error::Corrupt);
    }
    Ok(conn)
}

/// Sets the pragmas that write to the file or hold per connection. Call
/// only after the version check, so a database this build refuses is never
/// modified.
///
/// - `auto_vacuum=INCREMENTAL`, only on a `fresh` (empty) database: SQLite
///   fixes it when the first table is made. Retention (P5.3.3) then gives
///   free pages back to the file system a bounded number at a time. A
///   database made before keeps `NONE`: its free pages are reused, the file
///   does not shrink. Converting it takes a `VACUUM`, which rewrites the
///   whole file and is not run here.
/// - `journal_mode=WAL`: readers do not block the writer.
/// - `synchronous=FULL`: in WAL mode each commit syncs the WAL, so a stored
///   alert survives a power loss or kernel crash right after the call
///   returns. `NORMAL` would survive a crash of the agent but could lose the
///   last commits on power loss. Alerts are written rarely, so one `fsync`
///   per commit is cheap.
/// - `foreign_keys=ON`: links between tables are enforced.
/// - `secure_delete=ON`: deleted rows are overwritten with zeros, because
///   alert data holds command lines that may contain secrets. Old content
///   can still remain in the WAL until it is checkpointed and in blocks the
///   file system or flash device keeps; this reduces leftovers, it does not
///   guarantee erasure.
/// - `cell_size_check=ON`: more checks on page content while reading, so
///   damage is found as an error earlier.
pub(crate) fn configure(conn: &Connection, fresh: bool) -> Result<()> {
    if fresh {
        conn.pragma_update(None, "auto_vacuum", "incremental")?;
        let mode: i64 = conn.pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
        if mode != 2 {
            return Err(Error::Pragma("auto_vacuum"));
        }
    }
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "wal", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(Error::Pragma("journal_mode"));
    }
    for (pragma, value) in [
        ("synchronous", 2),
        ("foreign_keys", 1),
        ("secure_delete", 1),
        ("cell_size_check", 1),
    ] {
        conn.pragma_update(None, pragma, value)?;
        let now: i64 = conn.pragma_query_value(None, pragma, |row| row.get(0))?;
        if now != value {
            return Err(Error::Pragma(pragma));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::TempDir;

    fn assert_transition_error(err: Error) {
        assert!(matches!(err, Error::PortableTransition));
        assert_eq!(err.to_string(), "store unavailable: portable transition");
        assert_eq!(format!("{err:?}"), "PortableTransition");
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn portable_transition_blocks_creation_even_for_a_dangling_link() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let marker = dir.join(".portable-transition");
        std::os::unix::fs::symlink("missing", &marker).unwrap();
        assert_transition_error(crate::Store::open(&dir).unwrap_err());
        assert_eq!(fs::read_link(marker).unwrap(), Path::new("missing"));
        assert!(!dir.join(DB_FILE).try_exists().unwrap());
    }

    #[test]
    fn portable_transition_lookup_error_is_not_absence() {
        let tmp = TempDir::new();
        let file = prepare(&tmp.path().join("state")).unwrap();
        let err = connect(&file.join(DB_FILE)).unwrap_err();
        assert!(matches!(err, Error::PortableTransitionCheckFailed));
        assert_eq!(err.to_string(), "portable transition marker check failed");
        assert_eq!(format!("{err:?}"), "PortableTransitionCheckFailed");
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn portable_transition_preserves_the_database_and_side_files_until_cleared() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        let backup = tmp.path().join("state.portable-old");
        let db = prepare(&dir).unwrap();
        let marker = dir.join(".portable-transition");
        DirBuilder::new().mode(0o700).create(&marker).unwrap();

        // Copy a quiescent WAL store before its last connection checkpoints it.
        let original = crate::Store::open(&backup).unwrap();
        let files = [DB_FILE, "store.db-wal", "store.db-shm"];
        for name in files {
            fs::copy(backup.join(name), dir.join(name)).unwrap();
        }
        drop(original);
        let evidence = || {
            files.map(|name| {
                let path = dir.join(name);
                (fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap())
            })
        };
        let before = evidence();
        // Both a marker appearing after preparation and a restart must block.
        assert_transition_error(connect(&db).unwrap_err());
        assert!(evidence() == before);
        assert_transition_error(crate::Store::open(&dir).unwrap_err());
        assert!(evidence() == before);
        fs::remove_dir(marker).unwrap();
        drop(crate::Store::open(&dir).unwrap());
        assert!(backup.is_dir());
    }

    #[test]
    fn connect_does_not_follow_a_symlink() {
        // `prepare` refuses a symlink first; this is the second line of
        // defense against one swapped in after that check.
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(crate::Store::open(&dir).unwrap());
        let link = tmp.path().join("link.db");
        std::os::unix::fs::symlink(dir.join(DB_FILE), &link).unwrap();
        let err = connect(&link).unwrap_err();
        assert!(matches!(err, Error::Database(_)), "{err}");
        assert!(connect(&dir.join(DB_FILE)).is_ok());
    }

    #[test]
    fn refuses_another_owner() {
        let dir = std::env::temp_dir();
        let meta = fs::metadata(&dir).unwrap();
        let other = meta.uid().wrapping_add(1);
        let err = check_access(&dir, &meta, other).unwrap_err();
        assert!(
            matches!(err, Error::Owner { owner, expected, .. } if owner == meta.uid() && expected == other),
            "{err}"
        );
    }
}
