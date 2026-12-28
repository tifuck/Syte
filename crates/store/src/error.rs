//! The store's error type.

use std::fmt;
use std::io;
use std::path::PathBuf;

use rusqlite::ErrorCode;
use syte_common::EventKey;

use crate::{ALLOWLIST_ENTRIES_MAX, AllowlistId, EXE_BATCH_MAX};

/// Everything a store operation can fail with.
///
/// No variant carries a value read from the monitored system or from a
/// stored row: every SQL statement binds its values as parameters, so the
/// wrapped database errors name tables and columns at most, never data. Paths
/// in variants are the state directory and its files, which come from the
/// agent's configuration.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A file system operation on the state directory or a database file
    /// failed.
    Io {
        /// The directory or file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// A portable transition marker blocks database access.
    PortableTransition,
    /// The store could not determine whether a transition marker exists.
    PortableTransitionCheckFailed,
    /// The state directory path exists but is not a directory.
    NotADirectory(PathBuf),
    /// A database file (or its `-wal`, `-shm` or `-journal` side file) is
    /// not a regular file, for example a symlink.
    NotAFile(PathBuf),
    /// The state directory or a database file is accessible to its group or
    /// to others. The store never widens or narrows existing permissions:
    /// an administrator must check how it happened and fix it.
    Permissions {
        /// The directory or file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The state directory or a database file is not owned by the
    /// effective user of this process.
    Owner {
        /// The directory or file.
        path: PathBuf,
        /// The owner's uid.
        owner: u32,
        /// The effective uid of this process.
        expected: u32,
    },
    /// The database file is not a store database: another application id,
    /// or tables without a store schema version.
    NotAStore,
    /// The database was written by a newer version of the store. It is not
    /// modified.
    TooNew {
        /// The schema version in the database.
        found: u32,
        /// The newest schema version this build knows.
        known: u32,
    },
    /// The database file is damaged: SQLite reports corruption, the file is
    /// not a database, or the integrity check on open failed.
    Corrupt,
    /// A pragma the store depends on did not take effect.
    Pragma(&'static str),
    /// A schema migration failed. It was rolled back: the database keeps the
    /// previous version.
    Migration {
        /// The version the migration would have reached.
        version: u32,
        /// The cause.
        source: rusqlite::Error,
    },
    /// Any other database error.
    Database(rusqlite::Error),
    /// A value could not be encoded for storage.
    Encode,
    /// A stored value does not decode (a damaged or tampered file, or a row
    /// from a newer writer). Names the column.
    Malformed(&'static str),
    /// [`Store::store_alert`](crate::Store::store_alert) was given an event
    /// whose kind is not `alert.raise`.
    NotAnAlert,
    /// An event passed with an alert is not in the alert's evidence.
    EventNotCited(EventKey),
    /// An alert with this key is already stored.
    DuplicateAlert(EventKey),
    /// Committing an alert or repeat would exceed its live-page budget
    /// including acknowledgement headroom.
    Capacity,
    /// No alert with this key is stored.
    NotFound(EventKey),
    /// A new allowlist entry is out of bounds. Names the field (`scope`,
    /// `value`, `rule`, `reason` or `expires`), never its value.
    InvalidAllowlistEntry(&'static str),
    /// An allowlist entry with the same scope, value and rule is stored.
    DuplicateAllowlistEntry(AllowlistId),
    /// The store holds the most allowlist entries it may.
    AllowlistFull,
    /// More than [`EXE_BATCH_MAX`] observations in one
    /// [`Store::record_exe_paths`](crate::Store::record_exe_paths) call.
    ExeBatchTooLarge,
}

/// Result of store operations.
pub type Result<T> = std::result::Result<T, Error>;

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Self::Corrupt,
            _ => Self::Database(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::PortableTransition => f.write_str("store unavailable: portable transition"),
            Self::PortableTransitionCheckFailed => {
                f.write_str("portable transition marker check failed")
            }
            Self::NotADirectory(path) => write!(f, "{}: not a directory", path.display()),
            Self::NotAFile(path) => write!(f, "{}: not a regular file", path.display()),
            Self::Permissions { path, mode } => write!(
                f,
                "{}: mode {mode:04o} gives access to group or others; \
                 the store needs 0700 directories and 0600 files",
                path.display()
            ),
            Self::Owner {
                path,
                owner,
                expected,
            } => write!(
                f,
                "{}: owned by uid {owner}, not by the effective uid {expected}",
                path.display()
            ),
            Self::NotAStore => f.write_str("the database file is not a store database"),
            Self::TooNew { found, known } => write!(
                f,
                "the database has schema version {found}, newer than {known}, \
                 the newest this build knows; it was not modified"
            ),
            Self::Corrupt => f.write_str("the database file is damaged"),
            Self::Pragma(name) => write!(f, "pragma {name} did not take effect"),
            Self::Migration { version, source } => write!(
                f,
                "migration to schema version {version} failed and was rolled back: {source}"
            ),
            Self::Database(source) => write!(f, "database error: {source}"),
            Self::Encode => f.write_str("a value could not be encoded for storage"),
            Self::Malformed(column) => write!(f, "a stored {column} does not decode"),
            Self::NotAnAlert => f.write_str("the event is not an alert.raise event"),
            Self::EventNotCited(key) => write!(f, "event {key} is not cited by the alert"),
            Self::DuplicateAlert(key) => write!(f, "alert {key} is already stored"),
            Self::Capacity => f.write_str("alert write would exceed its live-page budget"),
            Self::NotFound(key) => write!(f, "no alert {key}"),
            Self::InvalidAllowlistEntry(field) => {
                write!(f, "allowlist entry {field} is out of bounds")
            }
            Self::DuplicateAllowlistEntry(id) => {
                write!(
                    f,
                    "allowlist entry {} has the same scope, value and rule",
                    id.get()
                )
            }
            Self::AllowlistFull => write!(
                f,
                "the allowlist holds {ALLOWLIST_ENTRIES_MAX} entries, the most it may"
            ),
            Self::ExeBatchTooLarge => write!(
                f,
                "more than {EXE_BATCH_MAX} executable observations in one batch"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Migration { source, .. } | Self::Database(source) => Some(source),
            _ => None,
        }
    }
}
