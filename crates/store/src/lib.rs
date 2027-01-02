//! Local SQLite storage: alerts with their event context, incidents, FIM
//! baseline, first-seen records, scan history, quarantine index, allowlists
//! the action audit and opt-in network history and caller-image baselines.
//!
//! One [`Store`] owns one SQLite connection to `store.db` in the agent's
//! state directory. The API is synchronous: every call blocks the calling
//! thread until SQLite returns, and the agent decides which thread that is.
//! A writer holds the database lock for one transaction: at most one alert
//! with 32 cited events and their links, one prune batch, 256 executable
//! paths, 64 socket records with history retention, or 256 network projections
//! with up to 512 retained minute aggregates, plus one `fsync`.
//! Other connections wait up to 5 s for it.
//! The rolling event window is not stored; it stays in memory.
//!
//! # Rules for code in this crate
//!
//! - Every SQL statement is a string literal. Values are always bound as
//!   parameters, never formatted into SQL, so nothing from the monitored
//!   system, a client or a stored row can change a statement.
//! - Every operation that runs more than one statement runs in one
//!   transaction: it is stored completely or not at all.
//! - No `unsafe`: rusqlite's safe API is enough.
#![warn(missing_docs)]

mod alerts;
mod allowlists;
mod audit;
mod baselines;
mod error;
mod first_seen;
mod incidents;
mod manual;
mod migrate;
mod network;
mod open;
mod preexec;
mod retention;
mod sql;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

use std::path::Path;

use rusqlite::Connection;

pub use alerts::{
    ALERT_AUDIT_MAX, ALERT_PAGE_MAX, Acknowledgement, AlertAuditRecord, AlertChange,
    AlertChangePage, AlertChangeQuery, AlertDetail, AlertHistory, AlertQuery, AlertSeq, ChangeSeq,
    ConditionalAck, ListedAlert, StoredAlert,
};
pub use allowlists::{
    ALLOWLIST_ENTRIES_MAX, ALLOWLIST_PAGE_MAX, ALLOWLIST_REASON_MAX_BYTES,
    ALLOWLIST_RULE_MAX_BYTES, ALLOWLIST_SCOPES, ALLOWLIST_VALUE_MAX_BYTES, AllowlistId,
    NewAllowlistEntry, StoredAllowlistEntry,
};
pub use audit::{ACTION_AUDIT_PAGE_MAX, ActionAuditRecord, AuditAllowlist, AuditedAction};
pub use baselines::{BASELINE_BATCH_MAX, NetworkBaselines, NetworkObservation, NetworkPrior};
pub use error::{Error, Result};
pub use first_seen::{
    EXE_BATCH_MAX, EXE_PATH_MAX_BYTES, EXE_PATHS_MAX, EXE_PATHS_MAX_BYTES, ExeBaseline,
    ExeObservation, ExeOutcome, ExePath, StoredExePath,
};
pub use incidents::{
    INCIDENT_PAGE_MAX, IncidentClose, IncidentRecord, RECOVERED_REASON, RESTART_REASON,
    StoredIncident, UnlinkedRecovery,
};
pub use manual::ManualLog;
pub use network::{
    NETWORK_BYTES_MAX, NETWORK_HEADROOM_BYTES, NETWORK_ROWS_MAX, NetworkAppend, NetworkHistory,
};
pub use preexec::ExecIntent;
pub use retention::{ACK_HEADROOM_BYTES, PRUNE_BATCH_MAX, Pruned, Retention};

/// The local store: one connection to the database in the state directory.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    block_age: retention::BlockAge,
    pruning: retention::PruneProgress,
}

impl Store {
    /// Opens the store in the state directory `dir`, creating the directory
    /// (mode `0700`, only the last path component) and the database file
    /// `store.db` (mode `0600`) if missing.
    ///
    /// Refuses a directory or database file that is not owned by the
    /// effective user or that group or others can access, a database file
    /// that is a symlink, and a damaged database. Then applies the schema
    /// migrations the database lacks; a database from a newer build is
    /// refused, not modified.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with(dir, migrate::MIGRATIONS)
    }

    /// [`open`](Store::open) with a given migration list.
    fn open_with(dir: &Path, migrations: &[&str]) -> Result<Self> {
        let db = open::prepare(dir)?;
        let mut conn = open::connect(&db)?;
        let version = migrate::version(&conn, migrations.len())?;
        open::configure(&conn, version == 0)?;
        migrate::migrate(&mut conn, migrations)?;
        Ok(Self::from_connection(conn))
    }

    fn from_connection(conn: Connection) -> Self {
        Self {
            conn,
            block_age: retention::BlockAge::default(),
            pruning: retention::PruneProgress::default(),
        }
    }
}
