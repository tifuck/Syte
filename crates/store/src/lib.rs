//! Local SQLite storage: alerts with their event context, FIM baseline,
//! first-seen records, scan history, quarantine index, allowlists and the
//! action audit.
//!
//! One [`Store`] owns one SQLite connection to `store.db` in the agent's
//! state directory. The API is synchronous: every call blocks the calling
//! thread until SQLite returns, and the agent decides which thread that is.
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

mod error;
mod open;

use std::path::Path;

use rusqlite::Connection;

pub use error::{Error, Result};

/// The local store: one connection to the database in the state directory.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens the store in the state directory `dir`, creating the directory
    /// (mode `0700`, only the last path component) and the database file
    /// `store.db` (mode `0600`) if missing.
    ///
    /// Refuses a directory or database file that is not owned by the
    /// effective user or that group or others can access, a database file
    /// that is a symlink, and a damaged database.
    pub fn open(dir: &Path) -> Result<Self> {
        let db = open::prepare(dir)?;
        let conn = open::connect(&db)?;
        open::configure(&conn)?;
        Ok(Self { conn })
    }
}
