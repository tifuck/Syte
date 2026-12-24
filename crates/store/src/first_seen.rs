//! First-seen executable paths (P3.6.1): which executables have run on this
//! host, in the `first_seen` table under kind `exe_path`.
//!
//! The store keeps the records; whether a new path is worth a signal and
//! when learning ends is the caller's decision. The caller loads the known
//! paths once with [`Store::load_exe_paths`], skips them, and records the
//! rest in batches: one transaction and one `fsync` per batch, not per exec.
//!
//! Content hashes will be another kind, so a path row never stands for a
//! hash and the bounds here count paths only.

use rusqlite::{Transaction, TransactionBehavior, params};
use syte_common::limits::PATH_MAX_BYTES;
use syte_common::{PathText, WallTime};

use crate::sql::{u64_from_sql, u64_to_sql};
use crate::{Error, Result, Store};

/// Most executable paths the store holds, for the whole host.
pub const EXE_PATHS_MAX: usize = 16_384;

/// Most bytes of executable paths the store holds together. Overflow pages
/// and the primary key index can cost six times this on disk, which has to
/// stay well below the smallest `store.max_bytes` (16 MiB): these rows are
/// never pruned, so the size cap takes their space from the alerts.
pub const EXE_PATHS_MAX_BYTES: usize = 1 << 20;

/// Longest executable path, in bytes: `PATH_MAX` without its NUL.
pub const EXE_PATH_MAX_BYTES: usize = PATH_MAX_BYTES - 1;

/// Most observations in one [`Store::record_exe_paths`] call.
pub const EXE_BATCH_MAX: usize = 256;

/// An executable path the store accepts: complete, absolute, without a NUL
/// and at most [`EXE_PATH_MAX_BYTES`] bytes. Compared by its exact bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExePath<'a>(&'a [u8]);

impl<'a> ExePath<'a> {
    /// `None` for a path the store does not accept. Whether the path is the
    /// one the kernel resolved (not a `memfd`, deleted or otherwise unnamed
    /// file) is for the caller to know.
    pub fn new(path: &'a PathText) -> Option<Self> {
        let bytes = path.as_bytes();
        (!path.is_truncated() && valid(bytes)).then_some(Self(bytes))
    }

    /// The path.
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

fn valid(path: &[u8]) -> bool {
    path.starts_with(b"/") && path.len() <= EXE_PATH_MAX_BYTES && !path.contains(&0)
}

/// One run of an executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeObservation<'a> {
    /// The executable.
    pub path: ExePath<'a>,
    /// When it ran.
    pub at: WallTime,
    /// Whether this is during the learning period. Kept only if this is the
    /// observation that adds the path.
    pub learned: bool,
}

/// What [`Store::record_exe_paths`] did with one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeOutcome {
    /// The path was not stored and now is.
    New,
    /// The path was already stored, or added earlier in the same batch.
    Existing,
    /// The path is not stored and does not fit [`EXE_PATHS_MAX`] or
    /// [`EXE_PATHS_MAX_BYTES`]. Nothing was written for it, so each later
    /// observation of it is `Full` too.
    Full,
}

/// A stored executable path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredExePath {
    /// The path's bytes.
    pub path: Vec<u8>,
    /// Its earliest recorded observation.
    pub first_seen: WallTime,
    /// Its latest recorded observation.
    pub last_seen: WallTime,
    /// Recorded observations. The runs the caller skipped are not in it.
    pub count: u64,
    /// Whether it was added during the learning period.
    pub learned: bool,
}

/// The executable paths known at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExeBaseline {
    /// The paths, in byte order.
    pub paths: Vec<StoredExePath>,
    /// When the baseline started: the earliest first seen; `None` without
    /// paths. As good as the wall clock was then.
    pub started: Option<WallTime>,
}

const REPEAT: &str = "UPDATE first_seen SET first_seen_ns = min(first_seen_ns, ?2), \
     last_seen_ns = max(last_seen_ns, ?2), \
     count = count + (count < 9223372036854775807) \
     WHERE kind = 'exe_path' AND subject = ?1 AND object = x''";

const INSERT: &str = "INSERT INTO first_seen (kind, subject, object, first_seen_ns, \
     last_seen_ns, count, learned) VALUES ('exe_path', ?1, x'', ?2, ?2, 1, ?3)";

/// Reads the primary key index only, and of long paths only their length.
const USAGE: &str = "SELECT count(*), coalesce(sum(octet_length(subject)), 0) FROM first_seen \
     WHERE kind = 'exe_path'";

/// Bounds a damaged path before copying it.
const LOAD: &str = "SELECT CASE WHEN octet_length(subject) <= 4095 THEN subject ELSE x'' END, \
     first_seen_ns, last_seen_ns, count, learned FROM first_seen \
     WHERE kind = 'exe_path' AND object = x'' ORDER BY subject LIMIT ?1";

/// Stored paths and their bytes.
fn usage(tx: &Transaction<'_>) -> Result<(usize, usize)> {
    let (paths, bytes): (i64, i64) = tx
        .prepare_cached(USAGE)?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    // A value out of range is far above the bounds: full.
    Ok((
        usize::try_from(paths).unwrap_or(usize::MAX),
        usize::try_from(bytes).unwrap_or(usize::MAX),
    ))
}

impl Store {
    /// Records `batch` (at most [`EXE_BATCH_MAX`]) in one transaction and
    /// returns the outcome of each observation, in order.
    ///
    /// - A new path is stored with its time as first and last seen, count 1
    ///   and its `learned` flag.
    /// - A stored path counts one more; first seen only falls and last seen
    ///   only rises, so late and out-of-order times are fine. `learned`
    ///   stays as first written.
    /// - A new path that does not fit is [`ExeOutcome::Full`]; the rest of
    ///   the batch is still recorded.
    ///
    /// Refused with nothing written: a larger batch
    /// ([`Error::ExeBatchTooLarge`]). A batch that changes nothing (empty,
    /// or all `Full`) writes nothing. A call that failed can be retried: it
    /// stored none of the batch.
    pub fn record_exe_paths(&mut self, batch: &[ExeObservation<'_>]) -> Result<Vec<ExeOutcome>> {
        if batch.len() > EXE_BATCH_MAX {
            return Err(Error::ExeBatchTooLarge);
        }
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut outcomes = Vec::with_capacity(batch.len());
        let mut used = None;
        for seen in batch {
            let path = seen.path.as_bytes();
            let at = u64_to_sql(seen.at.as_unix_nanos());
            if tx.prepare_cached(REPEAT)?.execute(params![path, at])? > 0 {
                outcomes.push(ExeOutcome::Existing);
                continue;
            }
            // Read once per batch, and only for a batch with an unknown path.
            let (paths, bytes) = match used {
                Some(used) => used,
                None => usage(&tx)?,
            };
            let after = bytes.saturating_add(path.len());
            if paths >= EXE_PATHS_MAX || after > EXE_PATHS_MAX_BYTES {
                used = Some((paths, bytes));
                outcomes.push(ExeOutcome::Full);
                continue;
            }
            tx.prepare_cached(INSERT)?
                .execute(params![path, at, seen.learned])?;
            used = Some((paths + 1, after));
            outcomes.push(ExeOutcome::New);
        }
        tx.commit()?;
        Ok(outcomes)
    }

    /// Every stored executable path and when the baseline started, for the
    /// caller's cache at startup.
    ///
    /// Stops at [`EXE_PATHS_MAX`] paths and [`EXE_PATHS_MAX_BYTES`] bytes. A
    /// file with more was changed outside the store or by a build with
    /// higher bounds; a path left out is still `Existing` when recorded.
    pub fn load_exe_paths(&self) -> Result<ExeBaseline> {
        let limit = i64::try_from(EXE_PATHS_MAX).map_err(|_| Error::Encode)?;
        let mut stmt = self.conn.prepare_cached(LOAD)?;
        let mut rows = stmt.query([limit])?;
        let mut baseline = ExeBaseline::default();
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let path: Vec<u8> = row.get(0)?;
            if !valid(&path) {
                return Err(Error::Malformed("first_seen.subject"));
            }
            bytes += path.len();
            if bytes > EXE_PATHS_MAX_BYTES {
                break;
            }
            let first_seen = WallTime::from_unix_nanos(u64_from_sql(row.get(1)?));
            baseline.started = Some(baseline.started.map_or(first_seen, |at| at.min(first_seen)));
            baseline.paths.push(StoredExePath {
                path,
                first_seen,
                last_seen: WallTime::from_unix_nanos(u64_from_sql(row.get(2)?)),
                count: u64::try_from(row.get::<_, i64>(3)?)
                    .map_err(|_| Error::Malformed("first_seen.count"))?,
                learned: row.get(4)?,
            });
        }
        Ok(baseline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::tests::plan;
    use crate::support::TempDir;

    #[test]
    fn every_statement_uses_the_primary_key_without_sorting() {
        let tmp = TempDir::new();
        let store = Store::open(&tmp.path().join("state")).unwrap();
        let path: &[u8] = b"/usr/bin/true";
        for (sql, values, expected) in [
            (
                REPEAT,
                &[&path as &dyn rusqlite::ToSql, &1i64][..],
                "SEARCH first_seen USING INDEX sqlite_autoindex_first_seen_1 \
                 (kind=? AND subject=? AND object=?)",
            ),
            (
                USAGE,
                &[],
                "SEARCH first_seen USING COVERING INDEX sqlite_autoindex_first_seen_1 (kind=?)",
            ),
            (
                LOAD,
                &[&1i64],
                "SEARCH first_seen USING INDEX sqlite_autoindex_first_seen_1 (kind=?)",
            ),
        ] {
            assert_eq!(plan(&store, sql, values), [expected]);
        }
    }

    #[test]
    fn the_load_bound_is_the_path_bound() {
        assert!(LOAD.contains(&format!("<= {EXE_PATH_MAX_BYTES} ")));
    }
}
