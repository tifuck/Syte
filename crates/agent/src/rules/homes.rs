//! Home directories for `~` expansion at rule compilation (RULES.md 5.6).
//!
//! Start with [`Homes::default`]. Call [`Homes::load`] once per candidate
//! generation, off the event path and outside publication locks. A lookup
//! on a stalled filesystem can still block. Keep the returned snapshot with
//! the generation; only its byte slices go to the compiler.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::sync::Arc;

use antimalware_common::RuleHealth;
use antimalware_common::limits::PATH_MAX_BYTES;
use antimalware_engine::ioc::open_regular;
use antimalware_engine::rules::limits::HOME_DIRS_MAX;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};

use crate::control::access::{DB_LINE_MAX_BYTES, DB_MAX_BYTES, DbError};

const LINES_MAX: usize = 65_536;

/// The last successful input, including a possibly empty set. `None` means
/// there has never been a successful read, not that the file was empty.
#[derive(Debug, Clone, Default)]
pub struct Homes(Option<Arc<BTreeSet<Vec<u8>>>>);

/// Findings for one load, independent of the snapshot used for compilation.
#[derive(Debug, Default)]
pub struct Diagnostics {
    /// Unreadable, non-regular or oversized input; no partial set was used.
    pub failure: Option<DbError>,
    /// The read failed and there was no previous successful read.
    pub fallback: bool,
    /// Physical lines beyond the count limit or longer than the byte limit.
    pub dropped_lines: usize,
    /// Entries outside the first 4096 distinct resolved directories. Aliases
    /// of a retained directory do not count, even after reaching the cap.
    pub dropped_homes: usize,
    /// Absolute home fields that could not be resolved to a usable directory.
    pub unresolved: usize,
}

impl Diagnostics {
    /// Add this lookup once, whether or not the candidate was published.
    pub(crate) fn record(&self, health: &mut RuleHealth) {
        let dropped = self.dropped_lines.saturating_add(self.dropped_homes);
        health.homes_dropped = health.homes_dropped.saturating_add(super::len(dropped));
        health.homes_unresolved = health
            .homes_unresolved
            .saturating_add(super::len(self.unresolved));
        if self.failure.is_some() {
            health.home_read_failures = health.home_read_failures.saturating_add(1);
        }
    }
}

impl Homes {
    /// Read a regular passwd file within the agent's database limits (4 MiB,
    /// 64 KiB per line). Only the first 65,536 physical lines are eligible.
    /// A read failure keeps the previous snapshot, initially `/root` alone.
    pub fn load(&self, passwd: &Path) -> (Self, Diagnostics) {
        match read_passwd(passwd) {
            Ok(bytes) => collect(&bytes, resolve),
            Err(error) => {
                let diagnostics = Diagnostics {
                    failure: Some(error),
                    fallback: self.0.is_none(),
                    ..Diagnostics::default()
                };
                (self.clone(), diagnostics)
            }
        }
    }

    /// Canonical path bytes in byte order, ready for compilation. No I/O.
    pub fn paths(&self) -> Vec<&[u8]> {
        match &self.0 {
            Some(paths) => paths.iter().map(Vec::as_slice).collect(),
            None => vec![b"/root"],
        }
    }
}

fn read_passwd(path: &Path) -> Result<Vec<u8>, DbError> {
    // Probe with O_PATH first: never open a device or wait for a FIFO writer.
    let file = open_regular(path).map_err(|e| DbError::Io(io::Error::other(e)))?;
    let size = file.identity().size();
    let limit = super::len(DB_MAX_BYTES);
    if size > limit {
        return Err(DbError::TooLarge);
    }
    let mut bytes = Vec::new();
    file.file()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(DbError::Io)?;
    if bytes.len() > DB_MAX_BYTES {
        return Err(DbError::TooLarge);
    }
    if super::len(bytes.len()) != size {
        return Err(DbError::Io(io::Error::other("passwd size changed")));
    }
    Ok(bytes)
}

// Follow ordinary directory aliases but not procfs magic links. The kernel
// gives us the resolved name of the same directory without opening its data.
fn resolve(raw: &[u8]) -> Option<Vec<u8>> {
    let dir = openat2(
        CWD,
        OsStr::from_bytes(raw),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS,
    )
    .ok()?;
    let path = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()?;
    Some(path.into_os_string().into_vec())
}

fn collect(bytes: &[u8], resolve: impl Fn(&[u8]) -> Option<Vec<u8>>) -> (Homes, Diagnostics) {
    let mut paths = BTreeSet::new();
    let mut report = Diagnostics::default();
    for (index, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if index >= LINES_MAX || line.len() > DB_LINE_MAX_BYTES {
            report.dropped_lines += 1;
            continue;
        }
        if matches!(line.first(), None | Some(b'#' | b'+' | b'-')) {
            continue;
        }
        let Some(raw) = line.split(|&b| b == b':').nth(5) else {
            continue;
        };
        if !raw.starts_with(b"/") || raw.iter().all(|&b| b == b'/') {
            continue;
        }
        if raw.len() >= PATH_MAX_BYTES || raw.contains(&0) {
            report.unresolved += 1;
            continue;
        }
        let Some(path) = resolve(raw) else {
            report.unresolved += 1;
            continue;
        };
        if path == b"/" {
            continue;
        }
        if !path.starts_with(b"/") || path.len() > PATH_MAX_BYTES {
            report.unresolved += 1;
        } else if paths.len() < HOME_DIRS_MAX {
            paths.insert(path);
        } else if !paths.contains(&path) {
            report.dropped_homes += 1;
        }
    }
    (Homes(Some(Arc::new(paths))), report)
}

#[cfg(test)]
mod tests;
