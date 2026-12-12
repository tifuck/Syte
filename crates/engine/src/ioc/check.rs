//! The combined check later tasks call: identity, cache, hash, lookup.

use std::fs::File;
use std::time::SystemTime;

use antimalware_common::Sha256;

use crate::ioc::cache::VerdictCache;
use crate::ioc::hash::{
    FileHasher, FileIdentity, HashLimits, NotChecked, OpenError, has_local_timestamps,
};
use crate::ioc::set::{HashMatch, IocSet};

/// The verdict on one file against one [`IocSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVerdict<'s> {
    /// No loaded list has the file's digest.
    Clean {
        /// The digest (alert evidence, `process.exe_sha256`).
        digest: Sha256,
        /// The generation of the set: clean as of this set.
        generation: u64,
        /// Whether the digest came from the cache.
        cached: bool,
    },
    /// A loaded list has the file's digest.
    KnownBad {
        /// The digest, list and label for the alert.
        hit: HashMatch<'s>,
        /// The generation of the set that matched.
        generation: u64,
        /// Whether the digest came from the cache.
        cached: bool,
    },
    /// No verdict: too large, over the budget, changed, not a regular
    /// file, or an I/O error.
    NotChecked(NotChecked),
}

/// Checks an open file against `set`: identity from `fstat`, the cache,
/// on a miss a bounded hash (stored only when complete, unchanged and not
/// too recent), then the lookup. Files on network and FUSE file systems,
/// whose timestamps a server sets, bypass the cache.
///
/// No alerts, events, threads or file walking: the caller (P3.3.2 to
/// P3.3.5, P4.2.3) does those. The caller opens the file with
/// [`open_regular`](crate::ioc::open_regular) or has a descriptor from
/// fanotify, and owns one [`FileHasher`] per worker.
pub fn check_file<'s>(
    file: &File,
    set: &'s IocSet,
    cache: &VerdictCache,
    hasher: &mut FileHasher,
    limits: &HashLimits,
) -> FileVerdict<'s> {
    let identity = match FileIdentity::of(file) {
        Ok(identity) => identity,
        Err(OpenError::NotRegular(kind)) => {
            return FileVerdict::NotChecked(NotChecked::NotRegular(kind));
        }
        Err(OpenError::Io(err)) => return FileVerdict::NotChecked(NotChecked::Io(err.kind())),
    };
    let cacheable = has_local_timestamps(file);
    if let Some(digest) = cache.get(&identity).filter(|_| cacheable) {
        return verdict(set, digest, true);
    }
    match hasher.hash(file, limits) {
        Ok(hashed) => {
            if cacheable {
                cache.insert(hashed.identity, hashed.digest, SystemTime::now());
            }
            verdict(set, hashed.digest, false)
        }
        Err(not_checked) => FileVerdict::NotChecked(not_checked),
    }
}

fn verdict(set: &IocSet, digest: Sha256, cached: bool) -> FileVerdict<'_> {
    let generation = set.generation();
    match set.lookup_sha256(&digest) {
        Some(hit) => FileVerdict::KnownBad {
            hit,
            generation,
            cached,
        },
        None => FileVerdict::Clean {
            digest,
            generation,
            cached,
        },
    }
}
