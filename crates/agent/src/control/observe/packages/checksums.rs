//! Compare only the current sample. Never use a manifest as a list of files to open.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use syte_common::NameText;

use super::{Claim, Database, Snapshot, Stamp, host_stamp};

const BUDGET: Duration = Duration::from_millis(50);
const MAX_MANIFEST: u64 = 256 << 10;
const MAX_METADATA: u64 = 1 << 20;
const MAX_CONTENT: u64 = 4 << 20;
const MAX_EXECUTABLE: u64 = 256 << 20;
type Sum = [u8; 16];

pub(super) struct Budget {
    elapsed: fn(&Instant) -> Duration,
    pub(super) metadata: u64,
    pub(super) content: u64,
}

impl Budget {
    pub(super) fn new(elapsed: fn(&Instant) -> Duration) -> Self {
        Self {
            elapsed,
            metadata: MAX_METADATA,
            content: MAX_CONTENT,
        }
    }
}

#[derive(Default)]
struct Progress {
    offset: u64,
    digest: Md5,
}

#[derive(Default)]
struct Slot {
    turn: u64,
    stamps: Option<(Stamp, Stamp)>,
}

// Keep at most one (file, manifest) pair per path in the two-window
// ownership snapshot. Rotating out of a process sample need not lose work.
#[derive(Default)]
pub(super) struct Cache {
    manifests: HashMap<NameText, Manifest>,
    seen: HashMap<Vec<u8>, Slot>,
    partial: HashMap<(Stamp, Stamp), Progress>,
    digests: HashMap<Stamp, Sum>,
    turn: u64,
}

struct Manifest {
    stamp: Stamp,
    sums: HashMap<Vec<u8>, Sum>,
}

enum Proof {
    Deferred(Stamp),
    Ready(CString, Stamp, Sum),
}

impl Cache {
    pub(super) fn refresh(&mut self, snapshot: &Snapshot, valid: bool) {
        if !valid {
            *self = Self::default();
            return;
        }
        // A rescan for new paths changes which records parse() must keep.
        self.manifests.clear();
        self.seen
            .retain(|path, _| matches!(snapshot.paths.get(path), Some(Claim::One(_))));
    }

    pub(super) fn compare<'a>(
        &mut self,
        root: &OwnedFd,
        db: &Database,
        snapshot: &Snapshot,
        files: HashMap<&'a [u8], Stamp>,
        cancelled: &mut dyn FnMut() -> bool,
        mut budget: Budget,
    ) -> Option<HashMap<&'a [u8], bool>> {
        let start = Instant::now();
        let mut stopped = false;
        let mut expired = |limit| {
            stopped = stopped || cancelled();
            stopped || (budget.elapsed)(&start) >= limit
        };
        // Reserve time to validate finished comparisons even if a later
        // file is still in progress. Cancellation applies to both phases.
        let mut pending = Vec::new();
        // Rotate first choice separately for finished and unfinished files,
        // even across alternating process windows. Give cheap comparisons
        // first use of the budget, but reserve work for unfinished hashes.
        let mut files: Vec<_> = files.into_iter().collect();
        files.sort_by_cached_key(|&(path, file)| {
            let turn = self.seen.get(path).map_or(0, |s| s.turn);
            (!self.digests.contains_key(&file), turn, path)
        });
        let split = files.partition_point(|(_, file)| self.digests.contains_key(file));
        let (finished, unfinished) = files.split_at(split);
        for (group, reserve) in [(finished, !unfinished.is_empty()), (unfinished, false)] {
            let limit = if reserve { BUDGET / 4 } else { BUDGET / 2 };
            let mut work = || expired(limit);
            let held = if reserve { budget.metadata / 2 } else { 0 };
            budget.metadata -= held;
            for (i, &(path, file)) in group.iter().enumerate() {
                if work() {
                    break;
                }
                let proof = if file.uid == db.uid
                    && file.observed.mode & 0o022 == 0
                    && file.observed.mode & 0o111 != 0
                    && file.observed.size <= MAX_EXECUTABLE
                {
                    self.expected(db, snapshot, path, &mut budget.metadata, &mut work)
                } else {
                    None
                };
                let slot = self.seen.entry(path.to_vec()).or_default();
                if i == 0 {
                    self.turn = self.turn.saturating_add(1);
                    slot.turn = self.turn;
                }
                let (name, stamp, expected) = match proof {
                    Some(Proof::Ready(name, stamp, sum)) => (name, stamp, sum),
                    Some(Proof::Deferred(stamp)) => {
                        slot.stamps = slot.stamps.filter(|&pair| pair == (file, stamp));
                        continue;
                    }
                    None => {
                        slot.stamps = None;
                        continue;
                    }
                };
                let key = (file, stamp);
                slot.stamps = Some(key);
                // A large file must leave room for smaller checks.
                let mut slice = if i + 1 < group.len() && file.observed.size >= budget.content {
                    budget.content.div_ceil(2)
                } else {
                    budget.content
                };
                let offered = slice;
                if let Some(actual) = self.digest(root, path, key, &mut slice, &mut work) {
                    pending.push((path, file, name, stamp, actual == expected));
                }
                budget.content -= offered - slice;
            }
            budget.metadata += held;
        }
        let pairs: HashSet<_> = self.seen.values().filter_map(|s| s.stamps).collect();
        self.partial.retain(|key, _| pairs.contains(key));
        let live: HashSet<_> = pairs.iter().map(|&(file, _)| file).collect();
        self.digests.retain(|stamp, _| live.contains(stamp));

        // Reopen the database, including updates/, after the reads. Check
        // every list again: a new second claimant invalidates the comparison.
        let mut results = HashMap::new();
        let mut stop = || expired(BUDGET);
        if pending.is_empty() || stop() {
            return Some(results);
        }
        let current = Database::open(root, db.uid)?;
        match snapshot.current(&current, &mut stop) {
            Some(true) => {}
            None if stop() => return Some(results),
            _ => return None, // The ownership snapshot itself is no longer valid.
        }
        for (path, file, name, stamp, matches) in pending {
            if stop() {
                break;
            }
            if Stamp::at(&current.info, &name, db.uid) == Some(stamp)
                && host_stamp(root, path) == Some(file)
            {
                results.insert(path, matches);
            }
        }
        Some(results)
    }

    fn expected(
        &mut self,
        db: &Database,
        snapshot: &Snapshot,
        path: &[u8],
        budget: &mut u64,
        stop: &mut dyn FnMut() -> bool,
    ) -> Option<Proof> {
        let Claim::One(owner) = snapshot.paths.get(path)? else {
            return None;
        };
        let name = CString::new(format!("{}.md5sums", owner.as_str()?)).ok()?;
        let stamp = Stamp::at(&db.info, &name, db.uid)?;
        if stamp.observed.size > MAX_MANIFEST {
            return None;
        }
        if self.manifests.get(owner).is_none_or(|m| m.stamp != stamp) {
            if stamp.observed.size > *budget {
                return Some(Proof::Deferred(stamp));
            }
            let mut interrupted = false;
            let mut check = || {
                interrupted = stop();
                interrupted
            };
            let mut data = Vec::new();
            let loaded = read(&db.info, &name, stamp, budget, &mut check, |chunk| {
                data.extend_from_slice(chunk);
            });
            if loaded.is_none() {
                return interrupted.then_some(Proof::Deferred(stamp));
            }
            let sums = parse(&data, snapshot, owner, &mut check);
            if interrupted || (sums.is_some() && stop()) {
                return Some(Proof::Deferred(stamp));
            }
            let sums = sums.unwrap_or_default();
            self.manifests
                .insert(owner.clone(), Manifest { stamp, sums });
        }
        let sum = *self.manifests.get(owner)?.sums.get(path)?;
        Some(Proof::Ready(name, stamp, sum))
    }

    fn digest(
        &mut self,
        root: &OwnedFd,
        path: &[u8],
        key: (Stamp, Stamp),
        budget: &mut u64,
        stop: &mut dyn FnMut() -> bool,
    ) -> Option<Sum> {
        let (stamp, _) = key;
        if let Some(sum) = self.digests.get(&stamp) {
            return Some(*sum);
        }
        let size = stamp.observed.size;
        if (*budget == 0 && size != 0) || stop() {
            return None;
        }
        let mut progress = self.partial.remove(&key).unwrap_or_default();
        let relative = CString::new(path.strip_prefix(b"/")?).ok()?;
        let file = stamp.reader(root, &relative)?;
        let mut buffer = [0; 16 << 10];
        while progress.offset < size && *budget > 0 && !stop() {
            let left = usize::try_from((size - progress.offset).min(*budget)).ok()?;
            let len = left.min(buffer.len());
            let n = file.read_at(&mut buffer[..len], progress.offset).ok()?;
            if n == 0 {
                return None;
            }
            let bytes = u64::try_from(n).ok()?;
            *budget -= bytes;
            progress.offset += bytes;
            progress.digest.update(&buffer[..n]);
        }
        if Stamp::regular(&file)? != stamp {
            return None;
        }
        if progress.offset < size {
            self.partial.insert(key, progress);
            return None;
        }
        let sum = progress.digest.finalize().into();
        self.digests.insert(stamp, sum);
        Some(sum)
    }
}

fn read(
    parent: &OwnedFd,
    name: &CStr,
    stamp: Stamp,
    remaining: &mut u64,
    stop: &mut dyn FnMut() -> bool,
    mut consume: impl FnMut(&[u8]),
) -> Option<()> {
    let size = stamp.observed.size;
    *remaining = remaining.checked_sub(size)?;
    if stop() {
        return None;
    }
    let mut file = stamp.reader(parent, name)?;
    let mut buffer = [0; 16 << 10];
    let mut left = usize::try_from(size).ok()?;
    while left > 0 {
        if stop() {
            return None;
        }
        let len = left.min(buffer.len());
        let n = file.read(&mut buffer[..len]).ok()?;
        if n == 0 {
            return None;
        }
        consume(&buffer[..n]);
        left -= n;
    }
    (!stop() && Stamp::regular(&file)? == stamp).then_some(())
}

// dpkg records a hexadecimal digest, two spaces and a relative byte path.
// Reject incomplete, escaped or duplicate sampled records rather than guessing.
fn parse(
    data: &[u8],
    snapshot: &Snapshot,
    owner: &NameText,
    stop: &mut dyn FnMut() -> bool,
) -> Option<HashMap<Vec<u8>, Sum>> {
    let mut sums = HashMap::new();
    for line in data.strip_suffix(b"\n")?.split(|&b| b == b'\n') {
        if stop() {
            return None;
        }
        let (hex, rest) = line.split_at_checked(32)?;
        let relative = rest.strip_prefix(b"  ")?;
        if !hex.iter().all(u8::is_ascii_hexdigit)
            || relative.contains(&0)
            || relative
                .split(|&b| b == b'/')
                .any(|p| matches!(p, b"" | b"." | b".."))
        {
            return None;
        }
        let path = [b"/".as_slice(), relative].concat();
        if matches!(snapshot.paths.get(&path), Some(Claim::One(name)) if name == owner) {
            let mut sum = [0; 16];
            for (byte, pair) in sum.iter_mut().zip(hex.as_chunks::<2>().0) {
                *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            }
            if sums.insert(path, sum).is_some() {
                return None;
            }
        }
    }
    Some(sums)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};

    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn changed_descriptor_cannot_seed_a_partial_hash() {
        let tmp = TempDir::new("partial");
        let root = File::open(tmp.path()).unwrap().into();
        let file = tmp.path().join("file");
        fs::write(&file, b"sample").unwrap();
        let stamp = host_stamp(&root, b"/file").unwrap();
        let mut cache = Cache::default();
        let mut budget = 2;
        let mut probes = 0;
        let mut stop = || {
            probes += 1;
            if probes == 2 {
                fs::write(&file, b"changed").unwrap();
            }
            false
        };
        let result = cache.digest(&root, b"/file", (stamp, stamp), &mut budget, &mut stop);
        assert_eq!(result, None);
        assert_eq!(budget, 0);
        assert!(cache.partial.is_empty());
    }

    #[test]
    fn aliases_share_one_read_and_in_flight_changes_are_discarded() {
        let tmp = TempDir::new("sums");
        let root = File::open(tmp.path()).unwrap().into();
        let file = tmp.path().join("file");
        fs::write(&file, b"sample").unwrap();
        fs::hard_link(&file, tmp.path().join("alias")).unwrap();
        let stamp = host_stamp(&root, b"/file").unwrap();
        let mut cache = Cache::default();
        let mut budget = stamp.observed.size - 1;
        assert_eq!(
            cache.digest(&root, b"/file", (stamp, stamp), &mut budget, &mut || false),
            None
        );
        assert_eq!(budget, 0);
        budget += 1;
        let first = cache.digest(&root, b"/file", (stamp, stamp), &mut budget, &mut || false);
        assert!(first.is_some());
        assert_eq!(budget, 0);
        let alias = host_stamp(&root, b"/alias").unwrap();
        assert_eq!(
            cache.digest(&root, b"/alias", (alias, stamp), &mut budget, &mut || false),
            first
        );

        let mut changed = stamp;
        changed.ctime.1 ^= 1;
        let key = (changed, stamp);
        assert_eq!(
            cache.digest(&root, b"/file", key, &mut budget, &mut || false),
            None
        );

        budget = stamp.observed.size;
        let result = read(&root, c"file", stamp, &mut budget, &mut || false, |_| {
            fs::write(&file, b"changed").unwrap();
        });
        assert!(result.is_none());
    }
}
