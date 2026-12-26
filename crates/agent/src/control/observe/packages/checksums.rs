//! Compare only the current sample. Never use a manifest as a list of files to open.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use syte_common::NameText;

use super::{Claim, Database, Snapshot, Stamp, host_stamp};

const BUDGET: Duration = Duration::from_millis(50);
const MAX_MANIFEST: u64 = 256 << 10;
const MAX_METADATA: u64 = 1 << 20;
const MAX_CONTENT: u64 = 4 << 20;
type Sum = [u8; 16];

// Replaced with the ownership snapshot. Keep only its exact unique paths
// and the current window's distinct files (including hardlink aliases).
#[derive(Default)]
pub(super) struct Cache {
    manifests: HashMap<NameText, Manifest>,
    digests: HashMap<Stamp, Sum>,
}

struct Manifest {
    stamp: Stamp,
    sums: HashMap<Vec<u8>, Sum>,
}

impl Cache {
    pub(super) fn compare<'a>(
        &mut self,
        root: &OwnedFd,
        db: &Database,
        snapshot: &Snapshot,
        files: HashMap<&'a [u8], Stamp>,
        cancelled: &mut dyn FnMut() -> bool,
        elapsed: fn(&Instant) -> Duration,
    ) -> Option<HashMap<&'a [u8], bool>> {
        let start = Instant::now();
        let mut stopped = false;
        let mut stop = || {
            stopped = stopped || cancelled() || elapsed(&start) >= BUDGET;
            stopped
        };
        let mut metadata = MAX_METADATA;
        let mut content = MAX_CONTENT;
        let mut pending = Vec::new();
        let live: HashSet<_> = files.values().copied().collect();
        self.digests.retain(|stamp, _| live.contains(stamp));
        for (path, file) in files {
            if stop() {
                return Some(HashMap::new());
            }
            if file.observed.mode & 0o111 == 0 || file.observed.size > MAX_CONTENT {
                continue;
            }
            let Some((name, stamp, expected)) =
                self.expected(db, snapshot, path, &mut metadata, &mut stop)
            else {
                continue;
            };
            if let Some(actual) = self.digest(root, path, file, &mut content, &mut stop) {
                pending.push((path, file, name, stamp, actual == expected));
            }
        }

        // Reopen the database, including updates/, after the reads. Check
        // every list again: a new second claimant invalidates the comparison.
        let mut results = HashMap::new();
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
    ) -> Option<(CString, Stamp, Sum)> {
        let Claim::One(owner) = snapshot.paths.get(path)? else {
            return None;
        };
        let name = CString::new(format!("{}.md5sums", owner.as_str()?)).ok()?;
        let stamp = Stamp::at(&db.info, &name, db.uid)?;
        if stamp.observed.size > MAX_MANIFEST {
            return None;
        }
        if self.manifests.get(owner).is_none_or(|m| m.stamp != stamp) {
            let mut data = Vec::new();
            read(&db.info, &name, stamp, budget, stop, |chunk| {
                data.extend_from_slice(chunk);
            })?;
            let sums = parse(&data, snapshot, owner, stop).unwrap_or_default();
            if stop() {
                return None;
            }
            self.manifests
                .insert(owner.clone(), Manifest { stamp, sums });
        }
        let sum = *self.manifests.get(owner)?.sums.get(path)?;
        Some((name, stamp, sum))
    }

    fn digest(
        &mut self,
        root: &OwnedFd,
        path: &[u8],
        stamp: Stamp,
        budget: &mut u64,
        stop: &mut dyn FnMut() -> bool,
    ) -> Option<Sum> {
        if let Some(sum) = self.digests.get(&stamp) {
            return Some(*sum);
        }
        let relative = CString::new(path.strip_prefix(b"/")?).ok()?;
        let mut digest = Md5::new();
        read(root, &relative, stamp, budget, stop, |chunk| {
            digest.update(chunk);
        })?;
        let sum = digest.finalize().into();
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
            cache.digest(&root, b"/file", stamp, &mut budget, &mut || false),
            None
        );
        budget += 1;
        let first = cache.digest(&root, b"/file", stamp, &mut budget, &mut || false);
        assert!(first.is_some());
        assert_eq!(budget, 0);
        let alias = host_stamp(&root, b"/alias").unwrap();
        assert_eq!(
            cache.digest(&root, b"/alias", alias, &mut budget, &mut || false),
            first
        );

        budget = stamp.observed.size;
        let result = read(&root, c"file", stamp, &mut budget, &mut || false, |_| {
            fs::write(&file, b"changed").unwrap();
        });
        assert!(result.is_none());
    }
}
