//! Host dpkg hints only. Resolve unique listed paths without following links
//! or crossing mounts. Only compare bytes for matching, sampled executables;
//! dpkg's checksum is neither authentication nor a safety verdict.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use rustix::fs::{CWD, Dir, Mode, OFlags, ResolveFlags, openat2};
use syte_common::{FileId, NameText, PathText, ProcessKey};
use syte_sensor_linux::procfs::{self, limits::OBSERVE_MAX_KEYS};

use crate::rules::walk::open_dir;

mod checksums;

const MAX_RECORDS: usize = 12_000;
const MAX_FILE: u64 = 16 << 20;
const MAX_TOTAL: u64 = 96 << 20;
const RESCAN: Duration = Duration::from_secs(60);
const BUDGET: Duration = Duration::from_millis(400);

type Owners = HashMap<ProcessKey, (NameText, Option<bool>)>;
type Paths = HashMap<Vec<u8>, Claim>;
type Candidate<'a> = (ProcessKey, &'a [u8], Observed);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Observed {
    id: FileId,
    size: u64,
    mode: u32,
    mtime: i64,
}

enum Claim {
    Absent,
    One(NameText),
    Ambiguous,
}

// Keep only the sampled paths (including misses), not an inventory of
// everything installed. New paths can wait for the next permitted scan.
struct Snapshot {
    paths: Paths,
    status: Stamp,
    diversions: Option<Stamp>,
    lists: Vec<(CString, Stamp)>,
}

#[derive(Default)]
struct Cache {
    attempted: Option<Instant>,
    snapshot: Option<Snapshot>,
    previous: Vec<Vec<u8>>,
    checksums: checksums::Cache,
}

pub(super) fn owners(
    processes: &[procfs::ProcessObservation],
    mut cancelled: impl FnMut() -> bool,
) -> Owners {
    // The single observation worker owns this cache for its lifetime.
    thread_local! {
        static CACHE: RefCell<Cache> = RefCell::default();
    }
    let started = Instant::now();
    let mut stop = || cancelled() || started.elapsed() >= BUDGET;
    let paths = processes
        .iter()
        .take(OBSERVE_MAX_KEYS)
        .filter_map(|p| {
            let exe = p.executable.as_ref()?;
            let observed = Observed {
                id: exe.id,
                size: exe.size_bytes,
                mode: exe.mode,
                mtime: exe.mtime_secs,
            };
            Some((p.key, candidate(&exe.path)?, observed))
        })
        .collect::<Vec<_>>();
    if paths.is_empty() || stop() {
        return Owners::new();
    }
    let Ok(root) = open_dir(CWD, c"/") else {
        return Owners::new();
    };
    CACHE.with_borrow_mut(|cache| {
        cache
            .lookup(
                &root,
                0,
                &paths,
                &mut stop,
                checksums::Budget::new(Instant::elapsed),
            )
            .unwrap_or_default()
    })
}

fn candidate(path: &PathText) -> Option<&[u8]> {
    let bytes = path.as_bytes();
    let mut parts = bytes.strip_prefix(b"/")?.split(|&b| b == b'/');
    (!path.is_truncated()
        && !bytes.ends_with(b" (deleted)")
        && !bytes.iter().any(u8::is_ascii_control)
        && parts.all(|p| !matches!(p, b"" | b"." | b"..")))
    .then_some(bytes)
}

fn beneath(parent: BorrowedFd<'_>, name: &CStr, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    openat2(
        parent,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
}

// Called only with a unique, undiverted dpkg match. Recheck every sample:
// a cached package path can now refer to another file.
fn host_stamp(root: &OwnedFd, path: &[u8]) -> Option<Stamp> {
    let name = CString::new(path.strip_prefix(b"/")?).ok()?;
    let fd = beneath(root.as_fd(), &name, OFlags::PATH).ok()?;
    Stamp::regular(&File::from(fd))
}

impl Cache {
    fn lookup(
        &mut self,
        root: &OwnedFd,
        uid: u32,
        paths: &[Candidate<'_>],
        stop: &mut dyn FnMut() -> bool,
        budget: checksums::Budget,
    ) -> Option<Owners> {
        let db = Database::open(root, uid)?;
        let valid = match &self.snapshot {
            Some(snapshot) => snapshot.current(&db, stop)?,
            None => false,
        };
        let missing = !valid
            || self.snapshot.as_ref().is_none_or(|s| {
                paths
                    .iter()
                    .any(|&(_, path, _)| !s.paths.contains_key(path))
            });
        if missing && self.attempted.is_none_or(|t| t.elapsed() >= RESCAN) {
            self.attempted = Some(Instant::now());
            // Two scan windows at most, including negative results. Recompute
            // every claim rather than copying any previous ownership decision.
            let mut wanted: Paths = paths
                .iter()
                .map(|&(_, p, _)| (p.to_vec(), Claim::Absent))
                .collect();
            let current = wanted.keys().cloned().collect();
            for path in &self.previous {
                wanted.insert(path.clone(), Claim::Absent);
            }
            let snapshot = db.scan(wanted, stop)?;
            if !snapshot.current(&Database::open(root, uid)?, stop)? {
                return None;
            }
            self.previous = current;
            self.checksums.refresh(&snapshot, valid);
            self.snapshot = Some(snapshot);
        } else if !valid {
            return None;
        }
        let snapshot = self.snapshot.as_ref()?;
        let mut files = HashMap::new();
        let mut wanted = HashMap::new();
        let mut owners = Owners::new();
        for &(key, path, observed) in paths {
            if stop() {
                return None;
            }
            let Some(Claim::One(name)) = snapshot.paths.get(path) else {
                continue;
            };
            let Some(file) = *files.entry(path).or_insert_with(|| host_stamp(root, path)) else {
                continue;
            };
            if file.observed == observed {
                owners.insert(key, (name.clone(), None));
                wanted.insert(path, file);
            }
        }
        if stop() || !snapshot.records_match(&db)? {
            return None;
        }
        // Checksum work is optional. A timeout must not discard the owner hints.
        let matched = self
            .checksums
            .compare(root, &db, snapshot, wanted, stop, budget)?;
        for &(key, path, _) in paths {
            if let Some((_, result)) = owners.get_mut(&key) {
                *result = matched.get(path).copied();
            }
        }
        Some(owners)
    }
}

// Validate every contributing list, even those without a match: one
// changed in place could make a cached owner ambiguous. Directory mtimes
// alone do not catch such edits. O_PATH avoids reopening file contents.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Stamp {
    observed: Observed,
    mtime_nsec: i64,
    ctime: (i64, i64),
    uid: u32,
    links: u64,
}

impl Stamp {
    fn regular(file: &File) -> Option<Self> {
        let m = file.metadata().ok()?;
        m.is_file().then(|| Self {
            observed: Observed {
                id: FileId::new(m.dev(), u128::from(m.ino())),
                mode: m.mode(),
                size: m.len(),
                mtime: m.mtime(),
            },
            mtime_nsec: m.mtime_nsec(),
            ctime: (m.ctime(), m.ctime_nsec()),
            uid: m.uid(),
            links: m.nlink(),
        })
    }

    // Upgrade only the pinned regular descriptor via the kernel's own fd
    // table. A second read-open by pathname could race a device substitution.
    fn reader(self, parent: &OwnedFd, name: &CStr) -> Option<File> {
        let pin = File::from(beneath(parent.as_fd(), name, OFlags::PATH).ok()?);
        if Self::regular(&pin)? != self {
            return None;
        }
        let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd())).ok()?;
        (Self::regular(&file)? == self).then_some(file)
    }

    fn at(parent: &OwnedFd, name: &CStr, uid: u32) -> Option<Self> {
        Self::optional(parent, name, uid)?
    }

    // Only ENOENT means absent. A symlink or unreadable file is a gap.
    fn optional(parent: &OwnedFd, name: &CStr, uid: u32) -> Option<Option<Self>> {
        match beneath(parent.as_fd(), name, OFlags::PATH) {
            Ok(fd) => {
                let stamp = Self::regular(&File::from(fd))?;
                (stamp.uid == uid && stamp.observed.mode & 0o022 == 0 && stamp.links == 1)
                    .then_some(Some(stamp))
            }
            Err(rustix::io::Errno::NOENT) => Some(None),
            Err(_) => None,
        }
    }
}

impl Snapshot {
    fn records_match(&self, db: &Database) -> Option<bool> {
        Some(
            Stamp::at(&db.base, c"status", db.uid)? == self.status
                && Stamp::optional(&db.base, c"diversions", db.uid)? == self.diversions,
        )
    }

    fn current(&self, db: &Database, stop: &mut dyn FnMut() -> bool) -> Option<bool> {
        if stop() {
            return None;
        }
        if !self.records_match(db)? {
            return Some(false);
        }
        for (name, stamp) in &self.lists {
            if stop() {
                return None;
            }
            if Stamp::at(&db.info, name, db.uid)? != *stamp {
                return Some(false);
            }
        }
        Some(true)
    }
}

struct Database {
    base: OwnedFd,
    info: OwnedFd,
    uid: u32,
}

impl Database {
    fn open(root: &OwnedFd, uid: u32) -> Option<Self> {
        let directory = |parent: BorrowedFd<'_>, name: &CStr| {
            let fd = beneath(parent, name, OFlags::RDONLY | OFlags::DIRECTORY).ok()?;
            let stat = rustix::fs::fstat(&fd).ok()?;
            (stat.st_uid == uid && stat.st_mode & 0o022 == 0).then_some(fd)
        };
        let root = directory(root.as_fd(), c".")?;
        let var = directory(root.as_fd(), c"var")?;
        let lib = directory(var.as_fd(), c"lib")?;
        let base = directory(lib.as_fd(), c"dpkg")?;
        let info = directory(base.as_fd(), c"info")?;
        // Pending status fragments mean the main status file is incomplete.
        let updates = Dir::new(directory(base.as_fd(), c"updates")?).ok()?;
        for (i, entry) in updates.enumerate() {
            let entry = entry.ok()?;
            if i >= 2 || (entry.file_name() != c"." && entry.file_name() != c"..") {
                return None;
            }
        }
        Some(Self { base, info, uid })
    }

    fn scan(&self, mut paths: Paths, stop: &mut dyn FnMut() -> bool) -> Option<Snapshot> {
        let mut remaining = MAX_TOTAL;
        let mut read = |dir: &OwnedFd, name: &CStr| {
            let stamp = Stamp::at(dir, name, self.uid)?;
            let size = stamp.observed.size;
            if size > MAX_FILE || size > remaining {
                return None;
            }
            let file = stamp.reader(dir, name)?;
            remaining -= size;
            let mut data = Vec::with_capacity(usize::try_from(size + 1).ok()?);
            file.take(size + 1).read_to_end(&mut data).ok()?;
            (u64::try_from(data.len()).ok()? == size).then_some((stamp, data))
        };
        if stop() {
            return None;
        }
        let (status, bytes) = read(&self.base, c"status")?;
        let packages = installed(std::str::from_utf8(&bytes).ok()?, stop)?;
        drop(bytes);
        if stop() {
            return None;
        }
        let diversions = Stamp::optional(&self.base, c"diversions", self.uid)?;
        if let Some(stamp) = &diversions {
            let (opened, bytes) = read(&self.base, c"diversions")?;
            if opened != *stamp {
                return None;
            }
            exclude_diversions(&bytes, &mut paths, stop)?;
        }
        let mut lists = Vec::with_capacity(packages.len());
        for package in packages {
            if stop() {
                return None;
            }
            let name = CString::new(format!("{package}.list")).ok()?;
            let (stamp, bytes) = read(&self.info, &name)?;
            let owner = NameText::from(package.as_str());
            for (i, path) in bytes
                .strip_suffix(b"\n")?
                .split(|&b| b == b'\n')
                .enumerate()
            {
                if (i.is_multiple_of(1024) && stop())
                    || !path.starts_with(b"/")
                    || path.contains(&0)
                {
                    return None;
                }
                if let Some(claim) = paths.get_mut(path) {
                    match claim {
                        Claim::Absent => *claim = Claim::One(owner.clone()),
                        Claim::One(other) if *other != owner => *claim = Claim::Ambiguous,
                        _ => {}
                    }
                }
            }
            lists.push((name, stamp));
        }
        Some(Snapshot {
            paths,
            status,
            diversions,
            lists,
        })
    }
}

// A diversion is three lines: old path, new path, package (':' for local).
// Neither endpoint is a reliable claim from an ordinary .list file.
fn exclude_diversions(
    bytes: &[u8],
    paths: &mut Paths,
    stop: &mut dyn FnMut() -> bool,
) -> Option<()> {
    if bytes.is_empty() {
        return Some(());
    }
    let mut lines = bytes.strip_suffix(b"\n")?.split(|&b| b == b'\n');
    let mut remaining = MAX_RECORDS;
    while let Some(from) = lines.next() {
        remaining = remaining.checked_sub(1)?;
        if stop() {
            return None;
        }
        for path in [from, lines.next()?] {
            let mut parts = path.strip_prefix(b"/")?.split(|&b| b == b'/');
            if path.contains(&0) || parts.any(|p| matches!(p, b"" | b"." | b"..")) {
                return None;
            }
            if let Some(claim) = paths.get_mut(path) {
                *claim = Claim::Ambiguous;
            }
        }
        let package = lines.next()?;
        if package.is_empty() || package.contains(&b'/') || package.contains(&0) {
            return None;
        }
    }
    Some(())
}

// Derive dpkg's info basenames from installed status records, never from
// directory contents (removed packages can leave stale lists behind).
fn installed(status: &str, stop: &mut dyn FnMut() -> bool) -> Option<HashSet<String>> {
    let mut packages = HashSet::new();
    for (i, record) in status.strip_suffix('\n')?.split("\n\n").enumerate() {
        if i >= MAX_RECORDS || stop() {
            return None;
        }
        let (mut package, mut state, mut arch, mut multi) = (None, None, None, None);
        for (line_no, line) in record.lines().enumerate() {
            if line_no.is_multiple_of(1024) && stop() {
                return None;
            }
            if line.starts_with([' ', '\t']) {
                continue;
            }
            let (key, value) = line.split_once(':')?;
            let field = match key {
                "Package" => &mut package,
                "Status" => &mut state,
                "Architecture" => &mut arch,
                "Multi-Arch" => &mut multi,
                _ => continue,
            };
            if field.replace(value.trim()).is_some() {
                return None;
            }
        }
        let (want, state) = state?.split_once(' ')?;
        if !matches!(want, "install" | "hold" | "deinstall" | "purge" | "unknown") {
            return None;
        }
        match state {
            "ok installed" => {}
            "ok not-installed" | "ok config-files" => continue,
            _ => return None,
        }
        let (name, arch) = (package?, arch?);
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if name.len() < 2
            || !alnum(name.as_bytes()[0])
            || !name.bytes().all(|b| alnum(b) || b"+.-".contains(&b))
            || arch.is_empty()
            || !arch.bytes().all(|b| alnum(b) || b == b'-')
        {
            return None;
        }
        let id = match multi {
            Some("same") => format!("{name}:{arch}"),
            None | Some("no" | "foreign" | "allowed") => name.to_owned(),
            _ => return None,
        };
        if id.len() + ".list".len() > 255 || !packages.insert(id) {
            return None;
        }
    }
    Some(packages)
}

#[cfg(test)]
mod tests;
