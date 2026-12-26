//! Worker-only file checks. A first digest is an observation, not a verdict
//! that the file was clean. Keep only the last verified digest per name.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::ops::RangeInclusive;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat2};
use syte_common::{Event, EventPayload, FileId, FileMeta, GroupId, PathText, Sha256, UserId};
use syte_engine::ioc::FileIdentity;

use crate::control::access::{DB_LINE_MAX_BYTES, DB_MAX_BYTES};
use crate::daemon::homes::{pin_home_root, same_mount};

const MAX_PATHS: usize = 4096;
const MAX_HOMES: usize = 32;

pub(super) struct Files {
    root: Option<File>,
    system_uid: u32,
    user_uids: RangeInclusive<u32>,
    baseline: HashMap<PathText, Sha256>,
}

impl Default for Files {
    fn default() -> Self {
        Self::new(Path::new("/"))
    }
}

impl Files {
    fn new(root: &Path) -> Self {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Self {
            root: open(root, flags, Mode::empty()).ok().map(File::from),
            system_uid: 0,
            user_uids: 1000..=59999,
            baseline: HashMap::new(),
        }
    }

    pub(super) fn has_baseline(&self, path: &PathText) -> bool {
        self.baseline.contains_key(path)
    }

    /// Pin and validate the event's target before opening anything for I/O.
    /// The caller must check the returned identity again after hashing.
    pub(super) fn open(&self, event: &Event) -> Option<(File, PathText, FileIdentity)> {
        let (path, id, meta) = match &event.payload {
            // A rename from outside the watch can arrive as a create. Never
            // establish a first digest from a potentially unfinished create.
            EventPayload::FileCreate(e) if self.has_baseline(&e.path) || first_create(&e.path) => {
                (&e.path, e.id?, e.meta?)
            }
            EventPayload::FileWriteClose(e) => (&e.path, e.id?, e.meta?),
            EventPayload::FileRenameTo(e) => (&e.path, e.id?, e.meta?),
            _ => return None,
        };
        let pinned = pin(self.root.as_ref()?, watched(path)?)?;
        verified(&pinned, path, id, meta)
    }

    /// A moved-to event is a completed download even without a baseline.
    /// Never rely on an actor, sensor lookup or a previous passwd snapshot.
    pub(super) fn open_download(&self, event: &Event) -> Option<(File, PathText, FileIdentity)> {
        let (EventPayload::FileWriteClose(e) | EventPayload::FileCreate(e)) = &event.payload else {
            return None;
        };
        let (user, name) = download(&e.path)?;
        let meta = e.meta?;
        let uid = meta.owner?.uid()?;
        let root = self.root.as_ref()?;
        if !self.user_uids.contains(&uid) || !trusted_dir(root, self.system_uid) {
            return None;
        }
        let passwd = self.account(user, uid)?;
        let dirs = self.download_dirs(user, uid)?;
        let pinned = pin(dirs.last()?, OsStr::from_bytes(name))?;
        if pinned.metadata().ok()?.nlink() != 1 {
            return None;
        }
        // Re-pin /home from the root: a covering mount can expose the same
        // device and inode through a different mount. Never cross below it.
        let fresh = self.download_dirs(user, uid)?;
        if !dirs.iter().zip(&fresh).all(|(a, b)| same_dir(a, b)) {
            return None;
        }
        let relative = OsStr::from_bytes(e.path.as_bytes().strip_prefix(b"/home/")?);
        let current = pin(fresh.first()?, relative)?;
        if !same_mount(&current, &pinned)
            || FileIdentity::of(&current).ok()? != FileIdentity::of(&pinned).ok()?
            || FileIdentity::of(&pin(root, OsStr::new("etc/passwd"))?).ok()? != passwd
        {
            return None;
        }
        verified(&pinned, &e.path, e.id?, meta)
    }

    fn download_dirs(&self, user: &[u8], uid: u32) -> Option<[File; 3]> {
        let base = pin_home_root(self.root.as_ref()?, self.system_uid).ok()?;
        let home = pin(&base, OsStr::from_bytes(user))?;
        let downloads = pin(&home, OsStr::new("Downloads"))?;
        (trusted_dir(&home, uid) && trusted_dir(&downloads, uid)).then_some([base, home, downloads])
    }

    fn account(&self, user: &[u8], uid: u32) -> Option<FileIdentity> {
        let etc = pin(self.root.as_ref()?, OsStr::new("etc"))?;
        if !trusted_dir(&etc, self.system_uid) {
            return None;
        }
        let passwd = pin(&etc, OsStr::new("passwd"))?;
        let identity = FileIdentity::of(&passwd).ok()?;
        let stat = passwd.metadata().ok()?;
        let limit = u64::try_from(DB_MAX_BYTES).ok()?;
        if stat.uid() != self.system_uid
            || stat.mode() & 0o022 != 0
            || stat.nlink() != 1
            || identity.size() > limit
        {
            return None;
        }
        let mut bytes = Vec::new();
        readable(&passwd, identity)?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if u64::try_from(bytes.len()).ok()? != identity.size()
            || FileIdentity::of(&passwd).ok()? != identity
        {
            return None;
        }
        let mut count = 0;
        let mut found = false;
        for (index, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
            if index >= 65_536 {
                return None;
            }
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let name = line.split(|&b| b == b':').next()?;
            let owner = account(line).filter(|owner| self.user_uids.contains(owner));
            if name == user {
                if found || owner != Some(uid) || count >= MAX_HOMES {
                    return None;
                }
                found = true;
            }
            count += usize::from(owner.is_some());
        }
        found.then_some(identity)
    }

    /// Compare by name across atomic replacements. A flood of new names
    /// must not evict existing observations; deletes free their own slots.
    pub(super) fn observe(&mut self, path: &PathText, digest: Sha256) -> Option<Sha256> {
        watched(path)?;
        if let Some(previous) = self.baseline.get_mut(path) {
            let old = std::mem::replace(previous, digest);
            return (old != digest).then_some(old);
        }
        if self.baseline.len() < MAX_PATHS {
            self.baseline.insert(path.clone(), digest);
        }
        None
    }

    pub(super) fn forget(&mut self, event: &Event) {
        let removed = match &event.payload {
            EventPayload::FileDelete(e) => &e.path,
            EventPayload::FileRenameTo(e) if e.from != e.path => &e.from,
            _ => return,
        };
        self.baseline.remove(removed);
    }
}

fn same_dir(a: &File, b: &File) -> bool {
    same_mount(a, b)
        && matches!((a.metadata(), b.metadata()), (Ok(x), Ok(y))
            if x.dev() == y.dev() && x.ino() == y.ino())
}

fn trusted_dir(dir: &File, uid: u32) -> bool {
    dir.metadata()
        .is_ok_and(|stat| stat.is_dir() && stat.uid() == uid && stat.mode() & 0o022 == 0)
}

fn pin(parent: &File, name: &OsStr) -> Option<File> {
    let fd = openat2(
        parent,
        name,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .ok()?;
    Some(File::from(fd))
}

fn readable(pinned: &File, identity: FileIdentity) -> Option<File> {
    let link = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = File::from(open(link, flags, Mode::empty()).ok()?);
    (FileIdentity::of(&file).ok()? == identity).then_some(file)
}

fn verified(
    pinned: &File,
    path: &PathText,
    id: FileId,
    meta: FileMeta,
) -> Option<(File, PathText, FileIdentity)> {
    let identity = FileIdentity::of(pinned).ok()?;
    let stat = pinned.metadata().ok()?;
    if identity.file_id() != id
        || identity.size() != meta.size
        || identity.mtime_ns() != i128::from(meta.mtime.as_unix_nanos())
        || identity.ctime_ns() != i128::from(meta.ctime.as_unix_nanos())
        || meta.mode != Some(stat.mode())
        || meta.owner != Some(UserId::from_uid(stat.uid()))
        || meta.group != Some(GroupId::from_gid(stat.gid()))
    {
        return None;
    }
    Some((readable(pinned, identity)?, path.clone(), identity))
}

fn account(line: &[u8]) -> Option<u32> {
    if line.len() > DB_LINE_MAX_BYTES || line.contains(&0) {
        return None;
    }
    let mut fields = line.split(|&b| b == b':');
    let user = fields.next()?;
    let raw = fields.nth(1)?;
    let home = fields.nth(2)?;
    fields.next()?;
    if !component(user)
        || matches!(user.first(), Some(b'#' | b'+' | b'-'))
        || std::str::from_utf8(user).is_err()
        || home.strip_prefix(b"/home/")? != user
        || fields.next().is_some()
        || raw.len() > 10
        || !raw.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    std::str::from_utf8(raw).ok()?.parse().ok()
}

fn component(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..")
        && name.len() <= 255
        && !name.contains(&b'/')
        && !name.contains(&0)
}

pub(super) fn download(path: &PathText) -> Option<(&[u8], &[u8])> {
    if path.is_truncated() {
        return None;
    }
    let relative = path.as_bytes().strip_prefix(b"/home/")?;
    let mut parts = relative.splitn(2, |&b| b == b'/');
    let user = parts.next()?;
    let name = parts.next()?.strip_prefix(b"Downloads/")?;
    if !component(user)
        || matches!(user.first(), Some(b'#' | b'+' | b'-'))
        || !component(name)
        || [".crdownload", ".part", ".partial", ".download", ".tmp"]
            .iter()
            .any(|suffix| {
                let start = name.len().saturating_sub(suffix.len());
                name[start..].eq_ignore_ascii_case(suffix.as_bytes())
            })
    {
        return None;
    }
    Some((user, name))
}

// The system sensor may report an incoming move as a create. Only these
// targets warrant scanning a first create without seeding the baseline.
pub(super) fn first_create(path: &PathText) -> bool {
    let Some(name) = watched(path) else {
        return false;
    };
    let name = name.as_bytes();
    matches!(name, b"etc/crontab" | b"etc/profile" | b"etc/bash.bashrc")
        || (name.starts_with(b"etc/profile.d/") && name.ends_with(b".sh"))
}

/// Use exact bytes, never path normalization or lossy conversion. Return
/// the relative name for resolution beneath the worker's pinned root.
pub(super) fn watched(path: &PathText) -> Option<&OsStr> {
    if path.is_truncated() {
        return None;
    }
    let relative = path.as_bytes().strip_prefix(b"/")?;
    if !matches!(
        relative,
        b"etc/ld.so.preload" | b"etc/crontab" | b"etc/profile" | b"etc/bash.bashrc"
    ) {
        let name = relative
            .strip_prefix(b"etc/cron.d/")
            .or_else(|| relative.strip_prefix(b"etc/profile.d/"))
            .or_else(|| relative.strip_prefix(b"etc/systemd/system/"))?;
        if !component(name) {
            return None;
        }
    }
    Some(OsStr::from_bytes(relative))
}

#[cfg(test)]
mod tests;
