//! Worker-only file checks. A first digest is an observation, not a verdict
//! that the file was clean. Keep only the last verified digest per name.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags, ResolveFlags, open, openat2};
use syte_common::{Event, EventPayload, GroupId, PathText, Sha256, UserId};
use syte_engine::ioc::FileIdentity;

const MAX_PATHS: usize = 4096;

pub(super) struct Files {
    root: Option<OwnedFd>,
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
            root: open(root, flags, Mode::empty()).ok(),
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
            EventPayload::FileCreate(e) if self.has_baseline(&e.path) => (&e.path, e.id?, e.meta?),
            EventPayload::FileWriteClose(e) => (&e.path, e.id?, e.meta?),
            EventPayload::FileRenameTo(e) => (&e.path, e.id?, e.meta?),
            _ => return None,
        };
        let fd = openat2(
            self.root.as_ref()?,
            watched(path)?,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_XDEV,
        )
        .ok()?;
        let pinned = File::from(fd);
        let identity = FileIdentity::of(&pinned).ok()?;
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
        let link = format!("/proc/self/fd/{}", pinned.as_raw_fd());
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let file = File::from(open(link, flags, Mode::empty()).ok()?);
        (FileIdentity::of(&file).ok()? == identity).then(|| (file, path.clone(), identity))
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

/// Use exact bytes, never path normalization or lossy conversion. Return
/// the relative name for resolution beneath the worker's pinned root.
fn watched(path: &PathText) -> Option<&OsStr> {
    if path.is_truncated() {
        return None;
    }
    let relative = path.as_bytes().strip_prefix(b"/")?;
    if relative != b"etc/ld.so.preload" {
        let name = relative
            .strip_prefix(b"etc/cron.d/")
            .or_else(|| relative.strip_prefix(b"etc/systemd/system/"))?;
        if matches!(name, b"" | b"." | b"..")
            || name.len() > 255
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return None;
        }
    }
    Some(OsStr::from_bytes(relative))
}

#[cfg(test)]
mod tests;
