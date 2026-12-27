//! Fanotify notifications for exact names in `/etc` (preload, crontab and
//! shell startup) and direct children of `/etc/cron.d`, `/etc/profile.d`
//! and `/etc/systemd/system`. It only observes: the group's class has no
//! permission events, so it never holds a file operation up.
//!
//! # Watches
//!
//! Inode marks on the roots and, to notice when a root is created, removed
//! or replaced, on their parents `/etc` and `/etc/systemd`. The `/etc` mark
//! also covers the exact names, even when absent. Each directory is opened
//! from its parent's descriptor without following symlinks. A directory's
//! identity is its filesystem id and file handle; an event is matched to a
//! directory by that identity only, never by a path read afterwards. A
//! record of any other directory is counted (`records.unmatched`) and dropped.
//!
//! A change of a root's name in its parent, or a kernel queue overflow,
//! resolves all directories again. A periodic check also recovers a lost
//! `/etc` mark, which has no watched parent. A root marked late may hold
//! entries nobody reported: `roots.late` counts it, no event is made up.
//!
//! # Events
//!
//! Subdirectories are not reported. `path` is the root's path and the
//! entry's name. The process requires initial pid and time namespaces and
//! a live event pidfd bracketing a matching `/proc` start time. File
//! metadata requires a pinned regular destination matching the event's
//! target handle. The timestamps are those of the read.
//!
//! - Create, close after write, attribute change, delete: the kind of that
//!   name. The kernel merges changes of one entry into one record; its
//!   events come in that order. `records.order_unknown` counts records with
//!   both an appearance and a removal, whose real order is not known.
//! - Rename into cron.d or systemd/system: `file.rename_to` for a source in
//!   a watched directory (a parent included). From elsewhere the source is
//!   not known, so it is `file.create` of the destination, counted in
//!   `renames.source_unknown`.
//! - Rename onto an exact name or into profile.d: only a source in scope can
//!   be included. Other sources give `file.create` and `renames.source_unknown`.
//! - Rename out of scope or away from an exact name: `file.delete` of the
//!   old name.
//! - Kernels without `FAN_RENAME` (before 5.17, unless backported) report
//!   the two ends separately and nothing safely joins them: `file.delete`
//!   and `file.create` (`rename_pairs` 0).
//!
//! # Not seen
//!
//! Writes through `mmap` or another hard link's directory, files still
//! open for writing, a filesystem mounted over a watched directory, and a
//! replaced `/etc` until rechecked.
//!
//! If an exact name is a symlink, the entry watch does not
//! report writes to its target elsewhere.

mod attribution;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{CWD, Mode, OFlags, fstatvfs, openat};
use rustix::io::Errno;
use syte_common::{
    Counter, EventKind, EventPayload, FileEvent, FileRename, Ident, MessageText, PathText, Sensor,
    SensorContext, SensorError, SensorEvent, WatchAges,
};
use syte_engine::alert::AgentAlert;

use crate::alerts::{boot_ns, health_clock};
use crate::pipeline::{CounterSource, PipelineStats};
use crate::runner::MAX_POLL_TIMEOUT;

/// Bytes per read; one record is below 1 KiB.
const BUFFER_BYTES: usize = 64 * 1024;

/// `sizeof(struct fanotify_event_metadata)`.
const METADATA_BYTES: usize = 24;

/// `MAX_HANDLE_SZ`.
const HANDLE_BYTES: usize = 128;

const KINDS: [EventKind; 5] = [
    EventKind::FileCreate,
    EventKind::FileWriteClose,
    EventKind::FileRenameTo,
    EventKind::FileDelete,
    EventKind::FileAttrChange,
];

/// A watched directory.
struct Spec {
    path: &'static str,
    /// Its name in the parent.
    name: &'static str,
    /// The parent's index in [`SPECS`], always a lower one.
    parent: Option<usize>,
    /// The coverage gauge of a root; `None` for a parent.
    root: Option<&'static str>,
}

const RECHECK_INTERVAL: Duration = Duration::from_secs(30);

const ETC: usize = 0;
const CRON: usize = 2;
const SYSTEM: usize = 3;
const PROFILE_D: usize = 4;

const SPECS: [Spec; 5] = [
    Spec {
        path: "/etc",
        name: "etc",
        parent: None,
        root: None,
    },
    Spec {
        path: "/etc/systemd",
        name: "systemd",
        parent: Some(ETC),
        root: None,
    },
    Spec {
        path: "/etc/cron.d",
        name: "cron.d",
        parent: Some(ETC),
        root: Some("cron_d.watched"),
    },
    Spec {
        path: "/etc/systemd/system",
        name: "system",
        parent: Some(1),
        root: Some("systemd_system.watched"),
    },
    Spec {
        path: "/etc/profile.d",
        name: "profile.d",
        parent: Some(ETC),
        root: Some("profile_d.watched"),
    },
];

/// What identifies a directory in fanotify records.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirId {
    fsid: u64,
    handle_type: i32,
    handle: Vec<u8>,
}

/// The identities of the marked directories, by [`SPECS`] index.
type Ids = [Option<DirId>; SPECS.len()];

/// A borrowed directory or target handle in an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fid<'a> {
    fsid: u64,
    handle_type: i32,
    handle: &'a [u8],
}

impl Fid<'_> {
    fn matches(self, id: &DirId) -> bool {
        (id.fsid, id.handle_type, id.handle.as_slice())
            == (self.fsid, self.handle_type, self.handle)
    }
}

/// A directory entry as a record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry<'a> {
    fid: Fid<'a>,
    name: &'a [u8],
}

impl Entry<'_> {
    /// The index of the marked directory that holds the entry.
    fn dir(&self, ids: &Ids) -> Option<usize> {
        ids.iter()
            .position(|id| id.as_ref().is_some_and(|id| self.fid.matches(id)))
    }

    fn path(&self, dir: usize) -> PathText {
        let mut path = SPECS[dir].path.as_bytes().to_vec();
        path.push(b'/');
        path.extend_from_slice(self.name);
        PathText::from_bytes(&path)
    }
}

/// One fanotify record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record<'a> {
    mask: u64,
    pid: i32,
    /// Lookup key only. Parsing bytes never grants ownership.
    pidfd: Option<i32>,
    target: Option<Fid<'a>>,
    /// The directory itself, never a child name for lookup.
    directory_self: Option<Fid<'a>>,
    entry: Option<Entry<'a>>,
    /// The source of a `FAN_RENAME`.
    old: Option<Entry<'a>>,
    /// Its destination.
    new: Option<Entry<'a>>,
}

/// Why bytes are not a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Malformed {
    /// A length or a field inside the record.
    Record,
    /// Another metadata version than [`libc::FANOTIFY_METADATA_VERSION`].
    Version,
}

/// Splits what one read returned into records. After a bad record length
/// the rest cannot be told apart and is dropped with it.
struct Records<'a>(&'a [u8]);

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let Some(record) = take_record(&mut self.0) else {
            return Some(Err(Malformed::Record));
        };
        if record[4] != libc::FANOTIFY_METADATA_VERSION {
            self.0 = &[];
            return Some(Err(Malformed::Version));
        }
        Some(parse_record(record).ok_or(Malformed::Record))
    }
}

/// Takes `N` bytes off the front.
fn take<const N: usize>(buf: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = buf.split_first_chunk()?;
    *buf = rest;
    Some(*head)
}

fn take_record<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let buf = std::mem::take(input);
    let len = usize::try_from(u32::from_ne_bytes(*buf.first_chunk()?)).ok()?;
    let (record, rest) = buf
        .split_at_checked(len)
        .filter(|_| len >= METADATA_BYTES)?;
    *input = rest;
    Some(record)
}

fn infos(record: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_ne_bytes([*record.get(6)?, *record.get(7)?]));
    record.get(len..).filter(|_| len >= METADATA_BYTES)
}

fn take_info<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let len = usize::from(u16::from_ne_bytes([*input.get(2)?, *input.get(3)?]));
    let (info, rest) = input.split_at_checked(len)?;
    let body = info.get(4..)?;
    *input = rest;
    Some((info[0], body))
}

/// Collect every kernel-issued pidfd before any filtering, parsing of
/// variable-length names, or early return. Only walk framed info records;
/// bytes within a name or handle are never descriptors.
fn collect_pidfds(
    mut input: &[u8],
    mut receive: impl FnMut(i32) -> OwnedFd,
) -> HashMap<i32, OwnedFd> {
    let mut owned = HashMap::new();
    while let Some(record) = take_record(&mut input) {
        // Records rejects the read at this point. Never interpret unknown
        // layouts, even when bytes resemble a PIDFD info record.
        if record[4] != libc::FANOTIFY_METADATA_VERSION {
            break;
        }
        let Some(mut fields) = infos(record) else {
            continue;
        };
        while let Some((kind, mut body)) = take_info(&mut fields) {
            if kind == libc::FAN_EVENT_INFO_TYPE_PIDFD
                && let Some(fd) = take(&mut body).map(i32::from_ne_bytes)
                && fd >= 0
            {
                owned.entry(fd).or_insert_with(|| receive(fd));
            }
        }
    }
    owned
}

/// Parses `struct fanotify_event_metadata` and its information records.
fn parse_record(record: &[u8]) -> Option<Record<'_>> {
    let mut fields = record.get(8..)?;
    let mask = u64::from_ne_bytes(take(&mut fields)?);
    let event_fd = i32::from_ne_bytes(take(&mut fields)?);
    let pid = i32::from_ne_bytes(take(&mut fields)?);
    let mut infos = infos(record)?;
    let mut parsed = Record {
        mask,
        pid,
        pidfd: None,
        target: None,
        directory_self: None,
        entry: None,
        old: None,
        new: None,
    };
    let mut non_pidfd_infos = 0;
    while !infos.is_empty() {
        let (kind, mut body) = take_info(&mut infos)?;
        if kind == libc::FAN_EVENT_INFO_TYPE_PIDFD {
            let fd = i32::from_ne_bytes(body.try_into().ok()?);
            if parsed.pidfd.replace(fd).is_some() {
                return None;
            }
            continue;
        }
        non_pidfd_infos += 1;
        let slot = match kind {
            libc::FAN_EVENT_INFO_TYPE_FID => {
                if parsed.target.replace(parse_fid(&mut body)?).is_some() {
                    return None;
                }
                continue;
            }
            libc::FAN_EVENT_INFO_TYPE_DFID_NAME => &mut parsed.entry,
            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => &mut parsed.old,
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => &mut parsed.new,
            _ => continue,
        };
        let fid = parse_fid(&mut body)?;
        // FAN_REPORT_NAME supplies a NUL-terminated, four-byte-padded dot
        // for the directory itself. Only ATTRIB can do this on our marks.
        if kind == libc::FAN_EVENT_INFO_TYPE_DFID_NAME
            && mask == (libc::FAN_ONDIR | libc::FAN_ATTRIB)
            && body == b".\0\0\0"
            && !fid.handle.is_empty()
        {
            parsed.directory_self = Some(fid);
            continue;
        }
        if slot.replace(parse_entry(fid, body)?).is_some() {
            return None;
        }
    }
    // A self notification has no separate target or other name. Check
    // after parsing every field: the optional PIDFD can come first or last.
    if parsed.directory_self.is_some()
        && (non_pidfd_infos != 1
            || event_fd != libc::FAN_NOFD
            || parsed.pidfd.is_some_and(|fd| fd < libc::FAN_EPIDFD))
    {
        return None;
    }
    Some(parsed)
}

/// Parses `struct fanotify_event_info_fid` after its header: filesystem id,
/// file handle and, for directory entries, a following name.
fn parse_fid<'a>(body: &mut &'a [u8]) -> Option<Fid<'a>> {
    let low = u32::from_ne_bytes(take(body)?);
    let high = u32::from_ne_bytes(take(body)?);
    let len = usize::try_from(u32::from_ne_bytes(take(body)?)).ok()?;
    let handle_type = i32::from_ne_bytes(take(body)?);
    let (handle, rest) = body.split_at_checked(len).filter(|_| len <= HANDLE_BYTES)?;
    *body = rest;
    Some(Fid {
        fsid: fsid(low, high),
        handle_type,
        handle,
    })
}

fn parse_entry<'a>(fid: Fid<'a>, body: &'a [u8]) -> Option<Entry<'a>> {
    let name = &body[..body.iter().position(|b| *b == 0)?];
    (!name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/'))
        .then_some(Entry { fid, name })
}

/// A `__kernel_fsid_t` as `fstatvfs` gives it.
fn fsid(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

/// What to do about one record.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    payloads: Vec<EventPayload>,
    /// A watched directory may have been created, removed or replaced.
    refresh: bool,
    unmatched: bool,
    order_unknown: bool,
    source_unknown: bool,
}

fn file(path: PathText) -> FileEvent {
    FileEvent {
        path,
        id: None,
        meta: None,
    }
}

/// The payload of a kind with [`FileEvent`].
type ToPayload = fn(FileEvent) -> EventPayload;

/// The entry with the index of its directory, if that is a marked one.
fn locate<'a>(entry: Option<Entry<'a>>, ids: &Ids) -> Option<(Entry<'a>, usize)> {
    entry.and_then(|entry| Some((entry, entry.dir(ids)?)))
}

/// Translates one record (module docs, events).
fn translate(record: &Record<'_>, ids: &Ids) -> Outcome {
    let mut out = Outcome::default();
    if let Some(dir) = record.directory_self {
        out.unmatched = !ids.iter().flatten().any(|id| dir.matches(id));
        return out;
    }
    let locate = |entry| locate(entry, ids);
    let (entry, old, new) = (locate(record.entry), locate(record.old), locate(record.new));
    out.unmatched = [entry, old, new].iter().all(Option::is_none);
    out.refresh = [entry, old, new].into_iter().flatten().any(|(entry, dir)| {
        SPECS
            .iter()
            .any(|spec| spec.parent == Some(dir) && spec.name.as_bytes() == entry.name)
    });
    if record.mask & libc::FAN_ONDIR != 0 {
        return out;
    }
    let watched = |(entry, dir): &(Entry<'_>, usize)| {
        SPECS[*dir].root.is_some()
            || (*dir == ETC
                && matches!(
                    entry.name,
                    b"ld.so.preload" | b"crontab" | b"profile" | b"bash.bashrc"
                ))
    };
    if record.mask & libc::FAN_RENAME != 0 {
        let new = new.filter(watched);
        // Each exact name has its own removal watch.
        if let Some((entry, dir)) = old.filter(watched)
            && new.is_none_or(|(to, dest)| {
                (dir == ETC) != (dest == ETC) || (dir == ETC && entry.name != to.name)
            })
        {
            let path = entry.path(dir);
            out.payloads.push(EventPayload::FileDelete(file(path)));
        }
        if let Some((entry, dir)) = new {
            let path = entry.path(dir);
            // Only the original cron and systemd roots report parent staging names.
            let source = if matches!(dir, ETC | PROFILE_D) {
                old.filter(watched)
            } else {
                old
            };
            out.source_unknown = source.is_none();
            out.payloads.push(match source {
                Some((from, dir)) => EventPayload::FileRenameTo(FileRename {
                    path,
                    id: None,
                    from: from.path(dir),
                    meta: None,
                }),
                None => EventPayload::FileCreate(file(path)),
            });
        }
        return out;
    }
    let Some((entry, dir)) = entry.filter(watched) else {
        return out;
    };
    let appeared = libc::FAN_CREATE | libc::FAN_MOVED_TO;
    let removed = libc::FAN_DELETE | libc::FAN_MOVED_FROM;
    let kinds: [(u64, ToPayload); 4] = [
        (appeared, EventPayload::FileCreate),
        (libc::FAN_CLOSE_WRITE, EventPayload::FileWriteClose),
        (libc::FAN_ATTRIB, EventPayload::FileAttrChange),
        (removed, EventPayload::FileDelete),
    ];
    for (mask, payload) in kinds {
        if record.mask & mask != 0 {
            out.payloads.push(payload(file(entry.path(dir))));
        }
    }
    out.order_unknown = record.mask & appeared != 0 && record.mask & removed != 0;
    out
}

/// Why a directory is not marked.
#[derive(Debug)]
enum Unmarked {
    /// It does not exist; its parent's mark reports it when it appears.
    Missing,
    /// Its filesystem has no usable file handles or filesystem id.
    Unsupported(io::Error),
    Failed(io::Error),
}

impl From<io::Error> for Unmarked {
    fn from(e: io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::ENOENT) => Self::Missing,
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::ENODEV) => Self::Unsupported(e),
            _ => Self::Failed(e),
        }
    }
}

impl From<Errno> for Unmarked {
    fn from(e: Errno) -> Self {
        io::Error::from(e).into()
    }
}

/// The notification group and the marked directories. The descriptors keep
/// each old directory reachable until its mark is removed.
struct Group {
    fd: OwnedFd,
    dirs: [Option<OwnedFd>; SPECS.len()],
    ids: Ids,
    /// Whether the kernel has `FAN_RENAME`.
    rename_pairs: bool,
    /// Suppress repeated alerts for the same failed watch, not other losses.
    failed: [bool; SPECS.len()],
}

/// Prefer the target identity (also prevents merging different files
/// under one name). Kernels can support either reporting flag alone.
fn notification_group(
    initial_namespaces: bool,
    mut init: impl FnMut(u32) -> io::Result<OwnedFd>,
) -> io::Result<OwnedFd> {
    let base = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
    for flags in [
        libc::FAN_REPORT_DFID_NAME_TARGET,
        libc::FAN_REPORT_DFID_NAME,
    ] {
        if initial_namespaces {
            match init(base | flags | libc::FAN_REPORT_PIDFD) {
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
                other => return other,
            }
        }
        match init(base | flags) {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => continue,
            other => return other,
        }
    }
    Err(io::Error::from_raw_os_error(libc::EINVAL))
}

impl Group {
    fn new(initial_namespaces: bool) -> io::Result<Self> {
        let fd = notification_group(initial_namespaces, fanotify_init)?;
        Ok(Self {
            fd,
            dirs: [const { None }; SPECS.len()],
            ids: [const { None }; SPECS.len()],
            rename_pairs: true,
            failed: [false; SPECS.len()],
        })
    }

    fn mask(&self, index: usize) -> u64 {
        let moves = if self.rename_pairs {
            libc::FAN_RENAME
        } else {
            libc::FAN_MOVE
        };
        let mut mask = libc::FAN_CREATE | libc::FAN_DELETE | moves;
        if SPECS[index].root.is_none() {
            mask |= libc::FAN_ONDIR;
        }
        if SPECS[index].root.is_some() || index == ETC {
            mask |= libc::FAN_CLOSE_WRITE | libc::FAN_ATTRIB | libc::FAN_EVENT_ON_CHILD;
        }
        mask
    }

    /// Resolves the directory of `SPECS[index]` again and moves the mark if
    /// it is another one. Whether a mark was added.
    fn refresh(&mut self, index: usize) -> Result<bool, Unmarked> {
        let Some(next) = self.resolve(index).transpose() else {
            return Ok(false);
        };
        // The new mark is in place before the old one goes.
        let old = self.dirs[index].take();
        self.ids[index] = None;
        if let Some(old) = old {
            // A deleted directory took its mark with it.
            let _ = fanotify_mark(&self.fd, libc::FAN_MARK_REMOVE, self.mask(index), &old);
        }
        let (dir, id) = next?;
        self.dirs[index] = Some(dir);
        self.ids[index] = Some(id);
        Ok(true)
    }

    /// The directory now at the path, marked; `None` when it is the one
    /// already marked.
    fn resolve(&mut self, index: usize) -> Result<Option<(OwnedFd, DirId)>, Unmarked> {
        let spec = &SPECS[index];
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = match spec.parent {
            None => openat(CWD, spec.path, flags, Mode::empty()),
            Some(parent) => {
                let parent = self.dirs[parent].as_ref().ok_or(Unmarked::Missing)?;
                openat(parent, spec.name, flags, Mode::empty())
            }
        }?;
        let id = identify(&dir)?;
        if self.ids[index].as_ref() == Some(&id) {
            return Ok(None);
        }
        // An alias would share a mark: dropping one watch would break the other.
        if self.ids.iter().flatten().any(|marked| marked == &id) {
            return Err(Unmarked::Failed(io::ErrorKind::AlreadyExists.into()));
        }
        let marked = fanotify_mark(&self.fd, libc::FAN_MARK_ADD, self.mask(index), &dir);
        match marked {
            // The first mark finds out whether the kernel has FAN_RENAME.
            Err(e)
                if e.raw_os_error() == Some(libc::EINVAL)
                    && self.rename_pairs
                    && self.dirs.iter().all(Option::is_none) =>
            {
                self.rename_pairs = false;
                fanotify_mark(&self.fd, libc::FAN_MARK_ADD, self.mask(index), &dir)?;
            }
            other => other?,
        }
        Ok(Some((dir, id)))
    }
}

/// Creates a fanotify group; libc's binding, as neither rustix nor std has
/// one.
#[allow(unsafe_code)]
fn fanotify_init(flags: libc::c_uint) -> io::Result<OwnedFd> {
    // SAFETY: the call takes two integers and touches no memory of ours.
    // The second argument is O_RDONLY (0), the flags of event files; a
    // group that reports identifiers opens none.
    let fd = unsafe { libc::fanotify_init(flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is the new, valid descriptor the call just returned and
    // nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Adds or removes the inode mark of the directory `dir`.
#[allow(unsafe_code)]
fn fanotify_mark(
    group: &OwnedFd,
    action: libc::c_uint,
    mask: u64,
    dir: &OwnedFd,
) -> io::Result<()> {
    let flags = action | libc::FAN_MARK_INODE | libc::FAN_MARK_ONLYDIR;
    // SAFETY: both descriptors are open for the duration of the call, and a
    // null path is allowed: the mark is then on `dir` itself.
    let result = unsafe {
        libc::fanotify_mark(
            group.as_raw_fd(),
            flags,
            mask,
            dir.as_raw_fd(),
            std::ptr::null(),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The identity fanotify records use for a directory or pinned file.
#[allow(unsafe_code)]
fn identify(dir: &OwnedFd) -> Result<DirId, Unmarked> {
    /// `struct file_handle` with room for the largest handle.
    #[repr(C)]
    struct Handle {
        header: libc::file_handle,
        bytes: [u8; HANDLE_BYTES],
    }
    let mut handle = Handle {
        header: libc::file_handle {
            handle_bytes: 128,
            handle_type: 0,
            f_handle: [],
        },
        bytes: [0; HANDLE_BYTES],
    };
    let mut mount_id = 0;
    // SAFETY: the path is an empty C string, which AT_EMPTY_PATH allows.
    // The kernel writes one header, at most `handle_bytes` bytes after it,
    // all inside `handle` (repr(C), no padding: the bytes follow the
    // header), and one integer to `mount_id`. The pointer covers the whole
    // struct, and both outlive the call.
    let result = unsafe {
        libc::name_to_handle_at(
            dir.as_raw_fd(),
            c"".as_ptr(),
            (&raw mut handle).cast::<libc::file_handle>(),
            &raw mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let bytes = usize::try_from(handle.header.handle_bytes)
        .ok()
        .and_then(|len| handle.bytes.get(..len))
        .ok_or_else(|| Unmarked::Failed(io::ErrorKind::InvalidData.into()))?;
    Ok(DirId {
        fsid: fstatvfs(dir)?.f_fsid,
        handle_type: handle.header.handle_type,
        handle: bytes.to_vec(),
    })
}

/// The sensor's counters under `sensor.file.` (module docs).
#[derive(Debug, Default)]
pub(super) struct FileCounters {
    /// Per [`SPECS`] entry: 1 while it is marked.
    watched: [AtomicU64; SPECS.len()],
    /// Successful identity rechecks in boot nanoseconds plus one; zero is unknown.
    rechecked: [AtomicU64; SPECS.len()],
    rename_pairs: AtomicU64,
    late: AtomicU64,
    mark_failed: AtomicU64,
    unsupported: AtomicU64,
    overflow: AtomicU64,
    malformed: AtomicU64,
    unmatched: AtomicU64,
    order_unknown: AtomicU64,
    source_unknown: AtomicU64,
    /// Once per record translated into at least one payload.
    actor_known: AtomicU64,
    actor_unknown: AtomicU64,
    /// Once per record with at least one non-delete payload.
    target_known: AtomicU64,
    target_unknown: AtomicU64,
}

fn add(counter: &AtomicU64, happened: bool) {
    counter.fetch_add(u64::from(happened), Ordering::Relaxed);
}

impl FileCounters {
    fn note_refresh(
        &self,
        index: usize,
        result: &Result<bool, Unmarked>,
        now: impl FnOnce() -> u64,
    ) {
        if index != ETC && SPECS[index].root.is_none() {
            return;
        }
        let stamp = match result {
            // Only a fresh identify matching the marked directory counts.
            Ok(false) => now().saturating_add(1),
            // A new mark cannot inherit the previous identity's evidence.
            Ok(true) => 0,
            Err(_) => return,
        };
        self.rechecked[index].store(stamp, Ordering::Release);
    }

    fn watch_ages_at(&self, clock: impl FnOnce() -> u64) -> WatchAges {
        let stamps = self.rechecked.each_ref().map(|v| v.load(Ordering::Acquire));
        let now = clock();
        let age = |index: usize| {
            let stamp = stamps[index].checked_sub(1)?;
            let elapsed = Duration::from_nanos(now.checked_sub(stamp)?);
            Some(u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX))
        };
        WatchAges {
            etc: age(ETC),
            cron_d: age(CRON),
            systemd_system: age(SYSTEM),
            profile_d: age(PROFILE_D),
        }
    }
}

impl CounterSource for FileCounters {
    fn watch_ages(&self) -> Option<WatchAges> {
        Some(self.watch_ages_at(boot_ns))
    }

    fn counters(&self, out: &mut Vec<Counter>) {
        let roots = SPECS
            .iter()
            .zip(&self.watched)
            .filter_map(|(spec, watched)| Some((spec.root?, watched)));
        for (name, value) in roots.chain([
            ("ld_so_preload.watched", &self.watched[ETC]),
            ("shell_startup.watched", &self.watched[ETC]),
            ("rename_pairs", &self.rename_pairs),
            ("roots.late", &self.late),
            ("marks.failed", &self.mark_failed),
            ("marks.unsupported_filesystem", &self.unsupported),
            ("lost.overflow", &self.overflow),
            ("records.malformed", &self.malformed),
            ("records.unmatched", &self.unmatched),
            ("records.order_unknown", &self.order_unknown),
            ("renames.source_unknown", &self.source_unknown),
            ("records.actor_known", &self.actor_known),
            ("records.actor_unknown", &self.actor_unknown),
            ("records.target_known", &self.target_known),
            ("records.target_unknown", &self.target_unknown),
        ]) {
            if let Ok(name) = Ident::new(&format!("sensor.file.{name}")) {
                let value = value.load(Ordering::Acquire);
                out.push(Counter { name, value });
            }
        }
    }
}

/// Raises the sensor's health alerts; those from before
/// [`connect`](Self::connect) are kept and raised then.
#[derive(Default)]
pub(super) struct FileHealth(Mutex<(Option<PipelineStats>, Vec<AgentAlert>)>);

impl FileHealth {
    /// Starts delivering to `stats`.
    pub(super) fn connect(&self, stats: PipelineStats) {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for alert in slot.1.drain(..) {
            stats.raise_health(alert);
        }
        slot.0 = Some(stats);
    }

    pub(super) fn raise(&self, alert: AgentAlert) {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &slot.0 {
            Some(stats) => stats.raise_health(alert),
            None if !slot.1.contains(&alert) => slot.1.push(alert),
            None => {}
        }
    }
}

/// The file sensor (module docs).
pub(super) struct FileSensor {
    name: Ident,
    initial_namespaces: bool,
    counters: Arc<FileCounters>,
    health: Arc<FileHealth>,
}

impl fmt::Debug for FileSensor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSensor").finish_non_exhaustive()
    }
}

/// Clears the coverage gauges when the sensor ends and raises
/// `agent:sensor-failed` unless it ended cleanly, a panic included.
struct Coverage<'a> {
    sensor: &'a FileSensor,
    clean: bool,
}

impl Drop for Coverage<'_> {
    fn drop(&mut self) {
        for watched in &self.sensor.counters.watched {
            watched.store(0, Ordering::Relaxed);
        }
        if !self.clean {
            self.sensor.health.raise(AgentAlert::SensorFailed);
        }
    }
}

fn failed(what: &str, e: impl fmt::Display) -> SensorError {
    SensorError::Failed(MessageText::from(format!("{what}: {e}").as_str()))
}

impl FileSensor {
    /// The sensor, its counters and its health path.
    pub(super) fn new(
        initial_namespaces: bool,
    ) -> Option<(Self, Arc<FileCounters>, Arc<FileHealth>)> {
        let counters = Arc::<FileCounters>::default();
        let health = Arc::<FileHealth>::default();
        let sensor = Self {
            name: Ident::new("file").ok()?,
            initial_namespaces,
            counters: Arc::clone(&counters),
            health: Arc::clone(&health),
        };
        Some((sensor, counters, health))
    }

    /// Resolves every directory again, parents first, so that a change
    /// after a parent's mark is reported. Only a missing child directory
    /// can recover through a parent mark.
    fn refresh(&self, group: &mut Group, late: bool) {
        for (index, spec) in SPECS.iter().enumerate() {
            let result = group.refresh(index);
            let failed = match &result {
                Err(Unmarked::Missing) => index == ETC,
                _ => result.is_err(),
            };
            let newly_failed = failed && !group.failed[index];
            group.failed[index] = failed;
            // Publish the identity change before its gauge can report a new mark.
            self.counters.note_refresh(index, &result, boot_ns);
            let was = self.counters.watched[index]
                .swap(u64::from(group.ids[index].is_some()), Ordering::Release);
            if newly_failed {
                self.health.raise(AgentAlert::SensorFailed);
            }
            let error = match result {
                Ok(true) => {
                    log::info!("file sensor: watching {}", spec.path);
                    if late && spec.root.is_some() {
                        add(&self.counters.late, true);
                        log::warn!(
                            "file sensor: {} appeared or was replaced; changes made in it before \
                             now were not reported",
                            spec.path
                        );
                    }
                    continue;
                }
                Ok(false) => continue,
                Err(Unmarked::Missing) => {
                    if !late || was == 1 {
                        log::warn!(
                            "file sensor: {} or its parent is missing; not covered",
                            spec.path
                        );
                    }
                    continue;
                }
                Err(Unmarked::Unsupported(e)) => {
                    add(&self.counters.unsupported, true);
                    e
                }
                Err(Unmarked::Failed(e)) => {
                    add(&self.counters.mark_failed, true);
                    e
                }
            };
            if newly_failed {
                log::error!("file sensor: cannot watch {}: {error}", spec.path);
            }
        }
        self.counters
            .rename_pairs
            .store(u64::from(group.rename_pairs), Ordering::Relaxed);
    }

    fn observe(&self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut group =
            Group::new(self.initial_namespaces).map_err(|e| failed("fanotify_init", e))?;
        self.refresh(&mut group, false);
        let mut checked = Instant::now();
        let timeout = Timespec::try_from(MAX_POLL_TIMEOUT).map_err(|e| failed("poll", e))?;
        let mut buffer = vec![0; BUFFER_BYTES];
        while !ctx.stop_requested() {
            if checked.elapsed() >= RECHECK_INTERVAL {
                self.refresh(&mut group, true);
                checked = Instant::now();
            }
            match poll(&mut [PollFd::new(&group.fd, PollFlags::IN)], Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(failed("poll", e)),
            }
            let len = match rustix::io::read(&group.fd, &mut buffer[..]) {
                Ok(len) => len,
                Err(Errno::AGAIN | Errno::INTR) => continue,
                Err(e) => return Err(failed("reading fanotify records", e)),
            };
            let bytes = &buffer[..len];
            #[allow(unsafe_code)]
            let pidfds = collect_pidfds(bytes, |fd| {
                // SAFETY: only a successful read from our notification
                // group reaches here. Each distinct nonnegative PIDFD info
                // value transfers a newly installed descriptor to us once.
                unsafe { OwnedFd::from_raw_fd(fd) }
            });
            if !self.deliver(bytes, pidfds, &mut group, ctx)? {
                break;
            }
        }
        Ok(())
    }

    /// Emits the events of one read; `false` once the sink is closed.
    fn deliver(
        &self,
        records: &[u8],
        mut pidfds: HashMap<i32, OwnedFd>,
        group: &mut Group,
        ctx: SensorContext<'_>,
    ) -> Result<bool, SensorError> {
        let (ts_mono_ns, ts_wall) = health_clock();
        for record in Records(records) {
            ctx.seen(1);
            let record = match record {
                Ok(record) => record,
                Err(Malformed::Record) => {
                    add(&self.counters.malformed, true);
                    continue;
                }
                Err(Malformed::Version) => {
                    return Err(failed("fanotify", "unknown metadata version"));
                }
            };
            let pidfd = record.pidfd.and_then(|fd| pidfds.remove(&fd));
            let mut outcome = if record.mask & libc::FAN_Q_OVERFLOW != 0 {
                add(&self.counters.overflow, true);
                self.health.raise(AgentAlert::QueueLoss);
                Outcome {
                    refresh: true,
                    ..Outcome::default()
                }
            } else {
                translate(&record, &group.ids)
            };
            add(&self.counters.unmatched, outcome.unmatched);
            add(&self.counters.order_unknown, outcome.order_unknown);
            add(&self.counters.source_unknown, outcome.source_unknown);
            let proc = if outcome.payloads.is_empty() {
                ctx.filtered(1);
                None
            } else {
                let actor = pidfd
                    .as_ref()
                    .filter(|_| self.initial_namespaces)
                    .and_then(|fd| attribution::actor(record.pid, fd));
                add(&self.counters.actor_known, actor.is_some());
                add(&self.counters.actor_unknown, actor.is_none());
                if let Some(known) = attribution::annotate(&record, &mut outcome.payloads, group) {
                    add(&self.counters.target_known, known);
                    add(&self.counters.target_unknown, !known);
                }
                actor
            };
            for payload in outcome.payloads {
                let event = SensorEvent {
                    ts_mono_ns,
                    ts_wall,
                    proc: proc.clone(),
                    payload,
                };
                if !ctx.emit(event) {
                    return Ok(false);
                }
            }
            if outcome.refresh {
                self.refresh(group, true);
            }
        }
        Ok(true)
    }
}

impl Sensor for FileSensor {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &KINDS
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut coverage = Coverage {
            sensor: self,
            clean: false,
        };
        let result = self.observe(ctx);
        coverage.clean = result.is_ok();
        result
    }
}

#[cfg(test)]
mod tests;
