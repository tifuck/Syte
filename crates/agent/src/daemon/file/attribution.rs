//! Optional proofs for already in-scope events. A miss never drops an event.

use std::os::fd::{AsRawFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, StatxFlags, makedev, openat, openat2, statx,
};
use syte_common::{
    EventPayload, FileId, FileMeta, GroupId, ProcessKey, ProcessRef, UserId, WallTime,
};
use syte_sensor_linux::procfs::{limits::STAT_MAX_BYTES, parse::parse_stat};

use super::{DirId, Group, Ids, Record, identify, locate};

/// Both proc files are short kernel records. Reject a short or oversized
/// read rather than parsing a possibly truncated start time or PID.
fn proc_read(dir: &OwnedFd, path: &str) -> Option<Vec<u8>> {
    let fd = openat2(
        dir,
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .ok()?;
    let mut bytes = vec![0; STAT_MAX_BYTES + 1];
    let len = rustix::io::read(&fd, &mut bytes[..]).ok()?;
    if len > STAT_MAX_BYTES || rustix::io::read(&fd, &mut bytes[len..]).ok()? != 0 {
        return None;
    }
    bytes.truncate(len);
    bytes.ends_with(b"\n").then_some(bytes)
}

fn reports_pid(info: &[u8], pid: u32) -> bool {
    let mut pids = info
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"Pid:"));
    pids.next()
        .is_some_and(|p| p.trim_ascii() == pid.to_string().as_bytes())
        && pids.next().is_none()
}

pub(super) fn actor(pid: i32, pidfd: &OwnedFd) -> Option<ProcessRef> {
    let pid = u32::try_from(pid).ok().filter(|pid| *pid != 0)?;
    let dir = openat(
        CWD,
        "/proc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    // Resolve our own fd table, not a numeric directory in a potentially
    // different procfs PID namespace.
    let own = openat(
        &dir,
        "self",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let info = format!("fdinfo/{}", pidfd.as_raw_fd());
    let live = || {
        let bytes = proc_read(&own, &info)?;
        let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
        let ready = poll(&mut fds, Some(&Timespec::default())).ok()?;
        (ready == 0 && reports_pid(&bytes, pid)).then_some(())
    };
    stable_actor(pid, live, || proc_read(&dir, &format!("{pid}/stat")))
}

fn stable_actor(
    pid: u32,
    live: impl Fn() -> Option<()>,
    stat: impl Fn() -> Option<Vec<u8>>,
) -> Option<ProcessRef> {
    live()?;
    let stat = parse_stat(&stat()?).ok()?;
    let start = stat.start_ns()?;
    if stat.pid != pid
        || stat.exiting
        || stat.kernel_thread
        || start == 0
        || !matches!(stat.state, b'R' | b'S' | b'D' | b'T' | b't' | b'I')
    {
        return None;
    }
    live()?;
    Some(ProcessRef::new(ProcessKey::new(pid, start)))
}

fn wall(seconds: i64, nanos: u32) -> Option<WallTime> {
    let base = u64::try_from(seconds).ok()?.checked_mul(1_000_000_000)?;
    let ns = base.checked_add(u64::from(nanos))?;
    (nanos < 1_000_000_000).then_some(WallTime::from_unix_nanos(ns))
}

/// Lookup is cache-only, relative to the marked directory. Never cross a
/// mount, follow a link, or open a child for I/O. Both observations refer
/// to the same pinned inode even if the name changes again.
fn pin(dir: &OwnedFd, name: &[u8]) -> Option<(DirId, FileId, FileMeta)> {
    let fd = openat2(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::CACHED,
    )
    .ok()?;
    let needed = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::INO
        | StatxFlags::SIZE
        | StatxFlags::MTIME
        | StatxFlags::CTIME;
    let stat = statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        needed,
    )
    .ok()?;
    if stat.stx_mask & needed.bits() != needed.bits()
        || FileType::from_raw_mode(stat.stx_mode.into()) != FileType::RegularFile
    {
        return None;
    }
    let dev = makedev(stat.stx_dev_major, stat.stx_dev_minor);
    let id = FileId::from_dev_inode(dev, stat.stx_ino);
    let meta = FileMeta {
        mode: Some(stat.stx_mode.into()),
        owner: Some(UserId::from_uid(stat.stx_uid)),
        group: Some(GroupId::from_gid(stat.stx_gid)),
        size: stat.stx_size,
        mtime: wall(stat.stx_mtime.tv_sec, stat.stx_mtime.tv_nsec)?,
        ctime: wall(stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec)?,
    };
    Some((identify(&fd).ok()?, id, meta))
}

/// `None` for removal only, otherwise whether the destination was proven.
pub(super) fn annotate(
    record: &Record<'_>,
    payloads: &mut [EventPayload],
    group: &Group,
) -> Option<bool> {
    annotate_with(record, payloads, &group.ids, |dir, name| {
        pin(group.dirs[dir].as_ref()?, name)
    })
}

pub(super) fn annotate_with(
    record: &Record<'_>,
    payloads: &mut [EventPayload],
    ids: &Ids,
    pin: impl FnOnce(usize, &[u8]) -> Option<(DirId, FileId, FileMeta)>,
) -> Option<bool> {
    if payloads
        .iter()
        .all(|p| matches!(p, EventPayload::FileDelete(_)))
    {
        return None;
    }
    let destination = if record.mask & libc::FAN_RENAME != 0 {
        record.new
    } else {
        record.entry
    };
    let verified = record.target.and_then(|target| {
        let (entry, dir) = locate(destination, ids)?;
        if target.handle.is_empty() || target.fsid == 0 || target.fsid != entry.fid.fsid {
            return None;
        }
        let (actual, id, meta) = pin(dir, entry.name)?;
        target.matches(&actual).then_some((id, meta))
    });
    let Some((id, meta)) = verified else {
        return Some(false);
    };
    for payload in payloads {
        match payload {
            EventPayload::FileCreate(file)
            | EventPayload::FileWriteClose(file)
            | EventPayload::FileAttrChange(file) => {
                file.id = Some(id);
                file.meta = Some(meta);
            }
            EventPayload::FileRenameTo(file) => {
                file.id = Some(id);
                file.meta = Some(meta);
            }
            _ => {}
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn pidfd_requires_one_matching_live_pid_not_a_namespace_list() {
        assert!(reports_pid(b"ino:\t7\nPid:\t42\nNSpid:\t42 1\n", 42));
        for info in [
            "NSpid:\t42\n",
            "Pid:\t-1\n",
            "Pid:\t0\n",
            "Pid:\t420\n",
            "Pid:\t42\nPid:\t43\n",
        ] {
            assert!(!reports_pid(info.as_bytes(), 42));
        }
    }

    #[test]
    fn stat_is_usable_only_between_two_live_pidfd_confirmations() {
        let stat = |pid, state, flags, start| {
            format!("{pid} (job) {state} 1 1 1 0 0 {flags} 0 0 0 0 0 0 0 0 0 0 1 0 {start}\n")
                .into_bytes()
        };
        let valid = || Some(stat(42, 'S', 0, 12));
        let expected = ProcessRef::new(ProcessKey::new(42, 120_000_000));
        assert_eq!(stable_actor(42, || Some(()), valid), Some(expected));
        let first = Cell::new(true);
        let gone = || first.replace(false).then_some(());
        assert_eq!(stable_actor(42, gone, valid), None);
        assert_eq!(stable_actor(42, || None, valid), None);
        for bad in [
            stat(43, 'S', 0, 12),
            stat(42, 'Z', 0, 12),
            stat(42, 'S', 4, 12),
            stat(42, 'R', 0, 0),
            b"42 (truncated) S".to_vec(),
        ] {
            assert_eq!(stable_actor(42, || Some(()), || Some(bad.clone())), None);
        }
    }
}
