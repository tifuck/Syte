//! One permission group, owned only by the responder. Call `open` only
//! after checking explicit protect opt-in, list and pack eligibility,
//! initial namespaces and store health. Revoke by dropping the group.
//!
//! Keep each original event file open until answered exactly once, even
//! when a worker gets a duplicate. Enforce the deadline outside this module;
//! allow on uncertainty. On stop or ANY read/answer error, immediately drop
//! the group: closing an event file alone does not release a pending exec.
//! An inode mark follows the directory, not its pathname. Before denying,
//! the caller must verify the direct regular file, actor and current policy.
//!
//! Linux can deny an exec before delivering its event if opening the
//! event file fails (including EMFILE). The descriptor probe is not a
//! reservation: other threads may take the slots before the read. Closing
//! the group cannot undo a denial already made by the kernel.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use rustix::fs::{Mode, OFlags, ResolveFlags, fstat, fstatfs, open, openat2};
use rustix::io::Errno;

pub(super) struct Group(OwnedFd);

pub(super) struct Permission {
    pub(super) file: File,
    pub(super) pid: u32,
    pub(super) pidfd: Option<OwnedFd>,
}

/// Pin the entire lookup to the trusted root mount. Separate mounts,
/// including bind mounts, and symlinks are out of scope.
fn directory() -> io::Result<OwnedFd> {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open("/", flags | OFlags::PATH, Mode::empty())?;
    // ext family, XFS or Btrfs only.
    let magic = (fstatfs(&dir)?.f_type as u64) & 0xffff_ffff;
    if !matches!(magic, 0xef53 | 0x5846_5342 | 0x9123_683e) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    // Older kernels reject O_PATH for a null-path fanotify_mark.
    for (name, access) in [("var", OFlags::PATH), ("tmp", OFlags::RDONLY)] {
        let parent = fstat(&dir)?;
        if parent.st_uid != 0 || parent.st_mode & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        dir = openat2(&dir, name, flags | access, Mode::empty(), resolve)?;
    }
    let leaf = fstat(&dir)?;
    if leaf.st_uid != 0 || leaf.st_mode & 0o7777 != 0o1777 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir)
}

/// Check simultaneous room for the event and pidfd, their worker copies
/// and two spare slots. Release all probes before marking or reading.
fn headroom(fd: &OwnedFd) -> io::Result<()> {
    let dup = || rustix::io::fcntl_dupfd_cloexec(fd, 3);
    let _slots = [dup()?, dup()?, dup()?, dup()?, dup()?, dup()?];
    Ok(())
}

impl Group {
    #[allow(unsafe_code)]
    pub(super) fn open() -> io::Result<Self> {
        if cfg!(any(test, feature = "test-hooks")) || !rustix::process::geteuid().is_root() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let dir = directory()?;
        let flags = libc::FAN_CLASS_CONTENT
            | libc::FAN_NONBLOCK
            | libc::FAN_CLOEXEC
            | libc::FAN_REPORT_PIDFD;
        let files = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: fanotify_init takes only integer flags.
        let raw = unsafe { libc::fanotify_init(flags, files as libc::c_uint) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful fanotify_init transfers a fresh descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        headroom(&fd)?;
        // SAFETY: both descriptors remain open; a null path marks the
        // pinned directory itself. No mount, filesystem or recursive mark.
        let result = unsafe {
            libc::fanotify_mark(
                fd.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_INODE | libc::FAN_MARK_ONLYDIR,
                libc::FAN_OPEN_EXEC_PERM | libc::FAN_EVENT_ON_CHILD,
                dir.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(fd))
    }

    /// Idle only. Return to the controller on readiness, timeout or interruption.
    pub(super) fn wait(&self, timeout: std::time::Duration) -> io::Result<()> {
        self.ready(timeout).map(|_| ())
    }

    fn ready(&self, timeout: std::time::Duration) -> io::Result<bool> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let timeout = timeout.min(std::time::Duration::from_millis(20));
        let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => Ok(false),
            Ok(_) if fds[0].revents() == PollFlags::IN => Ok(true),
            Ok(_) => Err(io::Error::other("fanotify group poll failed")),
            Err(e) => Err(e.into()),
        }
    }

    /// Read at most one record, and only after observing readiness.
    #[allow(unsafe_code)]
    pub(super) fn next(&self) -> io::Result<Option<Permission>> {
        if !self.ready(std::time::Duration::ZERO)? {
            return Ok(None);
        }
        headroom(&self.0)?;
        let mut buf = [0; RECORD_BYTES];
        // Even EAGAIN after readiness can mask an event fd allocation
        // failure. Propagate every read error so the caller disarms.
        let n = rustix::io::read(&self.0, &mut buf[..])?;
        let (file, pid, pidfd) = parse(&buf[..n], |raw| {
            // SAFETY: only a successful group read reaches here. Each
            // distinct, nonnegative fd in the known kernel layout is a
            // freshly installed descriptor transferred exactly once.
            unsafe { OwnedFd::from_raw_fd(raw) }
        })
        .ok_or(io::ErrorKind::InvalidData)?;
        Ok(Some(Permission {
            file: File::from(file),
            pid,
            pidfd: Some(pidfd),
        }))
    }

    /// One native `struct fanotify_response`. Never retry a partial write.
    pub(super) fn answer(&self, event: &Permission, deny: bool) -> io::Result<()> {
        if deny && event.pidfd.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let decision = if deny {
            libc::FAN_DENY
        } else {
            libc::FAN_ALLOW
        };
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&event.file.as_raw_fd().to_ne_bytes());
        bytes[4..].copy_from_slice(&decision.to_ne_bytes());
        if rustix::io::write(&self.0, &bytes)? != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

// fanotify_event_metadata plus one fanotify_event_info_pidfd. Even two
// metadata-only records cannot fit; larger records fail the read.
const RECORD_BYTES: usize = 24 + 8;

/// Adopt descriptors before filtering, so even a rejected event drops
/// both. Never take ownership from an unknown ABI or opaque info payload.
fn parse<T>(bytes: &[u8], mut receive: impl FnMut(i32) -> T) -> Option<(T, u32, T)> {
    let (meta, info) = bytes.split_first_chunk::<24>()?;
    if meta[4] != libc::FANOTIFY_METADATA_VERSION {
        return None;
    }
    let fd = i32::from_ne_bytes(meta[16..20].try_into().ok()?);
    let file = (fd >= 0).then(|| receive(fd));
    let info = info.first_chunk::<8>()?;
    if u16::from_ne_bytes([meta[6], meta[7]]) != 24
        || info[0] != libc::FAN_EVENT_INFO_TYPE_PIDFD
        || u16::from_ne_bytes([info[2], info[3]]) != 8
    {
        return None;
    }
    let raw = i32::from_ne_bytes(info[4..].try_into().ok()?);
    if raw < 0 || raw == fd {
        return None;
    }
    let pidfd = receive(raw);
    let len = u32::from_ne_bytes(meta[..4].try_into().ok()?);
    let mask = u64::from_ne_bytes(meta[8..16].try_into().ok()?);
    let pid = i32::from_ne_bytes(meta[20..].try_into().ok()?);
    if bytes.len() != RECORD_BYTES
        || usize::try_from(len).ok()? != RECORD_BYTES
        || mask & !libc::FAN_EVENT_ON_CHILD != libc::FAN_OPEN_EXEC_PERM
        || pid <= 0
    {
        return None;
    }
    Some((file?, u32::try_from(pid).ok()?, pidfd))
}

#[cfg(test)]
mod tests;
