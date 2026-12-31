//! Live exec records (P1.3.1): turns one record of the production exec
//! program ([`ExecRecord`]) into the process key, process snapshot and
//! `Exec` payload of a `process.exec` event. Pure: no `/proc`, no clock.
//!
//! Everything here comes from the kernel at `sched_process_exec`, in the
//! context of the task that exec'd, so a process that exits right after
//! its exec still gets a complete event, and nothing is read through a pid
//! that may already name another process. A value the program could not
//! read stays absent; nothing is guessed or filled in from elsewhere.
//!
//! Not in the record, so absent here: the resolved exe path and the
//! working directory (`d_path` is not available to tracepoints), the
//! environment (never read: it holds secrets), the fileless flag (a memory
//! file and a deleted file both have no links), login origin and container.
//! [`enrich`] adds the exe path and fileless evidence from `/proc` where it
//! can prove they belong to the record; [`sensor`] is the live reader.

pub use sensor::{
    ConnectSnapshot, ExecCounters, ExecCountersSnapshot, ExecSensor, HookSnapshot,
    LifecycleSnapshot, NetworkOptions, ProcessAttachment, ring_buffer_supported,
};

pub mod enrich;
pub mod sensor;

use std::sync::Arc;

use syte_common::{
    Argv, Capabilities, Credentials, EventPayload, Exec, FileId, GroupId, MonoTime, NameText,
    PathText, ProcessKey, ProcessRef, ProcessSnapshot, SensorEvent, Stdio, StdioKind, UserId,
    WallTime,
};
use syte_sensor_linux_ebpf::exec::{
    DecodeError, EXEC_ARGS_MAX, EXEC_FILENAME_MAX, ExecHeader, ExecRecord, flags,
};

use crate::procfs::limits::CMDLINE_MAX_BYTES;
use crate::procfs::parse::{encode_dev, parse_cmdline, tty_name};
use crate::procfs::{path_kind, socket_kind, start_ns_from_boottime};

// The kernel side keeps exactly what the userspace types can hold.
const _: () = assert!(EXEC_ARGS_MAX == CMDLINE_MAX_BYTES);
const _: () = assert!(EXEC_FILENAME_MAX == syte_common::limits::PATH_MAX_BYTES);

// Address families (include/linux/socket.h).
const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// What one exec record says, ready for an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecFacts {
    /// The process key: tgid plus the group leader's start, truncated to
    /// 10 ms ticks exactly as the startup snapshot does.
    pub key: ProcessKey,
    /// When the exec happened, nanoseconds on `CLOCK_BOOTTIME`: the clock
    /// of `ts_mono_ns` on Linux (LINUX-SENSORS.md, timestamps).
    pub boot_ns: u64,
    /// The process after the exec, with `has_tty` from the record. `exe`,
    /// `login_ip` and `container` are never set here. `parent` is the current `real_parent`, only when its
    /// start time is no later than this process's.
    /// `exe_id` is the exe's device and inode as `stat(2)` reports them,
    /// the encoding of the startup snapshot, and is set only when that is
    /// proven ([`exe_id`]).
    pub snapshot: ProcessSnapshot,
    /// The exec payload. `cwd`, `env` and `fileless` are never set here.
    /// `argv` is empty and flagged truncated when the argument area could
    /// not be read. `stdio` is set only when [`stdio_state`](Self::stdio_state)
    /// is [`StdioState::Complete`].
    pub exec: Exec,
    /// How far the standard descriptors were inspected.
    pub stdio_state: StdioState,
    /// The file name passed to exec, unresolved (relative, through
    /// symlinks or `/dev/fd/<n>`). Not the exe path. `None` when the
    /// program could not read it; the event is kept. Moved to
    /// [`Exec::requested_path`] at delivery only if enrichment is absent.
    pub filename: Option<PathText>,
    /// Link count at `sched_process_exec`, absent if the exe was not read.
    pub exe_nlink: Option<u32>,
    /// The exe's inode was read but the device `stat(2)` would report
    /// could not be proven (a filesystem whose `getattr` may report
    /// another device than its superblock's, or btrfs without the
    /// subvolume device), so `snapshot.exe_id` is absent.
    pub exe_id_unverified: bool,
}

/// How far the program inspected standard descriptors 0 to 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioState {
    /// The descriptor table was not read: nothing is known.
    NotInspected,
    /// The table was read but at least one descriptor was not: whether it
    /// is open is not known, so no `stdio` is reported.
    Partial,
    /// All three are known (open with their kind, or closed).
    Complete,
}

/// Why a record gave no event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// The record is not one well-formed record of this layout.
    Malformed(DecodeError),
    /// No start time or no tgid: no trustworthy process key.
    NoKey,
}

/// Decodes one ring buffer record and converts it.
pub fn convert(bytes: &[u8]) -> Result<ExecFacts, Rejected> {
    let record = ExecRecord::decode(bytes).map_err(Rejected::Malformed)?;
    facts(&record)
}

/// Converts one decoded record.
pub fn facts(record: &ExecRecord<'_>) -> Result<ExecFacts, Rejected> {
    let h = &record.header;
    let has = |bit: u32| h.flags & bit != 0;
    if !has(flags::START) || h.tgid == 0 {
        return Err(Rejected::NoKey);
    }
    let start_ns = start_ns_from_boottime(h.start_boottime_ns);
    let parent =
        (has(flags::PARENT) && h.ppid != 0 && h.parent_start_boottime_ns <= h.start_boottime_ns)
            .then(|| ProcessKey::new(h.ppid, start_ns_from_boottime(h.parent_start_boottime_ns)));
    let tty_nr = has(flags::TTY_DEV)
        .then(|| stat_dev(h.tty_dev))
        .and_then(|dev| u32::try_from(dev).ok());
    let exe_id = exe_id(h);
    let snapshot = ProcessSnapshot {
        parent,
        name: has(flags::COMM).then(|| comm(&h.comm)),
        exe_id,
        creds: has(flags::CREDS).then(|| creds(h)),
        session_id: has(flags::SID).then_some(h.sid),
        tty: tty_nr.and_then(tty_name),
        has_tty: has(flags::TTY_KNOWN).then(|| has(flags::HAS_TTY)),
        cgroup_id: has(flags::CGROUP).then_some(h.cgroup_id),
        ..ProcessSnapshot::default()
    };
    let argv = if has(flags::ARGS) {
        parse_cmdline(record.args, has(flags::ARGS_CUT))
    } else {
        Argv::from_partial_args::<&[u8]>([])
    };
    let (stdio, stdio_state) = stdio(h, tty_nr.unwrap_or(0));
    let exec = Exec {
        argv,
        requested_path: None,
        cwd: None,
        env: None,
        stdio,
        fileless: None,
        caps: has(flags::CAPS).then_some(Capabilities {
            effective: h.cap_effective,
            permitted: h.cap_permitted,
            inheritable: h.cap_inheritable,
            ambient: h.cap_ambient,
        }),
    };
    let filename = has(flags::FILENAME).then(|| {
        if has(flags::FILENAME_CUT) {
            PathText::from_partial_bytes(record.filename)
        } else {
            PathText::from_bytes(record.filename)
        }
    });
    Ok(ExecFacts {
        key: ProcessKey::new(h.tgid, start_ns),
        boot_ns: h.ktime_boot_ns,
        snapshot,
        exec,
        stdio_state,
        filename,
        exe_nlink: has(flags::EXE).then_some(h.exe_nlink),
        exe_id_unverified: has(flags::EXE) && exe_id.is_none(),
    })
}

impl ExecFacts {
    /// The `process.exec` event, stamped with [`boot_ns`](Self::boot_ns)
    /// and the given wall time ([`wall_ns`]).
    pub fn into_event(mut self, wall: WallTime) -> SensorEvent {
        // An unlink after the tracepoint is not evidence of fileless exec.
        if self.exe_nlink != Some(0)
            || self.snapshot.exe_id.is_none()
            || self.snapshot.exe.is_none()
        {
            self.exec.fileless = None;
        }
        if self.snapshot.exe.is_none() {
            self.exec.requested_path = self.filename;
        }
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(self.boot_ns),
            ts_wall: wall,
            proc: Some(ProcessRef::with_snapshot(self.key, Arc::new(self.snapshot))),
            payload: EventPayload::ProcessExec(self.exec),
        }
    }
}

/// The wall time of something that happened at `event_boot_ns`, given one
/// reading of both clocks taken when the record was read: the wall reading
/// minus the age of the record on `CLOCK_BOOTTIME`. Saturates at 0; a
/// record newer than the reading (clocks read in the other order) gets the
/// wall reading itself.
pub const fn wall_ns(event_boot_ns: u64, now_boot_ns: u64, now_wall_ns: u64) -> u64 {
    now_wall_ns.saturating_sub(now_boot_ns.saturating_sub(event_boot_ns))
}

// Filesystem magic numbers (include/uapi/linux/magic.h).
const EXT4_SUPER_MAGIC: u32 = 0xEF53;
const XFS_SUPER_MAGIC: u32 = 0x5846_5342;
const TMPFS_MAGIC: u32 = 0x0102_1994;
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;

/// The exe's identity as `stat(2)` reports it (`st_dev`, `st_ino`), when
/// the record proves the device:
///
/// - ext2/3/4, xfs and tmpfs report the superblock's device
///   (`generic_fillattr`, or the same assignment in `xfs_vn_getattr`), so
///   `i_sb->s_dev` is `st_dev`;
/// - btrfs reports the subvolume's anonymous device
///   (`btrfs_getattr`: `BTRFS_I(inode)->root->anon_dev`), which the program
///   reads when the kernel's BTF describes btrfs
///   ([`flags::EXE_STAT_DEV`]); without it the inode number alone could
///   belong to any subvolume.
///
/// Any other filesystem (overlayfs, network and FUSE filesystems) may report
/// another device: no id rather than a superblock device presented as
/// `st_dev`. Sources: docs/research/2026-12-15-btrfs-exec-identity.md.
pub fn exe_id(h: &ExecHeader) -> Option<FileId> {
    if h.flags & flags::EXE == 0 {
        return None;
    }
    let dev = match h.exe_magic {
        EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC | TMPFS_MAGIC => h.exe_dev,
        BTRFS_SUPER_MAGIC if h.flags & flags::EXE_STAT_DEV != 0 => h.exe_stat_dev,
        _ => return None,
    };
    Some(FileId::from_dev_inode(stat_dev(dev), h.exe_ino))
}

/// A kernel-internal device number (`major << 20 | minor`) in the encoding
/// `stat(2)` reports, which the startup snapshot uses.
fn stat_dev(dev: u32) -> u64 {
    encode_dev(dev >> 20, dev & 0xf_ffff)
}

/// `comm` up to its first NUL.
fn comm(raw: &[u8; 16]) -> NameText {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    NameText::from_bytes(raw.get(..end).unwrap_or_default())
}

fn creds(h: &ExecHeader) -> Credentials {
    Credentials {
        uid: UserId::from_uid(h.uid),
        euid: UserId::from_uid(h.euid),
        suid: UserId::from_uid(h.suid),
        fsuid: UserId::from_uid(h.fsuid),
        gid: GroupId::from_gid(h.gid),
        egid: GroupId::from_gid(h.egid),
        sgid: GroupId::from_gid(h.sgid),
        fsgid: GroupId::from_gid(h.fsgid),
    }
}

/// Descriptors 0, 1 and 2, when all three are known, and how far they
/// were inspected. `ctty` is the controlling terminal in the `tty_nr`
/// encoding, 0 for none or unknown.
fn stdio(h: &ExecHeader, ctty: u32) -> (Option<Stdio>, StdioState) {
    if h.flags & flags::STDIO_READ == 0 {
        return (None, StdioState::NotInspected);
    }
    let mut kinds = [StdioKind::Closed; 3];
    for (fd, kind) in kinds.iter_mut().enumerate() {
        if h.flags & (flags::STDIO_FAILED << fd) != 0 {
            return (None, StdioState::Partial);
        }
        if h.flags & (flags::STDIO_OPEN << fd) == 0 {
            continue;
        }
        *kind = open_kind(h.stdio_mode[fd], h.stdio_family[fd], h.stdio_rdev[fd], ctty);
    }
    let [stdin, stdout, stderr] = kinds;
    let stdio = Stdio {
        stdin,
        stdout,
        stderr,
    };
    (Some(stdio), StdioState::Complete)
}

// `S_IFMT` and `S_IFSOCK` (include/uapi/linux/stat.h).
const S_IFMT: u16 = 0o170_000;
const S_IFSOCK: u16 = 0o140_000;

/// The kind of an open descriptor from its inode's mode, its socket family
/// and its device number. A socket's family comes from the socket itself,
/// so it holds in any network namespace; a family other than unix, IPv4 and
/// IPv6, or 0 (not read), is [`StdioKind::Socket`]. The family counts only
/// when the mode says socket. A mode without a known file type is
/// [`StdioKind::Other`]: open, so never `closed`, and never a socket. Other files follow
/// the startup snapshot's rule ([`path_kind`]) without a path, so a
/// character device is a terminal by its number or as the controlling
/// terminal, not by its name.
fn open_kind(mode: u16, family: u16, rdev: u32, ctty: u32) -> StdioKind {
    if mode & S_IFMT == S_IFSOCK {
        return socket_kind(matches!(family, AF_INET | AF_INET6), family == AF_UNIX);
    }
    path_kind(b"", u32::from(mode), stat_dev(rdev), ctty)
}

#[cfg(test)]
mod tests {
    use syte_sensor_linux_ebpf::exec::EXEC_ABI;

    use super::*;

    const S_IFCHR: u16 = 0o020_000;
    const S_IFIFO: u16 = 0o010_000;
    const S_IFREG: u16 = 0o100_000;

    /// Kernel-internal device number.
    const fn kdev(major: u32, minor: u32) -> u32 {
        (major << 20) | minor
    }

    /// A shell started on `/dev/pts/3` by sshd, everything read.
    fn shell() -> ExecHeader {
        ExecHeader {
            abi: EXEC_ABI,
            flags: flags::ALL
                & !(flags::STDIO_FAILED * 0b111)
                & !flags::ARGS_CUT
                & !flags::FILENAME_CUT
                & !flags::EXE_STAT_DEV,
            // 12.345678901 s after boot, exec 5 ms later.
            ktime_boot_ns: 12_350_678_901,
            start_boottime_ns: 12_345_678_901,
            parent_start_boottime_ns: 2_000_000_001,
            cap_inheritable: 0,
            cap_permitted: 1 << 21,
            cap_effective: 0,
            cap_ambient: 0,
            cgroup_id: 7,
            exe_ino: 77,
            exe_dev: kdev(8, 1),
            exe_nlink: 1,
            tgid: 4242,
            pid: 4242,
            ppid: 4000,
            sid: 4000,
            uid: 1000,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 1000,
            egid: 1000,
            sgid: 1000,
            fsgid: 1000,
            tty_dev: kdev(136, 3),
            stdio_rdev: [kdev(136, 3), kdev(1, 3), 0],
            args_size: 9,
            stdio_mode: [S_IFCHR | 0o620, S_IFCHR | 0o666, S_IFSOCK | 0o777],
            stdio_family: [0, 0, AF_INET6],
            filename_len: 0,
            args_len: 0,
            exe_stat_dev: 0,
            comm: *b"bash\0\0\0\0\0\0\0\0\0\0\0\0",
            exe_magic: EXT4_SUPER_MAGIC,
            pad: 0,
        }
    }

    /// `shell` with only the values of the bits in `f` read: the others
    /// are 0, as the program writes them.
    fn with(f: u32) -> ExecHeader {
        let mut h = shell();
        h.flags = f;
        let has = |bit: u32| f & bit != 0;
        if !has(flags::START) {
            h.start_boottime_ns = 0;
        }
        if !has(flags::PARENT) {
            (h.ppid, h.parent_start_boottime_ns) = (0, 0);
        }
        if !has(flags::CREDS) {
            (h.uid, h.euid, h.suid, h.fsuid) = (0, 0, 0, 0);
            (h.gid, h.egid, h.sgid, h.fsgid) = (0, 0, 0, 0);
        }
        if !has(flags::CAPS) {
            (h.cap_inheritable, h.cap_permitted) = (0, 0);
            (h.cap_effective, h.cap_ambient) = (0, 0);
        }
        if !has(flags::EXE) {
            (h.exe_dev, h.exe_ino, h.exe_nlink, h.exe_magic) = (0, 0, 0, 0);
        }
        if !has(flags::EXE_STAT_DEV) {
            h.exe_stat_dev = 0;
        }
        if !has(flags::SID) {
            h.sid = 0;
        }
        if !has(flags::TTY_DEV) {
            h.tty_dev = 0;
        }
        if !has(flags::COMM) {
            h.comm = [0; 16];
        }
        if !has(flags::CGROUP) {
            h.cgroup_id = 0;
        }
        if !has(flags::ARGS) {
            h.args_size = 0;
        }
        let slots = h
            .stdio_mode
            .iter_mut()
            .zip(&mut h.stdio_family)
            .zip(&mut h.stdio_rdev);
        for (fd, ((mode, family), rdev)) in slots.enumerate() {
            if !has(flags::STDIO_OPEN << fd) {
                (*mode, *family, *rdev) = (0, 0, 0);
            }
        }
        h
    }

    /// The record bytes; a whole argument area sets `args_size` to its
    /// length.
    fn record(mut h: ExecHeader, filename: &[u8], args: &[u8]) -> Vec<u8> {
        h.filename_len = u16::try_from(filename.len()).unwrap();
        h.args_len = u16::try_from(args.len()).unwrap();
        if h.flags & flags::ARGS != 0 && h.flags & flags::ARGS_CUT == 0 {
            h.args_size = u32::try_from(args.len()).unwrap();
        }
        let mut b = h.to_bytes().to_vec();
        b.extend_from_slice(filename);
        b.extend_from_slice(args);
        b
    }

    fn uids(uid: u32, euid: u32) -> (UserId, UserId) {
        (UserId::from_uid(uid), UserId::from_uid(euid))
    }

    fn all(kind: StdioKind) -> Option<Stdio> {
        Some(Stdio {
            stdin: kind,
            stdout: kind,
            stderr: kind,
        })
    }

    #[test]
    fn a_full_record_gives_every_field() {
        let facts = convert(&record(shell(), b"/bin/bash", b"bash\0-l\0")).unwrap();
        assert_eq!(facts.key, ProcessKey::new(4242, 12_340_000_000));
        assert_eq!(facts.boot_ns, 12_350_678_901);
        let s = &facts.snapshot;
        assert_eq!(s.parent, Some(ProcessKey::new(4000, 2_000_000_000)));
        assert_eq!(s.name, Some(NameText::from("bash")));
        assert_eq!(s.exe, None);
        assert_eq!(s.exe_id, Some(FileId::from_dev_inode(encode_dev(8, 1), 77)));
        let creds = s.creds.unwrap();
        // Real and effective ids stay apart (a set-user-id exec).
        assert_eq!((creds.uid, creds.euid), uids(1000, 0));
        assert_eq!(s.effective_user(), Some(UserId::from_uid(0)));
        assert_eq!((creds.suid, creds.fsuid), uids(0, 0));
        assert_eq!(creds.gid, GroupId::from_gid(1000));
        assert_eq!(s.session_id, Some(4000));
        assert_eq!(s.tty, Some(NameText::from("pts/3")));
        assert_eq!(s.cgroup_id, Some(7));
        assert_eq!(facts.snapshot.has_tty, Some(true));
        assert_eq!(facts.exec.argv, Argv::from_args(["bash", "-l"]));
        assert_eq!(facts.stdio_state, StdioState::Complete);
        assert_eq!(
            facts.exec.stdio,
            Some(Stdio {
                stdin: StdioKind::Tty,
                stdout: StdioKind::Other,
                stderr: StdioKind::NetSocket,
            })
        );
        assert_eq!(facts.exec.caps.unwrap().permitted, 1 << 21);
        assert_eq!(
            (facts.exec.cwd.as_ref(), facts.exec.env.as_ref()),
            (None, None)
        );
        assert_eq!(facts.filename, Some(PathText::from("/bin/bash")));
    }

    #[test]
    fn fileless_needs_no_links_at_exec_and_verified_enrichment() {
        use syte_common::Fileless;

        for (links, enriched, expected) in [
            (Some(0), true, Some(Fileless::Deleted)),
            (Some(1), true, None),
            (None, true, None),
            (Some(0), false, None),
        ] {
            let mut h = with(flags::START | flags::FILENAME);
            if let Some(n) = links {
                h.flags |= flags::EXE;
                h.exe_magic = EXT4_SUPER_MAGIC;
                h.exe_dev = kdev(8, 1);
                h.exe_ino = 77;
                h.exe_nlink = n;
            }
            let mut facts = convert(&record(h, b"./tool", b"")).unwrap();
            assert_eq!(facts.exe_nlink, links);
            assert_eq!(facts.exec.fileless, None);
            facts.snapshot.exe = enriched.then(|| PathText::from("/tool (deleted)"));
            facts.exec.fileless = Some(Fileless::Deleted);
            let event = facts.into_event(WallTime::from_unix_nanos(0));
            let EventPayload::ProcessExec(exec) = event.payload else {
                unreachable!();
            };
            assert_eq!(exec.fileless, expected);
            assert_eq!(
                exec.requested_path,
                (!enriched).then(|| PathText::from("./tool"))
            );
        }
    }

    #[test]
    fn argv_does_not_supply_a_missing_filename() {
        let h = with(flags::START | flags::ARGS);
        let facts = convert(&record(h, b"", b"/bin/claimed\0")).unwrap();
        let event = facts.into_event(WallTime::from_unix_nanos(0));
        assert!(matches!(
            event.payload,
            EventPayload::ProcessExec(exec) if exec.requested_path.is_none()
        ));
    }

    #[test]
    fn an_unread_file_name_is_not_an_empty_one() {
        let facts = convert(&record(with(flags::START), b"", b"")).unwrap();
        assert_eq!(facts.filename, None);
        assert_eq!(facts.key, ProcessKey::new(4242, 12_340_000_000));
        let facts = convert(&record(with(flags::START | flags::FILENAME), b"", b"")).unwrap();
        assert_eq!(facts.filename, Some(PathText::from("")));
        // Bytes without the read bit are malformed.
        assert_eq!(
            convert(&record(with(flags::START), b"x", b"")),
            Err(Rejected::Malformed(DecodeError::Length))
        );
    }

    /// An exe on btrfs: superblock device 0:33, subvolume device 0:35.
    fn btrfs(stat_dev: Option<u32>) -> ExecHeader {
        ExecHeader {
            exe_magic: BTRFS_SUPER_MAGIC,
            exe_dev: kdev(0, 33),
            exe_ino: 3573,
            exe_stat_dev: stat_dev.unwrap_or(0),
            ..with(
                shell().flags
                    | if stat_dev.is_some() {
                        flags::EXE_STAT_DEV
                    } else {
                        0
                    },
            )
        }
    }

    #[test]
    fn btrfs_exe_ids_use_the_subvolume_device() {
        let facts = convert(&record(btrfs(Some(kdev(0, 35))), b"", b"")).unwrap();
        // The st_dev:st_ino stat(2) gives (Fedora 45 evidence 35:3573).
        assert_eq!(
            facts.snapshot.exe_id,
            Some(FileId::from_dev_inode(encode_dev(0, 35), 3573))
        );
        assert!(!facts.exe_id_unverified);
        // The same inode in another subvolume is another file.
        let other = convert(&record(btrfs(Some(kdev(0, 36))), b"", b"")).unwrap();
        assert_ne!(other.snapshot.exe_id, facts.snapshot.exe_id);
    }

    #[test]
    fn an_unproven_device_gives_no_exe_id() {
        // btrfs without the subvolume device (no btrfs BTF): never the
        // superblock device presented as st_dev.
        let facts = convert(&record(btrfs(None), b"", b"")).unwrap();
        assert_eq!(facts.snapshot.exe_id, None);
        assert!(facts.exe_id_unverified);
        // overlayfs and any other filesystem not known to report s_dev.
        for magic in [0x794c_7630, 0x6969, 0x6573_5546, 0] {
            let h = ExecHeader {
                exe_magic: magic,
                ..shell()
            };
            let facts = convert(&record(h, b"", b"")).unwrap();
            assert_eq!(facts.snapshot.exe_id, None, "{magic:#x}");
            assert!(facts.exe_id_unverified, "{magic:#x}");
        }
        // xfs and tmpfs report the superblock device.
        for magic in [XFS_SUPER_MAGIC, TMPFS_MAGIC] {
            let h = ExecHeader {
                exe_magic: magic,
                ..shell()
            };
            assert!(
                convert(&record(h, b"", b""))
                    .unwrap()
                    .snapshot
                    .exe_id
                    .is_some()
            );
        }
        // Exe not read: no id, and nothing unverified either.
        let facts = convert(&record(with(flags::START), b"", b"")).unwrap();
        assert!(!facts.exe_id_unverified);
    }

    #[test]
    fn the_key_matches_the_startup_snapshot() {
        // `/proc/<pid>/stat` shows 1234 ticks for this process.
        let facts = convert(&record(shell(), b"", b"")).unwrap();
        assert_eq!(
            Some(facts.key.start_ns()),
            crate::procfs::start_ns_from_ticks(1234)
        );
        // The event time keeps full resolution on the same clock.
        assert_eq!(facts.boot_ns % 10_000_000, 678_901);
    }

    #[test]
    fn unread_values_stay_absent() {
        let facts = convert(&record(with(flags::START), b"", b"")).unwrap();
        assert_eq!(facts.snapshot, ProcessSnapshot::default());
        assert_eq!(facts.filename, None);
        assert_eq!(facts.snapshot.has_tty, None);
        assert!(facts.exec.argv.args().is_empty());
        assert!(
            facts.exec.argv.is_truncated(),
            "unread argv is not complete"
        );
        assert_eq!(facts.exec.caps, None);
        // Not inspected is not "all closed".
        assert_eq!(facts.exec.stdio, None);
        assert_eq!(facts.stdio_state, StdioState::NotInspected);
    }

    #[test]
    fn read_zeros_are_values() {
        let h = ExecHeader {
            uid: 0,
            gid: 0,
            sid: 0,
            ..with(flags::START | flags::CREDS | flags::SID)
        };
        let facts = convert(&record(h, b"", b"")).unwrap();
        let creds = facts.snapshot.creds.unwrap();
        assert_eq!((creds.uid, creds.euid), uids(0, 0));
        assert_eq!(facts.snapshot.session_id, Some(0));
        // An empty argument area that was read is complete.
        let facts = convert(&record(with(flags::START | flags::ARGS), b"", b"")).unwrap();
        assert!(facts.exec.argv.args().is_empty());
        assert!(!facts.exec.argv.is_truncated());
    }

    #[test]
    fn inspected_descriptors_that_are_all_closed() {
        let h = with(flags::START | flags::STDIO_READ);
        let facts = convert(&record(h, b"", b"")).unwrap();
        assert_eq!(facts.stdio_state, StdioState::Complete);
        assert_eq!(facts.exec.stdio, all(StdioKind::Closed));
    }

    #[test]
    fn one_unknown_descriptor_leaves_stdio_empty() {
        for fd in 0..3 {
            // The other two open, this one not readable.
            let open = (flags::STDIO_OPEN * 0b111) & !(flags::STDIO_OPEN << fd);
            let h = with(flags::START | flags::STDIO_READ | open | (flags::STDIO_FAILED << fd));
            let facts = convert(&record(h, b"", b"")).unwrap();
            assert_eq!(facts.exec.stdio, None, "{fd}");
            assert_eq!(facts.stdio_state, StdioState::Partial, "{fd}");
        }
    }

    #[test]
    fn inconsistent_descriptor_records_are_malformed() {
        // A state bit without the table read, a slot without its state.
        let h = with(flags::START | flags::STDIO_OPEN);
        let bad = Err(Rejected::Malformed(DecodeError::Flags));
        assert_eq!(convert(&record(h, b"", b"")), bad);
        let h = ExecHeader {
            stdio_mode: [S_IFIFO, 0, 0],
            ..with(flags::START | flags::STDIO_READ)
        };
        let bad = Err(Rejected::Malformed(DecodeError::Inconsistent));
        assert_eq!(convert(&record(h, b"", b"")), bad);
    }

    #[test]
    fn an_unknown_descriptor_type_keeps_the_event() {
        // An open descriptor without recognizable file type bits, and a
        // family next to a non-socket mode: the event stays, only that
        // stream is `other` (or its type), never closed or a socket.
        let h = ExecHeader {
            stdio_mode: [0, 0o644, S_IFIFO],
            stdio_family: [AF_INET, 0, AF_INET6],
            stdio_rdev: [0; 3],
            ..with(flags::START | flags::STDIO_READ | (flags::STDIO_OPEN * 0b111))
        };
        let facts = convert(&record(h, b"", b"")).unwrap();
        assert_eq!(facts.key, ProcessKey::new(4242, 12_340_000_000));
        assert_eq!(facts.stdio_state, StdioState::Complete);
        assert_eq!(
            facts.exec.stdio,
            Some(Stdio {
                stdin: StdioKind::Other,
                stdout: StdioKind::Other,
                stderr: StdioKind::Pipe,
            })
        );
    }

    #[test]
    fn no_terminal_is_not_an_unknown_terminal() {
        let none = with(flags::START | flags::TTY_KNOWN);
        let facts = convert(&record(none, b"", b"")).unwrap();
        assert_eq!(
            (facts.snapshot.has_tty, facts.snapshot.tty),
            (Some(false), None)
        );
        // A terminal of a driver without a fixed name: present, no name.
        let hvc = ExecHeader {
            tty_dev: kdev(229, 0),
            ..with(flags::START | flags::TTY_KNOWN | flags::HAS_TTY | flags::TTY_DEV)
        };
        let facts = convert(&record(hvc, b"", b"")).unwrap();
        assert_eq!(
            (facts.snapshot.has_tty, facts.snapshot.tty),
            (Some(true), None)
        );
        // Present, device not read: still present.
        let present = with(flags::START | flags::TTY_KNOWN | flags::HAS_TTY);
        let facts = convert(&record(present, b"", b"")).unwrap();
        assert_eq!(
            (facts.snapshot.has_tty, facts.snapshot.tty),
            (Some(true), None)
        );
        // A device of 0 claimed as read is refused.
        let zero = ExecHeader {
            tty_dev: 0,
            ..with(flags::START | flags::TTY_KNOWN | flags::HAS_TTY | flags::TTY_DEV)
        };
        assert_eq!(
            convert(&record(zero, b"", b"")),
            Err(Rejected::Malformed(DecodeError::Inconsistent))
        );
    }

    #[test]
    fn records_without_a_key_are_rejected() {
        let h = with(shell().flags & !flags::START);
        assert_eq!(convert(&record(h, b"", b"")), Err(Rejected::NoKey));
        let h = ExecHeader { tgid: 0, ..shell() };
        assert_eq!(convert(&record(h, b"", b"")), Err(Rejected::NoKey));
        assert_eq!(
            convert(&[0; 3]),
            Err(Rejected::Malformed(DecodeError::Size))
        );
        let h = ExecHeader { abi: 0, ..shell() };
        assert_eq!(
            convert(&record(h, b"", b"")),
            Err(Rejected::Malformed(DecodeError::Abi))
        );
    }

    #[test]
    fn a_parent_younger_than_the_child_is_not_its_parent() {
        let h = ExecHeader {
            parent_start_boottime_ns: 12_345_678_902,
            ..shell()
        };
        assert_eq!(convert(&record(h, b"", b"")).unwrap().snapshot.parent, None);
        let h = ExecHeader { ppid: 0, ..shell() };
        assert_eq!(convert(&record(h, b"", b"")).unwrap().snapshot.parent, None);
        // Same tick as the child: a parent (the child cannot start first).
        let h = ExecHeader {
            parent_start_boottime_ns: 12_345_678_901,
            ..shell()
        };
        let parent = convert(&record(h, b"", b"")).unwrap().snapshot.parent;
        assert_eq!(parent, Some(ProcessKey::new(4000, 12_340_000_000)));
    }

    #[test]
    fn standard_stream_kinds_and_families() {
        let fd0 = |mode: u16, family: u16, rdev: u32| {
            let h = ExecHeader {
                stdio_mode: [mode, 0, 0],
                stdio_family: [family, 0, 0],
                stdio_rdev: [rdev, 0, 0],
                ..with(flags::START | flags::STDIO_READ | flags::STDIO_OPEN)
            };
            convert(&record(h, b"", b""))
                .unwrap()
                .exec
                .stdio
                .unwrap()
                .stdin
        };
        assert_eq!(fd0(S_IFSOCK, AF_INET, 0), StdioKind::NetSocket);
        assert_eq!(fd0(S_IFSOCK, AF_INET6, 0), StdioKind::NetSocket);
        assert_eq!(fd0(S_IFSOCK, AF_UNIX, 0), StdioKind::UnixSocket);
        // Netlink (16), or a family not read.
        assert_eq!(fd0(S_IFSOCK, 16, 0), StdioKind::Socket);
        assert_eq!(fd0(S_IFSOCK, 0, 0), StdioKind::Socket);
        assert_eq!(fd0(S_IFIFO, 0, 0), StdioKind::Pipe);
        assert_eq!(fd0(S_IFREG, 0, 0), StdioKind::File);
        assert_eq!(fd0(S_IFCHR, 0, kdev(4, 1)), StdioKind::Tty);
        assert_eq!(fd0(S_IFCHR, 0, kdev(1, 3)), StdioKind::Other);
        // Another driver's device is a terminal only as the controlling
        // terminal, which this record does not name.
        assert_eq!(fd0(S_IFCHR, 0, kdev(229, 0)), StdioKind::Other);
    }

    #[test]
    fn the_controlling_terminal_counts_as_a_terminal() {
        let h = ExecHeader {
            tty_dev: kdev(229, 0),
            stdio_mode: [S_IFCHR; 3],
            stdio_family: [0; 3],
            stdio_rdev: [kdev(229, 0), kdev(229, 1), kdev(1, 3)],
            ..with(
                flags::START
                    | flags::TTY_KNOWN
                    | flags::HAS_TTY
                    | flags::TTY_DEV
                    | flags::STDIO_READ
                    | (flags::STDIO_OPEN * 0b111),
            )
        };
        let stdio = convert(&record(h, b"", b"")).unwrap().exec.stdio.unwrap();
        assert_eq!(
            (stdio.stdin, stdio.stdout, stdio.stderr),
            (StdioKind::Tty, StdioKind::Other, StdioKind::Other)
        );
    }

    #[test]
    fn cut_and_non_utf8_values_are_kept_and_flagged() {
        let mut name = b"/tmp/\xff\xfe".to_vec();
        name.resize(EXEC_FILENAME_MAX, b'a');
        let mut args = b"a\0b\xffc".to_vec();
        args.resize(EXEC_ARGS_MAX, b'x');
        let h = ExecHeader {
            args_size: u32::try_from(EXEC_ARGS_MAX).unwrap() + 100,
            ..with(
                flags::START
                    | flags::ARGS
                    | flags::ARGS_CUT
                    | flags::FILENAME
                    | flags::FILENAME_CUT,
            )
        };
        let facts = convert(&record(h, &name, &args)).unwrap();
        let filename = facts.filename.clone().unwrap();
        assert!(filename.is_truncated());
        assert_eq!(filename.as_bytes(), &name[..]);
        assert_eq!(filename.as_str(), None);
        let kept = facts.exec.argv.args();
        assert_eq!(kept[0].as_bytes(), b"a");
        assert!(kept[1].as_bytes().starts_with(b"b\xffc"));
        assert!(facts.exec.argv.is_truncated());
        let event = facts.into_event(WallTime::from_unix_nanos(0));
        assert!(matches!(
            event.payload,
            EventPayload::ProcessExec(exec) if exec.requested_path == Some(filename)
        ));
        // A cut the decoder cannot confirm is refused, not guessed.
        let h = with(flags::START | flags::ARGS | flags::ARGS_CUT);
        assert_eq!(
            convert(&record(h, b"", b"a\0")),
            Err(Rejected::Malformed(DecodeError::Length))
        );
        // Complete values are not flagged.
        let h = with(flags::START | flags::ARGS | flags::FILENAME);
        let facts = convert(&record(h, b"./x", b"x\0")).unwrap();
        assert!(!facts.filename.unwrap().is_truncated());
        assert!(!facts.exec.argv.is_truncated());
    }

    #[test]
    fn the_longest_argument_area_fits_the_argv_budget() {
        let mut args = Vec::new();
        for _ in 0..256 {
            args.extend([b'a'; 32]);
            args.push(0);
        }
        assert_eq!(args.len(), EXEC_ARGS_MAX);
        let facts = convert(&record(with(flags::START | flags::ARGS), b"", &args)).unwrap();
        assert_eq!(facts.exec.argv.args().len(), 256);
        assert!(!facts.exec.argv.is_truncated());
    }

    #[test]
    fn comm_ends_at_the_first_nul() {
        let h = ExecHeader {
            comm: *b"a b\0junk\0\0\0\0\0\0\0\0",
            ..with(flags::START | flags::COMM)
        };
        let name = convert(&record(h, b"", b"")).unwrap().snapshot.name;
        assert_eq!(name, Some(NameText::from("a b")));
        let h = ExecHeader {
            comm: *b"0123456789abcdef",
            ..with(flags::START | flags::COMM)
        };
        let name = convert(&record(h, b"", b"")).unwrap().snapshot.name;
        assert_eq!(name, Some(NameText::from("0123456789abcdef")));
    }

    #[test]
    fn the_event_uses_the_boot_clock_and_the_given_wall_time() {
        let facts = convert(&record(shell(), b"", b"x\0")).unwrap();
        let key = facts.key;
        let event = facts.into_event(WallTime::from_unix_nanos(99));
        assert_eq!(event.ts_mono_ns, MonoTime::from_nanos(12_350_678_901));
        assert_eq!(event.ts_wall, WallTime::from_unix_nanos(99));
        let proc = event.proc.unwrap();
        assert_eq!(proc.key, key);
        assert!(proc.snapshot.is_some());
        assert!(matches!(event.payload, EventPayload::ProcessExec(_)));
    }

    #[test]
    fn wall_time_is_the_reading_minus_the_record_age() {
        assert_eq!(wall_ns(100, 150, 1_000), 950);
        assert_eq!(wall_ns(150, 150, 1_000), 1_000);
        // Read in the other order: never later than the reading.
        assert_eq!(wall_ns(200, 150, 1_000), 1_000);
        assert_eq!(wall_ns(0, u64::MAX, 5), 0);
    }
}
