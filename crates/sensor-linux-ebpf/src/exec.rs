//! The production exec record (P1.3.1): what the exec program writes to its
//! ring buffer for one `sched_process_exec`, and its decoder for the host.
//!
//! One record is an [`ExecHeader`] followed by the bytes of the file name
//! passed to exec and then the bytes of the argument area, each as long as
//! its length field says. The program fills a per-CPU buffer and outputs
//! only the used bytes, so a record is between [`EXEC_HEADER_SIZE`] and
//! [`EXEC_RECORD_MAX_SIZE`] bytes.
//!
//! Every value the program could not read is marked missing by a clear bit
//! in [`ExecHeader::flags`] and is 0 in the record; 0 is never a sentinel
//! for missing (0 is a valid uid and a valid session id). Host byte order;
//! the record never leaves the host. [`ExecRecord::decode`] checks that the
//! record is self-consistent (size, ABI version, flags, lengths, unread
//! values zero, standard-descriptor slots); what the values mean is the
//! host's business.

use core::mem::{offset_of, size_of};

/// Version of this layout. The program writes it into every record; the
/// decoder refuses any other value, so a program and a reader built from
/// different sources cannot misread each other.
pub const EXEC_ABI: u32 = 2;

/// Most bytes of the exec file name kept: Linux `PATH_MAX`, which bounds the
/// name `getname` accepts (terminating NUL included), so it is never cut in
/// practice.
pub const EXEC_FILENAME_MAX: usize = 4096;

/// Most bytes of the argument area kept (`mm->arg_start` to `arg_end`, each
/// argument with its NUL): the userspace command-line budget, 8192 bytes of
/// arguments plus one NUL for each of at most 256 arguments.
pub const EXEC_ARGS_MAX: usize = 8192 + 256;

/// Size of [`ExecHeader`].
pub const EXEC_HEADER_SIZE: usize = 200;

/// Largest record.
pub const EXEC_RECORD_MAX_SIZE: usize = EXEC_HEADER_SIZE + EXEC_FILENAME_MAX + EXEC_ARGS_MAX;

const _: () = assert!(size_of::<ExecHeader>() == EXEC_HEADER_SIZE);
const _: () = assert!(EXEC_FILENAME_MAX <= u16::MAX as usize);
const _: () = assert!(EXEC_ARGS_MAX <= u16::MAX as usize);

/// Bits of [`ExecHeader::flags`]. A value whose bit is clear was not read and
/// is 0 in the record.
pub mod flags {
    /// `start_boottime_ns` was read. Without it the record has no process
    /// key.
    pub const START: u32 = 1 << 0;
    /// `ppid` and `parent_start_boottime_ns` were read.
    pub const PARENT: u32 = 1 << 1;
    /// The eight credential ids were read.
    pub const CREDS: u32 = 1 << 2;
    /// The four capability sets were read.
    pub const CAPS: u32 = 1 << 3;
    /// `exe_dev`, `exe_ino`, `exe_nlink` and `exe_magic` were read.
    pub const EXE: u32 = 1 << 4;
    /// `sid` was read.
    pub const SID: u32 = 1 << 5;
    /// Whether the process has a controlling terminal was read.
    pub const TTY_KNOWN: u32 = 1 << 6;
    /// The process has a controlling terminal (needs [`TTY_KNOWN`]).
    pub const HAS_TTY: u32 = 1 << 7;
    /// `tty_dev` was read (needs [`HAS_TTY`]).
    pub const TTY_DEV: u32 = 1 << 8;
    /// `comm` was read.
    pub const COMM: u32 = 1 << 9;
    /// `args_size` was read and the argument area copied whole or up to
    /// [`EXEC_ARGS_MAX`](super::EXEC_ARGS_MAX): `args_len` is the smaller of
    /// the two. Clear when either read failed; `args_size` and `args_len`
    /// are then 0.
    pub const ARGS: u32 = 1 << 10;
    /// `args_size` is over [`EXEC_ARGS_MAX`](super::EXEC_ARGS_MAX), so the
    /// copy was cut (needs [`ARGS`]; set exactly then).
    pub const ARGS_CUT: u32 = 1 << 11;
    /// The file name was longer than
    /// [`EXEC_FILENAME_MAX`](super::EXEC_FILENAME_MAX) and was cut;
    /// `filename_len` is then exactly that maximum (needs [`FILENAME`]).
    pub const FILENAME_CUT: u32 = 1 << 12;
    /// `cgroup_id` was read.
    pub const CGROUP: u32 = 1 << 13;
    /// The descriptor table was inspected for descriptors 0 to 2. Clear:
    /// not inspected, and every `STDIO_*` bit and slot is 0. Set: each
    /// descriptor is open ([`STDIO_OPEN`]), could not be read
    /// ([`STDIO_FAILED`]) or, with neither bit, closed.
    pub const STDIO_READ: u32 = 1 << 14;
    /// The file name was read; `filename_len` bytes follow the header (0
    /// is an empty name read). Clear: not read, and `filename_len` is 0.
    pub const FILENAME: u32 = 1 << 15;
    /// Standard descriptor 0 is open and its `stdio_*` slot was read. Shift
    /// left by the descriptor number for descriptors 1 and 2.
    pub const STDIO_OPEN: u32 = 1 << 16;
    /// Standard descriptor 0 could not be read: whether it is open is not
    /// known. Shift left by the descriptor number for 1 and 2. Never set
    /// together with the matching [`STDIO_OPEN`] bit.
    pub const STDIO_FAILED: u32 = 1 << 19;
    /// `exe_stat_dev` was read: the device number `stat(2)` reports for the
    /// exe where the filesystem reports another one than its superblock's
    /// (btrfs: the subvolume's anonymous device). Needs [`EXE`].
    pub const EXE_STAT_DEV: u32 = 1 << 22;
    /// Every defined bit.
    pub const ALL: u32 = ((1 << 16) - 1) | (0b111 << 16) | (0b111 << 19) | EXE_STAT_DEV;
}

/// The fixed part of one exec record, as the program writes it.
///
/// Process ids are as seen from the initial pid namespace, credential ids
/// from the initial user namespace, device numbers in the kernel's internal
/// encoding (`major << 20 | minor`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecHeader {
    /// [`EXEC_ABI`].
    pub abi: u32,
    /// Which values were read ([`flags`]).
    pub flags: u32,
    /// When the exec happened: `bpf_ktime_get_boot_ns`, nanoseconds on
    /// `CLOCK_BOOTTIME`.
    pub ktime_boot_ns: u64,
    /// `task->group_leader->start_boottime`: the raw process start on
    /// `CLOCK_BOOTTIME`, before the process-key truncation to 10 ms ticks.
    pub start_boottime_ns: u64,
    /// `task->real_parent->group_leader->start_boottime`.
    pub parent_start_boottime_ns: u64,
    /// `cred->cap_inheritable`, bit n is capability n.
    pub cap_inheritable: u64,
    /// `cred->cap_permitted`.
    pub cap_permitted: u64,
    /// `cred->cap_effective`.
    pub cap_effective: u64,
    /// `cred->cap_ambient`.
    pub cap_ambient: u64,
    /// `bpf_get_current_cgroup_id`: the cgroup v2 id.
    pub cgroup_id: u64,
    /// `mm->exe_file->f_inode->i_ino`.
    pub exe_ino: u64,
    /// `mm->exe_file->f_inode->i_sb->s_dev`.
    pub exe_dev: u32,
    /// `mm->exe_file->f_inode->i_nlink`: 0 when the file has no name left.
    pub exe_nlink: u32,
    /// Thread group id: the process id.
    pub tgid: u32,
    /// Thread id of the task that exec'd (equal to `tgid` after the exec).
    pub pid: u32,
    /// `task->real_parent->tgid`.
    pub ppid: u32,
    /// The session id (`pid_nr` of the session leader's pid).
    pub sid: u32,
    /// Real uid.
    pub uid: u32,
    /// Effective uid.
    pub euid: u32,
    /// Saved uid.
    pub suid: u32,
    /// File-system uid.
    pub fsuid: u32,
    /// Real gid.
    pub gid: u32,
    /// Effective gid.
    pub egid: u32,
    /// Saved gid.
    pub sgid: u32,
    /// File-system gid.
    pub fsgid: u32,
    /// The controlling terminal's device number; never 0 when read (0:0 is
    /// no terminal).
    pub tty_dev: u32,
    /// `i_rdev` of the inode open on descriptors 0, 1 and 2; 0 for a
    /// descriptor that is not open or not read.
    pub stdio_rdev: [u32; 3],
    /// Bytes of the argument area as the kernel has it (`arg_end -
    /// arg_start`, at most `u32::MAX`), before any cut.
    pub args_size: u32,
    /// `i_mode` of the inode open on descriptors 0, 1 and 2, as read (the
    /// host does not rely on a file type being present); 0 for a
    /// descriptor that is not open or not read.
    pub stdio_mode: [u16; 3],
    /// For a socket on descriptors 0, 1 and 2, `sk->sk_family`; 0 when not
    /// a socket or not read. The host uses it only when `stdio_mode` says
    /// socket.
    pub stdio_family: [u16; 3],
    /// Bytes of the file name that follow the header.
    pub filename_len: u16,
    /// Bytes of the argument area that follow the file name.
    pub args_len: u16,
    /// On btrfs, `BTRFS_I(inode)->root->anon_dev` of the exe: the device
    /// `btrfs_getattr` reports as `st_dev` ([`flags::EXE_STAT_DEV`]); never
    /// 0 when read.
    pub exe_stat_dev: u32,
    /// `comm` after the exec, NUL-padded.
    pub comm: [u8; 16],
    /// `mm->exe_file->f_inode->i_sb->s_magic`, the exe's filesystem type
    /// (magic numbers fit 32 bits).
    pub exe_magic: u32,
    /// Always 0.
    pub pad: u32,
}

/// Size of a record whose header carries `filename_len` and `args_len`:
/// the header plus both parts, or `None` when either length is over its
/// maximum. The program sends exactly this many bytes, so it never sends
/// more than [`EXEC_RECORD_MAX_SIZE`].
pub fn record_size(filename_len: u16, args_len: u16) -> Option<usize> {
    let (filename_len, args_len) = (usize::from(filename_len), usize::from(args_len));
    if filename_len > EXEC_FILENAME_MAX || args_len > EXEC_ARGS_MAX {
        return None;
    }
    Some(EXEC_HEADER_SIZE + filename_len + args_len)
}

/// Why a record was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than a header, longer than [`EXEC_RECORD_MAX_SIZE`], or not
    /// exactly the header plus the two lengths.
    Size,
    /// Another [`EXEC_ABI`] version.
    Abi,
    /// An undefined flag bit, or bits that contradict each other.
    Flags,
    /// A length over its maximum, or lengths that disagree with `args_size`
    /// and the cut flags.
    Length,
    /// Nonzero padding.
    Padding,
    /// A value that contradicts its flag: an unread value that is not 0, a
    /// terminal device of 0, or a filled slot for a standard descriptor
    /// that is not open.
    Inconsistent,
}

/// One decoded record: the header and the variable parts it describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecRecord<'a> {
    /// The fixed part.
    pub header: ExecHeader,
    /// The file name passed to exec (`bprm->filename`), as given: relative
    /// names and symlinks are not resolved. No NUL.
    pub filename: &'a [u8],
    /// The argument area, NUL-separated as in `/proc/<pid>/cmdline`.
    pub args: &'a [u8],
}

impl<'a> ExecRecord<'a> {
    /// Decodes one ring buffer record. Never panics; any input that is not
    /// exactly one well-formed record gives an error.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() > EXEC_RECORD_MAX_SIZE {
            return Err(DecodeError::Size);
        }
        let (head, rest) = bytes
            .split_first_chunk::<EXEC_HEADER_SIZE>()
            .ok_or(DecodeError::Size)?;
        let header = read_header(head);
        if header.abi != EXEC_ABI {
            return Err(DecodeError::Abi);
        }
        check_flags(header.flags)?;
        if header.pad != 0 {
            return Err(DecodeError::Padding);
        }
        check_lengths(&header)?;
        check_values(&header)?;
        let filename_len = usize::from(header.filename_len);
        let args_len = usize::from(header.args_len);
        if rest.len() != filename_len + args_len {
            return Err(DecodeError::Size);
        }
        let (filename, args) = rest.split_at(filename_len);
        Ok(Self {
            header,
            filename,
            args,
        })
    }
}

/// The layout version of a record that an object of an earlier layout
/// version wrote, when the bytes satisfy that layout's own size rule;
/// `None` for this version and for bytes that are no known record. A reader
/// that gets such a record runs against an object built for another layout:
/// every record would be refused, so it should stop rather than count them
/// as malformed.
///
/// Version 1: a 192-byte header with `filename_len` at byte 168 and
/// `args_len` at byte 170, followed by exactly those bytes.
pub fn earlier_version(bytes: &[u8]) -> Option<u32> {
    let u16_at = |at: usize| -> Option<u16> {
        Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    };
    let abi = u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    match abi {
        1 => {
            let size = 192 + usize::from(u16_at(168)?) + usize::from(u16_at(170)?);
            (bytes.len() == size).then_some(1)
        }
        _ => None,
    }
}

fn check_flags(f: u32) -> Result<(), DecodeError> {
    let needs = |bit: u32, needed: u32| f & bit == 0 || f & needed != 0;
    let stdio_open = (f >> 16) & 0b111;
    let stdio_failed = (f >> 19) & 0b111;
    if f & !flags::ALL != 0
        || !needs(flags::HAS_TTY, flags::TTY_KNOWN)
        || !needs(flags::TTY_DEV, flags::HAS_TTY)
        || !needs(flags::ARGS_CUT, flags::ARGS)
        || !needs(flags::FILENAME_CUT, flags::FILENAME)
        || !needs(flags::EXE_STAT_DEV, flags::EXE)
        || ((stdio_open | stdio_failed) != 0 && f & flags::STDIO_READ == 0)
        || (stdio_open & stdio_failed) != 0
    {
        return Err(DecodeError::Flags);
    }
    Ok(())
}

fn check_lengths(h: &ExecHeader) -> Result<(), DecodeError> {
    let has = |bit: u32| h.flags & bit != 0;
    let filename_len = usize::from(h.filename_len);
    let args_len = usize::from(h.args_len);
    let args_size = usize::try_from(h.args_size).unwrap_or(usize::MAX);
    let args_ok = if has(flags::ARGS) {
        args_len == args_size.min(EXEC_ARGS_MAX)
            && has(flags::ARGS_CUT) == (args_size > EXEC_ARGS_MAX)
    } else {
        args_len == 0 && h.args_size == 0
    };
    if filename_len > EXEC_FILENAME_MAX
        || (!has(flags::FILENAME) && filename_len != 0)
        || (has(flags::FILENAME_CUT) && filename_len != EXEC_FILENAME_MAX)
        || !args_ok
    {
        return Err(DecodeError::Length);
    }
    Ok(())
}

fn check_values(h: &ExecHeader) -> Result<(), DecodeError> {
    // Whether a value is consistent with its read bit: anything when read,
    // only 0 when not.
    let unread_zero = |bit: u32, zero: bool| h.flags & bit != 0 || zero;
    let groups = [
        unread_zero(flags::START, h.start_boottime_ns == 0),
        unread_zero(
            flags::PARENT,
            h.ppid == 0 && h.parent_start_boottime_ns == 0,
        ),
        unread_zero(
            flags::CREDS,
            [
                h.uid, h.euid, h.suid, h.fsuid, h.gid, h.egid, h.sgid, h.fsgid,
            ] == [0; 8],
        ),
        unread_zero(
            flags::CAPS,
            [
                h.cap_inheritable,
                h.cap_permitted,
                h.cap_effective,
                h.cap_ambient,
            ] == [0; 4],
        ),
        unread_zero(
            flags::EXE,
            h.exe_dev == 0 && h.exe_ino == 0 && h.exe_nlink == 0 && h.exe_magic == 0,
        ),
        // A read stat device is never 0, an unread one always 0.
        (h.flags & flags::EXE_STAT_DEV != 0) == (h.exe_stat_dev != 0),
        unread_zero(flags::SID, h.sid == 0),
        unread_zero(flags::COMM, h.comm == [0; 16]),
        unread_zero(flags::CGROUP, h.cgroup_id == 0),
        // A read terminal device is never 0:0, an unread one always 0.
        (h.flags & flags::TTY_DEV != 0) == (h.tty_dev != 0),
    ];
    if groups.contains(&false) {
        return Err(DecodeError::Inconsistent);
    }
    let slots = h.stdio_mode.iter().zip(h.stdio_family).zip(h.stdio_rdev);
    for (fd, ((&mode, family), rdev)) in slots.enumerate() {
        // An open descriptor's slot is taken as read: a mode without a
        // known file type or a family on a non-socket is the host's to
        // classify (as `other`), not a reason to drop the exec.
        let ok = h.flags & (flags::STDIO_OPEN << fd) != 0 || (mode, family, rdev) == (0, 0, 0);
        if !ok {
            return Err(DecodeError::Inconsistent);
        }
    }
    Ok(())
}

fn read_header(b: &[u8; EXEC_HEADER_SIZE]) -> ExecHeader {
    let u16_at = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
    let u32_at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let u64_at = |i: usize| {
        let mut v = [0; 8];
        v.copy_from_slice(&b[i..i + 8]);
        u64::from_ne_bytes(v)
    };
    macro_rules! at {
        ($read:ident, $field:ident) => {
            $read(offset_of!(ExecHeader, $field))
        };
        ($read:ident, $field:ident, $size:expr) => {{
            let base = offset_of!(ExecHeader, $field);
            [$read(base), $read(base + $size), $read(base + 2 * $size)]
        }};
    }
    let c = offset_of!(ExecHeader, comm);
    let mut comm = [0; 16];
    comm.copy_from_slice(&b[c..c + 16]);
    ExecHeader {
        abi: at!(u32_at, abi),
        flags: at!(u32_at, flags),
        ktime_boot_ns: at!(u64_at, ktime_boot_ns),
        start_boottime_ns: at!(u64_at, start_boottime_ns),
        parent_start_boottime_ns: at!(u64_at, parent_start_boottime_ns),
        cap_inheritable: at!(u64_at, cap_inheritable),
        cap_permitted: at!(u64_at, cap_permitted),
        cap_effective: at!(u64_at, cap_effective),
        cap_ambient: at!(u64_at, cap_ambient),
        cgroup_id: at!(u64_at, cgroup_id),
        exe_ino: at!(u64_at, exe_ino),
        exe_dev: at!(u32_at, exe_dev),
        exe_nlink: at!(u32_at, exe_nlink),
        tgid: at!(u32_at, tgid),
        pid: at!(u32_at, pid),
        ppid: at!(u32_at, ppid),
        sid: at!(u32_at, sid),
        uid: at!(u32_at, uid),
        euid: at!(u32_at, euid),
        suid: at!(u32_at, suid),
        fsuid: at!(u32_at, fsuid),
        gid: at!(u32_at, gid),
        egid: at!(u32_at, egid),
        sgid: at!(u32_at, sgid),
        fsgid: at!(u32_at, fsgid),
        tty_dev: at!(u32_at, tty_dev),
        stdio_rdev: at!(u32_at, stdio_rdev, 4),
        args_size: at!(u32_at, args_size),
        stdio_mode: at!(u16_at, stdio_mode, 2),
        stdio_family: at!(u16_at, stdio_family, 2),
        filename_len: at!(u16_at, filename_len),
        args_len: at!(u16_at, args_len),
        exe_stat_dev: at!(u32_at, exe_stat_dev),
        comm,
        exe_magic: at!(u32_at, exe_magic),
        pad: at!(u32_at, pad),
    }
}

impl ExecHeader {
    /// The bytes of this header as the program writes them: the inverse of
    /// the decoder, for tests and fuzz targets.
    pub fn to_bytes(&self) -> [u8; EXEC_HEADER_SIZE] {
        let h = self;
        let mut b = [0u8; EXEC_HEADER_SIZE];
        let mut write = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        macro_rules! put {
            ($field:ident) => {
                write(offset_of!(ExecHeader, $field), &h.$field.to_ne_bytes())
            };
            ($field:ident, $size:expr) => {
                for (i, v) in h.$field.iter().enumerate() {
                    write(offset_of!(ExecHeader, $field) + i * $size, &v.to_ne_bytes());
                }
            };
        }
        put!(abi);
        put!(flags);
        put!(ktime_boot_ns);
        put!(start_boottime_ns);
        put!(parent_start_boottime_ns);
        put!(cap_inheritable);
        put!(cap_permitted);
        put!(cap_effective);
        put!(cap_ambient);
        put!(cgroup_id);
        put!(exe_ino);
        put!(exe_dev);
        put!(exe_nlink);
        put!(tgid);
        put!(pid);
        put!(ppid);
        put!(sid);
        put!(uid);
        put!(euid);
        put!(suid);
        put!(fsuid);
        put!(gid);
        put!(egid);
        put!(sgid);
        put!(fsgid);
        put!(tty_dev);
        put!(stdio_rdev, 4);
        put!(args_size);
        put!(stdio_mode, 2);
        put!(stdio_family, 2);
        put!(filename_len);
        put!(args_len);
        put!(exe_stat_dev);
        write(offset_of!(ExecHeader, comm), &h.comm);
        put!(exe_magic);
        put!(pad);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(header: &ExecHeader, filename: &[u8], args: &[u8]) -> Vec<u8> {
        let mut b = header.to_bytes().to_vec();
        b.extend_from_slice(filename);
        b.extend_from_slice(args);
        b
    }

    const S_IFCHR: u16 = 0o020_000;
    const S_IFIFO: u16 = 0o010_000;
    const S_IFSOCK: u16 = 0o140_000;

    /// A header whose every field holds a distinct value, everything read.
    fn full() -> ExecHeader {
        ExecHeader {
            abi: EXEC_ABI,
            flags: flags::ALL
                & !(flags::STDIO_FAILED * 0b111)
                & !flags::ARGS_CUT
                & !flags::FILENAME_CUT,
            ktime_boot_ns: 0x0102_0304_0506_0708,
            start_boottime_ns: 0x1112_1314_1516_1718,
            parent_start_boottime_ns: 0x2122_2324_2526_2728,
            cap_inheritable: 31,
            cap_permitted: 32,
            cap_effective: 33,
            cap_ambient: 34,
            cgroup_id: 35,
            exe_ino: 36,
            exe_dev: 37,
            exe_nlink: 38,
            tgid: 39,
            pid: 40,
            ppid: 41,
            sid: 42,
            uid: 43,
            euid: 44,
            suid: 45,
            fsuid: 46,
            gid: 47,
            egid: 48,
            sgid: 49,
            fsgid: 50,
            tty_dev: 51,
            stdio_rdev: [52, 0, 0],
            args_size: 5,
            stdio_mode: [S_IFCHR | 0o620, S_IFIFO | 0o600, S_IFSOCK | 0o777],
            stdio_family: [0, 0, 10],
            filename_len: 3,
            args_len: 5,
            exe_stat_dev: 62,
            comm: *b"true\0\0\0\0\0\0\0\0\0\0\0x",
            exe_magic: 63,
            pad: 0,
        }
    }

    /// Nothing read but the start time, no file name or arguments.
    fn bare() -> ExecHeader {
        ExecHeader {
            abi: EXEC_ABI,
            flags: flags::START,
            start_boottime_ns: 1,
            tgid: 2,
            ..ExecHeader::default()
        }
    }

    fn decode(h: &ExecHeader) -> Result<ExecHeader, DecodeError> {
        let tail = vec![0; usize::from(h.filename_len) + usize::from(h.args_len)];
        ExecRecord::decode(&encode(h, &tail, &[])).map(|r| r.header)
    }

    #[test]
    fn decodes_every_field_at_its_offset() {
        let h = full();
        let bytes = encode(&h, b"/x\xff", b"a\0bc\0");
        assert_eq!(bytes.len(), EXEC_HEADER_SIZE + 8);
        let r = ExecRecord::decode(&bytes).unwrap();
        assert_eq!(r.header, h);
        assert_eq!(r.filename, b"/x\xff");
        assert_eq!(r.args, b"a\0bc\0");
        assert_eq!(decode(&bare()), Ok(bare()));
    }

    #[test]
    fn the_largest_record_decodes_and_a_larger_one_does_not() {
        let h = ExecHeader {
            flags: full().flags | flags::ARGS_CUT | flags::FILENAME_CUT,
            filename_len: u16::try_from(EXEC_FILENAME_MAX).unwrap(),
            args_len: u16::try_from(EXEC_ARGS_MAX).unwrap(),
            args_size: u32::MAX,
            ..full()
        };
        let mut bytes = encode(&h, &[b'f'; EXEC_FILENAME_MAX], &[0; EXEC_ARGS_MAX]);
        assert_eq!(bytes.len(), EXEC_RECORD_MAX_SIZE);
        assert!(ExecRecord::decode(&bytes).is_ok());
        bytes.push(0);
        assert_eq!(ExecRecord::decode(&bytes), Err(DecodeError::Size));
    }

    #[test]
    fn refuses_wrong_sizes() {
        let h = full();
        let bytes = encode(&h, b"/x\xff", b"a\0bc\0");
        for len in [
            0,
            1,
            EXEC_HEADER_SIZE - 1,
            EXEC_HEADER_SIZE,
            bytes.len() - 1,
        ] {
            assert_eq!(
                ExecRecord::decode(&bytes[..len]),
                Err(DecodeError::Size),
                "{len}"
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(ExecRecord::decode(&longer), Err(DecodeError::Size));
    }

    #[test]
    fn record_size_bounds_each_length() {
        let name_max = u16::try_from(EXEC_FILENAME_MAX).unwrap();
        let args_max = u16::try_from(EXEC_ARGS_MAX).unwrap();
        assert_eq!(record_size(0, 0), Some(EXEC_HEADER_SIZE));
        assert_eq!(record_size(3, 5), Some(EXEC_HEADER_SIZE + 8));
        assert_eq!(
            record_size(name_max, 0),
            Some(EXEC_HEADER_SIZE + EXEC_FILENAME_MAX)
        );
        assert_eq!(
            record_size(0, args_max),
            Some(EXEC_HEADER_SIZE + EXEC_ARGS_MAX)
        );
        assert_eq!(record_size(name_max, args_max), Some(EXEC_RECORD_MAX_SIZE));
        for (name, args) in [
            (name_max + 1, 0),
            (0, args_max + 1),
            (u16::MAX, 0),
            (0, u16::MAX),
            (u16::MAX, u16::MAX),
        ] {
            assert_eq!(record_size(name, args), None, "{name} {args}");
        }
        // Every size it allows is a record the decoder accepts in full.
        let h = ExecHeader {
            flags: full().flags | flags::ARGS_CUT | flags::FILENAME_CUT,
            filename_len: name_max,
            args_len: args_max,
            args_size: u32::MAX,
            ..full()
        };
        let bytes = encode(&h, &[b'f'; EXEC_FILENAME_MAX], &[0; EXEC_ARGS_MAX]);
        assert_eq!(Some(bytes.len()), record_size(h.filename_len, h.args_len));
        let r = ExecRecord::decode(&bytes).unwrap();
        assert_eq!(
            (r.filename.len(), r.args.len()),
            (EXEC_FILENAME_MAX, EXEC_ARGS_MAX)
        );
    }

    /// A version-1 record: 192-byte header, then the file name.
    fn v1_record(name: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 192];
        b[..4].copy_from_slice(&1u32.to_ne_bytes());
        let len = u16::try_from(name.len()).unwrap();
        b[168..170].copy_from_slice(&len.to_ne_bytes());
        b.extend_from_slice(name);
        b
    }

    #[test]
    fn records_of_the_earlier_layout_are_recognised() {
        assert_eq!(earlier_version(&v1_record(b"/bin/x")), Some(1));
        assert_eq!(earlier_version(&v1_record(b"")), Some(1));
        // Shorter than this version's header, so decode only says Size.
        assert_eq!(
            ExecRecord::decode(&v1_record(b"/bin/x")),
            Err(DecodeError::Size)
        );
        // A version-1 tag on bytes that break the version-1 size rule, a
        // record of this version, garbage and short input are not.
        let mut cut = v1_record(b"/bin/x");
        cut.pop();
        assert_eq!(earlier_version(&cut), None);
        assert_eq!(
            earlier_version(&encode(&full(), b"/x\xff", b"a\0bc\0")),
            None
        );
        assert_eq!(earlier_version(&[7; 300]), None);
        assert_eq!(earlier_version(&[1, 0, 0]), None);
    }

    #[test]
    fn refuses_another_abi_and_padding() {
        assert_eq!(
            decode(&ExecHeader {
                abi: EXEC_ABI + 1,
                ..full()
            }),
            Err(DecodeError::Abi)
        );
        // A record of the version-1 object (192-byte header) is refused.
        assert_eq!(
            decode(&ExecHeader { abi: 1, ..full() }),
            Err(DecodeError::Abi)
        );
        assert_eq!(
            decode(&ExecHeader { abi: 0, ..full() }),
            Err(DecodeError::Abi)
        );
        assert_eq!(
            decode(&ExecHeader { pad: 1, ..full() }),
            Err(DecodeError::Padding)
        );
    }

    #[test]
    fn argument_lengths_follow_args_size_and_the_cut_flag() {
        let max = u32::try_from(EXEC_ARGS_MAX).unwrap();
        let args = |flags: u32, size: u32, len: usize| ExecHeader {
            flags: flags::START | flags,
            args_size: size,
            args_len: u16::try_from(len).unwrap(),
            ..bare()
        };
        // Consistent: empty, whole, exactly the maximum, cut.
        for good in [
            args(flags::ARGS, 0, 0),
            args(flags::ARGS, 5, 5),
            args(flags::ARGS, max, EXEC_ARGS_MAX),
            args(flags::ARGS | flags::ARGS_CUT, max + 1, EXEC_ARGS_MAX),
            args(flags::ARGS | flags::ARGS_CUT, u32::MAX, EXEC_ARGS_MAX),
        ] {
            assert!(decode(&good).is_ok(), "{good:?}");
        }
        for bad in [
            // Read failed, yet a size or bytes.
            args(0, 5, 0),
            args(0, 0, 2),
            // Fewer or more bytes than the size says.
            args(flags::ARGS, 5, 4),
            args(flags::ARGS, 5, 6),
            // Cut flag without a cut, or a cut without the flag.
            args(flags::ARGS | flags::ARGS_CUT, 5, 5),
            args(flags::ARGS | flags::ARGS_CUT, max, EXEC_ARGS_MAX),
            args(flags::ARGS, max + 1, EXEC_ARGS_MAX),
            // Cut short of the maximum.
            args(flags::ARGS | flags::ARGS_CUT, max + 1, 5),
            args(flags::ARGS, 0, EXEC_ARGS_MAX + 1),
        ] {
            assert_eq!(decode(&bad), Err(DecodeError::Length), "{bad:?}");
        }
    }

    #[test]
    fn a_cut_file_name_has_the_maximum_length() {
        let name = |flags: u32, len: usize| ExecHeader {
            flags: flags::START | flags,
            filename_len: u16::try_from(len).unwrap(),
            ..bare()
        };
        let read = flags::FILENAME;
        let cut = flags::FILENAME | flags::FILENAME_CUT;
        for good in [
            name(cut, EXEC_FILENAME_MAX),
            name(read, EXEC_FILENAME_MAX),
            // An empty name that was read, and a name not read.
            name(read, 0),
            name(0, 0),
        ] {
            assert!(decode(&good).is_ok(), "{good:?}");
        }
        for bad in [
            name(cut, EXEC_FILENAME_MAX - 1),
            name(cut, 0),
            name(read, EXEC_FILENAME_MAX + 1),
            // Bytes for a name that was not read.
            name(0, 3),
        ] {
            assert_eq!(decode(&bad), Err(DecodeError::Length), "{bad:?}");
        }
        let unread_cut = name(flags::FILENAME_CUT, EXEC_FILENAME_MAX);
        assert_eq!(decode(&unread_cut), Err(DecodeError::Flags));
    }

    #[test]
    fn refuses_unknown_and_contradicting_flags() {
        for bad in [
            1 << 23,
            1 << 31,
            flags::EXE_STAT_DEV,
            flags::HAS_TTY,
            flags::TTY_KNOWN | flags::TTY_DEV,
            flags::ARGS_CUT,
            // Descriptor states without the table inspected.
            flags::STDIO_OPEN,
            flags::STDIO_FAILED << 2,
            flags::STDIO_READ | flags::STDIO_OPEN | flags::STDIO_FAILED,
            flags::STDIO_READ | (flags::STDIO_OPEN << 2) | (flags::STDIO_FAILED << 2),
        ] {
            let h = ExecHeader {
                flags: flags::START | bad,
                ..bare()
            };
            assert_eq!(decode(&h), Err(DecodeError::Flags), "{bad:#x}");
        }
        // Open on one descriptor and failed on another is consistent.
        let h = ExecHeader {
            flags: flags::START
                | flags::STDIO_READ
                | flags::STDIO_OPEN
                | (flags::STDIO_FAILED << 1),
            stdio_mode: [S_IFIFO, 0, 0],
            ..bare()
        };
        assert!(decode(&h).is_ok());
    }

    #[test]
    fn unread_values_must_be_zero() {
        let unread = |change: fn(&mut ExecHeader)| {
            let mut h = bare();
            change(&mut h);
            decode(&h)
        };
        for change in [
            (|h: &mut ExecHeader| h.ppid = 1) as fn(&mut ExecHeader),
            |h| h.parent_start_boottime_ns = 1,
            |h| h.euid = 1,
            |h| h.fsgid = 1,
            |h| h.cap_ambient = 1,
            |h| h.exe_nlink = 1,
            |h| h.exe_magic = 1,
            |h| h.exe_stat_dev = 1,
            |h| h.sid = 1,
            |h| h.comm[15] = b'x',
            |h| h.cgroup_id = 1,
            |h| h.tty_dev = 1,
            |h| {
                h.flags = 0;
                h.start_boottime_ns = 1;
            },
        ] {
            assert_eq!(unread(change), Err(DecodeError::Inconsistent));
        }
        // Read zeros are values: uid 0, session 0.
        let root = ExecHeader {
            flags: flags::START | flags::CREDS | flags::SID,
            ..bare()
        };
        assert_eq!(decode(&root), Ok(root));
    }

    #[test]
    fn a_stat_device_is_read_with_the_exe_and_never_zero() {
        let exe = |flags: u32, dev: u32| ExecHeader {
            flags: flags::START | flags::EXE | flags,
            exe_dev: 1,
            exe_ino: 2,
            exe_nlink: 1,
            exe_magic: 0x9123_683e,
            exe_stat_dev: dev,
            ..bare()
        };
        assert!(decode(&exe(flags::EXE_STAT_DEV, 51)).is_ok());
        assert!(decode(&exe(0, 0)).is_ok());
        assert_eq!(
            decode(&exe(flags::EXE_STAT_DEV, 0)),
            Err(DecodeError::Inconsistent)
        );
        assert_eq!(decode(&exe(0, 51)), Err(DecodeError::Inconsistent));
    }

    #[test]
    fn a_terminal_device_is_never_zero() {
        let tty = |flags: u32, dev: u32| ExecHeader {
            flags: flags::START | flags::TTY_KNOWN | flags,
            tty_dev: dev,
            ..bare()
        };
        assert!(decode(&tty(flags::HAS_TTY | flags::TTY_DEV, 1)).is_ok());
        // Present, device not read; and no terminal.
        assert!(decode(&tty(flags::HAS_TTY, 0)).is_ok());
        assert!(decode(&tty(0, 0)).is_ok());
        assert_eq!(
            decode(&tty(flags::HAS_TTY | flags::TTY_DEV, 0)),
            Err(DecodeError::Inconsistent)
        );
        assert_eq!(
            decode(&tty(flags::HAS_TTY, 1)),
            Err(DecodeError::Inconsistent)
        );
    }

    #[test]
    fn descriptor_slots_match_their_state() {
        let fd0 = |state: u32, mode: u16, family: u16, rdev: u32| ExecHeader {
            flags: flags::START | flags::STDIO_READ | state,
            stdio_mode: [mode, 0, 0],
            stdio_family: [family, 0, 0],
            stdio_rdev: [rdev, 0, 0],
            ..bare()
        };
        let open = flags::STDIO_OPEN;
        for good in [
            // Open with no known file type (kept, classified by the host),
            // and a family on a non-socket (ignored by the host).
            fd0(open, 0o644, 0, 0),
            fd0(open, 0, 0, 0),
            fd0(open, S_IFIFO, 2, 0),
            fd0(open, S_IFSOCK, 2, 0),
            fd0(open, S_IFSOCK, 0, 0),
            fd0(open, S_IFCHR, 0, 1),
            fd0(open, S_IFIFO, 0, 0),
            fd0(0, 0, 0, 0),
            fd0(flags::STDIO_FAILED, 0, 0, 0),
        ] {
            assert!(decode(&good).is_ok(), "{good:?}");
        }
        for bad in [
            // Closed or failed with a slot filled in.
            fd0(0, S_IFIFO, 0, 0),
            fd0(0, 0, 0, 1),
            fd0(flags::STDIO_FAILED, 0, 2, 0),
        ] {
            assert_eq!(decode(&bad), Err(DecodeError::Inconsistent), "{bad:?}");
        }
        // Not inspected: slots must be empty too.
        let h = ExecHeader {
            flags: flags::START,
            stdio_mode: [S_IFIFO, 0, 0],
            ..bare()
        };
        assert_eq!(decode(&h), Err(DecodeError::Inconsistent));
    }
}
