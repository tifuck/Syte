//! Pure parsers for `/proc` files: bytes in, typed values out.
//!
//! Nothing here opens files. The walk reads each file with
//! a size limit and hands the bytes (or a [`BufRead`] over them) to these
//! functions, so the degraded mode (P6.7.7) and the fuzz targets (P6.3.1)
//! can reuse them on any input. Every input is hostile: a process controls
//! its own name, command line, file names and cgroup names. Parsers never
//! panic, never allocate more than their input or line limit, and return
//! [`Malformed`] for anything that does not have the documented form.

use std::fmt;
use std::io::{self, BufRead};

use antimalware_common::{Argv, Capabilities, Credentials, Fileless, GroupId, NameText, UserId};

use super::limits::{MOUNTINFO_MAX_LINE, MOUNTINFO_MAX_LINES, STATUS_MAX_LINE, STATUS_MAX_LINES};
use super::start_ns_from_ticks;

/// Content that does not have the form the kernel writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// A field the format requires is missing (a short or cut file).
    MissingField,
    /// A number is not plain digits of the expected base, or out of range.
    InvalidNumber,
    /// The text does not have the documented shape.
    InvalidFormat,
    /// The content is longer than its read limit.
    TooLong,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingField => "missing field",
            Self::InvalidNumber => "invalid number",
            Self::InvalidFormat => "invalid format",
            Self::TooLong => "content longer than its limit",
        })
    }
}

impl std::error::Error for Malformed {}

/// `PF_EXITING` in `task->flags` (include/linux/sched.h): the process is
/// exiting; set before its open files are released.
const PF_EXITING: u64 = 0x0000_0004;

/// `PF_KTHREAD` in `task->flags` (include/linux/sched.h): a kernel thread.
const PF_KTHREAD: u64 = 0x0020_0000;

/// The fields of `/proc/<pid>/stat` the snapshot uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    /// Field 1, the process id.
    pub pid: u32,
    /// Field 2, the process name without its parentheses (`comm`; for
    /// kernel workers it can be longer than 15 bytes).
    pub comm: NameText,
    /// Field 3, the state letter (`R`, `S`, `Z`, ...).
    pub state: u8,
    /// Field 4, the parent's pid (`real_parent`, so after reparenting the
    /// new parent); `None` when the kernel reports 0 or a negative value
    /// (pid 1 and 2, or a process that is exiting).
    pub ppid: Option<u32>,
    /// Field 6, the session id; `None` when negative (exiting process).
    pub session: Option<u32>,
    /// Field 7, the controlling terminal as an encoded device number
    /// (0 when there is none). See [`tty_name`].
    pub tty_nr: u32,
    /// Whether field 9 (`flags`) has `PF_KTHREAD`.
    pub kernel_thread: bool,
    /// Whether field 9 (`flags`) has `PF_EXITING`: the process is exiting
    /// (zombies included) and its open files may already be gone.
    pub exiting: bool,
    /// Field 22, the start time in clock ticks since boot.
    pub start_ticks: u64,
}

impl Stat {
    /// The process-key start time (LINUX-SENSORS.md, process-key start
    /// time), or `None` if it does not fit in a `u64`.
    pub const fn start_ns(&self) -> Option<u64> {
        start_ns_from_ticks(self.start_ticks)
    }
}

/// Parses `/proc/<pid>/stat`.
///
/// The name (field 2) is written raw between parentheses and may contain
/// spaces, parentheses and newlines, so it ends at the *last* `)` of the
/// input: the fields after it are numbers and a state letter, which never
/// contain `)`. Errors: fewer than 22 fields, a field that is not a number
/// in range, or no `pid (` prefix.
pub fn parse_stat(input: &[u8]) -> Result<Stat, Malformed> {
    let open = input
        .iter()
        .position(|&b| b == b'(')
        .ok_or(Malformed::MissingField)?;
    let close = input
        .iter()
        .rposition(|&b| b == b')')
        .ok_or(Malformed::MissingField)?;
    if close < open {
        return Err(Malformed::InvalidFormat);
    }
    let (head, rest) = input.split_at(open);
    let pid_text = head.strip_suffix(b" ").ok_or(Malformed::InvalidFormat)?;
    let pid = parse_u32(pid_text)?;
    // `rest` is `(<comm>) <fields>`; `close - open` indexes the last `)`.
    let (comm_part, after) = rest.split_at(close - open);
    let comm = comm_part.get(1..).ok_or(Malformed::InvalidFormat)?;
    let after = after.get(1..).ok_or(Malformed::InvalidFormat)?;
    if !after.starts_with(b" ") {
        return Err(Malformed::InvalidFormat);
    }

    // Fields 3 to 22 are tokens 0 to 19 after the name.
    let mut fields = after
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty());
    let mut next = || fields.next().ok_or(Malformed::MissingField);
    let state = match next()? {
        [letter] if letter.is_ascii_alphabetic() => *letter,
        _ => return Err(Malformed::InvalidFormat),
    };
    let ppid = parse_i64(next()?)?;
    let _pgrp = next()?;
    let session = parse_i64(next()?)?;
    let tty_nr = i32::try_from(parse_i64(next()?)?).map_err(|_| Malformed::InvalidNumber)?;
    let _tpgid = next()?;
    let flags = parse_u64(next()?)?;
    for _ in 9..22 - 1 {
        next()?;
    }
    let start_ticks = parse_u64(next()?)?;

    Ok(Stat {
        pid,
        comm: NameText::from_bytes(comm),
        state,
        ppid: u32::try_from(ppid).ok().filter(|&p| p != 0),
        session: u32::try_from(session).ok(),
        tty_nr: tty_nr.cast_unsigned(),
        kernel_thread: flags & PF_KTHREAD != 0,
        exiting: flags & PF_EXITING != 0,
        start_ticks,
    })
}

/// The fields of `/proc/<pid>/status` the snapshot uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Status {
    /// From the `Uid:` and `Gid:` lines (real, effective, saved, fs), when
    /// both are present. Ids are as seen from the reader's user namespace.
    pub creds: Option<Credentials>,
    /// From `CapInh:`, `CapPrm:`, `CapEff:` and `CapAmb:`, when all four
    /// are present.
    pub caps: Option<Capabilities>,
}

/// Parses `/proc/<pid>/status` as a stream of lines.
///
/// Lines longer than [`STATUS_MAX_LINE`] (the `Groups:` line can be very
/// long) are skipped without being stored; reading stops after
/// [`STATUS_MAX_LINES`] lines. Errors: a used line that is malformed or
/// appears twice, or a read error of the underlying reader.
pub fn parse_status(input: impl BufRead) -> Result<Status, Malformed> {
    let mut lines = Lines::new(input, STATUS_MAX_LINE);
    let mut uids: Option<[u32; 4]> = None;
    let mut gids: Option<[u32; 4]> = None;
    let mut caps: [Option<u64>; 4] = [None; 4];
    for _ in 0..STATUS_MAX_LINES {
        let line = match lines.next_line() {
            Ok(Some(Line::Text(line))) => line,
            Ok(Some(Line::TooLong)) => continue,
            Ok(None) => break,
            Err(_) => return Err(Malformed::MissingField),
        };
        let Some((key, value)) = split_once(line, b':') else {
            continue;
        };
        let slot = match key {
            b"Uid" => Some(&mut uids),
            b"Gid" => Some(&mut gids),
            _ => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err(Malformed::InvalidFormat);
            }
            *slot = Some(parse_four_ids(value)?);
            continue;
        }
        let index = match key {
            b"CapInh" => 0,
            b"CapPrm" => 1,
            b"CapEff" => 2,
            b"CapAmb" => 3,
            _ => continue,
        };
        let cap = caps.get_mut(index).ok_or(Malformed::InvalidFormat)?;
        if cap.is_some() {
            return Err(Malformed::InvalidFormat);
        }
        *cap = Some(parse_hex_u64(trim(value))?);
    }
    let creds = match (uids, gids) {
        (Some([uid, euid, suid, fsuid]), Some([gid, egid, sgid, fsgid])) => Some(Credentials {
            uid: UserId::from_uid(uid),
            euid: UserId::from_uid(euid),
            suid: UserId::from_uid(suid),
            fsuid: UserId::from_uid(fsuid),
            gid: GroupId::from_gid(gid),
            egid: GroupId::from_gid(egid),
            sgid: GroupId::from_gid(sgid),
            fsgid: GroupId::from_gid(fsgid),
        }),
        _ => None,
    };
    let caps = match caps {
        [
            Some(inheritable),
            Some(permitted),
            Some(effective),
            Some(ambient),
        ] => Some(Capabilities {
            effective,
            permitted,
            inheritable,
            ambient,
        }),
        _ => None,
    };
    Ok(Status { creds, caps })
}

/// Four whitespace-separated decimal ids, as on the `Uid:` line.
fn parse_four_ids(value: &[u8]) -> Result<[u32; 4], Malformed> {
    let mut fields = value
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty());
    let mut ids = [0; 4];
    for id in &mut ids {
        *id = parse_u32(fields.next().ok_or(Malformed::MissingField)?)?;
    }
    if fields.next().is_some() {
        return Err(Malformed::InvalidFormat);
    }
    Ok(ids)
}

/// Builds the command line from `/proc/<pid>/cmdline`.
///
/// Arguments are separated by NUL; a final NUL ends the last argument. An
/// empty input (kernel threads, zombies) gives no arguments. A process can
/// rewrite its arguments, so the content is evidence of what the process
/// shows, not of what was executed. `cut` says the reader stopped at its
/// limit: the result is then flagged as truncated. [`Argv`] applies its own
/// byte and count limits on top.
pub fn parse_cmdline(input: &[u8], cut: bool) -> Argv {
    if input.is_empty() {
        return if cut {
            Argv::from_partial_args::<&[u8]>([])
        } else {
            Argv::default()
        };
    }
    let body = input.strip_suffix(b"\0").unwrap_or(input);
    let args = body.split(|&b| b == 0);
    if cut {
        Argv::from_partial_args(args)
    } else {
        Argv::from_args(args)
    }
}

/// What the kernel appends to the path of a file that has no name left
/// (`d_path` on an unlinked dentry).
pub const DELETED_SUFFIX: &[u8] = b" (deleted)";

/// The prefix of a memory file's path (`memfd_create`).
pub const MEMFD_PREFIX: &[u8] = b"/memfd:";

/// Whether an executable that `/proc/<pid>/exe` names as `target` is
/// fileless, and how.
///
/// The ` (deleted)` suffix alone is ambiguous: a file can really be named
/// `x (deleted)`. The caller therefore stats `target` as written (suffix
/// included) and passes whether that found the same file as `exe` itself
/// (`same_file_at_path`). A live file whose name ends in ` (deleted)` is
/// found there and is not fileless. Otherwise a suffixed target is fileless:
/// [`Fileless::Memfd`] when it also starts with `/memfd:` (memory files are
/// always unlinked; a real file of that name in `/` is caught by the stat),
/// else [`Fileless::Deleted`].
pub fn fileless_kind(target: &[u8], same_file_at_path: bool) -> Option<Fileless> {
    if !target.ends_with(DELETED_SUFFIX) || same_file_at_path {
        return None;
    }
    if target.starts_with(MEMFD_PREFIX) {
        Some(Fileless::Memfd)
    } else {
        Some(Fileless::Deleted)
    }
}

/// Finds the cgroup v2 path in `/proc/<pid>/cgroup`.
///
/// Returns the path of the single `0::<path>` line, `None` when there is no
/// such line (a cgroup v1 only host) or when the cgroup was removed (the
/// kernel appends ` (deleted)` for a zombie whose cgroup is gone).
///
/// Cgroup names are written raw, so a user who owns a delegated cgroup
/// subtree can put a newline in a name and forge lines. Defenses: every line
/// must have the `<id>:<controllers>:<path>` form, exactly one line may start
/// with `0::`, and the path must be absolute with no empty, `.` or `..`
/// component and no NUL. A forged name can still cut the path short at the
/// newline; the cut path is then a prefix inside the forger's own subtree.
pub fn parse_cgroup(input: &[u8]) -> Result<Option<&[u8]>, Malformed> {
    let body = input.strip_suffix(b"\n").unwrap_or(input);
    let mut found: Option<&[u8]> = None;
    for line in body.split(|&b| b == b'\n') {
        let (id, rest) = split_once(line, b':').ok_or(Malformed::InvalidFormat)?;
        let (controllers, path) = split_once(rest, b':').ok_or(Malformed::InvalidFormat)?;
        parse_u32(id)?;
        if !path.starts_with(b"/") {
            return Err(Malformed::InvalidFormat);
        }
        if id == b"0" && controllers.is_empty() {
            if found.is_some() {
                return Err(Malformed::InvalidFormat);
            }
            found = Some(path);
        }
    }
    let Some(path) = found else {
        return Ok(None);
    };
    if path.ends_with(DELETED_SUFFIX) {
        return Ok(None);
    }
    let bad_component = path
        .split(|&b| b == b'/')
        .skip(1)
        .any(|c| matches!(c, b"." | b".."));
    let empty_component = path != b"/" && path.split(|&b| b == b'/').skip(1).any(<[u8]>::is_empty);
    if bad_component || empty_component || path.contains(&0) {
        return Err(Malformed::InvalidFormat);
    }
    Ok(Some(path))
}

/// Finds where the cgroup v2 hierarchy is mounted, from a
/// `/proc/<pid>/mountinfo` stream: the mount point of the first `cgroup2`
/// mount whose root is `/` (a bind of a subtree would shift every path).
/// The mount point is unescaped (`\040` for a space and so on).
///
/// Malformed and over-long lines are skipped. Returns `None` when there is
/// no such mount or the reader fails.
pub fn parse_cgroup2_mount(input: impl BufRead) -> Option<Vec<u8>> {
    let mut lines = Lines::new(input, MOUNTINFO_MAX_LINE);
    for _ in 0..MOUNTINFO_MAX_LINES {
        let line = match lines.next_line() {
            Ok(Some(Line::Text(line))) => line,
            Ok(Some(Line::TooLong)) => continue,
            Ok(None) | Err(_) => return None,
        };
        let mut fields = line.split(|&b| b == b' ');
        let (Some(root), Some(mount_point)) = (fields.nth(3), fields.next()) else {
            continue;
        };
        let mut after_separator = fields.skip_while(|f| *f != b"-").skip(1);
        if after_separator.next() == Some(&b"cgroup2"[..]) && root == b"/" {
            return Some(unescape_octal(mount_point));
        }
    }
    None
}

/// Replaces each `\ooo` (three octal digits, value up to 255) with that
/// byte, as `/proc` escapes paths (`mangle_path`). Other bytes, including a
/// backslash not followed by three octal digits, are kept.
pub fn unescape_octal(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'\\'
            && let Some(([a, b, c], after)) = tail.split_first_chunk::<3>()
            && let (Some(a), Some(b), Some(c)) = (octal(*a), octal(*b), octal(*c))
            && a <= 3
        {
            out.push((a << 6) | (b << 3) | c);
            rest = after;
            continue;
        }
        out.push(first);
        rest = tail;
    }
    out
}

const fn octal(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'7' => Some(c - b'0'),
        _ => None,
    }
}

/// The name of a controlling terminal from the `tty_nr` field of
/// `/proc/<pid>/stat`, for the devices whose names are fixed by the kernel
/// (Documentation/admin-guide/devices.txt): major 136 is `pts/<minor>`
/// (devpts creates `/dev/pts/<n>` as device 136:n), major 4 minors 0 to 63
/// are `tty<n>` and 64 to 255 are `ttyS<n - 64>`. Any other terminal gives
/// `None`: its name depends on the driver and the device manager.
pub fn tty_name(tty_nr: u32) -> Option<NameText> {
    // `tty_nr` is `new_encode_dev` (include/linux/kdev_t.h).
    let major = (tty_nr & 0xf_ff00) >> 8;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xf_ff00);
    let name = match (major, minor) {
        (0, 0) => return None,
        (136, n) => format!("pts/{n}"),
        (4, n @ 0..=63) => format!("tty{n}"),
        (4, n @ 64..=255) => format!("ttyS{}", n - 64),
        _ => return None,
    };
    Some(NameText::from(name.as_str()))
}

/// The device number in the encoding `stat(2)` reports as `st_dev` (glibc
/// `makedev`, equal to the kernel's `new_encode_dev` for every valid kernel
/// device number), from a major and minor.
pub const fn encode_dev(major: u32, minor: u32) -> u64 {
    let (major, minor) = (major as u64, minor as u64);
    ((major & 0xffff_f000) << 32)
        | ((major & 0x0000_0fff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0x0000_00ff)
}

/// One line of a [`Lines`] stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Line<'a> {
    /// A line within the limit, without its newline.
    Text(&'a [u8]),
    /// A line longer than the limit; its bytes were skipped.
    TooLong,
}

/// Reads lines of at most a fixed length from a [`BufRead`], skipping the
/// rest of longer lines without storing them, so memory stays bounded by
/// the limit however long a line is.
pub(crate) struct Lines<R> {
    reader: R,
    buf: Vec<u8>,
    max: usize,
}

impl<R: BufRead> Lines<R> {
    pub(crate) const fn new(reader: R, max: usize) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            max,
        }
    }

    /// The next line, or `None` at the end of the input.
    pub(crate) fn next_line(&mut self) -> io::Result<Option<Line<'_>>> {
        self.buf.clear();
        let mut too_long = false;
        let mut any = false;
        loop {
            let chunk = match self.reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            any = true;
            let newline = chunk.iter().position(|&b| b == b'\n');
            let (part, used) = match newline {
                Some(i) => (chunk.split_at(i).0, i + 1),
                None => (chunk, chunk.len()),
            };
            if !too_long {
                if part.len() > self.max - self.buf.len() {
                    too_long = true;
                    self.buf.clear();
                } else {
                    self.buf.extend_from_slice(part);
                }
            }
            self.reader.consume(used);
            if newline.is_some() {
                break;
            }
        }
        Ok(match (any, too_long) {
            (false, _) => None,
            (true, true) => Some(Line::TooLong),
            (true, false) => Some(Line::Text(&self.buf)),
        })
    }
}

/// Splits at the first `sep`.
pub(crate) fn split_once(input: &[u8], sep: u8) -> Option<(&[u8], &[u8])> {
    let i = input.iter().position(|&b| b == sep)?;
    let (head, tail) = input.split_at(i);
    Some((head, tail.get(1..)?))
}

/// Strips ASCII whitespace at both ends.
pub(crate) fn trim(input: &[u8]) -> &[u8] {
    input.trim_ascii()
}

/// Parses plain decimal digits (no sign, no space) as a `u64`.
pub(crate) fn parse_u64(input: &[u8]) -> Result<u64, Malformed> {
    if input.is_empty() || input.len() > 20 {
        return Err(Malformed::InvalidNumber);
    }
    input.iter().try_fold(0u64, |acc, &b| {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            _ => return Err(Malformed::InvalidNumber),
        };
        acc.checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Malformed::InvalidNumber)
    })
}

/// Parses plain decimal digits as a `u32`.
pub(crate) fn parse_u32(input: &[u8]) -> Result<u32, Malformed> {
    u32::try_from(parse_u64(input)?).map_err(|_| Malformed::InvalidNumber)
}

/// Parses decimal digits with an optional leading `-` as an `i64`.
pub(crate) fn parse_i64(input: &[u8]) -> Result<i64, Malformed> {
    match input.strip_prefix(b"-") {
        Some(digits) => {
            let value = parse_u64(digits)?;
            0i64.checked_sub_unsigned(value)
                .ok_or(Malformed::InvalidNumber)
        }
        None => i64::try_from(parse_u64(input)?).map_err(|_| Malformed::InvalidNumber),
    }
}

/// Parses 1 to 16 hex digits (either case, no prefix) as a `u64`.
pub(crate) fn parse_hex_u64(input: &[u8]) -> Result<u64, Malformed> {
    if input.is_empty() || input.len() > 16 {
        return Err(Malformed::InvalidNumber);
    }
    input.iter().try_fold(0u64, |acc, &b| {
        let digit = char::from(b).to_digit(16).ok_or(Malformed::InvalidNumber)?;
        Ok((acc << 4) | u64::from(digit))
    })
}

#[cfg(test)]
mod tests {
    use antimalware_common::limits::PATH_MAX_BYTES;

    use super::*;
    use crate::procfs::fixture::stat_line;
    use crate::procfs::limits::MOUNTINFO_MAX_LINE;

    #[test]
    fn stat_parses_every_used_field() {
        let stat = parse_stat(&stat_line(4242, b"bash", 4000, 123_456)).unwrap();
        assert_eq!(stat.pid, 4242);
        assert_eq!(stat.comm.as_str(), Some("bash"));
        assert_eq!(stat.state, b'S');
        assert_eq!(stat.ppid, Some(4000));
        assert_eq!(stat.session, Some(100));
        assert_eq!(stat.tty_nr, 34816);
        assert!(!stat.kernel_thread);
        assert!(!stat.exiting);
        assert_eq!(stat.start_ticks, 123_456);
        assert_eq!(stat.start_ns(), Some(1_234_560_000_000));
    }

    #[test]
    fn stat_name_ends_at_the_last_parenthesis() {
        let stat = parse_stat(&stat_line(7, b"a) R 1 (b", 1, 5)).unwrap();
        assert_eq!(stat.comm.as_str(), Some("a) R 1 (b"));
        assert_eq!(stat.ppid, Some(1));
        assert_eq!(stat.start_ticks, 5);

        let stat = parse_stat(&stat_line(7, b"x\n) S 9 9 9", 2, 6)).unwrap();
        assert_eq!(stat.comm.as_bytes(), b"x\n) S 9 9 9");
        assert_eq!(stat.ppid, Some(2));

        let stat = parse_stat(&stat_line(7, b"", 2, 6)).unwrap();
        assert!(stat.comm.is_empty());
        let stat = parse_stat(&stat_line(7, b"((()))", 2, 6)).unwrap();
        assert_eq!(stat.comm.as_str(), Some("((()))"));
    }

    #[test]
    fn stat_keeps_non_utf8_names() {
        let comm = [0xff_u8; 15];
        let stat = parse_stat(&stat_line(9, &comm, 1, 1)).unwrap();
        assert_eq!(stat.comm.as_bytes(), &comm);
        assert_eq!(stat.comm.as_str(), None);
    }

    #[test]
    fn stat_reports_kernel_threads_and_missing_parents() {
        let line = b"2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 3 0 0 \
                     18446744073709551615 0 0 0 0 0 0 0 2147483647 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        let stat = parse_stat(line).unwrap();
        assert!(stat.kernel_thread);
        assert!(!stat.exiting);
        assert_eq!(stat.ppid, None);
        assert_eq!(stat.session, Some(0));
        assert_eq!(stat.tty_nr, 0);
        // An exiting process reports ppid 0 and sid -1.
        let stat = parse_stat(&stat_line(5, b"x", 0, 1)).unwrap();
        assert_eq!(stat.ppid, None);
        let line = String::from_utf8(stat_line(5, b"x", 0, 1))
            .unwrap()
            .replace(" 4194560 ", " 4194564 ");
        assert!(parse_stat(line.as_bytes()).unwrap().exiting);
        let mut line = stat_line(5, b"x", -1, 1);
        line = String::from_utf8(line)
            .unwrap()
            .replace(" 100 100 34816", " 100 -1 -5")
            .into_bytes();
        let stat = parse_stat(&line).unwrap();
        assert_eq!(stat.ppid, None);
        assert_eq!(stat.session, None);
        assert_eq!(stat.tty_nr, (-5_i32).cast_unsigned());
    }

    #[test]
    fn stat_rejects_hostile_input() {
        let good = stat_line(7, b"x", 1, 99);
        let text = String::from_utf8(good.clone()).unwrap();
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"7".to_vec(),
            b"7 (x".to_vec(),
            b"7 x) S 1".to_vec(),
            b") 7 (".to_vec(),
            b"7 (x)".to_vec(),
            b"7 (x)S 1 1 1 1 1 1".to_vec(),
            b"7 (x) S 1 1 1 1 1 1".to_vec(),
            good.get(..60).unwrap().to_vec(),
            text.replacen("7 (", "-7 (", 1).into_bytes(),
            text.replacen("7 (", "07x (", 1).into_bytes(),
            text.replacen("7 (", "4294967296 (", 1).into_bytes(),
            text.replacen("7 (", "7(", 1).into_bytes(),
            text.replacen(") S", ") SS", 1).into_bytes(),
            text.replacen(") S", ") 1", 1).into_bytes(),
            text.replacen(" 99 ", " 18446744073709551616 ", 1)
                .into_bytes(),
            text.replacen(" 99 ", " -99 ", 1).into_bytes(),
            text.replacen(" 99 ", " 9a ", 1).into_bytes(),
            text.replacen(" 34816 ", " 4294967296 ", 1).into_bytes(),
            text.replacen(" 1 100 ", " 99999999999999999999 100 ", 1)
                .into_bytes(),
            text.replacen(" 1 100 ", " --1 100 ", 1).into_bytes(),
        ];
        for bad in &cases {
            assert!(
                parse_stat(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // A start time that overflows nanoseconds parses but has no key.
        let stat = parse_stat(&stat_line(7, b"x", 1, u64::MAX)).unwrap();
        assert_eq!(stat.start_ns(), None);
    }

    const STATUS: &[u8] = b"Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\n\
        Uid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\nGroups:\t4 24 27\n\
        CapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001FFFFFFFFFF\n\
        CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000001\nSeccomp:\t0\n";

    #[test]
    fn status_gives_credentials_and_capabilities() {
        let status = parse_status(STATUS).unwrap();
        let creds = status.creds.unwrap();
        assert_eq!(creds.uid.uid(), Some(1000));
        assert_eq!(creds.euid.uid(), Some(1001));
        assert_eq!(creds.suid.uid(), Some(1002));
        assert_eq!(creds.fsuid.uid(), Some(1003));
        assert_eq!(creds.gid.gid(), Some(2000));
        assert_eq!(creds.fsgid.gid(), Some(2003));
        let caps = status.caps.unwrap();
        assert_eq!(caps.inheritable, 0);
        assert_eq!(caps.permitted, 0x1ff_ffff_ffff);
        assert_eq!(caps.effective, 0x1ff_ffff_ffff);
        assert_eq!(caps.ambient, 1);
    }

    #[test]
    fn status_skips_huge_lines_and_tolerates_missing_ones() {
        let mut big = b"Groups:\t".to_vec();
        big.extend(std::iter::repeat_n(b"65534 ", 100_000).flatten());
        big.extend_from_slice(b"\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n");
        let status = parse_status(big.as_slice()).unwrap();
        assert_eq!(status.creds.unwrap().euid.uid(), Some(0));
        assert_eq!(status.caps, None);

        assert_eq!(parse_status(&b""[..]).unwrap(), Status::default());
        let only_uid = parse_status(&b"Uid:\t1\t1\t1\t1\n"[..]).unwrap();
        assert_eq!(only_uid.creds, None);
    }

    #[test]
    fn status_rejects_malformed_used_lines() {
        for bad in [
            &b"Uid:\t1\t1\t1\n"[..],
            b"Uid:\t1\t1\t1\t1\t1\n",
            b"Uid:\t-1\t1\t1\t1\n",
            b"Uid:\t4294967296\t1\t1\t1\n",
            b"Uid:\t1\t1\t1\t1\nUid:\t0\t0\t0\t0\n",
            b"CapEff:\tzz\n",
            b"CapEff:\t00000000000000000\n",
            b"CapEff:\t+1\n",
            b"CapEff:\t1\nCapEff:\t1\n",
        ] {
            assert!(
                parse_status(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn cmdline_splits_on_nul() {
        let argv = parse_cmdline(b"/bin/sh\0-c\0echo a b\0", false);
        let args: Vec<_> = argv.args().iter().map(|a| a.as_bytes()).collect();
        assert_eq!(args, [&b"/bin/sh"[..], b"-c", b"echo a b"]);
        assert!(!argv.is_truncated());

        assert!(parse_cmdline(b"", false).args().is_empty());
        assert!(!parse_cmdline(b"", false).is_truncated());
        // setproctitle: one argument with spaces and no final NUL.
        let argv = parse_cmdline(b"nginx: worker process", false);
        assert_eq!(argv.args().len(), 1);
        // A single empty argument.
        assert_eq!(parse_cmdline(b"\0", false).args().len(), 1);
        let argv = parse_cmdline(b"a\0\0b\0", false);
        assert_eq!(argv.args().len(), 3);
        let argv = parse_cmdline(b"\xff\xfe\0", false);
        assert_eq!(argv.args()[0].as_bytes(), b"\xff\xfe");
    }

    #[test]
    fn cut_cmdline_is_flagged() {
        let argv = parse_cmdline(b"python3\0-c\0impo", true);
        assert!(argv.is_truncated());
        assert_eq!(argv.args().len(), 3);
        assert!(parse_cmdline(b"", true).is_truncated());
    }

    #[test]
    fn fileless_needs_the_suffix_and_a_missing_name() {
        assert_eq!(fileless_kind(b"/usr/bin/x", false), None);
        assert_eq!(fileless_kind(b"/usr/bin/x", true), None);
        assert_eq!(
            fileless_kind(b"/tmp/x (deleted)", false),
            Some(Fileless::Deleted)
        );
        // A live file really named `x (deleted)`.
        assert_eq!(fileless_kind(b"/tmp/x (deleted)", true), None);
        assert_eq!(
            fileless_kind(b"/memfd:payload (deleted)", false),
            Some(Fileless::Memfd)
        );
        assert_eq!(
            fileless_kind(b"/memfd:x (deleted) (deleted)", false),
            Some(Fileless::Memfd)
        );
        assert_eq!(fileless_kind(b"/memfd:x", false), None);
        assert_eq!(fileless_kind(b"(deleted)", false), None);
    }

    #[test]
    fn cgroup_finds_the_v2_path() {
        let v2 = b"0::/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(
            parse_cgroup(v2).unwrap(),
            Some(&b"/user.slice/user-1000.slice/session-2.scope"[..])
        );
        assert_eq!(parse_cgroup(b"0::/\n").unwrap(), Some(&b"/"[..]));
        let hybrid = b"12:cpu,cpuacct:/a\n1:name=systemd:/b\n0::/c d\n";
        assert_eq!(parse_cgroup(hybrid).unwrap(), Some(&b"/c d"[..]));
        let v1 = b"12:cpu,cpuacct:/a\n1:name=systemd:/b\n";
        assert_eq!(parse_cgroup(v1).unwrap(), None);
        assert_eq!(parse_cgroup(b"0::/gone (deleted)\n").unwrap(), None);
        assert_eq!(parse_cgroup(b"0::/\xff\n").unwrap(), Some(&b"/\xff"[..]));
    }

    #[test]
    fn cgroup_rejects_forged_and_malformed_lines() {
        for bad in [
            &b""[..],
            b"\n",
            b"0::/a\n0::/system.slice\n",
            b"0::/a\nb\n",
            b"0::/a\n\n",
            b"0::a\n",
            b"0::/a/../b\n",
            b"0::/a/./b\n",
            b"0::/a//b\n",
            b"0::/a/\n",
            b"0::/a\0b\n",
            b"x::/a\n",
            b"0:/a\n",
        ] {
            assert!(
                parse_cgroup(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn mountinfo_finds_the_cgroup2_mount() {
        let info = b"25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
            30 25 0:26 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n";
        assert_eq!(
            parse_cgroup2_mount(&info[..]),
            Some(b"/sys/fs/cgroup".to_vec())
        );
        let escaped = b"30 25 0:26 / /mnt/c\\040g rw - cgroup2 cgroup2 rw\n";
        assert_eq!(
            parse_cgroup2_mount(&escaped[..]),
            Some(b"/mnt/c g".to_vec())
        );
        // A bind of a subtree is skipped; a later full mount is used.
        let bind = b"31 25 0:26 /sub /x rw - cgroup2 cgroup2 rw\n\
            32 25 0:26 / /y rw master:1 - cgroup2 cgroup2 rw\n";
        assert_eq!(parse_cgroup2_mount(&bind[..]), Some(b"/y".to_vec()));
        let none = b"25 1 8:1 / / rw - ext4 /dev/sda1 rw\nbroken\n";
        assert_eq!(parse_cgroup2_mount(&none[..]), None);
        assert_eq!(parse_cgroup2_mount(&b"30 25 0:26 /"[..]), None);
    }

    #[test]
    fn octal_escapes_are_decoded() {
        assert_eq!(unescape_octal(b"a\\012b"), b"a\nb");
        assert_eq!(unescape_octal(b"\\040\\134"), b" \\");
        assert_eq!(unescape_octal(b"\\377"), b"\xff");
        for kept in [&b"\\400"[..], b"\\01", b"\\", b"\\x12", b"\\8"] {
            assert_eq!(unescape_octal(kept), kept);
        }
    }

    #[test]
    fn tty_names_follow_the_device_list() {
        let encode = |major: u32, minor: u32| u32::try_from(encode_dev(major, minor)).unwrap();
        assert_eq!(tty_name(0), None);
        assert_eq!(tty_name(34816).unwrap().as_str(), Some("pts/0"));
        assert_eq!(tty_name(encode(136, 3)).unwrap().as_str(), Some("pts/3"));
        assert_eq!(
            tty_name(encode(136, 4000)).unwrap().as_str(),
            Some("pts/4000")
        );
        assert_eq!(tty_name(encode(4, 1)).unwrap().as_str(), Some("tty1"));
        assert_eq!(tty_name(encode(4, 64)).unwrap().as_str(), Some("ttyS0"));
        assert_eq!(tty_name(encode(4, 300)), None);
        assert_eq!(tty_name(encode(5, 1)), None);
        assert_eq!(tty_name(encode(204, 64)), None);
        assert_eq!(tty_name(u32::MAX), None);
    }

    #[test]
    fn device_numbers_use_the_stat_encoding() {
        assert_eq!(encode_dev(8, 1), 0x801);
        assert_eq!(encode_dev(0, 0x1_2345), 0x1230_0045);
        assert_eq!(encode_dev(0xfff, 0xff), 0xf_ffff);
        assert_eq!(encode_dev(u32::MAX, u32::MAX), u64::MAX);
    }

    #[test]
    fn lines_skip_over_long_lines_without_storing_them() {
        let mut input = b"short\n".to_vec();
        input.extend(std::iter::repeat_n(b'x', 100_000));
        input.extend_from_slice(b"\nlast");
        let mut lines = Lines::new(input.as_slice(), 16);
        assert_eq!(lines.next_line().unwrap(), Some(Line::Text(b"short")));
        assert_eq!(lines.next_line().unwrap(), Some(Line::TooLong));
        assert!(lines.buf.capacity() < 1024);
        assert_eq!(lines.next_line().unwrap(), Some(Line::Text(b"last")));
        assert_eq!(lines.next_line().unwrap(), None);

        let mut exact = Lines::new(&b"0123456789abcdef\n"[..], 16);
        assert_eq!(
            exact.next_line().unwrap(),
            Some(Line::Text(b"0123456789abcdef"))
        );
        let mut empty = Lines::new(&b"\n\n"[..], 4);
        assert_eq!(empty.next_line().unwrap(), Some(Line::Text(b"")));
        assert_eq!(empty.next_line().unwrap(), Some(Line::Text(b"")));
        assert_eq!(empty.next_line().unwrap(), None);
    }

    #[test]
    fn numbers_reject_overflow_and_signs() {
        assert_eq!(parse_u64(b"18446744073709551615"), Ok(u64::MAX));
        assert!(parse_u64(b"18446744073709551616").is_err());
        assert!(parse_u64(b"").is_err());
        assert!(parse_u64(b"+1").is_err());
        assert!(parse_u64(b"000000000000000000001").is_err());
        assert_eq!(parse_i64(b"-9223372036854775808"), Ok(i64::MIN));
        assert!(parse_i64(b"-9223372036854775809").is_err());
        assert!(parse_i64(b"9223372036854775808").is_err());
        assert!(parse_i64(b"-").is_err());
        assert_eq!(parse_hex_u64(b"ffffffffffffffff"), Ok(u64::MAX));
        assert!(parse_hex_u64(b"").is_err());
    }

    #[test]
    fn stat_errors_name_what_is_wrong() {
        let text = String::from_utf8(stat_line(7, b"x", 1, 99)).unwrap();
        for (bad, error) in [
            (Vec::new(), Malformed::MissingField),
            (b"7 (x".to_vec(), Malformed::MissingField),
            // The last `)` comes before the first `(`: there is no name.
            (b") 7 (".to_vec(), Malformed::InvalidFormat),
            (b"7 )x (".to_vec(), Malformed::InvalidFormat),
            (b"7 (x)".to_vec(), Malformed::InvalidFormat),
            (b"7 (x)S 1".to_vec(), Malformed::InvalidFormat),
            (
                text.get(..60).unwrap().as_bytes().to_vec(),
                Malformed::MissingField,
            ),
            (
                text.replacen("7 (", "-7 (", 1).into_bytes(),
                Malformed::InvalidNumber,
            ),
            (
                text.replacen(") S", ") SS", 1).into_bytes(),
                Malformed::InvalidFormat,
            ),
            (
                text.replacen(" 99 ", " -99 ", 1).into_bytes(),
                Malformed::InvalidNumber,
            ),
        ] {
            assert_eq!(
                parse_stat(&bad),
                Err(error),
                "{:?}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn cgroup_v2_needs_id_0_and_no_controllers() {
        // A line without controllers but another id (forged with a newline
        // in a cgroup name), and a line with id 0 and controllers, are not
        // the v2 line.
        assert_eq!(parse_cgroup(b"1::/a\n0::/b\n").unwrap(), Some(&b"/b"[..]));
        assert_eq!(
            parse_cgroup(b"0:cpu:/a\n0::/b\n").unwrap(),
            Some(&b"/b"[..])
        );
        assert_eq!(parse_cgroup(b"1::/a\n").unwrap(), None);
    }

    #[test]
    fn mountinfo_keeps_a_long_escaped_mount_point() {
        // 1500 escaped spaces: 6000 bytes on one line, more than a path but
        // within MOUNTINFO_MAX_LINE.
        let escaped = "\\040".repeat(1500);
        let info = format!("30 25 0:26 / /{escaped} rw - cgroup2 cgroup2 rw\n");
        assert!(info.len() > PATH_MAX_BYTES + 9 && info.len() <= MOUNTINFO_MAX_LINE);
        let mut want = b"/".to_vec();
        want.extend(std::iter::repeat_n(b' ', 1500));
        assert_eq!(parse_cgroup2_mount(info.as_bytes()), Some(want));
    }

    /// A reader that fails once with `kind`, then gives `data`.
    struct FailsOnce {
        kind: Option<io::ErrorKind>,
        data: &'static [u8],
    }

    impl io::Read for FailsOnce {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            unreachable!("read through BufRead only")
        }
    }

    impl BufRead for FailsOnce {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            match self.kind.take() {
                Some(kind) => Err(io::Error::from(kind)),
                None => Ok(self.data),
            }
        }

        fn consume(&mut self, n: usize) {
            self.data = self.data.get(n..).unwrap_or_default();
        }
    }

    #[test]
    fn lines_retry_interrupted_reads_and_report_other_errors() {
        let mut lines = Lines::new(
            FailsOnce {
                kind: Some(io::ErrorKind::Interrupted),
                data: b"one\n",
            },
            16,
        );
        assert_eq!(lines.next_line().unwrap(), Some(Line::Text(b"one")));
        let mut lines = Lines::new(
            FailsOnce {
                kind: Some(io::ErrorKind::Other),
                data: b"one\n",
            },
            16,
        );
        assert_eq!(lines.next_line().unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[test]
    fn lines_count_the_limit_across_reader_chunks() {
        // An 8-byte buffer hands each line over in several chunks.
        let input = b"0123456789abcdef\n0123456789abcdefghij\nok\n";
        let mut lines = Lines::new(io::BufReader::with_capacity(8, &input[..]), 16);
        assert_eq!(
            lines.next_line().unwrap(),
            Some(Line::Text(b"0123456789abcdef"))
        );
        assert_eq!(lines.next_line().unwrap(), Some(Line::TooLong));
        assert_eq!(lines.next_line().unwrap(), Some(Line::Text(b"ok")));
        assert_eq!(lines.next_line().unwrap(), None);
    }
}
