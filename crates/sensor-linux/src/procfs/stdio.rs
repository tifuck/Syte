//! Standard streams: what descriptors 0, 1 and 2 of a process are connected
//! to, from the link text of `/proc/<pid>/fd/<n>` and, for a path, the type
//! of the open file.
//!
//! The kernel writes the link text with `d_path`
//! ([fs/d_path.c](https://github.com/torvalds/linux/blob/master/fs/d_path.c)).
//! Objects of the pseudo filesystems that are never mounted (sockets,
//! pipes, anonymous inodes, namespaces) get a generated name of the form
//! `<type>:[<inode>]` or `anon_inode:<type>`
//! ([proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)),
//! built by `dynamic_dname`, which refuses names over `NAME_MAX`. Every
//! other file gets its path from the root, which `prepend_path` always
//! starts with `/`; an unlinked file gets ` (deleted)` appended. So a file
//! named `socket:[1]` shows as `/<dir>/socket:[1]` and cannot pass for a
//! socket: only text without a leading `/` names a kernel object.
//!
//! A path alone does not say what the file is: a named FIFO, a device and
//! a regular file all show as paths. The walk therefore stats the
//! descriptor (through the `fd` link, which reaches the open file even when
//! it was deleted or is outside the reader's mount namespace) and
//! [`path_kind`] decides from the file type.
//!
//! A socket's link text does not say its family either: the walk looks its
//! inode up in the `/proc/net` tables and [`socket_kind`] decides.

use antimalware_common::StdioKind;

use super::limits::FD_NAME_MAX_BYTES;
use super::parse::{DELETED_SUFFIX, parse_u64, split_once};

/// What the link text of a descriptor says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdLink {
    /// A kernel object with a generated name: the kind is known from the
    /// text alone.
    Kind(StdioKind),
    /// A path: the kind depends on the type of the open file
    /// ([`path_kind`]).
    Path,
}

/// Classifies the link text of a `/proc/<pid>/fd/<n>` entry.
///
/// - A text starting with `/` is a [`FdLink::Path`], whatever follows
///   (any bytes, any length, a ` (deleted)` suffix).
/// - `socket:[<inode>]` is a socket and `pipe:[<inode>]` a pipe (an
///   anonymous pipe; a named FIFO shows as a path).
/// - `anon_inode:<type>` (epoll, eventfd, pidfd, ...) and other
///   `<type>:[<n>]` names (namespaces such as `net:[4026531840]`) are
///   [`StdioKind::Other`].
///
/// Anything else is not text the kernel writes and gives `None`: an empty
/// or relative text, a `socket:` or `pipe:` name without a decimal inode,
/// a type name that is not lowercase ASCII, digits and `_`, or a generated
/// name longer than [`FD_NAME_MAX_BYTES`].
pub fn parse_fd_link(target: &[u8]) -> Option<FdLink> {
    if target.starts_with(b"/") {
        return Some(FdLink::Path);
    }
    if target.len() > FD_NAME_MAX_BYTES {
        return None;
    }
    let (name, rest) = split_once(target, b':')?;
    let bracketed = rest.strip_prefix(b"[").and_then(|r| r.strip_suffix(b"]"));
    let kind = match name {
        b"socket" | b"pipe" => {
            parse_u64(bracketed?).ok()?;
            if name == b"socket" {
                StdioKind::Socket
            } else {
                StdioKind::Pipe
            }
        }
        b"anon_inode" if !rest.is_empty() => StdioKind::Other,
        _ if !name.is_empty()
            && name
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && bracketed.is_some_and(|inner| !inner.is_empty()) =>
        {
            StdioKind::Other
        }
        _ => return None,
    };
    Some(FdLink::Kind(kind))
}

// The file type bits of `st_mode` and the types used here
// (include/uapi/linux/stat.h).
const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFIFO: u32 = 0o010_000;

/// The kind of a descriptor whose link text is `path`, from the open file's
/// `st_mode` and `st_rdev` (as `stat(2)` reports them through the `fd`
/// link) and the process's controlling terminal (`tty_nr` from `stat`, 0
/// for none).
///
/// - A regular file is [`StdioKind::File`], a FIFO [`StdioKind::Pipe`].
/// - A character device is [`StdioKind::Tty`] when it is a terminal by any
///   of three tests, else [`StdioKind::Other`] (`/dev/null`):
///   - its major number is a terminal's
///     (Documentation/admin-guide/devices.txt): 3 (BSD pty slaves), 4
///     (`tty<n>`, `ttyS<n>`), 136 to 143 (`/dev/pts/<n>`), or 5 with
///     minor 0 (`/dev/tty`) or 1 (`/dev/console`). `/dev/ptmx` (5:2) is
///     the master side of a pseudo-terminal and is not counted;
///   - it is the process's controlling terminal, whatever its name (a
///     hypervisor console, a container's renamed device);
///   - its path, without a ` (deleted)` suffix, is `/dev/pts/<digits>`,
///     `/dev/tty<name>` or `/dev/console` (USB and other serial drivers
///     with their own majors). Only root can create device nodes, and the
///     name is consulted only for a character device.
/// - Anything else (directory, block device, a socket reached by path
///   through an `O_PATH` descriptor) is [`StdioKind::Other`].
pub fn path_kind(path: &[u8], mode: u32, rdev: u64, ctty: u32) -> StdioKind {
    match mode & S_IFMT {
        S_IFREG => StdioKind::File,
        S_IFIFO => StdioKind::Pipe,
        S_IFCHR if tty_device(rdev) || (ctty != 0 && u64::from(ctty) == rdev) => StdioKind::Tty,
        S_IFCHR if tty_path(path) => StdioKind::Tty,
        _ => StdioKind::Other,
    }
}

/// The kind of a standard descriptor whose link text is `socket:[<inode>]`,
/// from the tables of the reader's network namespace: whether the inode is
/// in `/proc/net/{tcp,tcp6,udp,udp6}` (`in_net`) and whether it is in
/// `/proc/net/unix` (`in_unix`).
///
/// - In a TCP or UDP table: [`StdioKind::NetSocket`], also when the unix
///   table lists the inode too. A consistent snapshot never lists one
///   inode in both, but the unix table can hold rows a process forged
///   through a socket path with a newline ([`super::parse_unix_line`]),
///   while the TCP and UDP rows hold no text a process chooses.
/// - Only in the unix table: [`StdioKind::UnixSocket`].
/// - In neither: [`StdioKind::Socket`], family unknown. That is a socket
///   of another network namespace, of another family (netlink, packet,
///   raw), one closed between the descriptor read and the table read, or
///   one cut by a table's read limit. The kind is never guessed.
pub const fn socket_kind(in_net: bool, in_unix: bool) -> StdioKind {
    match (in_net, in_unix) {
        (true, _) => StdioKind::NetSocket,
        (false, true) => StdioKind::UnixSocket,
        (false, false) => StdioKind::Socket,
    }
}

/// Whether a device number (the `stat(2)` encoding, see
/// [`super::parse::encode_dev`]) has a terminal's major number.
fn tty_device(rdev: u64) -> bool {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xffff_f000);
    let minor = (rdev & 0xff) | ((rdev >> 12) & 0xffff_ff00);
    matches!((major, minor), (3 | 4 | 136..=143, _) | (5, 0 | 1))
}

/// Whether a path names a terminal by the kernel's device names.
fn tty_path(path: &[u8]) -> bool {
    let path = path.strip_suffix(DELETED_SUFFIX).unwrap_or(path);
    if let Some(n) = path.strip_prefix(b"/dev/pts/") {
        return parse_u64(n).is_ok();
    }
    if let Some(name) = path.strip_prefix(b"/dev/tty") {
        return !name.contains(&b'/');
    }
    path == b"/dev/console"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::parse::encode_dev;

    const S_IFSOCK: u32 = 0o140_000;
    const S_IFDIR: u32 = 0o040_000;
    const S_IFBLK: u32 = 0o060_000;

    fn kind(text: &[u8]) -> Option<StdioKind> {
        match parse_fd_link(text)? {
            FdLink::Kind(kind) => Some(kind),
            FdLink::Path => None,
        }
    }

    #[test]
    fn kernel_names_give_their_kind() {
        assert_eq!(kind(b"socket:[2248868]"), Some(StdioKind::Socket));
        assert_eq!(kind(b"pipe:[1]"), Some(StdioKind::Pipe));
        assert_eq!(
            kind(b"socket:[18446744073709551615]"),
            Some(StdioKind::Socket)
        );
        for other in [
            &b"anon_inode:[eventpoll]"[..],
            b"anon_inode:inotify",
            b"anon_inode:[pidfd]",
            b"net:[4026531840]",
            b"user_ns:[1]",
        ] {
            assert_eq!(kind(other), Some(StdioKind::Other), "{other:?}");
        }
    }

    #[test]
    fn paths_are_paths_whatever_they_contain() {
        for path in [
            &b"/dev/null"[..],
            b"/dev/pts/3",
            // A real file named like a socket, in the process's cwd.
            b"/root/work/socket:[1]",
            b"/socket:[1]",
            b"/pipe:[7] (deleted)",
            b"/memfd:x (deleted)",
            b"/tmp/\xff\xfe",
            b"/",
        ] {
            assert_eq!(parse_fd_link(path), Some(FdLink::Path), "{path:?}");
        }
        let mut long = b"/".to_vec();
        long.extend(std::iter::repeat_n(b'a', 100_000));
        assert_eq!(parse_fd_link(&long), Some(FdLink::Path));
    }

    #[test]
    fn text_the_kernel_never_writes_is_rejected() {
        let mut long_name = b"anon_inode:".to_vec();
        long_name.extend(std::iter::repeat_n(b'x', FD_NAME_MAX_BYTES));
        for bad in [
            &b""[..],
            b"socket",
            b"socket:",
            b"socket:[]",
            b"socket:[x]",
            b"socket:[-1]",
            b"socket:[1",
            b"socket:1]",
            b"socket:[18446744073709551616]",
            b"pipe:[ 1]",
            b"anon_inode:",
            b"Socket:[1]",
            b"net:[]",
            b"net:1",
            b":[1]",
            b"x y:[1]",
            b"\xff:[1]",
            b"relative/socket:[1]",
            b"dev/null",
            &long_name,
        ] {
            assert_eq!(parse_fd_link(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn socket_families_come_from_the_tables() {
        assert_eq!(socket_kind(true, false), StdioKind::NetSocket);
        assert_eq!(socket_kind(false, true), StdioKind::UnixSocket);
        assert_eq!(socket_kind(false, false), StdioKind::Socket);
        // Never in both in a consistent snapshot: the TCP and UDP tables,
        // which a process cannot forge, win.
        assert_eq!(socket_kind(true, true), StdioKind::NetSocket);
    }

    #[test]
    fn file_types_give_their_kind() {
        assert_eq!(path_kind(b"/tmp/x", S_IFREG | 0o644, 0, 0), StdioKind::File);
        assert_eq!(path_kind(b"/tmp/f", S_IFIFO | 0o600, 0, 0), StdioKind::Pipe);
        assert_eq!(path_kind(b"/tmp/s", S_IFSOCK, 0, 0), StdioKind::Other);
        assert_eq!(path_kind(b"/", S_IFDIR, 0, 0), StdioKind::Other);
        let sda = encode_dev(8, 0);
        assert_eq!(path_kind(b"/dev/sda", S_IFBLK, sda, 0), StdioKind::Other);
        // The mode decides, not the name.
        assert_eq!(path_kind(b"/dev/pts/3", S_IFREG, 0, 0), StdioKind::File);
        assert_eq!(
            path_kind(b"/dev/tty1 (deleted)", S_IFREG, 0, 0),
            StdioKind::File
        );
    }

    #[test]
    fn terminals_are_found_by_number_controlling_tty_or_name() {
        let chr = S_IFCHR | 0o620;
        let pts3 = encode_dev(136, 3);
        assert_eq!(path_kind(b"/dev/pts/3", chr, pts3, 0), StdioKind::Tty);
        // A container's /dev/console bound to a pseudo-terminal.
        assert_eq!(path_kind(b"/dev/console", chr, pts3, 0), StdioKind::Tty);
        assert_eq!(
            path_kind(b"/x/y", chr, encode_dev(136, 4000), 0),
            StdioKind::Tty
        );
        assert_eq!(path_kind(b"/x", chr, encode_dev(143, 1), 0), StdioKind::Tty);
        assert_eq!(path_kind(b"/x", chr, encode_dev(4, 1), 0), StdioKind::Tty);
        assert_eq!(path_kind(b"/x", chr, encode_dev(4, 64), 0), StdioKind::Tty);
        assert_eq!(path_kind(b"/x", chr, encode_dev(3, 0), 0), StdioKind::Tty);
        assert_eq!(
            path_kind(b"/dev/tty", chr, encode_dev(5, 0), 0),
            StdioKind::Tty
        );
        assert_eq!(path_kind(b"/x", chr, encode_dev(5, 1), 0), StdioKind::Tty);
        assert_eq!(
            path_kind(b"/dev/ptmx", chr, encode_dev(5, 2), 0),
            StdioKind::Other
        );
        assert_eq!(
            path_kind(b"/dev/null", chr, encode_dev(1, 3), 0),
            StdioKind::Other
        );

        // Another driver: a terminal only as the controlling tty or by name.
        let hvc = encode_dev(229, 0);
        let ctty = u32::try_from(hvc).unwrap();
        assert_eq!(path_kind(b"/dev/hvc0", chr, hvc, ctty), StdioKind::Tty);
        assert_eq!(path_kind(b"/dev/hvc0", chr, hvc, 0), StdioKind::Other);
        let usb = encode_dev(188, 0);
        assert_eq!(path_kind(b"/dev/ttyUSB0", chr, usb, 0), StdioKind::Tty);
        assert_eq!(
            path_kind(b"/dev/ttyUSB0 (deleted)", chr, usb, 0),
            StdioKind::Tty
        );
        assert_eq!(
            path_kind(b"/dev/pts/7 (deleted)", chr, usb, 0),
            StdioKind::Tty
        );
        for not_tty in [
            &b"/tmp/ttyUSB0"[..],
            b"/dev/ttyx/y",
            b"/dev/pts/x",
            b"/dev/pts/",
            b"/dev/console2",
            b"/dev/consol",
        ] {
            assert_eq!(
                path_kind(not_tty, chr, usb, 0),
                StdioKind::Other,
                "{not_tty:?}"
            );
        }
        // No controlling terminal (0) never matches device 0:0.
        assert_eq!(path_kind(b"/x", chr, 0, 0), StdioKind::Other);
    }

    #[test]
    fn terminal_majors_use_all_bits_of_the_major() {
        let chr = S_IFCHR | 0o620;
        // Majors above 0xfff whose low 12 bits are a terminal's major.
        for major in [0x1000 + 136, 0x1000 + 4, 0x2000 + 3] {
            let rdev = encode_dev(major, 1);
            assert_eq!(path_kind(b"/x", chr, rdev, 0), StdioKind::Other, "{major}");
        }
    }

    #[test]
    fn generated_names_are_limited_to_name_max() {
        let name = |len: usize| {
            let mut text = b"anon_inode:".to_vec();
            text.resize(len, b'x');
            text
        };
        assert_eq!(
            parse_fd_link(&name(FD_NAME_MAX_BYTES)),
            Some(FdLink::Kind(StdioKind::Other))
        );
        assert_eq!(parse_fd_link(&name(FD_NAME_MAX_BYTES + 1)), None);
    }
}
