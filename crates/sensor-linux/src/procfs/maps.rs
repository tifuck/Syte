//! Executable mappings from `/proc/<pid>/maps`: the program, its loaded
//! shared libraries and executable memory not backed by a file.

use std::collections::HashSet;
use std::io::BufRead;

use antimalware_common::{FileId, PathText};

use super::limits::{MAPPINGS_MAX, MAPS_MAX_LINE, MAPS_MAX_LINES};
use super::parse::{
    DELETED_SUFFIX, Line, Lines, MEMFD_PREFIX, Malformed, encode_dev, parse_u64, split_once,
};

/// What an executable mapping is backed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingKind {
    /// A file: the program, a shared library, or another mapped file.
    File,
    /// A memory file (`memfd_create`). Executable memfd mappings are a
    /// fileless-execution signal.
    Memfd,
    /// Anonymous memory (no file, no name): JIT code, or injected code.
    Anonymous,
    /// A kernel-named region such as `[vdso]` or `[vsyscall]`, or a name a
    /// process gave its anonymous memory (`[anon:<name>]`, which it
    /// controls).
    Pseudo,
}

/// One distinct executable mapping of a process.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mapping {
    /// What backs it.
    pub kind: MappingKind,
    /// For [`MappingKind::File`] and [`MappingKind::Memfd`], the path as
    /// the kernel shows it, with `\012` turned back into a newline and a
    /// ` (deleted)` suffix kept; for [`MappingKind::Pseudo`], the name in
    /// brackets; empty for [`MappingKind::Anonymous`].
    ///
    /// The kernel escapes only newlines and not backslashes, so a name that
    /// really contains the four characters `\012` cannot be told apart
    /// from one with a newline (proc_pid_maps(5)). Treat the path as a hint:
    /// open it and compare the file id before trusting it.
    pub path: PathText,
    /// The file's identity for [`MappingKind::File`] and
    /// [`MappingKind::Memfd`]: the device from the maps line (the
    /// superblock's device, in the `st_dev` encoding) and the inode.
    pub id: Option<FileId>,
    /// Whether the path ends in ` (deleted)`. Ambiguous like the newline
    /// escape: a file can really have that name.
    pub deleted: bool,
}

/// The executable mappings of one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Maps {
    /// Distinct executable mappings, in the order first seen. Anonymous
    /// executable memory appears once, however many regions there are.
    pub mappings: Vec<Mapping>,
    /// Lines skipped because they were malformed or longer than
    /// [`MAPS_MAX_LINE`].
    pub skipped_lines: u64,
    /// Whether the list is incomplete: more than [`MAPPINGS_MAX`] distinct
    /// mappings, more than [`MAPS_MAX_LINES`] lines, or a read error.
    pub truncated: bool,
}

/// Parses a `/proc/<pid>/maps` stream into its distinct executable
/// mappings. Memory stays bounded by the line limit and the mapping cap.
pub fn parse_maps(input: impl BufRead) -> Maps {
    let mut lines = Lines::new(input, MAPS_MAX_LINE);
    let mut maps = Maps::default();
    let mut seen = HashSet::new();
    let mut count = 0;
    loop {
        if count == MAPS_MAX_LINES {
            maps.truncated = lines.next_line().is_ok_and(|line| line.is_some());
            break;
        }
        count += 1;
        let mapping = match lines.next_line() {
            Ok(Some(Line::Text(line))) => parse_maps_line(line),
            Ok(Some(Line::TooLong)) => Err(Malformed::TooLong),
            Ok(None) => break,
            Err(_) => {
                maps.truncated = true;
                break;
            }
        };
        match mapping {
            Ok(Some(mapping)) if !seen.contains(&mapping) => {
                if maps.mappings.len() == MAPPINGS_MAX {
                    maps.truncated = true;
                    continue;
                }
                seen.insert(mapping.clone());
                maps.mappings.push(mapping);
            }
            Ok(_) => {}
            Err(_) => maps.skipped_lines += 1,
        }
    }
    maps
}

/// Parses one `maps` line; `None` for a mapping that is not executable.
///
/// Form: `<start>-<end> <perms> <offset> <major>:<minor> <inode>`, then
/// padding spaces and the optional path or name, which may itself contain
/// spaces.
pub fn parse_maps_line(line: &[u8]) -> Result<Option<Mapping>, Malformed> {
    let mut rest = line;
    let range = next_field(&mut rest);
    let perms = next_field(&mut rest);
    let offset = next_field(&mut rest);
    let dev = next_field(&mut rest);
    let inode = next_field(&mut rest);
    let (start, end) = split_once(range, b'-').ok_or(Malformed::MissingField)?;
    parse_hex(start)?;
    parse_hex(end)?;
    parse_hex(offset)?;
    let exec = match perms {
        [r, w, x, s]
            if matches!(r, b'r' | b'-')
                && matches!(w, b'w' | b'-')
                && matches!(x, b'x' | b'-')
                && matches!(s, b's' | b'p') =>
        {
            *x == b'x'
        }
        _ => return Err(Malformed::InvalidFormat),
    };
    let (major, minor) = split_once(dev, b':').ok_or(Malformed::MissingField)?;
    let (major, minor) = (parse_hex(major)?, parse_hex(minor)?);
    let inode = parse_u64(inode)?;
    let name = rest.trim_ascii_start();
    if !exec {
        return Ok(None);
    }

    let id = || {
        let major = u32::try_from(major).map_err(|_| Malformed::InvalidNumber)?;
        let minor = u32::try_from(minor).map_err(|_| Malformed::InvalidNumber)?;
        Ok(Some(FileId::new(
            encode_dev(major, minor),
            u128::from(inode),
        )))
    };
    let (kind, path, id) = match name {
        [] => (MappingKind::Anonymous, Vec::new(), None),
        [b'[', ..] => (MappingKind::Pseudo, name.to_vec(), None),
        _ => {
            let path = unescape_newlines(name);
            let kind = if path.starts_with(MEMFD_PREFIX) {
                MappingKind::Memfd
            } else {
                MappingKind::File
            };
            (kind, path, id()?)
        }
    };
    Ok(Some(Mapping {
        kind,
        deleted: kind != MappingKind::Pseudo && path.ends_with(DELETED_SUFFIX),
        path: PathText::from_bytes(&path),
        id,
    }))
}

/// The next space-separated field; advances `rest` past it and one space.
fn next_field<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    match split_once(rest, b' ') {
        Some((field, tail)) => {
            *rest = tail;
            field
        }
        None => std::mem::take(rest),
    }
}

/// 1 to 16 hex digits.
fn parse_hex(input: &[u8]) -> Result<u64, Malformed> {
    super::parse::parse_hex_u64(input)
}

/// Turns each `\012` back into a newline: the only escape `maps` uses.
fn unescape_newlines(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix(b"\\012") {
            out.push(b'\n');
            rest = tail;
        } else if let Some((&first, tail)) = rest.split_first() {
            out.push(first);
            rest = tail;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use antimalware_common::limits::PATH_MAX_BYTES;

    use super::*;

    fn line(text: &str) -> Option<Mapping> {
        parse_maps_line(text.as_bytes()).unwrap()
    }

    #[test]
    fn file_mappings_keep_path_and_identity() {
        let m = line(
            "7f1c2a000000-7f1c2a1b0000 r-xp 00028000 08:01 1835123                    /usr/lib/x86_64-linux-gnu/libc.so.6",
        )
        .unwrap();
        assert_eq!(m.kind, MappingKind::File);
        assert_eq!(m.path.as_str(), Some("/usr/lib/x86_64-linux-gnu/libc.so.6"));
        assert_eq!(m.id, Some(FileId::new(0x801, 1_835_123)));
        assert!(!m.deleted);
        // Non-executable mappings are not kept.
        assert_eq!(
            line("7f1c2a1b0000-7f1c2a1b4000 r--p 001d7000 08:01 1835123   /usr/lib/libc.so.6"),
            None
        );
        // Large device numbers in hex.
        let m = line("1000-2000 r-xp 00000000 103:1f 12 /x").unwrap();
        assert_eq!(m.id, Some(FileId::new(encode_dev(0x103, 0x1f), 12)));
    }

    #[test]
    fn paths_with_spaces_escapes_and_suffixes() {
        let m = line("1000-2000 r-xp 00000000 00:2a 77 /opt/my app/lib x.so").unwrap();
        assert_eq!(m.path.as_str(), Some("/opt/my app/lib x.so"));
        let m = line("1000-2000 r-xp 00000000 00:2a 77 /tmp/a\\012b.so").unwrap();
        assert_eq!(m.path.as_bytes(), b"/tmp/a\nb.so");
        let m = line("1000-2000 r-xp 00000000 00:2a 77 /tmp/a\\134b").unwrap();
        assert_eq!(m.path.as_bytes(), b"/tmp/a\\134b");
        let m = line("1000-2000 r-xp 00000000 00:2a 77 /tmp/evil.so (deleted)").unwrap();
        assert!(m.deleted);
        assert_eq!(m.kind, MappingKind::File);
        let m = parse_maps_line(b"1000-2000 r-xp 00000000 00:2a 77 /tmp/\xff.so")
            .unwrap()
            .unwrap();
        assert_eq!(m.path.as_bytes(), b"/tmp/\xff.so");
        assert_eq!(m.path.as_str(), None);
        let m = line("1000-2000 r-xp 00000000 00:2a 77 /trailing ").unwrap();
        assert_eq!(m.path.as_str(), Some("/trailing "));
    }

    #[test]
    fn memory_without_files_is_classified() {
        let m = line("1000-2000 r-xp 00000000 00:01 4321 /memfd:stage2 (deleted)").unwrap();
        assert_eq!(m.kind, MappingKind::Memfd);
        assert_eq!(m.id, Some(FileId::new(1, 4321)));
        assert!(m.deleted);
        let m = line("1000-2000 rwxp 00000000 00:00 0 ").unwrap();
        assert_eq!(m.kind, MappingKind::Anonymous);
        assert_eq!((m.id, m.path.is_empty()), (None, true));
        let m = line("1000-2000 rwxp 00000000 00:00 0").unwrap();
        assert_eq!(m.kind, MappingKind::Anonymous);
        let m =
            line("ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0  [vsyscall]").unwrap();
        assert_eq!(m.kind, MappingKind::Pseudo);
        assert_eq!(m.path.as_str(), Some("[vsyscall]"));
        let m = line("1000-2000 r-xp 00000000 00:00 0  [anon:jit (deleted)]").unwrap();
        assert_eq!((m.kind, m.deleted), (MappingKind::Pseudo, false));
    }

    #[test]
    fn malformed_lines_are_errors() {
        for bad in [
            "",
            "1000-2000",
            "1000 r-xp 0 00:00 0",
            "1000-2000 r-x 0 00:00 0",
            "1000-2000 rxxp 0 00:00 0",
            "1000-2000 r-xp 0 0000 0",
            "1000-2000 r-xp 0 00:00 -1",
            "1000-2000 r-xp 0 00:00 18446744073709551616",
            "1000-2000 r-xp zz 00:00 0",
            "10000000000000000-2000 r-xp 0 00:00 0",
            "1000-2000 r-xp 0 100000000:00 1 /x",
            " 1000-2000 r-xp 0 00:00 0",
        ] {
            assert!(parse_maps_line(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn maps_are_deduplicated_and_bounded() {
        let text = "\
            1000-2000 r--p 00000000 08:01 10 /bin/tool\n\
            2000-3000 r-xp 00001000 08:01 10 /bin/tool\n\
            3000-4000 r-xp 00000000 08:01 11 /lib/libc.so.6\n\
            4000-5000 r-xp 00001000 08:01 11 /lib/libc.so.6\n\
            5000-6000 rwxp 00000000 00:00 0 \n\
            6000-7000 rwxp 00000000 00:00 0 \n\
            garbage\n\
            7000-8000 r-xp 00000000 00:00 0  [vdso]\n";
        let maps = parse_maps(text.as_bytes());
        let kinds: Vec<_> = maps.mappings.iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            [
                MappingKind::File,
                MappingKind::File,
                MappingKind::Anonymous,
                MappingKind::Pseudo
            ]
        );
        assert_eq!((maps.skipped_lines, maps.truncated), (1, false));

        let mut long = b"1000-2000 r-xp 00000000 08:01 10 /".to_vec();
        long.extend(std::iter::repeat_n(b'a', 100_000));
        long.extend_from_slice(b"\n2000-3000 r-xp 00000000 08:01 11 /ok\n");
        let maps = parse_maps(long.as_slice());
        assert_eq!(maps.mappings.len(), 1);
        assert_eq!(maps.skipped_lines, 1);

        let many: String = (0..MAPPINGS_MAX + 5)
            .map(|i| format!("1000-2000 r-xp 00000000 08:01 {i} /lib/l{i}.so\n"))
            .collect();
        let maps = parse_maps(many.as_bytes());
        assert_eq!(maps.mappings.len(), MAPPINGS_MAX);
        assert!(maps.truncated);
    }

    #[test]
    fn reading_stops_at_the_line_cap() {
        let lines = |n: usize| "x\n".repeat(n);
        let maps = parse_maps(lines(MAPS_MAX_LINES).as_bytes());
        let cap = u64::try_from(MAPS_MAX_LINES).unwrap();
        assert_eq!((maps.skipped_lines, maps.truncated), (cap, false));
        let maps = parse_maps(lines(MAPS_MAX_LINES + 1).as_bytes());
        assert_eq!((maps.skipped_lines, maps.truncated), (cap, true));
    }

    #[test]
    fn a_path_of_escaped_newlines_fits_the_line_limit() {
        // The longest path, every byte a newline the kernel writes as
        // `\012`: four times PATH_MAX_BYTES on the line.
        let path = format!("/{}", "\\012".repeat(PATH_MAX_BYTES - 1));
        let text = format!("7f0000000000-7f0000001000 r-xp 00000000 08:01 12 {path}\n");
        let maps = parse_maps(text.as_bytes());
        assert_eq!(maps.skipped_lines, 0);
        let mapping = maps.mappings.first().unwrap();
        assert_eq!(mapping.path.len(), PATH_MAX_BYTES);
        assert!(mapping.path.as_bytes()[1..].iter().all(|&b| b == b'\n'));
    }
}
