//! Bounded reading of a rule directory without following symbolic links
//! (module docs of [`rules`](crate::rules), "Reading").
//!
//! The root is opened with `O_DIRECTORY | O_NOFOLLOW`; every entry below
//! it is reached relative to its open parent (`openat`, `fstatat`), never
//! by a path, so no component is followed and no check races into another
//! file. An entry is classified with `fstatat(AT_SYMLINK_NOFOLLOW)` before
//! it is opened, so a device or FIFO is never opened; a regular file is
//! then opened with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY` and its type,
//! owner and mode are checked on the descriptor. Directories are checked
//! the same way. Each read stops one byte past its cap.

use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};

/// What the walk does with a name, given its path relative to the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// A regular file is read, at most this many bytes plus one.
    Read(u64),
    /// A regular file is listed with no content and not opened
    /// (documentation in a pack).
    List,
    /// A regular file is left out without a finding (a local file without
    /// the rule suffix).
    Skip,
    /// The entry is left out whatever it is, without a finding (a hidden
    /// name in `rules.d`).
    Hidden,
}

/// The caps of one walk.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// Levels below the root whose entries are read: 1 reads the root's
    /// entries only. A directory at the last level is a finding.
    pub depth: usize,
    /// Most directory entries over all levels.
    pub entries: usize,
    /// Most bytes read over all files.
    pub total_bytes: u64,
    /// Whether symlinks, directories past the depth and other irregular
    /// entries are listed as [`Item`]s without content, besides their
    /// finding (a pack: the verifier reports them too).
    pub list_irregular: bool,
}

/// An entry the walk listed: a regular file and its bytes, or an
/// irregular entry (`None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// The path relative to the root, components separated by `/`.
    pub path: String,
    /// The bytes read, at most the cap plus one; `None` for an entry that
    /// is not a regular file.
    pub bytes: Option<Vec<u8>>,
}

/// What is wrong with an entry.
#[derive(Debug)]
pub(crate) enum Problem {
    /// The root does not exist.
    Missing,
    /// The root is not a directory.
    NotADirectory,
    /// A symbolic link: not followed.
    Symlink,
    /// A directory where only files are read.
    Directory,
    /// Neither a regular file nor a directory (device, FIFO, socket).
    NotRegular,
    /// The name is not UTF-8.
    NotUtf8,
    /// Owned by another user than root or the agent's.
    Owner(u32),
    /// Writable by group or others.
    Writable(u32),
    /// A system call failed.
    Io(io::Error),
    /// The walk listed more entries than its bound; the rest was not read.
    Entries(usize),
    /// The walk read more bytes than its bound; the rest was not read.
    Bytes(u64),
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("does not exist"),
            Self::NotADirectory => f.write_str("not a directory"),
            Self::Symlink => f.write_str("a symbolic link; not followed"),
            Self::Directory => f.write_str("a directory where only files are read; not read"),
            Self::NotRegular => f.write_str("not a regular file; not read"),
            Self::NotUtf8 => f.write_str("the name is not UTF-8; not read"),
            Self::Owner(uid) => write!(
                f,
                "owned by uid {uid}; must be owned by root or the agent's user"
            ),
            Self::Writable(mode) => write!(f, "mode {mode:04o} is writable by group or others"),
            Self::Io(e) => write!(f, "cannot read: {e}"),
            Self::Entries(max) => write!(f, "more than {max} entries; the rest is not read"),
            Self::Bytes(max) => write!(f, "more than {max} bytes; the rest is not read"),
        }
    }
}

/// One problem and the path it is about, relative to the root (empty for
/// the root itself).
#[derive(Debug)]
pub(crate) struct Finding {
    /// The path relative to the root.
    pub path: String,
    /// What is wrong.
    pub problem: Problem,
}

impl fmt::Display for Finding {
    /// `<path>: <problem>`, or the problem alone for the root.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.path.is_empty() {
            write!(f, "{}: ", self.path)?;
        }
        write!(f, "{}", self.problem)
    }
}

/// What a walk found: listed entries in byte order of their paths per
/// directory, and findings.
#[derive(Debug, Default)]
pub(crate) struct Tree {
    /// The entries listed.
    pub items: Vec<Item>,
    /// The problems found.
    pub findings: Vec<Finding>,
}

/// Owner and mode of a directory or file the agent trusts: owned by root
/// or `euid`, not writable by group or others.
pub(crate) fn check_access(owner: u32, mode: u32, euid: u32) -> Result<(), Problem> {
    if owner != 0 && owner != euid {
        return Err(Problem::Owner(owner));
    }
    if mode & 0o022 != 0 {
        return Err(Problem::Writable(mode & 0o7777));
    }
    Ok(())
}

/// Walks the directory `root` under `bounds`, asking `want` what to do
/// with each entry (module docs).
pub(crate) fn walk(root: &Path, bounds: Bounds, want: &dyn Fn(&str) -> Want) -> Tree {
    run(root, bounds, want, None)
}

/// [`walk`], handing each file it reads to `each` before it reads the
/// next one instead of keeping it in [`Tree::items`], so at most one
/// file's bytes are held. Bounds, order and findings are those of
/// [`walk`]: the byte bound still counts every byte read.
pub(crate) fn walk_each(
    root: &Path,
    bounds: Bounds,
    want: &dyn Fn(&str) -> Want,
    each: &mut dyn FnMut(Item),
) -> Tree {
    run(root, bounds, want, Some(each))
}

fn run<'a>(
    root: &Path,
    bounds: Bounds,
    want: &'a dyn Fn(&str) -> Want,
    each: Option<&'a mut dyn FnMut(Item)>,
) -> Tree {
    let mut walk = Walk {
        bounds,
        want,
        each,
        euid: rustix::process::geteuid().as_raw(),
        tree: Tree::default(),
        entries: 0,
        bytes: 0,
        full: false,
        stopped: false,
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::open(root, flags, Mode::empty()) {
        Ok(fd) => walk.directory(fd, "", 1),
        Err(e) => {
            let problem = match e {
                rustix::io::Errno::NOENT => Problem::Missing,
                e => match open_problem(e, || rustix::fs::lstat(root)) {
                    Problem::Io(_) if e == rustix::io::Errno::NOTDIR => Problem::NotADirectory,
                    problem => problem,
                },
            };
            walk.finding("", problem);
        }
    }
    walk.tree
}

struct Walk<'a> {
    bounds: Bounds,
    want: &'a dyn Fn(&str) -> Want,
    /// Where read files go instead of the tree ([`walk_each`]).
    each: Option<&'a mut dyn FnMut(Item)>,
    euid: u32,
    tree: Tree,
    entries: usize,
    bytes: u64,
    /// The entry bound was hit: no directory is listed any more.
    full: bool,
    /// The byte bound was hit: nothing is read any more.
    stopped: bool,
}

impl Walk<'_> {
    fn finding(&mut self, path: &str, problem: Problem) {
        self.tree.findings.push(Finding {
            path: path.to_owned(),
            problem,
        });
    }

    /// A finding for an irregular entry, listed too if the bounds say so.
    fn irregular(&mut self, path: &str, problem: Problem) {
        if self.bounds.list_irregular {
            self.tree.items.push(Item {
                path: path.to_owned(),
                bytes: None,
            });
        }
        self.finding(path, problem);
    }

    /// Checks the open directory `fd` at `prefix` (empty for the root, else
    /// ending in `/`) and walks its entries at `level`.
    fn directory(&mut self, fd: OwnedFd, prefix: &str, level: usize) {
        let path = prefix.trim_end_matches('/');
        if self.full {
            return;
        }
        if let Err(problem) = self.access(fd.as_fd()) {
            self.finding(path, problem);
            return;
        }
        let mut dir = match Dir::new(fd) {
            Ok(dir) => dir,
            Err(e) => return self.finding(path, Problem::Io(e.into())),
        };
        let mut names: Vec<CString> = Vec::new();
        for entry in dir.by_ref() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    self.finding(path, Problem::Io(e.into()));
                    return;
                }
            };
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            if self.entries == self.bounds.entries {
                self.finding("", Problem::Entries(self.bounds.entries));
                self.full = true;
                break;
            }
            self.entries += 1;
            names.push(name.to_owned());
        }
        names.sort();
        let Ok(parent) = dir.fd() else {
            return;
        };
        for name in names {
            if self.stopped {
                return;
            }
            self.entry(parent, prefix, &name, level);
        }
    }

    /// One entry `name` of the open directory `parent`.
    fn entry(&mut self, parent: BorrowedFd<'_>, prefix: &str, name: &CString, level: usize) {
        let Ok(text) = name.to_str() else {
            let path = format!("{prefix}{}", name.to_string_lossy());
            return self.irregular(&path, Problem::NotUtf8);
        };
        let path = format!("{prefix}{text}");
        let want = (self.want)(&path);
        if want == Want::Hidden {
            return;
        }
        let stat = match rustix::fs::statat(parent, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(e) => return self.finding(&path, Problem::Io(e.into())),
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => match want {
                Want::Read(cap) => self.file(parent, &path, name, cap),
                Want::List => self.tree.items.push(Item {
                    path,
                    bytes: Some(Vec::new()),
                }),
                Want::Skip | Want::Hidden => {}
            },
            FileType::Directory if level < self.bounds.depth => match open_dir(parent, name) {
                Ok(fd) => self.directory(fd, &format!("{path}/"), level + 1),
                Err(problem) => self.finding(&path, problem),
            },
            FileType::Directory => self.irregular(&path, Problem::Directory),
            FileType::Symlink => self.irregular(&path, Problem::Symlink),
            _ => self.irregular(&path, Problem::NotRegular),
        }
    }

    /// Reads the regular file `name` of `parent` (at `path`), at most `cap`
    /// plus one bytes and no more than the walk's byte bound allows.
    fn file(&mut self, parent: BorrowedFd<'_>, path: &str, name: &CString, cap: u64) {
        let fd = match open_file(parent, name) {
            Ok(fd) => fd,
            Err(Problem::NotRegular) => return self.irregular(path, Problem::NotRegular),
            Err(problem) => return self.finding(path, problem),
        };
        if let Err(problem) = self.access(fd.as_fd()) {
            return self.finding(path, problem);
        }
        let left = self.bounds.total_bytes - self.bytes;
        let limit = cap.min(left).saturating_add(1);
        let mut bytes = Vec::new();
        if let Err(e) = File::from(fd).take(limit).read_to_end(&mut bytes) {
            return self.finding(path, Problem::Io(e));
        }
        let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if read > left {
            self.finding("", Problem::Bytes(self.bounds.total_bytes));
            self.stopped = true;
            return;
        }
        self.bytes += read;
        let item = Item {
            path: path.to_owned(),
            bytes: Some(bytes),
        };
        match &mut self.each {
            Some(each) => each(item),
            None => self.tree.items.push(item),
        }
    }

    /// Owner and mode of an open descriptor ([`check_access`]).
    fn access(&self, fd: BorrowedFd<'_>) -> Result<(), Problem> {
        let stat = rustix::fs::fstat(fd).map_err(|e| Problem::Io(e.into()))?;
        check_access(stat.st_uid, stat.st_mode, self.euid)
    }
}

/// Opens the directory `name` of `parent` without following a symlink.
pub(crate) fn open_dir(parent: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Problem> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(parent, name, flags, Mode::empty()).map_err(|e| {
        open_problem(e, || {
            rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        })
    })
}

/// Opens `name` of `parent` for reading without following a symlink,
/// blocking on a FIFO or acquiring a terminal; anything but a regular
/// file on the descriptor is [`Problem::NotRegular`].
pub(crate) fn open_file(parent: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Problem> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = rustix::fs::openat(parent, name, flags, Mode::empty()).map_err(|e| {
        open_problem(e, || {
            rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        })
    })?;
    let stat = rustix::fs::fstat(&fd).map_err(|e| Problem::Io(e.into()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Problem::NotRegular);
    }
    Ok(fd)
}

/// The problem of a failed open with `O_NOFOLLOW`. A symlink gives
/// `ELOOP`, or `ENOTDIR` with `O_DIRECTORY`; `stat` tells the entry's
/// type without following it for the second case.
fn open_problem(e: rustix::io::Errno, stat: impl FnOnce() -> rustix::io::Result<Stat>) -> Problem {
    let symlink = || stat().is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::Symlink);
    match e {
        rustix::io::Errno::LOOP => Problem::Symlink,
        rustix::io::Errno::NOTDIR if symlink() => Problem::Symlink,
        e => Problem::Io(e.into()),
    }
}
