//! File identity, safe opening and bounded SHA-256 hashing by descriptor
//! (DETECTION.md, content scanning; THREAT-MODEL.md, path races).

use std::ffi::CStr;
use std::fmt;
use std::fs::{File, FileType};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::Instant;

use rustix::fs::{Mode, OFlags};
use sha2::Digest;
use syte_common::{FileId, Sha256};

use crate::ioc::limits::{EXEC_HASH_BUDGET, EXEC_HASH_MAX_BYTES, HASH_CHUNK_BYTES};

/// The kind of a file system object, from `st_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A named pipe.
    Fifo,
    /// A unix socket.
    Socket,
    /// A character device.
    CharDevice,
    /// A block device.
    BlockDevice,
    /// Anything else.
    Other,
}

impl FileKind {
    fn of(file_type: FileType) -> Self {
        if file_type.is_file() {
            Self::Regular
        } else if file_type.is_dir() {
            Self::Directory
        } else if file_type.is_symlink() {
            Self::Symlink
        } else if file_type.is_fifo() {
            Self::Fifo
        } else if file_type.is_socket() {
            Self::Socket
        } else if file_type.is_char_device() {
            Self::CharDevice
        } else if file_type.is_block_device() {
            Self::BlockDevice
        } else {
            Self::Other
        }
    }
}

/// A file's identity for caching: device, inode, size, mtime and ctime
/// (OVERVIEW.md, verdict cache), always read from an open descriptor with
/// `fstat`, never from a path. Times are nanoseconds since the Unix epoch
/// (negative before it), kept exactly.
///
/// The device is `st_dev` as `fstat` reports it; compare identities only
/// with identities from this type, not with ids a sensor encoded
/// differently (`FileId` docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl FileIdentity {
    /// The identity of an open regular file, from `fstat` on its
    /// descriptor. Any other kind of file is [`OpenError::NotRegular`].
    pub fn of(file: &File) -> Result<Self, OpenError> {
        let (kind, identity) = stat(file).map_err(OpenError::Io)?;
        match kind {
            FileKind::Regular => Ok(identity),
            kind => Err(OpenError::NotRegular(kind)),
        }
    }

    #[cfg(test)]
    pub(crate) const fn new(dev: u64, ino: u64, size: u64, mtime_ns: i128, ctime_ns: i128) -> Self {
        Self {
            dev,
            ino,
            size,
            mtime_ns,
            ctime_ns,
        }
    }

    /// The device number (`st_dev`).
    pub const fn dev(&self) -> u64 {
        self.dev
    }

    /// The inode number.
    pub const fn ino(&self) -> u64 {
        self.ino
    }

    /// The size in bytes.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The last content modification, in nanoseconds since the epoch.
    pub const fn mtime_ns(&self) -> i128 {
        self.mtime_ns
    }

    /// The last status change, in nanoseconds since the epoch.
    pub const fn ctime_ns(&self) -> i128 {
        self.ctime_ns
    }

    /// The file's [`FileId`] (device and inode).
    pub const fn file_id(&self) -> FileId {
        FileId::from_dev_inode(self.dev, self.ino)
    }
}

/// `fstat` on the descriptor: the kind and the identity fields.
fn stat(file: &File) -> io::Result<(FileKind, FileIdentity)> {
    let meta = file.metadata()?;
    let ns = |sec: i64, nsec: i64| i128::from(sec) * 1_000_000_000 + i128::from(nsec);
    Ok((
        FileKind::of(meta.file_type()),
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: ns(meta.mtime(), meta.mtime_nsec()),
            ctime_ns: ns(meta.ctime(), meta.ctime_nsec()),
        },
    ))
}

/// File system magic numbers (`statfs` `f_type`, linux/magic.h) of local
/// file systems: the running kernel sets their mtime and ctime on every
/// change. Network and FUSE file systems report times from a server that
/// may be hostile (an unprivileged user can mount FUSE), so content can
/// change under an unchanged identity; their files are never cached.
const LOCAL_TIMESTAMP_FS: &[u64] = &[
    0xEF53,      // ext2, ext3, ext4
    0x5846_5342, // xfs
    0x9123_683E, // btrfs
    0x0102_1994, // tmpfs
    0x8584_58F6, // ramfs
    0xF2F5_2010, // f2fs
    0xCA45_1A4E, // bcachefs
    0x2FC1_2FC1, // zfs
    0x7366_746E, // ntfs3
    0x4D44,      // vfat
    0x2011_BAB0, // exfat
    0x794C_7630, // overlayfs
    0x7371_7368, // squashfs
    0xE0F5_E1E2, // erofs
    0x9660,      // iso9660
];

/// Whether `file` lives on a file system whose timestamps this kernel
/// sets ([`LOCAL_TIMESTAMP_FS`]); only those files are cached.
pub(crate) fn has_local_timestamps(file: &File) -> bool {
    rustix::fs::fstatfs(file).is_ok_and(|st| {
        // `f_type` is signed on some architectures; the magic is 32 bits.
        let magic = (st.f_type as u64) & 0xFFFF_FFFF;
        LOCAL_TIMESTAMP_FS.contains(&magic)
    })
}

/// Why a file was not opened for scanning.
#[derive(Debug)]
pub enum OpenError {
    /// The object is not a regular file (a symlink as the last path
    /// component is [`FileKind::Symlink`]).
    NotRegular(FileKind),
    /// The open or `fstat` failed.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegular(kind) => write!(f, "not a regular file ({kind:?})"),
            Self::Io(err) => write!(f, "cannot open: {err}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::NotRegular(_) => None,
        }
    }
}

/// A regular file opened for scanning, with the identity read from the
/// same descriptor at open time.
#[derive(Debug)]
pub struct OpenedFile {
    file: File,
    identity: FileIdentity,
}

impl OpenedFile {
    /// The open file. Read it by descriptor (`pread`), never reopen the
    /// path.
    pub const fn file(&self) -> &File {
        &self.file
    }

    /// The identity at open time.
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }

    /// The open file, for a caller that keeps it.
    pub fn into_file(self) -> File {
        self.file
    }
}

/// Opens `path` for scanning without following a final symlink, without
/// blocking, and without ever opening anything but a regular file.
///
/// The path is first opened with `O_PATH | O_NOFOLLOW | O_CLOEXEC`, which
/// opens no device, FIFO or socket (opening some devices has effects:
/// `/dev/watchdog` arms the watchdog, a tape device rewinds) and gives a
/// final symlink as itself. `fstat` on that descriptor must say regular
/// file; the file is then reopened through `/proc/self/fd/<n>` with
/// `O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`, which names the same
/// inode whatever happens to the path meanwhile. The identity comes from
/// `fstat` on the final descriptor. Needs `/proc` (the agent needs it
/// anyway). Symlinks in directory components are followed, as for any
/// path the kernel reports.
///
/// A caller that already holds a descriptor (fanotify) skips this and
/// uses [`FileIdentity::of`], which checks for a regular file.
pub fn open_regular(path: &Path) -> Result<OpenedFile, OpenError> {
    open_probed(rustix::fs::CWD, path)
}

/// [`open_regular`] for the entry `name` of the open directory `dir`
/// (`openat`): a directory walk that never resolves a path again, so no
/// component below `dir` is followed.
pub fn open_regular_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<OpenedFile, OpenError> {
    open_probed(dir, name)
}

fn open_probed(dir: impl AsFd, path: impl rustix::path::Arg) -> Result<OpenedFile, OpenError> {
    let io_err = |err: rustix::io::Errno| OpenError::Io(err.into());
    let probe = File::from(
        rustix::fs::openat(
            dir,
            path,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io_err)?,
    );
    let (kind, first) = stat(&probe).map_err(OpenError::Io)?;
    if kind != FileKind::Regular {
        return Err(OpenError::NotRegular(kind));
    }
    let file = File::from(
        rustix::fs::open(
            format!("/proc/self/fd/{}", probe.as_raw_fd()),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map_err(io_err)?,
    );
    let identity = FileIdentity::of(&file)?;
    if (identity.dev, identity.ino) != (first.dev, first.ino) {
        return Err(OpenError::Io(io::Error::other(
            "the reopened descriptor names another file",
        )));
    }
    Ok(OpenedFile { file, identity })
}

/// The limits of one hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashLimits {
    /// Files larger than this are not read ([`NotChecked::TooLarge`]).
    pub max_bytes: u64,
    /// When to stop reading ([`NotChecked::BudgetExceeded`]), checked
    /// before every read of at most one chunk. Count it from when the
    /// request arrived (for an exec, the permission event), not from when
    /// hashing starts. `None`: no time limit.
    pub deadline: Option<Instant>,
}

impl HashLimits {
    /// The exec-path defaults of ADR-0013 (64 MiB, 100 ms) for a request
    /// that arrived at `start`.
    pub fn exec(start: Instant) -> Self {
        Self {
            max_bytes: EXEC_HASH_MAX_BYTES,
            // An unrepresentable deadline is one already passed.
            deadline: Some(start.checked_add(EXEC_HASH_BUDGET).unwrap_or(start)),
        }
    }
}

/// Why a file has no verdict. None of these is cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotChecked {
    /// The file is larger than the size cap; nothing was read.
    TooLarge {
        /// The file's size.
        size: u64,
        /// The cap.
        max: u64,
    },
    /// The deadline passed before the whole file was read.
    BudgetExceeded {
        /// Bytes hashed by then.
        hashed: u64,
        /// The file's size.
        size: u64,
    },
    /// The file's size, mtime or ctime changed while it was read, or it
    /// ended early or grew: the digest would match no state of the file.
    Changed,
    /// The descriptor is not a regular file.
    NotRegular(FileKind),
    /// A read or `fstat` failed.
    Io(io::ErrorKind),
}

impl fmt::Display for NotChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { size, max } => write!(f, "too large ({size} bytes, cap {max})"),
            Self::BudgetExceeded { hashed, size } => {
                write!(f, "time budget exceeded after {hashed} of {size} bytes")
            }
            Self::Changed => f.write_str("file changed while it was read"),
            Self::NotRegular(kind) => write!(f, "not a regular file ({kind:?})"),
            Self::Io(kind) => write!(f, "I/O error: {kind}"),
        }
    }
}

/// A completed hash of an unchanged file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hashed {
    /// The digest of the file's content.
    pub digest: Sha256,
    /// The identity before and after the read (they are equal).
    pub identity: FileIdentity,
}

/// Hashes files by descriptor in fixed-size chunks with a reusable
/// buffer. One per worker thread.
#[derive(Debug)]
pub struct FileHasher {
    buf: Box<[u8]>,
}

impl Default for FileHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl FileHasher {
    /// A hasher reading [`HASH_CHUNK_BYTES`] at a time.
    pub fn new() -> Self {
        Self::with_chunk(HASH_CHUNK_BYTES)
    }

    /// A hasher reading `chunk` bytes at a time (at least 1).
    pub fn with_chunk(chunk: usize) -> Self {
        Self {
            buf: vec![0; chunk.max(1)].into_boxed_slice(),
        }
    }

    /// The SHA-256 of `file`'s content within `limits`.
    ///
    /// Reads with `pread` from offset 0 (the descriptor's position does
    /// not matter and is not moved), checks the deadline before every
    /// chunk, then checks that the file did not grow and that `fstat`
    /// gives the same identity as before the read. Only then is the
    /// digest returned; anything else is a [`NotChecked`] outcome.
    ///
    /// A single read that blocks in the kernel (a slow network or FUSE
    /// file system) can overrun the deadline: run this on a worker, never
    /// on the thread that must answer a permission event in time.
    pub fn hash(&mut self, file: &File, limits: &HashLimits) -> Result<Hashed, NotChecked> {
        self.hash_with(file, limits, |_| {})
    }

    /// [`hash`](Self::hash) with a hook called after each chunk with the
    /// bytes hashed so far (tests change the file there).
    pub(crate) fn hash_with(
        &mut self,
        file: &File,
        limits: &HashLimits,
        after_chunk: impl FnMut(u64),
    ) -> Result<Hashed, NotChecked> {
        self.hash_into(file, limits, |_| {}, after_chunk)
    }

    /// [`hash_with`](Self::hash_with) that also passes every hashed chunk
    /// to `sink`, in order: a caller that keeps them holds exactly the
    /// bytes of the digest (the YARA scanner, YARA.md section 6).
    pub(crate) fn hash_into(
        &mut self,
        file: &File,
        limits: &HashLimits,
        mut sink: impl FnMut(&[u8]),
        mut after_chunk: impl FnMut(u64),
    ) -> Result<Hashed, NotChecked> {
        let (kind, start) = stat(file).map_err(|e| NotChecked::Io(e.kind()))?;
        if kind != FileKind::Regular {
            return Err(NotChecked::NotRegular(kind));
        }
        let size = start.size;
        if size > limits.max_bytes {
            return Err(NotChecked::TooLarge {
                size,
                max: limits.max_bytes,
            });
        }
        let mut hasher = sha2::Sha256::new();
        let mut offset = 0u64;
        while offset < size {
            if limits.deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(NotChecked::BudgetExceeded {
                    hashed: offset,
                    size,
                });
            }
            let want = usize::try_from(size - offset)
                .unwrap_or(usize::MAX)
                .min(self.buf.len());
            let buf = self.buf.get_mut(..want).unwrap_or_default();
            match file.read_at(buf, offset) {
                Ok(0) => return Err(NotChecked::Changed),
                Ok(n) => {
                    let chunk = buf.get(..n).unwrap_or_default();
                    hasher.update(chunk);
                    sink(chunk);
                    offset += n as u64;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(NotChecked::Io(err.kind())),
            }
            after_chunk(offset);
        }
        let mut probe = [0u8; 1];
        loop {
            match file.read_at(&mut probe, size) {
                Ok(0) => break,
                Ok(_) => return Err(NotChecked::Changed),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(NotChecked::Io(err.kind())),
            }
        }
        let (_, end) = stat(file).map_err(|e| NotChecked::Io(e.kind()))?;
        if end != start {
            return Err(NotChecked::Changed);
        }
        Ok(Hashed {
            digest: Sha256::from_bytes(hasher.finalize().into()),
            identity: start,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;

    /// A temp file removed on drop.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str, content: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("syte-hash-unit-{}-{name}", std::process::id()));
            std::fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    const UNBOUNDED: HashLimits = HashLimits {
        max_bytes: u64::MAX,
        deadline: None,
    };

    #[test]
    fn hashers_read_256_kib_chunks_by_default() {
        assert_eq!(FileHasher::new().buf.len(), 256 * 1024);
        assert_eq!(FileHasher::default().buf.len(), 256 * 1024);
        assert_eq!(FileHasher::with_chunk(0).buf.len(), 1);
        assert_eq!(FileHasher::with_chunk(7).buf.len(), 7);
    }

    #[test]
    fn only_local_file_systems_have_trusted_timestamps() {
        let temp = Temp::new("local", b"x");
        assert!(has_local_timestamps(&File::open(&temp.0).unwrap()));
        assert!(!has_local_timestamps(
            &File::open("/proc/self/status").unwrap()
        ));
    }

    #[test]
    fn a_rewrite_between_chunks_is_a_change() {
        let temp = Temp::new("rewrite", &[b'a'; 4096 * 4]);
        let file = File::open(&temp.0).unwrap();
        let mut writer = OpenOptions::new().write(true).open(&temp.0).unwrap();
        let mut hasher = FileHasher::with_chunk(4096);
        let outcome = hasher.hash_with(&file, &UNBOUNDED, |done| {
            if done == 4096 {
                // Same size, new content: only the times tell.
                std::thread::sleep(Duration::from_millis(20));
                writer.write_all(&[b'b'; 4096 * 4]).unwrap();
            }
        });
        assert_eq!(outcome, Err(NotChecked::Changed));
    }

    #[test]
    fn growing_or_shrinking_during_the_read_is_a_change() {
        let temp = Temp::new("grow", &[b'a'; 8192]);
        let file = File::open(&temp.0).unwrap();
        let mut hasher = FileHasher::with_chunk(4096);
        let mut appender = OpenOptions::new().append(true).open(&temp.0).unwrap();
        let grown = hasher.hash_with(&file, &UNBOUNDED, |done| {
            if done == 4096 {
                appender.write_all(b"more").unwrap();
            }
        });
        assert_eq!(grown, Err(NotChecked::Changed));

        let temp = Temp::new("shrink", &[b'a'; 8192]);
        let file = File::open(&temp.0).unwrap();
        let writer = OpenOptions::new().write(true).open(&temp.0).unwrap();
        let shrunk = hasher.hash_with(&file, &UNBOUNDED, |done| {
            if done == 4096 {
                writer.set_len(10).unwrap();
            }
        });
        assert_eq!(shrunk, Err(NotChecked::Changed));
    }

    #[test]
    fn the_budget_stops_between_chunks() {
        let temp = Temp::new("budget", &[0u8; 4096 * 8]);
        let file = File::open(&temp.0).unwrap();
        let mut hasher = FileHasher::with_chunk(4096);
        let limits = HashLimits {
            max_bytes: u64::MAX,
            deadline: Some(Instant::now() + Duration::from_millis(10)),
        };
        let outcome = hasher.hash_with(&file, &limits, |done| {
            if done == 4096 {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        assert_eq!(
            outcome,
            Err(NotChecked::BudgetExceeded {
                hashed: 4096,
                size: 4096 * 8
            })
        );
    }
}
