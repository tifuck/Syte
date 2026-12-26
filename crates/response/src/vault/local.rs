//! Descriptor-relative operations on a single trusted, local mount.

use std::fs::{File, Metadata, Permissions};
use std::io::{BufReader, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Instant;

use rustix::fs::{
    AtFlags, Dir, Mode, OFlags, RenameFlags, ResolveFlags, StatxFlags, flistxattr, fstatfs, open,
    openat2, renameat_with, statx,
};
use sha2::Digest;
use syte_common::{FileId, PathText, Sha256};
use syte_sensor_linux::procfs::{limits::STATUS_MAX_BYTES, parse::parse_status};

use super::{Check, failed, refused};

const MAX_BYTES: u64 = 64 << 20;
const MAX_ENTRIES: usize = 4096;
// Linux UAPI stat.h, STATX_ATTR_VERITY. This is not the reversible
// STATX_ATTR_IMMUTABLE flag, which would also preclude rename.
const VERITY: u64 = 0x0010_0000;

pub(super) fn before(deadline: Instant) -> Check<()> {
    if Instant::now() >= deadline {
        return Err(refused("file_deadline"));
    }
    Ok(())
}

pub(super) fn authority(operator_pid: u32) -> Check<()> {
    // CAP_DAC_OVERRIDE to reopen a sealed entry; CAP_SYS_ADMIN so listxattr
    // cannot silently omit trusted.*. Never grant either capability here.
    const NEEDED: u64 = (1 << 1) | (1 << 21);
    let status = File::open("/proc/thread-self/status").map_err(|_| refused("file_authority"))?;
    let status = parse_status(BufReader::new(status.take(STATUS_MAX_BYTES as u64)))
        .map_err(|_| refused("file_authority"))?;
    if operator_pid == 0
        || !status
            .creds
            .is_some_and(|c| c.euid.is_superuser() && c.fsuid.is_superuser())
        || !status.caps.is_some_and(|c| c.effective & NEEDED == NEEDED)
    {
        return Err(refused("file_authority"));
    }
    Ok(())
}

/// Only immediate children. In particular, no user-controlled directories,
/// systemd-private trees, service state, aliases or normalized spellings.
pub(super) fn staging(path: &PathText) -> Check<(&str, &str)> {
    let Some((parent, name)) = path.as_str().and_then(|s| s.rsplit_once('/')) else {
        return Err(refused("file_path"));
    };
    if path.is_truncated()
        || !matches!(parent, "/tmp" | "/var/tmp")
        || name.len() > 255
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || name
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("syte"))
        || name
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("systemd-"))
    {
        return Err(refused("file_path"));
    }
    Ok((parent, name))
}

pub(super) fn child(dir: &File, name: &str, flags: OFlags) -> rustix::io::Result<File> {
    openat2(
        dir,
        name,
        flags | OFlags::CLOEXEC,
        if flags.contains(OFlags::CREATE) {
            Mode::from_raw_mode(0o600)
        } else {
            Mode::empty()
        },
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
}

fn stat(file: &File) -> Check<Metadata> {
    file.metadata().map_err(|_| refused("file_metadata"))
}

pub(super) fn identity(file: &File) -> Check<FileId> {
    let meta = stat(file)?;
    Ok(FileId::from_dev_inode(meta.dev(), meta.ino()))
}

fn plain(file: &File) -> Check<()> {
    // Even a one-character attribute name needs at least two bytes with
    // its terminator. ERANGE, unsupported, ACLs and labels all fail closed.
    if flistxattr(file, &mut [0_u8; 1][..]) != Ok(0) {
        return Err(refused("file_xattrs"));
    }
    Ok(())
}

pub(super) fn private(dir: &File) -> Check<()> {
    let meta = stat(dir)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("vault_directory"));
    }
    plain(dir)
}

fn trusted(uid: u32, mode: u32, staging_leaf: bool) -> bool {
    // A sticky root-owned tmp directory protects a *root-owned* entry.
    // Never rely on sticky semantics for an unprivileged owner's files.
    uid == 0 && (mode & 0o022 == 0 || (staging_leaf && mode & 0o7777 == 0o1777))
}

pub(super) fn directory(path: &Path, stage: bool, deadline: Instant) -> Check<File> {
    let relative = path
        .to_str()
        .and_then(|s| s.strip_prefix('/'))
        .filter(|s| s.len() < 4096)
        .ok_or_else(|| refused("file_ancestry"))?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY;
    let mut dir = File::from(
        open("/", flags | OFlags::CLOEXEC, Mode::empty()).map_err(|_| refused("file_ancestry"))?,
    );
    let root = stat(&dir)?;
    let fs = fstatfs(&dir).map_err(|_| refused("file_device"))?;
    // ext*, XFS, btrfs. No remote, userspace, volatile or copy-up mounts.
    let magic = (fs.f_type as u64) & 0xffff_ffff;
    if !matches!(magic, 0xef53 | 0x5846_5342 | 0x9123_683e)
        || !trusted(root.uid(), root.mode(), false)
    {
        return Err(refused("file_device"));
    }
    let mut parts = relative.split('/').enumerate().peekable();
    while let Some((i, part)) = parts.next() {
        if i >= 32 || matches!(part, "" | "." | "..") {
            return Err(refused("file_ancestry"));
        }
        if stage {
            Slot::new(&dir, part).exact_spelling(deadline)?;
        }
        dir = child(&dir, part, flags).map_err(|_| refused("file_ancestry"))?;
        let meta = stat(&dir)?;
        if !trusted(meta.uid(), meta.mode(), stage && parts.peek().is_none()) {
            return Err(refused("file_ancestry"));
        }
    }
    if !stage {
        private(&dir)?;
    }
    Ok(dir)
}

pub(super) fn safe_mode(mode: u32) -> bool {
    mode & 0o400 != 0 && mode & !0o755 == 0
}

pub(super) fn chmod(file: &File, mode: u32) -> Check<()> {
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(|_| failed("Cannot change vault entry permissions"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    id: FileId,
    pub(super) mode: u32,
    pub(super) owner: (u32, u32),
    pub(super) size: u64,
    pub(super) atime: (i64, i64),
    pub(super) mtime: (i64, i64),
    ctime: (i64, i64),
}

fn supported(regular: bool, links: u64, uid: u32, gid: u32, size: u64) -> bool {
    regular && links == 1 && uid == 0 && gid == 0 && size <= MAX_BYTES
}

impl Stamp {
    // Readers may race both samples after publication. Only access time is
    // irrelevant here. The two samples must still agree on the new ctime.
    fn matches_published(self, mut observed: Self) -> bool {
        observed.atime = self.atime;
        observed == self
    }

    fn read(file: &File) -> Check<Self> {
        let meta = stat(file)?;
        if !supported(
            meta.is_file(),
            meta.nlink(),
            meta.uid(),
            meta.gid(),
            meta.size(),
        ) {
            return Err(refused("file_metadata"));
        }
        Ok(Self {
            id: FileId::from_dev_inode(meta.dev(), meta.ino()),
            mode: meta.mode() & 0o7777,
            owner: (meta.uid(), meta.gid()),
            size: meta.size(),
            atime: (meta.atime(), meta.atime_nsec()),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

fn require_verity(mask: u64, attributes: u64) -> Check<()> {
    if mask & attributes & VERITY == 0 {
        return Err(refused("file_verity_required"));
    }
    Ok(())
}

/// Metadata comparisons cannot detect writes through an existing shared
/// mapping. Require *pre-existing* fs-verity on this inode before hashing.
/// Linux excludes writable opens/mappings at enable time and never permits
/// disabling it. No lease, signal handling or irreversible enable operation.
fn immutable_contents(file: &File) -> Check<()> {
    let info = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)
        .map_err(|_| refused("file_verity_required"))?;
    require_verity(info.stx_attributes_mask.bits(), info.stx_attributes.bits())
}

fn spelled_as(name: &str, entry: &[u8]) -> bool {
    name.as_bytes() == entry
}

#[derive(Clone, Copy)]
pub(super) struct Slot<'a> {
    dir: &'a File,
    name: &'a str,
}

impl<'a> Slot<'a> {
    pub(super) fn new(dir: &'a File, name: &'a str) -> Self {
        Self { dir, name }
    }

    // A successful lookup (even with NO_SYMLINKS) need not use the spelling
    // stored on disk in a casefold directory. Check the actual dirent under
    // the pinned parent, never a lossy path or a cached dentry alias.
    pub(super) fn exact_spelling(self, deadline: Instant) -> Check<()> {
        before(deadline)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOATIME;
        let fd = child(self.dir, ".", flags).map_err(|_| refused("file_spelling"))?;
        let entries = Dir::new(OwnedFd::from(fd)).map_err(|_| refused("file_spelling"))?;
        for entry in entries.take(MAX_ENTRIES) {
            before(deadline)?;
            let entry = entry.map_err(|_| refused("file_spelling"))?;
            if spelled_as(self.name, entry.file_name().to_bytes()) {
                return Ok(());
            }
        }
        Err(refused("file_spelling"))
    }

    pub(super) fn vacant(self) -> Check<()> {
        match child(self.dir, self.name, OFlags::PATH) {
            Err(rustix::io::Errno::NOENT) => Ok(()),
            _ => Err(refused("file_destination")),
        }
    }

    fn pin(self) -> Check<File> {
        child(self.dir, self.name, OFlags::PATH).map_err(|_| refused("file_identity"))
    }

    fn readable(self) -> Check<(File, Stamp)> {
        // Check type before opening for I/O. Reopen the pinned inode, never
        // the possibly changed public pathname, and suppress atime updates.
        let pin = self.pin()?;
        let stamp = Stamp::read(&pin)?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOATIME;
        let link = format!("/proc/self/fd/{}", pin.as_raw_fd());
        let file = File::from(open(link, flags, Mode::empty()).map_err(|_| refused("file_open"))?);
        if Stamp::read(&file)? != stamp {
            return Err(refused("file_changed"));
        }
        plain(&file)?;
        Ok((file, stamp))
    }

    pub(super) fn metadata_file(self) -> Check<File> {
        let (file, stamp) = self.readable()?;
        if stamp.mode != 0o600 {
            return Err(refused("vault_metadata"));
        }
        Ok(file)
    }

    pub(super) fn new_metadata_file(self) -> Check<File> {
        let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY;
        let file = child(self.dir, self.name, flags)
            .map_err(|_| failed("Cannot reserve vault metadata"))?;
        if Stamp::read(&file)?.mode != 0o600 {
            return Err(failed("Unsafe vault metadata permissions"));
        }
        plain(&file)?;
        Ok(file)
    }

    pub(super) fn verified(
        self,
        id: FileId,
        sha256: Sha256,
        sealed: bool,
        deadline: Instant,
    ) -> Check<(File, Stamp)> {
        let (mut file, stamp) = self.readable()?;
        if id != stamp.id || (sealed && stamp.mode != 0) || (!sealed && !safe_mode(stamp.mode)) {
            return Err(refused("file_identity"));
        }
        immutable_contents(&file)?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = [0_u8; 16384];
        let mut total = 0_u64;
        loop {
            before(deadline)?;
            let n = file.read(&mut buf).map_err(|_| refused("file_read"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > stamp.size {
                return Err(refused("file_changed"));
            }
            hasher.update(&buf[..n]);
        }
        if total != stamp.size || Sha256::from_bytes(hasher.finalize().into()) != sha256 {
            return Err(refused("file_digest"));
        }
        self.unchanged(&file, stamp)?;
        before(deadline)?;
        Ok((file, stamp))
    }

    pub(super) fn unchanged(self, file: &File, expected: Stamp) -> Check<()> {
        plain(file)?;
        if Stamp::read(file)? != expected || Stamp::read(&self.pin()?)? != expected {
            return Err(refused("file_changed"));
        }
        Ok(())
    }

    /// After rename/chmod only ctime may have advanced.
    pub(super) fn check(self, file: &File, mut expected: Stamp) -> Check<()> {
        let meta = stat(file)?;
        expected.ctime = (meta.ctime(), meta.ctime_nsec());
        self.unchanged(file, expected)
    }

    pub(super) fn published(self, file: &File, mut expected: Stamp) -> Check<()> {
        plain(file)?;
        let observed = Stamp::read(file)?;
        expected.ctime = observed.ctime;
        if !expected.matches_published(observed)
            || !expected.matches_published(Stamp::read(&self.pin()?)?)
        {
            return Err(refused("file_changed"));
        }
        Ok(())
    }

    pub(super) fn move_to(self, dest: Self) -> Check<()> {
        renameat_with(
            self.dir,
            self.name,
            dest.dir,
            dest.name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| failed("Cannot move file without replacement"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_exclusion_requires_supported_and_active_verity() {
        assert_eq!(require_verity(VERITY, VERITY), Ok(()));
        for (mask, attributes) in [(0, 0), (0, VERITY), (VERITY, 0), (u64::MAX, 0x10)] {
            assert_eq!(
                require_verity(mask, attributes),
                Err(refused("file_verity_required"))
            );
        }
    }

    #[test]
    fn a_casefold_alias_does_not_prove_the_recorded_spelling() {
        assert!(spelled_as("Sample.bin", b"Sample.bin"));
        assert!(!spelled_as("Sample.bin", b"sample.bin"));
        assert!(!spelled_as("tmp", b"TMP"));
        assert!(!spelled_as("a", b"a\xff"));
    }

    #[test]
    fn only_published_samples_can_differ_in_access_time() {
        let stamp = Stamp {
            id: FileId::new(1, 2),
            mode: 0o640,
            owner: (0, 0),
            size: 5,
            atime: (1, 0),
            mtime: (2, 0),
            ctime: (3, 0),
        };
        let mut observed = stamp;
        observed.atime = (4, 0);
        assert_ne!(stamp, observed);
        assert!(stamp.matches_published(observed));
        for changed in [
            Stamp {
                id: FileId::new(1, 3),
                ..observed
            },
            Stamp {
                mode: 0o644,
                ..observed
            },
            Stamp {
                mtime: (5, 0),
                ..observed
            },
            Stamp {
                ctime: (5, 0),
                ..observed
            },
            Stamp {
                size: 7,
                ..observed
            },
            Stamp {
                owner: (0, 1),
                ..observed
            },
        ] {
            assert!(!stamp.matches_published(changed));
        }
    }

    #[test]
    fn sticky_exception_is_only_for_the_root_owned_staging_leaf() {
        assert!(trusted(0, 0o755, false));
        assert!(trusted(0, 0o1777, true));
        assert!(!trusted(0, 0o1777, false));
        assert!(!trusted(1, 0o1777, true));
        assert!(!trusted(0, 0o777, true));
        assert!(!trusted(0, 0o775, false));
    }

    #[test]
    fn only_single_link_bounded_regular_files_with_stable_ownership() {
        assert!(supported(true, 1, 0, 0, MAX_BYTES));
        assert!(!supported(true, 1, 0, 0, MAX_BYTES + 1));
        assert!(!supported(false, 1, 0, 0, 10));
        assert!(!supported(true, 0, 0, 0, 10));
        assert!(!supported(true, 2, 0, 0, 10));
        assert!(!supported(true, 1, 1, 0, 10));
        assert!(!supported(true, 1, 0, 1, 10));
        assert!(safe_mode(0o755));
        for mode in [0, 0o666, 0o775, 0o1755, 0o2755, 0o4755, u32::MAX] {
            assert!(!safe_mode(mode));
        }
    }
}
