//! Process-key-safe enrichment of an exec record from `/proc`: the exe path
//! and evidence for fileless execution.
//!
//! The working directory is not read: `/proc/<pid>/cwd` shows the
//! directory at read time, and a process can change it right after its
//! exec, so it is no evidence of the directory at the exec.
//!
//! `/proc/<pid>` names whatever process holds the pid now. A value is kept
//! only when everything read shows the process of the record:
//!
//! - `stat` is read first and last and both show the key's start time (a
//!   new process on a reused pid has another one);
//! - the file behind `exe` is the record's exe (its device and inode)
//!   before and after the link is read, so an exec of another file in
//!   between is caught. The inode number alone is never enough: btrfs
//!   subvolumes and overlayfs layers reuse inode numbers, and depending
//!   on the layout `stat(2)` reports another device than the record's
//!   superblock one; such exes stay without a path and are counted
//!   ([`Skipped::VolumeUnverified`]).
//!
//! An exec of the same file by the same process keeps both, so the reader
//! also drops an enrichment when a later record for the same key arrives
//! (`super::sensor`). Anything else (the process gone, a read refused, no
//! exe id in the record) leaves the path absent: never guessed. Residual
//! limits: a same-file re-exec whose record is not yet in the ring when
//! the reader checks (a window between the exec switching the exe and the
//! tracepoint) is not caught, so a hard link's other name can show; a pid
//! reused by a process started in the same 10 ms tick (only root can steer
//! pids, LINUX-SENSORS.md) passes the start-time check.

use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::LazyLock;

use rustix::fs::{
    AtFlags, CWD, FileType, MemfdFlags, Mode, OFlags, StatxFlags, fstatfs, makedev, memfd_create,
    open, readlinkat_raw, statx,
};
use syte_common::{FileId, Fileless, PathText, ProcessKey};

use super::{BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, TMPFS_MAGIC, XFS_SUPER_MAGIC};
use crate::procfs::limits::STAT_MAX_BYTES;
use crate::procfs::parse::{DELETED_SUFFIX, MEMFD_PREFIX, parse_stat};
use crate::procfs::read_bounded;

/// The values enrichment adds to an exec event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrichment {
    /// The exe link text as the kernel shows it (with ` (deleted)` for an
    /// unlinked file), as in the startup snapshot.
    pub exe: PathText,
    /// Evidence at observation time. `ExecFacts::into_event` also requires
    /// zero links at the exec tracepoint.
    pub fileless: Option<Fileless>,
}

/// Why enrichment kept nothing, for counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    /// The record has no exe id to check against.
    Unverifiable,
    /// The process is gone, or a file was not readable.
    Gone,
    /// `stat` showed another start time: the pid names another process.
    Reused,
    /// The file behind `exe` is not the record's exe.
    ExeChanged,
    /// The file behind `exe` has the record's inode number on another
    /// device number: the same file seen through `stat(2)` on btrfs or
    /// overlayfs, or another file on another subvolume or layer. Not
    /// told apart, so not used.
    VolumeUnverified,
}

/// Reads the exe path of the process `key` under
/// `proc_root` (normally `/proc`), checking that they belong to the
/// process and exe of the record (`exe_id`).
pub fn enrich(
    proc_root: &Path,
    key: ProcessKey,
    exe_id: Option<FileId>,
) -> Result<Enrichment, Skipped> {
    let exe_id = exe_id.ok_or(Skipped::Unverifiable)?;
    let dir = proc_root.join(key.pid().to_string());
    let same_process = || -> Result<(), Skipped> {
        let (bytes, cut) =
            read_bounded(&dir.join("stat"), STAT_MAX_BYTES).map_err(|_| Skipped::Gone)?;
        let stat = parse_stat(&bytes).map_err(|_| Skipped::Gone)?;
        match stat.start_ns() {
            Some(start) if !cut && stat.pid == key.pid() && start == key.start_ns() => Ok(()),
            _ => Err(Skipped::Reused),
        }
    };
    let path = dir.join("exe");
    same_process()?;
    let (pin, unlinked) = same_exe(&path, exe_id)?;
    let exe = link(&path).ok_or(Skipped::Gone)?;
    let fileless = if unlinked {
        fileless(proc_root, &pin, exe_id, &exe)
    } else {
        None
    };
    let (_, still_unlinked) = same_exe(&path, exe_id)?;
    same_process()?;
    Ok(Enrichment {
        exe,
        fileless: fileless.filter(|_| still_unlinked),
    })
}

fn link(path: &Path) -> Option<PathText> {
    let mut buf = [0; PathText::MAX_BYTES + 1];
    let len = readlinkat_raw(CWD, path, &mut buf[..]).ok()?;
    Some(PathText::from_bytes(&buf[..len]))
}

/// Pin without opening for I/O. Missing link-count evidence must not cost
/// the verified path, but must never be read as a zero.
fn same_exe(path: &Path, id: FileId) -> Result<(OwnedFd, bool), Skipped> {
    let fd =
        open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(|_| Skipped::Gone)?;
    let needed = StatxFlags::TYPE | StatxFlags::INO;
    let stat = statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        needed | StatxFlags::NLINK,
    )
    .map_err(|_| Skipped::Gone)?;
    if stat.stx_mask & needed.bits() != needed.bits()
        || FileType::from_raw_mode(stat.stx_mode.into()) != FileType::RegularFile
        || u128::from(stat.stx_ino) != id.object()
    {
        return Err(Skipped::ExeChanged);
    }
    if makedev(stat.stx_dev_major, stat.stx_dev_minor) != id.volume() {
        return Err(Skipped::VolumeUnverified);
    }
    let unlinked = stat.stx_mask & StatxFlags::NLINK.bits() != 0 && stat.stx_nlink == 0;
    Ok((fd, unlinked))
}

// F_GET_SEALS can also succeed on a regular tmpfs file. Compare against
// the kernel's private shmem device instead, without assuming its number.
// The empty reference descriptor is never populated or executed.
static SHMEM_DEVICE: LazyLock<Option<u64>> = LazyLock::new(|| {
    let fd = memfd_create(c"", MemfdFlags::CLOEXEC).ok()?;
    Some(File::from(fd).metadata().ok()?.dev())
});

fn fileless(root: &Path, pin: &OwnedFd, id: FileId, exe: &PathText) -> Option<Fileless> {
    let pinned = root.join(format!("self/fd/{}", pin.as_raw_fd()));
    if &link(&pinned)? != exe {
        return None;
    }
    let magic = u32::try_from(fstatfs(pin).ok()?.f_type).ok()?;
    classify(exe, magic, || *SHMEM_DEVICE == Some(id.volume()))
}

fn classify(exe: &PathText, magic: u32, private_shmem: impl FnOnce() -> bool) -> Option<Fileless> {
    let path = exe.as_bytes().strip_suffix(DELETED_SUFFIX)?;
    if exe.is_truncated() || !path.starts_with(b"/") {
        return None;
    }
    if path.starts_with(MEMFD_PREFIX) {
        return (magic == TMPFS_MAGIC && private_shmem()).then_some(Fileless::Memfd);
    }
    // Unnamed O_TMPFILE dentries appear as #<inode>. Do not infer a
    // deletion for those, or for ambiguous anonymous tmpfs objects.
    let name = path.rsplit(|&b| b == b'/').next()?;
    if name.is_empty() || name.starts_with(b"#") {
        return None;
    }
    matches!(
        magic,
        EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC
    )
    .then_some(Fileless::Deleted)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use super::*;
    use crate::procfs::fixture::ProcTree;

    /// A process 70 started at tick 5 whose exe is `<root>/bin/tool`.
    fn tree() -> (ProcTree, PathBuf, FileId) {
        let tree = ProcTree::new();
        let dir = tree.process(70, 1, 5);
        let tool = tree.root.join("bin/tool");
        tree.link(&dir, "exe", &tool);
        tree.link(&dir, "cwd", &tree.root);
        let meta = fs::metadata(&tool).unwrap();
        let id = FileId::new(meta.dev(), u128::from(meta.ino()));
        (tree, dir, id)
    }

    const KEY: ProcessKey = ProcessKey::new(70, 50_000_000);

    #[test]
    fn the_process_of_the_record_is_enriched() {
        let (tree, _dir, id) = tree();
        let found = enrich(&tree.root, KEY, Some(id)).unwrap();
        let tool = tree.root.join("bin/tool");
        assert_eq!(found.exe.as_bytes(), tool.as_os_str().as_bytes());
        assert_eq!(found.fileless, None);
    }

    #[test]
    fn a_linked_executable_with_a_deleted_suffix_keeps_only_the_path() {
        let (tree, dir, id) = tree();
        let tool = tree.root.join("bin/tool (deleted)");
        fs::rename(tree.root.join("bin/tool"), &tool).unwrap();
        fs::remove_file(dir.join("exe")).unwrap();
        tree.link(&dir, "exe", &tool);
        let found = enrich(&tree.root, KEY, Some(id)).unwrap();
        assert_eq!(found.exe.as_bytes(), tool.as_os_str().as_bytes());
        assert_eq!(found.fileless, None);
    }

    #[test]
    fn memfd_needs_the_complete_marker_and_private_tmpfs() {
        let exe = PathText::from("/memfd:tool (deleted)");
        assert_eq!(classify(&exe, TMPFS_MAGIC, || true), Some(Fileless::Memfd));
        assert_eq!(classify(&exe, TMPFS_MAGIC, || false), None);
        assert_eq!(classify(&exe, EXT4_SUPER_MAGIC, || true), None);
        let cut = PathText::from_partial_bytes(exe.as_bytes());
        assert_eq!(classify(&cut, TMPFS_MAGIC, || true), None);
        for name in [
            "/memfd:tool",
            "memfd:tool (deleted)",
            "/tmp/memfd:tool (deleted)",
        ] {
            assert_eq!(classify(&PathText::from(name), TMPFS_MAGIC, || true), None);
        }
    }

    #[test]
    fn ambiguous_unlinked_files_stay_unknown() {
        let exe = PathText::from("/bin/tool (deleted)");
        for magic in [EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC] {
            assert_eq!(classify(&exe, magic, || false), Some(Fileless::Deleted));
        }
        for magic in [TMPFS_MAGIC, 0, 0x794c_7630] {
            assert_eq!(classify(&exe, magic, || false), None);
        }
        for target in [
            PathText::from("/bin/tool"),
            PathText::from("/tmp/#77 (deleted)"),
            PathText::from_partial_bytes(exe.as_bytes()),
        ] {
            assert_eq!(classify(&target, EXT4_SUPER_MAGIC, || false), None);
        }
    }

    #[test]
    fn a_truncated_stat_cannot_prove_the_lifetime() {
        let (tree, dir, id) = tree();
        let mut stat = fs::read(dir.join("stat")).unwrap();
        stat.resize(STAT_MAX_BYTES + 1, b' ');
        fs::write(dir.join("stat"), stat).unwrap();
        assert_eq!(enrich(&tree.root, KEY, Some(id)), Err(Skipped::Reused));
    }

    #[test]
    fn a_reused_pid_or_a_gone_process_gives_nothing() {
        let (tree, _dir, id) = tree();
        let later = ProcessKey::new(70, 60_000_000);
        assert_eq!(enrich(&tree.root, later, Some(id)), Err(Skipped::Reused));
        let other = ProcessKey::new(71, 50_000_000);
        assert_eq!(enrich(&tree.root, other, Some(id)), Err(Skipped::Gone));
    }

    #[test]
    fn another_exe_or_no_exe_id_gives_nothing() {
        let (tree, dir, id) = tree();
        let other = FileId::new(id.volume(), id.object() + 1);
        assert_eq!(
            enrich(&tree.root, KEY, Some(other)),
            Err(Skipped::ExeChanged)
        );
        assert_eq!(enrich(&tree.root, KEY, None), Err(Skipped::Unverifiable));
        // No exe link at all (a kernel thread, or refused).
        fs::remove_file(dir.join("exe")).unwrap();
        assert_eq!(enrich(&tree.root, KEY, Some(id)), Err(Skipped::Gone));
    }

    #[test]
    fn the_same_inode_on_another_device_is_not_trusted() {
        let (tree, _dir, id) = tree();
        let alias = FileId::new(id.volume() + 1, id.object());
        assert_eq!(
            enrich(&tree.root, KEY, Some(alias)),
            Err(Skipped::VolumeUnverified)
        );
    }
}
