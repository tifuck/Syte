//! Process-key-safe enrichment of an exec record from `/proc`: the exe path,
//! which the kernel record cannot carry.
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

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use antimalware_common::{FileId, PathText, ProcessKey};

use crate::procfs::limits::STAT_MAX_BYTES;
use crate::procfs::parse::parse_stat;
use crate::procfs::read_bounded;

/// The values enrichment adds to an exec event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrichment {
    /// The exe link text as the kernel shows it (with ` (deleted)` for an
    /// unlinked file), as in the startup snapshot.
    pub exe: PathText,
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
    let same_exe = || -> Result<(), Skipped> {
        let meta = fs::metadata(dir.join("exe")).map_err(|_| Skipped::Gone)?;
        let found = FileId::new(meta.dev(), u128::from(meta.ino()));
        if found == exe_id {
            Ok(())
        } else if found.object() == exe_id.object() {
            Err(Skipped::VolumeUnverified)
        } else {
            Err(Skipped::ExeChanged)
        }
    };
    same_process()?;
    same_exe()?;
    let exe = fs::read_link(dir.join("exe")).map_err(|_| Skipped::Gone)?;
    same_exe()?;
    same_process()?;
    Ok(Enrichment {
        exe: PathText::from_bytes(OsStr::as_bytes(exe.as_os_str())),
    })
}

#[cfg(test)]
mod tests {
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
