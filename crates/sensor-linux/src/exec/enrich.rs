//! Process-key-safe enrichment of an exec record from `/proc`: the exe path
//! and the working directory, which the kernel record cannot carry.
//!
//! `/proc/<pid>` names whatever process holds the pid now. A value is kept
//! only when everything read shows the process of the record:
//!
//! - `stat` is read first and last and both show the key's start time (a
//!   new process on a reused pid has another one);
//! - the file behind `exe` is the record's exe (its file id) before and
//!   after the links are read, so an exec of another file in between is
//!   caught.
//!
//! An exec of the same file by the same process keeps both, so the reader
//! also drops an enrichment when a later record for the same key arrives
//! (`super::sensor`). Anything else (the process gone, a read refused, no
//! exe id in the record) leaves both values absent: never guessed.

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
    /// The working directory when it was read; absent when its link was
    /// not readable.
    pub cwd: Option<PathText>,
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
}

/// Reads the exe path and working directory of the process `key` under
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
        if same_file(found, exe_id) {
            Ok(())
        } else {
            Err(Skipped::ExeChanged)
        }
    };
    same_process()?;
    same_exe()?;
    let exe = fs::read_link(dir.join("exe")).map_err(|_| Skipped::Gone)?;
    let cwd = fs::read_link(dir.join("cwd")).ok();
    same_exe()?;
    same_process()?;
    let text = |p: &Path| PathText::from_bytes(OsStr::as_bytes(p.as_os_str()));
    Ok(Enrichment {
        exe: text(&exe),
        cwd: cwd.as_deref().map(text),
    })
}

/// Whether the file `/proc` shows (`st_dev` volume) is the record's exe
/// (superblock `s_dev` volume). The two volumes agree on most filesystems;
/// btrfs subvolumes and overlayfs give `stat(2)` another anonymous device
/// (major 0) than the superblock's (LINUX-SENSORS.md, file ids), so two
/// anonymous devices are compared by inode number alone.
///
/// shortcut: two different files with the same inode number on two
/// anonymous-device filesystems compare equal; a shared volume encoding
/// (P2.1.1) removes this.
fn same_file(found: FileId, record: FileId) -> bool {
    let major = |dev: u64| ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    found == record
        || (found.object() == record.object()
            && major(found.volume()) == 0
            && major(record.volume()) == 0)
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
        assert_eq!(
            found.cwd.unwrap().as_bytes(),
            tree.root.as_os_str().as_bytes()
        );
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
    fn an_unreadable_cwd_keeps_the_exe() {
        let (tree, dir, id) = tree();
        fs::remove_file(dir.join("cwd")).unwrap();
        let found = enrich(&tree.root, KEY, Some(id)).unwrap();
        assert_eq!(found.cwd, None);
    }

    #[test]
    fn anonymous_devices_compare_by_inode() {
        use crate::procfs::parse::encode_dev;
        let anon = |minor: u32, ino: u128| FileId::new(encode_dev(0, minor), ino);
        let disk = |minor: u32, ino: u128| FileId::new(encode_dev(8, minor), ino);
        assert!(same_file(anon(40, 7), anon(41, 7)));
        assert!(!same_file(anon(40, 7), anon(41, 8)));
        assert!(same_file(disk(1, 7), disk(1, 7)));
        assert!(!same_file(disk(1, 7), disk(2, 7)));
        assert!(!same_file(disk(1, 7), anon(1, 7)));
    }
}
