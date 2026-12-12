//! Test fixtures: `/proc` text written by hand (never copied from a real
//! host) and a fake proc tree in a temp dir.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A stat line for `pid` with name `comm`, written as the kernel does.
pub(crate) fn stat_line(pid: u32, comm: &[u8], ppid: i64, start: u64) -> Vec<u8> {
    let mut line = format!("{pid} (").into_bytes();
    line.extend_from_slice(comm);
    line.extend_from_slice(
        format!(
            ") S {ppid} 100 100 34816 100 4194560 10 0 0 0 5 3 0 0 20 0 1 0 {start} \
             18210816 1937 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 \
             0 0 0 0 0 0 0 0\n"
        )
        .as_bytes(),
    );
    line
}

/// A status file with the given ids and capabilities.
pub(crate) fn status_text(uid: u32, gid: u32) -> String {
    format!(
        "Name:\tx\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
         Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{gid}\nCapInh:\t0000000000000000\n\
         CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\n\
         CapAmb:\t0000000000000000\n"
    )
}

/// A fake proc root in a fresh temp dir, removed on drop.
pub(crate) struct ProcTree {
    pub(crate) root: PathBuf,
}

impl ProcTree {
    /// An empty tree with `self/mountinfo` naming `<root>/cgroup` as the
    /// cgroup v2 mount, and a file `<root>/bin/tool` to use as an exe.
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "antimalware-procfs-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("self")).unwrap();
        fs::create_dir_all(root.join("cgroup")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/tool"), b"not a real binary").unwrap();
        let mountinfo = format!(
            "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             30 25 0:26 / {} rw - cgroup2 cgroup2 rw\n",
            root.join("cgroup").display()
        );
        fs::write(root.join("self/mountinfo"), mountinfo).unwrap();
        Self { root }
    }

    /// A process directory with `stat`, `status`, `cmdline` and `cgroup`;
    /// returns its path.
    pub(crate) fn process(&self, pid: u32, ppid: i64, start: u64) -> PathBuf {
        let dir = self.root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stat"), stat_line(pid, b"tool", ppid, start)).unwrap();
        fs::write(dir.join("status"), status_text(1000, 1000)).unwrap();
        fs::write(dir.join("cmdline"), b"tool\0--flag\0").unwrap();
        fs::write(dir.join("cgroup"), b"0::/\n").unwrap();
        dir
    }

    /// Points `<dir>/<name>` at `target` (a symlink, like `exe` and `cwd`).
    pub(crate) fn link(&self, dir: &Path, name: &str, target: &Path) {
        symlink(target, dir.join(name)).unwrap();
    }
}

impl Drop for ProcTree {
    fn drop(&mut self) {
        // Restore permissions a test removed, so the tree can be deleted.
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o755));
                if let Ok(inner) = fs::read_dir(entry.path()) {
                    for file in inner.flatten() {
                        if !file.file_type().is_ok_and(|t| t.is_symlink()) {
                            let _ =
                                fs::set_permissions(file.path(), fs::Permissions::from_mode(0o755));
                        }
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Whether the tests run as root, which ignores file modes.
pub(crate) fn is_root() -> bool {
    fs::read_to_string("/proc/self/status").is_ok_and(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|ids| ids.split_whitespace().nth(1))
            == Some("0")
    })
}
