//! The store sets exact modes whatever the umask. In its own test binary,
//! because the umask is per process.

mod support;

use std::fs;
use std::os::unix::fs::MetadataExt;

use antimalware_store::Store;
use rustix::fs::Mode;
use support::TempDir;

#[test]
fn modes_are_exact_under_any_umask() {
    for umask in [0o000, 0o022, 0o077, 0o277] {
        let tmp = TempDir::new();
        let old = rustix::process::umask(Mode::from_raw_mode(umask));
        let dir = tmp.path().join("state");
        drop(Store::open(&dir).unwrap());
        let _store = Store::open(&dir).unwrap();
        rustix::process::umask(old);
        for (path, want) in [
            (dir.clone(), 0o700),
            (dir.join("store.db"), 0o600),
            (dir.join("store.db-wal"), 0o600),
            (dir.join("store.db-shm"), 0o600),
        ] {
            let mode = fs::metadata(&path).unwrap().mode() & 0o7777;
            assert_eq!(mode, want, "umask {umask:03o}: {}", path.display());
        }
    }
}
