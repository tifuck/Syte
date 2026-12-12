//! Opening a store: directory and file permissions, refusals, damaged files.
#![cfg(test)]

mod support;

use std::error::Error as _;
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use antimalware_store::{Error, Store};
use support::TempDir;

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn creates_a_root_only_directory_and_files() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("store.db")), 0o600);
    // An open connection to a WAL database keeps the -wal and -shm files.
    let _store = Store::open(&dir).unwrap();
    assert_eq!(mode(&dir.join("store.db-wal")), 0o600);
    assert_eq!(mode(&dir.join("store.db-shm")), 0o600);
}

#[test]
fn file_modes_do_not_depend_on_an_existing_directory() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    drop(Store::open(&dir).unwrap());
    assert_eq!(mode(&dir.join("store.db")), 0o600);
    let _store = Store::open(&dir).unwrap();
    assert_eq!(mode(&dir.join("store.db-wal")), 0o600);
    assert_eq!(mode(&dir.join("store.db-shm")), 0o600);
}

#[test]
fn refuses_a_group_or_world_accessible_directory() {
    for bad in [0o750, 0o705, 0o770, 0o777, 0o710] {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(bad)).unwrap();
        let err = Store::open(&dir).unwrap_err();
        assert!(
            matches!(&err, Error::Permissions { path, mode } if path == &dir && *mode == bad),
            "{bad:o}: {err}"
        );
        assert_eq!(mode(&dir), bad, "the store must not repair the mode");
        assert!(!dir.join("store.db").exists());
    }
}

#[test]
fn refuses_a_wider_database_or_side_file() {
    for file in ["store.db", "store.db-wal", "store.db-shm"] {
        for bad in [0o640, 0o604, 0o644, 0o660] {
            let tmp = TempDir::new();
            let dir = tmp.path().join("state");
            drop(Store::open(&dir).unwrap());
            let path = dir.join(file);
            if !path.exists() {
                fs::write(&path, b"").unwrap();
            }
            fs::set_permissions(&path, Permissions::from_mode(bad)).unwrap();
            let err = Store::open(&dir).unwrap_err();
            assert!(
                matches!(&err, Error::Permissions { path: p, mode } if p == &path && *mode == bad),
                "{file} {bad:o}: {err}"
            );
            assert_eq!(mode(&path), bad);
        }
    }
}

#[test]
fn refuses_a_symlinked_database_file() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    let target = tmp.path().join("elsewhere.db");
    fs::write(&target, b"").unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
    symlink(&target, dir.join("store.db")).unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(matches!(err, Error::NotAFile(_)), "{err}");
}

#[test]
fn refuses_a_state_path_that_is_a_file() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    fs::write(&dir, b"").unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(matches!(err, Error::NotADirectory(_)), "{err}");
}

#[test]
fn refuses_a_missing_parent() {
    let tmp = TempDir::new();
    let err = Store::open(&tmp.path().join("missing/state")).unwrap_err();
    assert!(matches!(err, Error::Io { .. }), "{err}");
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

#[test]
fn refuses_a_symlinked_side_file() {
    for file in ["store.db-wal", "store.db-shm", "store.db-journal"] {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        drop(Store::open(&dir).unwrap());
        let path = dir.join(file);
        let _ = fs::remove_file(&path);
        let target = tmp.path().join("elsewhere");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &path).unwrap();
        let err = Store::open(&dir).unwrap_err();
        assert!(
            matches!(&err, Error::NotAFile(p) if p == &path),
            "{file}: {err}"
        );
    }
}

#[test]
fn refuses_a_wider_rollback_journal() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    let path = dir.join("store.db-journal");
    fs::write(&path, b"").unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(
        matches!(&err, Error::Permissions { path: p, mode: 0o640 } if p == &path),
        "{err}"
    );
}

#[test]
fn creation_errors_keep_their_path_and_cause() {
    if is_root() {
        return;
    }
    let denied = |err: &Error, want: &Path| {
        matches!(err, Error::Io { path, source }
            if path == want && source.kind() == ErrorKind::PermissionDenied)
    };
    // The parent is not writable: the directory cannot be created.
    let tmp = TempDir::new();
    let parent = tmp.path().join("parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, Permissions::from_mode(0o500)).unwrap();
    let dir = parent.join("state");
    let err = Store::open(&dir).unwrap_err();
    fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();
    assert!(denied(&err, &dir), "{err}");
    // The directory is root-only but not writable: no database file.
    let dir = tmp.path().join("state");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o500)).unwrap();
    let err = Store::open(&dir).unwrap_err();
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    assert!(denied(&err, &dir.join("store.db")), "{err}");
}

#[test]
fn errors_say_what_is_wrong_and_keep_their_cause() {
    let tmp = TempDir::new();
    let err = Store::open(&tmp.path().join("missing/state")).unwrap_err();
    let cause = err
        .source()
        .and_then(|e| e.downcast_ref::<std::io::Error>());
    assert_eq!(cause.map(std::io::Error::kind), Some(ErrorKind::NotFound));

    let dir = tmp.path().join("state");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(err.source().is_none());
    assert_eq!(
        err.to_string(),
        format!(
            "{}: mode 0750 gives access to group or others; \
             the store needs 0700 directories and 0600 files",
            dir.display()
        )
    );
}

#[test]
fn a_garbage_database_file_is_an_error_not_a_panic() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    let db = dir.join("store.db");
    fs::write(&db, vec![0x5a; 8192]).unwrap();
    let err = Store::open(&dir).unwrap_err();
    assert!(matches!(err, Error::Corrupt), "{err}");
}
