use std::os::unix::fs::symlink;

use super::*;
use crate::test_support::TempDir;

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A temp dir the socket checks accept as a parent (the system temp dir
/// may leave it group-writable).
fn private_dir(label: &str) -> TempDir {
    let tmp = TempDir::new(label);
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
    tmp
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn makes_a_root_only_socket_in_a_new_directory() {
    let tmp = TempDir::new("sock-new");
    let path = tmp.path().join("run/ctl.sock");
    let socket = ControlSocket::bind(&path, euid(), None).unwrap();
    assert_eq!(mode(&tmp.path().join("run")), 0o711);
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.uid(), euid());
    assert_eq!(socket.group(), None);
    UnixStream::connect(&path).unwrap();
    socket.remove();
    assert!(!path.exists());
}

#[test]
fn gives_the_socket_to_a_group_it_may_use() {
    let tmp = private_dir("sock-group");
    let path = tmp.path().join("ctl.sock");
    let gid = rustix::process::getegid().as_raw();
    let socket = ControlSocket::bind(&path, euid(), Some(gid)).unwrap();
    let meta = fs::symlink_metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o660);
    assert_eq!(meta.gid(), gid);
    assert_eq!(socket.group(), Some(gid));
    socket.remove();
}

#[test]
fn a_group_it_may_not_use_leaves_the_socket_root_only() {
    if euid() == 0 {
        return; // root may give the socket to any group
    }
    let tmp = private_dir("sock-foreign");
    let path = tmp.path().join("ctl.sock");
    let gid = (1..60000)
        .map(|g| 65000 - g)
        .find(|&g| {
            !rustix::process::getgroups()
                .unwrap()
                .iter()
                .any(|o| o.as_raw() == g)
                && g != rustix::process::getegid().as_raw()
        })
        .unwrap();
    let socket = ControlSocket::bind(&path, euid(), Some(gid)).unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(socket.group(), None);
    socket.remove();
}

#[test]
fn replaces_a_stale_socket() {
    let tmp = private_dir("sock-stale");
    let path = tmp.path().join("ctl.sock");
    drop(UnixListener::bind(&path).unwrap()); // leaves the file behind
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
    let socket = ControlSocket::bind(&path, euid(), None).unwrap();
    UnixStream::connect(&path).unwrap();
    socket.remove();
}

#[test]
fn refuses_a_socket_in_use() {
    let tmp = private_dir("sock-live");
    let path = tmp.path().join("ctl.sock");
    let live = UnixListener::bind(&path).unwrap();
    let err = ControlSocket::bind(&path, euid(), None).unwrap_err();
    assert!(err.is_in_use(), "{err}");
    assert!(fs::symlink_metadata(&path).is_ok(), "left in place");
    drop(live);

    let first = ControlSocket::bind(&path, euid(), None).unwrap();
    let err = ControlSocket::bind(&path, euid(), None).unwrap_err();
    assert!(err.is_in_use(), "{err}");
    first.remove();
}

#[test]
fn never_removes_other_files() {
    let tmp = private_dir("sock-file");
    let path = tmp.path().join("ctl.sock");
    fs::write(&path, b"precious").unwrap();
    let err = ControlSocket::bind(&path, euid(), None).unwrap_err();
    assert!(matches!(err, SocketError::NotASocket(_)), "{err}");
    assert!(!err.is_in_use(), "not a reason to refuse the start");
    assert_eq!(fs::read(&path).unwrap(), b"precious");

    let dir = tmp.path().join("dir.sock");
    fs::create_dir(&dir).unwrap();
    let err = ControlSocket::bind(&dir, euid(), None).unwrap_err();
    assert!(matches!(err, SocketError::NotASocket(_)), "{err}");
    assert!(dir.is_dir());
}

#[test]
fn never_follows_a_symlink() {
    let tmp = private_dir("sock-link");
    let target = tmp.path().join("target.sock");
    drop(UnixListener::bind(&target).unwrap());
    let path = tmp.path().join("ctl.sock");
    symlink(&target, &path).unwrap();
    let err = ControlSocket::bind(&path, euid(), None).unwrap_err();
    assert!(matches!(err, SocketError::Symlink(_)), "{err}");
    assert!(
        fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(fs::symlink_metadata(&target).is_ok(), "target untouched");

    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    let linked_dir = tmp.path().join("linked");
    symlink(&real, &linked_dir).unwrap();
    let err = ControlSocket::bind(&linked_dir.join("ctl.sock"), euid(), None).unwrap_err();
    assert!(matches!(err, SocketError::ParentNotADirectory(_)), "{err}");
}

#[test]
fn refuses_an_unsafe_parent() {
    let tmp = TempDir::new("sock-parent");
    let open = tmp.path().join("open");
    fs::create_dir(&open).unwrap();
    for bad in [0o777, 0o775, 0o757] {
        fs::set_permissions(&open, Permissions::from_mode(bad)).unwrap();
        let err = ControlSocket::bind(&open.join("ctl.sock"), euid(), None).unwrap_err();
        assert!(
            matches!(err, SocketError::ParentWritable { mode, .. } if mode == bad),
            "{err}"
        );
    }
    fs::set_permissions(&open, Permissions::from_mode(0o755)).unwrap();
    let other = euid().wrapping_add(1);
    let err = ControlSocket::bind(&open.join("ctl.sock"), other, None).unwrap_err();
    assert!(
        matches!(err, SocketError::ParentOwner { owner, expected, .. } if owner == euid() && expected == other),
        "{err}"
    );
    let file = tmp.path().join("file");
    fs::write(&file, b"").unwrap();
    let err = ControlSocket::bind(&file.join("ctl.sock"), euid(), None).unwrap_err();
    assert!(matches!(err, SocketError::ParentNotADirectory(_)), "{err}");
}

#[test]
fn removal_spares_a_replaced_file() {
    let tmp = private_dir("sock-replaced");
    let path = tmp.path().join("ctl.sock");
    let socket = ControlSocket::bind(&path, euid(), None).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"someone else's").unwrap();
    socket.remove();
    assert_eq!(fs::read(&path).unwrap(), b"someone else's");
}

#[test]
fn removal_spares_another_socket_at_the_path() {
    let tmp = private_dir("sock-replaced-socket");
    let path = tmp.path().join("ctl.sock");
    let socket = ControlSocket::bind(&path, euid(), None).unwrap();
    fs::remove_file(&path).unwrap();
    let other = UnixListener::bind(&path).unwrap();
    socket.remove();
    assert!(
        fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
        "another agent's socket stays"
    );
    UnixStream::connect(&path).unwrap();
    drop(other);
}

#[test]
fn a_socket_it_cannot_probe_is_not_taken_for_stale() {
    if euid() == 0 {
        return; // root connects whatever the mode
    }
    let tmp = private_dir("sock-noprobe");
    let path = tmp.path().join("ctl.sock");
    let live = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();
    let err = ControlSocket::bind(&path, euid(), None).unwrap_err();
    assert!(
        matches!(&err, SocketError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
        "{err}"
    );
    assert!(!err.is_in_use());
    assert!(fs::symlink_metadata(&path).is_ok(), "never removed");
    drop(live);
}

#[test]
fn a_directory_that_cannot_be_made_names_the_cause() {
    if euid() == 0 {
        return; // root may create it anyway
    }
    let tmp = TempDir::new("sock-parent-ro");
    let ro = tmp.path().join("ro");
    fs::create_dir(&ro).unwrap();
    fs::set_permissions(&ro, Permissions::from_mode(0o500)).unwrap();
    let dir = ro.join("run");
    let err = prepare_parent(&dir, euid()).unwrap_err();
    fs::set_permissions(&ro, Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(&err, SocketError::Io { path, source }
            if *path == dir && source.kind() == ErrorKind::PermissionDenied),
        "{err}"
    );
}

#[test]
fn errors_escape_the_path() {
    let err = SocketError::NotASocket(PathBuf::from("/run/x\n<3>error forged"));
    assert_eq!(
        err.to_string(),
        "/run/x\\n<3>error forged: exists and is not a socket; not removed"
    );
}
