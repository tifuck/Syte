use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::test_support::TempDir;

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn write(dir: &TempDir, name: &str, text: &[u8], mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn a_valid_file_is_read() {
    let dir = TempDir::new("cfg-ok");
    let path = write(
        &dir,
        "agent.toml",
        b"[pipeline]\nqueue_capacity = 2048\n",
        0o600,
    );
    let (config, origin) = load(&path, true).unwrap();
    assert_eq!(origin, Origin::File);
    assert_eq!(config.pipeline().queue_capacity.get(), 2048);
    let empty = write(&dir, "empty.toml", b"", 0o644);
    assert_eq!(
        load(&empty, true).unwrap(),
        (Config::default(), Origin::File)
    );
}

#[test]
fn a_missing_file_is_the_defaults_only_at_the_default_path() {
    let dir = TempDir::new("cfg-missing");
    let path = dir.path().join("absent.toml");
    assert_eq!(
        load_as(&path, true, euid()).unwrap(),
        (Config::default(), Origin::Defaults)
    );
    let err = load(&path, true).unwrap_err();
    assert!(
        matches!(&err, LoadError::Io(_, e) if e.kind() == io::ErrorKind::NotFound),
        "{err}"
    );
    // Not the default path: an error even without --config.
    assert!(load(&path, false).is_err());
}

#[test]
fn only_a_missing_default_file_without_config_means_the_defaults() {
    let path = Path::new(CONFIG_PATH);
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => {
            eprintln!("{CONFIG_PATH} exists or is unreadable on this host: not tested");
            return;
        }
    }
    assert_eq!(
        load(path, false).unwrap(),
        (Config::default(), Origin::Defaults)
    );
    let err = load(path, true).unwrap_err();
    assert!(
        matches!(&err, LoadError::Io(_, e) if e.kind() == io::ErrorKind::NotFound),
        "an explicit --config must exist: {err}"
    );
}

#[test]
fn a_file_over_the_size_limit_is_refused() {
    let dir = TempDir::new("cfg-size");
    let mut text = vec![b'#'; CONFIG_MAX_BYTES];
    let path = write(&dir, "max.toml", &text, 0o600);
    assert!(load(&path, true).is_ok());
    text.push(b'#');
    let path = write(&dir, "big.toml", &text, 0o600);
    assert!(matches!(load(&path, true), Err(LoadError::TooLarge(_))));
}

#[test]
fn a_file_writable_by_group_or_others_is_refused() {
    let dir = TempDir::new("cfg-mode");
    for mode in [0o620, 0o602, 0o666, 0o660] {
        let path = write(&dir, "agent.toml", b"", mode);
        let err = load(&path, true).unwrap_err();
        assert!(
            matches!(err, LoadError::Permissions { mode: m, .. } if m == mode),
            "{mode:o}: {err}"
        );
        assert!(err.to_string().contains("writable by group or others"));
    }
    for mode in [0o600, 0o640, 0o644, 0o400] {
        let path = write(&dir, "agent.toml", b"", mode);
        assert!(load(&path, true).is_ok(), "{mode:o}");
    }
}

#[test]
fn the_owner_must_be_root_or_the_effective_user() {
    let path = Path::new("/etc/x.toml");
    assert!(check(path, true, 0, 0o600, 1000).is_ok());
    assert!(check(path, true, 1000, 0o600, 1000).is_ok());
    assert!(matches!(
        check(path, true, 1001, 0o600, 1000),
        Err(LoadError::Owner { owner: 1001, .. })
    ));
    assert!(matches!(check(path, true, 0, 0o600, 0), Ok(())));
}

#[test]
fn symlinks_directories_and_fifos_are_refused() {
    let dir = TempDir::new("cfg-kind");
    let target = write(&dir, "real.toml", b"", 0o600);
    let link = dir.path().join("link.toml");
    symlink(&target, &link).unwrap();
    let err = load(&link, true).unwrap_err();
    assert!(matches!(err, LoadError::Symlink(_)), "{err}");
    assert!(err.to_string().contains("symlink"));

    assert!(matches!(
        load(dir.path(), true),
        Err(LoadError::NotAFile(_))
    ));

    let fifo = dir.path().join("fifo.toml");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // O_NONBLOCK: opening a FIFO with no writer does not hang.
    assert!(matches!(load(&fifo, true), Err(LoadError::NotAFile(_))));
}

#[test]
fn invalid_content_names_the_key_and_line() {
    let dir = TempDir::new("cfg-invalid");
    let path = write(
        &dir,
        "agent.toml",
        b"[agent]\n[pipeline]\nqueue_capacity = 5\n",
        0o600,
    );
    let err = load(&path, true).unwrap_err();
    assert!(matches!(err, LoadError::Invalid(..)));
    let text = err.to_string();
    assert!(
        text.contains("line 3, key `pipeline.queue_capacity`: out of range"),
        "{text}"
    );
    let path = write(&dir, "latin1.toml", b"# caf\xe9\n", 0o600);
    assert!(matches!(load(&path, true), Err(LoadError::NotUtf8(_))));
}

#[test]
fn paths_in_errors_are_escaped() {
    let err = LoadError::Symlink(PathBuf::from("/tmp/a\nb"));
    assert_eq!(err.to_string(), "/tmp/a\\nb: is a symlink; not followed");
}
