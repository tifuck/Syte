use std::os::unix::fs::symlink;

use super::*;
use crate::test_support::TempDir;

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn the_host_id_is_made_once_and_reused() {
    let tmp = TempDir::new("hostid");
    let state = tmp.path().join("state");
    let first = load_or_create_host_id(&state).unwrap();
    assert_eq!(mode(&state), 0o700);
    let file = state.join(HOST_ID_FILE);
    assert_eq!(mode(&file), 0o600);
    assert_eq!(fs::read_to_string(&file).unwrap(), format!("{first}\n"));
    let bytes = first.as_bytes();
    assert_eq!(bytes[6] >> 4, 4, "version 4");
    assert_eq!(bytes[8] >> 6, 0b10, "RFC variant");
    assert!(!state.join(HOST_ID_TMP).exists());
    assert_eq!(load_or_create_host_id(&state).unwrap(), first);
}

#[test]
fn a_leftover_temporary_file_is_replaced() {
    let tmp = TempDir::new("hostid-tmp");
    let state = tmp.path().join("state");
    prepare_state_dir(&state).unwrap();
    fs::write(state.join(HOST_ID_TMP), "partial").unwrap();
    let id = load_or_create_host_id(&state).unwrap();
    assert_eq!(load_or_create_host_id(&state).unwrap(), id);
    assert!(!state.join(HOST_ID_TMP).exists());
}

#[test]
fn a_bad_host_id_file_stops_the_start() {
    let tmp = TempDir::new("hostid-bad");
    let state = tmp.path().join("state");
    prepare_state_dir(&state).unwrap();
    let file = state.join(HOST_ID_FILE);
    let valid = "0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0";
    for bad in [
        String::new(),
        "\n".to_owned(),
        valid.to_owned(),
        format!("{valid}\n\n"),
        format!("{valid}\nextra\n"),
        format!(" {valid}\n"),
        "not a uuid\n".to_owned(),
        "x".repeat(200),
    ] {
        fs::write(&file, &bad).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
        let err = load_or_create_host_id(&state).unwrap_err();
        assert!(matches!(err, IdentityError::Malformed(_)), "{bad:?}: {err}");
        assert!(err.to_string().contains("remove the file"), "{err}");
        assert_eq!(fs::read_to_string(&file).unwrap(), bad, "never replaced");
    }
    fs::write(&file, b"\xff\xfe\n").unwrap();
    assert!(matches!(
        load_or_create_host_id(&state),
        Err(IdentityError::Malformed(_))
    ));

    fs::write(&file, format!("{valid}\n")).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
    let err = load_or_create_host_id(&state).unwrap_err();
    assert!(
        matches!(err, IdentityError::Permissions { mode: 0o640, .. }),
        "{err}"
    );
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_or_create_host_id(&state).unwrap().to_string(),
        valid,
        "a valid file is used as is"
    );

    fs::remove_file(&file).unwrap();
    let target = tmp.path().join("elsewhere");
    fs::write(&target, format!("{valid}\n")).unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &file).unwrap();
    assert!(matches!(
        load_or_create_host_id(&state),
        Err(IdentityError::NotAFile(_))
    ));
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        load_or_create_host_id(&state),
        Err(IdentityError::NotAFile(_))
    ));
}

#[test]
fn the_state_directory_must_be_private() {
    let tmp = TempDir::new("state-mode");
    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        load_or_create_host_id(&state),
        Err(IdentityError::Permissions { mode: 0o750, .. })
    ));
    let file = tmp.path().join("file");
    fs::write(&file, "").unwrap();
    assert!(matches!(
        prepare_state_dir(&file),
        Err(IdentityError::NotADirectory(_))
    ));
    let missing_parent = tmp.path().join("no/such/dir");
    assert!(matches!(
        prepare_state_dir(&missing_parent),
        Err(IdentityError::Io { .. })
    ));
    let meta = fs::metadata(tmp.path()).unwrap();
    let other = meta.uid().wrapping_add(1);
    let err = check_access(tmp.path(), &meta, other).unwrap_err();
    assert!(
        matches!(err, IdentityError::Owner { owner, expected, .. } if owner == meta.uid() && expected == other),
        "{err}"
    );
}

#[test]
fn boot_ids_are_random_uuids() {
    let a = new_boot_id().unwrap();
    let b = new_boot_id().unwrap();
    assert_ne!(a, b);
    // Each other bit is random: a wrong mask shows in some of 64 ids.
    for _ in 0..64 {
        let bytes = *new_boot_id().unwrap().as_bytes();
        assert_eq!(bytes[6] >> 4, 4, "version 4: {bytes:x?}");
        assert_eq!(bytes[8] >> 6, 0b10, "RFC variant: {bytes:x?}");
    }
}

#[test]
fn errors_keep_their_cause() {
    use std::error::Error as _;
    let io = IdentityError::Io {
        path: PathBuf::from("/root/state"),
        source: io::Error::from(ErrorKind::PermissionDenied),
    };
    let random = IdentityError::Random(io::Error::from(ErrorKind::Unsupported));
    for (err, kind) in [
        (&io, ErrorKind::PermissionDenied),
        (&random, ErrorKind::Unsupported),
    ] {
        let source = err.source().expect("a cause");
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), kind);
    }
    assert!(
        IdentityError::Malformed(PathBuf::from("/root/x"))
            .source()
            .is_none()
    );
}

#[test]
fn a_leftover_that_cannot_be_removed_stops_the_start() {
    let tmp = TempDir::new("hostid-tmpdir");
    let state = tmp.path().join("state");
    prepare_state_dir(&state).unwrap();
    let leftover = state.join(HOST_ID_TMP);
    fs::create_dir(&leftover).unwrap();
    let err = load_or_create_host_id(&state).unwrap_err();
    assert!(
        matches!(&err, IdentityError::Io { path, source }
            if *path == leftover && source.kind() == ErrorKind::IsADirectory),
        "{err}"
    );
    assert!(!state.join(HOST_ID_FILE).exists());
}

#[test]
fn a_state_directory_that_cannot_be_made_names_the_cause() {
    if rustix::process::geteuid().is_root() {
        return; // root may create it anyway
    }
    let tmp = TempDir::new("state-parent");
    let parent = tmp.path().join("ro");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, Permissions::from_mode(0o500)).unwrap();
    let state = parent.join("state");
    let err = prepare_state_dir(&state).unwrap_err();
    fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(&err, IdentityError::Io { path, source }
            if *path == state && source.kind() == ErrorKind::PermissionDenied),
        "{err}"
    );
}
