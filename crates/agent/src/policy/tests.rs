use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::test_support::TempDir;

fn desk() -> (Desk, Arc<AtomicUsize>) {
    let woken = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&woken);
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let desk = Desk::new(hub, move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    (desk, woken)
}

#[test]
fn the_desk_takes_one_change_at_a_time_and_drops_abandoned_answers() {
    let (desk, woken) = desk();
    let first = desk.submit(PolicyRequest::Reload { by: 0 }).unwrap();
    assert_eq!(woken.load(Ordering::Relaxed), 1);
    assert_eq!(desk.submit(PolicyRequest::Reload { by: 0 }), None, "queued");
    let (ticket, job) = desk.take().unwrap();
    assert_eq!((ticket, job), (first, PolicyRequest::Reload { by: 0 }));
    assert_eq!(
        desk.submit(PolicyRequest::Reload { by: 0 }),
        None,
        "running"
    );
    assert_eq!(desk.answer(first), None);
    desk.finish(first, Err((ErrorCode::Internal, "x".to_owned())));
    assert_eq!(
        desk.answer(first + 1),
        None,
        "another ticket's answer stays"
    );
    assert!(desk.answer(first).is_some());
    assert_eq!(desk.answer(first), None, "taken once");

    let second = desk.submit(PolicyRequest::Reload { by: 0 }).unwrap();
    assert_ne!(second, first);
    desk.take().unwrap();
    desk.abandon(second);
    desk.finish(second, Err((ErrorCode::Internal, "late".to_owned())));
    assert_eq!(desk.answer(second), None, "abandoned");
    assert!(desk.take().is_none());
}

#[test]
fn only_plain_ids_name_a_managed_file() {
    for id in ["LNX-PERSIST-0004", "LOCAL-X", "ioc:list", "fim:a_b.c"] {
        assert!(valid_id(id), "{id}");
    }
    for id in [
        "",
        ".hidden",
        "a/b",
        "../x",
        "a b",
        "a\"x",
        "a\nb",
        &"x".repeat(201),
    ] {
        assert!(!valid_id(id), "{id:?}");
    }
    assert_eq!(managed_name("LOCAL-X"), "ctl-LOCAL-X.rules.yaml");
    assert_eq!(
        managed_content("LOCAL-X", Some(Mode::Off), Some(Severity::High), 0),
        format!(
            "{MANAGED_HEADER}format: 1\noverride: \"LOCAL-X\"\nmode: off\nseverity: high\n\
             comment: \"set with ctl by uid 0\"\n"
        )
    );
}

#[test]
fn only_safe_places_and_managed_files_are_changed() {
    let tmp = TempDir::new("policy-place");
    let dir = tmp.path().join("rules.d");
    let name = managed_name("LOCAL-X");
    let code = |r: Result<Option<Vec<u8>>, (ErrorCode, String)>| r.unwrap_err().0;
    assert_eq!(code(check_place(&dir, &name)), ErrorCode::Unavailable);
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(code(check_place(&dir, &name)), ErrorCode::Unavailable);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check_place(&dir, &name).unwrap(), None);

    let link = tmp.path().join("link.d");
    symlink(&dir, &link).unwrap();
    assert_eq!(code(check_place(&link, &name)), ErrorCode::Unavailable);

    symlink("/etc/passwd", dir.join(&name)).unwrap();
    assert_eq!(code(check_place(&dir, &name)), ErrorCode::InvalidRequest);
    fs::remove_file(dir.join(&name)).unwrap();
    fs::write(dir.join(&name), "format: 1\noverride: LOCAL-X\nmode: off\n").unwrap();
    fs::set_permissions(dir.join(&name), fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(code(check_place(&dir, &name)), ErrorCode::InvalidRequest);
    fs::set_permissions(dir.join(&name), fs::Permissions::from_mode(0o644)).unwrap();
    let (code_, message) = check_place(&dir, &name).unwrap_err();
    assert_eq!(code_, ErrorCode::InvalidRequest);
    assert!(message.contains("not written by ctl"), "{message}");

    let content = managed_content("LOCAL-X", Some(Mode::Off), None, 0);
    write_atomic(&dir, &name, content.as_bytes()).unwrap();
    assert_eq!(
        check_place(&dir, &name).unwrap().as_deref(),
        Some(content.as_bytes())
    );
    let mode = fs::metadata(dir.join(&name)).unwrap().permissions().mode();
    assert_eq!(mode & 0o022, 0);
    assert!(!dir.join(format!(".{name}.tmp")).exists());
}
