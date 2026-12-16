use std::fs;
use std::os::unix::fs::symlink;

use super::*;
use crate::test_support::TempDir;

fn entry(bytes: &mut Vec<u8>, home: &[u8]) {
    bytes.extend_from_slice(b"service:x:1:1::");
    bytes.extend_from_slice(home);
    bytes.extend_from_slice(b":\n");
}

#[test]
fn aliases_resolve_to_one_directory_without_decoding() {
    let temp = TempDir::new("home-alias");
    let base = fs::canonicalize(temp.path()).unwrap();
    let passwd = base.join("passwd");
    let home = base.join(OsStr::from_bytes(b"dir-\xff"));
    let alias = base.join("alias");
    fs::create_dir(&home).unwrap();
    symlink(&home, &alias).unwrap();

    let mut bytes = Vec::new();
    entry(&mut bytes, alias.join("./").as_os_str().as_bytes());
    entry(&mut bytes, home.as_os_str().as_bytes());
    entry(&mut bytes, base.join("missing").as_os_str().as_bytes());
    entry(&mut bytes, passwd.as_os_str().as_bytes());
    fs::write(&passwd, bytes).unwrap();

    let (homes, report) = Homes::default().load(&passwd);
    assert!(report.failure.is_none());
    assert_eq!(report.unresolved, 2);
    assert_eq!(report.dropped_homes, 0);
    assert_eq!(homes.paths(), [home.as_os_str().as_bytes()]);

    fs::write(&passwd, b"").unwrap();
    let (empty, report) = homes.load(&passwd);
    assert!(report.failure.is_none());
    assert!(empty.paths().is_empty());
    assert_eq!(homes.paths(), [home.as_os_str().as_bytes()]);
}

#[test]
fn failure_retains_even_an_empty_snapshot_but_first_start_falls_back() {
    let temp = TempDir::new("home-read");
    let passwd = temp.path().join("passwd");
    let (initial, report) = Homes::default().load(&passwd);
    assert!(report.failure.is_some());
    assert!(report.fallback);
    assert_eq!(initial.paths(), [b"/root".as_slice()]);
    assert!(initial.load(&passwd).1.fallback);

    fs::write(&passwd, b"").unwrap();
    let (empty, report) = initial.load(&passwd);
    assert!(!report.fallback);
    assert!(report.failure.is_none());
    assert!(empty.paths().is_empty());
    let link = temp.path().join("link");
    symlink(&passwd, &link).unwrap();
    let (retained, report) = empty.load(&link);
    assert!(report.failure.is_some());
    assert!(!report.fallback);
    assert!(retained.paths().is_empty());
}

#[test]
fn file_cap_is_inclusive_and_an_oversize_file_cannot_replace_good_homes() {
    let temp = TempDir::new("home-size");
    let passwd = temp.path().join("passwd");
    let mut bytes = Vec::new();
    entry(&mut bytes, temp.path().as_os_str().as_bytes());
    bytes.resize(DB_MAX_BYTES, b'x');
    fs::write(&passwd, &bytes).unwrap();
    let (homes, report) = Homes::default().load(&passwd);
    assert!(report.failure.is_none());
    assert_eq!(report.dropped_lines, 1);
    assert_eq!(homes.paths().len(), 1);

    fs::write(&passwd, vec![b'x'; DB_MAX_BYTES + 1]).unwrap();
    let (retained, report) = homes.load(&passwd);
    assert!(matches!(report.failure, Some(DbError::TooLarge)));
    assert!(!report.fallback);
    assert_eq!(retained.paths(), homes.paths());
}

// Parser tests use a stand-in resolver; synthetic names never reach the host.
#[test]
fn ignore_ineligible_fields_and_root_aliases_without_losing_bytes() {
    let bytes = b"\n#comment:::::/ignored\nshort\nsvc:::::relative\nsvc:::::////\n\
                  svc:::::/nul\0tail\nsvc:::::/alias\n\xff:::::/dir-\xfe:other";
    let (homes, report) = collect(bytes, |raw| match raw {
        b"/alias" => Some(b"/".to_vec()),
        b"/dir-\xfe" => Some(raw.to_vec()),
        _ => panic!("unexpected resolution: {raw:?}"),
    });
    assert_eq!(report.unresolved, 1);
    assert_eq!(homes.paths(), [b"/dir-\xfe".as_slice()]);
}

#[test]
fn unresolved_entries_do_not_trigger_read_failure_or_fallback() {
    let mut bytes = b"svc:::::/denied\n".to_vec();
    let mut long = b"/long".to_vec();
    long.resize(PATH_MAX_BYTES, b'x');
    entry(&mut bytes, &long);
    let (homes, report) = collect(&bytes, |raw| {
        assert_eq!(raw, b"/denied");
        None
    });
    assert_eq!(report.unresolved, 2);
    assert!(report.failure.is_none());
    assert!(!report.fallback);
    assert!(homes.paths().is_empty());
}

#[test]
fn physical_line_limit_precedes_filtering_and_counts_unterminated_tail() {
    let mut bytes = vec![b'\n'; LINES_MAX - 2];
    bytes.extend_from_slice(b"bad\nsvc:::::/last\n");
    let (homes, report) = collect(&bytes, |raw| Some(raw.to_vec()));
    assert_eq!(report.dropped_lines, 0);
    assert_eq!(homes.paths(), [b"/last".as_slice()]);
    bytes.extend_from_slice(b"#\nsvc:::::/extra");
    let (homes, report) = collect(&bytes, |raw| {
        assert_eq!(raw, b"/last");
        Some(raw.to_vec())
    });
    assert_eq!(report.dropped_lines, 2);
    assert_eq!(homes.paths(), [b"/last".as_slice()]);
}

#[test]
fn overlong_line_does_not_hide_the_next_entry() {
    let mut bytes = b"svc:::::/first:".to_vec();
    bytes.resize(DB_LINE_MAX_BYTES, b'x');
    bytes.extend_from_slice(b"\nsvc:::::/extra:");
    bytes.resize(2 * DB_LINE_MAX_BYTES + 2, b'x');
    bytes.extend_from_slice(b"\nsvc:::::/last\n");
    let (homes, report) = collect(&bytes, |raw| Some(raw.to_vec()));
    assert_eq!(report.dropped_lines, 1);
    assert_eq!(homes.paths(), [b"/first".as_slice(), b"/last".as_slice()]);
}

#[test]
fn aliases_do_not_consume_slots_or_count_as_excess_at_the_limit() {
    let mut bytes = Vec::new();
    entry(&mut bytes, b"/alias");
    for n in 0..HOME_DIRS_MAX {
        entry(&mut bytes, format!("/{n}").as_bytes());
    }
    entry(&mut bytes, b"/alias");
    entry(&mut bytes, b"/extra");
    let (homes, report) = collect(&bytes, |raw| match raw {
        b"/alias" => Some(b"/0".to_vec()),
        _ => Some(raw.to_vec()),
    });
    assert_eq!(homes.paths().len(), HOME_DIRS_MAX);
    assert!(!homes.paths().contains(&b"/extra".as_slice()));
    assert_eq!(report.dropped_homes, 1);
    assert_eq!(report.dropped_lines, 0);
    let mut health = RuleHealth::default();
    report.record(&mut health);
    assert_eq!(health.homes_dropped, 1);
}
