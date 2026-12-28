use std::fmt::Write;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use md5::{Digest, Md5};

use super::*;
use crate::test_support::TempDir;

const STATUS: &str = "Package: example
Status: hold ok installed
Architecture: amd64
Multi-Arch: foreign
Description: test
 Package: not-a-package

Package: libsample
Architecture: amd64
Status: install ok installed
Multi-Arch: same

Package: libsample
Architecture: i386
Status: install ok installed
Multi-Arch: same

Package: removed
Status: deinstall ok config-files
Architecture: all

";

fn frozen() -> checksums::Budget {
    checksums::Budget::new(|_| Duration::ZERO)
}

struct Fixture {
    tmp: TempDir,
    paths: [Candidate<'static>; 6],
    root: OwnedFd,
    base: PathBuf,
    uid: u32,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new("dpkg");
        let base = tmp.path().join("var/lib/dpkg");
        fs::create_dir_all(base.join("info")).unwrap();
        fs::create_dir(base.join("updates")).unwrap();
        for dir in [
            "",
            "var",
            "var/lib",
            "var/lib/dpkg",
            "var/lib/dpkg/info",
            "var/lib/dpkg/updates",
        ] {
            fs::set_permissions(tmp.path().join(dir), Permissions::from_mode(0o700)).unwrap();
        }
        for (name, data) in [
            ("status", STATUS),
            (
                "info/example.list",
                "/.\n/usr/bin/example\n/usr/bin/shared\n",
            ),
            (
                "info/libsample:amd64.list",
                "/usr/bin/sample\n/usr/bin/shared\n",
            ),
            ("info/libsample:i386.list", "/usr/bin/shared\n"),
            ("info/removed.list", "/usr/bin/removed\n/usr/bin/example\n"),
        ] {
            fs::write(base.join(name), data).unwrap();
            fs::set_permissions(base.join(name), Permissions::from_mode(0o600)).unwrap();
        }
        fs::create_dir_all(tmp.path().join("usr/bin")).unwrap();
        fs::create_dir(tmp.path().join("bin")).unwrap();
        let paths = [
            (1, "/usr/bin/example"),
            (2, "/usr/bin/sample"),
            (3, "/usr/bin/shared"),
            (4, "/usr/bin/unowned"),
            (5, "/usr/bin/removed"),
            (6, "/bin/example"),
        ]
        .map(|(pid, path)| {
            let file = tmp.path().join(path.trim_start_matches('/'));
            fs::write(&file, b"sample").unwrap();
            fs::set_permissions(&file, Permissions::from_mode(0o700)).unwrap();
            let observed = Stamp::regular(&File::open(file).unwrap()).unwrap().observed;
            (
                ProcessKey::new(pid, u64::from(pid)),
                path.as_bytes(),
                observed,
            )
        });
        let root = File::open(tmp.path()).unwrap().into();
        Self {
            tmp,
            paths,
            root,
            base,
            uid: rustix::process::geteuid().as_raw(),
        }
    }

    fn sums(&self, contents: &str) -> PathBuf {
        let path = self.base.join("info/example.md5sums");
        let next = path.with_extension("new");
        fs::write(&next, contents).unwrap();
        fs::set_permissions(&next, Permissions::from_mode(0o600)).unwrap();
        fs::rename(next, &path).unwrap();
        path
    }

    fn small_sample(&mut self) {
        fs::write(self.tmp.path().join("usr/bin/sample"), b"ok").unwrap();
        self.paths[1].2 = host_stamp(&self.root, self.paths[1].1).unwrap().observed;
        let manifest = self.base.join("info/libsample:amd64.md5sums");
        fs::write(&manifest, record(b"ok").replace("example", "sample")).unwrap();
        fs::set_permissions(manifest, Permissions::from_mode(0o600)).unwrap();
    }

    fn limited(&self, cache: &mut Cache, count: usize, bytes: u64) -> Owners {
        let mut budget = frozen();
        budget.content = bytes;
        let paths = &self.paths[..count];
        cache
            .lookup(&self.root, self.uid, paths, &mut || false, budget)
            .unwrap()
    }

    fn lookup(&self, cache: &mut Cache) -> Option<Owners> {
        cache.lookup(&self.root, self.uid, &self.paths, &mut || false, frozen())
    }
}

#[test]
fn only_exact_unique_installed_owners_including_multiarch() {
    let fixture = Fixture::new();
    let mut cache = Cache::default();
    let expected = HashMap::from([
        (ProcessKey::new(1, 1), (NameText::from("example"), None)),
        (
            ProcessKey::new(2, 2),
            (NameText::from("libsample:amd64"), None),
        ),
    ]);
    assert_eq!(fixture.lookup(&mut cache).unwrap(), expected);
    let attempted = cache.attempted;
    assert_eq!(fixture.lookup(&mut cache).unwrap(), expected);
    assert_eq!(cache.attempted, attempted);
}

#[test]
fn cached_paths_still_require_the_same_regular_file_without_links() {
    let fixture = Fixture::new();
    let mut cache = Cache::default();
    assert_eq!(fixture.lookup(&mut cache).unwrap().len(), 2);
    let bin = fixture.tmp.path().join("usr/bin");
    fs::rename(bin.join("example"), bin.join("original")).unwrap();
    fs::rename(bin.join("sample"), bin.join("example")).unwrap();
    symlink("example", bin.join("sample")).unwrap();
    assert!(fixture.lookup(&mut cache).unwrap().is_empty());
    fs::rename(&bin, bin.with_file_name("other")).unwrap();
    symlink("other", &bin).unwrap();
    assert!(host_stamp(&fixture.root, b"/usr/bin/example").is_none());
}

fn record(bytes: &[u8]) -> String {
    let mut line = String::new();
    for byte in Md5::digest(bytes) {
        write!(&mut line, "{byte:02x}").unwrap();
    }
    line.push_str("  usr/bin/example\n");
    line
}

#[test]
fn partial_reads_leave_room_for_small_files_and_rotate_even_at_one_byte() {
    let mut f = Fixture::new();
    f.sums(&record(b"other"));
    f.small_sample();
    let (large, small) = (f.paths[0].0, f.paths[1].0);
    let mut cache = Cache::default();
    let first = f.limited(&mut cache, 2, 4);
    assert_eq!(first[&large].1, None);
    assert_eq!(first[&small].1, Some(true));
    let next = f.limited(&mut cache, 2, 4);
    assert_eq!(next[&large].1, Some(false));
    assert_eq!(next[&small].1, Some(true));

    let mut cache = Cache::default();
    for pass in 1..=8 {
        let sums = f.limited(&mut cache, 2, 1);
        assert_eq!(sums[&small].1, (pass >= 4).then_some(true));
        assert_eq!(sums[&large].1, (pass == 8).then_some(false));
    }
}

#[test]
fn partial_hash_requires_unchanged_file_and_trusted_manifest() {
    let mut f = Fixture::new();
    let mut cache = Cache::default();
    let (key, path, _) = f.paths[0];
    f.sums(&record(b"sample"));
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, None);
    let manifest = f.sums(&record(b"edited"));
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, None);
    let exe = f.tmp.path().join("usr/bin/example");
    fs::write(&exe, b"edited").unwrap();
    fs::set_permissions(&exe, Permissions::from_mode(0o750)).unwrap();
    f.paths[0].2 = host_stamp(&f.root, path).unwrap().observed;
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, None);
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, Some(true));
    fs::remove_file(manifest).unwrap();
    assert_eq!(f.limited(&mut cache, 1, 0)[&key].1, None);
    f.sums(&record(b"edited"));
    fs::set_permissions(&exe, Permissions::from_mode(0o722)).unwrap();
    f.paths[0].2 = host_stamp(&f.root, path).unwrap().observed;
    assert_eq!(f.limited(&mut cache, 1, 6)[&key].1, None);
}

#[test]
fn new_paths_keep_progress_but_a_changed_database_resets_it() {
    let f = Fixture::new();
    f.sums(&record(b"sample"));
    let mut cache = Cache::default();
    let key = f.paths[0].0;
    assert_eq!(f.limited(&mut cache, 1, 2)[&key].1, None);
    cache.attempted = None;
    assert_eq!(f.limited(&mut cache, 2, 4)[&key].1, Some(true));
    fs::write(f.base.join("info/example.list"), "/usr/bin/example\n").unwrap();
    cache.attempted = None;
    assert_eq!(f.limited(&mut cache, 1, 2)[&key].1, None);
    assert_eq!(f.limited(&mut cache, 1, 4)[&key].1, Some(true));
}

fn cutoff_after_first_probe() -> checksums::Budget {
    thread_local! {
        static FIRST: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    }
    FIRST.with(|first| first.set(true));
    checksums::Budget::new(|_| {
        if FIRST.with(|first| first.replace(false)) {
            Duration::ZERO
        } else {
            Duration::from_millis(30)
        }
    })
}

#[test]
fn deferred_manifest_after_rescan_preserves_progress_but_reports_unknown() {
    let f = Fixture::new();
    f.sums(&record(b"sample"));
    let key = f.paths[0].0;
    let expanded = [f.paths[0], f.paths[3]];
    for initial in [2, 6] {
        let mut exhausted = frozen();
        exhausted.metadata = 0;
        for budget in [exhausted, cutoff_after_first_probe()] {
            let mut cache = Cache::default();
            let first = f.limited(&mut cache, 1, initial);
            assert_eq!(first[&key].1, (initial == 6).then_some(true));
            cache.attempted = None;
            let skipped = cache
                .lookup(&f.root, f.uid, &expanded, &mut || false, budget)
                .unwrap();
            assert_eq!(skipped[&key].1, None);
            let resumed = f.limited(&mut cache, 1, 6 - initial);
            assert_eq!(resumed[&key].1, Some(true));
        }
    }
}

#[test]
fn deferred_hash_cannot_resume_against_a_replaced_manifest() {
    let f = Fixture::new();
    f.sums(&record(b"sample"));
    let mut cache = Cache::default();
    let key = f.paths[0].0;
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, None);
    cache.attempted = None;
    let budget = cutoff_after_first_probe();
    let expanded = [f.paths[0], f.paths[3]];
    let skipped = cache
        .lookup(&f.root, f.uid, &expanded, &mut || false, budget)
        .unwrap();
    assert_eq!(skipped[&key].1, None);
    f.sums(&record(b"other"));
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, None);
    assert_eq!(f.limited(&mut cache, 1, 3)[&key].1, Some(false));
}

#[test]
fn finished_sums_get_first_use_of_time_but_partials_keep_a_turn() {
    let mut f = Fixture::new();
    f.sums(&record(b"sample"));
    f.small_sample();
    let (large, small) = (f.paths[0].0, f.paths[1].0);
    let mut cache = Cache::default();
    assert_eq!(f.limited(&mut cache, 2, 4)[&small].1, Some(true));
    assert_eq!(f.limited(&mut cache, 2, 1)[&large].1, None);
    let budget = cutoff_after_first_probe();
    let fast = cache
        .lookup(&f.root, f.uid, &f.paths[..2], &mut || false, budget)
        .unwrap();
    assert_eq!(fast[&small].1, Some(true));
    assert_eq!(fast[&large].1, None);

    let mut reserved = checksums::Budget::new(|_| Duration::from_millis(15));
    reserved.content = 3;
    let resumed = cache
        .lookup(&f.root, f.uid, &f.paths[..2], &mut || false, reserved)
        .unwrap();
    assert_eq!(resumed[&small].1, None);
    assert_eq!(resumed[&large].1, Some(true));
}

#[test]
fn work_cutoff_still_validates_finished_comparisons() {
    let mut f = Fixture::new();
    f.sums(&record(b"sample"));
    f.small_sample();
    let mut cache = Cache::default();
    let warm = f.lookup(&mut cache).unwrap();
    let budget = cutoff_after_first_probe();
    let answer = cache
        .lookup(&f.root, f.uid, &f.paths, &mut || false, budget)
        .unwrap();
    // Rotation starts the warm pass at sample; the next path hits the cutoff.
    assert_eq!(answer[&f.paths[1].0].1, Some(true));
    assert_eq!(answer[&f.paths[0].0].1, None);
    assert_eq!(f.lookup(&mut cache).unwrap(), warm);
}

#[test]
fn checksum_tracks_file_changes_and_replaced_package_records() {
    let mut f = Fixture::new();
    let mut cache = Cache::default();
    let (key, path, _) = f.paths[0];
    let alias = ProcessKey::new(7, 7);
    f.paths[5] = (alias, path, f.paths[0].2);
    f.sums(&record(b"sample"));
    let first = f.lookup(&mut cache).unwrap();
    assert_eq!(first[&key].1, Some(true));
    assert_eq!(first[&alias], first[&key]);
    assert_eq!(first[&f.paths[1].0].1, None);
    assert_eq!(f.lookup(&mut cache).unwrap(), first);

    let exe = f.tmp.path().join("usr/bin/example");
    fs::write(&exe, b"edited").unwrap();
    fs::set_permissions(&exe, Permissions::from_mode(0o750)).unwrap();
    f.paths[0].2 = host_stamp(&f.root, path).unwrap().observed;
    let changed = f.lookup(&mut cache).unwrap();
    assert_eq!(changed[&key].1, Some(false));
    assert!(!changed.contains_key(&alias)); // stale sample of the same inode
    let sums = f.sums(&record(b"edited"));
    assert_eq!(f.lookup(&mut cache).unwrap()[&key].1, Some(true));
    fs::remove_file(sums).unwrap();
    assert_eq!(f.lookup(&mut cache).unwrap()[&key].1, None);
}

#[test]
fn invalid_or_untrusted_checksums_never_become_mismatches() {
    let f = Fixture::new();
    let mut cache = Cache::default();
    let mut unknown = || {
        let answer = f.lookup(&mut cache).unwrap();
        assert_eq!(answer[&f.paths[0].0], (NameText::from("example"), None));
    };
    let line = record(b"other");
    for bad in [
        line.repeat(2),
        line.trim_end().to_owned(),
        line.replace("usr/bin", "usr/../bin"),
        line.replace("example", "example2"),
        line.replace("  ", " *"),
        format!("broken\n{line}"),
    ] {
        f.sums(&bad);
        unknown();
    }
    let sums = f.sums(&line);
    fs::set_permissions(&sums, Permissions::from_mode(0o622)).unwrap();
    unknown();
    fs::remove_file(&sums).unwrap();
    symlink("example.list", &sums).unwrap();
    unknown();
}

#[test]
fn late_checksum_cancellation_preserves_owners_and_rejects_an_upgrade_race() {
    let f = Fixture::new();
    let mut cache = Cache::default();
    f.sums(&record(b"sample"));
    let paths = &f.paths[..1];
    let key = paths[0].0;
    let mut lookup = |stop: &mut dyn FnMut() -> bool| {
        cache.lookup(&f.root, f.uid, paths, stop, frozen()).unwrap()[&key].clone()
    };
    assert_eq!(lookup(&mut || false).1, Some(true));
    // Locate the last cancellation point on the warm path without depending
    // on how many records the fixture's database contains.
    let mut checks = 0;
    assert_eq!(
        lookup(&mut || {
            checks += 1;
            false
        })
        .1,
        Some(true)
    );
    let mut left = checks;
    assert_eq!(
        lookup(&mut || {
            left -= 1;
            left == 0
        }),
        (NameText::from("example"), None)
    );
    let mut probe = 0;
    let raced = lookup(&mut || {
        probe += 1;
        if probe == checks {
            f.sums(&record(b"upgrade"));
        }
        false
    });
    assert_eq!(raced.1, None);
    assert_eq!(lookup(&mut || false).1, Some(false));
}

#[test]
fn changed_diversions_invalidate_both_endpoints() {
    let fixture = Fixture::new();
    let mut cache = Cache::default();
    assert_eq!(fixture.lookup(&mut cache).unwrap().len(), 2);
    let file = fixture.base.join("diversions");
    fs::write(&file, "/usr/bin/example\n/usr/bin/sample\n:\n").unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    assert!(fixture.lookup(&mut cache).is_none());
    cache.attempted = None;
    assert!(fixture.lookup(&mut cache).unwrap().is_empty());
    fs::write(&file, "/usr/bin/example\n").unwrap();
    assert!(fixture.lookup(&mut Cache::default()).is_none());
    fs::remove_file(&file).unwrap();
    assert!(fixture.lookup(&mut cache).is_none());
    symlink("status", &file).unwrap();
    assert!(fixture.lookup(&mut Cache::default()).is_none());
}

#[test]
fn cancellation_keeps_previous_window_including_misses() {
    let f = Fixture::new();
    let mut cache = Cache::default();
    let first = [f.paths[0], f.paths[3]];
    let next = [f.paths[1]];
    let lookup = |cache: &mut Cache, paths: &[Candidate<'_>], stop| {
        cache.lookup(&f.root, f.uid, paths, &mut || stop, frozen())
    };
    let owners = lookup(&mut cache, &first, false).unwrap();
    assert!(lookup(&mut cache, &first, true).is_none());
    assert_eq!(lookup(&mut cache, &first, false).unwrap(), owners);
    cache.attempted = None;
    assert_eq!(lookup(&mut cache, &next, false).unwrap().len(), 1);
    cache.attempted = None;
    assert_eq!(lookup(&mut cache, &first, false).unwrap(), owners);
    assert!(cache.attempted.is_none());
}

#[test]
fn in_place_change_to_a_nonmatching_list_can_invalidate_an_owner() {
    let fixture = Fixture::new();
    let mut cache = Cache::default();
    assert_eq!(fixture.lookup(&mut cache).unwrap().len(), 2);
    fs::write(
        fixture.base.join("info/libsample:i386.list"),
        "/usr/bin/example\n",
    )
    .unwrap();
    assert!(fixture.lookup(&mut cache).is_none());
    cache.attempted = None;
    let fresh = fixture.lookup(&mut cache).unwrap();
    assert_eq!(fresh.len(), 1);
    assert!(!fresh.contains_key(&ProcessKey::new(1, 1)));
    fs::write(fixture.base.join("status"), "").unwrap();
    assert!(fixture.lookup(&mut cache).is_none());
}

#[test]
fn no_partial_answers_or_untrusted_database_inputs() {
    let fixture = Fixture::new();
    let base = &fixture.base;
    let lookup = || fixture.lookup(&mut Cache::default());
    assert!(Database::open(&fixture.root, fixture.uid ^ 1).is_none());
    let db = Database::open(&fixture.root, fixture.uid).unwrap();
    assert!(db.scan(Paths::new(), &mut || true).is_none());
    fs::write(base.join("updates/0001"), "pending").unwrap();
    assert!(lookup().is_none());
    fs::remove_file(base.join("updates/0001")).unwrap();
    let list = base.join("info/libsample:i386.list");
    fs::set_permissions(&list, Permissions::from_mode(0o662)).unwrap();
    assert!(lookup().is_none());
    fs::set_permissions(&list, Permissions::from_mode(0o600)).unwrap();
    fs::write(&list, "/usr/bin/incomplete").unwrap();
    assert!(lookup().is_none());
    File::create(&list).unwrap().set_len(MAX_FILE + 1).unwrap();
    assert!(lookup().is_none());
    fs::remove_file(&list).unwrap();
    assert!(lookup().is_none());
    symlink("example.list", &list).unwrap();
    assert!(lookup().is_none());
    fs::rename(base.join("info"), base.join("other")).unwrap();
    symlink("other", base.join("info")).unwrap();
    assert!(Database::open(&fixture.root, fixture.uid).is_none());
}

#[test]
fn reject_incomplete_or_unsafe_status_and_path_inputs() {
    for bad in [
        STATUS.replace("example", "../example"),
        STATUS.replace("amd64", "../bad"),
        STATUS.replace("hold ok installed", "install ok unpacked"),
        STATUS.replace("Package: example", "Package: extra\nPackage: example"),
        STATUS.replace("i386", "amd64"),
        STATUS.trim_end().to_owned(),
    ] {
        assert!(installed(&bad, &mut || false).is_none());
    }
    assert_eq!(
        candidate(&PathText::from("/usr/bin/example")),
        Some(b"/usr/bin/example".as_slice())
    );
    for path in [
        "relative",
        "/bin/../test",
        "/tmp/a (deleted)",
        "/tmp/a\n",
        "/bin//example",
    ] {
        assert!(candidate(&PathText::from(path)).is_none());
    }
    assert!(candidate(&PathText::from_partial_bytes(b"/usr/bin/example")).is_none());
}
