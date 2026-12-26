use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::Ordering;

use sha2::Digest;
use syte_common::{
    BootId, EventId, FileEvent, FileId, FileMeta, FileRename, HostId, MonoTime, WallTime,
};

use super::super::tests::{channels, downloads, rules};
use super::super::{Completion, ScanLimits, Worker, YaraScanner};
use super::*;
use crate::test_support::TempDir;

const JOB: &str = "/etc/cron.d/job";

fn event(payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(1),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(1),
        proc: None,
        payload,
    }
}

fn fixture() -> (TempDir, Files) {
    let root = TempDir::new("live-files");
    fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
    fs::write(root.path().join("etc/cron.d/job"), b"one").unwrap();
    let files = Files::new(root.path());
    (root, files)
}

fn snapshot(root: &TempDir) -> FileEvent {
    snapshot_at(root, JOB)
}

fn snapshot_at(root: &TempDir, path: &str) -> FileEvent {
    let file = File::open(root.path().join(path.strip_prefix('/').unwrap())).unwrap();
    let id = FileIdentity::of(&file).unwrap();
    let stat = file.metadata().unwrap();
    FileEvent {
        path: PathText::from(path),
        id: Some(id.file_id()),
        meta: Some(FileMeta {
            mode: Some(stat.mode()),
            owner: Some(UserId::from_uid(stat.uid())),
            group: Some(GroupId::from_gid(stat.gid())),
            size: id.size(),
            mtime: WallTime::from_unix_nanos(id.mtime_ns().try_into().unwrap()),
            ctime: WallTime::from_unix_nanos(id.ctime_ns().try_into().unwrap()),
        }),
    }
}

fn digest(content: &str) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(content).into())
}

fn observe(files: &mut Files, event: &Event) -> Option<Sha256> {
    let (file, path, id) = files.open(event).unwrap();
    let content = std::io::read_to_string(&file).unwrap();
    assert_eq!(FileIdentity::of(&file).unwrap(), id);
    files.observe(&path, digest(&content))
}

#[test]
fn atomic_replacements_compare_bytes_not_inodes() {
    let (root, mut files) = fixture();
    let mut previous = event(EventPayload::FileWriteClose(snapshot(&root)));
    assert_eq!(observe(&mut files, &previous), None);
    for (bytes, expected) in [("one", None), ("two", Some(digest("one")))] {
        let temp = root.path().join("etc/cron.d/temp");
        fs::write(&temp, bytes).unwrap();
        fs::rename(temp, root.path().join("etc/cron.d/job")).unwrap();
        assert!(files.open(&previous).is_none());
        let target = snapshot(&root);
        let rename = event(EventPayload::FileRenameTo(FileRename {
            path: target.path,
            id: target.id,
            meta: target.meta,
            from: PathText::from("/etc/cron.d/temp"),
        }));
        assert_eq!(observe(&mut files, &rename), expected);
        assert_eq!(observe(&mut files, &rename), None);
        previous = rename;
    }
}

#[test]
fn rename_forgets_only_the_displaced_source_even_without_target_identity() {
    let (_root, mut files) = fixture();
    let source = PathText::from("/etc/cron.d/temp");
    let target = PathText::from(JOB);
    assert_eq!(files.observe(&source, digest("temp")), None);
    assert_eq!(files.observe(&target, digest("old")), None);
    for from in [source.clone(), target.clone()] {
        let rename = event(EventPayload::FileRenameTo(FileRename {
            from,
            path: target.clone(),
            id: None,
            meta: None,
        }));
        files.forget(&rename);
        assert!(files.open(&rename).is_none());
    }
    assert_eq!(files.observe(&source, digest("new")), None);
    assert_eq!(files.observe(&target, digest("new")), Some(digest("old")));
}

#[test]
fn create_requires_a_verified_replacement_at_an_observed_name() {
    let (root, mut files) = fixture();
    let path = "/etc/ld.so.preload";
    let preload = root.path().join("etc/ld.so.preload");
    fs::write(&preload, b"old").unwrap();
    let old = snapshot_at(&root, path);
    let initial = event(EventPayload::FileCreate(old.clone()));
    assert!(files.open(&initial).is_none());
    let write = event(EventPayload::FileWriteClose(old));
    assert_eq!(observe(&mut files, &write), None);

    let temp = root.path().join("etc/temp");
    fs::write(&temp, b"new").unwrap();
    fs::rename(temp, preload).unwrap();
    assert!(files.open(&initial).is_none());
    let new = snapshot_at(&root, path);
    for (id, meta) in [(None, new.meta), (new.id, None)] {
        let mut incomplete = new.clone();
        incomplete.id = id;
        incomplete.meta = meta;
        let create = event(EventPayload::FileCreate(incomplete));
        assert!(files.open(&create).is_none());
    }
    let create = event(EventPayload::FileCreate(new.clone()));
    assert_eq!(observe(&mut files, &create), Some(digest("old")));
    assert_eq!(observe(&mut files, &create), None);
    files.forget(&event(EventPayload::FileDelete(new)));
    assert!(files.open(&create).is_none());
}

#[test]
fn require_content_event_and_exact_identity_and_metadata() {
    let (root, files) = fixture();
    let job = snapshot(&root);
    for payload in [
        EventPayload::FileCreate(job.clone()),
        EventPayload::FileAttrChange(job.clone()),
        EventPayload::FileDelete(job.clone()),
    ] {
        assert!(files.open(&event(payload)).is_none());
    }
    let rejected = |id, meta| {
        let mut target = job.clone();
        target.id = id;
        target.meta = meta;
        let write = event(EventPayload::FileWriteClose(target));
        assert!(files.open(&write).is_none());
    };
    rejected(None, job.meta);
    rejected(Some(FileId::new(0, 0)), job.meta);
    rejected(job.id, None);
    let m = job.meta.unwrap();
    let zero = WallTime::from_unix_nanos(0);
    for meta in [
        FileMeta { size: 0, ..m },
        FileMeta { mtime: zero, ..m },
        FileMeta { ctime: zero, ..m },
        FileMeta { mode: None, ..m },
        FileMeta { owner: None, ..m },
        FileMeta { group: None, ..m },
    ] {
        rejected(job.id, Some(meta));
    }
}

#[test]
fn a_second_hard_link_does_not_remove_system_coverage() {
    let (root, files) = fixture();
    let etc = root.path().join("etc");
    fs::hard_link(etc.join("cron.d/job"), etc.join("backup")).unwrap();
    let write = event(EventPayload::FileWriteClose(snapshot(&root)));
    assert!(files.open(&write).is_some());
}

#[test]
fn links_to_the_right_inode_are_not_a_direct_child() {
    let (root, files) = fixture();
    let etc = root.path().join("etc");
    symlink("cron.d/job", etc.join("ld.so.preload")).unwrap();
    fs::create_dir(etc.join("systemd")).unwrap();
    symlink("../cron.d", etc.join("systemd/system")).unwrap();
    for path in ["/etc/ld.so.preload", "/etc/systemd/system/job"] {
        let mut job = snapshot(&root);
        job.path = PathText::from(path);
        let write = event(EventPayload::FileWriteClose(job));
        assert!(files.open(&write).is_none());
    }
}

#[test]
fn only_complete_exact_names_in_scope() {
    for path in [
        JOB,
        "/etc/ld.so.preload",
        "/etc/systemd/system/x.service",
        "/etc/crontab",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/profile.d/script.sh",
    ] {
        assert!(watched(&PathText::from(path)).is_some());
        assert!(watched(&PathText::from_partial_bytes(path.as_bytes())).is_none());
    }
    for path in [
        "etc/cron.d/job",
        "//etc/cron.d/job",
        "/etc/cron.d/",
        "/etc/cron.d/.",
        "/etc/cron.d/..",
        "/etc/cron.d//job",
        "/etc/cron.d/job\0other",
        "/etc/cron.d/../ld.so.preload",
        "/etc/systemd/system/a/b",
        "/etc/ld.so.preload.bak",
        "/etc/crontab.prev",
        "/etc/profile.d/subdir/script.sh",
        "/etc/profile.d/../profile",
        "/etc/bash.bashrc.bak",
        "/etc/passwd",
    ] {
        assert!(watched(&PathText::from(path)).is_none(), "{path:?}");
    }
}

#[test]
fn first_system_creates_scan_only_explicit_targets_without_seeding_fim() {
    let (root, files) = fixture();
    fs::create_dir(root.path().join("etc/profile.d")).unwrap();
    let (mut live, jobs, _done) = channels();
    let mut worker = Worker {
        files,
        ..Worker::default()
    };
    for path in [
        "/etc/crontab",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/profile.d/script.sh",
    ] {
        let target = root.path().join(path.strip_prefix('/').unwrap());
        fs::write(&target, "one").unwrap();
        let file = snapshot_at(&root, path);
        live.submit_file(&event(EventPayload::FileCreate(file.clone())));
        let job = jobs.try_recv().unwrap();
        let item = worker.check(&live.shared, job, None, None).unwrap();
        assert!(item.check_ioc);
        assert_eq!(item.digest, digest("one"));
        assert_eq!(item.previous, None);
        assert!(!worker.files.has_baseline(&file.path));
        fs::write(target, "two!").unwrap();
        let write = event(EventPayload::FileWriteClose(snapshot_at(&root, path)));
        live.submit_file(&write);
        let job = jobs.try_recv().unwrap();
        let item = worker.check(&live.shared, job, None, None).unwrap();
        assert_eq!(item.previous, None);
        assert!(worker.files.has_baseline(&file.path));
    }
    for path in [JOB, "/etc/ld.so.preload", "/etc/profile.d/script.bak"] {
        assert!(!first_create(&PathText::from(path)));
    }
}

const DOWNLOAD: &str = "/home/<user>/Downloads/file.sh";

#[test]
fn downloads_require_exact_nontruncated_components() {
    assert!(download(&PathText::from_partial_bytes(DOWNLOAD.as_bytes())).is_none());
    for path in [
        "/home//Downloads/file.sh",
        "/home/../Downloads/file.sh",
        "/home/<user>/Downloads/..",
        "/home/<user>/Downloads/../.bashrc",
        "/home/<user>/Downloads/alias\0file",
        "/home/<user>/Downloads/subdir/file",
        "/home/<user>/Downloads/file.partial",
    ] {
        assert!(download(&PathText::from(path)).is_none(), "{path:?}");
    }
}

fn home_fixture() -> (TempDir, Files) {
    let (root, mut files) = fixture();
    let uid = root.path().metadata().unwrap().uid();
    // The fixture owner plays both roles without chown or real accounts.
    files.system_uid = uid;
    files.user_uids = uid..=uid;
    let base = root.path();
    fs::create_dir_all(base.join("home/<user>/Downloads")).unwrap();
    for dir in ["", "etc", "home", "home/<user>", "home/<user>/Downloads"] {
        fs::set_permissions(base.join(dir), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let passwd = base.join("etc/passwd");
    let record = format!("<user>:x:{uid}:1::/home/<user>:/bin/sh\n");
    fs::write(&passwd, record).unwrap();
    fs::set_permissions(passwd, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(base.join("home/<user>/Downloads/file.sh"), "unit marker").unwrap();
    (root, files)
}

#[test]
fn moved_and_closed_downloads_hash_and_match_without_fim_and_stale_metadata_misses() {
    let (root, files) = home_fixture();
    let (mut live, jobs, done) = downloads();
    let mut worker = Worker {
        files,
        ..Worker::default()
    };
    let rules = rules();
    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
    let file = snapshot_at(&root, DOWNLOAD);
    let create = event(EventPayload::FileCreate(file.clone()));
    let close = event(EventPayload::FileWriteClose(file.clone()));
    for payload in [&create, &close] {
        live.submit_file(payload);
        let job = jobs.try_recv().unwrap();
        let slot = job.slot;
        let item = worker.check(&live.shared, job, Some(&rules), Some(&mut scanner));
        assert!(done.try_send(Completion { slot, item }).is_ok());
        let result = live.drain().pop().unwrap();
        assert_eq!(result.digest, digest("unit marker"));
        assert_eq!(result.hits[0].rule(), "fixture");
        assert!(result.check_ioc);
        assert_eq!(result.previous, None);
        assert!(!worker.files.has_baseline(&file.path));
    }
    live.submit_file(&close);
    let target = root.path().join("home/<user>/Downloads/file.sh");
    fs::set_permissions(target, fs::Permissions::from_mode(0o500)).unwrap();
    let job = jobs.try_recv().unwrap();
    let slot = job.slot;
    let item = worker.check(&live.shared, job, None, None);
    assert!(item.is_none());
    assert!(done.try_send(Completion { slot, item }).is_ok());
    assert!(live.drain().is_empty());
    let stats = &live.shared.stats;
    assert_eq!(stats.download_checked.load(Ordering::Relaxed), 2);
    assert_eq!(stats.download_missed.load(Ordering::Relaxed), 1);
}

#[test]
fn unavailable_scanner_counts_one_live_miss_but_a_verified_download() {
    let (root, files) = home_fixture();
    let (mut live, jobs, done) = downloads();
    let mut worker = Worker {
        files,
        ..Worker::default()
    };
    let rules = rules();
    let close = event(EventPayload::FileWriteClose(snapshot_at(&root, DOWNLOAD)));
    live.submit_file(&close);
    let job = jobs.try_recv().unwrap();
    let slot = job.slot;
    let item = worker.check(&live.shared, job, Some(&rules), None);
    assert!(done.try_send(Completion { slot, item }).is_ok());
    let result = live.drain().pop().unwrap();
    assert_eq!(result.digest, digest("unit marker"));
    assert!(result.check_ioc);
    assert!(result.hits.is_empty());
    let stats = &live.shared.stats;
    assert_eq!(stats.missed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.download_checked.load(Ordering::Relaxed), 1);
    assert_eq!(stats.download_missed.load(Ordering::Relaxed), 0);
}

#[test]
fn download_rechecks_the_home_root_and_rejects_replacements() {
    let (root, files) = home_fixture();
    let close = event(EventPayload::FileWriteClose(snapshot_at(&root, DOWNLOAD)));
    let uid = files.system_uid;
    let [original, _, _] = files.download_dirs(b"<user>", uid).unwrap();
    let [again, _, _] = files.download_dirs(b"<user>", uid).unwrap();
    assert!(same_dir(&original, &again));
    assert!(files.open_download(&close).is_some());

    let base = root.path().join("home");
    fs::set_permissions(&base, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(files.open_download(&close).is_none());
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    let old = root.path().join("old");
    fs::rename(&base, &old).unwrap();
    symlink("old", &base).unwrap();
    assert!(files.open_download(&close).is_none());
    fs::remove_file(&base).unwrap();
    fs::create_dir(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(old.join("<user>"), base.join("<user>")).unwrap();
    let [replacement, _, _] = files.download_dirs(b"<user>", uid).unwrap();
    assert!(same_mount(&original, &replacement));
    assert!(!same_dir(&original, &replacement));
}

#[test]
fn download_requires_trusted_account_and_single_direct_link() {
    let (root, files) = home_fixture();
    let file = snapshot_at(&root, DOWNLOAD);
    let close = event(EventPayload::FileWriteClose(file.clone()));
    assert!(files.open_download(&close).is_some());
    let base = root.path();
    let dir = base.join("home/<user>/Downloads");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(files.open_download(&close).is_none());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink("file.sh", dir.join("alias")).unwrap();
    let mut alias = file;
    alias.path = PathText::from("/home/<user>/Downloads/alias");
    let alias = event(EventPayload::FileCreate(alias));
    assert!(files.open_download(&alias).is_none());
    fs::hard_link(dir.join("file.sh"), base.join("home/<user>/.profile")).unwrap();
    let linked = event(EventPayload::FileWriteClose(snapshot_at(&root, DOWNLOAD)));
    assert!(files.open_download(&linked).is_none());
    fs::remove_file(base.join("home/<user>/.profile")).unwrap();
    let close = event(EventPayload::FileWriteClose(snapshot_at(&root, DOWNLOAD)));
    assert!(files.open_download(&close).is_some());
    let passwd = base.join("etc/passwd");
    let uid = files.system_uid;
    let other = uid.wrapping_add(1);
    let record = format!("<user>:x:{uid}:1::/home/<user>:/bin/sh\n");
    for invalid in [
        format!("<user>:x:{other}:1::/home/<user>:/bin/sh\n"),
        format!("<user>:x:{uid}:1::/home/../<user>:/bin/sh\n"),
        record.repeat(2),
    ] {
        fs::write(&passwd, invalid).unwrap();
        assert!(files.open_download(&close).is_none());
    }
    fs::write(&passwd, record).unwrap();
    fs::set_permissions(passwd, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(files.open_download(&close).is_none());
}

#[test]
fn full_baseline_preserves_changes_and_delete_resets_one_name() {
    let (_root, mut files) = fixture();
    let first = digest("first");
    let next = digest("next");
    for i in 0..MAX_PATHS {
        let path = PathText::from(format!("/etc/cron.d/{i}").as_str());
        assert_eq!(files.observe(&path, first), None);
    }
    let extra = PathText::from(JOB);
    assert_eq!(files.observe(&extra, first), None);
    assert_eq!(files.baseline.len(), MAX_PATHS);
    let path = PathText::from("/etc/cron.d/0");
    assert_eq!(files.observe(&path, next), Some(first));
    let target = FileEvent {
        path: path.clone(),
        id: None,
        meta: None,
    };
    files.forget(&event(EventPayload::FileCreate(target.clone())));
    assert_eq!(files.observe(&path, first), Some(next));
    files.forget(&event(EventPayload::FileDelete(target)));
    assert_eq!(files.baseline.len(), MAX_PATHS - 1);
    assert_eq!(files.observe(&path, next), None);
    assert_eq!(files.observe(&path, first), Some(next));
}
