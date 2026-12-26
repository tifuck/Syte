use std::fs;
use std::os::unix::fs::symlink;

use sha2::Digest;
use syte_common::{
    BootId, EventId, FileEvent, FileId, FileMeta, FileRename, HostId, MonoTime, WallTime,
};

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
    for path in [JOB, "/etc/ld.so.preload", "/etc/systemd/system/x.service"] {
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
        "/etc/passwd",
    ] {
        assert!(watched(&PathText::from(path)).is_none(), "{path:?}");
    }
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
