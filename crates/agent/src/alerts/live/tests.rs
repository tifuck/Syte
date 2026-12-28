use std::fs;
use std::io::{Seek, SeekFrom};

use sha2::Digest;
use syte_common::{
    Argv, BootId, Config, EventId, Exec, FileEvent, FileMeta, FileRename, GroupId, HostId,
    MonoTime, UserId, WallTime,
};
use syte_engine::yara::{RuleSource, compile};
use syte_trusted_files::config_file::Origin;

use super::*;
use crate::rules::Rules;
use crate::test_support::TempDir;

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

fn exec_event() -> Event {
    event(EventPayload::ProcessExec(Exec {
        argv: Argv::from_args(std::iter::empty::<&str>()),
        requested_path: None,
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    }))
}

pub(super) fn channels() -> (Live, Receiver<Job>, SyncSender<Completion>) {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    Live::channels(Arc::new(state), Arc::default())
}

pub(super) fn downloads() -> (Live, Receiver<Job>, SyncSender<Completion>) {
    let config = Config::from_toml_str("[agent]\nscan_downloads = true\n").unwrap();
    let state = ConfigState::new(config, Origin::File, Rules::empty());
    Live::channels(Arc::new(state), Arc::default())
}

pub(super) fn rules() -> Arc<YaraRules> {
    let source = RuleSource {
        name: "fixture.yar",
        bytes: br#"rule fixture { strings: $a = "unit marker" condition: $a }"#,
    };
    Arc::new(compile(&[source]).unwrap())
}

fn digest(bytes: &[u8]) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(bytes).into())
}

#[test]
fn stalled_worker_reserves_file_slots_and_shutdown_does_not_join_it() {
    let tmp = TempDir::new("live-stall");
    let path = tmp.path().join("fixture");
    fs::write(&path, b"fixture").unwrap();
    let file = File::open(path).unwrap();
    let identity = FileIdentity::of(&file).unwrap();
    let (mut live, jobs, _done) = channels();
    let mut checked = Checked {
        event: exec_event(),
        path: PathText::from("/not/opened"),
        file_id: identity.file_id(),
        digest: digest(b"fixture"),
        pinned: None,
    };
    for _ in 0..=crate::alerts::exec_ioc::PENDING_MAX {
        checked.pinned = Some((file.try_clone().unwrap(), identity));
        live.submit_exec(&mut checked);
        assert!(checked.pinned.is_none());
    }
    assert_eq!(live.pending, crate::alerts::exec_ioc::PENDING_MAX);
    assert_eq!(live.shared.stats.saturated.load(Ordering::Relaxed), 1);
    let delete = event(EventPayload::FileDelete(FileEvent {
        path: PathText::from("/etc/cron.d/unit"),
        id: None,
        meta: None,
    }));
    for _ in 0..=FILE_RESERVE {
        live.submit_file(&delete);
    }
    assert_eq!(live.pending, PENDING_MAX);
    assert_eq!(live.shared.stats.saturated.load(Ordering::Relaxed), 2);
    let mut worker = Worker::default();
    assert_eq!(worker.next(&jobs).unwrap().event, delete);
    assert!(live.drain().is_empty());
    assert_eq!(live.wait(), Some(POLL));
    let start = Instant::now();
    assert!(live.finish().is_empty());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(live.shared.stop.load(Ordering::Relaxed));
    assert_eq!(live.wait(), None);
    assert_eq!(
        live.shared.stats.abandoned.load(Ordering::Relaxed),
        PENDING_MAX as u64
    );
}

#[test]
fn unverified_rename_still_forgets_source_and_only_complete_creates_queue() {
    let (mut live, jobs, _done) = channels();
    let mut worker = Worker::default();
    let from = PathText::from("/etc/cron.d/unit");
    let path = PathText::from("/etc/ld.so.preload");
    let first = digest(b"first");
    let next = digest(b"next");
    assert_eq!(worker.files.observe(&from, first), None);
    assert_eq!(worker.files.observe(&path, first), None);
    live.submit_file(&event(EventPayload::FileRenameTo(FileRename {
        from: from.clone(),
        path: path.clone(),
        id: None,
        meta: None,
    })));
    let job = jobs.try_recv().unwrap();
    assert!(worker.check(&live.shared, job, None, None).is_none());
    assert_eq!(worker.files.observe(&from, next), None);
    assert_eq!(worker.files.observe(&path, next), Some(first));

    let mut create = FileEvent {
        path,
        id: Some(FileId::new(1, 2)),
        meta: None,
    };
    live.submit_file(&event(EventPayload::FileCreate(create.clone())));
    assert!(jobs.try_recv().is_err());
    create.meta = Some(meta());
    let verified = event(EventPayload::FileCreate(create));
    live.submit_file(&verified);
    assert_eq!(jobs.try_recv().unwrap().event, verified);
}

fn meta() -> FileMeta {
    FileMeta {
        mode: Some(0o100600),
        owner: Some(UserId::from_uid(0)),
        group: Some(GroupId::from_gid(0)),
        size: 1,
        mtime: WallTime::from_unix_nanos(1),
        ctime: WallTime::from_unix_nanos(1),
    }
}

#[test]
fn initial_creates_do_not_count_as_misses_or_fill_the_write_reserve() {
    let (mut live, jobs, done) = channels();
    let file = FileEvent {
        path: PathText::from("/etc/cron.d/new"),
        id: Some(FileId::new(1, 2)),
        meta: Some(meta()),
    };
    let create = event(EventPayload::FileCreate(file.clone()));
    for _ in 0..=CREATE_MAX {
        live.submit_file(&create);
    }
    assert_eq!(live.pending, CREATE_MAX);
    assert_eq!(live.shared.stats.saturated.load(Ordering::Relaxed), 1);
    let write = event(EventPayload::FileWriteClose(file));
    for _ in CREATE_MAX..PENDING_MAX {
        live.submit_file(&write);
    }
    assert_eq!(live.pending, PENDING_MAX);
    let mut worker = Worker::default();
    let job = worker.next(&jobs).unwrap();
    assert_eq!(job.event, create);
    let item = worker.check(&live.shared, job, None, None);
    assert!(item.is_none());
    assert_eq!(live.shared.stats.missed.load(Ordering::Relaxed), 0);
    let result = Completion {
        slot: Slot::Create,
        item,
    };
    assert!(done.try_send(result).is_ok());
    assert!(live.drain().is_empty());
    live.submit_file(&create);
    assert_eq!(live.pending, PENDING_MAX);
    assert_eq!(live.creates, CREATE_MAX);
    assert_eq!(live.shared.stats.saturated.load(Ordering::Relaxed), 1);
}

#[test]
fn downloads_require_opt_in_and_never_use_the_system_reserve() {
    let create = |path: &str| {
        event(EventPayload::FileCreate(FileEvent {
            path: PathText::from(path),
            id: Some(FileId::new(1, 2)),
            meta: Some(meta()),
        }))
    };
    let moved = create("/home/<user>/Downloads/file.sh");
    let (mut disabled, ignored, _done) = channels();
    disabled.submit_file(&moved);
    assert!(ignored.try_recv().is_err());
    assert_eq!(disabled.wait(), None);

    let (mut live, jobs, done) = downloads();
    for path in [
        "/home/<user>/Downloads/a.CRDOWNLOAD",
        "/home/<user>/Downloads/a.part",
        "/home/<user>/Downloads/subdir/file",
        "/home/<user>/.ssh/authorized_keys",
        "/home/<user>/.ssh/id_ed25519",
        "/home/<user>/.profile",
        "/home/<user>/.config/autostart/example.desktop",
        "/home/<user>/.config/systemd/user/example.service",
    ] {
        live.submit_file(&create(path));
    }
    assert_eq!(live.pending, 0);
    for _ in 0..=DOWNLOAD_MAX {
        live.submit_file(&moved);
    }
    assert_eq!(live.downloads, DOWNLOAD_MAX);
    assert_eq!(live.creates, 0);
    let stats = Arc::clone(&live.shared.stats);
    assert_eq!(stats.download_saturated.load(Ordering::Relaxed), 1);
    let mut worker = Worker::default();
    let mut job = jobs.try_recv().unwrap();
    job.slot = Slot::Download(Instant::now());
    let slot = job.slot;
    let item = worker.check(&live.shared, job, None, None);
    assert!(item.is_none());
    assert!(done.try_send(Completion { slot, item }).is_ok());
    assert!(live.drain().is_empty());
    assert_eq!(stats.download_missed.load(Ordering::Relaxed), 1);
    live.submit_file(&moved);
    for _ in 0..CREATE_MAX {
        live.submit_file(&create("/etc/profile"));
    }
    let delete = event(EventPayload::FileDelete(FileEvent {
        path: PathText::from("/etc/crontab"),
        id: None,
        meta: None,
    }));
    for _ in CREATE_MAX..PENDING_MAX {
        live.submit_file(&delete);
    }
    assert_eq!(live.pending, PENDING_MAX + DOWNLOAD_MAX);
    assert_eq!(live.creates, CREATE_MAX);
    assert!(matches!(worker.next(&jobs).unwrap().slot, Slot::Create));
    drop(done);
    assert!(live.drain().is_empty());
    assert_eq!(live.wait(), None);
    assert_eq!(live.downloads, 0);
    assert_eq!(stats.download_checked.load(Ordering::Relaxed), 0);
    assert_eq!(
        stats.download_missed.load(Ordering::Relaxed),
        DOWNLOAD_MAX as u64 + 1
    );
}

#[test]
fn a_full_download_queue_cannot_delay_or_displace_later_execs() {
    let (mut live, jobs, _done) = downloads();
    let moved = event(EventPayload::FileCreate(FileEvent {
        path: PathText::from("/home/<user>/Downloads/file.sh"),
        id: Some(FileId::new(1, 2)),
        meta: Some(meta()),
    }));
    for _ in 0..DOWNLOAD_MAX {
        live.submit_file(&moved);
    }
    let tmp = TempDir::new("live-priority");
    let path = tmp.path().join("fixture");
    fs::write(&path, b"fixture").unwrap();
    let file = File::open(path).unwrap();
    let identity = FileIdentity::of(&file).unwrap();
    for _ in 0..EXEC_MAX {
        live.submit_exec(&mut Checked {
            event: exec_event(),
            path: PathText::from("/not/opened"),
            file_id: identity.file_id(),
            digest: digest(b"fixture"),
            pinned: Some((file.try_clone().unwrap(), identity)),
        });
    }
    assert_eq!(live.pending, EXEC_MAX + DOWNLOAD_MAX);
    let mut worker = Worker::default();
    for _ in 0..EXEC_MAX {
        assert!(matches!(worker.next(&jobs).unwrap().slot, Slot::Exec));
    }
    assert_eq!(worker.next(&jobs).unwrap().event, moved);
}

#[test]
fn only_the_same_rules_and_digest_can_reuse_a_clean_check() {
    let first = rules();
    let second = rules();
    let mut clean = Clean::default();
    let original = digest(b"original");
    clean.remember(original, &first);
    assert!(clean.current(&Arc::clone(&first)));
    assert!(clean.digests.contains(&original));
    assert!(!clean.current(&second));
    clean.remember(digest(b"other"), &second);
    assert!(!clean.digests.contains(&original));
    for i in 0..=CACHE_MAX {
        clean.remember(digest(&i.to_le_bytes()), &second);
    }
    assert!(clean.digests.len() <= CACHE_MAX);
    drop(second);
    assert!(clean.rules.upgrade().is_none());
}

#[test]
fn only_a_stable_watched_file_keeps_a_completed_hash_after_yara_timeout() {
    let tmp = TempDir::new("live-timeout");
    let path = tmp.path().join("fixture");
    let bytes = b"unit marker";
    fs::write(&path, bytes).unwrap();
    let file = File::open(&path).unwrap();
    let identity = FileIdentity::of(&file).unwrap();
    let mut worker = Worker::default();
    let stats = Stats::default();
    let timeout = |digest| {
        Some(YaraVerdict::TimedOut {
            digest,
            generation: 1,
        })
    };
    let expected = digest(bytes);
    let result = worker.scan(&file, identity, None, &stats, |_| timeout(Some(expected)));
    assert_eq!(result, Some((expected, Vec::new(), None)));
    assert_eq!(stats.missed.load(Ordering::Relaxed), 1);
    let exec = worker.scan(&file, identity, Some(expected), &stats, |_| {
        timeout(Some(expected))
    });
    assert!(exec.is_none());
    let incomplete = worker.scan(&file, identity, None, &stats, |_| timeout(None));
    assert!(incomplete.is_none());
    let clean = |_: &File| {
        Some(YaraVerdict::Clean {
            digest: expected,
            identity,
            generation: 7,
        })
    };
    assert_eq!(
        worker.scan(&file, identity, None, &stats, clean),
        Some((expected, Vec::new(), Some(7)))
    );
    assert!(
        worker
            .scan(&file, identity, Some(digest(b"other")), &stats, clean)
            .is_none()
    );
    let changed = worker.scan(&file, identity, None, &stats, |_| {
        fs::write(&path, b"different size").unwrap();
        timeout(Some(expected))
    });
    assert!(changed.is_none());
}

#[test]
fn yara_failure_counts_a_miss_only_when_fallback_returns_a_verified_digest() {
    let tmp = TempDir::new("live-fallback");
    let path = tmp.path().join("fixture");
    fs::write(&path, b"fixture").unwrap();
    let file = File::open(&path).unwrap();
    let identity = FileIdentity::of(&file).unwrap();
    let mut worker = Worker::default();
    let stats = Stats::default();
    let failed = || Some(YaraVerdict::Failed("synthetic failure".into()));
    let fallback = worker.scan(&file, identity, None, &stats, |_| failed());
    assert_eq!(fallback, Some((digest(b"fixture"), Vec::new(), None)));
    assert_eq!(stats.missed.load(Ordering::Relaxed), 1);

    // An invalid fallback returns None; only Worker::check counts that miss.
    let changed = worker.scan(&file, identity, None, &stats, |_| {
        fs::write(&path, b"different size").unwrap();
        failed()
    });
    assert!(changed.is_none());
    assert_eq!(stats.missed.load(Ordering::Relaxed), 1);
}

#[test]
fn positional_scan_rejects_changed_files_and_never_reuses_skips_or_hits() {
    let tmp = TempDir::new("live-read");
    let path = tmp.path().join("fixture");
    let bytes = b"unit marker";
    fs::write(&path, bytes).unwrap();
    let mut file = File::open(&path).unwrap();
    let identity = FileIdentity::of(&file).unwrap();
    file.seek(SeekFrom::Start(3)).unwrap();
    let rules = rules();
    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
    let mut worker = Worker::default();
    let (live, _jobs, _done) = channels();
    let text = Path::new("/etc/cron.d/unit");
    let expected = digest(bytes);
    // A non-target still gets a verified digest on the watched-file path.
    let stats = &live.shared.stats;
    let result = worker.scan(&file, identity, None, stats, |f| {
        Some(scanner.scan(text, f))
    });
    assert_eq!(result, Some((expected, Vec::new(), None)));
    let limits = ScanLimits {
        max_bytes: SCAN_MAX_BYTES,
        timeout: Duration::ZERO,
    };
    let mut expired = YaraScanner::new(&rules, limits).unwrap();
    let script = Path::new("fixture.sh");
    let timeout = worker.scan(&file, identity, Some(expected), stats, |f| {
        Some(expired.scan(script, f))
    });
    assert!(timeout.is_none());
    let (_, hits, generation) = worker
        .scan(&file, identity, Some(expected), stats, |f| {
            Some(scanner.scan(script, f))
        })
        .unwrap();
    assert!(!hits.is_empty());
    assert_eq!(generation, Some(rules.generation()));
    let mut check = |name: &str, want| {
        let job = Job {
            slot: Slot::Exec,
            event: exec_event(),
            exec: Some((
                file.try_clone().unwrap(),
                PathText::from(name),
                identity,
                want,
            )),
        };
        worker.check(&live.shared, job, Some(&rules), Some(&mut scanner))
    };
    assert!(check("fixture.txt", expected).is_none());
    assert!(check("fixture.sh", digest(b"different")).is_none());
    for _ in 0..2 {
        let item = check("fixture.sh", expected).unwrap();
        assert_eq!(item.hits[0].rule(), "fixture");
        assert!(Arc::ptr_eq(item.yara.as_ref().unwrap(), &rules));
        assert!(!item.check_ioc);
        assert_eq!(item.previous, None);
    }
    fs::write(&path, b"unit marker changed").unwrap();
    assert!(check("fixture.sh", digest(b"unit marker changed")).is_none());
    assert_eq!(file.stream_position().unwrap(), 3);
    assert!(live.shared.clean.lock().unwrap().digests.is_empty());
}
