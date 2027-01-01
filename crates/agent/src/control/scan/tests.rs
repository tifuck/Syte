use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;

use sha2::Digest;
use syte_engine::ioc::{IocSetBuilder, open_regular, parse_list};
use syte_engine::rules::Source;
use syte_engine::yara::{RuleSource, compile};

use super::*;
use crate::test_support::TempDir;

const MARKER: &[u8] = b"#!/bin/sh\necho syte-scan-marker\n";
const KNOWN_BAD: &[u8] = b"generated known-bad fixture\n";

fn hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn ioc_set() -> Arc<IocSet> {
    ioc_set_for(KNOWN_BAD)
}

fn ioc_list(bytes: &[u8]) -> String {
    format!(
        "#ioc-list 1\n#type: sha256\n#id: local-scan\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{} Fixture\n",
        hex(bytes)
    )
}

fn ioc_set_for(bytes: &[u8]) -> Arc<IocSet> {
    let text = ioc_list(bytes);
    let mut builder = IocSetBuilder::new();
    builder.add(parse_list(Source::Local, "scan.ioc.txt", text.as_bytes()));
    Arc::new(builder.finish().into_set())
}

fn yara_rules() -> YaraRules {
    let rule = b"rule marker { strings: $a = \"syte-scan-marker\" condition: $a }";
    compile(&[RuleSource {
        name: "demo.yar",
        bytes: rule,
    }])
    .unwrap()
}

struct Scan {
    files: Vec<ScanFile>,
    stopped: Option<&'static str>,
    counts: Counts,
    complete: bool,
}

fn checks(file: &ScanFile) -> (&str, &str) {
    (
        file.ioc_check.as_ref().unwrap().as_str(),
        file.yara_check.as_ref().unwrap().as_str(),
    )
}

impl Scan {
    fn of(&self, path: &Path) -> &ScanFile {
        let shown = PathText::from_bytes(path.as_os_str().as_bytes());
        self.files
            .iter()
            .find(|f| f.path == shown)
            .unwrap_or_else(|| panic!("{} not reported: {:?}", path.display(), self.files))
    }

    /// Outcome and reason of `path`.
    fn result(&self, path: &Path) -> (String, Option<String>) {
        let file = self.of(path);
        (
            file.outcome.as_str().to_owned(),
            file.reason.as_ref().map(|r| r.as_str().to_owned()),
        )
    }
}

fn test_walk<'a>(
    bounds: ScanBounds,
    alerts: Option<&'a ScanAlerts>,
    stop: &'a AtomicBool,
    ioc: &'a Arc<IocSet>,
    rules: Option<&'a YaraRules>,
) -> Walk<'a> {
    Walk::new(bounds, Instant::now(), stop, alerts, ioc, rules, &|_, _| {}).unwrap()
}

fn scan_with(
    path: &Path,
    bounds: ScanBounds,
    alerts: Option<&ScanAlerts>,
    stop: bool,
) -> Result<Scan, (ErrorCode, String)> {
    let ioc = ioc_set();
    let rules = yara_rules();
    let stop = AtomicBool::new(stop);
    let mut walk = test_walk(bounds, alerts, &stop, &ioc, Some(&rules));
    walk.root(path)?;
    Ok(Scan {
        complete: walk.complete(),
        files: walk.files,
        stopped: walk.stopped,
        counts: walk.summary,
    })
}

fn scan(path: &Path) -> Scan {
    scan_with(path, ScanBounds::default(), None, false).unwrap()
}

fn outcome(outcome: &str, reason: Option<&str>) -> (String, Option<String>) {
    (outcome.to_owned(), reason.map(str::to_owned))
}

#[test]
fn matches_clean_files_and_skips_are_reported_distinctly() {
    let tmp = TempDir::new("scan-kinds");
    let dir = tmp.path();
    fs::write(dir.join("bad.bin"), KNOWN_BAD).unwrap();
    fs::write(dir.join("marker.sh"), MARKER).unwrap();
    fs::write(dir.join("clean.sh"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::write(dir.join("notes.txt"), b"not a YARA target\n").unwrap();
    fs::File::create(dir.join("big.sh"))
        .unwrap()
        .set_len(SCAN_MAX_BYTES + 1)
        .unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join("fifo"),
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let _socket = UnixListener::bind(dir.join("socket")).unwrap();
    symlink(dir.join("marker.sh"), dir.join("link")).unwrap();
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/locked.sh"), MARKER).unwrap();
    fs::set_permissions(dir.join("sub/locked.sh"), fs::Permissions::from_mode(0o000)).unwrap();

    let result = scan(dir);
    assert!(!result.complete);
    let bad = result.of(&dir.join("bad.bin"));
    assert_eq!(checks(bad), ("checked", "not_target"));
    assert_eq!(bad.outcome.as_str(), "matched");
    assert_eq!(bad.sha256.map(|d| d.to_string()), Some(hex(KNOWN_BAD)));
    assert_eq!(
        bad.matches.items(),
        [NameText::from("ioc:local-scan")].as_slice()
    );
    let marker = result.of(&dir.join("marker.sh"));
    assert_eq!(marker.outcome.as_str(), "matched");
    assert_eq!(checks(marker), ("checked", "checked"));
    assert_eq!(
        marker.matches.items(),
        [NameText::from("yara:demo:marker")].as_slice()
    );
    for clean in ["clean.sh", "notes.txt"] {
        assert_eq!(
            result.result(&dir.join(clean)),
            outcome("clean", None),
            "{clean}"
        );
        let file = result.of(&dir.join(clean));
        assert!(file.sha256.is_some());
        let yara = if clean == "clean.sh" {
            "checked"
        } else {
            "not_target"
        };
        assert_eq!(checks(file), ("checked", yara));
    }
    for (name, reason) in [
        ("big.sh", "too_large"),
        ("fifo", "special"),
        ("socket", "special"),
        ("link", "symlink"),
    ] {
        assert_eq!(checks(result.of(&dir.join(name))), ("skipped", "skipped"));
        assert_eq!(
            result.result(&dir.join(name)),
            outcome("skipped", Some(reason)),
            "{name}"
        );
    }
    if !rustix::process::geteuid().is_root() {
        assert_eq!(
            result.result(&dir.join("sub/locked.sh")),
            outcome("skipped", Some("unreadable"))
        );
    }
    // Sorted by name per directory, the subdirectory's entries in place.
    let names: Vec<String> = result
        .files
        .iter()
        .map(|f| f.path.to_string()[dir.as_os_str().len() + 1..].to_owned())
        .collect();
    assert_eq!(
        names,
        [
            "bad.bin",
            "big.sh",
            "clean.sh",
            "fifo",
            "link",
            "marker.sh",
            "notes.txt",
            "socket",
            "sub/locked.sh"
        ]
    );
    assert_eq!(result.stopped, None);
    assert_eq!(
        (result.counts.matched, result.counts.clean),
        (2, 2),
        "{:?}",
        result.counts
    );
    let mut read = KNOWN_BAD.len() + MARKER.len() + 21 + 18;
    if rustix::process::geteuid().is_root() {
        read += MARKER.len();
    }
    assert_eq!(result.counts.bytes, u64::try_from(read).unwrap());
}

#[test]
fn a_requested_symlink_or_file_is_reported_alone() {
    let tmp = TempDir::new("scan-root");
    let file = tmp.path().join("marker.sh");
    fs::write(&file, MARKER).unwrap();
    let link = tmp.path().join("link");
    symlink(&file, &link).unwrap();
    let result = scan(&link);
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.result(&link), outcome("skipped", Some("symlink")));
    let result = scan(&file);
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.result(&file), outcome("matched", None));
    let missing = scan_with(&tmp.path().join("gone"), ScanBounds::default(), None, false);
    assert!(matches!(missing, Err((ErrorCode::NotFound, _))));
}

#[test]
fn virtual_file_systems_are_excluded() {
    for path in ["/proc", "/proc/self/status"] {
        let result = scan(Path::new(path));
        assert_eq!(result.files.len(), 1, "{path}");
        assert!(!result.complete);
        assert_eq!(checks(&result.files[0]), ("skipped", "skipped"));
        assert_eq!(
            result.result(Path::new(path)),
            outcome("skipped", Some("excluded")),
            "{path}"
        );
    }
}

#[test]
fn a_file_out_of_time_is_timed_out_not_clean() {
    let tmp = TempDir::new("scan-timeout");
    fs::write(tmp.path().join("slow.sh"), MARKER).unwrap();
    fs::write(tmp.path().join("slow.txt"), b"some text\n").unwrap();
    let bounds = ScanBounds {
        file_timeout: Duration::ZERO,
        ..ScanBounds::default()
    };
    let result = scan_with(tmp.path(), bounds, None, false).unwrap();
    for name in ["slow.sh", "slow.txt"] {
        assert_eq!(
            result.result(&tmp.path().join(name)),
            outcome("timed_out", None),
            "{name}"
        );
    }
    assert_eq!(result.counts.timed_out, 2);
    assert!(!result.complete);
    assert_eq!(checks(&result.files[0]), ("skipped", "timed_out"));
    assert_eq!(checks(&result.files[1]), ("timed_out", "not_target"));
}

#[test]
fn bounds_stop_the_scan_and_say_which() {
    let tmp = TempDir::new("scan-bounds");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("a/b")).unwrap();
    for name in ["1", "2", "3", "a/b/deep"] {
        fs::write(dir.join(name), name).unwrap();
    }
    let run = |bounds: ScanBounds| scan_with(dir, bounds, None, false).unwrap();
    let deep = run(ScanBounds {
        depth: 1,
        ..ScanBounds::default()
    });
    assert_eq!(
        deep.result(&dir.join("a/b")),
        outcome("skipped", Some("too_deep"))
    );
    assert_eq!(deep.stopped, None);
    let files = run(ScanBounds {
        files: 2,
        ..ScanBounds::default()
    });
    assert_eq!((files.files.len(), files.stopped), (2, Some("file_limit")));
    let entries = run(ScanBounds {
        entries: 2,
        ..ScanBounds::default()
    });
    assert_eq!(
        (entries.files.len(), entries.stopped),
        (0, Some("entry_limit"))
    );
    let bytes = run(ScanBounds {
        bytes: 2,
        ..ScanBounds::default()
    });
    assert_eq!((bytes.files.len(), bytes.stopped), (2, Some("byte_limit")));
    let time = run(ScanBounds {
        total_timeout: Duration::ZERO,
        ..ScanBounds::default()
    });
    assert_eq!((time.files.len(), time.stopped), (0, Some("time_limit")));
    let stopped = scan_with(dir, ScanBounds::default(), None, true).unwrap();
    assert_eq!(stopped.stopped, Some("shutdown"));
    for gap in [deep, files, entries, bytes, time, stopped] {
        assert!(!gap.complete);
    }
    let exact = run(ScanBounds {
        files: 4,
        bytes: 11,
        ..ScanBounds::default()
    });
    assert_eq!(exact.counts.clean, 4);
    assert!(exact.complete);
}

#[test]
fn matches_go_to_the_inbox_until_it_is_full() {
    let tmp = TempDir::new("scan-inbox");
    fs::write(tmp.path().join("both.sh"), MARKER).unwrap();
    fs::write(tmp.path().join("bad.bin"), KNOWN_BAD).unwrap();
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&woken);
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        }),
    };
    let result = scan_with(tmp.path(), ScanBounds::default(), Some(&alerts), false).unwrap();
    assert_eq!(result.counts.dropped, 0);
    assert_eq!(result.counts.queued, 2);
    assert!(result.complete);
    assert_eq!(alerts.inbox.dropped(), 0);
    let found: Vec<Finding> = alerts.inbox.drain().into();
    assert_eq!(found.len(), 2);
    assert!(matches!(&found[0].matched, Matched::Ioc(_)));
    assert_eq!(found[0].digest.to_string(), hex(KNOWN_BAD));
    assert!(matches!(&found[1].matched, Matched::Yara(hit) if hit.rule() == "marker"));
    assert_eq!(woken.load(Ordering::Relaxed), 2);

    for _ in 0..INBOX_MAX {
        let finding = Finding {
            path: PathText::from("/x"),
            file_id: found[0].file_id,
            digest: found[0].digest,
            matched: Matched::Ioc(ioc_set()),
            at: found[0].at,
        };
        assert!(alerts.inbox.push(finding));
    }
    let result = scan_with(tmp.path(), ScanBounds::default(), Some(&alerts), false).unwrap();
    assert_eq!(result.counts.dropped, 2);
    assert_eq!(result.counts.matched, 2, "results stay whole");
    assert_eq!(result.counts.queued, 0);
    assert!(!result.complete);
    assert_eq!(alerts.inbox.dropped(), 2);
    assert_eq!(alerts.inbox.drain().len(), INBOX_MAX);
    let next = scan_with(tmp.path(), ScanBounds::default(), Some(&alerts), false).unwrap();
    assert!(next.complete);
    assert_eq!(next.counts.queued, 2);
    assert_eq!(alerts.inbox.drain().len(), 2);
    assert_eq!(alerts.inbox.dropped(), 2, "draining does not erase losses");

    let absent = scan(tmp.path());
    assert_eq!(absent.counts.matched, 2);
    assert_eq!((absent.counts.queued, absent.counts.dropped), (0, 2));
    assert!(!absent.complete);
}

#[test]
fn mixed_overflow_drains_the_exact_accepted_prefix_on_one_idle_wake() {
    use crate::alerts::{AlertService, KEEP_ALL, LiveRules};
    use crate::queue::Queue;
    use crate::stage::ConsumerStage;
    use crate::test_support::{WAIT, wait_until};
    use syte_common::{EventStamper, HostId};
    use syte_store::{AlertQuery, Store};

    let tmp = TempDir::new("scan-burst");
    let dir = tmp.path().join("files");
    fs::create_dir(&dir).unwrap();
    for i in 0..=INBOX_MAX / 2 {
        fs::write(dir.join(format!("{i:03}.sh")), MARKER).unwrap();
    }
    let alerts = ScanAlerts {
        inbox: Arc::default(),
        wake: Box::new(|| {}),
    };
    let stop = AtomicBool::new(false);
    let ioc = ioc_set_for(MARKER);
    let yara = yara_rules();
    let mut walk = test_walk(
        ScanBounds::default(),
        Some(&alerts),
        &stop,
        &ioc,
        Some(&yara),
    );
    walk.root(&dir).unwrap();
    assert_eq!(walk.summary.matched, INBOX_MAX / 2 + 1);
    assert_eq!(walk.summary.queued, INBOX_MAX);
    assert_eq!(walk.summary.dropped, 2);
    assert!(!walk.complete());
    for file in &walk.files {
        assert_eq!(
            file.matches.items(),
            [
                NameText::from("ioc:local-scan"),
                NameText::from("yara:demo:marker")
            ]
        );
    }
    let held = lock(&alerts.inbox.pending);
    assert!(matches!(alerts.inbox.try_take(true), (None, true)));
    drop(held);
    assert!(matches!(alerts.inbox.try_take(false), (None, true)));

    let state = tmp.path().join("state");
    let (service, path) = AlertService::start(&state, KEEP_ALL).unwrap();
    let stats = service.stats();
    let scanner = idle_scanner(None);
    let (rules, _) = LiveRules::new(scanner.config, Some(path), Arc::clone(&alerts.inbox));
    let before = stats.status_delivery().unwrap();
    assert!(before.degraded);
    assert_eq!(before.losses, 2);
    let queue = Arc::new(Queue::new(1, 1));
    let ids = EventStamper::new(scanner.boot_id, HostId::from_bytes([2; 16]));
    let stage = ConsumerStage::start(&queue, ids, Box::new(rules), Box::new(|| {})).unwrap();
    queue.wake();
    wait_until("stored the entire accepted prefix before shutdown", || {
        stats
            .counters()
            .iter()
            .any(|c| c.name.as_str() == "alerts.stored" && c.value == INBOX_MAX as u64)
    });
    queue.close();
    assert!(stage.join(Instant::now() + WAIT));
    assert!(service.shutdown(Instant::now() + WAIT));
    let after = stats.status_delivery().unwrap();
    assert_eq!(after.losses, 2);
    assert!(!after.degraded);
    let store = Store::open(&state).unwrap();
    let rows = store.list_alerts(&AlertQuery::default()).unwrap();
    assert_eq!(rows.len(), INBOX_MAX);
    for (i, row) in rows.iter().rev().enumerate() {
        let file = &walk.files[i / 2];
        let alert = row.alert().unwrap();
        assert_eq!(alert.rule_id, file.matches.items()[i % 2]);
        assert_eq!(alert.count.get(), 1);
        let [evidence] = alert.evidence.files.items() else {
            panic!("missing file")
        };
        assert_eq!(evidence.path, file.path);
        assert_eq!(evidence.sha256, file.sha256);
        assert!(row.event.proc.is_none());
        let key = row.event.key();
        assert_eq!(store.get_incident(key).unwrap().unwrap().alerts, [key]);
    }
}

#[test]
fn closing_the_inbox_preserves_pending_work_and_counts_late_findings() {
    let tmp = TempDir::new("scan-closed");
    let path = tmp.path().join("sample");
    fs::write(&path, KNOWN_BAD).unwrap();
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    let scan = || scan_with(&path, ScanBounds::default(), Some(&alerts), false).unwrap();
    let first = scan();
    assert!(first.complete);
    assert_eq!(first.counts.queued, 1);
    alerts.inbox.close();
    alerts.inbox.close();
    assert_eq!(alerts.inbox.dropped(), 0);
    let late = scan();
    assert_eq!(late.counts.matched, 1);
    assert_eq!((late.counts.queued, late.counts.dropped), (0, 1));
    assert!(!late.complete);
    let mut pending = alerts.inbox.drain();
    assert_eq!(pending.len(), 1);
    assert_eq!(alerts.inbox.dropped(), 1);
    assert!(!alerts.inbox.push(pending.pop_front().unwrap()));
    assert_eq!(alerts.inbox.dropped(), 2);
    assert!(alerts.inbox.drain().is_empty());
}

fn idle_scanner(alerts: Option<ScanAlerts>) -> Scanner {
    Scanner {
        config: Arc::new(ConfigState::new(
            syte_common::Config::default(),
            syte_trusted_files::config_file::Origin::File,
            crate::rules::Rules::empty(),
        )),
        hub: Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
        boot_id: BootId::from_bytes([1; 16]),
        bounds: ScanBounds::default(),
        alerts,
        stop: AtomicBool::new(false),
        state: Mutex::new(State::default()),
        wake: Condvar::new(),
    }
}

#[test]
fn health_tracks_overdue_work_not_idle_time_or_abandoned_tickets() {
    let mut scanner = idle_scanner(Some(ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    }));
    assert!(scanner.healthy());
    let ticket = scanner.request(PathBuf::from("/sample")).unwrap();
    assert!(scanner.healthy());
    scanner.bounds.total_timeout = Duration::ZERO;
    assert!(!scanner.healthy());
    scanner.abandon(ticket);
    assert!(!scanner.healthy());
    finish(&scanner, ticket);
    assert!(scanner.healthy(), "idle has no deadline");
    assert!(scanner.rescan(
        &PathText::from("/sample"),
        FileId::from_dev_inode(1, 2),
        Sha256::from_bytes([1; 32]),
    ));
    assert!(!scanner.healthy());
}

#[test]
fn retained_handle_is_unhealthy_after_shutdown_or_worker_unwind() {
    let idle = idle_scanner(None);
    let (scanner, worker) = Scanner::start(
        Arc::clone(&idle.config),
        Arc::clone(&idle.hub),
        idle.boot_id,
        idle.bounds,
        None,
    )
    .unwrap();
    assert!(scanner.healthy());
    assert!(worker.shutdown(Instant::now() + crate::test_support::WAIT));
    assert!(!scanner.healthy());
    assert!(scanner.request(PathBuf::from("/after")).is_none());

    let stop = &idle.stop;
    let unwound = std::panic::catch_unwind(|| {
        let _exit = WorkerExit(stop);
        panic!("worker failed");
    });
    assert!(unwound.is_err());
    assert!(!idle.healthy());
    assert!(idle.request(PathBuf::from("/after")).is_none());
}

#[test]
fn an_abandoned_manual_job_retains_only_its_summary_and_a_failure_clears_it() {
    let scanner = idle_scanner(None);
    let tmp = TempDir::new("scan-latest");
    let path = tmp.path().join("sample.sh");
    fs::write(&path, MARKER).unwrap();
    assert_eq!(scanner.status_snapshot(), (None, None));
    let ticket = scanner.request(path.clone()).unwrap();
    let job = lock(&scanner.state).wanted.take().unwrap();
    scanner.abandon(ticket);
    let report = scanner.scan(&job).unwrap();
    let file = &report.files[0];
    assert_eq!(file.outcome.as_str(), "skipped");
    assert_eq!(file.reason.as_ref().unwrap().as_str(), "no_detector");
    assert_eq!(file.sha256.unwrap().to_string(), hex(MARKER));
    assert_eq!(checks(file), ("unavailable", "unavailable"));
    let summary = report.summary.clone();
    assert_eq!(summary.complete, Some(false));
    assert_eq!((summary.clean, summary.skipped), (0, 1));
    assert_eq!(summary.generation, scanner.config.published().0);
    lock(&scanner.state).finish_client(ticket, Ok(report));
    assert!(scanner.take(ticket).is_none());
    assert_eq!(scanner.status_snapshot(), (Some(summary), None));
    let next = scanner.request(path).unwrap();
    finish(&scanner, next);
    assert_eq!(scanner.status_snapshot(), (None, None));
}

#[test]
fn last_success_ages_only_complete_manual_scans_in_the_same_generation() {
    use syte_common::Config;
    use syte_trusted_files::config_file::Origin;

    let tmp = TempDir::new("scan-freshness");
    let local = tmp.path().join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, fs::Permissions::from_mode(0o755)).unwrap();
    let list = local.join("scan.ioc.txt");
    fs::write(&list, ioc_list(KNOWN_BAD)).unwrap();
    fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).unwrap();
    let config = Config::from_toml_str(&format!(
        "[rules]\nlocal_dir = {local:?}\npackaged_dir = {:?}\n",
        tmp.path().join("pack")
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &tmp.path().join("passwd")).unwrap();
    let mut scanner = idle_scanner(Some(ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    }));
    scanner.config = Arc::new(ConfigState::new(config.clone(), Origin::File, rules));
    let generation = scanner.config.published().0;
    let path = tmp.path().join("sample");
    fs::write(&path, MARKER).unwrap();
    let link = tmp.path().join("link");
    symlink(&path, &link).unwrap();
    let manual = |path: &Path| {
        let ticket = scanner.request(path.to_owned()).unwrap();
        let job = lock(&scanner.state).wanted.take().unwrap();
        let answer = scanner.scan(&job);
        lock(&scanner.state).finish_client(ticket, answer);
        scanner.take(ticket).unwrap().unwrap().summary
    };
    assert_eq!(scanner.status_snapshot(), (None, None));
    let first = manual(&link);
    assert_eq!(first.complete, Some(false));
    assert_eq!(scanner.status_snapshot(), (Some(first), None));
    let before = Instant::now();
    let complete = manual(&path);
    assert_eq!(complete.complete, Some(true));
    let (latest, success) = scanner.status_snapshot();
    assert_eq!(latest, Some(complete));
    assert_eq!(success.unwrap().0, generation);
    let (scanned, at) = lock(&scanner.state).last_success.unwrap();
    assert_eq!(scanned, generation);
    assert!((before..=Instant::now()).contains(&at));

    // Advance the age without sleeping. Neither a partial manual scan nor
    // a successful restore check may replace the prior completion time.
    let earlier = at - Duration::from_secs(7);
    lock(&scanner.state).last_success = Some((generation, earlier));
    let partial = manual(&link);
    assert_eq!(partial.complete, Some(false));
    let id = open_regular(&path).unwrap().identity().file_id();
    let digest = Sha256::from_bytes(sha2::Sha256::digest(MARKER).into());
    let restored = scanner.scan(&Job::Restored(path, id, digest)).unwrap();
    assert_eq!(restored.summary.complete, Some(true));
    let (latest, success) = scanner.status_snapshot();
    assert_eq!(latest, Some(partial));
    let (scanned, age_s) = success.unwrap();
    assert_eq!(scanned, generation);
    assert!(age_s >= 7);
    assert_eq!(
        lock(&scanner.state).last_success,
        Some((generation, earlier))
    );

    let outcome = crate::reload::reload(
        &scanner.config,
        &tmp.path().join("agent.toml"),
        Ok((config, Origin::File)),
        |_, _| Ok(crate::rules::Rules::empty()),
        |_| {},
    );
    assert!(matches!(outcome, crate::reload::Outcome::Reloaded { .. }));
    let next = scanner.config.published().0;
    assert_ne!(next, generation);
    let (stale, success) = scanner.status_snapshot();
    assert_eq!(stale, latest);
    assert_eq!(success.unwrap().0, generation);
    assert!(success.filter(|(scanned, _)| *scanned == next).is_none());
    let current = manual(&link);
    assert_eq!(current.complete, Some(false));
    assert_eq!(current.generation, next);
    assert_eq!(scanner.status_snapshot(), (Some(current), None));
    assert_eq!(lock(&scanner.state).last_success, None);
}

#[test]
fn yara_alone_requires_an_actual_target_and_the_empty_walk_is_incomplete() {
    let tmp = TempDir::new("scan-target");
    let stop = AtomicBool::new(false);
    let empty = Arc::new(IocSet::empty());
    let rules = yara_rules();
    let scopes = std::cell::RefCell::new(Vec::new());
    let record = |scope, at| scopes.borrow_mut().push((scope, at));
    let mut walk = test_walk(ScanBounds::default(), None, &stop, &empty, Some(&rules));
    walk.record = &record;
    walk.root(tmp.path()).unwrap();
    assert!(!walk.complete());
    let script = tmp.path().join("sample.sh");
    fs::write(&script, b"echo syte-scan-marke\n").unwrap();
    walk.root(&script).unwrap();
    assert_eq!(checks(&walk.files[0]), ("unavailable", "checked"));
    assert_eq!(walk.files[0].outcome.as_str(), "clean");
    assert!(walk.complete());
    let text = tmp.path().join("notes.txt");
    fs::write(&text, b"syte-scan-marker\n").unwrap();
    walk.root(&text).unwrap();
    let notes = &walk.files[1];
    assert_eq!(checks(notes), ("unavailable", "not_target"));
    assert_eq!(notes.outcome.as_str(), "skipped");
    assert_eq!(notes.reason.as_ref().unwrap().as_str(), "no_detector");
    assert!(notes.sha256.is_some());
    assert!(notes.matches.items().is_empty());
    assert_eq!((walk.summary.queued, walk.summary.dropped), (0, 0));
    assert!(!walk.complete());
    assert!(matches!(
        scopes.borrow().as_slice(),
        [(CheckScope::Yara, y), (CheckScope::Detectors, d)] if *y != 0 && y == d
    ));
}

#[test]
fn helpers_alone_cannot_clear_a_file_or_hide_an_ioc_match() {
    let tmp = TempDir::new("scan-private");
    let path = tmp.path().join("sample.sh");
    fs::write(&path, KNOWN_BAD).unwrap();
    let helper = compile(&[RuleSource {
        name: "private.yar",
        bytes: b"private rule helper { condition: true }",
    }])
    .unwrap();
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    let stop = AtomicBool::new(false);
    let bounds = ScanBounds::default();
    let ioc = ioc_set();
    let scopes = std::cell::RefCell::new(Vec::new());
    let record = |scope, _| scopes.borrow_mut().push(scope);
    let mut walk = test_walk(bounds, Some(&alerts), &stop, &ioc, Some(&helper));
    walk.record = &record;
    walk.root(&path).unwrap();
    assert_eq!(checks(&walk.files[0]), ("checked", "unavailable"));
    assert_eq!(walk.files[0].outcome.as_str(), "matched");
    assert_eq!(alerts.inbox.drain().len(), 1);
    assert!(matches!(
        scopes.borrow().as_slice(),
        [CheckScope::IocSha256, CheckScope::Detectors]
    ));
    assert!(!walk.complete());
    fs::write(&path, MARKER).unwrap();
    walk.root(&path).unwrap();
    assert_eq!(walk.files[1].outcome.as_str(), "skipped");
    assert_eq!(walk.summary.clean, 0);
    assert!(alerts.inbox.drain().is_empty());
}

#[test]
fn a_verified_late_digest_can_match_but_never_proves_a_miss() {
    let tmp = TempDir::new("scan-late-digest");
    let path = tmp.path().join("empty");
    // With no chunks, the hasher still verifies EOF and identity even
    // when the deadline has passed. No timing race or mock digest.
    fs::write(&path, b"").unwrap();
    let bounds = ScanBounds {
        file_timeout: Duration::ZERO,
        ..ScanBounds::default()
    };
    let stop = AtomicBool::new(false);
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    for (ioc, expected) in [(ioc_set_for(b""), "matched"), (ioc_set(), "timed_out")] {
        let mut walk = test_walk(bounds, Some(&alerts), &stop, &ioc, None);
        walk.record = &|_, _| panic!("late hash dated a check");
        walk.root(&path).unwrap();
        let file = &walk.files[0];
        assert_eq!(checks(file), ("timed_out", "unavailable"));
        assert_eq!(file.sha256.unwrap().to_string(), hex(b""));
        assert_eq!(file.outcome.as_str(), expected);
        assert!(!walk.complete());
        let hits = usize::from(expected == "matched");
        assert_eq!(file.matches.items().len(), hits);
        assert_eq!(walk.summary.queued, hits);
        assert_eq!(alerts.inbox.drain().len(), hits);
        assert_eq!(walk.summary.clean, 0);
    }
}

#[test]
fn a_yara_timeout_with_a_digest_preserves_ioc_matches_but_never_proves_a_miss() {
    let tmp = TempDir::new("scan-partial");
    let path = tmp.path().join("sample.sh");
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    let stop = AtomicBool::new(false);
    let ioc = ioc_set();
    let rules = yara_rules();
    for bytes in [KNOWN_BAD, b"generated near miss\n"] {
        fs::write(&path, bytes).unwrap();
        let opened = open_regular(&path).unwrap();
        let digest = Sha256::from_bytes(sha2::Sha256::digest(bytes).into());
        let verdict = YaraVerdict::TimedOut {
            digest: Some(digest),
            generation: rules.generation(),
        };
        let scopes = std::cell::RefCell::new(Vec::new());
        let record = |scope, _| scopes.borrow_mut().push(scope);
        let mut walk = test_walk(
            ScanBounds::default(),
            Some(&alerts),
            &stop,
            &ioc,
            Some(&rules),
        );
        walk.record = &record;
        walk.finish_file(
            &opened,
            path.as_os_str().as_bytes(),
            None,
            Some(verdict),
            Instant::now(),
        );
        let file = &walk.files[0];
        assert_eq!(checks(file), ("checked", "timed_out"));
        assert!(matches!(
            scopes.borrow().as_slice(),
            [CheckScope::IocSha256, CheckScope::Detectors]
        ));
        assert_eq!(file.sha256, Some(digest));
        assert!(!walk.complete());
        let found = alerts.inbox.drain();
        if bytes == KNOWN_BAD {
            assert_eq!(file.outcome.as_str(), "matched");
            assert_eq!(file.matches.items(), [NameText::from("ioc:local-scan")]);
            assert_eq!((walk.summary.matched, walk.summary.timed_out), (1, 0));
            assert_eq!((walk.summary.queued, walk.summary.dropped), (1, 0));
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].digest, digest);
        } else {
            assert_eq!(file.outcome.as_str(), "timed_out");
            assert_eq!(walk.summary.timed_out, 1);
            assert!(found.is_empty());
        }
    }
}

#[test]
fn omitted_yara_hits_are_losses_not_inbox_overflow_or_extra_file_matches() {
    use syte_engine::yara::limits::HITS_MAX;

    let text: String = (0..=HITS_MAX)
        .map(|i| format!("rule r{i} {{ strings: $a = \"generated known-bad\" condition: $a }}\n"))
        .collect();
    let rules = compile(&[RuleSource {
        name: "many.yar",
        bytes: text.as_bytes(),
    }])
    .unwrap();
    let tmp = TempDir::new("scan-omitted");
    let path = tmp.path().join("sample.sh");
    fs::write(&path, KNOWN_BAD).unwrap();
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    let stop = AtomicBool::new(false);
    let ioc = ioc_set();
    let mut walk = test_walk(
        ScanBounds::default(),
        Some(&alerts),
        &stop,
        &ioc,
        Some(&rules),
    );
    walk.root(&path).unwrap();
    assert_eq!(walk.summary.matched, 1);
    assert_eq!(walk.files[0].matches.items().len(), HITS_MAX + 1);
    assert_eq!(
        walk.summary.queued,
        HITS_MAX + 1,
        "the IOC and retained hits"
    );
    assert_eq!(walk.summary.dropped, 1);
    assert_eq!(alerts.inbox.drain().len(), HITS_MAX + 1);
    assert_eq!(alerts.inbox.dropped(), 0);
    assert!(!walk.complete());
}

#[test]
fn changed_content_and_failed_detectors_produce_no_verdict_or_finding() {
    let tmp = TempDir::new("scan-changed");
    let path = tmp.path().join("sample.sh");
    let shown = path.as_os_str().as_bytes();
    fs::write(&path, MARKER).unwrap();
    let opened = open_regular(&path).unwrap();
    let ioc = ioc_set();
    let stop = AtomicBool::new(false);
    let rules = yara_rules();
    let mut walk = test_walk(ScanBounds::default(), None, &stop, &ioc, Some(&rules));
    walk.record = &|_, _| panic!("failed file dated a check");
    let verdict = walk.yara.as_mut().unwrap().scan(&path, opened.file());
    assert!(matches!(verdict, YaraVerdict::Matched { .. }));
    fs::write(&path, KNOWN_BAD).unwrap();
    walk.finish_file(&opened, shown, None, Some(verdict), Instant::now());
    walk.finish_file(&opened, shown, None, None, Instant::now());
    let failed = YaraVerdict::Failed("test failure".into());
    walk.finish_file(&opened, shown, None, Some(failed), Instant::now());
    assert_eq!(walk.files[0].reason.as_ref().unwrap().as_str(), "changed");
    assert_eq!(walk.files[1].reason.as_ref().unwrap().as_str(), "changed");
    assert_eq!(checks(&walk.files[1]), ("failed", "unavailable"));
    assert_eq!(walk.files[2].reason.as_ref().unwrap().as_str(), "error");
    assert_eq!(checks(&walk.files[2]), ("skipped", "failed"));
    for file in &walk.files {
        assert_eq!(file.outcome.as_str(), "skipped");
        assert!(file.sha256.is_none());
        assert!(file.matches.items().is_empty());
    }
    assert_eq!((walk.summary.queued, walk.summary.dropped), (0, 0));
    assert!(!walk.complete());
}

#[test]
fn one_scan_runs_at_a_time() {
    let scanner = idle_scanner(None);
    let first = scanner.request(PathBuf::from("/a")).unwrap();
    assert_eq!(scanner.request(PathBuf::from("/b")), None);
    assert!(scanner.take(first).is_none());
    finish(&scanner, first);
    scanner.abandon(first + 1);
    assert!(scanner.request(PathBuf::from("/b")).is_none());
    assert!(scanner.take(first).unwrap().is_err());
    let second = scanner.request(PathBuf::from("/b")).unwrap();
    assert_ne!(first, second);
    scanner.abandon(first);
    finish(&scanner, second);
    assert!(scanner.take(first).is_none());
    assert!(scanner.take(second).unwrap().is_err());
}

fn finish(scanner: &Scanner, ticket: u64) {
    let mut state = lock(&scanner.state);
    assert!(matches!(state.wanted.take(), Some(Job::Client(t, _)) if t == ticket));
    state.finish_client(ticket, Err((ErrorCode::Internal, String::new())));
}

#[test]
fn abandoning_before_or_after_completion_frees_the_rescan_slot() {
    for before in [true, false] {
        let scanner = idle_scanner(Some(ScanAlerts {
            inbox: Arc::new(Inbox::default()),
            wake: Box::new(|| {}),
        }));
        let ticket = scanner.request(PathBuf::from("/client")).unwrap();
        if before {
            scanner.abandon(ticket);
            assert!(scanner.request(PathBuf::from("/other")).is_none());
        }
        finish(&scanner, ticket);
        if !before {
            scanner.abandon(ticket);
        }
        assert!(scanner.take(ticket).is_none());
        assert!(scanner.rescan(
            &PathText::from("/sample"),
            FileId::from_dev_inode(1, 2),
            Sha256::from_bytes([1; 32]),
        ));
    }
}

#[test]
fn restored_scan_cannot_displace_or_consume_a_client_ticket() {
    let scanner = idle_scanner(Some(ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    }));
    let path = PathText::from("/sample");
    let id = FileId::from_dev_inode(1, 2);
    let digest = Sha256::from_bytes([1; 32]);
    let schedule = || scanner.rescan(&path, id, digest);
    let first = scanner.request(PathBuf::from("/client")).unwrap();
    assert!(!schedule());
    {
        let _state = lock(&scanner.state);
        assert!(!schedule(), "admission never waits for the lock");
    }
    finish(&scanner, first);
    assert!(!schedule());
    assert!(scanner.take(first).unwrap().is_err());
    assert!(schedule());
    assert!(!schedule());
    assert!(scanner.request(PathBuf::from("/other")).is_none());
    let state = lock(&scanner.state);
    assert_eq!(state.ticket, first);
    assert!(state.done.is_none());
    assert!(matches!(&state.wanted, Some(Job::Restored(_, i, d)) if *i == id && *d == digest));
}

#[test]
fn restored_scan_requires_the_exact_regular_file_and_digest() {
    let tmp = TempDir::new("scan-restored");
    let dir = tmp.path().join("dir");
    fs::create_dir(&dir).unwrap();
    let path = dir.join("sample");
    fs::write(&path, KNOWN_BAD).unwrap();
    let id = FileIdentity::of(&fs::File::open(&path).unwrap())
        .unwrap()
        .file_id();
    let digest = Sha256::from_bytes(sha2::Sha256::digest(KNOWN_BAD).into());
    let leaf_link = tmp.path().join("link");
    let parent_link = tmp.path().join("alias");
    symlink(&path, &leaf_link).unwrap();
    symlink(&dir, &parent_link).unwrap();
    let ioc = ioc_set();
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(|| {}),
    };
    let bounds = ScanBounds::default();
    let stop = AtomicBool::new(false);
    let mut walk = test_walk(bounds, Some(&alerts), &stop, &ioc, None);
    walk.restored(&dir, id, digest);
    walk.restored(&leaf_link, id, digest);
    walk.restored(&parent_link.join("sample"), id, digest);
    walk.restored(&path, FileId::from_dev_inode(0, 0), digest);
    walk.restored(&path, id, Sha256::from_bytes([0; 32]));
    assert!(alerts.inbox.drain().is_empty());
    assert_eq!(walk.summary.skipped, 5);
    assert_eq!(walk.entries, 0);
    walk.restored(&path, id, digest);
    let found = alerts.inbox.drain();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].file_id, id);
    assert_eq!(found[0].digest, digest);
    assert_eq!(
        checks(walk.files.last().unwrap()),
        ("checked", "unavailable")
    );

    let rules = yara_rules();
    let empty = Arc::new(IocSet::empty());
    let mut uncovered = test_walk(bounds, Some(&alerts), &stop, &empty, Some(&rules));
    uncovered.restored(&path, id, digest);
    assert_eq!(checks(&uncovered.files[0]), ("unavailable", "not_target"));
    assert!(!uncovered.complete(), "loaded rules do not prove a rescan");
    assert!(alerts.inbox.drain().is_empty());
}
