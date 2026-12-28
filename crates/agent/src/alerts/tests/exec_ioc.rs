//! Exec checks against IOC lists. A fixture `/proc` with an `exe` symlink
//! stands in for a process; the file and its list entry are made here.

use std::os::unix::fs::{MetadataExt, symlink};

use sha2::Digest;
use syte_common::{FileId, PathText, Sha256};
use syte_sensor_linux::procfs::NS_PER_TICK;

use super::*;
use crate::alerts::exec_ioc::{Miss, PENDING_MAX, Stats};
use crate::reload::{Outcome, reload};

const PID: u32 = 42;

/// The consumer over a fixture `/proc` and a service with a store.
struct Exec {
    fx: Option<Fixture>,
    config: Arc<ConfigState>,
    rules: LiveRules,
    ids: EventStamper,
    flags: HealthFlags,
    stats: AlertStats,
    root: PathBuf,
}

impl Exec {
    fn new(label: &str) -> Self {
        Self::with_config(label, |tmp| live_config(tmp, ""))
    }

    fn with_config(label: &str, load: impl FnOnce(&TempDir) -> Arc<ConfigState>) -> Self {
        let mut fx = Fixture::new(label);
        let config = load(&fx.tmp);
        let root = fx.tmp.path().to_owned();
        fs::create_dir(root.join("proc")).unwrap();
        // The service keeps running; its path moves to the consumer.
        let (requests, _) = mpsc::sync_channel(1);
        let (_, forget) = mpsc::sync_channel(1);
        let spare = AlertPath::new(requests, forget, Arc::default());
        let path = std::mem::replace(&mut fx.path, spare);
        let shared = Arc::clone(&path.shared);
        let (mut rules, _) = LiveRules::new(Arc::clone(&config), Some(path), Arc::default());
        rules.exec = ExecIoc::start(
            Arc::clone(&config),
            root.join("proc"),
            Arc::clone(&shared.exec_ioc),
        );
        let stats = fx.stats();
        Self {
            fx: Some(fx),
            config,
            rules,
            ids: stamper(),
            flags: HealthFlags::default(),
            stats,
            root,
        }
    }

    /// Replaces the local list with one of `digests` and reloads.
    fn list(&self, digests: &[Sha256]) {
        let mut text = String::from(
            "#ioc-list 1\n#type: sha256\n#id: local-test\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n#severity: high\n",
        );
        for digest in digests {
            text.push_str(&format!("{digest} Benign.Test\n"));
        }
        let list = self.root.join("rules.d/test.ioc.txt");
        fs::write(&list, text).unwrap();
        fs::set_permissions(&list, Permissions::from_mode(0o600)).unwrap();
        self.publish();
    }

    fn publish(&self) {
        let outcome = reload(
            &self.config,
            &self.root.join("agent.toml"),
            Ok(((*self.config.current()).clone(), Origin::File)),
            |next, running| crate::rules::load(next, Some(running), &self.root.join("passwd")),
            |_| {},
        );
        assert!(matches!(outcome, Outcome::Reloaded { .. }));
    }

    /// Process [`PID`] running a new file of `content`, and its exec event.
    fn process(&self, name: &str, content: &[u8]) -> (SensorEvent, Sha256) {
        let file = self.root.join(name);
        fs::write(&file, content).unwrap();
        self.stat(1);
        let link = self.root.join("proc/42/exe");
        let _ = fs::remove_file(&link);
        symlink(&file, link).unwrap();
        let digest = Sha256::from_bytes(sha2::Sha256::digest(content).into());
        (self.event(&file), digest)
    }

    fn stat(&self, ticks: u64) {
        let dir = self.root.join("proc/42");
        fs::create_dir_all(&dir).unwrap();
        let stat = format!("{PID} (unit) S {}{ticks}\n", "0 ".repeat(18));
        fs::write(dir.join("stat"), stat).unwrap();
    }

    fn event(&self, file: &Path) -> SensorEvent {
        let meta = fs::metadata(file).unwrap();
        let mut event = bash(PID, None, "unit");
        event.proc = Some(ProcessRef::with_snapshot(
            ProcessKey::new(PID, NS_PER_TICK),
            Arc::new(ProcessSnapshot {
                exe: Some(PathText::from("/not/opened")),
                exe_id: Some(FileId::from_dev_inode(meta.dev(), meta.ino())),
                ..ProcessSnapshot::default()
            }),
        ));
        event
    }

    /// Consumes `event`, polls as the stage does until no check is pending
    /// and returns the stamped event.
    fn run(&mut self, event: SensorEvent) -> Event {
        let event = self.ids.stamp(event).unwrap();
        let tree = ProcessTree::new(8, 1 << 20);
        self.rules
            .consume_stamped(event.clone(), Some(&tree), &self.flags, &mut self.ids);
        let deadline = Instant::now() + WAIT;
        while let Some(wait) = self.rules.health(&self.flags, &mut self.ids) {
            assert!(Instant::now() < deadline, "check still pending");
            thread::sleep(wait);
        }
        event
    }

    fn count(&self, name: &str) -> u64 {
        counter(&self.stats, &format!("alerts.exec_ioc_{name}"))
    }

    fn checked(&self, scope: CheckScope) -> bool {
        let times = self.config.status_with_successes().3;
        times.age_s(scope, boot_ns()).is_some()
    }

    fn stored(mut self) -> Vec<StoredAlert> {
        self.rules.finish(&self.flags, &mut self.ids);
        let (_tmp, state) = self.fx.take().unwrap().shutdown();
        reopened(&state)
    }
}

#[test]
fn a_listed_executable_is_raised_once_and_cites_its_exec() {
    let mut exec = Exec::new("exec-ioc-hit");
    let (clean, _) = exec.process("clean", b"generated, not listed");
    let (event, digest) = exec.process("listed", b"generated, listed");
    exec.list(&[digest]);
    let listed = exec.root.join("listed");
    let link = exec.root.join("proc/42/exe");
    fs::remove_file(&link).unwrap();
    symlink(exec.root.join("clean"), &link).unwrap();
    exec.run(clean);
    assert_eq!((exec.count("checked"), exec.count("matched")), (1, 0));
    assert!(exec.checked(CheckScope::ExecIocChecks));
    assert!(exec.checked(CheckScope::IocSha256));

    fs::remove_file(&link).unwrap();
    symlink(&listed, &link).unwrap();
    let trigger = exec.run(event);
    assert_eq!((exec.count("checked"), exec.count("matched")), (2, 1));
    let alerts = exec.stored();
    let [stored] = alerts.as_slice() else {
        panic!("expected one alert, got {}", alerts.len())
    };
    let alert = stored.alert().unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("ioc:local-test"));
    assert_eq!(alert.severity, Severity::High);
    assert_eq!(alert.evidence.events.items(), [trigger.key()]);
    let [file] = alert.evidence.files.items() else {
        panic!("expected one file")
    };
    assert_eq!(file.sha256, Some(digest));
    assert_eq!(file.path.as_str(), Some("/not/opened"));
    assert_eq!(
        alert.evidence.processes.items()[0].key,
        ProcessKey::new(PID, NS_PER_TICK)
    );
}

fn yara_only(tmp: &TempDir) -> Arc<ConfigState> {
    let pack = tmp.path().join("pack");
    let local = tmp.path().join("rules.d");
    for dir in [pack.clone(), pack.join("yara"), local.clone()] {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    }
    let rule = b"rule marker { strings: $a = \"fixture text\" condition: $a }";
    let digest = Sha256::from_bytes(sha2::Sha256::digest(rule).into());
    let manifest = format!(
        "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n#format_yara: 1\n\n{digest} {} yara/demo.yar\n",
        rule.len()
    );
    fs::write(pack.join("yara/demo.yar"), rule).unwrap();
    fs::write(pack.join("pack.manifest"), manifest).unwrap();
    for path in [pack.join("yara/demo.yar"), pack.join("pack.manifest")] {
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {pack:?}\nlocal_dir = {local:?}\n"
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &tmp.path().join("passwd")).unwrap();
    assert!(rules.yara().is_some());
    assert_eq!(rules.ioc().sha256_len(), 0);
    Arc::new(ConfigState::new(config, Origin::File, rules))
}

#[test]
fn yara_without_hash_lists_scans_the_verified_executable_and_cites_the_exec() {
    let mut exec = Exec::with_config("exec-yara", yara_only);
    let (event, digest) = exec.process("script", b"#!/bin/sh\n# fixture text\n");
    let trigger = exec.run(event);
    assert_eq!((exec.count("checked"), exec.count("matched")), (1, 0));
    assert_eq!(counter(&exec.stats, "alerts.live_checked"), 1);
    assert!(exec.checked(CheckScope::LiveFileChecks));
    assert!(exec.checked(CheckScope::Yara));
    assert!(!exec.checked(CheckScope::ExecIocChecks));
    assert!(!exec.checked(CheckScope::IocSha256));
    let client = exec.fx.as_ref().unwrap().client();
    let pending = client.request(ClientRequest::Get(key(1))).unwrap();
    let ClientAnswer::Get(Ok(Some(detail))) = answer(&pending) else {
        panic!("missing YARA alert");
    };
    assert_eq!(detail.events.as_slice(), std::slice::from_ref(&trigger));
    let alerts = exec.stored();
    assert_eq!(alerts.len(), 1);
    let alert = alerts[0].alert().unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("yara:demo:marker"));
    assert_eq!(alert.evidence.events.items(), [trigger.key()]);
    assert_eq!(alert.evidence.files.items()[0].sha256, Some(digest));
}

#[test]
fn a_clean_exec_dates_live_yara_once_not_on_cache_reuse() {
    let mut exec = Exec::with_config("exec-yara-cache", yara_only);
    let (event, _) = exec.process("script", b"#!/bin/sh\n# different content\n");
    exec.run(event.clone());
    assert!(exec.checked(CheckScope::LiveFileChecks));
    assert!(exec.checked(CheckScope::Yara));
    assert!(exec.checked(CheckScope::Detectors));
    assert!(!exec.checked(CheckScope::BehaviorRules));
    assert!(!exec.checked(CheckScope::ExecIocChecks));
    let first = exec.config.status_with_successes().3;
    exec.run(event);
    assert_eq!(counter(&exec.stats, "alerts.live_cached"), 1);
    assert_eq!(exec.config.status_with_successes().3, first);
    assert!(exec.stored().is_empty());
}

#[test]
fn dispatch_and_ip_misses_date_only_the_checks_that_ran() {
    use syte_common::{Connection, Protocol};

    let mut exec = Exec::with_config("dispatch-miss", yara_only);
    let local = exec.root.join("rules.d");
    let put = |name: &str, bytes: &str| {
        let path = local.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    };
    let peer = |remote: Option<&str>| {
        let mut event = bash(PID, None, "unit");
        event.payload = EventPayload::NetConnect(Connection {
            protocol: Protocol::Tcp,
            direction: None,
            local: None,
            remote: remote.map(|addr| addr.parse().unwrap()),
        });
        event
    };
    let miss = Some("198.51.100.7:443");
    let header = "format: 1\nid: LOCAL-IOC\ntitle: T\ndescription: D\n\
                  false_positives: [none known]\nseverity: high\nconfidence: high\n";
    let rule = format!("{header}event: net.connect\nmatch:\n  net.remote.ioc: true\n");
    put("net.rules.yaml", &rule);
    exec.publish();
    exec.run(peer(miss));
    assert!(exec.checked(CheckScope::BehaviorRules));
    assert!(!exec.checked(CheckScope::IocIp), "empty list");
    put(
        "net.ioc.txt",
        "#ioc-list 1\n#type: ip\n#id: local-net\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n192.0.2.0/24\n",
    );
    let chain = format!(
        "{header}sequence:\n  window: 1s\n  by: [process.key]\n  steps:\n    - event: process.exec\
         \n    - event: net.connect\n      match:\n        net.remote.ioc: true\n"
    );
    for dispatch in [&rule, &chain] {
        put("net.rules.yaml", dispatch);
        exec.publish();
        assert!(!exec.checked(CheckScope::BehaviorRules));
        exec.run(peer(None));
        assert!(!exec.checked(CheckScope::IocIp), "no remote address");
        exec.run(peer(miss));
        assert!(exec.checked(CheckScope::BehaviorRules));
        assert!(exec.checked(CheckScope::IocIp));
        assert!(exec.checked(CheckScope::Detectors));
        assert_eq!(counter(&exec.stats, "alerts.raised"), 0);
    }

    put("net.rules.yaml", &format!("{rule}status: disabled\n"));
    exec.publish();
    assert_eq!(exec.config.rules().local_skipped(), 0);
    exec.run(peer(miss));
    assert!(!exec.checked(CheckScope::BehaviorRules));
    assert!(!exec.checked(CheckScope::IocIp));
    assert!(!exec.checked(CheckScope::Detectors));

    put("net.rules.yaml", &exhaustion_rules());
    exec.publish();
    exec.run(bash(PID, None, &"x".repeat(8100)));
    assert_eq!(exec.config.rule_health().evaluations_exhausted, 1);
    assert!(!exec.checked(CheckScope::BehaviorRules));
    assert!(!exec.checked(CheckScope::Detectors));
}

#[test]
fn write_uses_current_lists_not_stale_yara_and_does_not_also_raise_integrity() {
    use syte_engine::yara::{ScanLimits, YaraScanner, YaraVerdict};

    let mut exec = Exec::with_config("write-reload", yara_only);
    let file = exec.root.join("script");
    fs::write(&file, b"#!/bin/sh\n# fixture text\n").unwrap();
    let yara = Arc::clone(exec.config.rules().yara().unwrap());
    let verdict = YaraScanner::new(&yara, ScanLimits::default())
        .unwrap()
        .scan(&file, &fs::File::open(&file).unwrap());
    let YaraVerdict::Matched {
        hits,
        identity,
        digest,
        ..
    } = verdict
    else {
        panic!("{verdict:?}");
    };
    let path = PathText::from("/etc/cron.d/example");
    let mut write = bash(PID, None, "unit");
    write.payload = EventPayload::FileWriteClose(syte_common::FileEvent {
        path: path.clone(),
        id: Some(identity.file_id()),
        meta: None,
    });
    let event = exec.ids.stamp(write).unwrap();
    let trigger = event.key();
    let item = live::ResultItem {
        event,
        path,
        file_id: identity.file_id(),
        digest,
        check_ioc: true,
        hits,
        yara: Some(yara),
        previous: Some(Sha256::from_bytes([0; 32])),
    };
    exec.list(&[digest]);
    exec.rules.raise_live(vec![item], &mut exec.ids);
    assert!(!exec.checked(CheckScope::Yara));
    assert!(exec.checked(CheckScope::IocSha256));
    assert!(exec.checked(CheckScope::LiveFileChecks));
    assert_eq!(exec.count("matched"), 0);
    let alerts = exec.stored();
    assert_eq!(alerts.len(), 1);
    let alert = alerts[0].alert().unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("ioc:local-test"));
    assert_eq!(alert.evidence.events.items(), [trigger]);
    assert_eq!(alert.evidence.files.items()[0].sha256, Some(digest));
}

#[test]
fn another_process_or_file_is_never_attributed_to_the_event() {
    let mut exec = Exec::new("exec-ioc-identity");
    let (event, digest) = exec.process("listed", b"generated");
    exec.list(&[digest]);
    // The same content in another file: the process ran something else since.
    let other = exec.process("other", b"generated").0;
    exec.run(event);
    assert_eq!(exec.count("mismatched"), 1);
    // The pid names a later process.
    exec.stat(2);
    exec.run(other.clone());
    assert_eq!(exec.count("gone"), 1);
    fs::remove_dir_all(exec.root.join("proc/42")).unwrap();
    exec.run(other.clone());
    assert_eq!(exec.count("gone"), 2);
    // No proven identity: not submitted.
    let mut unproven = other;
    unproven.proc = Some(ProcessRef::new(ProcessKey::new(PID, NS_PER_TICK)));
    exec.run(unproven);
    assert_eq!(exec.count("unverified"), 1);
    assert_eq!(exec.count("checked"), 0);
    assert!(exec.stored().is_empty());
}

#[test]
fn oversized_and_irregular_executables_are_misses() {
    let mut exec = Exec::new("exec-ioc-size");
    let (event, digest) = exec.process("large", b"x");
    exec.list(&[digest]);
    let file = fs::File::options()
        .write(true)
        .open(exec.root.join("large"))
        .unwrap();
    file.set_len(syte_engine::ioc::limits::EXEC_HASH_MAX_BYTES + 1)
        .unwrap();
    exec.run(event);
    assert_eq!(exec.count("too_large"), 1);
    let link = exec.root.join("proc/42/exe");
    fs::remove_file(&link).unwrap();
    symlink(&exec.root, &link).unwrap();
    let directory = exec.event(&exec.root);
    exec.run(directory);
    assert_eq!(exec.count("mismatched"), 1);
    assert_eq!(exec.count("checked"), 0);
}

#[test]
fn the_lists_in_force_when_a_check_ends_decide() {
    let mut exec = Exec::new("exec-ioc-reload");
    let (event, digest) = exec.process("listed", b"generated");
    let event = exec.ids.stamp(event).unwrap();
    let checked = |event: &Event| {
        vec![Checked {
            event: event.clone(),
            path: "/x".into(),
            file_id: FileId::new(1, 2),
            digest,
            pinned: None,
        }]
    };
    let mut ids = stamper();
    exec.list(&[digest]);
    exec.list(&[]);
    exec.rules.raise_execs(checked(&event), &mut ids);
    assert_eq!(exec.count("matched"), 0);
    exec.list(&[digest]);
    exec.rules.raise_execs(checked(&event), &mut ids);
    assert_eq!(exec.count("matched"), 1);
}

#[test]
fn pressure_is_counted_and_a_stuck_worker_does_not_hold_the_shutdown() {
    let exec = Exec::new("exec-ioc-pressure");
    let (event, digest) = exec.process("listed", b"generated");
    exec.list(&[digest]);
    let event = stamper().stamp(event).unwrap();
    let rules = exec.config.rules();
    let stats = Arc::new(Stats::default());
    let count = |name: &str| {
        let name = format!("alerts.exec_ioc_{name}");
        let counters = stats.counters();
        counters.iter().find(|(n, _)| *n == name).unwrap().1
    };
    // Both ends are held and nothing is taken: a worker stuck in a read.
    let (mut path, jobs, done) = ExecIoc::channels(Arc::clone(&stats));
    for _ in 0..PENDING_MAX + 3 {
        path.submit(&event, &rules);
    }
    assert_eq!(count("saturated"), 3);
    assert!(path.drain().is_empty());
    assert!(path.wait().is_some());
    // A finished check frees its place only once it is drained.
    jobs.recv().unwrap();
    done.send(Err(Miss::Changed)).unwrap();
    path.submit(&event, &rules);
    assert_eq!(count("saturated"), 4);
    assert!(path.drain().is_empty());
    path.submit(&event, &rules);
    assert_eq!((count("saturated"), count("changed")), (4, 1));
    let start = Instant::now();
    assert!(path.finish().is_empty());
    assert!(start.elapsed() < SHUTDOWN_RESERVE);
    assert_eq!(count("abandoned"), PENDING_MAX as u64);
    assert_eq!(path.wait(), None);

    // A worker that died: pending and later execs are failures.
    let (mut path, jobs, done) = ExecIoc::channels(Arc::clone(&stats));
    path.submit(&event, &rules);
    drop((jobs, done));
    assert!(path.drain().is_empty());
    path.submit(&event, &rules);
    assert_eq!(count("failed"), 2);
}

#[test]
fn a_live_process_is_checked_through_the_real_proc() {
    let mut exec = Exec::new("exec-ioc-live");
    // `sleep` with trailing bytes: still runs, and its digest is its own.
    let dir = exec.root.join("bin");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("sleep");
    let mut content = fs::read("/bin/sleep").unwrap();
    content.extend_from_slice(b"syte exec check");
    fs::write(&file, &content).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o700)).unwrap();
    exec.list(&[Sha256::from_bytes(sha2::Sha256::digest(&content).into())]);
    exec.rules.exec = ExecIoc::start(
        Arc::clone(&exec.config),
        "/proc".into(),
        Arc::clone(&exec.stats.shared.exec_ioc),
    );
    let deadline = Instant::now() + WAIT;
    let mut child = loop {
        match std::process::Command::new(&file).arg("60").spawn() {
            Ok(child) => break child,
            // Another test forked while the file was open for writing.
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                assert!(Instant::now() < deadline, "{e}");
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    };
    let stat = fs::read(format!("/proc/{}/stat", child.id())).unwrap();
    let stat = syte_sensor_linux::procfs::parse::parse_stat(&stat).unwrap();
    let mut event = exec.event(&file);
    let snapshot = ProcessSnapshot {
        exe: None,
        ..(**event.proc.as_ref().unwrap().snapshot.as_ref().unwrap()).clone()
    };
    event.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(child.id(), stat.start_ns().unwrap()),
        Arc::new(snapshot),
    ));
    exec.run(event.clone());
    let alive = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(alive, "detection must not stop the process");
    assert_eq!(exec.count("matched"), 1);
    exec.run(event);
    assert_eq!((exec.count("checked"), exec.count("gone")), (1, 1));
    let alerts = exec.stored();
    let alert = alerts[0].alert().unwrap();
    assert_eq!(
        alert.evidence.files.items()[0].path.as_bytes(),
        file.as_os_str().as_encoded_bytes()
    );
}
