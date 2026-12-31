//! The repository's pack (`rules/`) matches its manifest: a content file
//! added, removed or changed without the manifest is a failure here
//! (PACKS.md, rules/README.md).
#![cfg(test)]

mod ioc_common;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use ioc_common::TempDir;
use sha2::Digest;
use syte_common::{
    Alert, Argv, BootId, Category, Confidence, Connection, Direction, Event, EventId, EventPayload,
    Exec, FileEvent, FileId, FileRename, Fileless, HostId, Mode, MonoTime, PathText, ProcessKey,
    ProcessRef, ProcessSnapshot, Protocol, SensitiveRead, SensorEvent, Severity, Sha256, Stdio,
    StdioKind, TechniqueId, WallTime,
};
use syte_engine::alert::{Cited, Matched, build_rule_alert};
use syte_engine::ioc::network::{Approval, Gap, NetworkIndicators};
use syte_engine::ioc::{IocSetBuilder, ListInfo, Origin, open_regular, parse_list};
use syte_engine::pack::{
    AgentVersion, ContentKind, MANIFEST_NAME, PackEntry, VerifiedPack, verify_pack,
};
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::{
    CompiledRules, EvaluationScratch, EventMatches, PackStatus, RuleClass, RuleFile, RuleSet,
    SequenceMatches, SequenceState, Source, Status, load_rule_set,
};
use syte_engine::yara::{RuleSource, ScanLimits, YaraScanner, YaraVerdict, compile};

/// Every entry below `dir` as (path relative to `root`, bytes or `None`
/// for anything but a regular file), in byte order of the paths.
fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            walk(root, &path, out);
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = kind.is_file().then(|| fs::read(&path).unwrap());
        out.push((relative, bytes));
    }
}

/// The inventory lines the manifest should have: every file but
/// documentation and the root files.
fn expected_inventory(entries: &[(String, Option<Vec<u8>>)]) -> String {
    entries
        .iter()
        .filter(|(path, _)| !path.ends_with(".md") && path != MANIFEST_NAME)
        .map(|(path, bytes)| {
            let bytes = bytes.as_deref().unwrap_or_default();
            let digest = Sha256::from_bytes(sha2::Sha256::digest(bytes).into());
            format!("{digest} {} {path}\n", bytes.len())
        })
        .collect()
}

/// Verifies the repository's pack and hands it to `check`.
fn repository_pack<T>(check: impl FnOnce(&VerifiedPack<'_>) -> T) -> T {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let manifest = fs::read(root.join(MANIFEST_NAME)).unwrap();
    let mut entries = Vec::new();
    walk(&root, &root, &mut entries);
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let pack_entries: Vec<PackEntry<'_>> = entries
        .iter()
        .map(|(path, bytes)| PackEntry {
            path,
            bytes: bytes.as_deref(),
        })
        .collect();
    let verified = match verify_pack(Some(&manifest), &pack_entries, AgentVersion::current()) {
        Ok(verified) => verified,
        Err(error) => {
            let findings: Vec<String> = error
                .diagnostics()
                .iter()
                .map(ToString::to_string)
                .collect();
            panic!(
                "rules/pack.manifest does not match rules/:\n{}\n\nThe inventory of the files present is:\n{}\nUpdate it and raise #version (rules/README.md).",
                findings.join("\n"),
                expected_inventory(&entries)
            );
        }
    };
    assert_eq!(verified.manifest().pack(), "default");
    assert_eq!(verified.manifest().version(), 12);
    assert_eq!(verified.manifest().format(ContentKind::Behavior), Some(1));
    assert_eq!(verified.manifest().format(ContentKind::Ioc), Some(1));
    assert_eq!(verified.manifest().format(ContentKind::Yara), Some(1));
    let fim: Vec<&str> = verified
        .files_of(ContentKind::Fim)
        .map(|f| f.path())
        .collect();
    assert_eq!(fim, ["fim/sensitive.yaml", "fim/system.yaml"]);
    assert_eq!(verified.files().len(), 19);
    // The manifest's inventory is exactly what the documented procedure
    // gives, byte for byte.
    let text = String::from_utf8(manifest.clone()).unwrap();
    assert!(text.ends_with(&expected_inventory(&entries)), "{text}");
    check(&verified)
}

fn repository_rules() -> RuleSet {
    repository_pack(|verified| {
        let files = verified.rule_files(Source::PackagedPack);
        let paths: Vec<&str> = files.iter().map(|f| f.path).collect();
        assert_eq!(
            paths,
            [
                "command-and-control/LNX-C2-0001.yaml",
                "command-and-control/LNX-C2-0002.yaml",
                "command-and-control/LNX-C2-0003.yaml",
                "execution/LNX-EXEC-0001.yaml",
                "execution/LNX-EXEC-0004.yaml",
                "execution/LNX-EXEC-0008.yaml",
                "execution/LNX-EXEC-0009.yaml",
                "persistence/LNX-PERSIST-0001.yaml",
                "persistence/LNX-PERSIST-0002.yaml",
                "persistence/LNX-PERSIST-0003.yaml",
                "persistence/LNX-PERSIST-0005.yaml",
                "persistence/LNX-PERSIST-0006.yaml",
                "persistence/LNX-PERSIST-0007.yaml",
            ]
        );
        let set = load_rule_set(&files);
        assert_eq!(set.pack(), PackStatus::Loaded, "{:?}", set.diagnostics());
        assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
        set
    })
}

/// The EICAR test string, assembled here so the source never holds it in
/// one piece.
fn eicar() -> String {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}

#[test]
fn the_starter_ioc_list_loads_without_findings_and_names_its_source() {
    repository_pack(|verified| {
        let mut builder = IocSetBuilder::new();
        for file in verified.files_of(ContentKind::Ioc) {
            let list = parse_list(Source::PackagedPack, file.relative_path(), file.bytes());
            assert!(list.diagnostics().is_empty(), "{:?}", list.diagnostics());
            let info = list.info().unwrap();
            assert_eq!(info.license(), "BSD-2-Clause");
            assert!(
                matches!(info.origin(), Origin::Url(url) if url.starts_with("https://github.com/eset/malware-ioc/tree/"))
            );
            builder.add(list);
        }
        let load = builder.finish();
        assert_eq!(load.pack(), PackStatus::Loaded);
        let set = load.set();
        let ids: Vec<&str> = set.lists().iter().map(|l| l.id()).collect();
        assert_eq!(ids, ["eset-linux"]);
        assert!(set.sha256_len() > 100, "{}", set.sha256_len());
        assert_eq!(set.ip_len(), 0);
        let benign = Sha256::from_bytes(sha2::Sha256::digest(b"benign\n").into());
        assert!(set.lookup_sha256(&benign).is_none());
    });
}

#[test]
fn the_starter_yara_rules_compile_and_match_only_the_generated_test_file() {
    let rules = repository_pack(|verified| {
        let sources: Vec<RuleSource<'_>> = verified
            .files_of(ContentKind::Yara)
            .map(|file| RuleSource {
                name: file.relative_path(),
                bytes: file.bytes(),
            })
            .collect();
        compile(&sources).unwrap()
    });
    assert_eq!(rules.rule_count(), 67);
    let dir = TempDir::new("starter-yara");
    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
    let mut scan = |name: &str, content: &[u8]| {
        let path = dir.file(name, content);
        scanner.scan(&path, open_regular(&path).unwrap().file())
    };
    let verdict = scan("eicar.sh", eicar().as_bytes());
    let YaraVerdict::Matched { hits, more, .. } = verdict else {
        panic!("{verdict:?}");
    };
    let hits: Vec<(&str, &str)> = hits.iter().map(|h| (h.namespace(), h.rule())).collect();
    assert_eq!((hits, more), (vec![("syte-test", "eicar_test_file")], 0));
    for (name, content) in [
        ("tail.sh", format!("#!/bin/sh\n{}", eicar())),
        ("long.sh", format!("{}{}", eicar(), " ".repeat(61))),
        ("plain.sh", "#!/bin/sh\necho starter content\n".to_owned()),
    ] {
        let verdict = scan(name, content.as_bytes());
        assert!(
            matches!(verdict, YaraVerdict::Clean { .. }),
            "{name}: {verdict:?}"
        );
    }
}

#[test]
fn the_repository_pack_matches_its_manifest() {
    let set = repository_rules();
    assert_eq!(set.rules().len(), 13);
    for rule in set.rules() {
        let id = rule.id().as_str();
        if id.starts_with("LNX-PERSIST-") || matches!(id, "LNX-C2-0002" | "LNX-C2-0003") {
            assert_eq!(rule.class(), RuleClass::Sensitive);
        }
        assert_eq!(rule.status(), Status::Experimental);
        assert!(rule.response().is_empty());
        assert_eq!(set.effective_mode(rule, Mode::Protect), Mode::Audit);
    }
}

const BASH: &str = "/usr/bin/bash";
const SCRIPT: &str = "/dev/shm/build.12/stage-one.sh";

fn exec(exe: Option<PathText>, argv: Argv) -> Event {
    let snapshot = ProcessSnapshot {
        name: Some("bash".into()),
        exe,
        ..ProcessSnapshot::default()
    };
    let actor = ProcessRef::with_snapshot(ProcessKey::new(42, 1), Arc::new(snapshot));
    Event {
        event_id: EventId::new(1),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(1),
        proc: Some(actor),
        payload: EventPayload::ProcessExec(Exec {
            argv,
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
    }
}

fn matches<'a>(rules: &'a CompiledRules, event: &'a Event) -> EventMatches<'a> {
    let mut tree = ProcessTree::new(8, 1 << 20);
    tree.observe(event);
    rules
        .rule_matches(event, &tree, &mut EvaluationScratch::default())
        .unwrap()
}

#[test]
fn direct_bash_invocation_raises_an_audit_alert() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for program in [BASH, "bash", "/bin/bash"] {
        let argv = Argv::from_args([program, SCRIPT]);
        let event = exec(Some(BASH.into()), argv.clone());
        let hits = matches(&rules, &event);
        assert_eq!(hits.iter().len(), 1);
        let (mode, hit) = hits.iter().next().unwrap();
        assert_eq!(mode, Mode::Audit);
        let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
            panic!("expected alert.raise")
        };
        assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0004"));
        assert_eq!(
            alert.title.as_str(),
            Some("Bash invocation with a script path under /dev/shm")
        );
        assert_eq!(alert.category, Category::Behavior);
        assert_eq!(alert.severity, Severity::Low);
        assert_eq!(alert.confidence, Confidence::Low);
        let attack = TechniqueId::new(1059, Some(4)).unwrap();
        assert_eq!(alert.attack.items(), [attack]);
        assert_eq!(alert.evidence.events.items(), [event.key()]);
        let actor = alert.evidence.processes.items().last().unwrap();
        assert_eq!(actor.key, ProcessKey::new(42, 1));
        assert_eq!(actor.argv.as_ref(), Some(&argv));
    }
}

#[test]
fn bash_invocation_requires_the_actor_and_a_complete_direct_argument() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    let reject = |event: Event| {
        let hits = matches(&rules, &event);
        assert_eq!(hits.iter().len(), 0, "{event:?}");
    };
    let argv = Argv::from_args([BASH, SCRIPT]);
    for exe in [
        None,
        Some("/bin/bash".into()),
        Some("/usr/local/bin/bash".into()),
        Some("/usr/bin/dash".into()),
        Some(PathText::from_partial_bytes(BASH.as_bytes())),
    ] {
        reject(exec(exe, argv.clone()));
    }
    let mut absent = exec(None, argv);
    absent.proc = None;
    reject(absent);
    let partial = Argv::from_partial_args([BASH, SCRIPT]);
    reject(exec(Some(BASH.into()), partial));

    // A single argument can have exactly the same joined command line.
    let joined = format!("{BASH} {SCRIPT}");
    for args in [
        &[joined.as_str()][..],
        &[BASH],
        &["sh", SCRIPT],
        &[BASH, "-c", SCRIPT],
        &[BASH, "--", SCRIPT],
        &[BASH, "-x", SCRIPT],
        &[BASH, SCRIPT, "extra"],
        &[BASH, SCRIPT, ""],
        &[BASH, "/tmp/build/stage.sh"],
        &[BASH, "/dev/shm2/build/stage.sh"],
        &[BASH, "/dev/shm/stage.sh"],
        &[BASH, "/dev/shm/./stage.sh"],
        &[BASH, "/dev/shm/../stage.sh"],
        &[BASH, "/dev/shm/build/../stage.sh"],
        &[BASH, "/dev/shm/build/stage.txt"],
        &[BASH, "/dev/shm/build/stage.sh\n"],
    ] {
        reject(exec(Some(BASH.into()), Argv::from_args(args)));
    }
}

/// The alert of the only rule that matches `event`, or `None`.
fn only_alert(rules: &CompiledRules, event: &Event) -> Option<Alert> {
    let hits = matches(rules, event);
    assert!(hits.iter().len() <= 1, "{event:?}");
    let (mode, hit) = hits.iter().next()?;
    assert_eq!(mode, Mode::Audit);
    let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
        panic!("expected alert.raise")
    };
    assert_eq!(alert.category, Category::Behavior);
    assert_eq!(alert.evidence.events.items(), [event.key()]);
    Some(alert)
}

fn shell(name: Option<&str>, stdin: StdioKind, stdout: StdioKind) -> Event {
    let snapshot = ProcessSnapshot {
        name: name.map(Into::into),
        ..ProcessSnapshot::default()
    };
    let mut event = exec(None, Argv::from_args(["sh"]));
    event.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(42, 1),
        Arc::new(snapshot),
    ));
    let EventPayload::ProcessExec(exec) = &mut event.payload else {
        unreachable!()
    };
    exec.stdio = Some(Stdio {
        stdin,
        stdout,
        stderr: StdioKind::Tty,
    });
    event
}

#[test]
fn a_shell_on_network_sockets_raises_an_audit_alert() {
    use StdioKind::NetSocket;
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    for name in ["sh", "bash", "dash", "zsh", "ksh", "ash", "busybox"] {
        let alert = only_alert(&rules, &shell(Some(name), NetSocket, NetSocket)).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0001"));
        assert_eq!(alert.severity, Severity::High);
        assert_eq!(alert.confidence, Confidence::Medium);
        let attack = TechniqueId::new(1059, Some(4)).unwrap();
        assert_eq!(alert.attack.items(), [attack]);
    }
}

#[test]
fn a_socket_shell_needs_a_shell_and_both_network_streams() {
    use StdioKind::NetSocket;
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for name in [None, Some("python3"), Some("bash.sh"), Some("BASH")] {
        assert_eq!(only_alert(&rules, &shell(name, NetSocket, NetSocket)), None);
    }
    for other in [
        StdioKind::Closed,
        StdioKind::Tty,
        StdioKind::Pipe,
        StdioKind::Socket,
        StdioKind::File,
        StdioKind::Other,
        StdioKind::UnixSocket,
    ] {
        for (stdin, stdout) in [(NetSocket, other), (other, NetSocket), (other, other)] {
            assert_eq!(only_alert(&rules, &shell(Some("sh"), stdin, stdout)), None);
        }
    }
    let mut unread = shell(Some("sh"), NetSocket, NetSocket);
    let EventPayload::ProcessExec(exec) = &mut unread.payload else {
        unreachable!()
    };
    exec.stdio = None;
    assert_eq!(only_alert(&rules, &unread), None);
}

#[test]
fn a_program_below_dev_shm_raises_an_audit_alert() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    for exe in [
        PathText::from("/dev/shm/a"),
        PathText::from("/dev/shm/.hidden/dir/a b"),
        PathText::from_partial_bytes(b"/dev/shm/long"),
    ] {
        let event = exec(Some(exe), Argv::from_args(["/usr/bin/true"]));
        let alert = only_alert(&rules, &event).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0008"));
        assert_eq!(alert.severity, Severity::Medium);
        assert_eq!(alert.confidence, Confidence::Low);
        assert_eq!(
            alert.attack.items(),
            [TechniqueId::new(1059, None).unwrap()]
        );
    }
}

#[test]
fn a_dev_shm_program_is_the_executable_and_not_an_argument() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    let argv = Argv::from_args(["/dev/shm/a", "/dev/shm/b"]);
    for exe in [
        None,
        Some("/usr/bin/python3".into()),
        Some("/dev/shm".into()),
        Some("/dev/shm/".into()),
        Some("/dev/shm2/a".into()),
        Some("/srv/dev/shm/a".into()),
        Some("/tmp/a".into()),
        Some(PathText::from_partial_bytes(b"/dev/shm")),
    ] {
        let event = exec(exe, argv.clone());
        assert_eq!(only_alert(&rules, &event), None, "{event:?}");
    }
    let mut other_kind = exec(Some("/dev/shm/a".into()), argv);
    other_kind.payload = EventPayload::FileCreate(file("/tmp/a"));
    assert_eq!(only_alert(&rules, &other_kind), None);
}

fn file(path: &str) -> FileEvent {
    FileEvent {
        path: path.into(),
        id: None,
        meta: None,
    }
}

fn renamed(from: &str, path: &str) -> EventPayload {
    EventPayload::FileRenameTo(FileRename {
        path: path.into(),
        id: None,
        from: from.into(),
        meta: None,
    })
}

fn file_event(payload: EventPayload) -> Event {
    let mut event = exec(Some("/usr/bin/cp".into()), Argv::from_args(["cp"]));
    event.payload = payload;
    event
}

#[test]
fn a_changed_persistence_file_raises_an_audit_alert() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let cron = [TechniqueId::new(1053, Some(3)).unwrap()];
    let systemd = [
        TechniqueId::new(1543, Some(2)).unwrap(),
        TechniqueId::new(1053, Some(6)).unwrap(),
    ];
    for (id, attack, path) in [
        ("LNX-PERSIST-0001", &cron[..], "/etc/cron.d/job"),
        ("LNX-PERSIST-0001", &cron, "/etc/cron.d/.hidden"),
        (
            "LNX-PERSIST-0002",
            &systemd,
            "/etc/systemd/system/a.service",
        ),
        ("LNX-PERSIST-0002", &systemd, "/etc/systemd/system/a@.timer"),
    ] {
        for payload in [
            EventPayload::FileCreate(file(path)),
            EventPayload::FileWriteClose(file(path)),
            EventPayload::FileDelete(file(path)),
            renamed("/tmp/staged", path),
        ] {
            let mut event = file_event(payload);
            let alert = only_alert(&rules, &event).unwrap();
            assert_eq!(alert.rule_id.as_str(), Some(id));
            assert_eq!(alert.severity, Severity::Medium);
            assert_eq!(alert.confidence, Confidence::Low);
            assert_eq!(alert.attack.items(), attack);
            assert_eq!(alert.evidence.files.items()[0].path.as_str(), Some(path));
            // A sensor that cannot name the process still reports the change.
            event.proc = None;
            assert!(only_alert(&rules, &event).is_some());
        }
    }
}

#[test]
fn a_persistence_alert_needs_a_change_to_a_direct_child() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for path in [
        "/etc/cron.d",
        "/etc/cron.d/",
        "/etc/cron.d/sub/job",
        "/etc/cron.daily/job",
        "/srv/etc/cron.d/job",
        "/etc/systemd/system",
        "/etc/systemd/system/multi-user.target.wants/a.service",
        "/etc/systemd/system/a.service.d/override.conf",
        "/etc/systemd/system.conf",
        "/etc/systemd/user/a.service",
        "/usr/lib/systemd/system/a.service",
    ] {
        for payload in [
            EventPayload::FileCreate(file(path)),
            EventPayload::FileWriteClose(file(path)),
            EventPayload::FileDelete(file(path)),
            renamed("/etc/cron.d/job", path),
            renamed("/etc/systemd/system/a.service", path),
        ] {
            let event = file_event(payload);
            assert_eq!(only_alert(&rules, &event), None, "{event:?}");
        }
    }
    for path in ["/etc/cron.d/job", "/etc/systemd/system/a.service"] {
        for payload in [
            EventPayload::FileAttrChange(file(path)),
            EventPayload::FileSensitiveRead(SensitiveRead {
                path: path.into(),
                id: None,
                target: None,
            }),
        ] {
            assert_eq!(only_alert(&rules, &file_event(payload)), None);
        }
    }
    // /etc/crontab is still outside the /etc/cron.d and systemd rules.
    for payload in [
        EventPayload::FileCreate(file("/etc/crontab")),
        EventPayload::FileWriteClose(file("/etc/crontab")),
        renamed("/etc/cron.d/job", "/etc/crontab"),
        renamed("/etc/systemd/system/a.service", "/etc/crontab"),
    ] {
        let alert = only_alert(&rules, &file_event(payload)).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some("LNX-PERSIST-0006"));
    }
}

#[test]
fn startup_and_authorization_events_need_no_actor_and_ignore_removals() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let system = "LNX-PERSIST-0006";
    let user = "LNX-PERSIST-0007";
    for (id, path) in [
        (system, "/etc/crontab"),
        (system, "/etc/profile"),
        (system, "/etc/bash.bashrc"),
        (system, "/etc/profile.d/env.sh"),
        (user, "/home/<user>/.ssh/authorized_keys"),
        (user, "/home/<user>/.ssh/authorized_keys2"),
        (user, "/home/<user>/.profile"),
        (user, "/home/<user>/.bashrc"),
        (user, "/home/<user>/.bash_profile"),
        (user, "/home/<user>/.zshrc"),
        (user, "/home/<user>/.config/autostart/example.desktop"),
        (user, "/home/<user>/.config/systemd/user/example.service"),
        (user, "/home/<user>/.config/systemd/user/example.timer"),
    ] {
        for payload in [
            EventPayload::FileCreate(identified_file(path)),
            EventPayload::FileWriteClose(identified_file(path)),
            renamed("/tmp/staged", path),
        ] {
            let mut event = file_event(payload);
            event.proc = None;
            let alert = only_alert(&rules, &event).unwrap();
            assert_eq!(alert.rule_id.as_str(), Some(id));
            assert_eq!(alert.severity, Severity::Medium);
            assert_eq!(alert.confidence, Confidence::Low);
            assert!(alert.evidence.processes.items().is_empty());
            assert_eq!(alert.evidence.files.items()[0].path.as_str(), Some(path));
        }
        for payload in [
            EventPayload::FileDelete(file(path)),
            EventPayload::FileAttrChange(file(path)),
            EventPayload::FileSensitiveRead(SensitiveRead {
                path: path.into(),
                id: None,
                target: None,
            }),
            renamed(path, "/tmp/retired"),
            EventPayload::FileWriteClose(FileEvent {
                path: PathText::from_partial_bytes(path.as_bytes()),
                ..file(path)
            }),
        ] {
            assert_eq!(only_alert(&rules, &file_event(payload)), None, "{path}");
        }
    }
}

#[test]
fn startup_and_authorization_rules_ignore_adjacent_paths() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for path in [
        "/etc/crontab.bak",
        "/etc/profile~",
        "/etc/bash.bashrc.d/tool.sh",
        "/etc/profile.d/sub/tool.sh",
        "/etc/profile.d/tool.sh.tmp",
        "/etc/profile.d/tool.csh",
        "/srv/etc/profile",
        "/root/.profile",
        "/home//.profile",
        "/home/./.bashrc",
        "/home/../.zshrc",
        "/home/<user>/sub/.bashrc",
        "/home/<user>/.bashrc~",
        "/home/<user>/.ssh/authorized_keys.bak",
        "/home/<user>/.ssh/authorized_keys3",
        "/home/<user>/.ssh/id_ed25519",
        "/home/<user>/.ssh/known_hosts",
        "/home/<user>/Downloads/example.desktop",
        "/home/<user>/.config/autostart/sub/example.desktop",
        "/home/<user>/.config/autostart/example.desktop.old",
        "/home/<user>/.config/systemd/user/example.socket",
        "/home/<user>/.config/systemd/user/example.timer.swp",
        "/home/<user>/.config/systemd/user/default.target.wants/example.service",
    ] {
        for payload in [
            EventPayload::FileCreate(identified_file(path)),
            EventPayload::FileWriteClose(identified_file(path)),
            renamed("/home/<user>/.profile", path),
        ] {
            assert_eq!(only_alert(&rules, &file_event(payload)), None, "{path}");
        }
    }
}

const PRELOAD: &str = "/etc/ld.so.preload";

#[test]
fn preload_changes_raise_high_severity_audit_alerts_without_an_actor() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let attack = TechniqueId::new(1574, Some(6)).unwrap();
    for payload in [
        EventPayload::FileCreate(file(PRELOAD)),
        EventPayload::FileWriteClose(file(PRELOAD)),
        renamed("/etc/ld.so.preload.tmp", PRELOAD),
        EventPayload::FileDelete(file(PRELOAD)),
        EventPayload::FileAttrChange(file(PRELOAD)),
    ] {
        let mut event = file_event(payload);
        event.proc = None;
        let alert = only_alert(&rules, &event).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some("LNX-PERSIST-0003"));
        assert_eq!(alert.severity, Severity::High);
        assert_eq!(alert.confidence, Confidence::Low);
        assert_eq!(alert.attack.items(), [attack]);
        assert_eq!(alert.evidence.files.items()[0].path.as_str(), Some(PRELOAD));
    }
}

#[test]
fn preload_alert_requires_a_change_at_the_exact_path() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for payload in [
        EventPayload::FileCreate(file("/etc/ld.so.preload.bak")),
        EventPayload::FileWriteClose(file("/srv/etc/ld.so.preload")),
        renamed(PRELOAD, "/etc/ld.so.preload.old"),
        EventPayload::FileDelete(file("/etc/ld.so.conf")),
        EventPayload::FileAttrChange(file("/etc/LD.SO.PRELOAD")),
        EventPayload::FileSensitiveRead(SensitiveRead {
            path: PRELOAD.into(),
            id: None,
            target: None,
        }),
    ] {
        let event = file_event(payload);
        assert_eq!(only_alert(&rules, &event), None, "{event:?}");
    }
}

fn connection(remote: Option<&str>) -> Connection {
    Connection {
        protocol: Protocol::Tcp,
        direction: Some(Direction::Outbound),
        // Listed below: a local address must not count.
        local: Some("192.0.2.1:40000".parse().unwrap()),
        remote: remote.map(|addr| addr.parse().unwrap()),
    }
}

/// The pack's rules with a local list, as an operator would add it.
fn rules_with_addresses(mode: Mode, entries: &str) -> CompiledRules {
    let list = format!("{}{entries}", ioc_common::head("ip"));
    let mut builder = IocSetBuilder::new();
    assert!(builder.add_file(Source::Local, "t.ioc.txt", list.as_bytes()));
    let load = builder.finish();
    assert!(load.diagnostics().is_empty(), "{:?}", load.diagnostics());
    CompiledRules::new(Arc::new(repository_rules()), mode, &[])
        .unwrap()
        .with_ioc(Arc::new(load.into_set()))
}

#[test]
fn a_connection_with_a_listed_address_raises_an_audit_alert() {
    let rules = rules_with_addresses(Mode::Protect, "192.0.2.0/25\n2001:db8:1::/48\n");
    for remote in [
        "192.0.2.10:443",
        "[::ffff:192.0.2.10]:443",
        "[2001:db8:1::5]:80",
    ] {
        for payload in [EventPayload::NetConnect, EventPayload::NetAccept] {
            let event = file_event(payload(connection(Some(remote))));
            let hits = matches(&rules, &event);
            assert_eq!(hits.iter().len(), 1, "{event:?}");
            let (mode, hit) = hits.iter().next().unwrap();
            assert_eq!(mode, Mode::Audit);
            let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
                panic!("expected alert.raise")
            };
            assert_eq!(alert.rule_id.as_str(), Some("LNX-C2-0001"));
            assert_eq!(alert.category, Category::Malware);
            assert_eq!(alert.severity, Severity::High);
            assert_eq!(alert.confidence, Confidence::Medium);
            assert_eq!(
                alert.attack.items(),
                [TechniqueId::new(1071, None).unwrap()]
            );
            assert_eq!(alert.evidence.events.items(), [event.key()]);
        }
    }
}

#[test]
fn a_connection_alert_needs_a_listed_remote_address() {
    let rules = rules_with_addresses(Mode::Audit, "192.0.2.0/25\n2001:db8:1::/48\n");
    for remote in [
        None,
        Some("192.0.2.128:443"),
        Some("127.0.0.1:443"),
        Some("[2001:db8:2::5]:443"),
    ] {
        for payload in [EventPayload::NetConnect, EventPayload::NetAccept] {
            let event = file_event(payload(connection(remote)));
            assert_eq!(only_alert(&rules, &event), None, "{event:?}");
        }
    }
    let listed = connection(Some("192.0.2.10:443"));
    let close = file_event(EventPayload::NetClose(listed.clone()));
    assert_eq!(only_alert(&rules, &close), None);
    // The pack itself has no address: without a local list nothing matches.
    let shipped = repository_pack(|verified| {
        let mut builder = IocSetBuilder::new();
        for file in verified.files_of(ContentKind::Ioc) {
            builder.add(parse_list(
                Source::PackagedPack,
                file.relative_path(),
                file.bytes(),
            ));
        }
        builder.finish().into_set()
    });
    assert_eq!(shipped.ip_len(), 0);
    let connect = file_event(EventPayload::NetConnect(listed));
    let plain = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    assert_eq!(only_alert(&plain, &connect), None);
    let plain = plain.with_ioc(Arc::new(shipped));
    assert_eq!(only_alert(&plain, &connect), None);
}

fn approved_network(entries: &str) -> NetworkIndicators {
    let list = format!("{}#date: 1970-01-01\n{entries}\n", ioc_common::head("ip"));
    let approval = Approval {
        sha256: Sha256::from_bytes(sha2::Sha256::digest(&list).into()),
        published: WallTime::from_unix_nanos(10),
        expires: WallTime::from_unix_nanos(20),
    };
    NetworkIndicators::load(&[(list.as_bytes(), approval)], Some(approval.published)).unwrap()
}

#[test]
fn network_starts_require_real_direction_and_never_match_listeners() {
    let rules = rules_with_addresses(Mode::Audit, "198.51.100.200\n");
    let indicators = approved_network("192.0.2.0/24\n2001:db8::/32");
    let mut tree = ProcessTree::new(8, 1 << 20);
    let now = Some(WallTime::from_unix_nanos(15));
    let mut check = |payload, expected: Result<u8, Gap>| {
        let event = file_event(payload);
        tree.observe(&event);
        let ordinary = rules
            .rule_matches(&event, &tree, &mut EvaluationScratch::default())
            .unwrap();
        assert_eq!(ordinary.iter().len(), 0);
        let hits = rules.network_matches(
            &event,
            &tree,
            &mut EvaluationScratch::default(),
            &mut SequenceState::default(),
            &indicators,
            now,
        );
        assert_eq!(
            hits.lookup
                .map(|result| result.hit.unwrap().indicator.prefix()),
            expected
        );
        let single = hits.single.unwrap();
        assert_eq!(single.ip_checked(), ordinary.ip_checked());
        assert_eq!(single.iter().len(), usize::from(expected.is_ok()));
        if let Some((mode, hit)) = single.iter().next() {
            assert_eq!(mode, Mode::Audit);
            assert_eq!(hit.rule.id().as_str(), "LNX-C2-0001");
            assert_eq!(hit.matched, Matched::Single(&event));
        }
    };
    for (local, peer, prefix) in [
        ("198.51.100.1:443", "192.0.2.1:45000", 24),
        ("[::ffff:198.51.100.1]:443", "[::ffff:192.0.2.1]:45000", 24),
        ("[2001:db8::1]:443", "[2001:db8:2::5]:45000", 32),
    ] {
        let mut c = connection(Some(peer));
        c.local = Some(local.parse().unwrap());
        check(EventPayload::NetConnect(c.clone()), Ok(prefix));
        check(EventPayload::NetAccept(c.clone()), Err(Gap::InvalidPeer));
        c.direction = Some(Direction::Inbound);
        check(EventPayload::NetAccept(c.clone()), Ok(prefix));
        check(EventPayload::NetConnect(c.clone()), Err(Gap::InvalidPeer));
        check(EventPayload::NetClose(c.clone()), Err(Gap::NotStart));
        c.direction = None;
        check(EventPayload::NetAccept(c.clone()), Err(Gap::InvalidPeer));
        c.local = c.remote.take();
        check(EventPayload::NetListen(c), Err(Gap::NotStart));
    }
}

fn verified_exec(path: PathText) -> Event {
    let mut event = exec(None, Argv::from_args(["tool"]));
    let snapshot = ProcessSnapshot {
        exe: Some(path),
        exe_id: Some(FileId::new(1, 7)),
        ..ProcessSnapshot::default()
    };
    event.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(42, 1),
        Arc::new(snapshot),
    ));
    event
}

fn follow_up(payload: EventPayload) -> Event {
    let mut event = file_event(payload);
    event.event_id = EventId::new(2);
    event.ts_mono_ns = MonoTime::from_nanos(60_000_000_001);
    event.proc = Some(ProcessRef::new(ProcessKey::new(42, 1)));
    event
}

fn sequence_alert(rules: &CompiledRules, first: &Event, last: &Event) -> Option<Alert> {
    let mut state = SequenceState::default();
    let mut tree = ProcessTree::new(8, 1 << 20);
    let mut scratch = EvaluationScratch::default();
    let mut result = None;
    for event in [first, last] {
        tree.observe(event);
        let hits = rules
            .correlate(event, &tree, &mut scratch, &mut state)
            .unwrap();
        hits.visit(|mode, hit| {
            assert_eq!(event, last);
            assert_eq!(mode, Mode::Audit);
            assert_eq!(
                hit.matched,
                Matched::Sequence {
                    earlier: &[Cited::Event(first)],
                    last,
                }
            );
            let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
                panic!("expected alert.raise")
            };
            assert_eq!(alert.category, Category::Behavior);
            assert_eq!(alert.severity, Severity::High);
            assert_eq!(alert.confidence, Confidence::Medium);
            assert_eq!(alert.evidence.events.items(), [first.key(), last.key()]);
            assert!(result.replace(alert).is_none());
        });
    }
    result
}

const REMOTE: &str = "198.51.100.23:443";
const JOB: &str = "/etc/cron.d/job";

fn identified_file(path: &str) -> FileEvent {
    FileEvent {
        id: Some(FileId::new(1, 9)),
        ..file(path)
    }
}

fn check_outbound_attempt(first: Event, id: &str) {
    let rules = rules_with_addresses(Mode::Protect, "192.0.2.0/25\n");
    let check = |payload| sequence_alert(&rules, &first, &follow_up(payload));
    for remote in [REMOTE, "[2001:db8::2]:443"] {
        let last = follow_up(EventPayload::NetConnect(connection(Some(remote))));
        assert_eq!(only_alert(&rules, &last), None);
        let alert = sequence_alert(&rules, &first, &last).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some(id));
        assert_eq!(alert.evidence.files.items()[0].id, Some(FileId::new(1, 7)));
    }
    for remote in [
        None,
        Some("0.0.0.0:443"),
        Some("10.0.0.0:443"),
        Some("100.64.0.0:443"),
        Some("127.0.0.1:443"),
        Some("[::ffff:127.0.0.1]:443"),
        Some("169.254.1.0:443"),
        Some("172.16.0.0:443"),
        Some("192.168.1.0:443"),
        Some("224.0.0.1:443"),
        Some("255.255.255.255:443"),
        Some("[::]:443"),
        Some("[::1]:443"),
        Some("[fe80::1]:443"),
        Some("[fd00::1]:443"),
        Some("[fec0::1]:443"),
        Some("[ff02::1]:443"),
    ] {
        assert_eq!(check(EventPayload::NetConnect(connection(remote))), None);
    }
    let tcp = connection(Some(REMOTE));
    assert_eq!(check(EventPayload::NetAccept(tcp.clone())), None);
    let mut udp = tcp.clone();
    udp.protocol = Protocol::Udp;
    assert_eq!(check(EventPayload::NetConnect(udp)), None);
    for direction in [Some(Direction::Inbound), None] {
        let mut other = tcp.clone();
        other.direction = direction;
        assert_eq!(check(EventPayload::NetConnect(other)), None);
    }
    let listed = follow_up(EventPayload::NetConnect(connection(Some("192.0.2.10:443"))));
    assert_eq!(sequence_alert(&rules, &first, &listed), None);
    let hits = matches(&rules, &listed);
    assert_eq!(hits.iter().len(), 1);
    let (mode, hit) = hits.iter().next().unwrap();
    assert_eq!(mode, Mode::Audit);
    assert_eq!(hit.rule.id().as_str(), "LNX-C2-0001");
}

#[test]
fn network_approved_evidence_adds_local_rule_matches_and_removes_none() {
    let rules = repository_pack(|verified| {
        let mut files = verified.rule_files(Source::PackagedPack);
        let mut text = "format: 1\noverride: LNX-C2-0001\nmode: off\n".to_owned();
        for (id, listed) in [("HIT", true), ("MISS", false)] {
            text.push_str(&format!(
                "---
format: 1
id: LOCAL-{id}
title: Review
description: Local check
false_positives: [Shared addresses]
severity: low
confidence: low
event: net.connect
match:
  net.remote.ioc: {listed}
"
            ));
        }
        files.push(RuleFile {
            source: Source::Local,
            path: "review.rules.yaml",
            bytes: text.as_bytes(),
        });
        let set = load_rule_set(&files);
        assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
        CompiledRules::new(Arc::new(set), Mode::Audit, &[])
            .unwrap()
            .with_ioc(Arc::default())
    });
    let indicators = approved_network("198.51.100.23");
    let mut tree = ProcessTree::new(8, 1 << 20);
    let mut scratch = EvaluationScratch::default();
    // The ordinary lists do not have the peer: that match stays.
    for (peer, now, expected) in [
        (REMOTE, 15, vec!["LOCAL-HIT", "LOCAL-MISS"]),
        ("192.0.2.2:80", 16, vec!["LOCAL-MISS"]),
        (REMOTE, 20, vec!["LOCAL-MISS"]),
    ] {
        let event = follow_up(EventPayload::NetConnect(connection(Some(peer))));
        tree.observe(&event);
        let result = rules.network_matches(
            &event,
            &tree,
            &mut scratch,
            &mut SequenceState::default(),
            &indicators,
            Some(WallTime::from_unix_nanos(now)),
        );
        let single = result.single.unwrap();
        let ids: Vec<_> = single
            .iter()
            .map(|(_, hit)| hit.rule.id().as_str())
            .collect();
        assert_eq!(ids, expected);
        let added: Vec<_> = result.added.iter().map(|r| r.id().as_str()).collect();
        assert_eq!(added, &expected[..expected.len() - 1]);
    }
}

#[test]
fn network_approved_evidence_is_audit_only_even_with_a_protect_override() {
    let rules = repository_pack(|verified| {
        let mut files = verified.rule_files(Source::PackagedPack);
        files.push(RuleFile {
            source: Source::Local,
            path: "mode.rules.yaml",
            bytes: b"format: 1\noverride: LNX-C2-0001\nmode: protect\n",
        });
        let set = load_rule_set(&files);
        assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
        let direct = set
            .rules()
            .iter()
            .find(|rule| rule.id().as_str() == "LNX-C2-0001")
            .unwrap();
        assert_eq!(set.effective_mode(direct, Mode::Protect), Mode::Protect);
        CompiledRules::new(Arc::new(set), Mode::Protect, &[]).unwrap()
    });
    let event = follow_up(EventPayload::NetConnect(connection(Some(REMOTE))));
    let indicators = approved_network("198.51.100.23");
    let mut tree = ProcessTree::new(8, 1 << 20);
    tree.observe(&event);
    let hits = rules.network_matches(
        &event,
        &tree,
        &mut EvaluationScratch::default(),
        &mut SequenceState::default(),
        &indicators,
        Some(WallTime::from_unix_nanos(15)),
    );
    assert_eq!(hits.single.unwrap().iter().next().unwrap().0, Mode::Audit);
}

#[test]
fn network_independent_sequences_survive_a_disabled_direct_rule_and_any_approval() {
    let entries = "198.51.100.23\n";
    let indicators = approved_network(entries);
    let active = rules_with_addresses(Mode::Audit, entries);
    let disabled = repository_pack(|verified| {
        let mut files = verified.rule_files(Source::PackagedPack);
        files.push(RuleFile {
            source: Source::Local,
            path: "disable.rules.yaml",
            bytes: b"format: 1\noverride: LNX-C2-0001\nmode: off\n",
        });
        let set = load_rule_set(&files);
        assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
        let list = format!("{}{entries}", ioc_common::head("ip"));
        let ioc = ioc_common::load(&[(Source::Local, "t.ioc.txt", &list)]).into_set();
        assert_eq!(ioc.ip_len(), 1);
        CompiledRules::new(Arc::new(set), Mode::Audit, &[])
            .unwrap()
            .with_ioc(Arc::new(ioc))
    });
    let last = follow_up(EventPayload::NetConnect(connection(Some(REMOTE))));
    for (first, expected) in [
        (verified_exec("/dev/shm/build/tool".into()), "LNX-C2-0002"),
        (
            fileless(
                verified_exec("/memfd:tool (deleted)".into()),
                Fileless::Memfd,
            ),
            "LNX-C2-0003",
        ),
    ] {
        // Existing consumers use the ordinary API, with a present but disarmed direct rule.
        assert_eq!(only_alert(&disabled, &last), None);
        let alert = sequence_alert(&disabled, &first, &last).unwrap();
        assert_eq!(alert.rule_id.as_str(), Some(expected));

        let run = |rules: &CompiledRules,
                   indicators: &NetworkIndicators,
                   now: u64,
                   direct: bool,
                   gap: Option<Gap>| {
            let mut tree = ProcessTree::new(8, 1 << 20);
            let mut state = SequenceState::default();
            let mut scratch = EvaluationScratch::default();
            tree.observe(&first);
            rules
                .correlate(&first, &tree, &mut scratch, &mut state)
                .unwrap();
            tree.observe(&last);
            let hits = rules.network_matches(
                &last,
                &tree,
                &mut scratch,
                &mut state,
                indicators,
                Some(WallTime::from_unix_nanos(now)),
            );
            assert_eq!(hits.lookup.err(), gap);
            let single = hits.single.unwrap();
            assert_eq!(single.iter().len(), usize::from(direct));
            assert_eq!(single.ip_checked(), direct);
            let mut found = false;
            hits.sequences.unwrap().visit(|mode, hit| {
                assert_eq!(mode, Mode::Audit);
                assert_eq!(hit.rule.id().as_str(), expected);
                assert_eq!(
                    hit.matched,
                    Matched::Sequence {
                        earlier: &[Cited::Event(&first)],
                        last: &last
                    }
                );
                assert!(!found);
                found = true;
            });
            assert_ne!(found, direct);
        };
        run(&active, &indicators, 15, true, None);
        run(&disabled, &indicators, 15, false, None);
        // The ordinary list does not depend on a stale or removed approval.
        run(
            &active,
            &approved_network(entries),
            20,
            true,
            Some(Gap::Expired),
        );
        let removed = NetworkIndicators::load(&[], Some(WallTime::from_unix_nanos(10))).unwrap();
        run(&active, &removed, 15, true, Some(Gap::Absent));
    }
}

/// One TCP start after an exec from shared memory, evaluated as with network
/// detection off and on.
#[test]
fn network_detection_never_removes_or_weakens_an_ordinary_match() {
    const DIRECT: &str = "LNX-C2-0001";
    const SEQUENCE: &str = "LNX-C2-0002";
    let pack = |disabled: bool, ordinary: bool| {
        let entries = if ordinary { "198.51.100.0/24\n" } else { "" };
        let list = format!(
            "{}#date: 2020-01-01\n{entries}",
            ioc_common::head("ip").replace("local-t", "local-ordinary")
        );
        let ioc = ioc_common::load(&[(Source::Local, "t.ioc.txt", &list)]).into_set();
        assert_eq!(ioc.ip_len(), usize::from(ordinary));
        repository_pack(|verified| {
            let mut files = verified.rule_files(Source::PackagedPack);
            let off = b"format: 1\noverride: LNX-C2-0001\nmode: off\n";
            if disabled {
                files.push(RuleFile {
                    source: Source::Local,
                    path: "disable.rules.yaml",
                    bytes: off,
                });
            }
            CompiledRules::new(Arc::new(load_rule_set(&files)), Mode::Audit, &[])
                .unwrap()
                .with_ioc(Arc::new(ioc))
        })
    };
    let first = verified_exec("/dev/shm/build/tool".into());
    let last = follow_up(EventPayload::NetConnect(connection(Some(REMOTE))));
    let approved = || approved_network("198.51.100.23");
    let removed = || NetworkIndicators::load(&[], Some(WallTime::from_unix_nanos(10))).unwrap();
    // (case, rule disabled, on an ordinary list, approvals, lookup time,
    //  alerts with detection off, rules only the approval adds, both lists)
    type Case = (
        &'static str,
        bool,
        bool,
        NetworkIndicators,
        u64,
        &'static [&'static str],
        &'static [&'static str],
        bool,
    );
    let cases: [Case; 10] = [
        (
            "ordinary only",
            false,
            true,
            removed(),
            15,
            &[DIRECT],
            &[],
            false,
        ),
        (
            "approved only",
            false,
            false,
            approved(),
            15,
            &[SEQUENCE],
            &[DIRECT],
            false,
        ),
        ("both", false, true, approved(), 15, &[DIRECT], &[], true),
        (
            "neither",
            false,
            false,
            removed(),
            15,
            &[SEQUENCE],
            &[],
            false,
        ),
        (
            "approved elsewhere",
            false,
            true,
            approved_network("192.0.2.9"),
            15,
            &[DIRECT],
            &[],
            false,
        ),
        (
            "approved expired, ordinary",
            false,
            true,
            approved(),
            20,
            &[DIRECT],
            &[],
            false,
        ),
        (
            "approved expired only",
            false,
            false,
            approved(),
            20,
            &[SEQUENCE],
            &[],
            false,
        ),
        (
            "disabled, ordinary",
            true,
            true,
            removed(),
            15,
            &[SEQUENCE],
            &[],
            false,
        ),
        (
            "disabled, approved",
            true,
            false,
            approved(),
            15,
            &[SEQUENCE],
            &[],
            false,
        ),
        (
            "disabled, both",
            true,
            true,
            approved(),
            15,
            &[SEQUENCE],
            &[],
            true,
        ),
    ];
    for (case, disabled, ordinary, indicators, now, off, added, both) in cases {
        let rules = pack(disabled, ordinary);
        let mut tree = ProcessTree::new(8, 1 << 20);
        let mut scratch = EvaluationScratch::default();
        let mut states = [SequenceState::default(), SequenceState::default()];
        tree.observe(&first);
        for state in &mut states {
            rules.correlate(&first, &tree, &mut scratch, state).unwrap();
        }
        tree.observe(&last);
        let [before, after] = &mut states;
        let alerts = |single: &EventMatches<'_>, sequences: &SequenceMatches<'_>| {
            let mut alerts = Vec::new();
            for (mode, hit) in single.iter() {
                assert_eq!(mode, Mode::Audit);
                alerts.push(build_rule_alert(&hit));
            }
            sequences.visit(|mode, hit| {
                assert_eq!(mode, Mode::Audit);
                alerts.push(build_rule_alert(&hit));
            });
            alerts
        };
        let id = |event: &SensorEvent| {
            let EventPayload::AlertRaise(alert) = &event.payload else {
                panic!("expected alert.raise")
            };
            assert_eq!(alert.severity, Severity::High, "{case}");
            alert.rule_id.as_str().unwrap().to_owned()
        };
        let single = rules.rule_matches(&last, &tree, &mut scratch).unwrap();
        let sequences = rules.correlate(&last, &tree, &mut scratch, before).unwrap();
        let without = alerts(&single, &sequences);
        assert_eq!(without.iter().map(id).collect::<Vec<_>>(), off, "{case}");

        let hits = rules.network_matches(
            &last,
            &tree,
            &mut scratch,
            after,
            &indicators,
            Some(WallTime::from_unix_nanos(now)),
        );
        assert!(!hits.approved_exhausted);
        let with = alerts(&hits.single.unwrap(), &hits.sequences.unwrap());
        // The same alerts, field for field, and nothing but the additions.
        assert!(without.iter().all(|alert| with.contains(alert)), "{case}");
        let extra: Vec<_> = with
            .iter()
            .filter(|a| !without.contains(a))
            .map(id)
            .collect();
        assert_eq!(extra, added, "{case}");
        let ids: Vec<_> = hits.added.iter().map(|r| r.id().as_str()).collect();
        assert_eq!(ids, added, "{case}");
        assert_eq!(
            hits.ordinary.map(ListInfo::id),
            both.then_some("local-ordinary"),
            "{case}"
        );
        if let Ok(Some(hit)) = hits.lookup.map(|lookup| lookup.hit) {
            assert_eq!(hit.list, "local-t", "never the ordinary list");
        }
    }
}

#[test]
fn shm_exec_then_unlisted_outbound_tcp_attempt() {
    check_outbound_attempt(verified_exec("/dev/shm/build/tool".into()), "LNX-C2-0002");
}

fn fileless(mut event: Event, kind: Fileless) -> Event {
    let EventPayload::ProcessExec(image) = &mut event.payload else {
        unreachable!()
    };
    image.fileless = Some(kind);
    event
}

#[test]
fn fileless_exec_then_unlisted_outbound_tcp_attempt() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    for (path, kind) in [
        ("/memfd:tool (deleted)", Fileless::Memfd),
        ("/var/tmp/tool (deleted)", Fileless::Deleted),
    ] {
        let named = verified_exec(path.into());
        let first = fileless(named.clone(), kind);
        assert_eq!(only_alert(&rules, &first), None);
        check_outbound_attempt(first.clone(), "LNX-C2-0003");
        let mut last = follow_up(EventPayload::NetConnect(connection(Some(REMOTE))));
        let unverified = exec(Some(path.into()), Argv::from_args([path]));
        assert_eq!(sequence_alert(&rules, &named, &last), None);
        let missing_id = fileless(unverified, kind);
        assert_eq!(sequence_alert(&rules, &missing_id, &last), None);
        let mut late = last.clone();
        late.ts_mono_ns = MonoTime::from_nanos(60_000_000_002);
        assert_eq!(sequence_alert(&rules, &first, &late), None);
        last.proc = Some(ProcessRef::new(ProcessKey::new(42, 2)));
        assert_eq!(sequence_alert(&rules, &first, &last), None);
        last.proc = None;
        assert_eq!(sequence_alert(&rules, &first, &last), None);
    }
    let shm = verified_exec("/dev/shm/tool (deleted)".into());
    check_outbound_attempt(fileless(shm, Fileless::Deleted), "LNX-C2-0002");
}

#[test]
fn temporary_exec_then_identified_cron_or_systemd_write_or_rename() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let rename = |path: &str| {
        EventPayload::FileRenameTo(FileRename {
            path: path.into(),
            id: Some(FileId::new(1, 9)),
            from: JOB.into(),
            meta: None,
        })
    };
    for path in ["/tmp/tool", "/var/tmp/build/tool", "/dev/shm/tool"] {
        let first = verified_exec(path.into());
        for payload in [
            EventPayload::FileWriteClose(identified_file(JOB)),
            rename("/etc/systemd/system/tool.service"),
        ] {
            let last = follow_up(payload);
            let alert = sequence_alert(&rules, &first, &last).unwrap();
            assert_eq!(alert.rule_id.as_str(), Some("LNX-PERSIST-0005"));
            assert_eq!(
                only_alert(&rules, &last).unwrap().severity,
                Severity::Medium
            );
        }
    }
    let first = verified_exec("/tmp/tool".into());
    for payload in [
        EventPayload::FileWriteClose(file(JOB)),
        renamed("/tmp/staged", JOB),
        EventPayload::FileCreate(identified_file(JOB)),
        EventPayload::FileDelete(identified_file(JOB)),
        EventPayload::FileWriteClose(identified_file("/etc/cron.d/sub/job")),
        rename("/etc/systemd/system/tool.service.d/override.conf"),
        rename("/tmp/job"),
        rename(PRELOAD),
        EventPayload::NetConnect(connection(Some(REMOTE))),
    ] {
        assert_eq!(sequence_alert(&rules, &first, &follow_up(payload)), None);
    }
}

#[test]
fn both_sequences_need_verified_exec_and_the_same_process_within_one_minute() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let first = verified_exec("/dev/shm/tool".into());
    let mut hints = verified_exec("/usr/bin/tool".into());
    let EventPayload::ProcessExec(image) = &mut hints.payload else {
        unreachable!()
    };
    image.argv = Argv::from_args(["/dev/shm/tool"]);
    image.requested_path = Some("/dev/shm/tool".into());
    for payload in [
        EventPayload::NetConnect(connection(Some(REMOTE))),
        EventPayload::FileWriteClose(identified_file(JOB)),
    ] {
        let mut last = follow_up(payload);
        assert!(sequence_alert(&rules, &first, &last).is_some());
        for invalid in [
            hints.clone(),
            exec(Some("/dev/shm/tool".into()), Argv::from_args(["tool"])),
            verified_exec(PathText::from_partial_bytes(b"/dev/shm/tool")),
            verified_exec("/dev/shm2/tool".into()),
        ] {
            assert_eq!(sequence_alert(&rules, &invalid, &last), None);
        }
        let mut late = last.clone();
        late.ts_mono_ns = MonoTime::from_nanos(60_000_000_002);
        assert_eq!(sequence_alert(&rules, &first, &late), None);
        last.proc = Some(ProcessRef::new(ProcessKey::new(42, 2)));
        assert_eq!(sequence_alert(&rules, &first, &last), None);
        last.proc = None;
        assert_eq!(sequence_alert(&rules, &first, &last), None);
    }
}

#[test]
fn a_new_program_path_raises_an_audit_anomaly_only_once_confirmed() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Protect, &[]).unwrap();
    let event = exec(Some("/opt/tool".into()), Argv::from_args(["tool"]));
    let mut tree = ProcessTree::new(8, 1 << 20);
    tree.observe(&event);
    let mut scratch = EvaluationScratch::default();
    // A known path, and one the store has not answered for or never will.
    for seen in [Some(false), None] {
        let hits = rules
            .rule_matches_with(&event, &tree, &mut scratch, seen)
            .unwrap();
        assert_eq!(hits.iter().len(), 0, "{seen:?}");
    }
    let unknown = rules.rule_matches(&event, &tree, &mut scratch).unwrap();
    let held = rules
        .first_seen_matches(&unknown, &tree, &mut scratch)
        .unwrap()
        .unwrap();
    let confirmed = rules.confirmed(&held);
    assert_eq!(confirmed.iter().len(), 1);
    let (mode, hit) = confirmed.iter().next().unwrap();
    assert_eq!(mode, Mode::Audit);
    let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
        panic!("expected alert.raise")
    };
    assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0009"));
    assert_eq!(alert.category, Category::Anomaly);
    assert_eq!(alert.severity, Severity::Low);
    assert_eq!(alert.confidence, Confidence::Low);
    assert!(alert.attack.items().is_empty());
    assert_eq!(alert.evidence.events.items(), [event.key()]);

    // The signal is for execs only.
    let connect = file_event(EventPayload::NetConnect(connection(None)));
    let hits = rules
        .rule_matches_with(&connect, &tree, &mut scratch, Some(true))
        .unwrap();
    assert_eq!(hits.iter().len(), 0);
}
