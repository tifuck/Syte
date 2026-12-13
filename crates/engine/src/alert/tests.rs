use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use antimalware_common::limits::{ALERT_EVENTS_MAX, ALERT_PROCESSES_MAX};
use antimalware_common::{
    Alert, Argv, AuthEvent, AuthService, BinaryProvenance, BootId, BpfLoad, Connection, CredChange,
    Credentials, Event, EventId, EventKey, EventPayload, Exec, Exit, FileEvent, FileId, FileRename,
    Fork, GroupId, HostId, KernelModule, KexecLoad, KeyPart, MemfdCreate, MonoTime, Mount,
    NameText, Outcome, PathText, ProcessAccess, ProcessEvidence, ProcessKey, ProcessRef,
    ProcessSnapshot, Promisc, Protocol, Provenance, RawSocket, Rename, SensitiveRead, SensorEvent,
    Severity, Sha256, SocketFamily, User, UserId, WallTime,
};

use super::object::object_of;
use super::*;
use crate::ioc::IocSetBuilder;
use crate::rules::{Document, Field, Rule, Source, parse_file};

const BOOT: BootId = BootId::from_bytes([3; 16]);
const BOOT_TEXT: &str = "03030303-0303-0303-0303-030303030303";

fn ev(id: u64, mono: u64, payload: EventPayload, proc: Option<ProcessRef>) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([4; 16]),
        ts_mono_ns: MonoTime::from_nanos(mono),
        ts_wall: WallTime::from_unix_nanos(1_000 + mono),
        proc,
        payload,
    }
}

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn creds(uid: u32) -> Credentials {
    let (u, g) = (UserId::from_uid(uid), GroupId::from_gid(uid));
    Credentials {
        uid: u,
        euid: u,
        suid: u,
        fsuid: u,
        gid: g,
        egid: g,
        sgid: g,
        fsgid: g,
    }
}

fn snapshot() -> Arc<ProcessSnapshot> {
    Arc::new(ProcessSnapshot {
        parent: Some(ProcessKey::new(95, 3)),
        exe: Some(PathText::from("/tmp/x")),
        exe_id: Some(FileId::new(1, 2)),
        creds: Some(creds(1000)),
        login_ip: Some("198.51.100.7".parse().unwrap()),
        ..ProcessSnapshot::default()
    })
}

fn actor() -> ProcessRef {
    ProcessRef::with_snapshot(ProcessKey::new(100, 5), snapshot())
}

fn exec_event(id: u64, mono: u64) -> Event {
    ev(
        id,
        mono,
        EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["/tmp/x"]),
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
        Some(actor()),
    )
}

fn file_payload(path: &str, id: Option<FileId>) -> FileEvent {
    FileEvent {
        path: PathText::from(path),
        id,
        meta: None,
    }
}

fn file_event(id: u64, mono: u64, path: &str, file_id: Option<FileId>) -> Event {
    ev(
        id,
        mono,
        EventPayload::FileWriteClose(file_payload(path, file_id)),
        Some(actor()),
    )
}

fn connect(remote: &str) -> Connection {
    Connection {
        protocol: Protocol::Tcp,
        direction: None,
        local: Some("192.0.2.1:40000".parse().unwrap()),
        remote: Some(remote.parse().unwrap()),
    }
}

fn rule(extra: &str) -> Rule {
    let text = format!(
        "format: 1\nid: LOCAL-T\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nattack: [T1059.004, T1105]\n{extra}event: process.exec\n"
    );
    let parsed = parse_file(Source::Local, "t.rules.yaml", text.as_bytes());
    assert!(!parsed.has_errors(), "{:?}", parsed.diagnostics());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("{other:?}"),
    }
}

fn alert_of(event: &SensorEvent) -> &Alert {
    match &event.payload {
        EventPayload::AlertRaise(alert) => alert,
        other => panic!("{other:?}"),
    }
}

fn single<'a>(rule: &'a Rule, event: &'a Event) -> RuleMatch<'a> {
    RuleMatch {
        rule,
        severity_override: None,
        matched: Matched::Single(event),
        context: Context::default(),
    }
}

fn parts(object: &[KeyPart]) -> Vec<(String, String)> {
    object
        .iter()
        .map(|p| {
            (
                p.field.as_str().to_owned(),
                p.value.to_string_lossy().into_owned(),
            )
        })
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(f, v)| ((*f).to_owned(), (*v).to_owned()))
        .collect()
}

// ---- builder ----

#[test]
fn a_single_event_alert_has_the_pinned_wire_form() {
    let rule = rule("category: integrity\n");
    let event = exec_event(7, 50);
    let leader = ProcessEvidence {
        key: ProcessKey::new(90, 1),
        snapshot: None,
        argv: Some(Argv::from_args(["sshd"])),
        provenance: Some(BinaryProvenance {
            label: Provenance::PackagedUnmodified,
            package: None,
        }),
    };
    let account = NameText::from("alice");
    let digest = Sha256::from_bytes([0xab; 32]);
    let m = RuleMatch {
        rule: &rule,
        severity_override: Some(Severity::High),
        matched: Matched::Single(&event),
        context: Context {
            lineage: std::slice::from_ref(&leader),
            target: None,
            account: Some(&account),
            digests: &[
                (FileId::new(9, 9), Sha256::from_bytes([0; 32])),
                (FileId::new(1, 2), digest),
            ],
        },
    };
    let built = build_rule_alert(&m);
    assert_eq!(built.ts_mono_ns, event.ts_mono_ns);
    assert_eq!(built.ts_wall, event.ts_wall);
    assert_eq!(built.proc, event.proc);
    let snap = serde_json::to_string(&*snapshot()).unwrap();
    let json = [
        r#"{"rule_id":"LOCAL-T","title":"T","category":"integrity","severity":"high","#,
        r#""confidence":"low","attack":["T1059.004","T1105"],"count":1,"evidence":{"#,
        &format!(r#""events":[{{"boot_id":"{BOOT_TEXT}","event_id":"7"}}],"#),
        r#""processes":[{"key":{"pid":90,"start_ns":"1"},"argv":["sshd"],"#,
        r#""provenance":{"label":"packaged_unmodified"}},"#,
        &format!(r#"{{"key":{{"pid":100,"start_ns":"5"}},"snapshot":{snap}}}],"#),
        r#""user":{"id":"1000","name":"alice"},"login_ip":"198.51.100.7","#,
        r#""files":[{"path":"/tmp/x","id":"1:2","sha256":""#,
        &"ab".repeat(32),
        r#""}],"connections":[],"first_seen":"1050","last_seen":"1050","#,
        r#""dedupe":{"process":{"pid":100,"start_ns":"5"},"#,
        r#""object":[{"field":"process.exe_id","value":"1:2"}]}}}"#,
    ]
    .concat();
    let EventPayload::AlertRaise(alert) = &built.payload else {
        panic!()
    };
    assert_eq!(serde_json::to_string(alert).unwrap(), json);
    assert_eq!(alert.count, NonZeroU32::MIN);
}

#[test]
fn the_rule_severity_applies_without_an_override() {
    let rule = rule("");
    let event = exec_event(1, 1);
    let alert = build_rule_alert(&single(&rule, &event));
    let alert = alert_of(&alert);
    assert_eq!(alert.severity, Severity::Low);
    assert_eq!(alert.category, antimalware_common::Category::Behavior);
    assert_eq!(alert.rule_id.as_str(), Some("LOCAL-T"));
    assert_eq!(alert.title.as_str(), Some("T"));
    assert_eq!(alert.confidence, antimalware_common::Confidence::Low);
    assert_eq!(alert.attack.items().len(), 2);
}

#[test]
fn a_sequence_cites_every_step_in_order_and_merges_their_files() {
    let rule = rule("");
    let write = file_event(1, 10, "/tmp/x", Some(FileId::new(1, 2)));
    let conn = ev(
        2,
        20,
        EventPayload::NetConnect(connect("203.0.113.5:443")),
        Some(actor()),
    );
    let other = file_event(3, 25, "/tmp/y", None);
    let last = exec_event(4, 30);
    let earlier = [
        Cited::Event(&write),
        Cited::Key(key(99)),
        Cited::Event(&conn),
        Cited::Event(&other),
    ];
    let m = RuleMatch {
        rule: &rule,
        severity_override: None,
        matched: Matched::Sequence {
            earlier: &earlier,
            last: &last,
        },
        context: Context::default(),
    };
    let built = build_rule_alert(&m);
    assert_eq!(built.ts_mono_ns, last.ts_mono_ns);
    let evidence = &alert_of(&built).evidence;
    assert_eq!(
        evidence.events.items(),
        [key(1), key(99), key(2), key(3), key(4)]
    );
    // The write and the exec name the same file: one entry.
    let files: Vec<_> = evidence
        .files
        .items()
        .iter()
        .map(|f| (f.path.to_string(), f.id))
        .collect();
    assert_eq!(
        files,
        [
            ("/tmp/x".to_owned(), Some(FileId::new(1, 2))),
            ("/tmp/y".to_owned(), None)
        ]
    );
    assert_eq!(evidence.connections.items(), [connect("203.0.113.5:443")]);
    let dedupe = evidence.dedupe.as_deref().unwrap();
    assert_eq!(dedupe.process, Some(ProcessKey::new(100, 5)));
    assert_eq!(
        parts(dedupe.object.items()),
        pairs(&[("process.exe_id", "1:2")])
    );
    assert_eq!(evidence.processes.items().len(), 1);
    assert_eq!(evidence.processes.items()[0].key, ProcessKey::new(100, 5));
}

#[test]
fn a_threshold_cites_its_newest_events_and_keys_on_the_group() {
    let rule = rule("");
    let last = ev(
        100,
        1_000,
        EventPayload::AuthLogin(AuthEvent {
            service: AuthService::Sshd,
            outcome: Outcome::Failure,
            user: Some(User {
                id: None,
                name: Some(NameText::from("root")),
            }),
            target_user: None,
            source: Some("203.0.113.9".parse().unwrap()),
            session: None,
            tty: None,
        }),
        Some(actor()),
    );
    let held = file_event(50, 900, "/tmp/held", None);
    let late = file_event(60, 800, "/tmp/late", None);
    let mut earlier: Vec<Cited<'_>> = vec![Cited::Event(&held)];
    earlier.extend((0..40).map(|i| Cited::Key(key(i))));
    // Position 32 of the group (not cited): its file is not evidence.
    earlier[31] = Cited::Event(&late);
    let group = [key_part("auth.source", b"203.0.113.9").unwrap()];
    let m = RuleMatch {
        rule: &rule,
        severity_override: None,
        matched: Matched::Threshold {
            earlier: &earlier,
            last: &last,
            group: &group,
        },
        context: Context::default(),
    };
    let built = build_rule_alert(&m);
    let evidence = &alert_of(&built).evidence;
    assert_eq!(evidence.events.items().len(), ALERT_EVENTS_MAX);
    assert!(evidence.events.is_truncated());
    assert_eq!(evidence.events.items()[0], key(100));
    assert_eq!(evidence.events.items()[1], key(50));
    assert_eq!(evidence.events.items()[2], key(0));
    assert_eq!(evidence.events.items()[31], key(29));
    let paths: Vec<_> = evidence
        .files
        .items()
        .iter()
        .map(|f| f.path.to_string())
        .collect();
    assert_eq!(paths, ["/tmp/held"]);
    // Auth kinds: the user and source of the event.
    assert_eq!(
        evidence.user.as_ref().unwrap().name,
        Some(NameText::from("root"))
    );
    assert_eq!(evidence.login_ip, Some("203.0.113.9".parse().unwrap()));
    let dedupe = evidence.dedupe.as_deref().unwrap();
    assert_eq!(dedupe.process, None);
    assert_eq!(
        parts(dedupe.object.items()),
        pairs(&[("auth.source", "203.0.113.9")])
    );
}

#[test]
fn a_threshold_with_few_events_is_not_truncated() {
    let rule = rule("");
    let last = exec_event(5, 5);
    let earlier = [Cited::Key(key(4)), Cited::Key(key(3))];
    let m = RuleMatch {
        rule: &rule,
        severity_override: None,
        matched: Matched::Threshold {
            earlier: &earlier,
            last: &last,
            group: &[],
        },
        context: Context::default(),
    };
    let built = build_rule_alert(&m);
    let evidence = &alert_of(&built).evidence;
    assert_eq!(evidence.events.items(), [key(5), key(4), key(3)]);
    assert!(!evidence.events.is_truncated());
    // The exec'd file of `last` is evidence.
    assert_eq!(evidence.files.items().len(), 1);
}

#[test]
fn repeated_keys_are_cited_once() {
    let rule = rule("");
    let last = exec_event(5, 5);
    let earlier = [Cited::Key(key(5)), Cited::Key(key(4)), Cited::Key(key(4))];
    let m = RuleMatch {
        rule: &rule,
        severity_override: None,
        matched: Matched::Sequence {
            earlier: &earlier,
            last: &last,
        },
        context: Context::default(),
    };
    let built = build_rule_alert(&m);
    assert_eq!(alert_of(&built).evidence.events.items(), [key(5), key(4)]);
}

#[test]
fn the_second_process_is_the_target_with_what_the_caller_knows() {
    let rule = rule("");
    let target_key = ProcessKey::new(200, 9);
    let ptrace = ev(
        1,
        1,
        EventPayload::ProcessPtrace(ProcessAccess { target: target_key }),
        Some(actor()),
    );
    let known = ProcessEvidence {
        key: target_key,
        snapshot: None,
        argv: Some(Argv::from_args(["sshd"])),
        provenance: None,
    };
    let mut m = single(&rule, &ptrace);
    m.context.target = Some(&known);
    let built = build_rule_alert(&m);
    let evidence = &alert_of(&built).evidence;
    assert_eq!(evidence.target.as_deref(), Some(&known));
    assert_eq!(
        evidence.processes.items().len(),
        1,
        "the actor's chain only"
    );
    assert_eq!(evidence.processes.items()[0].key, ProcessKey::new(100, 5));

    // Facts about another process are not used.
    let stranger = ProcessEvidence {
        key: ProcessKey::new(201, 9),
        ..known.clone()
    };
    m.context.target = Some(&stranger);
    let built = build_rule_alert(&m);
    let target = alert_of(&built).evidence.target.as_deref().unwrap();
    assert_eq!(target.key, target_key);
    assert_eq!(target.argv, None);

    let child = ProcessKey::new(300, 1);
    let fork = ev(
        2,
        2,
        EventPayload::ProcessFork(Fork { child }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &fork));
    assert_eq!(
        alert_of(&built).evidence.target.as_ref().unwrap().key,
        child
    );

    let read = ev(
        3,
        3,
        EventPayload::FileSensitiveRead(SensitiveRead {
            path: PathText::from("/proc/200/mem"),
            id: None,
            target: Some(target_key),
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &read));
    assert_eq!(
        alert_of(&built).evidence.target.as_ref().unwrap().key,
        target_key
    );
    let read_alone = ev(
        3,
        3,
        EventPayload::FileSensitiveRead(SensitiveRead {
            path: PathText::from("/etc/shadow"),
            id: None,
            target: None,
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &read_alone));
    assert_eq!(alert_of(&built).evidence.target, None);

    // A sequence takes the latest held step with a second process.
    let exit = ev(
        4,
        4,
        EventPayload::ProcessExit(Exit {
            code: None,
            signal: None,
        }),
        Some(actor()),
    );
    let earlier = [Cited::Event(&fork), Cited::Event(&ptrace)];
    let m = RuleMatch {
        rule: &rule,
        severity_override: None,
        matched: Matched::Sequence {
            earlier: &earlier,
            last: &exit,
        },
        context: Context::default(),
    };
    let built = build_rule_alert(&m);
    assert_eq!(
        alert_of(&built).evidence.target.as_ref().unwrap().key,
        target_key
    );
}

#[test]
fn a_long_lineage_keeps_the_newest_processes() {
    let rule = rule("");
    let event = exec_event(1, 1);
    let lineage: Vec<ProcessEvidence> = (0..20)
        .map(|i| ProcessEvidence {
            key: ProcessKey::new(i, 1),
            snapshot: None,
            argv: None,
            provenance: None,
        })
        .collect();
    let mut m = single(&rule, &event);
    m.context.lineage = &lineage;
    let built = build_rule_alert(&m);
    let chain = &alert_of(&built).evidence.processes;
    assert!(chain.is_truncated());
    assert_eq!(chain.items().len(), ALERT_PROCESSES_MAX);
    let pids: Vec<u32> = chain.items().iter().map(|p| p.key.pid()).collect();
    let expected: Vec<u32> = (5..20).chain([100]).collect();
    assert_eq!(pids, expected);
    // Exactly at the limit with the alert's process: not truncated.
    m.context.lineage = &lineage[5..];
    let built = build_rule_alert(&m);
    let chain = &alert_of(&built).evidence.processes;
    assert!(!chain.is_truncated());
    assert_eq!(chain.items().len(), ALERT_PROCESSES_MAX);
    // A lineage that already ends with the alert's process is kept as is.
    let ending = [
        lineage[0].clone(),
        ProcessEvidence {
            key: ProcessKey::new(100, 5),
            snapshot: None,
            argv: Some(Argv::from_args(["x"])),
            provenance: None,
        },
    ];
    m.context.lineage = &ending;
    let built = build_rule_alert(&m);
    assert_eq!(alert_of(&built).evidence.processes.items(), ending);
    // One over the limit: the oldest goes.
    m.context.lineage = &lineage[4..];
    let built = build_rule_alert(&m);
    let chain = &alert_of(&built).evidence.processes;
    assert!(chain.is_truncated());
    assert_eq!(chain.items()[0].key.pid(), 5);
}

#[test]
fn an_event_without_a_process_has_no_chain_or_user() {
    let rule = rule("");
    let promisc = ev(
        1,
        1,
        EventPayload::NetPromisc(Promisc {
            interface: NameText::from("eth0"),
            enabled: true,
        }),
        None,
    );
    let built = build_rule_alert(&single(&rule, &promisc));
    assert_eq!(built.proc, None);
    let evidence = &alert_of(&built).evidence;
    assert!(evidence.processes.items().is_empty());
    assert_eq!((evidence.user.clone(), evidence.login_ip), (None, None));
    let dedupe = evidence.dedupe.as_deref().unwrap();
    assert_eq!(dedupe.process, None);
    assert_eq!(
        parts(dedupe.object.items()),
        pairs(&[("net.promisc.interface", "eth0")])
    );

    // An account name alone still names the user.
    let account = NameText::from("bob");
    let bare = ev(
        2,
        2,
        EventPayload::ProcessExit(Exit {
            code: None,
            signal: None,
        }),
        Some(ProcessRef::new(ProcessKey::new(1, 1))),
    );
    let mut m = single(&rule, &bare);
    m.context.account = Some(&account);
    let built = build_rule_alert(&m);
    assert_eq!(
        alert_of(&built).evidence.user,
        Some(User {
            id: None,
            name: Some(account.clone())
        })
    );
    m.context.account = None;
    let built = build_rule_alert(&m);
    assert_eq!(alert_of(&built).evidence.user, None);
}

#[test]
fn module_kexec_and_connection_events_give_their_evidence() {
    let rule = rule("");
    let module = ev(
        1,
        1,
        EventPayload::KernelModuleLoad(KernelModule {
            name: NameText::from("evil"),
            path: Some(PathText::from("/tmp/evil.ko")),
            id: Some(FileId::new(3, 4)),
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &module));
    let files = alert_of(&built).evidence.files.items();
    assert_eq!(files.len(), 1);
    assert_eq!(
        (files[0].path.to_string(), files[0].id),
        ("/tmp/evil.ko".to_owned(), Some(FileId::new(3, 4)))
    );
    let unload = ev(
        1,
        1,
        EventPayload::KernelModuleUnload(KernelModule {
            name: NameText::from("evil"),
            path: Some(PathText::from("/tmp/evil.ko")),
            id: None,
        }),
        Some(actor()),
    );
    assert!(
        alert_of(&build_rule_alert(&single(&rule, &unload)))
            .evidence
            .files
            .items()
            .is_empty()
    );
    let kexec = ev(
        1,
        1,
        EventPayload::KernelKexecLoad(KexecLoad {
            path: Some(PathText::from("/boot/k")),
            id: None,
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &kexec));
    assert_eq!(
        alert_of(&built).evidence.files.items()[0].path.to_string(),
        "/boot/k"
    );
    let rename = ev(
        1,
        1,
        EventPayload::FileRenameTo(FileRename {
            path: PathText::from("/b"),
            id: None,
            from: PathText::from("/a"),
            meta: None,
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &rename));
    assert_eq!(
        alert_of(&built).evidence.files.items()[0].path.to_string(),
        "/b"
    );
    for payload in [
        EventPayload::NetConnect(connect("203.0.113.1:1")),
        EventPayload::NetAccept(connect("203.0.113.1:1")),
        EventPayload::NetListen(connect("203.0.113.1:1")),
        EventPayload::NetClose(connect("203.0.113.1:1")),
    ] {
        let event = ev(1, 1, payload, Some(actor()));
        let built = build_rule_alert(&single(&rule, &event));
        assert_eq!(
            alert_of(&built).evidence.connections.items(),
            [connect("203.0.113.1:1")]
        );
    }
    let raw = ev(
        1,
        1,
        EventPayload::NetRawSocket(RawSocket {
            family: SocketFamily::Packet,
            protocol: 3,
        }),
        Some(actor()),
    );
    let built = build_rule_alert(&single(&rule, &raw));
    assert!(alert_of(&built).evidence.connections.items().is_empty());
    assert!(alert_of(&built).evidence.files.items().is_empty());
}

fn ioc_set(header: &str, entry: &str) -> crate::ioc::IocSet {
    let text = format!(
        "#ioc-list 1\n#type: sha256\n#id: local-t\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{header}{entry}\n"
    );
    let mut builder = IocSetBuilder::new();
    builder.add_file(Source::Local, "t.ioc.txt", text.as_bytes());
    let load = builder.finish();
    assert!(load.skipped_files().is_empty(), "{:?}", load.diagnostics());
    load.into_set()
}

#[test]
fn a_known_bad_file_is_a_malware_alert_with_its_digest() {
    let digest = Sha256::from_bytes([0x5a; 32]);
    let set = ioc_set(
        "#severity: critical\n#confidence: high\n",
        &format!("{} Family-X", "5a".repeat(32)),
    );
    let hit = set.lookup_sha256(&digest).unwrap();
    let path = PathText::from("/tmp/dropper");
    let write = file_event(8, 80, "/tmp/dropper", Some(FileId::new(1, 9)));
    let m = KnownBad {
        hit,
        path: &path,
        file_id: Some(FileId::new(1, 9)),
        trigger: Trigger::Event(&write),
        context: Context::default(),
    };
    let built = build_known_bad_alert(&m);
    assert_eq!(built.proc, write.proc);
    assert_eq!(built.ts_wall, write.ts_wall);
    let json = serde_json::to_string(alert_of(&built)).unwrap();
    let snap = serde_json::to_string(&*snapshot()).unwrap();
    let expected = [
        r#"{"rule_id":"ioc:local-t","title":"Known bad file content: Family-X","#,
        r#""category":"malware","severity":"critical","confidence":"high","attack":[],"#,
        r#""count":1,"evidence":{"#,
        &format!(r#""events":[{{"boot_id":"{BOOT_TEXT}","event_id":"8"}}],"#),
        &format!(r#""processes":[{{"key":{{"pid":100,"start_ns":"5"}},"snapshot":{snap}}}],"#),
        r#""user":{"id":"1000"},"login_ip":"198.51.100.7","#,
        r#""files":[{"path":"/tmp/dropper","id":"1:9","sha256":""#,
        &"5a".repeat(32),
        r#""}],"connections":[],"first_seen":"1080","last_seen":"1080","#,
        r#""dedupe":{"process":{"pid":100,"start_ns":"5"},"#,
        r#""object":[{"field":"file.id","value":"1:9"}]}}}"#,
    ]
    .concat();
    assert_eq!(json, expected);

    // A scheduled scan: no process, no event, the verdict's times; the
    // list defaults (high, medium) and no label.
    let set = ioc_set("", &"5a".repeat(32));
    let hit = set.lookup_sha256(&digest).unwrap();
    let m = KnownBad {
        hit,
        path: &path,
        file_id: None,
        trigger: Trigger::Scan {
            mono: MonoTime::from_nanos(7),
            wall: WallTime::from_unix_nanos(8),
        },
        context: Context::default(),
    };
    let built = build_known_bad_alert(&m);
    assert_eq!(
        (built.proc.clone(), built.ts_mono_ns, built.ts_wall),
        (None, MonoTime::from_nanos(7), WallTime::from_unix_nanos(8))
    );
    let alert = alert_of(&built);
    assert_eq!(alert.title.as_str(), Some(KNOWN_BAD_TITLE));
    assert_eq!(
        (alert.severity, alert.confidence),
        (Severity::High, antimalware_common::Confidence::Medium)
    );
    assert!(alert.evidence.events.items().is_empty());
    assert!(alert.evidence.processes.items().is_empty());
    let dedupe = alert.evidence.dedupe.as_deref().unwrap();
    assert_eq!(dedupe.process, None);
    assert_eq!(
        parts(dedupe.object.items()),
        pairs(&[("file.path", "/tmp/dropper")])
    );
    assert_eq!(
        alert.evidence.first_seen,
        Some(WallTime::from_unix_nanos(8))
    );
}

#[test]
fn the_queue_loss_health_alert_has_the_pinned_wire_form() {
    let built = build_agent_alert(
        AgentAlert::QueueLoss,
        MonoTime::from_nanos(5),
        WallTime::from_unix_nanos(6),
    );
    assert_eq!(built.proc, None);
    assert_eq!(
        (built.ts_mono_ns, built.ts_wall),
        (MonoTime::from_nanos(5), WallTime::from_unix_nanos(6))
    );
    let json = serde_json::to_string(alert_of(&built)).unwrap();
    assert_eq!(
        json,
        concat!(
            r#"{"rule_id":"agent:queue-loss","#,
            r#""title":"Events were lost: the event queue was full","#,
            r#""category":"anomaly","severity":"medium","confidence":"high","attack":[],"#,
            r#""count":1,"evidence":{"events":[],"processes":[],"files":[],"#,
            r#""connections":[],"first_seen":"6","last_seen":"6","dedupe":{"object":[]}}}"#
        )
    );
    // No rule file can use the namespace (RULES.md 2.4 ids have no `:`).
    assert!(Field::from_name("agent").is_none());
}

// ---- dedupe objects (RULES.md 8.3), one test per domain ----

fn object(payload: EventPayload, proc: Option<ProcessRef>) -> Vec<(String, String)> {
    let parts = parts(object_of(&ev(1, 1, payload, proc)).items());
    for (field, _) in &parts {
        assert!(
            Field::from_name(field).is_some(),
            "{field} is not a RULES.md field"
        );
    }
    parts
}

#[test]
fn process_objects() {
    let exec = EventPayload::ProcessExec(Exec {
        argv: Argv::default(),
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    });
    assert_eq!(
        object(exec.clone(), Some(actor())),
        pairs(&[("process.exe_id", "1:2")])
    );
    let path_only = ProcessRef::with_snapshot(
        ProcessKey::new(1, 1),
        Arc::new(ProcessSnapshot {
            exe: Some(PathText::from("/usr/bin/nc")),
            ..ProcessSnapshot::default()
        }),
    );
    assert_eq!(
        object(exec.clone(), Some(path_only)),
        pairs(&[("process.exe", "/usr/bin/nc")])
    );
    let empty =
        ProcessRef::with_snapshot(ProcessKey::new(1, 1), Arc::new(ProcessSnapshot::default()));
    assert!(object(exec.clone(), Some(empty)).is_empty());
    assert!(object(exec, Some(ProcessRef::new(ProcessKey::new(1, 1)))).is_empty());

    let target = ProcessAccess {
        target: ProcessKey::new(42, 7),
    };
    assert_eq!(
        object(EventPayload::ProcessPtrace(target), None),
        pairs(&[("target.key", "42@7")])
    );
    assert_eq!(
        object(EventPayload::ProcessVmWrite(target), None),
        pairs(&[("target.key", "42@7")])
    );
    let change = CredChange {
        old: creds(1000),
        new: Credentials {
            euid: UserId::from_uid(0),
            ..creds(1000)
        },
        old_caps: None,
        new_caps: None,
    };
    assert_eq!(
        object(EventPayload::ProcessCredChange(change), None),
        pairs(&[("cred.new.euid", "0")])
    );
    let rename = Rename {
        old: None,
        new: NameText::from("[kworker/0:1]"),
    };
    assert_eq!(
        object(EventPayload::ProcessRename(rename), None),
        pairs(&[("rename.new", "[kworker/0:1]")])
    );
    let memfd = MemfdCreate {
        name: NameText::from("x"),
        id: Some(FileId::new(0, 1)),
    };
    assert_eq!(
        object(EventPayload::ProcessMemfdCreate(memfd), None),
        pairs(&[("memfd.name", "x")])
    );
    assert!(
        object(
            EventPayload::ProcessFork(Fork {
                child: ProcessKey::new(1, 1)
            }),
            None
        )
        .is_empty()
    );
    assert!(
        object(
            EventPayload::ProcessExit(Exit {
                code: None,
                signal: None
            }),
            None
        )
        .is_empty()
    );
}

#[test]
fn file_objects() {
    let with_id = file_payload("/etc/passwd", Some(FileId::new(8, 1)));
    let without = file_payload("/etc/passwd", None);
    for make in [
        EventPayload::FileCreate as fn(FileEvent) -> EventPayload,
        EventPayload::FileWriteClose,
        EventPayload::FileDelete,
        EventPayload::FileAttrChange,
    ] {
        assert_eq!(
            object(make(with_id.clone()), None),
            pairs(&[("file.id", "8:1")])
        );
        assert_eq!(
            object(make(without.clone()), None),
            pairs(&[("file.path", "/etc/passwd")])
        );
    }
    let rename = FileRename {
        path: PathText::from("/b"),
        id: None,
        from: PathText::from("/a"),
        meta: None,
    };
    assert_eq!(
        object(EventPayload::FileRenameTo(rename.clone()), None),
        pairs(&[("file.path", "/b")])
    );
    let renamed = FileRename {
        id: Some(FileId::new(2, 2)),
        ..rename
    };
    assert_eq!(
        object(EventPayload::FileRenameTo(renamed), None),
        pairs(&[("file.id", "2:2")])
    );
    let read = SensitiveRead {
        path: PathText::from("/etc/shadow"),
        id: None,
        target: None,
    };
    assert_eq!(
        object(EventPayload::FileSensitiveRead(read.clone()), None),
        pairs(&[("file.path", "/etc/shadow")])
    );
    let read = SensitiveRead {
        id: Some(FileId::new(3, 3)),
        ..read
    };
    assert_eq!(
        object(EventPayload::FileSensitiveRead(read), None),
        pairs(&[("file.id", "3:3")])
    );
    // Truncation is part of the value: a cut path differs from the same
    // bytes uncut.
    let cut = object_of(&ev(
        1,
        1,
        EventPayload::FileCreate(FileEvent {
            path: PathText::from_partial_bytes(b"/tmp/a"),
            id: None,
            meta: None,
        }),
        None,
    ));
    let whole = object_of(&ev(
        1,
        1,
        EventPayload::FileCreate(file_payload("/tmp/a", None)),
        None,
    ));
    assert_ne!(cut, whole);
    assert!(cut.items()[0].value.is_truncated());
}

#[test]
fn net_objects() {
    for make in [
        EventPayload::NetConnect as fn(Connection) -> EventPayload,
        EventPayload::NetAccept,
        EventPayload::NetClose,
    ] {
        assert_eq!(
            object(make(connect("203.0.113.5:443")), None),
            pairs(&[("net.remote.ip", "203.0.113.5"), ("net.remote.port", "443")])
        );
        assert_eq!(
            object(make(connect("[::ffff:203.0.113.5]:443")), None),
            pairs(&[("net.remote.ip", "203.0.113.5"), ("net.remote.port", "443")]),
            "IPv4-mapped addresses compare as IPv4"
        );
        assert_eq!(
            object(make(connect("[2001:db8::1]:22")), None),
            pairs(&[("net.remote.ip", "2001:db8::1"), ("net.remote.port", "22")])
        );
        let unconnected = Connection {
            remote: None,
            ..connect("203.0.113.5:443")
        };
        assert!(object(make(unconnected), None).is_empty());
    }
    let listen = Connection {
        protocol: Protocol::Tcp,
        direction: None,
        local: Some("[::]:8080".parse::<SocketAddr>().unwrap()),
        remote: None,
    };
    assert_eq!(
        object(EventPayload::NetListen(listen.clone()), None),
        pairs(&[("net.local.port", "8080")])
    );
    let unbound = Connection {
        local: None,
        ..listen
    };
    assert!(object(EventPayload::NetListen(unbound), None).is_empty());
    let raw = RawSocket {
        family: SocketFamily::Inet6,
        protocol: 58,
    };
    assert_eq!(
        object(EventPayload::NetRawSocket(raw), None),
        pairs(&[("net.raw.family", "inet6"), ("net.raw.protocol", "58")])
    );
    let promisc = Promisc {
        interface: NameText::from("eth0"),
        enabled: true,
    };
    assert_eq!(
        object(EventPayload::NetPromisc(promisc), None),
        pairs(&[("net.promisc.interface", "eth0")])
    );
}

#[test]
fn auth_objects() {
    let login = AuthEvent {
        service: AuthService::Sshd,
        outcome: Outcome::Failure,
        user: Some(User {
            id: Some(UserId::from_uid(0)),
            name: Some(NameText::from("root")),
        }),
        target_user: None,
        source: Some("::ffff:192.0.2.9".parse().unwrap()),
        session: None,
        tty: None,
    };
    for make in [
        EventPayload::AuthLogin as fn(AuthEvent) -> EventPayload,
        EventPayload::AuthSudo,
        EventPayload::AuthSu,
    ] {
        assert_eq!(
            object(make(login.clone()), None),
            pairs(&[("auth.source", "192.0.2.9"), ("auth.user.name", "root")])
        );
    }
    let local = AuthEvent {
        source: None,
        ..login.clone()
    };
    assert_eq!(
        object(EventPayload::AuthSudo(local), None),
        pairs(&[("auth.user.name", "root")])
    );
    let nameless = AuthEvent {
        user: Some(User {
            id: Some(UserId::from_uid(0)),
            name: None,
        }),
        ..login.clone()
    };
    assert_eq!(
        object(EventPayload::AuthLogin(nameless), None),
        pairs(&[("auth.source", "192.0.2.9")])
    );
    let anonymous = AuthEvent {
        user: None,
        source: None,
        ..login
    };
    assert!(object(EventPayload::AuthLogin(anonymous), None).is_empty());
}

#[test]
fn kernel_objects() {
    let module = KernelModule {
        name: NameText::from("evil"),
        path: Some(PathText::from("/tmp/evil.ko")),
        id: Some(FileId::new(1, 1)),
    };
    assert_eq!(
        object(EventPayload::KernelModuleLoad(module.clone()), None),
        pairs(&[("kernel.module.name", "evil")])
    );
    assert_eq!(
        object(EventPayload::KernelModuleUnload(module), None),
        pairs(&[("kernel.module.name", "evil")])
    );
    let named = BpfLoad {
        prog_type: Some(NameText::from("kprobe")),
        name: Some(NameText::from("hide")),
        prog_id: Some(3),
    };
    assert_eq!(
        object(EventPayload::KernelBpfLoad(named.clone()), None),
        pairs(&[("kernel.bpf.name", "hide")])
    );
    let typed = BpfLoad {
        name: None,
        ..named
    };
    assert_eq!(
        object(EventPayload::KernelBpfLoad(typed), None),
        pairs(&[("kernel.bpf.prog_type", "kprobe")])
    );
    assert!(object(EventPayload::KernelBpfLoad(BpfLoad::default()), None).is_empty());
    let kexec = KexecLoad {
        path: Some(PathText::from("/boot/k")),
        id: Some(FileId::new(5, 6)),
    };
    assert_eq!(
        object(EventPayload::KernelKexecLoad(kexec.clone()), None),
        pairs(&[("kernel.kexec.id", "5:6")])
    );
    let by_path = KexecLoad { id: None, ..kexec };
    assert_eq!(
        object(EventPayload::KernelKexecLoad(by_path), None),
        pairs(&[("kernel.kexec.path", "/boot/k")])
    );
    assert!(object(EventPayload::KernelKexecLoad(KexecLoad::default()), None).is_empty());
    let mount = Mount {
        source: None,
        target: PathText::from("/mnt"),
        fs_type: None,
    };
    assert_eq!(
        object(EventPayload::KernelMount(mount), None),
        pairs(&[("kernel.mount.target", "/mnt")])
    );
}

#[test]
fn key_parts_need_a_valid_field_name() {
    let part = key_part("auth.source", b"192.0.2.1").unwrap();
    assert_eq!(parts(&[part]), pairs(&[("auth.source", "192.0.2.1")]));
    assert!(key_part("Auth.Source", b"x").is_none());
    assert!(key_part("", b"x").is_none());
    let long = vec![b'a'; 5000];
    assert!(key_part("file.path", &long).unwrap().value.is_truncated());
}
