use std::num::NonZeroU32;

use super::*;
use crate::limits::{ARGV_MAX_ARGS, ARGV_MAX_BYTES, ENV_MAX_BYTES, NAME_MAX_BYTES, PATH_MAX_BYTES};
use crate::{
    Argv, AuthService, BootId, Capabilities, Category, Confidence, Credentials, EventId,
    EventPayload, FileId, FileMeta, GroupId, List, MonoTime, Outcome, ProcessKey, Protocol,
    Provenance, Severity, SocketFamily, Text, UserId, WallTime,
};

/// The inline size every event has.
const EVENT: usize = size_of::<SensorEvent>();

/// The allocation of a shared process snapshot.
const SNAPSHOT: usize = 2 * size_of::<usize>() + size_of::<ProcessSnapshot>();

/// `n` bytes of text.
fn text<const MAX: usize>(n: usize) -> Text<MAX> {
    Text::from_bytes(&vec![b'a'; n])
}

fn event(proc: Option<ProcessRef>, payload: EventPayload) -> SensorEvent {
    SensorEvent {
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(1),
        proc,
        payload,
    }
}

/// The heap a payload owns, through the estimate of an event without a
/// process.
fn heap(payload: EventPayload) -> usize {
    event(None, payload).size_estimate() - EVENT
}

fn key() -> ProcessKey {
    ProcessKey::new(7, 7)
}

fn creds() -> Credentials {
    let (u, g) = (UserId::from_uid(1), GroupId::from_gid(1));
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

/// A snapshot whose texts are 3 + 5 + 7 + 11 + 13 = 39 bytes.
fn snapshot() -> Arc<ProcessSnapshot> {
    Arc::new(ProcessSnapshot {
        parent: Some(key()),
        name: Some(text(3)),
        exe: Some(text(5)),
        exe_id: Some(FileId::new(1, 2)),
        creds: Some(creds()),
        session_id: Some(1),
        tty: Some(text(7)),
        has_tty: Some(true),
        login_ip: Some("192.0.2.1".parse().unwrap()),
        cgroup_id: Some(1),
        container: Some(Container {
            id: text(11),
            runtime: Some(text(13)),
        }),
    })
}

#[test]
fn a_minimal_event_is_its_inline_size() {
    let fork = EventPayload::ProcessFork(Fork { child: key() });
    assert_eq!(event(None, fork.clone()).size_estimate(), EVENT);
    assert_eq!(
        event(Some(ProcessRef::new(key())), fork).size_estimate(),
        EVENT
    );
    let caps = Capabilities {
        effective: 1,
        permitted: 1,
        inheritable: 1,
        ambient: 1,
    };
    for payload in [
        EventPayload::ProcessExit(Exit {
            code: Some(1),
            signal: Some(9),
        }),
        EventPayload::ProcessCredChange(CredChange {
            old: creds(),
            new: creds(),
            old_caps: Some(caps),
            new_caps: Some(caps),
        }),
        EventPayload::ProcessPtrace(ProcessAccess { target: key() }),
        EventPayload::ProcessVmWrite(ProcessAccess { target: key() }),
        EventPayload::NetRawSocket(RawSocket {
            family: SocketFamily::Packet,
            protocol: 3,
        }),
        EventPayload::KernelBpfLoad(BpfLoad::default()),
        EventPayload::KernelKexecLoad(KexecLoad::default()),
    ] {
        assert_eq!(heap(payload.clone()), 0, "{payload:?}");
    }
}

#[test]
fn the_snapshot_is_counted_in_full_by_every_event() {
    let shared = snapshot();
    let with = |snapshot: Arc<ProcessSnapshot>| {
        event(
            Some(ProcessRef::with_snapshot(key(), snapshot)),
            EventPayload::ProcessFork(Fork { child: key() }),
        )
        .size_estimate()
    };
    let first = with(Arc::clone(&shared));
    let second = with(Arc::clone(&shared));
    assert_eq!(first, EVENT + SNAPSHOT + 39);
    assert_eq!(second, first, "a shared snapshot is counted again");

    let no_runtime = Arc::new(ProcessSnapshot {
        container: Some(Container {
            id: text(11),
            runtime: None,
        }),
        ..(*shared).clone()
    });
    assert_eq!(with(no_runtime), EVENT + SNAPSHOT + 26);
    assert_eq!(with(Arc::new(ProcessSnapshot::default())), EVENT + SNAPSHOT);
}

#[test]
fn process_payloads_count_their_texts_and_argument_slots() {
    // A clone allocates only the arguments it holds, so each event gets a
    // fresh command line, whose slots are those of `argv`.
    let argv = || Argv::from_args(["ab", "cde"]);
    let slots = argv().capacity() * size_of::<crate::ArgText>();
    let exec = |cwd, env| Exec {
        argv: argv(),
        requested_path: None,
        cwd,
        env,
        stdio: None,
        fileless: None,
        caps: None,
    };
    let env = ExecEnv {
        ld_preload: Some(text(19)),
        ld_library_path: Some(text(23)),
        path: Some(text(29)),
    };
    assert_eq!(
        heap(EventPayload::ProcessExec(exec(Some(text(17)), Some(env)))),
        slots + 5 + 17 + 19 + 23 + 29
    );
    let bare = exec(None, Some(ExecEnv::default()));
    assert_eq!(heap(EventPayload::ProcessExec(bare)), slots + 5);
    assert_eq!(
        heap(EventPayload::ProcessRename(Rename {
            old: Some(text(2)),
            new: text(3),
        })),
        5
    );
    assert_eq!(
        heap(EventPayload::ProcessMemfdCreate(MemfdCreate {
            name: text(4),
            id: Some(FileId::new(1, 1)),
        })),
        4
    );
}

#[test]
fn file_payloads_count_their_paths() {
    let meta = FileMeta {
        mode: Some(0o644),
        owner: None,
        group: None,
        size: 1,
        mtime: WallTime::from_unix_nanos(1),
        ctime: WallTime::from_unix_nanos(1),
    };
    let file = FileEvent {
        path: text(6),
        id: Some(FileId::new(1, 1)),
        meta: Some(meta),
    };
    assert_eq!(heap(EventPayload::FileCreate(file.clone())), 6);
    assert_eq!(heap(EventPayload::FileDelete(file)), 6);
    let rename = FileRename {
        path: text(7),
        id: None,
        from: text(8),
        meta: Some(meta),
    };
    assert_eq!(heap(EventPayload::FileRenameTo(rename)), 15);
    let read = SensitiveRead {
        path: text(9),
        id: None,
        target: Some(key()),
    };
    assert_eq!(heap(EventPayload::FileSensitiveRead(read)), 9);
}

#[test]
fn net_payloads_count_names_they_keep() {
    let connection = |protocol| Connection {
        protocol,
        direction: None,
        local: None,
        remote: Some("192.0.2.1:443".parse().unwrap()),
    };
    assert_eq!(heap(EventPayload::NetConnect(connection(Protocol::Tcp))), 0);
    let sctp = Protocol::from_name("sctp").unwrap();
    assert_eq!(heap(EventPayload::NetListen(connection(sctp))), 4);
    let promisc = Promisc {
        interface: text(5),
        enabled: true,
    };
    assert_eq!(heap(EventPayload::NetPromisc(promisc)), 5);
}

#[test]
fn auth_payloads_count_every_text() {
    let user = |n| User {
        id: Some(UserId::from_uid(0)),
        name: Some(text(n)),
    };
    let full = AuthEvent {
        service: AuthService::from_name("cron").unwrap(),
        outcome: Outcome::Failure,
        user: Some(user(5)),
        target_user: Some(user(6)),
        source: Some("192.0.2.7".parse().unwrap()),
        session: Some(text(7)),
        tty: Some(text(8)),
    };
    assert_eq!(
        heap(EventPayload::AuthLogin(full.clone())),
        4 + 5 + 6 + 7 + 8
    );
    let sshd = AuthEvent {
        service: AuthService::Sshd,
        user: Some(User {
            id: None,
            name: None,
        }),
        ..full
    };
    assert_eq!(heap(EventPayload::AuthSudo(sshd)), 6 + 7 + 8);
}

#[test]
fn kernel_payloads_count_every_text() {
    let module = KernelModule {
        name: text(3),
        path: Some(text(4)),
        id: None,
    };
    assert_eq!(heap(EventPayload::KernelModuleLoad(module)), 7);
    let bpf = BpfLoad {
        prog_type: Some(text(5)),
        name: Some(text(6)),
        prog_id: Some(1),
    };
    assert_eq!(heap(EventPayload::KernelBpfLoad(bpf)), 11);
    let kexec = KexecLoad {
        path: Some(text(7)),
        id: None,
    };
    assert_eq!(heap(EventPayload::KernelKexecLoad(kexec)), 7);
    let mount = Mount {
        source: Some(text(8)),
        target: text(9),
        fs_type: Some(text(10)),
    };
    assert_eq!(heap(EventPayload::KernelMount(mount)), 27);
}

#[test]
fn an_alert_counts_its_lists_and_their_items() {
    let shared = snapshot();
    let argv = Argv::from_args(["x"]);
    let argv_heap = argv.capacity() * size_of::<crate::ArgText>() + 1;
    let alert = Alert {
        rule_id: text(3),
        title: text(4),
        category: Category::Behavior,
        severity: Severity::High,
        confidence: Confidence::Low,
        attack: List::from_items([TechniqueId::new(1059, None).unwrap(); 2]),
        count: NonZeroU32::MIN,
        evidence: Evidence {
            events: List::from_items([EventKey {
                boot_id: BootId::from_bytes([1; 16]),
                event_id: EventId::new(1),
            }]),
            processes: List::from_items([ProcessEvidence {
                key: key(),
                snapshot: Some(Arc::clone(&shared)),
                argv: Some(argv),
                provenance: Some(BinaryProvenance {
                    label: Provenance::PackagedModified,
                    package: Some(text(5)),
                }),
            }]),
            user: Some(User {
                id: None,
                name: Some(text(6)),
            }),
            login_ip: None,
            files: List::from_items([FileEvidence {
                path: text(7),
                id: None,
                sha256: None,
            }]),
            connections: List::from_items([Connection {
                protocol: Protocol::from_name("quic").unwrap(),
                direction: None,
                local: None,
                remote: None,
            }]),
            target: Some(Box::new(ProcessEvidence {
                key: key(),
                snapshot: None,
                argv: None,
                provenance: Some(BinaryProvenance {
                    label: Provenance::Unknown,
                    package: Some(text(8)),
                }),
            })),
            first_seen: Some(WallTime::from_unix_nanos(1)),
            last_seen: Some(WallTime::from_unix_nanos(2)),
            dedupe: Some(Box::new(DedupeKey {
                process: Some(key()),
                object: List::from_items([KeyPart {
                    field: crate::Ident::new("file.id").unwrap(),
                    value: text(9),
                }]),
            })),
        },
    };
    let evidence = &alert.evidence;
    let object = &evidence.dedupe.as_ref().unwrap().object;
    let slots = alert.attack.capacity() * size_of::<TechniqueId>()
        + evidence.events.capacity() * size_of::<EventKey>()
        + evidence.processes.capacity() * size_of::<ProcessEvidence>()
        + evidence.files.capacity() * size_of::<FileEvidence>()
        + evidence.connections.capacity() * size_of::<Connection>()
        + object.capacity() * size_of::<KeyPart>()
        + size_of::<ProcessEvidence>()
        + size_of::<DedupeKey>();
    assert_eq!(alert.attack.capacity(), 2);
    // "quic" is 4 bytes, "file.id" 7.
    let texts = 3 + 4 + (SNAPSHOT + 39) + argv_heap + 5 + 6 + 7 + 4 + 8 + 7 + 9;
    assert_eq!(heap(EventPayload::AlertRaise(alert)), slots + texts);
}

#[test]
fn the_largest_alert_is_at_least_its_texts() {
    let (alert, _) = crate::payload::largest_alert();
    let evidence = &alert.evidence;
    let mut texts = alert.rule_id.len() + alert.title.len();
    for process in evidence.processes.items() {
        let argv = process.argv.as_ref().unwrap();
        texts += argv.args().iter().map(Text::len).sum::<usize>();
        let s = process.snapshot.as_ref().unwrap();
        texts += s.exe.as_ref().unwrap().len() + s.name.as_ref().unwrap().len();
    }
    texts += evidence
        .files
        .items()
        .iter()
        .map(|f| f.path.len())
        .sum::<usize>();
    let estimate = event(None, EventPayload::AlertRaise(alert)).size_estimate();
    println!("largest alert: estimate {estimate} bytes, texts {texts}");
    assert!(estimate >= texts, "{estimate} < {texts}");
    assert!(estimate < 1 << 20, "{estimate}");
}

/// The largest exec event the limits allow: every text at its limit.
fn maximal_exec() -> (SensorEvent, usize) {
    let arg = vec![b'a'; ARGV_MAX_BYTES / ARGV_MAX_ARGS];
    let argv = Argv::from_args(vec![arg; ARGV_MAX_ARGS]);
    let snapshot = Arc::new(ProcessSnapshot {
        name: Some(text(NAME_MAX_BYTES)),
        exe: Some(text(PATH_MAX_BYTES)),
        tty: Some(text(NAME_MAX_BYTES)),
        container: Some(Container {
            id: text(NAME_MAX_BYTES),
            runtime: Some(text(NAME_MAX_BYTES)),
        }),
        ..(*snapshot()).clone()
    });
    let slots = argv.capacity() * size_of::<crate::ArgText>();
    let exec = Exec {
        argv,
        requested_path: Some(text(PATH_MAX_BYTES)),
        cwd: Some(text(PATH_MAX_BYTES)),
        env: Some(ExecEnv {
            ld_preload: Some(text(ENV_MAX_BYTES)),
            ld_library_path: Some(text(ENV_MAX_BYTES)),
            path: Some(text(ENV_MAX_BYTES)),
        }),
        stdio: None,
        fileless: None,
        caps: None,
    };
    let texts = ARGV_MAX_BYTES + PATH_MAX_BYTES * 3 + ENV_MAX_BYTES * 3 + NAME_MAX_BYTES * 4;
    let event = event(
        Some(ProcessRef::with_snapshot(key(), snapshot)),
        EventPayload::ProcessExec(exec),
    );
    assert_eq!(
        event.size_estimate(),
        EVENT + slots + SNAPSHOT + texts,
        "by construction"
    );
    (event, texts)
}

#[test]
fn a_maximal_exec_event_is_within_a_factor_of_its_texts() {
    let (event, texts) = maximal_exec();
    let estimate = event.size_estimate();
    println!("maximal exec event: estimate {estimate} bytes, texts {texts}");
    assert!(estimate >= texts);
    assert!(estimate * 2 <= texts * 3, "{estimate} vs {texts}");
}

#[test]
fn the_estimate_grows_with_every_byte_and_argument() {
    let exec = |argv: Argv| {
        event(
            None,
            EventPayload::ProcessExec(Exec {
                argv,
                requested_path: None,
                cwd: None,
                env: None,
                stdio: None,
                fileless: None,
                caps: None,
            }),
        )
        .size_estimate()
    };
    let mut last = exec(Argv::from_args([""]));
    for n in 1..=ARGV_MAX_BYTES {
        let next = exec(Argv::from_args([vec![b'x'; n]]));
        assert_eq!(next, last + 1, "argument of {n} bytes");
        last = next;
    }
    let mut last = exec(Argv::default());
    for n in 1..=ARGV_MAX_ARGS {
        let next = exec(Argv::from_args(vec!["x"; n]));
        assert!(next > last, "{n} arguments");
        last = next;
    }
    let file = |n| {
        heap(EventPayload::FileWriteClose(FileEvent {
            path: text(n),
            id: None,
            meta: None,
        }))
    };
    for n in 0..=PATH_MAX_BYTES {
        assert_eq!(file(n), n);
    }
    let bytes = Text::<8>::from_bytes(&[0xff, 0xfe, 0xfd]);
    assert_eq!((bytes.as_str(), bytes.heap_size()), (None, 3));
}

/// Owns more heap than any value can, to test saturation.
struct Huge;

impl HeapSize for Huge {
    fn heap_size(&self) -> usize {
        usize::MAX - 1
    }
}

#[test]
fn the_estimate_saturates_instead_of_overflowing() {
    assert_eq!(total([2, 3, 5]), 10);
    assert_eq!(total([usize::MAX, 1]), usize::MAX);
    assert_eq!(total::<0>([]), 0);
    assert_eq!(
        List::<Huge, 4>::from_items([Huge, Huge]).heap_size(),
        usize::MAX
    );
    assert_eq!(Some(Huge).heap_size(), usize::MAX - 1);
    assert_eq!(None::<Huge>.heap_size(), 0);
    assert_eq!(Arc::new(Huge).heap_size(), usize::MAX);
    assert_eq!(Arc::new(1_u8).heap_size(), 2 * size_of::<usize>() + 1);
}

impl HeapSize for u8 {
    fn heap_size(&self) -> usize {
        0
    }
}
