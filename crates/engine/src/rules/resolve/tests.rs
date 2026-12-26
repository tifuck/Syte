use std::num::NonZeroU32;
use std::sync::Arc;

use syte_common::limits::{ALERT_PROCESSES_MAX, ARGV_MAX_BYTES};
use syte_common::{
    Alert, AuthEvent, AuthService, BootId, BpfLoad, Capabilities, Category, Confidence, Connection,
    CredChange, Credentials, Direction, EventId, EventKind, Evidence, Exec, Exit, FileRename, Fork,
    GroupId, HostId, List, MonoTime, Mount, NameText, Outcome, ProcessAccess, ProcessRef,
    ProcessSnapshot, Promisc, Protocol, SensitiveRead, Severity, User, UserId, WallTime,
};

use super::*;
use crate::rules::{Code, RESERVED_FIELDS, Source, limits::WINDOW_MAX, parse_file};

const START: MonoTime = MonoTime::from_nanos(0);

fn key(pid: u32) -> ProcessKey {
    ProcessKey::new(pid, 1)
}

fn image(name: &str) -> Exec {
    Exec {
        argv: Argv::from_args([name]),
        requested_path: None,
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    }
}

fn snapshot(name: &str, parent: Option<ProcessKey>) -> ProcessSnapshot {
    ProcessSnapshot {
        name: Some(name.into()),
        parent,
        ..ProcessSnapshot::default()
    }
}

fn event(at: u64, pid: u32, payload: P) -> Event {
    Event {
        event_id: EventId::new(at),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(at),
        ts_wall: WallTime::from_unix_nanos(at),
        proc: Some(ProcessRef::new(key(pid))),
        payload,
    }
}

fn one(fields: EventFields<'_>, field: F) -> Option<FieldValue<'_>> {
    let mut values = fields.values(field);
    let value = values.next().unwrap();
    assert!(values.next().is_none(), "{}", field.name());
    value
}

fn bytes(value: &[u8], truncated: bool) -> Option<FieldValue<'_>> {
    Some(V::Text {
        bytes: Cow::Borrowed(value),
        truncated,
    })
}

#[test]
fn unsupported_is_not_absence() {
    let alert = Alert {
        rule_id: "LOCAL-T".into(),
        title: "Example".into(),
        category: Category::Integrity,
        severity: Severity::High,
        confidence: Confidence::High,
        attack: List::new(),
        count: NonZeroU32::MIN,
        evidence: Evidence::default(),
    };
    let event = event(1, 2, P::AlertRaise(alert));
    assert!(EventFields::new(&event, &ProcessTree::new(0, 0)).is_none());

    for &(name, _) in RESERVED_FIELDS {
        let rule = format!(
            "format: 1\nid: LOCAL-T\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
             severity: low\nconfidence: low\nevent: process.exec\nmatch:\n  {name}: {{exists: false}}\n"
        );
        let parsed = parse_file(Source::Local, "example.rules.yaml", rule.as_bytes());
        assert!(parsed.documents().is_empty(), "{name}");
        assert!(parsed.diagnostics().iter().any(|d| d.code() == Code::R019));
    }
}

#[test]
fn argv_keeps_boundaries_and_distinguishes_cut_arguments_from_a_cut_list() {
    let tree = ProcessTree::new(0, 0);
    let argv = Argv::from_partial_args([&b""[..], b"a b", b"\xff", b""]);
    let event = event(1, 2, P::ProcessExec(Exec { argv, ..image("") }));
    let fields = EventFields::new(&event, &tree).unwrap();
    let Some(V::Args(args)) = one(fields, F::ProcessArgs) else {
        panic!("missing arguments");
    };
    assert_eq!(args.args().len(), 4);
    assert!(args.is_truncated());
    assert!(args.args().iter().all(|a| !a.is_truncated()));
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b" a b \xff ", true));

    let long = [b'x'; ARGV_MAX_BYTES];
    let argv = Argv::from_args([&b"a"[..], &long]);
    assert!(argv.args()[1].is_truncated());
    let mut joined = b"a ".to_vec();
    joined.extend_from_slice(&long[1..]);
    assert_eq!(Some(cmdline(&argv)), bytes(&joined, true));
    let full = Argv::from_args([&long[..], b""]);
    let expected = [&long[..], b" "].concat();
    assert_eq!(Some(cmdline(&full)), bytes(&expected, false));
}

#[test]
fn snapshot_and_exec_payload_win_over_a_newer_tree_image() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let mut newer = event(2, 7, P::ProcessExec(image("latest")));
    newer.proc = Some(ProcessRef::with_snapshot(
        key(7),
        Arc::new(snapshot("new", None)),
    ));
    tree.observe(&newer);
    let mut delayed = event(1, 7, P::ProcessExec(image("original")));
    delayed.proc = Some(ProcessRef::with_snapshot(
        key(7),
        Arc::new(snapshot("old", None)),
    ));
    tree.observe(&delayed);
    let fields = EventFields::new(&delayed, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessName), bytes(b"old", false));
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b"original", false));

    let exit = event(3, 7, P::ProcessExit(Exit::default()));
    tree.observe(&exit);
    let fields = EventFields::new(&exit, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessName), None);
    assert_eq!(one(fields, F::ProcessKey), Some(V::ProcKey(key(7))));
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b"latest", false));
    assert_eq!(one(fields, F::ExitCode), None);
}

#[test]
fn stale_actor_keeps_event_facts_but_not_replacement_exec_or_creator() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    assert!(tree.seed(START, key(2), snapshot("creator", None), image("creator")));
    tree.observe(&event(10, 3, P::ProcessExit(Exit::default())));
    tree.observe(&event(20, 2, P::ProcessFork(Fork { child: key(3) })));
    tree.observe(&event(21, 3, P::ProcessExec(image("replacement"))));
    let access = P::ProcessPtrace(ProcessAccess { target: key(2) });
    let mut stale = event(9, 3, access.clone());
    stale.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("original", None)),
    ));
    tree.observe(&stale);
    let fields = EventFields::new(&stale, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessName), bytes(b"original", false));
    assert_eq!(one(fields, F::TargetName), bytes(b"creator", false));
    assert_eq!(one(fields, F::ProcessArgs), None);
    assert_eq!(one(fields, F::ProcessCmdline), None);
    assert_eq!(one(fields, F::ProcessParentKey), None);
    assert_eq!(one(fields, F::ParentName), None);
    assert_eq!(one(fields, F::AncestorsPid), None);

    // An event from within the retained lifetime still has its image and creator.
    tree.observe(&event(30, 3, P::ProcessExit(Exit::default())));
    let late = event(25, 3, access);
    tree.observe(&late);
    let fields = EventFields::new(&late, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b"replacement", false));
    assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(2))));
    assert_eq!(one(fields, F::AncestorsName), bytes(b"creator", false));
}

#[test]
fn target_facts_require_access_within_the_retained_lifetime() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    tree.observe(&event(10, 3, P::ProcessExit(Exit::default())));
    let mut exec = event(20, 3, P::ProcessExec(image("replacement")));
    exec.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("new", None)),
    ));
    tree.observe(&exec);
    tree.observe(&event(30, 3, P::ProcessExit(Exit::default())));
    for at in [9, 19, 25, 31] {
        let access = event(at, 4, P::ProcessVmWrite(ProcessAccess { target: key(3) }));
        tree.observe(&access);
        let fields = EventFields::new(&access, &tree).unwrap();
        assert_eq!(one(fields, F::TargetKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::TargetPid), Some(V::Int(3)));
        if at == 25 {
            assert_eq!(one(fields, F::TargetName), bytes(b"new", false));
            assert_eq!(one(fields, F::TargetCmdline), bytes(b"replacement", false));
        } else {
            assert_eq!(one(fields, F::TargetName), None);
            assert_eq!(one(fields, F::TargetArgs), None);
        }
    }
}

#[test]
fn late_snapshot_parent_cannot_point_to_a_younger_lifetime() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    tree.observe(&event(10, 3, P::ProcessExit(Exit::default())));
    tree.observe(&event(20, 3, P::ProcessExec(image("replacement"))));
    let mut child = event(9, 4, P::ProcessExec(image("child")));
    child.proc = Some(ProcessRef::with_snapshot(
        key(4),
        Arc::new(snapshot("child", Some(key(3)))),
    ));
    tree.observe(&child);
    let fields = EventFields::new(&child, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b"child", false));
    assert_eq!(one(fields, F::ParentArgs), None);
    assert_eq!(one(fields, F::AncestorsPid), None);

    let later = event(25, 4, P::ProcessExit(Exit::default()));
    tree.observe(&later);
    let fields = EventFields::new(&later, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessParentKey), None);
}

#[test]
fn fork_proves_the_creator_before_its_first_snapshot_even_after_a_split() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    assert!(tree.seed(
        START,
        key(2),
        snapshot("future parent", None),
        image("future parent")
    ));
    let mut later = event(30, 3, P::ProcessPtrace(ProcessAccess { target: key(2) }));
    later.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("future", Some(key(2)))),
    ));
    tree.observe(&later);
    tree.observe(&event(20, 3, P::ProcessFork(Fork { child: key(4) })));
    let child = event(21, 4, P::ProcessExec(image("child")));
    tree.observe(&child);
    let access = event(22, 4, P::ProcessPtrace(ProcessAccess { target: key(3) }));
    tree.observe(&access);
    for at in [None, Some(25)] {
        if let Some(at) = at {
            tree.observe(&event(at, 3, P::ProcessExit(Exit::default())));
        }
        let fields = EventFields::new(&child, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::AncestorsPid), Some(V::Int(3)));
        assert_eq!(one(fields, F::ParentName), None);
        let fields = EventFields::new(&access, &tree).unwrap();
        assert_eq!(one(fields, F::TargetName), None);
    }
    let fields = EventFields::new(&later, &tree).unwrap();
    assert_eq!(one(fields, F::ParentName), bytes(b"future parent", false));
}

#[test]
fn snapshot_fallback_binds_a_seeded_parent_before_its_image_is_visible() {
    for seed_first in [true, false] {
        let mut tree = ProcessTree::new(8, 64 * 1024);
        let seed = |tree: &mut ProcessTree| {
            assert!(tree.seed(
                MonoTime::from_nanos(40),
                key(3),
                snapshot("parent", None),
                image("seed")
            ));
            tree.finish_seeding();
        };
        if seed_first {
            seed(&mut tree);
        }
        let mut child = event(10, 4, P::ProcessExec(image("child")));
        child.proc = Some(ProcessRef::with_snapshot(
            key(4),
            Arc::new(snapshot("child", Some(key(3)))),
        ));
        tree.observe(&child);
        if !seed_first {
            let fields = EventFields::new(&child, &tree).unwrap();
            assert_eq!(one(fields, F::ProcessParentKey), None);
            seed(&mut tree);
        }
        let fields = EventFields::new(&child, &tree).unwrap();
        assert_eq!(one(fields, F::ParentName), None);
        assert_eq!(one(fields, F::ParentArgs), None);
        assert_eq!(one(fields, F::AncestorsCmdline), None);

        let exit = event(50, 4, P::ProcessExit(Exit::default()));
        tree.observe(&exit);
        let fields = EventFields::new(&exit, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::ParentName), bytes(b"parent", false));
        assert_eq!(one(fields, F::AncestorsCmdline), bytes(b"seed", false));
        let earlier = EventFields::new(&child, &tree).unwrap();
        assert_eq!(one(earlier, F::ProcessParentKey), Some(V::ProcKey(key(3))));
    }
}

#[test]
fn startup_seed_cannot_backdate_a_creators_image_into_the_fifo_backlog() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    // The walk saw the parent's new image at 40, ahead of all three events.
    assert!(tree.seed(
        MonoTime::from_nanos(40),
        key(3),
        snapshot("seed", None),
        image("seed")
    ));
    tree.finish_seeding();
    let fork = event(10, 3, P::ProcessFork(Fork { child: key(4) }));
    tree.observe(&fork);
    let child = event(20, 4, P::ProcessExec(image("child")));
    tree.observe(&child);
    let fields = EventFields::new(&child, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
    assert_eq!(one(fields, F::ProcessCmdline), bytes(b"child", false));
    assert_eq!(one(fields, F::ParentName), None);
    assert_eq!(one(fields, F::ParentArgs), None);
    assert_eq!(one(fields, F::AncestorsCmdline), None);
    let fields = EventFields::new(&fork, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessArgs), None);

    let mut parent = event(30, 3, P::ProcessExec(image("live")));
    parent.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("live", None)),
    ));
    tree.observe(&parent);
    for at in [31, 41] {
        let access = event(at, 4, P::ProcessPtrace(ProcessAccess { target: key(3) }));
        tree.observe(&access);
        let fields = EventFields::new(&access, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::ParentName), bytes(b"live", false));
        assert_eq!(one(fields, F::TargetCmdline), bytes(b"live", false));
    }
}

#[test]
fn a_saved_seed_and_its_parent_link_are_visible_only_from_observation() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let observed = MonoTime::from_nanos(40);
    assert!(tree.seed(
        observed,
        key(3),
        snapshot("seed", Some(key(2))),
        image("seed")
    ));
    assert!(tree.seed(observed, key(2), snapshot("root", None), image("root")));
    tree.observe(&event(10, 3, P::ProcessFork(Fork { child: key(4) })));
    let mut newer = event(50, 3, P::ProcessPtrace(ProcessAccess { target: key(2) }));
    newer.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("newer", None)),
    ));
    tree.observe(&newer);
    for at in [39, 40, 41] {
        let access = event(at, 4, P::ProcessPtrace(ProcessAccess { target: key(3) }));
        tree.observe(&access);
        let fields = EventFields::new(&access, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::TargetKey), Some(V::ProcKey(key(3))));
        let seed = if at < 40 { None } else { bytes(b"seed", false) };
        assert_eq!(one(fields, F::ParentName), seed);
        assert_eq!(one(fields, F::TargetCmdline), seed);
        assert_eq!(
            fields.values(F::AncestorsPid).count(),
            if at < 40 { 1 } else { 2 }
        );
    }
}

#[test]
fn earlier_fork_proves_identity_but_not_a_future_exec() {
    for delayed_fork in [true, false] {
        let mut tree = ProcessTree::new(8, 64 * 1024);
        assert!(tree.seed(START, key(2), snapshot("root", None), image("root")));
        let fork = event(20, 3, P::ProcessFork(Fork { child: key(4) }));
        let mut exec = event(30, 3, P::ProcessExec(image("future")));
        exec.proc = Some(ProcessRef::with_snapshot(
            key(3),
            Arc::new(snapshot("future", Some(key(2)))),
        ));
        if delayed_fork {
            tree.observe(&exec);
            tree.observe(&fork);
        } else {
            tree.observe(&fork);
            tree.observe(&exec);
        }

        let access = P::ProcessPtrace(ProcessAccess { target: key(3) });
        let child = event(21, 4, access.clone());
        tree.observe(&child);
        let fields = EventFields::new(&child, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
        assert_eq!(one(fields, F::AncestorsPid), Some(V::Int(3)));
        for field in [
            F::ParentName,
            F::ParentArgs,
            F::AncestorsCmdline,
            F::TargetName,
            F::TargetArgs,
        ] {
            assert_eq!(one(fields, field), None, "{}", field.name());
        }
        let actor = event(22, 3, access.clone());
        tree.observe(&actor);
        let fields = EventFields::new(&actor, &tree).unwrap();
        assert_eq!(one(fields, F::ProcessCmdline), None);
        assert_eq!(one(fields, F::ProcessParentKey), None);

        let later = event(31, 4, access);
        tree.observe(&later);
        let fields = EventFields::new(&later, &tree).unwrap();
        assert_eq!(one(fields, F::ParentCmdline), bytes(b"future", false));
        assert_eq!(one(fields, F::TargetName), bytes(b"future", false));
        assert_eq!(one(fields, F::TargetCmdline), bytes(b"future", false));
    }
}

#[test]
fn split_exit_and_delayed_access_resolve_the_retained_image_and_lineage() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    assert!(tree.seed(
        START,
        key(2),
        snapshot("old parent", None),
        image("old parent")
    ));
    assert!(tree.seed(
        START,
        key(5),
        snapshot("new parent", None),
        image("new parent")
    ));
    let mut old = event(2, 3, P::ProcessExec(image("old argv")));
    old.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("old", Some(key(2)))),
    ));
    tree.observe(&old);
    let mut later = event(30, 3, P::ProcessPtrace(ProcessAccess { target: key(4) }));
    later.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("new", Some(key(5)))),
    ));
    tree.observe(&later);
    let before = event(8, 3, P::ProcessPtrace(ProcessAccess { target: key(4) }));
    tree.observe(&before);
    let fields = EventFields::new(&before, &tree).unwrap();
    assert_eq!(one(fields, F::ParentName), bytes(b"old parent", false));
    let exit = event(10, 3, P::ProcessExit(Exit::default()));
    let delayed = event(9, 3, P::ProcessPtrace(ProcessAccess { target: key(4) }));
    for actor in [&exit, &delayed] {
        tree.observe(actor);
        let fields = EventFields::new(actor, &tree).unwrap();
        assert_eq!(
            one(fields, F::ProcessArgs),
            Some(V::Args(&image("old argv").argv))
        );
        assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(2))));
        assert_eq!(one(fields, F::AncestorsName), bytes(b"old parent", false));
    }
    let access = P::ProcessPtrace(ProcessAccess { target: key(3) });
    for at in [1, 9, 11, 30] {
        let read = event(at, 4, access.clone());
        tree.observe(&read);
        let fields = EventFields::new(&read, &tree).unwrap();
        let name = match at {
            9 => bytes(b"old", false),
            30 => bytes(b"new", false),
            _ => None,
        };
        assert_eq!(one(fields, F::TargetName), name);
        assert_eq!(
            one(fields, F::TargetCmdline),
            if at == 9 {
                bytes(b"old argv", false)
            } else {
                None
            }
        );
    }
    let fields = EventFields::new(&later, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessArgs), None);
    assert_eq!(one(fields, F::ParentName), bytes(b"new parent", false));
}

#[test]
fn split_exit_and_concurrent_access_never_see_the_later_snapshot() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    assert!(tree.seed(
        START,
        key(2),
        snapshot("new parent", None),
        image("new parent")
    ));
    let mut newer = event(30, 3, P::ProcessPtrace(ProcessAccess { target: key(4) }));
    newer.proc = Some(ProcessRef::with_snapshot(
        key(3),
        Arc::new(snapshot("new", Some(key(2)))),
    ));
    tree.observe(&newer);
    let exit = event(10, 3, P::ProcessExit(Exit::default()));
    tree.observe(&exit);
    let fields = EventFields::new(&exit, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessParentKey), None);
    assert_eq!(one(fields, F::AncestorsName), None);

    let access = P::ProcessPtrace(ProcessAccess { target: key(3) });
    let earlier = event(10, 4, access.clone());
    tree.observe(&earlier);
    let fields = EventFields::new(&earlier, &tree).unwrap();
    assert_eq!(one(fields, F::TargetName), None);
    let current = event(31, 4, access);
    tree.observe(&current);
    let fields = EventFields::new(&current, &tree).unwrap();
    assert_eq!(one(fields, F::TargetName), bytes(b"new", false));
    let fields = EventFields::new(&newer, &tree).unwrap();
    assert_eq!(one(fields, F::ParentName), bytes(b"new parent", false));
}

#[test]
fn creator_survives_reparenting_and_exit_but_not_expiry() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    assert!(tree.seed(START, key(1), snapshot("init", None), image("init")));
    assert!(tree.seed(START, key(2), snapshot("server", None), image("server")));
    tree.observe(&event(1, 2, P::ProcessFork(Fork { child: key(3) })));
    tree.observe(&event(2, 3, P::ProcessFork(Fork { child: key(4) })));
    tree.observe(&event(3, 3, P::ProcessExec(image("helper"))));
    tree.observe(&event(4, 3, P::ProcessExit(Exit::default())));
    let mut worker = event(5, 4, P::ProcessExec(image("worker")));
    worker.proc = Some(ProcessRef::with_snapshot(
        key(4),
        Arc::new(snapshot("worker", Some(key(1)))),
    ));
    tree.observe(&worker);
    let end = 4 + u64::try_from(WINDOW_MAX.as_nanos()).unwrap();
    tree.expire(MonoTime::from_nanos(end));
    let fields = EventFields::new(&worker, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessParentKey), Some(V::ProcKey(key(3))));
    assert_eq!(one(fields, F::ParentName), None);
    assert_eq!(one(fields, F::ParentCmdline), bytes(b"helper", false));
    assert_eq!(
        fields.values(F::AncestorsName).collect::<Vec<_>>(),
        [None, bytes(b"server", false)]
    );
    assert_eq!(
        fields.values(F::AncestorsCmdline).next().unwrap(),
        bytes(b"helper", false)
    );

    tree.expire(MonoTime::from_nanos(end + 1));
    let fields = EventFields::new(&worker, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessParentKey), None);
    assert_eq!(one(fields, F::AncestorsName), None);
}

#[test]
fn snapshot_parent_walk_stops_at_pid_one_or_the_depth_cap() {
    let mut tree = ProcessTree::new(32, 128 * 1024);
    for pid in 1..=20 {
        let parent = if pid == 1 { 20 } else { pid - 1 };
        assert!(tree.seed(
            START,
            key(pid),
            snapshot("p", Some(key(parent))),
            image("p")
        ));
    }
    for (pid, last) in [(4, 1), (20, 4)] {
        let event = event(1, pid, P::ProcessExit(Exit::default()));
        tree.observe(&event);
        let fields = EventFields::new(&event, &tree).unwrap();
        let chain = fields.values(F::AncestorsPid).collect::<Vec<_>>();
        assert!(chain.len() <= ALERT_PROCESSES_MAX);
        assert_eq!(chain.len(), usize::try_from(pid - last).unwrap());
        assert_eq!(chain.last(), Some(&Some(V::Int(last.into()))));
        assert_eq!(
            one(fields, F::ProcessParentKey),
            Some(V::ProcKey(key(pid - 1)))
        );
    }
}

#[test]
fn target_key_and_pid_need_no_record_but_the_image_needs_the_full_key() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let target = key(9);
    assert!(tree.seed(
        START,
        ProcessKey::new(9, 0),
        snapshot("stale", None),
        image("old")
    ));
    let read = SensitiveRead {
        path: "/proc/9/mem".into(),
        id: None,
        target: Some(target),
    };
    for payload in [
        P::ProcessPtrace(ProcessAccess { target }),
        P::ProcessVmWrite(ProcessAccess { target }),
        P::FileSensitiveRead(read.clone()),
    ] {
        let event = event(1, 8, payload);
        let fields = EventFields::new(&event, &tree).unwrap();
        assert_eq!(one(fields, F::TargetKey), Some(V::ProcKey(target)));
        assert_eq!(one(fields, F::TargetPid), Some(V::Int(9)));
        assert_eq!(one(fields, F::TargetName), None);
    }
    assert!(tree.seed(START, target, snapshot("target", None), image("current")));
    let access = event(2, 8, P::FileSensitiveRead(read));
    let fields = EventFields::new(&access, &tree).unwrap();
    assert_eq!(one(fields, F::TargetName), bytes(b"target", false));
    assert_eq!(one(fields, F::TargetCmdline), bytes(b"current", false));
    assert_eq!(one(fields, F::FileMode), None);
    let fork = event(3, 8, P::ProcessFork(Fork { child: target }));
    assert_eq!(
        one(EventFields::new(&fork, &tree).unwrap(), F::TargetKey),
        None
    );
}

fn creds(id: u32) -> Credentials {
    Credentials {
        uid: UserId::from_uid(id),
        euid: UserId::from_uid(id + 1),
        suid: UserId::from_uid(id + 2),
        fsuid: UserId::from_uid(id + 3),
        gid: GroupId::from_gid(id + 4),
        egid: GroupId::from_gid(id + 5),
        sgid: GroupId::from_gid(id + 6),
        fsgid: GroupId::from_gid(id + 7),
    }
}

#[test]
fn payload_identity_is_not_the_actor() {
    let tree = ProcessTree::new(0, 0);
    let actor = ProcessRef::with_snapshot(
        key(2),
        Arc::new(ProcessSnapshot {
            creds: Some(creds(10)),
            ..ProcessSnapshot::default()
        }),
    );
    let payload = CredChange {
        old: creds(20),
        new: creds(30),
        old_caps: None,
        new_caps: Some(Capabilities {
            effective: 1,
            permitted: u64::MAX,
            inheritable: 2,
            ambient: 0,
        }),
    };
    let mut change = event(1, 2, P::ProcessCredChange(payload));
    change.proc = Some(actor.clone());
    let fields = EventFields::new(&change, &tree).unwrap();
    assert_eq!(one(fields, F::ProcessEuid), Some(V::Int(11)));
    assert_eq!(one(fields, F::CredOldEuid), Some(V::Int(21)));
    assert_eq!(one(fields, F::CredNewFsgid), Some(V::Int(37)));
    assert_eq!(one(fields, F::CredOldCapsPermitted), None);
    assert_eq!(one(fields, F::CredNewCapsPermitted), Some(V::Int(u64::MAX)));

    let time = WallTime::from_unix_nanos(0);
    let rename = FileRename {
        path: PathText::from_partial_bytes(b"/new/\xff"),
        from: "/old".into(),
        id: Some(FileId::new(1, 2)),
        meta: Some(FileMeta {
            mode: None,
            owner: Some(UserId::from_uid(0)),
            group: None,
            size: 0,
            mtime: time,
            ctime: time,
        }),
    };
    let mut file = event(2, 2, P::FileRenameTo(rename));
    file.proc = Some(actor);
    let fields = EventFields::new(&file, &tree).unwrap();
    assert_eq!(one(fields, F::FilePath), bytes(b"/new/\xff", true));
    assert_eq!(one(fields, F::FileFrom), bytes(b"/old", false));
    assert_eq!(one(fields, F::FileId), Some(V::FileId(FileId::new(1, 2))));
    assert_eq!(one(fields, F::FileOwner), Some(V::Int(0)));
    assert_eq!(one(fields, F::FileSize), Some(V::Int(0)));
    assert_eq!(one(fields, F::FileMode), None);
    assert_eq!(one(fields, F::ProcessUid), Some(V::Int(10)));
    assert_eq!(one(fields, F::CredOldUid), None);
}

#[test]
fn addresses_and_open_enums_use_the_same_types_as_literals() {
    let tree = ProcessTree::new(0, 0);
    let protocol = Protocol::from_name("sctp").unwrap();
    let conn = Connection {
        protocol: protocol.clone(),
        direction: Some(Direction::Inbound),
        local: Some("[fe80::1%2]:80".parse().unwrap()),
        remote: Some("[::ffff:192.0.2.1]:65535".parse().unwrap()),
    };
    let listen = event(1, 2, P::NetListen(conn.clone()));
    let fields = EventFields::new(&listen, &tree).unwrap();
    assert_eq!(one(fields, F::NetLocalPort), Some(V::Int(80)));
    assert_eq!(one(fields, F::NetDirection), None);
    assert_eq!(one(fields, F::NetRemoteIp), None);
    assert_eq!(one(fields, F::NetRemotePort), None);
    let connect = event(1, 2, P::NetConnect(conn.clone()));
    let fields = EventFields::new(&connect, &tree).unwrap();
    assert_eq!(
        one(fields, F::NetDirection),
        Some(V::Enum(E::Direction(Direction::Inbound)))
    );
    assert_eq!(
        one(fields, F::NetRemoteIp),
        Some(V::Ip([192, 0, 2, 1].into()))
    );
    assert_eq!(one(fields, F::NetRemotePort), Some(V::Int(65535)));

    let net = event(1, 2, P::NetAccept(conn));
    let fields = EventFields::new(&net, &tree).unwrap();
    assert_eq!(
        one(fields, F::EventKind),
        Some(V::Enum(E::Kind(EventKind::NetAccept)))
    );
    assert_eq!(
        one(fields, F::NetProtocol),
        Some(V::Enum(E::Protocol(protocol)))
    );
    assert_eq!(
        one(fields, F::NetLocalIp),
        Some(V::Ip("fe80::1".parse().unwrap()))
    );
    assert_eq!(
        one(fields, F::NetRemoteIp),
        Some(V::Ip([192, 0, 2, 1].into()))
    );
    assert_eq!(one(fields, F::NetRemotePort), Some(V::Int(65535)));

    let service = AuthService::from_name("cron").unwrap();
    let auth = AuthEvent {
        service: service.clone(),
        outcome: Outcome::Failure,
        user: Some(User {
            id: None,
            name: Some(NameText::from_bytes(b"u\xff")),
        }),
        target_user: Some(User {
            id: Some(UserId::from_uid(0)),
            name: Some("root".into()),
        }),
        source: Some("::ffff:192.0.2.1".parse().unwrap()),
        session: None,
        tty: None,
    };
    let sudo = event(2, 2, P::AuthSudo(auth.clone()));
    let fields = EventFields::new(&sudo, &tree).unwrap();
    assert_eq!(one(fields, F::AuthTargetUserId), Some(V::Int(0)));
    assert_eq!(one(fields, F::AuthTargetUserName), bytes(b"root", false));
    let login = event(2, 2, P::AuthLogin(auth));
    let fields = EventFields::new(&login, &tree).unwrap();
    assert_eq!(one(fields, F::AuthTargetUserId), None);
    assert_eq!(one(fields, F::AuthTargetUserName), None);
    assert_eq!(
        one(fields, F::AuthService),
        Some(V::Enum(E::Service(service)))
    );
    assert_eq!(one(fields, F::AuthUserName), bytes(b"u\xff", false));
    assert_eq!(one(fields, F::AuthUserId), None);
    assert_eq!(
        one(fields, F::AuthSource),
        Some(V::Ip([192, 0, 2, 1].into()))
    );
}

#[test]
fn false_and_empty_values_are_present_but_other_namespaces_are_absent() {
    let tree = ProcessTree::new(0, 0);
    let promisc = Promisc {
        interface: "eth0".into(),
        enabled: false,
    };
    let mut net = event(1, 2, P::NetPromisc(promisc));
    net.proc = None;
    let fields = EventFields::new(&net, &tree).unwrap();
    assert_eq!(one(fields, F::NetPromiscEnabled), Some(V::Bool(false)));
    for &field in F::ALL {
        if !matches!(
            field,
            F::EventKind | F::NetPromiscInterface | F::NetPromiscEnabled
        ) {
            assert_eq!(one(fields, field), None, "{}", field.name());
        }
    }

    let mount = Mount {
        source: Some("".into()),
        target: "/mnt".into(),
        fs_type: None,
    };
    let kernel = event(2, 2, P::KernelMount(mount));
    let fields = EventFields::new(&kernel, &tree).unwrap();
    assert_eq!(one(fields, F::KernelMountSource), bytes(b"", false));
    assert_eq!(one(fields, F::KernelMountTarget), bytes(b"/mnt", false));
    assert_eq!(one(fields, F::FilePath), None);

    let bpf = BpfLoad {
        prog_type: Some("tracepoint".into()),
        name: None,
        prog_id: Some(u32::MAX),
    };
    let load = event(3, 2, P::KernelBpfLoad(bpf));
    let fields = EventFields::new(&load, &tree).unwrap();
    assert_eq!(
        one(fields, F::KernelBpfProgType),
        bytes(b"tracepoint", false)
    );
    assert_eq!(one(fields, F::KernelBpfName), None);
    assert_eq!(
        one(fields, F::KernelBpfProgId),
        Some(V::Int(u32::MAX.into()))
    );
    assert_eq!(one(fields, F::KernelMountTarget), None);
}
