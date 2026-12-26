//! Public sequence evaluation through to the alert consumed by the store.
#![cfg(test)]

mod common;
mod ioc_common;

use std::sync::Arc;

use syte_common::{
    Alert, Argv, BootId, Confidence, Connection, Direction, Event, EventId, EventPayload, Exec,
    Exit, FileEvent, FileId, FileRename, HostId, Mode, MonoTime, PathText, ProcessKey, ProcessRef,
    ProcessSnapshot, Protocol, Severity, WallTime,
};
use syte_engine::alert::{AlertOutcome, Alerter, Cited, Matched};
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::{
    CompiledRules, EvaluationScratch, RuleFile, SequenceState, Source, load_rule_set,
};

const C2: RuleFile<'static> = RuleFile {
    source: Source::PackagedPack,
    path: "command-and-control/LNX-C2-0002.yaml",
    bytes: include_bytes!("../../../rules/behavior/command-and-control/LNX-C2-0002.yaml"),
};
const PERSIST: RuleFile<'static> = RuleFile {
    source: Source::PackagedPack,
    path: "persistence/LNX-PERSIST-0005.yaml",
    bytes: include_bytes!("../../../rules/behavior/persistence/LNX-PERSIST-0005.yaml"),
};
const ACTOR: ProcessKey = ProcessKey::new(42, 1);
const IMAGE: FileId = FileId::new(7, 23);
const SHM: &str = "/dev/shm/demo";
const SECOND: u64 = 1_000_000_000;

fn local(text: &str) -> RuleFile<'_> {
    RuleFile {
        source: Source::Local,
        path: "demo.rules.yaml",
        bytes: text.as_bytes(),
    }
}

fn event(id: u64, payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(id * SECOND),
        ts_wall: WallTime::from_unix_nanos(id * SECOND),
        proc: Some(ProcessRef::new(ACTOR)),
        payload,
    }
}

fn exec(id: u64, exe: Option<PathText>, exe_id: Option<FileId>) -> Event {
    let payload = EventPayload::ProcessExec(Exec {
        argv: Argv::from_args([SHM]),
        requested_path: exe.is_none().then(|| SHM.into()),
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    });
    let snapshot = ProcessSnapshot {
        exe,
        exe_id,
        ..ProcessSnapshot::default()
    };
    Event {
        proc: Some(ProcessRef::with_snapshot(ACTOR, Arc::new(snapshot))),
        ..event(id, payload)
    }
}

fn connect(id: u64) -> Event {
    let connection = Connection {
        protocol: Protocol::Tcp,
        direction: Some(Direction::Outbound),
        local: None,
        remote: Some("198.51.100.23:443".parse().unwrap()),
    };
    event(id, EventPayload::NetConnect(connection))
}

fn write(id: u64, path: &str, file: Option<FileId>) -> Event {
    let close = FileEvent {
        path: path.into(),
        id: file,
        meta: None,
    };
    event(id, EventPayload::FileWriteClose(close))
}

struct Run {
    rules: CompiledRules,
    tree: ProcessTree,
    scratch: EvaluationScratch,
    state: SequenceState,
    alerter: Alerter,
}

impl Run {
    fn new(files: &[RuleFile<'_>]) -> Self {
        let set = load_rule_set(files);
        assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
        Self {
            rules: CompiledRules::new(Arc::new(set), Mode::Audit, &[]).unwrap(),
            tree: ProcessTree::new(32, 1024 * 1024),
            scratch: EvaluationScratch::default(),
            state: SequenceState::default(),
            alerter: Alerter::new(),
        }
    }

    fn feed(&mut self, event: &Event) -> Option<Alert> {
        self.tree.observe(event);
        let singles = self
            .rules
            .rule_matches(event, &self.tree, &mut self.scratch)
            .unwrap();
        assert_eq!(singles.iter().len(), 0);
        let hits = self
            .rules
            .correlate(event, &self.tree, &mut self.scratch, &mut self.state)
            .unwrap();
        let mut result = None;
        hits.visit(|mode, hit| {
            assert_eq!(mode, Mode::Audit);
            let Matched::Sequence {
                earlier: [Cited::Event(first)],
                last,
            } = hit.matched
            else {
                panic!("expected a retained first event")
            };
            assert_eq!(last, event);
            let AlertOutcome::Raise(raise) = self.alerter.rule_match(&hit) else {
                panic!("unexpected repeat")
            };
            let EventPayload::AlertRaise(alert) = raise.event.payload else {
                panic!()
            };
            assert_eq!(alert.evidence.events.items(), &[first.key(), event.key()]);
            assert!(result.replace(alert).is_none());
        });
        result
    }
}

#[test]
fn one_exec_feeds_independent_rules_and_retains_the_verified_image() {
    let mut run = Run::new(&[C2, PERSIST]);
    let first = exec(1, Some(SHM.into()), Some(IMAGE));
    assert!(run.feed(&first).is_none());
    assert_eq!(run.state.len(), 2);
    let net = connect(2);
    let alert = run.feed(&net).unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("LNX-C2-0002"));
    assert_eq!(alert.severity, Severity::High);
    assert_eq!(alert.confidence, Confidence::Medium);
    let evidence = &alert.evidence;
    assert_eq!(evidence.events.items(), &[first.key(), net.key()]);
    assert_eq!(evidence.files.items()[0].path.as_str(), Some(SHM));
    assert_eq!(evidence.files.items()[0].id, Some(IMAGE));
    assert_eq!(evidence.files.items()[0].sha256, None);
    let actor = evidence.processes.items().last().unwrap();
    assert_eq!(actor.key, ACTOR);
    assert_eq!(actor.snapshot, first.proc.as_ref().unwrap().snapshot);
    assert_eq!(actor.argv, Some(Argv::from_args([SHM])));
    assert_eq!(actor.provenance, None);
    assert_eq!(evidence.dedupe.as_ref().unwrap().process, Some(ACTOR));
    let EventPayload::NetConnect(connection) = &net.payload else {
        panic!()
    };
    assert_eq!(
        evidence.connections.items(),
        std::slice::from_ref(connection)
    );

    let target = FileId::new(8, 42);
    let rename = FileRename {
        from: "/tmp/staging".into(),
        path: "/etc/systemd/system/demo.service".into(),
        id: Some(target),
        meta: None,
    };
    let last = event(61, EventPayload::FileRenameTo(rename));
    let alert = run.feed(&last).unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("LNX-PERSIST-0005"));
    assert_eq!(alert.severity, Severity::High);
    assert_eq!(alert.confidence, Confidence::Medium);
    assert_eq!(alert.evidence.events.items(), &[first.key(), last.key()]);
    assert_eq!(alert.evidence.files.items()[1].id, Some(target));
    assert!(run.state.is_empty());
    assert!(run.feed(&first).is_none());
    assert!(run.feed(&net).is_none());
    assert!(run.state.is_empty());
    assert_eq!(run.alerter.counters().raised, 2);
    assert_eq!(run.alerter.counters().merged, 0);
}

#[test]
fn hints_missing_identity_and_truncated_paths_cannot_start_either_rule() {
    let mut run = Run::new(&[C2, PERSIST]);
    let partial = PathText::from_partial_bytes(SHM.as_bytes());
    for image in [
        exec(1, None, None),
        exec(2, Some(SHM.into()), None),
        exec(3, Some(partial), Some(IMAGE)),
        exec(4, Some("/usr/bin/demo".into()), Some(IMAGE)),
    ] {
        assert!(run.feed(&image).is_none());
        assert!(run.state.is_empty());
    }
}

#[test]
fn pid_reuse_exit_and_reexec_do_not_join_images() {
    let mut run = Run::new(&[C2, PERSIST]);
    let first = exec(1, Some(SHM.into()), Some(IMAGE));
    assert!(run.feed(&first).is_none());
    let mut reused = connect(2);
    reused.proc = Some(ProcessRef::new(ProcessKey::new(42, 2)));
    assert!(run.feed(&reused).is_none());
    assert!(run.feed(&exec(3, None, None)).is_none());
    assert!(run.state.is_empty());
    assert!(run.feed(&connect(4)).is_none());
    assert!(run.feed(&exec(5, Some(SHM.into()), Some(IMAGE))).is_none());
    let exit = Exit {
        code: Some(0),
        signal: None,
    };
    let end = event(6, EventPayload::ProcessExit(exit));
    assert!(run.feed(&end).is_none());
    assert!(run.state.is_empty());
    assert!(run.feed(&connect(7)).is_none());
}

#[test]
fn late_events_cannot_reverse_order_and_expiry_is_not_eviction() {
    let mut run = Run::new(&[C2]);
    let first = exec(2, Some(SHM.into()), Some(IMAGE));
    assert!(run.feed(&first).is_none());
    let mut late = connect(3);
    late.ts_mono_ns = MonoTime::from_nanos(SECOND);
    assert!(run.feed(&late).is_none());
    run.state.expire(MonoTime::from_nanos(62 * SECOND));
    assert_eq!(run.state.len(), 1);
    run.state.expire(MonoTime::from_nanos(62 * SECOND + 1));
    assert!(run.state.is_empty());
    assert_eq!(run.state.evicted(), 0);
    assert!(run.feed(&connect(63)).is_none());
}

#[test]
fn overrides_apply_before_admission_and_when_raising() {
    let off = local("format: 1\noverride: LNX-C2-0002\nmode: off\n");
    let mut lower = local("format: 1\noverride: LNX-PERSIST-0005\nseverity: low\n");
    lower.path = "lower.rules.yaml";
    let mut run = Run::new(&[C2, PERSIST, off, lower]);
    assert!(run.feed(&exec(1, Some(SHM.into()), Some(IMAGE))).is_none());
    assert_eq!(run.state.len(), 1);
    assert!(run.feed(&connect(2)).is_none());
    assert!(run.feed(&write(3, "/etc/cron.d/demo", None)).is_none());
    let close = write(4, "/etc/cron.d/demo", Some(FileId::new(8, 9)));
    let alert = run.feed(&close).unwrap();
    assert_eq!(alert.severity, Severity::Low);
}

#[test]
fn a_listed_remote_is_left_to_the_single_event_ioc_rule() {
    let list = format!("{}198.51.100.23\n", ioc_common::head("ip"));
    let ioc = ioc_common::load(&[(Source::Local, "demo.ioc.txt", &list)]).into_set();
    assert!(ioc.lookup_ip("198.51.100.23".parse().unwrap()).is_some());
    let mut run = Run::new(&[C2]);
    run.rules = run.rules.with_ioc(Arc::new(ioc));
    assert!(run.feed(&exec(1, Some(SHM.into()), Some(IMAGE))).is_none());
    assert!(run.feed(&connect(2)).is_none());
    assert_eq!(run.state.len(), 1);
}

#[test]
fn a_direct_reference_joins_full_file_ids_not_paths_or_low_inode_bits() {
    let text = format!(
        "{}sequence:
  window: 1m
  by: []
  steps:
    - as: saved
      event: file.write_close
    - event: process.exec
      match:
        process.exe_id: {{ref: saved.file.id}}
",
        common::HEAD
    );
    let mut run = Run::new(&[local(&text)]);
    assert!(run.feed(&write(1, SHM, None)).is_none());
    assert!(run.state.is_empty());
    let saved = write(2, SHM, Some(IMAGE));
    assert!(run.feed(&saved).is_none());
    let other_volume = FileId::new(8, 23);
    let other_object = FileId::new(7, (1 << 64) + 23);
    for (id, file) in [(3, other_volume), (4, other_object)] {
        assert!(run.feed(&exec(id, Some(SHM.into()), Some(file))).is_none());
    }
    let mut launch = exec(5, Some("/tmp/renamed".into()), Some(IMAGE));
    launch.proc.as_mut().unwrap().key = ProcessKey::new(99, 3);
    let alert = run.feed(&launch).unwrap();
    assert_eq!(alert.evidence.events.items(), &[saved.key(), launch.key()]);
    assert!(run.state.is_empty());
}
