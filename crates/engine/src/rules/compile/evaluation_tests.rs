use std::sync::Arc;

use syte_common::limits::{ALERT_PROCESSES_MAX, ARGV_MAX_ARGS, ARGV_MAX_BYTES};
use syte_common::{
    Argv, BootId, Connection, Event, EventId, EventPayload as P, Evidence, Exec, Exit, FileEvent,
    Fork, HostId, MonoTime, PathText, ProcessAccess, ProcessKey, ProcessRef, ProcessSnapshot,
    Promisc, Protocol, SensitiveRead, WallTime,
};

use super::evaluate::EVENT_WORK_LIMIT;
use super::matcher::EVENT_SCAN_LIMIT;
use super::tests::{load, rule};
use super::{CompiledRules, EvaluationScratch, Mode, WorkExhausted};
use crate::alert::build_rule_alert;
use crate::ioc::{IocSet, IocSetBuilder};
use crate::process_tree::ProcessTree;
use crate::rules::Source;

fn compile(bodies: &[&str]) -> CompiledRules {
    let text = bodies
        .iter()
        .enumerate()
        .map(|(i, body)| rule(&format!("R{i}"), body))
        .collect::<Vec<_>>()
        .join("---\n");
    CompiledRules::new(Arc::new(load(&text)), Mode::Audit, &[]).unwrap()
}

fn event(payload: P) -> Event {
    Event {
        event_id: EventId::new(1),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(1),
        proc: Some(ProcessRef::new(ProcessKey::new(3, 1))),
        payload,
    }
}

fn image(argv: Argv) -> Exec {
    Exec {
        argv,
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    }
}

fn indices(rules: &CompiledRules, event: &Event, tree: &ProcessTree) -> Vec<usize> {
    rules
        .evaluate(event, tree, &mut EvaluationScratch::default())
        .unwrap()
        .iter()
        .map(|r| r.index)
        .collect()
}

#[test]
fn kind_dispatch_and_nested_short_circuits_preserve_source_indices() {
    let rules = compile(&[
        "event: process.exec\nstatus: disabled",
        "event: process.fork",
        "event: [process.exec, file.create]
match:
  file.path: {exists: false}
  any:
    - process.pid: {eq: [1, 3], gt: [5, 2], ge: 3, lt: 4, le: 3, any_bits: 2, all_bits: 3}
    - process.args: {contains: skipped}
  all:
    - process.args: {exists: true, truncated: false, eq: [sh, bash]}
    - process.key: {exists: true}
  none:
    - none:
        - process.args: {prefix: SH, nocase: true}
    - process.parent.name: known",
        "event: process.exec\nmatch:\n  process.pid: {all_bits: 4}",
        "event: process.exec\nmatch:\n  process.parent.name: {truncated: false}",
        "event: process.exec\nmatch:\n  process.parent.key: {exists: false}",
    ]);
    let tree = ProcessTree::new(0, 0);
    let exec = |name| event(P::ProcessExec(image(Argv::from_args([name]))));
    assert_eq!(indices(&rules, &exec("sh"), &tree), [2, 5]);
    assert_eq!(indices(&rules, &exec("bash"), &tree), [5]);
    assert!(indices(&rules, &event(P::ProcessExit(Exit::default())), &tree).is_empty());
}

#[test]
fn typed_address_lists_compare_prefixes_and_normalize_mapped_peers() {
    let rules = compile(&[
        "event: net.connect
match:
  net.protocol: [tcp, sctp]
  net.remote.port: {gt: 0, le: 443}
  net.remote.ip: {eq: '192.0.2.1', cidr: ['2001:db8::/32', '192.0.2.0/24']}
  net.local.ip: {cidr: '2001:db8::1/128'}",
        "event: net.connect\nmatch:\n  net.remote.ip: {cidr: '::/0'}",
        "event: net.connect\nmatch:\n  net.remote.ip: {cidr: '0.0.0.0/0'}",
        "event: net.connect\nmatch:\n  net.remote.ip: {cidr: '192.0.2.0/32'}",
        "event: net.connect\nmatch:\n  net.local.ip: {cidr: '2001:db8:1::/48'}",
    ]);
    let connect = event(P::NetConnect(Connection {
        protocol: Protocol::from_name("sctp").unwrap(),
        direction: None,
        local: Some("[2001:db8::1]:80".parse().unwrap()),
        remote: Some("[::ffff:192.0.2.1]:443".parse().unwrap()),
    }));
    assert_eq!(indices(&rules, &connect, &ProcessTree::new(0, 0)), [0, 2]);
}

fn networks(entries: &str) -> Arc<IocSet> {
    let list = format!(
        "#ioc-list 1\n#type: ip\n#id: local-demo\n#source: in-house\n#license: MIT\n{entries}\n"
    );
    let mut builder = IocSetBuilder::new();
    assert!(builder.add_file(Source::Local, "demo.ioc.txt", list.as_bytes()));
    let load = builder.finish();
    assert!(load.diagnostics().is_empty(), "{:?}", load.diagnostics());
    let set = load.into_set();
    assert_eq!(set.ip_len(), entries.lines().count());
    Arc::new(set)
}

fn peer(remote: Option<&str>) -> Connection {
    Connection {
        protocol: Protocol::from_name("tcp").unwrap(),
        direction: None,
        local: Some("192.0.2.200:80".parse().unwrap()),
        remote: remote.map(|addr| addr.parse().unwrap()),
    }
}

const REMOTE_IOC: [&str; 4] = [
    "event: [net.connect, net.accept]\nmatch:\n  net.remote.ioc: true",
    "event: [net.connect, net.accept]\nmatch:\n  net.remote.ioc: false",
    "event: [net.connect, net.accept]\nmatch:\n  net.remote.ioc: {exists: false}",
    "event: [net.connect, net.accept]\nmatch:\n  none: [{net.remote.ioc: true}]",
];

#[test]
fn remote_ioc_separates_listed_unlisted_and_unknown_peers() {
    let rules = compile(&REMOTE_IOC).with_ioc(networks("192.0.2.0/25\n2001:db8:1::/48"));
    let tree = ProcessTree::new(0, 0);
    for (remote, expected) in [
        (Some("192.0.2.1:443"), &[0][..]),
        (Some("[::ffff:192.0.2.1]:443"), &[0]),
        (Some("[2001:db8:1::5%3]:443"), &[0]),
        // The local address is never looked up.
        (Some("192.0.2.128:443"), &[1, 3]),
        (Some("[::ffff:198.51.100.1]:443"), &[1, 3]),
        (Some("[2001:db8:2::5]:443"), &[1, 3]),
        (None, &[2, 3]),
    ] {
        for payload in [P::NetConnect(peer(remote)), P::NetAccept(peer(remote))] {
            assert_eq!(indices(&rules, &event(payload), &tree), expected);
        }
    }
}

#[test]
fn remote_ioc_is_false_with_empty_lists_and_absent_without_a_set() {
    let tree = ProcessTree::new(0, 0);
    let connect = event(P::NetConnect(peer(Some("192.0.2.1:443"))));
    let unbound = compile(&REMOTE_IOC);
    assert_eq!(indices(&unbound, &connect, &tree), [2, 3]);
    let empty = unbound.with_ioc(Arc::new(IocSet::empty()));
    assert_eq!(indices(&empty, &connect, &tree), [1, 3]);
}

#[test]
fn remote_ioc_is_absent_on_other_kinds_and_costs_a_direct_read() {
    let rules = compile(&[
        "event: [net.connect, net.close]\nmatch:\n  net.remote.ioc: true",
        "event: [net.connect, net.close]\nmatch:\n  net.remote.ioc: {exists: false}",
    ])
    .with_ioc(networks("192.0.2.0/24"));
    let remote = Some("192.0.2.1:443");
    let close = event(P::NetClose(peer(remote)));
    assert_eq!(indices(&rules, &close, &ProcessTree::new(0, 0)), [1]);
    // Each rule: one visit, entry, candidate and operator; a list item too.
    let connect = event(P::NetConnect(peer(remote)));
    exact(&rules, &connect, 4 + 1 + 4, &[0]);
}

const FIRST_SEEN: [&str; 5] = [
    "event: [process.exec, process.exit]\nmatch:\n  process.first_seen.exe: true",
    "event: [process.exec, process.exit]\nmatch:\n  process.first_seen.exe: false",
    "event: [process.exec, process.exit]\nmatch:\n  process.first_seen.exe: {exists: false}",
    "event: process.exec\nmatch:\n  none: [{process.first_seen.exe: true}]",
    "event: process.exec\nmatch:\n  process.args: sh\n  any: [{process.first_seen.exe: true}, {process.pid: 4}]",
];

fn matched(hits: &super::EventMatches<'_>) -> Vec<String> {
    let id = |(_, hit): (Mode, crate::alert::RuleMatch<'_>)| hit.rule.id().as_str().to_owned();
    hits.iter().map(id).collect()
}

#[test]
fn first_seen_exe_is_what_the_caller_knows_and_only_on_exec() {
    let rules = compile(&FIRST_SEEN);
    let tree = ProcessTree::new(0, 0);
    let exec = event(P::ProcessExec(image(Argv::from_args(["sh"]))));
    let exit = event(P::ProcessExit(Exit::default()));
    let mut scratch = EvaluationScratch::default();
    let mut ids = |event, seen| {
        let hits = rules.rule_matches_with(event, &tree, &mut scratch, seen);
        matched(&hits.unwrap())
            .iter()
            .map(|id| id.chars().last().unwrap())
            .collect::<String>()
    };
    assert_eq!(ids(&exec, Some(true)), "04");
    assert_eq!(ids(&exec, Some(false)), "13");
    assert_eq!(ids(&exec, None), "23");
    assert_eq!(ids(&exit, Some(true)), "2");
    assert_eq!(indices(&rules, &exec, &tree), [2, 3]);
}

#[test]
fn first_seen_matches_hold_only_what_a_new_path_adds() {
    let rules = compile(&FIRST_SEEN);
    let mut tree = ProcessTree::new(8, 1 << 20);
    let exec = event(P::ProcessExec(image(Argv::from_args(["sh"]))));
    tree.observe(&exec);
    let mut scratch = EvaluationScratch::default();
    let seen = rules.rule_matches(&exec, &tree, &mut scratch).unwrap();
    let held = rules
        .first_seen_matches(&seen, &tree, &mut scratch)
        .unwrap()
        .unwrap();
    assert_eq!(held.event(), &exec);
    assert!(held.size_estimate() > exec.size_estimate());
    let hits = rules.confirmed(&held);
    assert_eq!(matched(&hits).len(), 2);
    let with = rules
        .rule_matches_with(&exec, &tree, &mut scratch, Some(true))
        .unwrap();
    assert_eq!(matched(&hits), matched(&with));
    for ((_, held), (_, direct)) in hits.iter().zip(with.iter()) {
        assert!(!held.context.lineage.is_empty());
        assert_eq!(held.context.lineage, direct.context.lineage);
    }

    // Never read, also when an earlier condition decided: nothing to hold
    // and no second evaluation.
    for body in [
        "event: process.exec",
        "event: process.exec\nmatch:\n  process.pid: 4\n  process.first_seen.exe: true",
    ] {
        let rules = compile(&[body]);
        let seen = rules.rule_matches(&exec, &tree, &mut scratch).unwrap();
        let spent = scratch.balances();
        let held = rules.first_seen_matches(&seen, &tree, &mut scratch);
        assert!(held.unwrap().is_none());
        assert_eq!(scratch.balances(), spent);
    }
}

#[test]
fn false_empty_and_absent_are_distinct() {
    let rules = compile(&[
        "event: net.promisc
match:
  net.promisc.enabled: {exists: true, eq: false}
  net.promisc.interface: ''
  process.key: {exists: false}
  process.ancestors.name: {exists: false}",
        "event: net.promisc\nmatch:\n  net.promisc.enabled: {exists: false}",
        "event: net.promisc\nmatch:\n  process.name: ''",
    ]);
    let mut net = event(P::NetPromisc(Promisc {
        interface: "".into(),
        enabled: false,
    }));
    net.proc = None;
    assert_eq!(indices(&rules, &net, &ProcessTree::new(0, 0)), [0]);
}

#[test]
fn argv_and_joined_bytes_keep_argument_and_list_cuts_separate() {
    let rules = compile(&[
        r"event: process.exec
match:
  process.args: {eq: sh, truncated: true, regex: '(?-u:\xFF)', prefix: x}
  process.cmdline: {truncated: true, regex: '(?-u:sh \xFF x)'}",
        "event: process.exec\nmatch:\n  process.args: {suffix: x}",
        "event: process.exec\nmatch:\n  process.cmdline: {regex: 'x$'}",
        "event: process.exec\nmatch:\n  process.args: {glob: 'x*'}",
        "event: process.exec\nmatch:\n  process.args: {regex: 'sh '}",
        "event: process.exec\nmatch:\n  process.args: {exists: true, truncated: false}",
        "event: process.exec\nmatch:\n  process.args: ''",
    ]);
    let tree = ProcessTree::new(0, 0);
    let run = |args| indices(&rules, &event(P::ProcessExec(image(args))), &tree);
    let long = [b'x'; ARGV_MAX_BYTES];
    assert_eq!(run(Argv::from_args([&b"sh"[..], b"\xff", &long])), [0]);
    let partial = Argv::from_partial_args([&b"sh"[..], b"\xff", b"x"]);
    assert_eq!(run(partial), [0, 1, 3]);
    assert_eq!(run(Argv::from_args(["x"])), [1, 2, 3, 5]);
    assert_eq!(run(Argv::default()), [5]);
}

#[test]
fn truncated_paths_allow_only_proven_matches_below_a_home() {
    let set = load(
        &[
            rule(
                "A",
                "event: file.create\nmatch:\n  file.path: {glob: '~/**', truncated: true}",
            ),
            rule(
                "B",
                "event: file.create\nmatch:\n  file.path: {glob: '~/*'}",
            ),
            rule("C", "event: file.create\nmatch:\n  file.path: '~/data'"),
        ]
        .join("---\n"),
    );
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &[b"/srv/app"]).unwrap();
    let create = |path| {
        event(P::FileCreate(FileEvent {
            path,
            id: None,
            meta: None,
        }))
    };
    let tree = ProcessTree::new(0, 0);
    let cut = create(PathText::from_partial_bytes(b"/srv/app/data"));
    assert_eq!(indices(&rules, &cut, &tree), [0]);
    let whole = create("/srv/app/data".into());
    assert_eq!(indices(&rules, &whole, &tree), [1, 2]);
}

#[test]
fn independent_ancestor_entries_but_no_mixing_within_one_entry() {
    let rules = compile(&[
        "event: process.exit
match:
  process.ancestors.name: {prefix: web}
  process.parent.name: shell
  all:
    - process.ancestors.name: {suffix: ell}
    - process.ancestors.cmdline: 'web worker'
    - process.args: child",
        "event: process.exit\nmatch:\n  process.ancestors.name: {prefix: web, suffix: ell}",
        "event: process.exit\nmatch:\n  process.ancestors.args: {eq: shell, contains: worker}",
        "event: process.exit\nmatch:\n  none: [{process.ancestors.name: shell}]",
    ]);
    let (tree, exit) = child_exit();
    assert_eq!(indices(&rules, &exit, &tree), [0]);
    assert_eq!(indices(&rules, &exit, &ProcessTree::new(0, 0)), [3]);
}

fn child_exit() -> (ProcessTree, Event) {
    let mut tree = ProcessTree::new(4, 128 * 1024);
    for (pid, name, args) in [
        (1, "web", "web worker"),
        (2, "shell", "shell"),
        (3, "child", "child"),
    ] {
        let snapshot = ProcessSnapshot {
            name: Some(name.into()),
            parent: (pid > 1).then(|| ProcessKey::new(pid - 1, 1)),
            ..ProcessSnapshot::default()
        };
        let exec = image(Argv::from_args(args.split(' ')));
        assert!(tree.seed(
            MonoTime::from_nanos(1),
            ProcessKey::new(pid, 1),
            snapshot,
            exec
        ));
    }
    let exit = event(P::ProcessExit(Exit::default()));
    tree.observe(&exit);
    (tree, exit)
}

fn exact(rules: &CompiledRules, event: &Event, units: usize, expected: &[usize]) {
    let mut scratch = EvaluationScratch::default();
    let tree = ProcessTree::new(0, 0);
    let short = rules.evaluate_with_limits(event, &tree, &mut scratch, units - 1, EVENT_SCAN_LIMIT);
    assert_eq!(short.unwrap_err(), WorkExhausted);
    assert_eq!(scratch.balances(), Err(WorkExhausted));
    let hits = rules
        .evaluate_with_limits(event, &tree, &mut scratch, units, EVENT_SCAN_LIMIT)
        .unwrap();
    assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), expected);
    assert_eq!(scratch.balances().unwrap().0, 0);
}

#[test]
fn direct_list_decides_any_before_earlier_tree_entry() {
    let rules = compile(&["event: process.exec
match:
  any:
    - process.parent.key: {exists: true}
    - process.pid: [2, 3]"]);
    let exec = event(P::ProcessExec(image(Argv::default())));
    // Rule, three entries, candidate, operator and two scalar comparisons.
    exact(&rules, &exec, 1 + 3 + 1 + 1 + 2, &[0]);
}

#[test]
fn tree_pass_skips_decided_groups_and_maps_in_either_order() {
    let mut tree = ProcessTree::new(4, 128 * 1024);
    let parent = ProcessKey::new(2, 1);
    let snapshot = ProcessSnapshot {
        name: Some("parent".into()),
        ..ProcessSnapshot::default()
    };
    // Joining the command line alone would exceed the whole event budget.
    let image = image(Argv::from_args([[b'x'; 256]]));
    assert!(tree.seed(MonoTime::from_nanos(1), parent, snapshot, image));
    let mut exit = event(P::ProcessExit(Exit::default()));
    exit.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(3, 1),
        Arc::new(ProcessSnapshot {
            parent: Some(parent),
            ..ProcessSnapshot::default()
        }),
    ));
    tree.observe(&exit);
    let glob = "{process.parent.cmdline: {glob: 'x*'}}";
    let pid = "{process.pid: 3}";
    let mut scratch = EvaluationScratch::default();
    for (first, second) in [(glob, pid), (pid, glob)] {
        let rules = compile(&[
            "event: process.exec",
            &format!(
                "event: process.exit
match:
  any: [{first}, {second}]
  process.parent.pid: 2
  process.parent.name: {{exists: true, eq: parent}}"
            ),
            &format!(
                "event: process.exit
match:
  none:
    - all: [{glob}, {{process.pid: 4}}]
    - process.parent.cmdline: {{glob: 'x*'}}
      process.pid: 4
    - process.parent.pid: 1
  process.parent.name: parent"
            ),
            &format!(
                "event: process.exit
match:
  any:
    - none: [{first}, {second}]
    - process.parent.pid: 1"
            ),
        ]);
        let hits = rules
            .evaluate_with_limits(&exit, &tree, &mut scratch, 128, EVENT_SCAN_LIMIT)
            .unwrap();
        assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), [1, 2]);
    }

    let required = compile(&[&format!(
        "event: process.exit\nmatch:\n  any: [{glob}, {{process.pid: 4}}]"
    )]);
    let result = required.evaluate_with_limits(&exit, &tree, &mut scratch, 128, EVENT_SCAN_LIMIT);
    assert_eq!(result.unwrap_err(), WorkExhausted);
}

#[test]
fn decision_slots_cover_maximum_field_count_at_full_depth() {
    use crate::rules::limits::{COMBINATOR_DEPTH_MAX, FIELD_CONDITIONS_MAX};

    let mut branch = "{process.parent.pid: {exists: false}}".to_owned();
    for _ in 1..COMBINATOR_DEPTH_MAX {
        branch = format!("{{all: [{branch}]}}");
    }
    let branches = vec![branch; FIELD_CONDITIONS_MAX].join(", ");
    let rules = compile(&[&format!("event: process.exit\nmatch:\n  all: [{branches}]")]);
    let exit = event(P::ProcessExit(Exit::default()));
    assert_eq!(indices(&rules, &exit, &ProcessTree::new(0, 0)), [0]);
}

#[test]
fn target_image_is_visible_only_from_seed_handoff() {
    let rules = compile(&[
        "event: process.ptrace
match:
  process.pid: 3
  target.pid: 2
  target.key: {exists: true}",
        "event: process.ptrace
match:
  target.name: {exists: false}
  target.args: {exists: false}",
        "event: process.ptrace
match:
  target.name: worker
  target.args: job
  target.cmdline: 'worker job'",
    ]);
    let target = ProcessKey::new(2, 1);
    let mut tree = ProcessTree::new(4, 128 * 1024);
    let snapshot = ProcessSnapshot {
        name: Some("worker".into()),
        ..ProcessSnapshot::default()
    };
    assert!(tree.seed(
        MonoTime::from_nanos(40),
        target,
        snapshot,
        image(Argv::from_args(["worker", "job"]))
    ));
    tree.finish_seeding();
    let mut access = event(P::ProcessPtrace(ProcessAccess { target }));
    for (at, expected) in [(39, [0, 1]), (40, [0, 2]), (41, [0, 2])] {
        access.ts_mono_ns = MonoTime::from_nanos(at);
        tree.observe(&access);
        assert_eq!(indices(&rules, &access, &tree), expected);
    }
}

fn evidence(rules: &CompiledRules, event: &Event, tree: &mut ProcessTree) -> Evidence {
    tree.observe(event);
    let hits = rules
        .rule_matches(event, tree, &mut EvaluationScratch::default())
        .unwrap();
    assert_eq!(hits.iter().len(), 1);
    let (_, hit) = hits.iter().next().unwrap();
    let P::AlertRaise(alert) = build_rule_alert(&hit).payload else {
        panic!()
    };
    assert_eq!(alert.evidence.events.items(), [event.key()]);
    alert.evidence
}

#[test]
fn creator_link_survives_key_reuse_but_target_tracks_the_access_time() {
    let rules = compile(&[
        "event: process.fork",
        "event: [process.ptrace, process.vm_write, file.sensitive_read]\nmatch:\n  process.parent.name: original",
    ]);
    let mut tree = ProcessTree::new(8, 128 * 1024);
    let target = ProcessKey::new(2, 1);
    let child = ProcessKey::new(3, 1);
    let exec = |at, name: &str| {
        let mut e = event(P::ProcessExec(image(Argv::from_args([name]))));
        e.ts_mono_ns = MonoTime::from_nanos(at);
        e.proc = Some(ProcessRef::with_snapshot(
            target,
            Arc::new(ProcessSnapshot {
                name: Some(name.into()),
                ..ProcessSnapshot::default()
            }),
        ));
        e
    };
    tree.observe(&exec(1, "original"));
    let mut fork = event(P::ProcessFork(Fork { child }));
    fork.ts_mono_ns = MonoTime::from_nanos(2);
    fork.proc = Some(ProcessRef::new(target));
    let born = evidence(&rules, &fork, &mut tree);
    assert_eq!(born.target.unwrap().key, child);
    assert_eq!(
        born.processes.items()[0].argv,
        Some(Argv::from_args(["original"]))
    );
    let mut exit = event(P::ProcessExit(Exit::default()));
    exit.ts_mono_ns = MonoTime::from_nanos(10);
    exit.proc = Some(ProcessRef::new(target));
    tree.observe(&exit);
    tree.observe(&exec(20, "replacement"));
    let access = ProcessAccess { target };
    let read = P::FileSensitiveRead(SensitiveRead {
        path: "/proc/2/mem".into(),
        id: None,
        target: Some(target),
    });
    for (at, payload, expected) in [
        (9, P::ProcessPtrace(access), Some("original")),
        (15, P::ProcessVmWrite(access), None),
        (21, read, Some("replacement")),
    ] {
        let mut e = event(payload);
        e.ts_mono_ns = MonoTime::from_nanos(at);
        let facts = evidence(&rules, &e, &mut tree);
        let [parent, actor] = facts.processes.items() else {
            panic!()
        };
        assert_eq!((parent.key, actor.key), (target, child));
        assert_eq!(parent.argv, Some(Argv::from_args(["original"])));
        assert!(actor.snapshot.is_none() && actor.argv.is_none());
        let second = facts.target.unwrap();
        assert_eq!(second.key, target);
        assert_eq!(
            second.snapshot.and_then(|s| s.name.clone()),
            expected.map(Into::into)
        );
        assert_eq!(second.argv, expected.map(|name| Argv::from_args([name])));
    }
}

#[test]
fn delayed_exec_uses_direct_facts_and_never_fills_in_missing_actor_data() {
    let rules = compile(&["event: [process.exec, process.exit]"]);
    let mut tree = ProcessTree::new(4, 128 * 1024);
    let mut newer = event(P::ProcessExec(image(Argv::from_args(["later"]))));
    newer.ts_mono_ns = MonoTime::from_nanos(30);
    tree.observe(&newer);
    let mut earlier = event(P::ProcessExec(image(Argv::default())));
    let facts = evidence(&rules, &earlier, &mut tree);
    let [actor] = facts.processes.items() else {
        panic!()
    };
    assert_eq!(actor.argv, Some(Argv::default()));
    assert!(actor.snapshot.is_none() && actor.provenance.is_none());
    earlier.payload = P::ProcessExit(Exit::default());
    let facts = evidence(&rules, &earlier, &mut tree);
    assert!(facts.processes.items()[0].argv.is_none());
    earlier.proc = None;
    let facts = evidence(&rules, &earlier, &mut tree);
    assert!(facts.processes.items().is_empty());
    assert!(facts.user.is_none() && facts.target.is_none());
}

#[test]
fn alert_chain_keeps_nearest_ancestors_and_flags_a_dropped_root() {
    let rules = compile(&["event: process.exit"]);
    let mut tree = ProcessTree::new(32, 256 * 1024);
    let key = |pid| ProcessKey::new(pid, 1);
    let last = u32::try_from(ALERT_PROCESSES_MAX).unwrap() + 1;
    for pid in 1..=last {
        assert!(tree.seed(
            MonoTime::from_nanos(1),
            key(pid),
            ProcessSnapshot {
                parent: (pid > 1).then(|| key(pid - 1)),
                ..ProcessSnapshot::default()
            },
            image(Argv::default()),
        ));
    }
    let mut exit = event(P::ProcessExit(Exit::default()));
    exit.proc = Some(ProcessRef::new(key(last)));
    let chain = evidence(&rules, &exit, &mut tree).processes;
    assert!(chain.is_truncated());
    assert!(chain.items().iter().map(|p| p.key).eq((2..=last).map(key)));
}

#[test]
fn regex_miss_under_none_aborts_even_after_an_earlier_match() {
    let set = load(&format!(
        "{}---\n{}",
        rule("A", "event: process.exec"),
        rule(
            "B",
            "event: process.exec\nmatch:\n  none: [{process.args: {regex: '^z'}}]"
        )
    ));
    let reservation = 512 + set.rules()[1].regex_bytes();
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &[]).unwrap();
    let exec = event(P::ProcessExec(image(Argv::from_args(["abc"]))));
    // Two rules, two entries, candidate, operator; matcher call, predicate,
    // lane, scan and the regex result slot (no target hit). Independently
    // prepay all four positions including the end on a miss.
    exact(&rules, &exec, 6 + 3 + 1 + 1, &[0, 1]);
    exact_scan(
        &rules,
        &exec,
        &ProcessTree::new(0, 0),
        4 * reservation as u64,
    );
}

fn exact_scan(rules: &CompiledRules, event: &Event, tree: &ProcessTree, scan: u64) {
    let mut scratch = EvaluationScratch::default();
    let short = rules.evaluate_with_limits(event, tree, &mut scratch, EVENT_WORK_LIMIT, scan - 1);
    assert_eq!(short.unwrap_err(), WorkExhausted);
    assert_eq!(scratch.balances(), Err(WorkExhausted));
    let hits = rules
        .evaluate_with_limits(event, tree, &mut scratch, EVENT_WORK_LIMIT, scan)
        .unwrap();
    assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(scratch.balances().unwrap().1, 0);
    let hits = rules.evaluate(event, tree, &mut scratch).unwrap();
    assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(scratch.balances().unwrap().1, EVENT_SCAN_LIMIT - scan);
}

#[test]
fn scan_weight_spans_ancestor_candidates_arguments_and_joined_bytes() {
    let body = "event: process.exit
match:
  none:
    - process.ancestors.args: {regex: '^skip$'}
    - process.ancestors.cmdline: {glob: 'skip *'}";
    let set = load(&[rule("A", "event: process.exit"), rule("B", body)].join("---\n"));
    let args = 512 + set.rules()[1].regex_bytes();
    let joined = 512 + 192 * "skip *".len();
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &[]).unwrap();
    let (tree, exit) = child_exit();
    // Each field visits both ancestors. Joining replaces the first end
    // position in ["web", "worker"] with a space, retaining the final end.
    let positions = ("shell".len() + 1) + ("web worker".len() + 1);
    exact_scan(&rules, &exit, &tree, (positions * (args + joined)) as u64);
}

fn sample_scan(case: &str, rules: &CompiledRules, event: &Event, hit: bool, weight: u64) {
    let mut tree = ProcessTree::new(0, 0);
    tree.observe(event);
    let mut scratch = EvaluationScratch::default();
    let hits = rules.rule_matches(event, &tree, &mut scratch).unwrap();
    assert_eq!(hits.iter().len(), usize::from(hit), "{case}");
    let (work_left, scan_left) = scratch.balances().unwrap();
    assert_eq!(EVENT_SCAN_LIMIT - scan_left, weight, "{case}");

    // With --release -- --nocapture, report one warm rule_matches call.
    // Parsing, compilation and observation are outside the timed region.
    if !cfg!(debug_assertions) {
        let start = std::time::Instant::now();
        let sample = rules.rule_matches(event, &tree, &mut scratch).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(sample.iter().len(), hits.iter().len());
        assert_eq!(scratch.balances(), Ok((work_left, scan_left)));
        let work = EVENT_WORK_LIMIT - work_left;
        eprintln!("{case} hit={hit} work={work} scan={weight} elapsed={elapsed:?}");
    }
}

#[test]
fn representative_scans_of_full_command_lines() {
    let regexes = (0..16)
        .map(|i| format!("'--job-{i:02}=[0-9]+'"))
        .collect::<Vec<_>>()
        .join(", ");
    let globs = "'*--job-12=*', '*--job-13=*', '*--job-14=*', '*--job-15=*'";
    for (op, patterns) in [("regex", regexes.as_str()), ("glob", globs)] {
        let body =
            format!("event: process.exec\nmatch:\n  process.cmdline: {{{op}: [{patterns}]}}");
        let set = load(&rule("A", &body));
        let reservation = if op == "regex" {
            16 * 512 + set.rules()[0].regex_bytes()
        } else {
            4 * (512 + 192 * "*--job-15=*".len())
        };
        let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &[]).unwrap();
        for (job, hit) in [("--job-15=7", true), ("--job-16=7", false)] {
            let data = "x".repeat(ARGV_MAX_BYTES - "runner  ".len() - job.len());
            let argv = Argv::from_args(["runner", data.as_str(), job]);
            let exec = event(P::ProcessExec(image(argv)));
            let weight = (ARGV_MAX_BYTES + 1) as u64 * reservation as u64;
            sample_scan(op, &rules, &exec, hit, weight);
        }
    }
}

#[test]
fn representative_scans_of_forty_byte_globs_and_mixed_fields() {
    let job = |i| format!("--job-{i}=production-batch-linux-x86_64");
    let globs = (12..16)
        .map(|i| {
            let glob = format!("*{}*", job(i));
            assert_eq!(glob.len(), 40);
            format!("'{glob}'")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let cmd = format!("event: process.exec\nmatch:\n  process.cmdline: {{glob: [{globs}]}}");
    let image_for = |len: usize, i| {
        let job = job(i);
        let data = "x".repeat(len - "runner  ".len() - job.len());
        image(Argv::from_args(["runner", &data, &job]))
    };
    let rules = compile(&[&cmd]);
    let group = 4 * (512 + 192 * 40);
    for (i, hit) in [(15, true), (16, false)] {
        let exec = event(P::ProcessExec(image_for(8192, i)));
        sample_scan("glob40", &rules, &exec, hit, 8193 * group);
    }

    let paths: Vec<_> = (0..128).map(|i| format!("/srv/u{i:04}")).collect();
    let homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
    let mixed = |len, home: &str| {
        let mut exec = image_for(len, 15);
        let path = format!("{home}/{}", "x".repeat(255 - home.len() - 1));
        exec.cwd = Some(PathText::from_bytes(path.as_bytes()));
        event(P::ProcessExec(exec))
    };
    let cwd = "process.cwd: {glob: '~/**'}";
    let set = load(&rule("A", &format!("{cmd}\n  {cwd}")));
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &homes).unwrap();
    let weight = 2048 * group + 256 * 128 * 2 * (512 + 192 * 14);
    assert_eq!(weight, EVENT_SCAN_LIMIT);
    for (home, hit) in [("/srv/u0127", true), ("/srv/u0128", false)] {
        sample_scan("mixed/255", &rules, &mixed(2047, home), hit, weight);
    }

    // One more command byte exhausts the event inside `any`, despite an
    // earlier match and a later true alternative. Reuse scratch at exact fit.
    let any = format!("event: process.exec\nmatch:\n  any:\n    - {cwd}\n    - process.pid: 3");
    let set = load(&[rule("A", &cmd), rule("B", &any)].join("---\n"));
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &homes).unwrap();
    let mut tree = ProcessTree::new(0, 0);
    let mut scratch = EvaluationScratch::default();
    let over = mixed(2048, "/srv/u0127");
    tree.observe(&over);
    let result = rules.rule_matches(&over, &tree, &mut scratch);
    assert_eq!(result.unwrap_err(), WorkExhausted);
    assert_eq!(scratch.balances(), Err(WorkExhausted));
    let mut next = mixed(2047, "/srv/u0128");
    next.event_id = EventId::new(2);
    tree.observe(&next);
    let hits = rules.rule_matches(&next, &tree, &mut scratch).unwrap();
    assert_eq!(hits.iter().len(), 2);
    assert_eq!(scratch.balances().unwrap().1, 0);
}

#[test]
fn representative_scans_of_expanded_home_glob() {
    let paths: Vec<_> = (0..128).map(|i| format!("/srv/u{i:04}")).collect();
    let homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
    let set = load(&rule(
        "A",
        "event: file.create\nmatch:\n  file.path: {glob: '~/**'}",
    ));
    let rules = CompiledRules::new(Arc::new(set), Mode::Audit, &homes).unwrap();
    let reservation = 128 * 2 * (512 + 192 * (10 + "~/**".len()));
    for len in [80, 81] {
        for (home, hit) in [("/srv/u0127", true), ("/srv/u0128", false)] {
            let path = format!("{home}/{}", "x".repeat(len - home.len() - 1));
            let create = event(P::FileCreate(FileEvent {
                path: PathText::from_bytes(path.as_bytes()),
                id: None,
                meta: None,
            }));
            let weight = (len + 1) as u64 * reservation as u64;
            sample_scan(&format!("homes/{len}"), &rules, &create, hit, weight);
        }
    }
}

#[test]
fn duplicate_empty_literals_charge_every_argument_but_share_one_scan_and_lane() {
    let body = "event: process.exec\nmatch:\n  process.args: {eq: ['', '']}";
    let rules = compile(&[body, body]);
    let exec = event(P::ProcessExec(image(Argv::from_args([""; ARGV_MAX_ARGS]))));
    // Four evaluator visits per rule. One matcher call, two predicates,
    // one lane, a scan and hash/compare per argument, two target visits.
    exact(&rules, &exec, 2 * 4 + 4 + 3 * ARGV_MAX_ARGS + 2, &[0, 1]);

    // No hash cost for empty substring needles. One visit to their shared
    // target, but the last argument still costs a scan after that first hit.
    let empty = compile(&["event: process.exec\nmatch:\n  process.args: {contains: ['', '']}"]);
    exact(&empty, &exec, 4 + 3 + ARGV_MAX_ARGS + 1, &[0]);
}
