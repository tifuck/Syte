use std::sync::Arc;

use antimalware_common::limits::{ARGV_MAX_ARGS, ARGV_MAX_BYTES};
use antimalware_common::{
    Argv, BootId, Connection, Event, EventId, EventPayload as P, Exec, Exit, FileEvent, HostId,
    MonoTime, PathText, ProcessAccess, ProcessKey, ProcessRef, ProcessSnapshot, Promisc, Protocol,
    WallTime,
};

use super::tests::{load, rule};
use super::{CompiledRules, EvaluationScratch, Mode, WorkExhausted};
use crate::process_tree::ProcessTree;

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
    assert_eq!(indices(&rules, &exit, &tree), [0]);
    assert_eq!(indices(&rules, &exit, &ProcessTree::new(0, 0)), [3]);
}

fn exact(rules: &CompiledRules, event: &Event, units: usize, expected: &[usize]) {
    let mut scratch = EvaluationScratch::default();
    let tree = ProcessTree::new(0, 0);
    let short = rules.evaluate_with_limit(event, &tree, &mut scratch, units - 1);
    assert_eq!(short.unwrap_err(), WorkExhausted);
    let hits = rules
        .evaluate_with_limit(event, &tree, &mut scratch, units)
        .unwrap();
    assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), expected);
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
            .evaluate_with_limit(&exit, &tree, &mut scratch, 128)
            .unwrap();
        assert_eq!(hits.iter().map(|r| r.index).collect::<Vec<_>>(), [1, 2]);
    }

    let required = compile(&[&format!(
        "event: process.exit\nmatch:\n  any: [{glob}, {{process.pid: 4}}]"
    )]);
    let result = required.evaluate_with_limit(&exit, &tree, &mut scratch, 128);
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
    // lane, scan, four positions and the regex result slot (no target hit).
    exact(&rules, &exec, 6 + 3 + 1 + 4 * reservation + 1, &[0, 1]);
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
