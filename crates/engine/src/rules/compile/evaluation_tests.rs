use std::sync::Arc;

use syte_common::limits::{ALERT_PROCESSES_MAX, ARGV_MAX_ARGS, ARGV_MAX_BYTES};
use syte_common::{
    Argv, BootId, Connection, Event, EventId, EventPayload as P, Evidence, Exec, Exit, FileEvent,
    Fork, HostId, MonoTime, PathText, ProcessAccess, ProcessKey, ProcessRef, ProcessSnapshot,
    Promisc, Protocol, SensitiveRead, Severity, WallTime,
};

use super::evaluate::EVENT_WORK_LIMIT;
use super::matcher::EVENT_SCAN_LIMIT;
use super::tests::{load, rule};
use super::{
    CompiledRules, EvaluationScratch, EventBudget, Mode, SequenceMatches, SequenceState,
    WorkExhausted,
};
use crate::alert::{Cited, Matched, build_rule_alert};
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
        requested_path: None,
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
fn event_checks_distinguish_misses_from_skipped_or_invalid_lookups() {
    let tree = ProcessTree::new(0, 0);
    let mut scratch = EvaluationScratch::default();
    let rules = compile(&[REMOTE_IOC[0]]).with_ioc(networks("192.0.2.0/24"));
    for (remote, count, checked) in [
        (Some("192.0.2.1:443"), 1, true),
        (Some("198.51.100.1:443"), 0, true),
        (None, 0, false),
        (Some("[::]:443"), 0, false),
        (Some("192.0.2.1:0"), 1, false),
    ] {
        let input = event(P::NetAccept(peer(remote)));
        let hits = rules.rule_matches(&input, &tree, &mut scratch).unwrap();
        assert_eq!(hits.iter().len(), count);
        assert!(hits.evaluated());
        assert_eq!(hits.ip_checked(), checked);
    }

    let body = "event: net.connect\nmatch: {process.pid: 4, net.remote.ioc: true}";
    let short = compile(&[body]).with_ioc(networks("192.0.2.0/24"));
    let input = event(P::NetConnect(peer(Some("192.0.2.1:443"))));
    let hits = short.rule_matches(&input, &tree, &mut scratch).unwrap();
    assert!(hits.evaluated());
    assert!(!hits.ip_checked());
    assert_eq!(hits.iter().len(), 0);
}

#[test]
fn empty_disarmed_and_unrelated_dispatch_report_no_checks() {
    let disabled = compile(&[
        "status: disabled\nevent: net.connect\nmatch: {net.remote.ioc: true}",
        "status: disabled
sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: net.connect
      match: {net.remote.ioc: true}
    - event: net.accept",
    ]);
    let empty = Arc::new(crate::rules::load_rule_set(&[]));
    let input = event(P::NetConnect(peer(Some("192.0.2.1:443"))));
    let mut tree = ProcessTree::new(0, 0);
    let mut scratch = EvaluationScratch::default();
    for rules in [
        CompiledRules::new(empty, Mode::Audit, &[]).unwrap(),
        disabled,
        compile(&["event: process.exit"]),
    ] {
        let rules = rules.with_ioc(networks("192.0.2.0/24"));
        let hits = rules.rule_matches(&input, &tree, &mut scratch).unwrap();
        assert!(!hits.evaluated());
        assert!(!hits.ip_checked());
        let mut state = SequenceState::default();
        let steps = correlate(&rules, &mut state, &mut tree, &input);
        assert!(!steps.evaluated());
        assert!(!steps.ip_checked());
        assert!(state.is_empty());
    }
}

#[test]
fn remote_ioc_is_false_with_empty_lists_and_absent_without_a_set() {
    let tree = ProcessTree::new(0, 0);
    let connect = event(P::NetConnect(peer(Some("192.0.2.1:443"))));
    let unbound = compile(&REMOTE_IOC);
    assert_eq!(indices(&unbound, &connect, &tree), [2, 3]);
    let mut scratch = EvaluationScratch::default();
    let hits = unbound.rule_matches(&connect, &tree, &mut scratch).unwrap();
    assert!(hits.evaluated());
    assert!(!hits.ip_checked());
    let empty = unbound.with_ioc(Arc::new(IocSet::empty()));
    assert_eq!(indices(&empty, &connect, &tree), [1, 3]);
    let hits = empty.rule_matches(&connect, &tree, &mut scratch).unwrap();
    assert!(hits.evaluated());
    assert!(!hits.ip_checked());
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
    let mut scratch = EvaluationScratch::default();
    let tree = ProcessTree::new(0, 0);
    let hits = rules.rule_matches(&close, &tree, &mut scratch).unwrap();
    assert!(hits.evaluated());
    assert!(!hits.ip_checked());
    // Each rule: one visit, entry, candidate and operator; a list item too.
    let connect = event(P::NetConnect(peer(remote)));
    exact(&rules, &connect, 4 + 1 + 4, &[0]);
}

#[test]
fn kind_only_rule_runs_but_its_alert_is_not_rule_input() {
    let rules = compile(&["event: process.exit"]);
    let input = event(P::ProcessExit(Exit::default()));
    let mut tree = ProcessTree::new(0, 0);
    let mut scratch = EvaluationScratch::default();
    let hits = rules.rule_matches(&input, &tree, &mut scratch).unwrap();
    assert!(hits.evaluated());
    let (_, hit) = hits.iter().next().unwrap();
    let raised = event(build_rule_alert(&hit).payload);
    let ignored = rules.rule_matches(&raised, &tree, &mut scratch).unwrap();
    assert!(!ignored.evaluated());
    assert!(!ignored.ip_checked());
    let mut state = SequenceState::default();
    let steps = correlate(&rules, &mut state, &mut tree, &raised);
    assert!(!steps.evaluated());
    assert!(!steps.ip_checked());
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
    assert!(seen.evaluated());
    assert!(!hits.evaluated());
    assert!(!hits.ip_checked());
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

fn stamped(at: u64, payload: P) -> Event {
    Event {
        event_id: EventId::new(at),
        ts_mono_ns: MonoTime::from_nanos(at),
        ..event(payload)
    }
}

fn correlate<'a>(
    rules: &'a CompiledRules,
    state: &mut SequenceState,
    tree: &mut ProcessTree,
    event: &'a Event,
) -> SequenceMatches<'a> {
    tree.observe(event);
    rules
        .correlate(event, tree, &mut EvaluationScratch::default(), state)
        .unwrap()
}

fn sequence_ids(matches: &SequenceMatches<'_>) -> Vec<String> {
    let mut ids = Vec::new();
    matches.visit(|_, hit| ids.push(hit.rule.id().as_str().to_owned()));
    ids
}

#[test]
fn sequence_keeps_exec_evidence_and_settings_separate_from_first_seen() {
    let body = "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: process.exec
      match: {process.args: {regex: '^worker$'}}
    - event: net.connect
      match: {process.args: {prefix: work}, net.remote.ioc: true}";
    let text = [
        rule("A", body),
        rule("B", &format!("status: disabled\n{body}")),
        rule("C", FIRST_SEEN[0]),
        "format: 1\noverride: LOCAL-A\nmode: audit\nseverity: critical\n".to_owned(),
    ]
    .join("---\n");
    let rules = CompiledRules::new(Arc::new(load(&text)), Mode::Protect, &[])
        .unwrap()
        .with_ioc(networks("192.0.2.0/24"));
    let mut tree = ProcessTree::new(8, 128 * 1024);
    let mut state = SequenceState::default();
    let mut exec = stamped(1, P::ProcessExec(image(Argv::from_args(["worker"]))));
    let snapshot = Arc::new(ProcessSnapshot {
        exe: Some("/bin/worker".into()),
        ..ProcessSnapshot::default()
    });
    exec.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(3, 1),
        snapshot.clone(),
    ));
    tree.observe(&exec);
    let mut scratch = EvaluationScratch::default();
    let seen = rules.rule_matches(&exec, &tree, &mut scratch).unwrap();
    assert!(seen.iter().next().is_none());
    assert_eq!(scratch.balances().unwrap().1, EVENT_SCAN_LIMIT);
    let held = rules
        .first_seen_matches(&seen, &tree, &mut scratch)
        .unwrap()
        .unwrap();
    assert_eq!(matched(&rules.confirmed(&held)), ["LOCAL-C"]);
    let start = rules
        .correlate(&exec, &tree, &mut scratch, &mut state)
        .unwrap();
    assert!(sequence_ids(&start).is_empty());
    assert!(start.evaluated());
    assert!(!start.ip_checked());
    assert!(scratch.balances().unwrap().1 < EVENT_SCAN_LIMIT);
    let listed = peer(Some("192.0.2.1:443"));
    let other_kind = stamped(2, P::NetAccept(listed.clone()));
    let unlisted = stamped(3, P::NetConnect(peer(Some("198.51.100.1:443"))));
    for (event, checked) in [(other_kind, false), (unlisted, true)] {
        let hits = correlate(&rules, &mut state, &mut tree, &event);
        assert!(sequence_ids(&hits).is_empty());
        assert_eq!(hits.evaluated(), checked);
        assert_eq!(hits.ip_checked(), checked);
    }
    let last = stamped(4, P::NetConnect(listed));
    let hits = correlate(&rules, &mut state, &mut tree, &last);
    assert_eq!(sequence_ids(&hits), ["LOCAL-A"]);
    assert!(hits.evaluated());
    assert!(hits.ip_checked());
    let replay = correlate(&rules, &mut state, &mut tree, &last);
    assert!(sequence_ids(&replay).is_empty());
    assert!(!replay.evaluated());
    assert!(!replay.ip_checked());
    state.clear();
    hits.visit(|mode, hit| {
        assert_eq!(mode, Mode::Audit);
        assert_eq!(hit.severity_override, Some(Severity::Critical));
        let Matched::Sequence { earlier, last: end } = hit.matched else {
            panic!()
        };
        assert_eq!(earlier, [Cited::Event(&exec)]);
        assert_eq!(end, &last);
        let P::AlertRaise(alert) = build_rule_alert(&hit).payload else {
            panic!()
        };
        assert_eq!(alert.evidence.events.items(), [exec.key(), last.key()]);
        assert_eq!(
            alert.evidence.processes.items()[0].snapshot,
            Some(snapshot.clone())
        );
    });
}

#[test]
fn sequence_group_stops_before_an_unread_ioc_key() {
    let rules = compile(&["sequence:
  window: 1m
  by: [net.local.port, net.remote.ioc]
  steps:
    - event: net.connect
    - event: net.accept"])
    .with_ioc(networks("192.0.2.0/24"));
    let mut state = SequenceState::default();
    let mut tree = ProcessTree::new(0, 0);
    let mut connection = peer(Some("192.0.2.1:443"));
    connection.local = None;
    let input = stamped(1, P::NetConnect(connection));
    let hits = correlate(&rules, &mut state, &mut tree, &input);
    assert!(hits.evaluated());
    assert!(!hits.ip_checked());
    assert!(state.is_empty());
}

#[test]
fn sequence_group_lookups_count_unless_the_pass_loses_partials() {
    let rules = compile(&["sequence:
  window: 1m
  by: [net.remote.ioc, net.remote.port]
  steps:
    - event: net.connect
    - event: net.accept"])
    .with_ioc(networks("192.0.2.0/24"));
    let mut state = SequenceState::default();
    let mut tree = ProcessTree::new(0, 0);
    let limit = crate::rules::limits::SEQUENCE_PARTIALS_PER_RULE_MAX;
    for i in 0..=limit {
        let port = u16::try_from(i + 1).unwrap();
        let mut connection = peer(None);
        connection.remote = Some(([192, 0, 2, 1], port).into());
        let input = stamped(u64::from(port), P::NetConnect(connection));
        let hits = correlate(&rules, &mut state, &mut tree, &input);
        assert_eq!(hits.evaluated(), i < limit);
        assert_eq!(hits.ip_checked(), i < limit);
    }
    assert_eq!(state.evicted(), 1);
}

#[test]
fn sequence_reference_requires_a_present_equal_peer() {
    let rules = compile(&["sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: net.connect
      as: outbound
    - event: net.accept
      match: {net.remote.ip: {ref: outbound.net.remote.ip}}"]);
    let mut tree = ProcessTree::new(0, 0);
    let mut state = SequenceState::default();
    let first = stamped(1, P::NetConnect(peer(Some("192.0.2.1:443"))));
    correlate(&rules, &mut state, &mut tree, &first);
    for (at, remote) in [(2, None), (3, Some("192.0.2.2:443"))] {
        let wrong = stamped(at, P::NetAccept(peer(remote)));
        let hits = correlate(&rules, &mut state, &mut tree, &wrong);
        assert!(sequence_ids(&hits).is_empty());
    }
    let last = stamped(4, P::NetAccept(peer(Some("[::ffff:192.0.2.1]:80"))));
    let hits = correlate(&rules, &mut state, &mut tree, &last);
    assert_eq!(sequence_ids(&hits), ["LOCAL-R0"]);

    // Comparing IP addresses is not a lookup, even with an IP list bound.
    let rules = rules.with_ioc(networks("192.0.2.0/24"));
    let mut state = SequenceState::default();
    let start = correlate(&rules, &mut state, &mut tree, &first);
    assert!(start.evaluated());
    assert!(!start.ip_checked());
    let end = correlate(&rules, &mut state, &mut tree, &last);
    assert!(end.evaluated());
    assert!(!end.ip_checked());
    assert_eq!(sequence_ids(&end), ["LOCAL-R0"]);
}

fn create(at: u64, path: &str) -> Event {
    stamped(
        at,
        P::FileCreate(FileEvent {
            path: path.into(),
            id: None,
            meta: None,
        }),
    )
}

#[test]
fn sequence_steps_share_text_scans_but_not_hits_or_exhausted_updates() {
    let first = "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: file.create
      match: {file.path: /start}
    - event: file.create
      match: {file.path: /end}";
    let second = "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: file.create
      match: {file.path: /start}
    - event: file.create
      match: {process.pid: 3, none: [{process.cmdline: {regex: '^ignore'}}]}";
    let rules = compile(&[first, second]);
    let mut tree = ProcessTree::new(8, 128 * 1024);
    let mut state = SequenceState::default();
    let exec = stamped(1, P::ProcessExec(image(Argv::from_args(["worker"]))));
    let barrier = correlate(&rules, &mut state, &mut tree, &exec);
    assert!(!barrier.evaluated());
    assert!(!barrier.ip_checked());
    let start = create(2, "/start");
    let hits = correlate(&rules, &mut state, &mut tree, &start);
    assert!(sequence_ids(&hits).is_empty());
    let partials = state.len();
    assert!(partials > 0);
    let end = create(3, "/end");
    tree.observe(&end);
    for (work, scan) in [(1, EVENT_SCAN_LIMIT), (EVENT_WORK_LIMIT, 0)] {
        let mut budget = EventBudget::new(work);
        budget.reset(work, scan);
        let result = rules.correlate_budgeted(&end, &tree, &mut budget, &mut state);
        assert_eq!(result.unwrap_err(), WorkExhausted);
        assert_eq!(budget.balances(), Err(WorkExhausted));
        assert_eq!(state.len(), partials);
    }
    let hits = correlate(&rules, &mut state, &mut tree, &end);
    assert_eq!(sequence_ids(&hits), ["LOCAL-R0", "LOCAL-R1"]);
}

#[test]
fn same_field_text_budget_is_independent_across_rule_forms() {
    let single = "event: process.exec\nmatch: {process.args: {regex: '^work'}}";
    let sequence = "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: process.exec
      match: {process.args: {regex: 'ker$'}}
    - event: net.connect";
    let mixed = compile(&[single, sequence]);
    let exec = stamped(1, P::ProcessExec(image(Argv::from_args(["worker"]))));
    let mut tree = ProcessTree::new(0, 0);
    tree.observe(&exec);
    let single_cost = |rules: &CompiledRules| {
        let mut scratch = EvaluationScratch::default();
        let hits = rules.rule_matches(&exec, &tree, &mut scratch).unwrap();
        assert_eq!(matched(&hits), ["LOCAL-R0"]);
        scratch.balances().unwrap()
    };
    let sequence_cost = |rules: &CompiledRules| {
        let mut scratch = EvaluationScratch::default();
        let mut state = SequenceState::default();
        rules
            .correlate(&exec, &tree, &mut scratch, &mut state)
            .unwrap();
        assert_eq!(state.len(), 1);
        scratch.balances().unwrap()
    };
    assert_eq!(single_cost(&mixed), single_cost(&compile(&[single])));
    assert_eq!(sequence_cost(&mixed), sequence_cost(&compile(&[sequence])));
}

#[test]
fn exhausted_lifecycle_invalidates_only_its_actor_and_accepts_no_steps_even_on_retry() {
    let rules = compile(&[
        "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: [file.create, process.exec, process.exit]
    - event: net.connect",
        "sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: file.create
    - event: net.connect",
    ]);
    for payload in [
        P::ProcessExec(image(Argv::default())),
        P::ProcessExit(Exit::default()),
    ] {
        let mut tree = ProcessTree::new(0, 0);
        let mut state = SequenceState::default();
        let mut other = create(1, "/other");
        other.proc = Some(ProcessRef::new(ProcessKey::new(4, 1)));
        correlate(&rules, &mut state, &mut tree, &other);
        correlate(&rules, &mut state, &mut tree, &create(2, "/start"));
        assert_eq!(state.len(), 4);

        // A rule and two step visits: the first mask is staged, the second
        // rule hasn't run, and both must discard the old actor's partials.
        let barrier = stamped(3, payload);
        tree.observe(&barrier);
        let mut budget = EventBudget::new(3);
        let failed = rules.correlate_budgeted(&barrier, &tree, &mut budget, &mut state);
        assert_eq!(failed.unwrap_err(), WorkExhausted);
        assert_eq!(state.len(), 2);
        correlate(&rules, &mut state, &mut tree, &barrier);
        let end = stamped(4, P::NetConnect(peer(None)));
        let hits = correlate(&rules, &mut state, &mut tree, &end);
        assert!(sequence_ids(&hits).is_empty());
        let mut end = stamped(5, P::NetConnect(peer(None)));
        end.proc = other.proc;
        let hits = correlate(&rules, &mut state, &mut tree, &end);
        assert_eq!(sequence_ids(&hits), ["LOCAL-R0", "LOCAL-R1"]);

        correlate(&rules, &mut state, &mut tree, &create(6, "/again"));
        let end = stamped(7, P::NetConnect(peer(None)));
        let hits = correlate(&rules, &mut state, &mut tree, &end);
        if matches!(barrier.payload, P::ProcessExit(_)) {
            assert!(sequence_ids(&hits).is_empty());
        } else {
            assert_eq!(sequence_ids(&hits), ["LOCAL-R0", "LOCAL-R1"]);
        }
    }
}

#[test]
fn sequence_eighth_step_requires_all_prior_text_hits_in_order() {
    let mut body = "sequence:\n  window: 1m\n  by: [process.key]\n  steps:\n".to_owned();
    for i in 1..=8 {
        body.push_str(&format!(
            "    - event: file.create\n      match: {{file.path: /step{i}}}\n"
        ));
    }
    let rules = compile(&[&body]);
    let mut tree = ProcessTree::new(0, 0);
    let mut state = SequenceState::default();
    for i in 1..=8 {
        let event = create(i, &format!("/step{i}"));
        let hits = correlate(&rules, &mut state, &mut tree, &event);
        if i < 8 {
            assert!(sequence_ids(&hits).is_empty());
        } else {
            assert_eq!(sequence_ids(&hits), ["LOCAL-R0"]);
            hits.visit(|_, hit| {
                let Matched::Sequence { earlier, .. } = hit.matched else {
                    panic!()
                };
                assert_eq!(earlier.len(), 7);
                for (i, cited) in (1..=7).zip(earlier) {
                    assert_eq!(*cited, Cited::Event(&create(i, &format!("/step{i}"))));
                }
            });
        }
    }
}

#[test]
fn process_group_invalidates_on_lifecycle_kinds_outside_the_steps() {
    let rules = compile(&["sequence:
  window: 1m
  by: [process.key]
  steps:
    - event: file.create
      match: {file.path: /start}
    - event: file.create
      match: {file.path: /end}"]);
    let mut tree = ProcessTree::new(0, 0);
    for barrier in [
        P::ProcessExec(image(Argv::default())),
        P::ProcessExit(Exit::default()),
    ] {
        let mut state = SequenceState::default();
        let mut run = |event| sequence_ids(&correlate(&rules, &mut state, &mut tree, &event));
        assert!(run(create(1, "/start")).is_empty());
        assert!(run(create(2, "/start")).is_empty());
        let exited = matches!(barrier, P::ProcessExit(_));
        assert!(run(stamped(3, barrier)).is_empty());
        assert!(run(create(4, "/end")).is_empty());
        assert!(run(create(5, "/start")).is_empty());
        let hits = run(create(6, "/end"));
        if exited {
            assert!(hits.is_empty());
            // Same pid, different start time: only this lifetime is eligible.
            let restarted = |at, path: &str| Event {
                proc: Some(ProcessRef::new(ProcessKey::new(3, 7))),
                ..create(at, path)
            };
            assert!(run(restarted(7, "/start")).is_empty());
            assert_eq!(run(restarted(8, "/end")), ["LOCAL-R0"]);
            assert!(run(restarted(9, "/end")).is_empty());
        } else {
            assert_eq!(hits, ["LOCAL-R0"]);
            assert!(run(create(7, "/end")).is_empty());
        }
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
fn requested_path_matches_only_the_exec_event_without_supplying_an_exe() {
    let rules = compile(&[
        "event: process.exec\nmatch:\n  process.requested_path: /tmp/job",
        "event: process.exec\nmatch:\n  process.requested_path: {glob: '/tmp/**', truncated: true}",
        "event: process.exec\nmatch:\n  process.exe: /tmp/job",
        "event: [process.exec, process.exit]\nmatch:\n  process.requested_path: {exists: false}",
    ]);
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let hinted = |path| {
        let mut exec = image(Argv::default());
        exec.requested_path = Some(path);
        event(P::ProcessExec(exec))
    };
    let mut early = hinted("/tmp/job".into());
    assert_eq!(indices(&rules, &early, &tree), [0]);
    early.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(3, 1),
        Arc::new(ProcessSnapshot {
            name: Some("job".into()),
            ..ProcessSnapshot::default()
        }),
    ));
    tree.observe(&early);
    assert_eq!(indices(&rules, &early, &tree), [0]);
    let mut exit = event(P::ProcessExit(Exit::default()));
    exit.ts_mono_ns = MonoTime::from_nanos(2);
    tree.observe(&exit);
    assert_eq!(indices(&rules, &exit, &tree), [3]);

    let cut = hinted(PathText::from_partial_bytes(b"/tmp/job"));
    assert_eq!(indices(&rules, &cut, &tree), [1]);
    let mut resolved = event(P::ProcessExec(image(Argv::from_args(["/tmp/job"]))));
    resolved.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(3, 1),
        Arc::new(ProcessSnapshot {
            exe: Some("/tmp/job".into()),
            ..ProcessSnapshot::default()
        }),
    ));
    assert_eq!(indices(&rules, &resolved, &tree), [2, 3]);
}

#[test]
fn requested_path_matches_raw_names_without_resolving_them() {
    let rules = compile(&[
        "event: process.exec\nmatch:\n  process.requested_path: ./job",
        "event: process.exec\nmatch:\n  process.requested_path: {glob: '/tmp/**'}",
    ]);
    let tree = ProcessTree::new(0, 0);
    let run = |path: &str| {
        let mut exec = image(Argv::default());
        exec.cwd = Some("/tmp".into());
        exec.requested_path = Some(path.into());
        indices(&rules, &event(P::ProcessExec(exec)), &tree)
    };
    assert_eq!(run("./job"), [0]);
    assert_eq!(run("/tmp/../job"), [1]);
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
