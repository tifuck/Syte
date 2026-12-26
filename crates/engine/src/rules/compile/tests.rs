use syte_common::Argv;

use super::*;
use crate::rules::{
    Code, FieldValue, RuleFile, Source, load_compiled_rules, load_rule_set, parse_file,
};

pub(super) fn rule(id: &str, body: &str) -> String {
    format!(
        "format: 1
id: LOCAL-{id}
title: Example
description: Example rule.
false_positives: [none known]
severity: low
confidence: low
{body}\n"
    )
}

pub(super) fn load(text: &str) -> RuleSet {
    let set = load_rule_set(&[RuleFile {
        source: Source::Local,
        path: "plan.rules.yaml",
        bytes: text.as_bytes(),
    }]);
    assert!(set.skipped_files().is_empty(), "{:?}", set.diagnostics());
    assert!(!set.rules().is_empty());
    set
}

#[test]
fn dispatch_uses_candidate_mode_status_and_overrides() {
    let mut text = [
        rule("A", "event: [process.exec, process.fork]"),
        rule("B", "event: process.exec\nstatus: experimental"),
        rule("C", "event: process.exec\nstatus: disabled"),
        rule("D", "event: process.exec\nstatus: deprecated"),
        rule("E", "event: process.exec"),
    ]
    .join("---\n");
    for (id, change) in [
        ("B", "severity: critical"),
        ("C", "mode: protect"),
        ("D", "mode: audit"),
        ("E", "mode: off"),
    ] {
        text.push_str(&format!("---\nformat: 1\noverride: LOCAL-{id}\n{change}\n"));
    }
    let set = load(&text);
    let plan = CompilationPlan::new(&set, Mode::Protect, &[]).unwrap();
    assert_eq!(
        plan.rules().iter().map(|r| r.mode).collect::<Vec<_>>(),
        [
            Mode::Protect,
            Mode::Audit,
            Mode::Protect,
            Mode::Off,
            Mode::Off
        ]
    );
    assert_eq!(plan.rules()[1].severity_override, Some(Severity::Critical));
    assert_eq!(
        plan.bucket(EventKind::ProcessExec)
            .map(|r| r.rule.id().as_str())
            .collect::<Vec<_>>(),
        ["LOCAL-A", "LOCAL-B", "LOCAL-C"]
    );
    assert_eq!(plan.bucket(EventKind::ProcessFork).len(), 1);
    assert_eq!(plan.bucket(EventKind::AlertRaise).len(), 0);
    let off = CompilationPlan::new(&set, Mode::Off, &[]).unwrap();
    assert_eq!(off.bucket(EventKind::ProcessFork).len(), 0);
    assert_eq!(off.bucket(EventKind::ProcessExec).len(), 1);
    assert_eq!(off.rules()[2].mode, Mode::Protect);
}

#[test]
fn sequences_dispatch_once_per_kind_even_with_repeated_steps() {
    for count in 2..=8 {
        let steps = "\n    - event: process.exec".repeat(count - 1);
        let body = format!(
            "sequence:
  window: 1s
  by: []
  steps:
    - event: process.fork{steps}"
        );
        let set = load(&rule("T", &body));
        let plan = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
        assert_eq!(plan.bucket(EventKind::ProcessFork).len(), 1);
        assert_eq!(plan.bucket(EventKind::ProcessExec).len(), 1);
        let off = CompilationPlan::new(&set, Mode::Off, &[]).unwrap();
        assert_eq!(off.bucket(EventKind::ProcessExec).len(), 0);
    }
}

#[test]
fn sequence_matchers_use_rule_wide_indices_but_only_step_kinds() {
    let set = load(&rule(
        "T",
        "sequence:
  window: 1m
  by: [process.key]
  steps:
    - as: a
      event: [process.exec, process.fork]
      match:
        any:
          - process.name: one
    - event: process.exec
      match:
        process.pid: {ref: a.process.pid}
        process.name: two",
    ));
    for mode in [Mode::Off, Mode::Audit] {
        let plan = CompilationPlan::new(&set, mode, &[]).unwrap();
        assert_eq!(plan.literal_bytes(), 6);
        assert_eq!(plan.budget.inputs, 3);
        let m = TextMatchers::new(&plan).unwrap();
        let hits = |kind, bytes: &[u8]| {
            m.matches_sequence(
                kind,
                Field::ProcessName,
                &value(bytes, false),
                &mut EventBudget::new(1 << 24),
            )
            .unwrap()
        };
        for kind in [EventKind::ProcessExec, EventKind::ProcessFork] {
            let one = hits(kind, b"one");
            let two = hits(kind, b"two");
            assert_eq!(one.contains(0, 0, 0), mode == Mode::Audit);
            assert!(!one.contains(0, 2, 0));
            assert!(!two.contains(0, 0, 0));
            assert_eq!(
                two.contains(0, 2, 0),
                mode == Mode::Audit && kind == EventKind::ProcessExec
            );
        }
    }
}

#[test]
fn shared_fields_keep_scan_costs_and_hits_in_their_own_pass() {
    let text = [
        rule("A", "event: process.exec\nmatch:\n  process.name: a"),
        rule(
            "B",
            "sequence:
  window: 1s
  by: []
  steps:
    - event: process.exec
      match:
        process.name: {regex: a}
    - event: process.fork",
        ),
    ]
    .join("---\n");
    let m = matchers(&text, &[]).unwrap();
    let kind = EventKind::ProcessExec;
    let field = Field::ProcessName;
    let name = value(b"a", false);
    let mut budget = EventBudget::new(9);
    // Exactly one equality hit, with no regex allowance.
    budget.reset(9, 0);
    let single = m.matches(kind, field, &name, &mut budget).unwrap();
    assert!(single.contains(0, 0, 0));
    assert!(!single.contains(1, 0, 0));
    assert_eq!(budget.balances(), Ok((0, 0)));
    budget.reset(9, 0);
    let exhausted = m.matches_sequence(kind, field, &name, &mut budget);
    assert_eq!(exhausted.unwrap_err(), WorkExhausted);
    let mut budget = EventBudget::new(6);
    let sequence = m.matches_sequence(kind, field, &name, &mut budget).unwrap();
    assert!(sequence.contains(1, 0, 0));
    assert!(!sequence.contains(0, 0, 0));
    assert_eq!(budget.remaining(), Ok(0));
}

#[test]
fn unsupported_sequence_shapes_reject_the_file_even_when_off() {
    let valid = "sequence:
  window: 1m
  by: []
  steps:
    - as: a
      event: process.exec
    - event: process.exec
      match:
        process.pid: {ref: a.process.pid}";
    let mut cases = vec![
        (valid.replace("[]", "[process.ancestors.pid]"), Code::R030),
        (valid.replace("[]", "[process.first_seen.exe]"), Code::R019),
        (
            format!("{valid}\n        none:\n          - process.first_seen.exe: true"),
            Code::R019,
        ),
        (format!("{valid}\n    - event: process.exec"), Code::R029),
        (
            valid.replace("a.process.pid", "a.process.ancestors.pid"),
            Code::R029,
        ),
        (
            valid.replace("process.pid:", "process.ancestors.pid:"),
            Code::R029,
        ),
    ];
    for group in ["all", "any", "none"] {
        cases.push((
            valid.replace(
                "process.pid:",
                &format!("{group}:\n          - process.pid:"),
            ),
            Code::R029,
        ));
    }
    for (body, code) in cases {
        let text = rule("T", &body);
        load(&text); // These shapes are valid in the model, rejected by preflight.
        let file = RuleFile {
            source: Source::Local,
            path: "plan.rules.yaml",
            bytes: text.as_bytes(),
        };
        for mode in [Mode::Off, Mode::Audit] {
            let compiled = load_compiled_rules(&[file], mode, &[]).unwrap();
            let set = compiled.set();
            assert!(set.rules().is_empty(), "{body}");
            assert_eq!(set.skipped_files(), [Box::from(file.path)]);
            assert_eq!(set.diagnostics()[0].code(), code, "{body}");
        }
    }
}

#[test]
fn thresholds_fail_even_when_off_and_reserved_fields_stay_errors() {
    let set = load(&rule(
        "T",
        "threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: 2",
    ));
    assert_eq!(
        CompilationPlan::new(&set, Mode::Off, &[]).unwrap_err(),
        CompileError::UnsupportedForm(set.rules()[0].id().clone())
    );
    let text = rule(
        "T",
        "event: net.connect\nmatch:\n  net.remote.domain: {exists: false}",
    );
    let parsed = parse_file(Source::Local, "t.rules.yaml", text.as_bytes());
    assert!(parsed.documents().is_empty());
    assert_eq!(parsed.diagnostics()[0].code(), Code::R019);
}

#[test]
fn expansion_keeps_home_bytes_literal_and_respects_field_kinds() {
    let set = load(&rule(
        "T",
        "event: [file.create, process.exec]
match:
  file.path: {eq: ['~', /etc], prefix: '~/x', glob: '~/**', suffix: '~/x'}
  process.name: '~'",
    ));
    assert_eq!(set.diagnostics()[0].code(), Code::W002);
    let raw: &[u8] = b"/a*\xff";
    let plan = CompilationPlan::new(&set, Mode::Audit, &[raw, b"/b", raw]).unwrap();
    assert_eq!(plan.bucket(EventKind::ProcessExec).len(), 1);
    let Form::Single(single) = plan.rules()[0].rule.form() else {
        panic!()
    };
    let condition = single.condition().unwrap();
    let Entry::Field(test) = &condition.entries()[0] else {
        panic!()
    };
    let [
        Op::Text(eq),
        Op::Text(prefix),
        Op::Glob(globs),
        Op::Text(suffix),
    ] = test.ops()
    else {
        panic!()
    };
    let join = |(a, b): (&[u8], &[u8])| [a, b].concat();
    assert_eq!(
        plan.literals(eq).map(join).collect::<Vec<_>>(),
        [raw.to_vec(), b"/b".to_vec(), b"/etc".to_vec()]
    );
    assert_eq!(
        plan.literals(prefix).map(join).next().unwrap(),
        b"/a*\xff/x"
    );
    assert_eq!(plan.literals(suffix).map(join).next().unwrap(), b"~/x");
    let (home, glob) = plan.globs(globs).next().unwrap();
    assert_eq!(home, raw);
    assert!(glob.ends_with_any_below());
    // File patterns apply to just one kind. The name is literal on both.
    assert_eq!(plan.budget.inputs, 3 + 2 + 2 + 1 + 2);
    assert_eq!(plan.literal_bytes(), 6 + 4 + 10 + 12 + 3 + 1);
    let empty = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
    assert_eq!(empty.literals(eq).count(), 1);
    assert_eq!(empty.globs(globs).count(), 0);
    assert_eq!(empty.literal_bytes(), 4 + 3 + 1);
}

#[test]
fn reject_noncanonical_homes_and_overlong_expanded_literals() {
    let set = load(&rule(
        "T",
        "event: process.exec\nmatch:\n  process.exe: '~/x'",
    ));
    for home in [
        b"".as_slice(),
        b"/",
        b"a",
        b"/a/",
        b"//a",
        b"/.",
        b"/a/..",
        b"/\0",
    ] {
        assert_eq!(
            CompilationPlan::new(&set, Mode::Audit, &[home]).unwrap_err(),
            CompileError::InvalidHome
        );
    }
    let path = format!("/{}", "a".repeat(PATH_MAX_BYTES));
    assert_eq!(
        CompilationPlan::new(&set, Mode::Audit, &[path.as_bytes()]).unwrap_err(),
        CompileError::InvalidHome
    );
    assert_eq!(
        CompilationPlan::new(&set, Mode::Off, &[&path.as_bytes()[..PATH_MAX_BYTES - 1]])
            .unwrap_err(),
        CompileError::PathTooLong(set.rules()[0].id().clone())
    );
    let mut repeated = vec![b"/a".as_slice(); HOME_INPUTS_MAX];
    assert!(CompilationPlan::new(&set, Mode::Audit, &repeated).is_ok());
    repeated.push(b"/a");
    assert_eq!(
        CompilationPlan::new(&set, Mode::Audit, &repeated).unwrap_err(),
        CompileError::HomeInputs
    );
}

pub(super) fn paths() -> Vec<String> {
    (0..HOME_DIRS_MAX).map(|i| format!("/{i:04}")).collect()
}

#[test]
fn expanded_byte_limit_includes_nested_disabled_rules_once_per_pattern() {
    let paths = paths();
    let mut homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
    homes.push(homes[0]);
    let tail = "x".repeat(PATH_MAX_BYTES - homes[0].len() - 1);
    let text = rule(
        "A",
        &format!(
            "status: disabled
event: [process.exec, process.fork]
match:
  all:
    - any:
        - none:
            - process.exe: {{prefix: '~/{tail}'}}
  process.name: {{regex: '^demo$'}}"
        ),
    );
    let set = load(&text);
    let plan = CompilationPlan::new(&set, Mode::Audit, &homes).unwrap();
    assert_eq!(plan.literal_bytes(), LITERAL_BYTES_TOTAL_MAX);
    assert_eq!(plan.bucket(EventKind::ProcessExec).len(), 0);
    let extra = rule("B", "event: process.exec\nmatch:\n  process.name: x");
    let over = load(&(text + "---\n" + &extra));
    assert_eq!(
        CompilationPlan::new(&over, Mode::Off, &homes).unwrap_err(),
        CompileError::Limit(Limit::LiteralBytesTotal)
    );
    homes.push(b"/extra");
    assert_eq!(
        CompilationPlan::new(&set, Mode::Audit, &homes).unwrap_err(),
        CompileError::Limit(Limit::HomeDirs)
    );
}

#[test]
fn fanout_counts_kinds_and_expansions_before_allocating_matcher_inputs() {
    let paths = paths();
    let homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
    let count = MATCHER_INPUTS_MAX / (HOME_DIRS_MAX * 2);
    let patterns = vec!["'~'"; count].join(", ");
    let text = rule(
        "A",
        &format!(
            "event: [process.exec, process.fork]\nmatch:\n  process.exe: {{glob: [{patterns}]}}"
        ),
    );
    let set = load(&text);
    let plan = CompilationPlan::new(&set, Mode::Protect, &homes).unwrap();
    assert_eq!(plan.budget.inputs, MATCHER_INPUTS_MAX);
    assert!(plan.literal_bytes() < LITERAL_BYTES_TOTAL_MAX);
    let extra = rule("B", "event: process.exec\nmatch:\n  process.name: ''");
    let over = load(&(text + "---\n" + &extra));
    assert_eq!(
        CompilationPlan::new(&over, Mode::Off, &homes).unwrap_err(),
        CompileError::MatcherInputs(over.rules()[1].id().clone())
    );
}

fn matchers(text: &str, homes: &[&[u8]]) -> Result<TextMatchers, CompileError> {
    let set = load(text);
    let plan = CompilationPlan::new(&set, Mode::Audit, homes)?;
    TextMatchers::new(&plan)
}

fn scan<'a>(
    m: &'a TextMatchers,
    kind: EventKind,
    field: Field,
    value: &FieldValue<'_>,
) -> TextHits<'a> {
    m.matches(kind, field, value, &mut EventBudget::new(1 << 24))
        .unwrap()
}

fn value(bytes: &[u8], truncated: bool) -> FieldValue<'_> {
    FieldValue::Text {
        bytes: bytes.into(),
        truncated,
    }
}

#[test]
fn dispatch_ids_survive_skipped_rules_subtrees_and_operators() {
    let text = [
        rule("A", "event: process.exec\nstatus: disabled"),
        rule("B", "event: process.fork"),
        rule(
            "C",
            "event: process.exec
match:
  any:
    - process.pid: 7
    - none:
        - process.name: x
        - process.exe: /bin/x
  process.name: {exists: true, prefix: x, suffix: y}",
        ),
    ]
    .join("---\n");
    let set = load(&text);
    let plan = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
    let kind = EventKind::ProcessExec;
    let planned = plan.bucket(kind).next().unwrap();
    // Visit the last field and last operator first, without a running count.
    let Form::Single(single) = planned.rule.form() else {
        panic!()
    };
    let entries = single.condition().unwrap().entries();
    let Entry::Field(test) = &entries[1] else {
        panic!()
    };
    let (op, _) = test.indexed_ops().next_back().unwrap();
    assert_eq!((planned.index, test.index(), op), (2, 3, 2));
    let m = TextMatchers::new(&plan).unwrap();
    let hits = scan(&m, kind, test.field(), &value(b"y", false));
    assert!(hits.contains(planned.index, test.index(), op));
    assert!(!hits.contains(planned.index, test.index(), 1));
}

#[test]
fn shared_hits_keep_rule_test_and_operator_identity_across_overlaps() {
    let text = [
        rule(
            "OFF",
            "status: disabled\nevent: process.exec\nmatch:\n  process.name: ababa",
        ),
        rule(
            "A",
            "event: [process.exec, file.create]
match:
  file.path: /tmp/x
  process.pid: 7
  all:
    - process.name: {exists: true, eq: [ababa, ababa], prefix: ab, contains: bab, suffix: aba}
    - process.name: {contains: aba, suffix: aba}",
        ),
        rule(
            "B",
            "event: process.exec\nmatch:\n  process.name: {eq: ababa, contains: aba}",
        ),
    ]
    .join("---\n");
    let m = matchers(&text, &[]).unwrap();
    let hits = |kind, cut| scan(&m, kind, Field::ProcessName, &value(b"ababa", cut));
    let full = hits(EventKind::ProcessExec, false);
    assert!(!full.contains(0, 0, 0));
    assert!(!full.contains(1, 2, 0));
    assert!((1..5).all(|op| full.contains(1, 2, op)));
    assert!((0..2).all(|op| full.contains(1, 3, op) && full.contains(2, 0, op)));
    let cut = hits(EventKind::ProcessExec, true);
    assert!(!cut.contains(1, 2, 1));
    assert!(cut.contains(1, 2, 2));
    assert!(cut.contains(1, 2, 3));
    assert!(!cut.contains(1, 2, 4));
    let file = hits(EventKind::FileCreate, false);
    assert!(file.contains(1, 3, 0));
    assert!(!file.contains(2, 0, 0));
    assert!(!hits(EventKind::ProcessFork, false).contains(1, 2, 1));
}

#[test]
fn nocase_is_ascii_only_and_does_not_change_other_predicates() {
    let text = rule(
        "A",
        "event: process.exec
match:
  any:
    - process.name: {eq: éFoo, prefix: éF, suffix: Oo, contains: Fo, glob: 'é[F-H]?[!Z]', nocase: true}
    - process.name: {eq: éFoo, prefix: éF, suffix: Oo, contains: Fo, glob: 'é[F-H]?[!Z]'}
    - process.name: {regex: '(?i)éfoo'}",
    );
    let m = matchers(&text, &[]).unwrap();
    let hits = |s: &str| {
        let name = value(s.as_bytes(), false);
        scan(&m, EventKind::ProcessExec, Field::ProcessName, &name)
    };
    let folded = hits("éfOO");
    assert!((0..5).all(|op| folded.contains(0, 0, op) && !folded.contains(0, 1, op)));
    assert!(!hits("Éfoo").contains(0, 0, 0));
    assert!(!hits("Éfoo").contains(0, 0, 4));
    assert!(hits("Éfoo").contains(0, 2, 0));
    assert!(!hits("éfoz").contains(0, 0, 4));
}

#[test]
fn home_bytes_are_literal_and_globs_are_anchored_on_bytes() {
    let text = rule(
        "A",
        r"event: file.create
match:
  file.path: {eq: '~', prefix: '~/', glob: '~/**/x[.-0]?\**'}
  any:
    - file.path: {glob: '~/**'}
    - file.path: {glob: '~/**'}",
    );
    let home = b"/a.*\xff";
    let m = matchers(&text, &[home, b"/b"]).unwrap();
    let hits = |s: &[u8], cut| scan(&m, EventKind::FileCreate, Field::FilePath, &value(s, cut));
    assert!(hits(home, false).contains(0, 0, 0));
    assert!(!hits(b"/abc\xff/file", false).contains(0, 1, 0));
    let full = hits(b"/a.*\xff/a/b/x.\xff*tail", false);
    assert!(full.contains(0, 0, 1));
    assert!(full.contains(0, 0, 2));
    assert!(full.contains(0, 1, 0) && full.contains(0, 2, 0));
    assert!(hits(b"/b/x0\n*", false).contains(0, 0, 2));
    for miss in [b"/b/x/1*".as_slice(), b"/b/x0/*", b"/b/x01*/", b"/d/b/x01*"] {
        assert!(!hits(miss, false).contains(0, 0, 2));
    }
    assert!(!hits(b"/b/x01*", true).contains(0, 0, 2));
    assert!(!hits(b"/b/", false).contains(0, 1, 0));
    assert!(hits(b"/b/", true).contains(0, 1, 0));
    assert!(hits(b"/b/\n", true).contains(0, 1, 0));
    assert!(!hits(b"/b", true).contains(0, 1, 0));
    let empty = matchers(&text, &[]).unwrap();
    let absent = scan(
        &empty,
        EventKind::FileCreate,
        Field::FilePath,
        &value(b"/b/", true),
    );
    assert!(!absent.contains(0, 1, 0));
}

#[test]
fn raw_regex_uses_parser_end_assertions_and_unicode_defaults() {
    let text = rule(
        "A",
        r"event: process.exec
match:
  any:
    - process.name: {regex: 'tail$'}
    - process.name: {regex: 'tail\z'}
    - process.name: {regex: '(?m)tail$'}
    - process.name: {regex: '(?-u:\xFF)'}
    - process.name: {regex: '^.tail'}
    - process.name: {regex: ['tail', 'tail$']}
    - process.name: {regex: 'tail'}",
    );
    let m = matchers(&text, &[]).unwrap();
    let hits = |cut| {
        let name = value(b"\xfftail", cut);
        scan(&m, EventKind::ProcessExec, Field::ProcessName, &name)
    };
    for (cut, expected) in [
        (false, [true, true, true, true, false, true, true]),
        (true, [false, false, true, true, false, true, true]),
    ] {
        let got = hits(cut);
        assert_eq!(std::array::from_fn(|i| got.contains(0, i, 0)), expected);
    }
}

#[test]
fn arguments_union_hits_using_each_arguments_own_cut_flag() {
    let text = rule(
        "A",
        "event: process.exec
match:
  process.args: {eq: a, prefix: x, suffix: x, contains: ax}
  any:
    - process.args: {eq: '', prefix: '', suffix: '', contains: ''}",
    );
    let m = matchers(&text, &[]).unwrap();
    let hits = |args: &Argv| {
        let args = FieldValue::Args(args);
        scan(&m, EventKind::ProcessExec, Field::ProcessArgs, &args)
    };
    let long = [b'x'; syte_common::limits::ARGV_MAX_BYTES];
    let partial = hits(&Argv::from_args([b"a".as_slice(), &long]));
    assert!(partial.contains(0, 0, 0) && partial.contains(0, 0, 1));
    assert!(!partial.contains(0, 0, 2) && !partial.contains(0, 0, 3));
    let missing = hits(&Argv::default());
    assert!((0..4).all(|op| !missing.contains(0, 1, op)));
    let empty = hits(&Argv::from_partial_args([b""]));
    assert!((0..4).all(|op| empty.contains(0, 1, op)));
}

#[test]
fn repeated_arguments_walk_each_distinct_target_lane_once() {
    let text = rule(
        "A",
        "event: process.exec
match:
  process.args: {eq: [a, A], contains: [a, A], prefix: [A, a], suffix: [a, A], nocase: true}
  all:
    - process.args: {contains: [A, a], nocase: true}",
    );
    let m = matchers(&text, &[]).unwrap();
    let kind = EventKind::ProcessExec;
    let field = Field::ProcessArgs;
    let later = Argv::from_args(["xax", "ax", "xa"]);
    let hits = scan(&m, kind, field, &FieldValue::Args(&later));
    assert!(!hits.contains(0, 0, 0));
    assert!((1..4).all(|op| hits.contains(0, 0, op)));

    let argv = Argv::from_args(["xax", "ax", "xa", "a", "a"]);
    // Dispatch, predicates, lanes; five scans, AC bytes with ends, two
    // folded equality lookups; five occurrences but just five links total.
    let units = (1 + 5 + 4) + (5 + 14 + 2 * 8) + (5 + 5);
    let mut budget = EventBudget::new(units);
    let args = FieldValue::Args(&argv);
    let full = m.matches(kind, field, &args, &mut budget).unwrap();
    assert!((0..4).all(|op| full.contains(0, 0, op)));
    assert!(full.contains(0, 1, 0));
    assert_eq!(budget.remaining(), Ok(0));
    let mut short = EventBudget::new(units - 1);
    let err = m.matches(kind, field, &args, &mut short).unwrap_err();
    assert_eq!(err, WorkExhausted);
}

#[test]
fn one_event_charges_all_candidates_and_even_seen_overlaps_under_none() {
    let text = rule(
        "A",
        "event: process.exec
match:
  process.ancestors.name: a
  none:
    - process.name: {contains: [a, aa]}",
    );
    let m = matchers(&text, &[]).unwrap();
    let kind = EventKind::ProcessExec;
    let evaluate = |budget: &mut EventBudget| -> Result<bool, WorkExhausted> {
        let ancestor = |s: &[u8], b: &mut EventBudget| {
            let name = value(s, false);
            m.matches(kind, Field::AncestorsName, &name, b)
        };
        let first = ancestor(b"a", budget)?;
        let second = ancestor(b"b", budget)?;
        let third = ancestor(b"a", budget)?;
        assert!(first.contains(0, 0, 0) && third.contains(0, 0, 0));
        assert!(!second.contains(0, 0, 0));
        let name = value(b"aaa", false);
        let hits = m.matches(kind, Field::ProcessName, &name, budget)?;
        Ok(!hits.contains(0, 1, 0))
    };
    // Equality hits cost nine, misses eight. AC: dispatch, predicate, two
    // lanes, scan, four positions, five overlapping occurrences, two links.
    let units = (9 + 8 + 9) + (1 + 1 + 2 + 1 + 4 + 5 + 2);
    let mut exact = EventBudget::new(units);
    assert_eq!(evaluate(&mut exact), Ok(false));
    assert_eq!(exact.remaining(), Ok(0));
    let mut short = EventBudget::new(units - 1);
    assert_eq!(evaluate(&mut short), Err(WorkExhausted));
    assert_eq!(short.remaining(), Err(WorkExhausted));
    // Even a field with no matcher must not turn exhaustion into absence.
    let none = m.matches(kind, Field::ProcessPid, &FieldValue::Int(7), &mut short);
    assert_eq!(none.unwrap_err(), WorkExhausted);
}

#[test]
fn budget_rejects_replicated_globs_and_excess_ac_suffix_fanout() {
    let paths = paths();
    let homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
    let globs = rule(
        "A",
        "event: [process.exec, process.fork]\nmatch:\n  process.exe: {glob: '~/abcdefghijklmnopqrstuvwxyz*'}",
    );
    assert_eq!(
        matchers(&globs, &homes).unwrap_err(),
        CompileError::MatcherMemory
    );
    let patterns = (1..=256)
        .map(|i| "a".repeat(i))
        .collect::<Vec<_>>()
        .join(", ");
    let ac = rule(
        "B",
        &format!("event: process.exec\nmatch:\n  process.name: {{contains: [{patterns}]}}"),
    );
    assert_eq!(matchers(&ac, &[]).unwrap_err(), CompileError::MatcherMemory);
}
