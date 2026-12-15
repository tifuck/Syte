use super::*;
use crate::rules::{Code, RuleFile, Source, load_rule_set, parse_file};

fn rule(id: &str, body: &str) -> String {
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

fn load(text: &str) -> RuleSet {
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
        [Mode::Protect, Mode::Audit, Mode::Protect, Mode::Off, Mode::Off]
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
fn stateful_forms_fail_even_when_off_and_reserved_fields_stay_errors() {
    for form in [
        "sequence:\n  window: 1s\n  by: []\n  steps:\n    - event: process.fork\n    - event: process.exec",
        "threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: 2",
    ] {
        let set = load(&rule("T", form));
        assert_eq!(
            CompilationPlan::new(&set, Mode::Off, &[]).unwrap_err(),
            CompileError::UnsupportedForm(set.rules()[0].id().clone())
        );
    }
    let text = rule("T", "event: net.connect\nmatch:\n  net.remote.ioc: {exists: false}");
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
    let condition = plan.rules()[0].single.condition().unwrap();
    let Entry::Field(test) = &condition.entries()[0] else {
        panic!()
    };
    let [Op::Text(eq), Op::Text(prefix), Op::Glob(globs), Op::Text(suffix)] = test.ops() else {
        panic!()
    };
    let join = |(a, b): (&[u8], &[u8])| [a, b].concat();
    assert_eq!(
        plan.literals(eq).map(join).collect::<Vec<_>>(),
        [raw.to_vec(), b"/b".to_vec(), b"/etc".to_vec()]
    );
    assert_eq!(plan.literals(prefix).map(join).next().unwrap(), b"/a*\xff/x");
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
    let set = load(&rule("T", "event: process.exec\nmatch:\n  process.exe: '~/x'"));
    for home in [b"".as_slice(), b"/", b"a", b"/a/", b"//a", b"/.", b"/a/..", b"/\0"] {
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
        CompilationPlan::new(&set, Mode::Off, &[&path.as_bytes()[..PATH_MAX_BYTES - 1]]).unwrap_err(),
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

fn paths() -> Vec<String> {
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
        &format!("event: [process.exec, process.fork]\nmatch:\n  process.exe: {{glob: [{patterns}]}}"),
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
