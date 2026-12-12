//! One input per validation code of RULES.md 11.2, each producing exactly
//! that finding at the expected line and column.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;

use antimalware_engine::rules::{Code, RuleFile, Source, load_rule_set};
use common::{HEAD, codes, exec_rule, findings, local, pack};

const SEQ_HEAD: &str = "sequence:\n  window: 1s\n  by: []\n  steps:\n";

/// Single-file cases: (code, input, line, column).
fn file_cases() -> Vec<(Code, String, u32, u32)> {
    let long = "x".repeat(8193);
    let many: Vec<String> = (0..257).map(|i| format!("n{i}")).collect();
    vec![
        (Code::R001, "format: 1\nid: x\u{7}\n".to_owned(), 2, 6),
        (Code::R002, exec_rule("match: {a: 1\n"), 10, 1),
        (
            Code::R003,
            exec_rule("match:\n  process.name: &a bash\n"),
            10,
            17,
        ),
        (
            Code::R004,
            exec_rule("match:\n  process.name: a\n  process.name: b\n"),
            11,
            3,
        ),
        (
            Code::R005,
            exec_rule(&format!("match:\n  process.name: {long}\n")),
            10,
            17,
        ),
        (Code::R006, "format: 1\ntitle: x\n".to_owned(), 1, 1),
        (Code::R007, exec_rule("").replace("format: 1\n", ""), 1, 1),
        (
            Code::R008,
            exec_rule("").replace("format: 1", "format: 2"),
            1,
            9,
        ),
        (Code::R009, exec_rule("colour: red\n"), 9, 1),
        (Code::R010, exec_rule("").replace("title: T\n", ""), 1, 1),
        (Code::R011, exec_rule("match: [a]\n"), 9, 8),
        (
            Code::R012,
            exec_rule("").replace("severity: low", "severity: urgent"),
            6,
            11,
        ),
        (
            Code::R013,
            exec_rule("").replace("LOCAL-T", "LOCAL-t"),
            2,
            5,
        ),
        (Code::R015, exec_rule("attack: [T10]\n"), 9, 10),
        (Code::R016, exec_rule("threshold: {}\n"), 9, 1),
        (Code::R017, format!("{HEAD}event: process.spawn\n"), 8, 8),
        (
            Code::R018,
            exec_rule("match:\n  process.colour: x\n"),
            10,
            3,
        ),
        (
            Code::R019,
            exec_rule("match:\n  file.timestomp: true\n"),
            10,
            3,
        ),
        (Code::R020, exec_rule("match:\n  file.path: /x\n"), 10, 3),
        (
            Code::R021,
            exec_rule("match:\n  process.pid: {prefix: '1'}\n"),
            10,
            17,
        ),
        (
            Code::R022,
            exec_rule("match:\n  process.pid: 0x1ffffffff\n"),
            10,
            16,
        ),
        (
            Code::R023,
            exec_rule("match:\n  process.exe: {glob: 'usr/*'}\n"),
            10,
            23,
        ),
        (
            Code::R024,
            exec_rule("match:\n  process.exe: {prefix: '~root/x'}\n"),
            10,
            25,
        ),
        (
            Code::R025,
            exec_rule("match:\n  process.name: {regex: '(?=a)'}\n"),
            10,
            25,
        ),
        (Code::R026, exec_rule("match: {}\n"), 9, 8),
        (
            Code::R027,
            exec_rule(&format!("match:\n  process.name: [{}]\n", many.join(", "))),
            10,
            17,
        ),
        (
            Code::R028,
            format!("{HEAD}{SEQ_HEAD}    - event: process.exec\n"),
            12,
            5,
        ),
        (
            Code::R029,
            format!(
                "{HEAD}{SEQ_HEAD}    - event: process.exec\n    - event: process.exec\n      match:\n        process.key: {{ref: x.process.key}}\n"
            ),
            15,
            28,
        ),
        (
            Code::R030,
            format!(
                "{HEAD}sequence:\n  window: 1s\n  by: [process.exe]\n  steps:\n    - event: process.exec\n    - event: process.exec\n"
            ),
            10,
            8,
        ),
        (
            Code::R031,
            format!(
                "{HEAD}sequence:\n  window: 2h\n  by: []\n  steps:\n    - event: process.exec\n    - event: process.exec\n"
            ),
            9,
            11,
        ),
        (
            Code::R032,
            format!("{HEAD}threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: 1\n"),
            12,
            10,
        ),
        (
            Code::R033,
            exec_rule("response:\n  - action: isolate\n"),
            10,
            13,
        ),
        (Code::R035, exec_rule("mode: protect\n"), 9, 1),
        (
            Code::R036,
            "format: 1\noverride: LNX-EXEC-0001\ncomment: x\n".to_owned(),
            1,
            1,
        ),
        (
            Code::W002,
            format!("{HEAD}event: [process.exec, file.create]\nmatch:\n  file.path: /x\n"),
            10,
            3,
        ),
    ]
}

#[test]
fn each_file_code_is_reported_alone_at_its_position() {
    for (code, text, line, column) in file_cases() {
        let parsed = local(&text);
        assert_eq!(
            codes(&parsed),
            [(code, line, column)],
            "{code}: {:#?}",
            parsed.diagnostics()
        );
        let message = parsed.diagnostics()[0].message();
        assert!(
            !message.is_empty() && message.len() < 400,
            "{code}: {message}"
        );
    }
}

#[test]
fn kill_in_a_pack_rule() {
    let text = HEAD.replace("LOCAL-T", "LNX-EXEC-9999")
        + "event: process.exec\nresponse:\n  - action: kill\n";
    let parsed = pack("LNX-EXEC-9999", &text);
    assert_eq!(
        codes(&parsed),
        [(Code::R034, 10, 13)],
        "{:#?}",
        parsed.diagnostics()
    );
    // The same action is allowed in a local rule.
    assert!(!local(&exec_rule("response:\n  - action: kill\n")).has_errors());
}

fn file<'a>(source: Source, path: &'a str, text: &'a str) -> RuleFile<'a> {
    RuleFile {
        source,
        path,
        bytes: text.as_bytes(),
    }
}

#[test]
fn set_codes() {
    let rule = exec_rule("");
    // R014: the same id in two local files; the later file is skipped.
    let set = load_rule_set(&[
        file(Source::Local, "b.rules.yaml", &rule),
        file(Source::Local, "a.rules.yaml", &rule),
    ]);
    assert_eq!(findings(set.diagnostics()), [(Code::R014, 1, 1)]);
    assert_eq!(set.diagnostics()[0].path(), "b.rules.yaml");
    assert_eq!(set.skipped_files(), [Box::from("b.rules.yaml")]);
    assert_eq!(set.rules().len(), 1);

    // R036: a second override for one id.
    let over = "format: 1\noverride: LOCAL-T\nmode: off\n";
    let set = load_rule_set(&[
        file(Source::Local, "a.rules.yaml", &rule),
        file(Source::Local, "b.rules.yaml", over),
        file(Source::Local, "c.rules.yaml", over),
    ]);
    assert_eq!(findings(set.diagnostics()), [(Code::R036, 1, 1)]);
    assert_eq!(set.diagnostics()[0].path(), "c.rules.yaml");
    assert_eq!(set.overrides().len(), 1);

    // W001: a file in a directory inside rules.d.
    let set = load_rule_set(&[file(Source::Local, "sub/a.rules.yaml", &rule)]);
    assert_eq!(findings(set.diagnostics()), [(Code::W001, 0, 0)]);
    assert!(set.rules().is_empty());

    // W003: an override naming an unknown id.
    let set = load_rule_set(&[file(
        Source::Local,
        "a.rules.yaml",
        "format: 1\noverride: LNX-EXEC-0001\nmode: off\n",
    )]);
    assert_eq!(findings(set.diagnostics()), [(Code::W003, 1, 1)]);
    assert_eq!(set.overrides().len(), 1);

    // W004: an override naming a deprecated rule.
    let deprecated = exec_rule("status: deprecated\n");
    let set = load_rule_set(&[
        file(Source::Local, "a.rules.yaml", &deprecated),
        file(
            Source::Local,
            "b.rules.yaml",
            "format: 1\noverride: LOCAL-T\nmode: audit\n",
        ),
    ]);
    assert_eq!(findings(set.diagnostics()), [(Code::W004, 1, 1)]);
}

#[test]
fn global_limit_code() {
    // R037: more local rules plus overrides than the limit.
    // 16 files of 256 documents are exactly at the limit.
    let names: Vec<String> = (0..17).map(|i| format!("f{i:02}.rules.yaml")).collect();
    let texts: Vec<String> = (0..17)
        .map(|f| {
            (0..256)
                .map(|i| format!("---\nformat: 1\noverride: LOCAL-F{f}-{i}\nmode: off\n"))
                .collect()
        })
        .collect();
    let files: Vec<RuleFile<'_>> = names
        .iter()
        .zip(&texts)
        .map(|(n, t)| file(Source::Local, n, t))
        .collect();
    let set = load_rule_set(&files[..16]);
    assert!(set.diagnostics().iter().all(|d| d.code() == Code::W003));
    assert_eq!(set.overrides().len(), 4096);
    let set = load_rule_set(&files);
    let errors: Vec<_> = set
        .diagnostics()
        .iter()
        .filter(|d| d.code() != Code::W003)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert_eq!(
        (errors[0].code(), errors[0].path()),
        (Code::R037, "f16.rules.yaml")
    );
    assert!(errors[0].message().contains("Local rules plus overrides"));
    assert_eq!(set.skipped_files(), [Box::from("f16.rules.yaml")]);
}

#[test]
fn every_code_has_a_test_input() {
    let mut covered: BTreeSet<Code> = file_cases().into_iter().map(|(code, ..)| code).collect();
    covered.extend([
        Code::R014,
        Code::R034,
        Code::R036,
        Code::R037,
        Code::W001,
        Code::W003,
        Code::W004,
    ]);
    let all: BTreeSet<Code> = Code::ALL.iter().copied().collect();
    assert_eq!(covered, all);
}
