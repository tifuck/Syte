//! Rule keys and forms (RULES.md 3, 7): metadata checks, sequences,
//! references between steps, thresholds.
#![cfg(test)]

mod common;

use antimalware_engine::rules::{Code, Form, Status};
use common::{HEAD, codes, exec_rule, local, rule};

fn only(text: &str) -> Vec<Code> {
    codes(&local(text)).into_iter().map(|(c, ..)| c).collect()
}

fn seq(steps: &str) -> String {
    format!("{HEAD}sequence:\n  window: 1m\n  by: []\n  steps:\n{steps}")
}

#[test]
fn metadata() {
    let full = exec_rule(
        "references: [https://example.com/a]\nattack: [T1059, T1059.004]\ncategory: anomaly\nclass: sensitive\nstatus: experimental\n",
    );
    let parsed = rule(&full);
    assert_eq!(parsed.status(), Status::Experimental);
    assert_eq!(parsed.attack().len(), 2);
    assert_eq!(parsed.references().len(), 1);
    for (text, expected) in [
        (exec_rule("attack: [T1059, T1059]\n"), Code::R015),
        (exec_rule("attack: [t1059]\n"), Code::R015),
        (exec_rule("references: [http://example.com]\n"), Code::R012),
        (
            exec_rule("references: ['https://example.com/a b']\n"),
            Code::R012,
        ),
        (exec_rule("category: evil\n"), Code::R012),
        (exec_rule("status: retired\n"), Code::R012),
        (exec_rule("class: secret\n"), Code::R012),
        (exec_rule("").replace("[none known]", "[]"), Code::R012),
        (
            exec_rule("").replace("[none known]", "none known"),
            Code::R011,
        ),
        (
            exec_rule("").replace("title: T", "title: \"a\\nb\""),
            Code::R012,
        ),
        (
            exec_rule("").replace("title: T", "title: \"a\\u001b[31m\""),
            Code::R012,
        ),
        (exec_rule("").replace("title: T", "title: ''"), Code::R012),
        (
            exec_rule("").replace("description: D", "description: [D]"),
            Code::R011,
        ),
        (
            format!("{HEAD}event: [process.exec, process.exec]\n"),
            Code::R017,
        ),
        (format!("{HEAD}event: alert.raise\n"), Code::R017),
        (format!("{HEAD}event: []\n"), Code::R012),
        (HEAD.to_owned(), Code::R016),
        (
            seq("    - event: process.exec\n    - event: process.exec\n")
                + "match: {process.pid: 1}\n",
            Code::R016,
        ),
    ] {
        assert_eq!(only(&text), [expected], "{text}");
    }
    // A description keeps its line breaks.
    let multiline = rule(&exec_rule("").replace("description: D", "description: |\n  a\n  b"));
    assert_eq!(multiline.description(), "a\nb\n");
}

#[test]
fn sequences() {
    let rule = rule(&seq(
        "    - as: a\n      event: [process.exec, process.fork]\n    - as: b_2\n      event: net.connect\n      match:\n        process.key: {ref: a.process.key}\n        net.remote.port: {ref: a.process.pid}\n",
    ));
    let Form::Sequence(s) = rule.form() else {
        panic!()
    };
    assert_eq!(s.steps().len(), 2);
    assert_eq!(s.step_index(s.steps()[1].alias().unwrap()), Some(1));
    for (steps, expected) in [
        (
            "    - as: A\n      event: process.exec\n    - event: process.exec\n",
            Code::R028,
        ),
        (
            "    - as: file\n      event: process.exec\n    - event: process.exec\n",
            Code::R028,
        ),
        (
            "    - as: a\n      event: process.exec\n    - as: a\n      event: process.exec\n",
            Code::R028,
        ),
        (
            "    - as: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n      event: process.exec\n    - event: process.exec\n",
            Code::R028,
        ),
        // A reference to a later step, to itself, to a field the step lacks,
        // across classes, and of a class `ref` does not allow.
        (
            "    - event: process.exec\n      match:\n        process.key: {ref: b.process.key}\n    - as: b\n      event: process.exec\n",
            Code::R029,
        ),
        (
            "    - event: process.exec\n    - as: b\n      event: process.exec\n      match:\n        process.key: {ref: b.process.key}\n",
            Code::R029,
        ),
        (
            "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.exe_id: {ref: a.file.id}\n",
            Code::R029,
        ),
        (
            "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.uid: {ref: a.process.gid}\n",
            Code::R029,
        ),
        (
            "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.pid: {ref: a.process.name}\n",
            Code::R029,
        ),
        (
            "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.pid: {ref: a}\n",
            Code::R029,
        ),
        (
            "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.pid: {ref: a.process.colour}\n",
            Code::R018,
        ),
        (
            "    - event: process.exec\n    - colour: x\n      event: process.exec\n",
            Code::R009,
        ),
        (
            "    - event: process.exec\n    - match: {process.pid: 1}\n",
            Code::R010,
        ),
        (
            "    - event: process.exec\n    - process.exec\n",
            Code::R011,
        ),
    ] {
        assert_eq!(only(&seq(steps)), [expected], "{steps}");
    }
    let two = "    - event: process.exec\n    - event: net.connect\n";
    for (by, expected) in [
        ("[net.remote.ip]", Code::R030),
        ("[process.cmdline]", Code::R030),
        ("[process.args]", Code::R030),
        ("[process.colour]", Code::R018),
        ("[process.provenance]", Code::R019),
        ("process.key", Code::R011),
    ] {
        let text = seq(two).replace("by: []", &format!("by: {by}"));
        assert_eq!(only(&text), [expected], "{by}");
    }
    assert!(
        only(&seq(two).replace(
            "by: []",
            "by: [process.key, process.uid, process.name, event.kind]"
        ))
        .is_empty()
    );
    for (window, expected) in [
        ("60", Code::R031),
        ("1.5s", Code::R031),
        ("[1s]", Code::R011),
    ] {
        assert_eq!(
            only(&seq(two).replace("window: 1m", &format!("window: {window}"))),
            [expected],
            "{window}"
        );
    }
    assert_eq!(only(&seq(two).replace("  window: 1m\n", "")), [Code::R010]);
}

#[test]
fn key_paths_point_into_steps() {
    let parsed = local(&seq(
        "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.exe_id: {ref: a.file.id}\n",
    ));
    let [finding] = parsed.diagnostics() else {
        panic!("{:#?}", parsed.diagnostics())
    };
    assert_eq!(
        finding.key_path(),
        "sequence.steps[1].match.process.exe_id.ref"
    );
    assert_eq!(finding.rule_id(), Some("LOCAL-T"));
    let shown = finding.to_string();
    assert!(
        shown.starts_with("t.rules.yaml:16:31: error R029: "),
        "{shown}"
    );
}

#[test]
fn thresholds() {
    let base = format!(
        "{HEAD}threshold:\n  event: [net.connect, net.accept]\n  by: [process.key]\n  window: 10s\n  count: 0x10\n"
    );
    let rule = rule(&base);
    let Form::Threshold(t) = rule.form() else {
        panic!()
    };
    assert_eq!(t.count(), 16);
    for (extra, expected) in [
        ("  distinct: net.remote.ip\n", None),
        ("  distinct: net.remote.port\n", None),
        ("  distinct: process.exe\n", Some(Code::R032)),
        ("  distinct: file.path\n", Some(Code::R032)),
        ("  distinct: process.colour\n", Some(Code::R018)),
        ("  match: {net.direction: outbound}\n", None),
        ("  match: {file.path: /x}\n", Some(Code::R020)),
    ] {
        let found = only(&format!("{base}{extra}"));
        assert_eq!(found, expected.into_iter().collect::<Vec<_>>(), "{extra}");
    }
    for (count, expected) in [
        ("'5'", Code::R032),
        ("[5]", Code::R011),
        ("-1", Code::R032),
        ("65538", Code::R032),
    ] {
        assert_eq!(
            only(&base.replace("count: 0x10", &format!("count: {count}"))),
            [expected],
            "{count}"
        );
    }
    assert_eq!(
        only(&base.replace("  by: [process.key]\n", "")),
        [Code::R010]
    );
}
