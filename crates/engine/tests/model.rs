//! The parsed model carries what the rule says (RULES.md 3, 5, 7, 9): the
//! metadata, the operators and their operands, sequence references and the
//! response, with their values as written. The evaluator (P3.1.3) reads
//! these; a wrong value here is a wrong detection there.
#![cfg(test)]

mod common;

use std::time::Duration;

use antimalware_common::{ActionKind, EventKind, Severity};
use antimalware_engine::rules::{
    Code, Compare, Document, Entry, Field, Form, Op, RuleClass, Source, Status, Target, TextMatch,
    Values, parse_file,
};
use common::{HEAD, codes, exec_rule, local, pack, pack_path, rule};

fn only(text: &str) -> Vec<Code> {
    codes(&local(text)).into_iter().map(|(c, ..)| c).collect()
}

/// The field tests of a single-event rule's condition, in order.
fn tests(rule: &antimalware_engine::rules::Rule) -> Vec<(Field, Vec<Op>)> {
    let Form::Single(single) = rule.form() else {
        panic!("not single")
    };
    single
        .condition()
        .unwrap()
        .entries()
        .iter()
        .map(|entry| match entry {
            Entry::Field(test) => (test.field(), test.ops().to_vec()),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn field(name: &str) -> Field {
    Field::from_name(name).unwrap()
}

#[test]
fn metadata_is_kept_as_written() {
    let local_rule = rule(&exec_rule("class: standard\nstatus: stable\n"));
    assert_eq!(local_rule.title(), "T");
    assert_eq!(local_rule.description(), "D");
    let fps: Vec<&str> = local_rule
        .false_positives()
        .iter()
        .map(AsRef::as_ref)
        .collect();
    assert_eq!(fps, ["none known"]);
    assert_eq!(local_rule.path(), "t.rules.yaml");
    assert_eq!(local_rule.source(), Source::Local);
    assert!(!local_rule.id().is_pack());
    assert_eq!(local_rule.class(), RuleClass::Standard);
    assert_eq!(local_rule.status(), Status::Stable);
    let disabled = rule(&exec_rule("class: sensitive\nstatus: disabled\n"));
    assert_eq!(disabled.class(), RuleClass::Sensitive);
    assert_eq!(disabled.status(), Status::Disabled);

    let text = HEAD.replace("LOCAL-T", "LNX-EXEC-0001") + "event: process.exec\n";
    let parsed = pack("LNX-EXEC-0001", &text);
    let [Document::Rule(pack_rule)] = parsed.documents() else {
        panic!("{:#?}", parsed.diagnostics())
    };
    assert!(pack_rule.id().is_pack());
    assert_eq!(pack_rule.path(), pack_path("LNX-EXEC-0001"));
    assert_eq!(pack_rule.path(), "execution/LNX-EXEC-0001.yaml");
}

#[test]
fn pack_ids_end_in_exactly_four_digits() {
    for id in ["LNX-EXEC-12a4", "LNX-EXEC-12345", "LNX-EXEC-123"] {
        let text = HEAD.replace("LOCAL-T", id) + "event: process.exec\n";
        let parsed = parse_file(
            Source::PackagedPack,
            &format!("execution/{id}.yaml"),
            text.as_bytes(),
        );
        assert_eq!(codes(&parsed), [(Code::R013, 2, 5)], "{id}");
        let over = format!("format: 1\noverride: {id}\nmode: off\n");
        assert_eq!(only(&over), [Code::R013], "{id}");
    }
}

#[test]
fn operators_carry_their_operands() {
    let parsed = rule(&exec_rule(concat!(
        "match:\n",
        "  process.name: {eq: a, nocase: true}\n",
        "  process.cwd: /x\n",
        "  process.exe: {glob: [/usr/**, /opt/*]}\n",
        "  process.args: {glob: '*x*', nocase: true}\n",
        "  process.cmdline: {regex: 'x+$'}\n",
        "  process.pid: {lt: 1, le: 2, gt: 3, ge: 4}\n",
    )));
    let tests = tests(&parsed);
    let names: Vec<&str> = tests.iter().map(|(f, _)| f.name()).collect();
    assert_eq!(
        names,
        [
            "process.name",
            "process.cwd",
            "process.exe",
            "process.args",
            "process.cmdline",
            "process.pid"
        ]
    );
    let Op::Text(eq) = &tests[0].1[0] else {
        panic!("{:?}", tests[0])
    };
    assert_eq!((eq.kind(), eq.nocase()), (TextMatch::Eq, true));
    let Op::Text(plain) = &tests[1].1[0] else {
        panic!("{:?}", tests[1])
    };
    assert_eq!((plain.kind(), plain.nocase()), (TextMatch::Eq, false));
    let Op::Glob(globs) = &tests[2].1[0] else {
        panic!("{:?}", tests[2])
    };
    assert!(!globs.nocase());
    let shown: Vec<(&str, bool)> = globs
        .globs()
        .iter()
        .map(|g| (g.source(), g.ends_with_any_below()))
        .collect();
    assert_eq!(shown, [("/usr/**", true), ("/opt/*", false)]);
    let Op::Glob(nocase) = &tests[3].1[0] else {
        panic!("{:?}", tests[3])
    };
    assert!(nocase.nocase());
    let Op::Regex(regexes) = &tests[4].1[0] else {
        panic!("{:?}", tests[4])
    };
    assert_eq!(regexes[0].source(), "x+$");
    assert!(regexes[0].is_end_anchored());
    assert!(regexes[0].compiled_bytes() > 100, "{regexes:?}");
    assert_eq!(parsed.regex_bytes(), regexes[0].compiled_bytes());
    let compares: Vec<(Compare, Vec<u64>)> = tests[5]
        .1
        .iter()
        .map(|op| match op {
            Op::Compare(cmp, values) => (*cmp, values.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        compares,
        [
            (Compare::Lt, vec![1]),
            (Compare::Le, vec![2]),
            (Compare::Gt, vec![3]),
            (Compare::Ge, vec![4])
        ]
    );
}

#[test]
fn booleans_and_combinators_keep_their_meaning() {
    let promisc = rule(&format!(
        "{HEAD}event: net.promisc\nmatch:\n  net.promisc.enabled: false\n"
    ));
    assert_eq!(tests(&promisc)[0].1, [Op::Eq(Values::Bool(vec![false]))]);
    let either = rule(&format!(
        "{HEAD}event: net.promisc\nmatch:\n  net.promisc.enabled: [true, false]\n"
    ));
    assert_eq!(
        tests(&either)[0].1,
        [Op::Eq(Values::Bool(vec![true, false]))]
    );

    let combined = rule(&exec_rule(
        "match:\n  all: [{process.pid: 1}]\n  any: [{process.pid: 2}]\n  none: [{process.pid: 3}]\n",
    ));
    let Form::Single(single) = combined.form() else {
        panic!()
    };
    let kinds: Vec<&str> = single
        .condition()
        .unwrap()
        .entries()
        .iter()
        .map(|entry| match entry {
            Entry::All(_) => "all",
            Entry::Any(_) => "any",
            Entry::None(_) => "none",
            Entry::Field(_) => "field",
        })
        .collect();
    assert_eq!(kinds, ["all", "any", "none"]);
}

fn seq(by: &str, steps: &str) -> String {
    format!("{HEAD}sequence:\n  window: 1m\n  by: {by}\n  steps:\n{steps}")
}

#[test]
fn sequences_keep_by_fields_kinds_and_step_references() {
    let parsed = rule(&seq(
        "[process.key]",
        concat!(
            "    - event: process.exec\n",
            "    - as: b\n",
            "      event: process.exec\n",
            "    - event: net.connect\n",
            "      match:\n",
            "        process.pid: {ref: b.process.parent.pid}\n",
        ),
    ));
    let Form::Sequence(sequence) = parsed.form() else {
        panic!()
    };
    assert_eq!(sequence.by(), [field("process.key")]);
    assert_eq!(sequence.window(), Duration::from_secs(60));
    let kinds = parsed.form().kinds();
    assert!(kinds.contains(EventKind::ProcessExec));
    assert!(kinds.contains(EventKind::NetConnect));
    assert_eq!(kinds.len(), 2);
    let Some(condition) = sequence.steps()[2].condition() else {
        panic!()
    };
    let Entry::Field(test) = &condition.entries()[0] else {
        panic!()
    };
    let [Op::Ref(step_ref)] = test.ops() else {
        panic!("{:?}", test.ops())
    };
    assert_eq!(step_ref.step(), 1);
    assert_eq!(step_ref.alias().as_str(), "b");
    assert_eq!(step_ref.field(), field("process.parent.pid"));

    // `by` must be on the kinds of every step, also when kinds repeat.
    let repeated =
        "    - event: process.exec\n    - event: process.exec\n    - event: net.connect\n";
    assert_eq!(only(&seq("[net.remote.ip]", repeated)), [Code::R030]);
    // `int` and `uid` are different classes for `ref`.
    let steps = "    - as: a\n      event: process.exec\n    - event: process.exec\n      match:\n        process.pid: {ref: a.process.uid}\n";
    assert_eq!(only(&seq("[]", steps)), [Code::R029]);
}

/// The actions of a rule on `kind` with this response list.
fn actions(kind: &str, response: &str) -> Vec<antimalware_engine::rules::Action> {
    rule(&format!("{HEAD}event: {kind}\nresponse: {response}\n"))
        .response()
        .to_vec()
}

#[test]
fn actions_keep_their_target_tree_and_expiry() {
    let exec = actions(
        "process.exec",
        "[{action: kill, target: process, tree: true}, {action: suspend}, {action: quarantine, target: exe}, {action: block_ip, target: process.login_ip}]",
    );
    let shown: Vec<(ActionKind, Target, bool, Option<Duration>)> = exec
        .iter()
        .map(|a| (a.kind(), a.target(), a.tree(), a.expiry()))
        .collect();
    let hour = Some(Duration::from_secs(3600));
    assert_eq!(
        shown,
        [
            (ActionKind::Kill, Target::Process, true, None),
            (ActionKind::Suspend, Target::Process, false, None),
            (ActionKind::Quarantine, Target::Exe, false, None),
            (ActionKind::BlockIp, Target::LoginIp, false, hour),
        ]
    );
    let net = actions(
        "net.connect",
        "[{action: block_ip, target: net.remote.ip, expiry: 2h}, {action: block_exec, target: exe}]",
    );
    let shown: Vec<(Target, Option<Duration>)> =
        net.iter().map(|a| (a.target(), a.expiry())).collect();
    assert_eq!(
        shown,
        [
            (Target::RemoteIp, Some(Duration::from_secs(7200))),
            (Target::Exe, None)
        ]
    );
    let auth = actions("auth.login", "[{action: block_ip, target: auth.source}]");
    assert_eq!(auth[0].target(), Target::AuthSource);

    let isolate = local(&exec_rule("response: [{action: isolate}]\n"));
    assert_eq!(codes(&isolate), [(Code::R033, 9, 21)]);
    assert!(
        isolate.diagnostics()[0].message().contains("reserved"),
        "{}",
        isolate.diagnostics()[0].message()
    );
    let unknown = local(&exec_rule("response: [{action: explode}]\n"));
    assert_eq!(codes(&unknown), [(Code::R033, 9, 21)]);
    assert!(
        unknown.diagnostics()[0]
            .message()
            .starts_with("unknown action \"explode\""),
        "{}",
        unknown.diagnostics()[0].message()
    );
}

#[test]
fn overrides_keep_their_values() {
    let text = "format: 1\noverride: LNX-EXEC-0001\nseverity: high\nresponse: [{action: suspend, step: first}]\n";
    let parsed = local(text);
    let [Document::Override(item)] = parsed.documents() else {
        panic!("{:#?}", parsed.diagnostics())
    };
    assert_eq!(item.rule_id().as_str(), "LNX-EXEC-0001");
    assert_eq!(item.severity(), Some(Severity::High));
    assert_eq!(item.path(), "t.rules.yaml");
    let response = item.response().unwrap();
    assert_eq!(response[0].step().map(|a| a.as_str()), Some("first"));

    // A step alias in an override: 1 to 32 bytes, checked against the rule
    // when the set loads.
    let step = |alias: &str| text.replace("step: first", &format!("step: '{alias}'"));
    assert!(only(&step(&"s".repeat(32))).is_empty());
    assert_eq!(only(&step(&"s".repeat(33))), [Code::R033]);
    assert_eq!(only(&step("")), [Code::R033]);
}

#[test]
fn prose_rejects_control_characters_but_lf_and_tab() {
    let description = |value: &str| exec_rule("").replace("description: D", value);
    assert!(only(&description("description: \"a\\tb\\nc\"")).is_empty());
    assert_eq!(
        only(&description("description: \"a\\nb\\u001b[31m\"")),
        [Code::R012]
    );
    assert_eq!(
        only(&description("description: \"a\\u0007\"")),
        [Code::R012]
    );
}

#[test]
fn references_need_more_than_the_scheme() {
    assert_eq!(only(&exec_rule("references: ['https://']\n")), [Code::R012]);
    assert!(only(&exec_rule("references: ['https://x']\n")).is_empty());
}

#[test]
fn messages_name_what_is_allowed() {
    let parsed = local(&exec_rule("category: evil\n"));
    let message = parsed.diagnostics()[0].message();
    assert!(
        message.contains("is not one of: ") && message.contains("malware"),
        "{message}"
    );
    let parsed = local(&exec_rule("").replace("description: D", "description: [D]"));
    let message = parsed.diagnostics()[0].message();
    assert!(message.ends_with("must be text, not a list"), "{message}");
    let parsed = local(&exec_rule("match: [x]\n"));
    let message = parsed.diagnostics()[0].message();
    assert!(message.ends_with("must be a map, not a list"), "{message}");
    for (pattern, kind) in [
        ("'(?=x)'", "look-around"),
        ("'\\p{NotAProperty}'", "Unicode property not found"),
    ] {
        let parsed = local(&exec_rule(&format!(
            "match:\n  process.cmdline: {{regex: {pattern}}}\n"
        )));
        assert_eq!(codes(&parsed)[0].0, Code::R025, "{pattern}");
        let message = parsed.diagnostics()[0].message();
        assert!(message.contains(kind), "{pattern}: {message}");
    }
}
