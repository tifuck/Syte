//! Every YAML example of RULES.md and DETECTION.md parses to the expected
//! rule or override.
#![cfg(test)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{pack_path, read_doc, yaml_blocks};
use syte_common::{
    ActionKind, Argv, BootId, Category, Confidence, Event, EventId, EventKind, EventPayload, Exec,
    HostId, Mode, MonoTime, ProcessKey, ProcessRef, ProcessSnapshot, Severity, Stdio, StdioKind,
    WallTime,
};
use syte_engine::alert::{AlertOutcome, Alerter, Matched, build_rule_alert};
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::{
    CompiledRules, Document, Entry, EvaluationScratch, Field, Form, Op, RuleClass, RuleFile,
    Source, Target, load_rule_set, parse_file,
};

/// Parses an example as the source its id implies and returns its
/// document.
fn parse_example(text: &str) -> Document {
    let id = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("id: ")
                .or_else(|| l.strip_prefix("override: "))
        })
        .unwrap_or_default()
        .trim()
        .to_owned();
    let parsed = if text.contains("\noverride:") || text.starts_with("override:") {
        parse_file(Source::Local, "local.rules.yaml", text.as_bytes())
    } else if id.starts_with("LNX-") {
        parse_file(Source::PackagedPack, &pack_path(&id), text.as_bytes())
    } else {
        parse_file(Source::Local, "local.rules.yaml", text.as_bytes())
    };
    assert!(!parsed.has_errors(), "{id}: {:#?}", parsed.diagnostics());
    assert!(
        parsed.diagnostics().is_empty(),
        "{id}: {:#?}",
        parsed.diagnostics()
    );
    match parsed.documents() {
        [document] => document.clone(),
        other => panic!("{id}: expected one document, got {}", other.len()),
    }
}

fn kinds(names: &[&str]) -> Vec<EventKind> {
    let mut kinds: Vec<EventKind> = names.iter().map(|n| n.parse().unwrap()).collect();
    kinds.sort_by_key(|k| EventKind::ALL.iter().position(|a| a == k));
    kinds
}

fn top_fields(form: &Form) -> Vec<&'static str> {
    let condition = match form {
        Form::Single(single) => single.condition(),
        Form::Threshold(threshold) => threshold.condition(),
        Form::Sequence(_) => None,
    };
    condition
        .map(|c| {
            c.entries()
                .iter()
                .map(|e| match e {
                    Entry::Field(test) => test.field().name(),
                    Entry::All(_) => "all",
                    Entry::Any(_) => "any",
                    Entry::None(_) => "none",
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn every_rules_md_example_parses() {
    let blocks = yaml_blocks(&read_doc("RULES.md"));
    assert_eq!(blocks.len(), 11, "RULES.md yaml examples");
    let mut seen = Vec::new();
    for (line, text) in &blocks {
        let document = parse_example(text);
        let rule = match document {
            Document::Override(o) if o.comment() == Some("disabled with ctl") => {
                // 9.5: the file `ctl rules disable` writes.
                assert_eq!(o.rule_id().as_str(), "LNX-PERSIST-0004", "line {line}");
                assert_eq!(o.mode(), Some(Mode::Off));
                assert!(o.severity().is_none() && o.response().is_none());
                assert!(o.min_confidence().is_none());
                seen.push("ctl override".to_owned());
                continue;
            }
            Document::Override(o) => {
                assert_eq!(o.rule_id().as_str(), "LNX-PERSIST-0004", "line {line}");
                assert_eq!(o.mode(), Some(Mode::Protect));
                assert_eq!(o.min_confidence(), Some(Confidence::Medium));
                assert_eq!(o.comment(), Some("change ticket 42"));
                assert!(o.severity().is_none() && o.response().is_none());
                seen.push("override".to_owned());
                continue;
            }
            Document::Rule(rule) => rule,
        };
        let id = rule.id().as_str().to_owned();
        let form = rule.form();
        match id.as_str() {
            "LNX-PERSIST-0004" => {
                assert_eq!(rule.severity(), Severity::High);
                assert_eq!(rule.confidence(), Confidence::Medium);
                assert_eq!(rule.class(), RuleClass::Sensitive);
                assert_eq!(rule.attack()[0].to_string(), "T1098.004");
                assert_eq!(
                    form.kinds().iter().collect::<Vec<_>>(),
                    kinds(&["file.create", "file.write_close", "file.rename_to"])
                );
                assert_eq!(top_fields(form), ["file.path"]);
                let Form::Single(single) = form else { panic!() };
                let Entry::Field(test) = &single.condition().unwrap().entries()[0] else {
                    panic!()
                };
                let [Op::Glob(glob)] = test.ops() else {
                    panic!("{:?}", test.ops())
                };
                assert!(glob.globs()[0].is_home());
                assert!(rule.response().is_empty());
            }
            "LNX-EXEC-0007" => {
                let Form::Sequence(seq) = form else {
                    panic!("{id}")
                };
                assert_eq!(seq.window(), Duration::from_secs(60));
                assert!(seq.by().is_empty());
                assert_eq!(seq.steps().len(), 2);
                assert_eq!(seq.steps()[0].alias().unwrap().as_str(), "download");
                assert_eq!(
                    seq.steps()[1].kinds().iter().collect::<Vec<_>>(),
                    [EventKind::ProcessExec]
                );
                let Entry::Field(test) = &seq.steps()[1].condition().unwrap().entries()[0] else {
                    panic!()
                };
                assert_eq!(test.field(), Field::ProcessExeId);
                let [Op::Ref(r)] = test.ops() else { panic!() };
                assert_eq!((r.step(), r.field()), (0, Field::FileId));
                assert_eq!(rule.attack().len(), 2);
            }
            "LNX-EXEC-0001" => {
                assert_eq!(
                    form.kinds().iter().collect::<Vec<_>>(),
                    [EventKind::ProcessExec]
                );
                assert_eq!(
                    top_fields(form),
                    ["process.name", "process.stdin", "process.stdout"]
                );
            }
            "LNX-EXEC-0005" => {
                assert_eq!(top_fields(form), ["process.fileless", "none"]);
            }
            "LNX-EXEC-0006" => {
                assert_eq!(top_fields(form), ["process.name", "process.parent.name"]);
            }
            "LNX-DISC-0002" => {
                let Form::Threshold(t) = form else {
                    panic!("{id}")
                };
                assert_eq!((t.count(), t.window()), (50, Duration::from_secs(10)));
                assert_eq!(t.by(), [Field::ProcessKey]);
                assert_eq!(t.distinct(), Some(Field::NetRemotePort));
                assert_eq!(top_fields(form), ["net.direction"]);
            }
            "LNX-CRED-0010" => {
                let Form::Threshold(t) = form else {
                    panic!("{id}")
                };
                assert_eq!((t.count(), t.window()), (10, Duration::from_secs(60)));
                assert_eq!(t.by(), [Field::AuthSource]);
                assert_eq!(top_fields(form), ["auth.service", "auth.outcome"]);
                let [action] = rule.response() else { panic!() };
                assert_eq!(action.kind(), ActionKind::BlockIp);
                assert_eq!(action.target(), Target::AuthSource);
                assert_eq!(action.expiry(), Some(Duration::from_secs(3600)));
            }
            "LNX-PERSIST-0020" => {
                assert_eq!(
                    form.kinds().iter().collect::<Vec<_>>(),
                    [EventKind::KernelModuleLoad]
                );
                assert!(top_fields(form).is_empty());
                assert_eq!(rule.confidence(), Confidence::Low);
            }
            "LNX-CRED-0011" => {
                assert_eq!(top_fields(form), ["net.raw.family", "none"]);
            }
            other => panic!("unexpected example {other} at line {line}"),
        }
        assert_eq!(rule.category(), Category::Behavior, "{id}");
        seen.push(id);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 11);
}

#[test]
fn linux_exec_examples_raise_with_one_shared_chain_and_the_stamped_event() {
    let blocks = yaml_blocks(&read_doc("RULES.md"));
    let example = |id: &str| {
        let line = format!("id: {id}");
        blocks
            .iter()
            .find(|(_, text)| text.lines().any(|l| l == line))
            .unwrap()
            .1
            .as_bytes()
    };
    let set = load_rule_set(&[
        RuleFile {
            source: Source::PackagedPack,
            path: "execution/LNX-EXEC-0001.yaml",
            bytes: example("LNX-EXEC-0001"),
        },
        RuleFile {
            source: Source::PackagedPack,
            path: "execution/LNX-EXEC-0006.yaml",
            bytes: example("LNX-EXEC-0006"),
        },
        RuleFile {
            source: Source::Local,
            path: "web.rules.yaml",
            bytes: b"format: 1\noverride: LNX-EXEC-0006\nmode: audit\nseverity: critical\n",
        },
    ]);
    assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
    let rules = CompiledRules::new(Arc::new(set), Mode::Protect, &[]).unwrap();
    let mut scratch = EvaluationScratch::default();
    let mut tree = ProcessTree::new(8, 128 * 1024);
    let key = |pid| ProcessKey::new(pid, 1);
    let image = |argv, stdio| Exec {
        argv,
        requested_path: None,
        cwd: None,
        env: None,
        stdio,
        fileless: None,
        caps: None,
    };
    for (pid, name) in [(1, "init"), (2, "nginx")] {
        assert!(tree.seed(
            MonoTime::from_nanos(2),
            key(pid),
            ProcessSnapshot {
                name: Some(name.into()),
                parent: (pid > 1).then(|| key(pid - 1)),
                ..ProcessSnapshot::default()
            },
            image(Argv::from_args([name]), None),
        ));
    }
    let shell = |parent, socket| Event {
        event_id: EventId::new(77),
        boot_id: BootId::from_bytes([42; 16]),
        host_id: HostId::from_bytes([5; 16]),
        ts_mono_ns: MonoTime::from_nanos(30),
        ts_wall: WallTime::from_unix_nanos(900),
        proc: Some(ProcessRef::with_snapshot(
            key(3),
            Arc::new(ProcessSnapshot {
                name: Some("sh".into()),
                parent: Some(key(parent)),
                session_id: Some(2),
                ..ProcessSnapshot::default()
            }),
        )),
        payload: EventPayload::ProcessExec(image(
            Argv::from_partial_args(["sh"]),
            Some(Stdio {
                stdin: socket,
                stdout: socket,
                stderr: StdioKind::Closed,
            }),
        )),
    };
    let local = shell(1, StdioKind::UnixSocket);
    tree.observe(&local);
    assert_eq!(
        rules
            .rule_matches(&local, &tree, &mut scratch)
            .unwrap()
            .iter()
            .len(),
        0
    );

    let exec = shell(2, StdioKind::NetSocket);
    tree.observe(&exec);
    let matches = rules.rule_matches(&exec, &tree, &mut scratch).unwrap();
    let mut hits = matches.iter();
    assert_eq!(hits.len(), 2);
    let mut alerter = Alerter::new();
    let mut lineage = None;
    for (id, mode, severity) in [
        ("LNX-EXEC-0001", Mode::Protect, Severity::High),
        ("LNX-EXEC-0006", Mode::Audit, Severity::Critical),
    ] {
        let (effective, hit) = hits.next().unwrap();
        assert_eq!(effective, mode);
        assert!(matches!(hit.matched, Matched::Single(e) if std::ptr::eq(e, &exec)));
        let chain = hit.context.lineage;
        assert!(std::ptr::eq(*lineage.get_or_insert(chain), chain));
        assert_eq!(
            chain.iter().map(|p| p.key).collect::<Vec<_>>(),
            [key(2), key(3)]
        );
        assert_eq!(chain[0].argv, Some(Argv::from_args(["nginx"])));
        assert!(chain[1].argv.as_ref().unwrap().is_truncated());
        let AlertOutcome::Raise(raise) = alerter.rule_match(&hit) else {
            panic!()
        };
        assert_eq!(raise.event, build_rule_alert(&hit));
        assert_eq!(raise.event.proc, exec.proc);
        let EventPayload::AlertRaise(alert) = raise.event.payload else {
            panic!()
        };
        assert_eq!(alert.rule_id.as_bytes(), id.as_bytes());
        assert_eq!(alert.severity, severity);
        assert_eq!(alert.evidence.events.items(), [exec.key()]);
        assert_eq!(alert.evidence.processes.items(), chain);
    }
}

#[test]
fn every_detection_md_example_parses() {
    let blocks = yaml_blocks(&read_doc("DETECTION.md"));
    assert_eq!(blocks.len(), 2, "DETECTION.md yaml examples");
    let ids: Vec<String> = blocks
        .iter()
        .map(|(_, text)| match parse_example(text) {
            Document::Rule(rule) => rule.id().as_str().to_owned(),
            Document::Override(_) => panic!("override"),
        })
        .collect();
    assert_eq!(ids, ["LNX-PERSIST-0004", "LNX-EXEC-0007"]);
}

#[test]
fn the_inline_response_example_parses() {
    // RULES.md 9.1: `response: [{action: block_ip, target: auth.source, expiry: 1h}]`.
    let text = common::HEAD.to_owned()
        + "event: auth.login\nresponse: [{action: block_ip, target: auth.source, expiry: 1h}]\n";
    let rule = common::rule(&text);
    assert_eq!(rule.response()[0].target(), Target::AuthSource);
}
