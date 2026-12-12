//! Source rules (RULES.md 2.3, 2.4, 9.2, 11.4) and the failure policy of
//! 11.3.
#![cfg(test)]

mod common;

use antimalware_common::ActionKind;
use antimalware_engine::rules::{
    Code, PackStatus, RuleFile, RuleSet, Source, Target, load_rule_set, parse_file,
};
use common::{HEAD, codes, exec_rule, local, pack_path};

fn pack_text(id: &str, rest: &str) -> String {
    HEAD.replace("LOCAL-T", id) + "event: process.exec\n" + rest
}

fn only_codes(source: Source, path: &str, text: &str) -> Vec<Code> {
    codes(&parse_file(source, path, text.as_bytes()))
        .into_iter()
        .map(|(c, ..)| c)
        .collect()
}

#[test]
fn ids_belong_to_their_source() {
    let lnx = pack_text("LNX-EXEC-0001", "");
    assert!(only_codes(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &lnx).is_empty());
    assert!(only_codes(Source::UpdatedPack, "execution/LNX-EXEC-0001.yaml", &lnx).is_empty());
    assert_eq!(
        only_codes(Source::Local, "a.rules.yaml", &lnx),
        [Code::R013]
    );
    let local_rule = exec_rule("");
    assert_eq!(
        only_codes(Source::PackagedPack, "execution/LOCAL-T.yaml", &local_rule),
        [Code::R013]
    );
    for bad in [
        "LNX-EXEC-001",
        "LNX-FOO-0001",
        "LNX-exec-0001",
        "LOCAL-",
        "LOCAL-a",
        "local-X",
        "LNX-EXEC-00001",
        "X",
    ] {
        let text = exec_rule("").replace("LOCAL-T", bad);
        assert_eq!(
            only_codes(Source::Local, "a.rules.yaml", &text),
            [Code::R013],
            "{bad}"
        );
    }
}

#[test]
fn pack_files_follow_the_layout() {
    let text = pack_text("LNX-EXEC-0001", "");
    for path in [
        "execution/LNX-EXEC-0002.yaml",
        "persistence/LNX-EXEC-0001.yaml",
        "LNX-EXEC-0001.yaml",
        "behavior/execution/LNX-EXEC-0001.yaml",
        "execution/LNX-EXEC-0001.yml",
    ] {
        assert_eq!(
            only_codes(Source::PackagedPack, path, &text),
            [Code::R013],
            "{path}"
        );
    }
    for id in [
        "LNX-INIT-0001",
        "LNX-C2-0001",
        "LNX-LATMOV-0001",
        "LNX-IMPACT-9999",
    ] {
        let text = pack_text(id, "");
        assert!(
            only_codes(Source::PackagedPack, &pack_path(id), &text).is_empty(),
            "{id}"
        );
    }
}

#[test]
fn packs_hold_rules_only() {
    let over = "format: 1\noverride: LNX-EXEC-0001\nmode: off\n";
    assert_eq!(
        only_codes(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", over),
        [Code::R006]
    );
    let kill = pack_text("LNX-EXEC-0001", "response: [{action: kill, tree: true}]\n");
    assert_eq!(
        only_codes(Source::UpdatedPack, "execution/LNX-EXEC-0001.yaml", &kill),
        [Code::R034]
    );
    let suspend = pack_text("LNX-EXEC-0001", "response: [{action: suspend}]\n");
    assert!(
        only_codes(
            Source::PackagedPack,
            "execution/LNX-EXEC-0001.yaml",
            &suspend
        )
        .is_empty()
    );
}

#[test]
fn format_versions() {
    for (text, expected) in [
        (
            exec_rule("").replace("format: 1", "format: 2"),
            vec![Code::R008],
        ),
        (exec_rule("").replace("format: 1", "format: 0x1"), vec![]),
        (
            exec_rule("").replace("format: 1", "format: '1'"),
            vec![Code::R007],
        ),
        (
            exec_rule("").replace("format: 1", "format: one"),
            vec![Code::R007],
        ),
        (
            exec_rule("").replace("format: 1", "format: [1]"),
            vec![Code::R007],
        ),
        // A newer format is reported once, not as many unknown keys.
        (
            exec_rule("future_key: 1\n").replace("format: 1", "format: 2"),
            vec![Code::R008],
        ),
    ] {
        assert_eq!(
            only_codes(Source::Local, "a.rules.yaml", &text),
            expected,
            "{text}"
        );
    }
}

#[test]
fn rule_documents_reject_mode_and_unknown_keys_everywhere() {
    for (text, expected) in [
        (exec_rule("mode: protect\n"), vec![Code::R035]),
        (
            exec_rule("response: [{action: suspend, colour: red}]\n"),
            vec![Code::R009],
        ),
        (
            exec_rule("response: [{action: suspend, expiry: 1h}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: quarantine, tree: true}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: block_ip, target: process}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: quarantine, target: file}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: block_ip, target: net.remote.ip}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: suspend, step: a}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: suspend}, {action: suspend}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{action: reboot}]\n"),
            vec![Code::R033],
        ),
        (
            exec_rule("response: [{target: process}]\n"),
            vec![Code::R010],
        ),
        (
            exec_rule("response: [{action: suspend, tree: yes}]\n"),
            vec![Code::R033],
        ),
        (
            format!(
                "{HEAD}threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: 2\n  colour: x\n"
            ),
            vec![Code::R009],
        ),
        (
            format!(
                "{HEAD}sequence:\n  window: 1s\n  by: []\n  colour: x\n  steps:\n    - event: process.exec\n    - event: process.exec\n"
            ),
            vec![Code::R009],
        ),
        (
            format!(
                "{HEAD}sequence:\n  window: 1s\n  by: []\n  steps:\n    - event: process.exec\n      colour: x\n    - event: process.exec\n"
            ),
            vec![Code::R009],
        ),
        (
            "format: 1\noverride: LOCAL-T\nmode: off\ncolour: x\n".to_owned(),
            vec![Code::R009],
        ),
        (
            "format: 1\noverride: LOCAL-T\nmode: loud\n".to_owned(),
            vec![Code::R012],
        ),
        (
            "format: 1\noverride: local-t\nmode: off\n".to_owned(),
            vec![Code::R013],
        ),
        (
            "format: 1\nid: LOCAL-T\noverride: LOCAL-T\n".to_owned(),
            vec![Code::R006],
        ),
    ] {
        assert_eq!(
            only_codes(Source::Local, "a.rules.yaml", &text),
            expected,
            "{text}"
        );
    }
}

#[test]
fn response_targets_follow_the_selected_event() {
    let file_rule =
        format!("{HEAD}event: file.create\nresponse: [{{action: quarantine, target: file}}]\n");
    assert!(local(&file_rule).diagnostics().is_empty());
    let rule = common::rule(&format!(
        "{HEAD}event: file.create\nresponse: [{{action: quarantine}}, {{action: block_ip}}]\n"
    ));
    assert_eq!(rule.response()[0].target(), Target::FileElseExe);
    assert_eq!(rule.response()[1].target(), Target::IpByKind);
    let seq = format!(
        "{HEAD}sequence:\n  window: 1m\n  by: [process.key]\n  steps:\n    - as: drop\n      event: file.write_close\n    - event: process.exec\nresponse:\n  - action: quarantine\n    target: file\n    step: drop\n  - action: kill\n"
    );
    let rule = common::rule(&seq);
    assert_eq!(rule.response()[0].step().map(|a| a.as_str()), Some("drop"));
    assert_eq!(rule.response()[1].kind(), ActionKind::Kill);
    // The default step is the last one, an exec: no file target there.
    let bad = seq.replace("    step: drop\n", "");
    assert_eq!(
        only_codes(Source::Local, "a.rules.yaml", &bad),
        [Code::R033]
    );
    let bad = seq.replace("step: drop", "step: nope");
    assert_eq!(
        only_codes(Source::Local, "a.rules.yaml", &bad),
        [Code::R033]
    );
}

fn file<'a>(source: Source, path: &'a str, text: &'a str) -> RuleFile<'a> {
    RuleFile {
        source,
        path,
        bytes: text.as_bytes(),
    }
}

fn ids(set: &RuleSet) -> Vec<&str> {
    set.rules().iter().map(|r| r.id().as_str()).collect()
}

#[test]
fn a_pack_loads_all_or_nothing() {
    let good1 = pack_text("LNX-EXEC-0001", "");
    let good2 = pack_text("LNX-EXEC-0002", "");
    let bad = pack_text("LNX-EXEC-0003", "colour: red\n");
    let local_rule = exec_rule("");
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0002.yaml", &good2),
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &good1),
        file(Source::Local, "a.rules.yaml", &local_rule),
    ]);
    assert_eq!(set.pack(), PackStatus::Loaded);
    assert_eq!(ids(&set), ["LNX-EXEC-0001", "LNX-EXEC-0002", "LOCAL-T"]);
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &good1),
        file(Source::PackagedPack, "execution/LNX-EXEC-0003.yaml", &bad),
        file(Source::PackagedPack, "execution/LNX-EXEC-0002.yaml", &good2),
        file(Source::Local, "a.rules.yaml", &local_rule),
    ]);
    assert_eq!(set.pack(), PackStatus::Failed);
    assert_eq!(ids(&set), ["LOCAL-T"], "local files still load");
    assert_eq!(set.diagnostics()[0].code(), Code::R009);
    assert!(set.skipped_files().is_empty());
    // No pack file at all.
    assert_eq!(
        load_rule_set(&[file(Source::Local, "a.rules.yaml", &local_rule)]).pack(),
        PackStatus::Absent
    );
}

#[test]
fn an_updated_pack_replaces_the_packaged_pack() {
    let old = pack_text("LNX-EXEC-0001", "");
    let new = pack_text("LNX-EXEC-0002", "");
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &old),
        file(Source::UpdatedPack, "execution/LNX-EXEC-0002.yaml", &new),
    ]);
    assert_eq!(ids(&set), ["LNX-EXEC-0002"]);
    assert_eq!(set.rules()[0].source(), Source::UpdatedPack);
}

#[test]
fn a_bad_local_file_is_skipped_alone() {
    let pack = pack_text("LNX-EXEC-0001", "");
    let good = exec_rule("").replace("LOCAL-T", "LOCAL-GOOD");
    let mixed = format!(
        "{}---\nformat: 1\noverride: LNX-EXEC-0001\nmode: protect\n---\n{}",
        exec_rule("").replace("LOCAL-T", "LOCAL-OK"),
        exec_rule("bogus: 1\n")
    );
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "b.rules.yaml", &mixed),
        file(Source::Local, "c.rules.yaml", &good),
    ]);
    assert_eq!(set.pack(), PackStatus::Loaded);
    assert_eq!(ids(&set), ["LNX-EXEC-0001", "LOCAL-GOOD"]);
    assert!(
        set.overrides().is_empty(),
        "the skipped file's override is gone too"
    );
    assert_eq!(set.skipped_files(), [Box::from("b.rules.yaml")]);
}

#[test]
fn files_the_loader_does_not_read() {
    let rule = exec_rule("");
    let set = load_rule_set(&[
        file(Source::Local, "notes.txt", "not yaml: ["),
        file(Source::Local, "allow.yaml", "not a rule"),
        file(Source::Local, ".hidden.rules.yaml", "x"),
        file(Source::PackagedPack, "README.md", "# pack"),
        file(Source::PackagedPack, "execution/.LNX-EXEC-0001.yaml", "x"),
        file(Source::Local, "a.rules.yaml", &rule),
    ]);
    assert!(set.diagnostics().is_empty(), "{:#?}", set.diagnostics());
    assert_eq!(ids(&set), ["LOCAL-T"]);
    assert_eq!(set.pack(), PackStatus::Absent);
}

#[test]
fn overrides_are_checked_against_their_rule() {
    let pack = pack_text("LNX-EXEC-0001", "");
    let good = "format: 1\noverride: LNX-EXEC-0001\nseverity: critical\nresponse: [{action: kill, tree: true}]\n";
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", good),
    ]);
    assert!(set.diagnostics().is_empty(), "{:#?}", set.diagnostics());
    let [over] = set.overrides() else { panic!() };
    assert_eq!(over.response().unwrap()[0].kind(), ActionKind::Kill);
    assert!(over.response().unwrap()[0].tree());

    // A file target on an exec rule: the override's file is skipped.
    let bad =
        "format: 1\noverride: LNX-EXEC-0001\nresponse: [{action: quarantine, target: file}]\n";
    let local_rule = exec_rule("");
    let both = format!("{local_rule}---\n{bad}");
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", &both),
    ]);
    assert_eq!(common::findings(set.diagnostics()), [(Code::R033, 9, 1)]);
    assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
    assert_eq!(ids(&set), ["LNX-EXEC-0001"]);

    // A `step` the named rule does not have.
    let step = "format: 1\noverride: LNX-EXEC-0001\nresponse: [{action: suspend, step: first}]\n";
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", step),
    ]);
    assert_eq!(set.diagnostics()[0].code(), Code::R033);
}

#[test]
fn local_files_load_in_byte_order() {
    let a = exec_rule("").replace("LOCAL-T", "LOCAL-A");
    let b = exec_rule("").replace("LOCAL-T", "LOCAL-B");
    let set = load_rule_set(&[
        file(Source::Local, "b.rules.yaml", &b),
        file(Source::Local, "B.rules.yaml", &a),
    ]);
    // `B` (0x42) sorts before `b` (0x62).
    assert_eq!(ids(&set), ["LOCAL-A", "LOCAL-B"]);
}
