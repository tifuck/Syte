//! Source rules (RULES.md 2.3, 2.4, 9.2, 11.4) and the failure policy of
//! 11.3.
#![cfg(test)]

mod common;

use std::time::{Duration, Instant};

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

/// An override of the pack rule `LNX-EXEC-0001` that puts a file target
/// on an exec rule: R033 once checked against that rule.
const BAD_OVERRIDE: &str =
    "format: 1\noverride: LNX-EXEC-0001\nresponse: [{action: quarantine, target: file}]\n";

fn exec_pack() -> String {
    pack_text("LNX-EXEC-0001", "")
}

fn local_rule(id: &str, rest: &str) -> String {
    exec_rule(rest).replace("LOCAL-T", id)
}

/// The findings as (path, code, line).
fn findings(set: &RuleSet) -> Vec<(&str, Code, u32)> {
    set.diagnostics()
        .iter()
        .map(|d| (d.path(), d.code(), d.position().map_or(0, |p| p.line())))
        .collect()
}

#[test]
fn a_file_skipped_for_its_overrides_reserves_no_id() {
    let pack = exec_pack();
    let valid = local_rule("LOCAL-X", "");
    let rejected = format!("{valid}---\n{BAD_OVERRIDE}");
    let pack_file = file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack);

    // The rejected file first in path order: the second file loads.
    let a = file(Source::Local, "a.rules.yaml", &rejected);
    let b = file(Source::Local, "b.rules.yaml", &valid);
    for files in [[pack_file, a, b], [b, a, pack_file]] {
        let set = load_rule_set(&files);
        assert_eq!(ids(&set), ["LNX-EXEC-0001", "LOCAL-X"]);
        assert_eq!(set.rules()[1].path(), "b.rules.yaml");
        assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
        assert_eq!(findings(&set), [("a.rules.yaml", Code::R033, 9)]);
    }

    // The rejected file second: the first loads, the second is skipped
    // for its duplicate id before its overrides are checked.
    let a = file(Source::Local, "a.rules.yaml", &valid);
    let b = file(Source::Local, "b.rules.yaml", &rejected);
    for files in [[pack_file, a, b], [b, a, pack_file]] {
        let set = load_rule_set(&files);
        assert_eq!(ids(&set), ["LNX-EXEC-0001", "LOCAL-X"]);
        assert_eq!(set.rules()[1].path(), "a.rules.yaml");
        assert_eq!(set.skipped_files(), [Box::from("b.rules.yaml")]);
        assert_eq!(findings(&set), [("b.rules.yaml", Code::R014, 1)]);
    }
}

#[test]
fn a_file_skipped_for_its_overrides_holds_no_override() {
    let pack = exec_pack();
    let rejected = format!("format: 1\noverride: LOCAL-V\nmode: off\n---\n{BAD_OVERRIDE}");
    let second = "format: 1\noverride: LOCAL-V\nmode: protect\n";
    let rule = local_rule("LOCAL-V", "");
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", &rejected),
        file(Source::Local, "b.rules.yaml", second),
        file(Source::Local, "c.rules.yaml", &rule),
    ]);
    assert_eq!(ids(&set), ["LNX-EXEC-0001", "LOCAL-V"]);
    let [over] = set.overrides() else {
        panic!("{:#?}", set.overrides())
    };
    assert_eq!(
        (over.path(), over.rule_id().as_str()),
        ("b.rules.yaml", "LOCAL-V")
    );
    assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
    assert_eq!(findings(&set), [("a.rules.yaml", Code::R033, 4)]);
}

#[test]
fn ids_only_a_skipped_file_defined_are_unknown() {
    // RULES.md 11.3: a skipped file loads none of its documents, so an
    // override of its rule names an unknown id (W003, 9.4), even when
    // that rule was deprecated (no W004).
    let pack = exec_pack();
    let rejected = format!(
        "{}---\n{BAD_OVERRIDE}",
        local_rule("LOCAL-Y", "status: deprecated\n")
    );
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", &rejected),
        file(
            Source::Local,
            "b.rules.yaml",
            "format: 1\noverride: LOCAL-Y\nmode: off\n",
        ),
    ]);
    assert_eq!(ids(&set), ["LNX-EXEC-0001"]);
    assert_eq!(set.overrides().len(), 1);
    assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
    assert_eq!(
        findings(&set),
        [
            ("a.rules.yaml", Code::R033, 10),
            ("b.rules.yaml", Code::W003, 1)
        ]
    );
}

#[test]
fn overrides_rejected_in_one_pass_stay_rejected() {
    // Both files fail the override check in the same pass: `b` against
    // the rule of `a`. Removing `a` does not bring `b` back.
    let pack = exec_pack();
    let rejected = format!("{}---\n{BAD_OVERRIDE}", local_rule("LOCAL-Y", ""));
    let set = load_rule_set(&[
        file(Source::PackagedPack, "execution/LNX-EXEC-0001.yaml", &pack),
        file(Source::Local, "a.rules.yaml", &rejected),
        file(
            Source::Local,
            "b.rules.yaml",
            "format: 1\noverride: LOCAL-Y\nresponse: [{action: quarantine, target: file}]\n",
        ),
    ]);
    assert_eq!(ids(&set), ["LNX-EXEC-0001"]);
    assert!(set.overrides().is_empty());
    assert_eq!(
        set.skipped_files(),
        [Box::from("a.rules.yaml"), Box::from("b.rules.yaml")]
    );
    assert_eq!(
        findings(&set),
        [
            ("a.rules.yaml", Code::R033, 9),
            ("b.rules.yaml", Code::R033, 1)
        ]
    );
}

#[test]
fn a_chain_of_files_skipped_for_their_overrides_ends() {
    // Every file defines `LOCAL-X` and overrides the pack rule, all but
    // the last with a bad response. Each pass loads the first file left,
    // rejects it and frees the id for the next: one pass per file.
    const FILES: usize = 1024;
    let pack = exec_pack();
    let rule = local_rule("LOCAL-X", "");
    let rejected = format!("{rule}---\n{BAD_OVERRIDE}");
    let last = format!("{rule}---\nformat: 1\noverride: LNX-EXEC-0001\nmode: protect\n");
    let paths: Vec<String> = (0..FILES).map(|i| format!("c{i:04}.rules.yaml")).collect();
    let mut files = vec![file(
        Source::PackagedPack,
        "execution/LNX-EXEC-0001.yaml",
        &pack,
    )];
    files.extend(paths.iter().enumerate().map(|(i, path)| {
        let text = if i + 1 < FILES { &rejected } else { &last };
        file(Source::Local, path, text)
    }));
    let started = Instant::now();
    let set = load_rule_set(&files);
    let elapsed = started.elapsed();
    println!("{FILES} files in a chain: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    assert_eq!(ids(&set), ["LNX-EXEC-0001", "LOCAL-X"]);
    assert_eq!(set.rules()[1].path(), paths[FILES - 1]);
    assert_eq!(set.overrides().len(), 1);
    let skipped: Vec<&str> = set.skipped_files().iter().map(AsRef::as_ref).collect();
    assert_eq!(skipped, paths[..FILES - 1]);
    let expected: Vec<(&str, Code, u32)> = paths[..FILES - 1]
        .iter()
        .map(|path| (path.as_str(), Code::R033, 9))
        .collect();
    assert_eq!(findings(&set), expected);
}
