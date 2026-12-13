//! Every limit of RULES.md section 10 at its boundary: at the limit the
//! input passes, one over it fails with the limit's name in the finding.
#![cfg(test)]

mod common;

use antimalware_engine::rules::limits::{self, Limit};
use antimalware_engine::rules::{Code, PackStatus, RuleFile, Source, load_rule_set, parse_file};
use common::{HEAD, codes, exec_rule, local, pack_path};

/// Asserts that `ok` parses cleanly and `over` fails with exactly one
/// finding of `code` naming `limit`.
fn boundary(ok: &str, over: &str, code: Code, limit: Limit) {
    let parsed = local(ok);
    assert!(
        parsed.diagnostics().is_empty(),
        "{}: {:#?}",
        limit.name(),
        parsed.diagnostics()
    );
    let parsed = local(over);
    let found = codes(&parsed);
    assert_eq!(
        found.len(),
        1,
        "{}: {:#?}",
        limit.name(),
        parsed.diagnostics()
    );
    assert_eq!(
        found[0].0,
        code,
        "{}: {:#?}",
        limit.name(),
        parsed.diagnostics()
    );
    let message = parsed.diagnostics()[0].message();
    assert!(
        message.contains(limit.name()),
        "{}: {message}",
        limit.name()
    );
}

fn list(prefix: &str, n: usize) -> String {
    let items: Vec<String> = (0..n).map(|i| format!("{prefix}{i}")).collect();
    format!("[{}]", items.join(", "))
}

#[test]
fn file_size() {
    let rule = exec_rule("");
    let pad = |n: usize| format!("{rule}#{}\n", "x".repeat(n - rule.len() - 2));
    boundary(
        &pad(limits::FILE_MAX_BYTES),
        &pad(limits::FILE_MAX_BYTES + 1),
        Code::R001,
        Limit::FileSize,
    );
}

#[test]
fn documents_per_file() {
    let docs = |n: usize| -> String {
        (0..n)
            .map(|i| format!("---\nformat: 1\noverride: LOCAL-X{i}\nmode: off\n"))
            .collect()
    };
    boundary(&docs(256), &docs(257), Code::R005, Limit::DocumentsPerFile);
    // Packs: one document per file.
    let rule = HEAD.replace("LOCAL-T", "LNX-EXEC-0001") + "event: process.exec\n";
    let path = pack_path("LNX-EXEC-0001");
    assert!(!parse_file(Source::PackagedPack, &path, rule.as_bytes()).has_errors());
    let two = format!("{rule}---\n{rule}");
    let parsed = parse_file(Source::PackagedPack, &path, two.as_bytes());
    assert_eq!(codes(&parsed), [(Code::R005, 9, 1)]);
    assert!(
        parsed.diagnostics()[0]
            .message()
            .contains("Documents per file")
    );
}

#[test]
fn nesting_and_scalars() {
    let nest = |depth: usize| {
        exec_rule(&format!(
            "x: {}1{}\n",
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        ))
    };
    // The document map is level 1; the list levels follow.
    let ok = local(&nest(limits::NESTING_MAX));
    assert!(
        codes(&ok).iter().all(|(c, ..)| *c == Code::R009),
        "{:#?}",
        ok.diagnostics()
    );
    let over = local(&nest(limits::NESTING_MAX + 1));
    assert_eq!(codes(&over)[0].0, Code::R005);
    assert!(
        over.diagnostics()[0]
            .message()
            .contains("Collection nesting")
    );
    let name = |n: usize| exec_rule(&format!("match:\n  process.cmdline: {}\n", "c".repeat(n)));
    boundary(
        &name(limits::SCALAR_MAX_BYTES),
        &name(limits::SCALAR_MAX_BYTES + 1),
        Code::R005,
        Limit::ScalarLength,
    );
}

#[test]
fn id_title_description() {
    let id = |n: usize| exec_rule("").replace("LOCAL-T", &format!("LOCAL-{}", "I".repeat(n)));
    let parsed = local(&id(limits::LOCAL_ID_TEXT_MAX_BYTES));
    assert!(!parsed.has_errors());
    assert_eq!(
        limits::ID_MAX_BYTES,
        "LOCAL-".len() + limits::LOCAL_ID_TEXT_MAX_BYTES
    );
    assert_eq!(
        codes(&local(&id(limits::LOCAL_ID_TEXT_MAX_BYTES + 1)))[0].0,
        Code::R013
    );
    let title = |n: usize| exec_rule("").replace("title: T", &format!("title: {}", "t".repeat(n)));
    boundary(
        &title(256),
        &title(257),
        Code::R012,
        Limit::TitleDescription,
    );
    let description = |n: usize| {
        exec_rule("").replace("description: D", &format!("description: {}", "d".repeat(n)))
    };
    boundary(
        &description(4096),
        &description(4097),
        Code::R012,
        Limit::TitleDescription,
    );
}

#[test]
fn prose_lists_and_attack() {
    let fps = |n: usize| {
        exec_rule("").replace(
            "false_positives: [none known]",
            &format!("false_positives: {}", list("f", n)),
        )
    };
    boundary(
        &fps(16),
        &fps(17),
        Code::R012,
        Limit::FalsePositivesReferences,
    );
    let fp = |n: usize| exec_rule("").replace("[none known]", &format!("[{}]", "f".repeat(n)));
    boundary(
        &fp(512),
        &fp(513),
        Code::R012,
        Limit::FalsePositivesReferences,
    );
    let refs = |n: usize| {
        exec_rule(&format!(
            "references: {}\n",
            list("https://example.com/", n)
        ))
    };
    boundary(
        &refs(8),
        &refs(9),
        Code::R012,
        Limit::FalsePositivesReferences,
    );
    let url = |n: usize| {
        exec_rule(&format!(
            "references: [https://example.com/{}]\n",
            "u".repeat(n - 20)
        ))
    };
    let parsed = local(&url(512));
    assert!(
        parsed.diagnostics().is_empty(),
        "{:#?}",
        parsed.diagnostics()
    );
    assert_eq!(codes(&local(&url(513)))[0].0, Code::R012);
    let attack = |n: usize| {
        let ids: Vec<String> = (0..n).map(|i| format!("T{:04}", 1000 + i)).collect();
        exec_rule(&format!("attack: [{}]\n", ids.join(", ")))
    };
    boundary(&attack(16), &attack(17), Code::R012, Limit::Attack);
}

#[test]
fn per_rule_condition_limits() {
    // Field conditions: one `all` map per condition, each a different field
    // would run out of names, so repeat a field inside `all`.
    let fields = |n: usize| {
        let maps: Vec<String> = (0..n).map(|i| format!("{{process.pid: {i}}}")).collect();
        exec_rule(&format!("match:\n  all: [{}]\n", maps.join(", ")))
    };
    boundary(&fields(64), &fields(65), Code::R027, Limit::FieldConditions);

    let depth = |n: usize| {
        let mut condition = "{process.pid: 1}".to_owned();
        for _ in 0..n {
            condition = format!("{{all: [{condition}]}}");
        }
        exec_rule(&format!("match: {condition}\n"))
    };
    boundary(&depth(4), &depth(5), Code::R026, Limit::CombinatorDepth);

    let values = |n: usize| exec_rule(&format!("match:\n  process.name: {}\n", list("n", n)));
    boundary(&values(256), &values(257), Code::R027, Limit::ListValues);

    let texts = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.name: {}\n  process.exe: {}\n  process.cwd: {}\n",
            list("n", 256),
            list("/e", 255),
            list("/c", n - 511)
        ))
    };
    boundary(&texts(512), &texts(513), Code::R027, Limit::TextPatterns);
    // Regexes count as text patterns too.
    let mixed = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.name: {}\n  process.exe: {}\n  process.cmdline: {{regex: {}}}\n",
            list("n", 256),
            list("/e", n - 256 - 32),
            list("r", 32)
        ))
    };
    boundary(&mixed(512), &mixed(513), Code::R027, Limit::TextPatterns);

    let globs = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.exe: {{glob: {}}}\n  process.cwd: {{glob: {}}}\n",
            list("/g*", 255),
            list("/c*", n - 255)
        ))
    };
    boundary(&globs(256), &globs(257), Code::R027, Limit::Globs);

    let regexes = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.cmdline: {{regex: {}}}\n",
            list("r", n)
        ))
    };
    boundary(&regexes(32), &regexes(33), Code::R027, Limit::Regexes);

    let length = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.cmdline: {{regex: {}}}\n",
            "r".repeat(n)
        ))
    };
    boundary(&length(1024), &length(1025), Code::R025, Limit::RegexLength);

    // Compiled size: a Unicode word class repeated until it no longer fits.
    let size = |n: usize| {
        exec_rule(&format!(
            "match:\n  process.cmdline: {{regex: '\\w{{{n}}}'}}\n"
        ))
    };
    let fits = (1..200)
        .take_while(|&n| !local(&size(n)).has_errors())
        .last()
        .unwrap();
    boundary(
        &size(fits),
        &size(fits + 1),
        Code::R025,
        Limit::RegexCompiledSize,
    );
}

const SEQ: &str = "    - event: process.exec\n";

#[test]
fn sequence_limits() {
    let steps = |n: usize| {
        format!(
            "{HEAD}sequence:\n  window: 1s\n  by: []\n  steps:\n{}",
            SEQ.repeat(n)
        )
    };
    boundary(&steps(2), &steps(1), Code::R028, Limit::SequenceSteps);
    boundary(&steps(8), &steps(9), Code::R028, Limit::SequenceSteps);

    let by = |n: usize| {
        let fields = [
            "process.key",
            "process.uid",
            "process.gid",
            "process.pid",
            "process.name",
        ];
        format!(
            "{HEAD}sequence:\n  window: 1s\n  by: [{}]\n  steps:\n{}",
            fields[..n].join(", "),
            SEQ.repeat(2)
        )
    };
    boundary(&by(4), &by(5), Code::R030, Limit::ByFields);

    let refs = |n: usize| {
        let fields = [
            "process.key",
            "process.pid",
            "process.uid",
            "process.gid",
            "process.euid",
        ];
        let lines: String = fields[..n]
            .iter()
            .map(|f| format!("        {f}: {{ref: first.{f}}}\n"))
            .collect();
        format!(
            "{HEAD}sequence:\n  window: 1s\n  by: []\n  steps:\n    - as: first\n      event: process.exec\n    - event: process.exec\n      match:\n{lines}"
        )
    };
    boundary(&refs(4), &refs(5), Code::R029, Limit::RefsPerStep);

    let window = |w: &str| {
        format!(
            "{HEAD}sequence:\n  window: {w}\n  by: []\n  steps:\n{}",
            SEQ.repeat(2)
        )
    };
    boundary(&window("1s"), &window("999ms"), Code::R031, Limit::Window);
    boundary(&window("1h"), &window("3601s"), Code::R031, Limit::Window);
    boundary(&window("1000ms"), &window("61m"), Code::R031, Limit::Window);
}

#[test]
fn threshold_limits() {
    let count = |n: u32| {
        format!("{HEAD}threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: {n}\n")
    };
    boundary(&count(2), &count(1), Code::R032, Limit::Count);
    boundary(&count(256), &count(257), Code::R032, Limit::Count);
}

#[test]
fn response_limits() {
    let actions = |n: usize| {
        let names = ["kill", "suspend", "quarantine", "block_exec", "block_ip"];
        let items: Vec<String> = names[..n]
            .iter()
            .map(|a| format!("{{action: {a}}}"))
            .collect();
        exec_rule(&format!("response: [{}]\n", items.join(", ")))
    };
    boundary(&actions(4), &actions(5), Code::R027, Limit::Actions);
    let expiry = |e: &str| exec_rule(&format!("response: [{{action: block_ip, expiry: {e}}}]\n"));
    // Below 1m there is no valid unit: a syntax error, also R031.
    assert!(local(&expiry("1m")).diagnostics().is_empty());
    assert_eq!(codes(&local(&expiry("59s")))[0].0, Code::R031);
    boundary(&expiry("30d"), &expiry("31d"), Code::R031, Limit::Expiry);
    boundary(
        &expiry("720h"),
        &expiry("43201m"),
        Code::R031,
        Limit::Expiry,
    );
}

fn pack_rule(n: usize, rest: &str) -> (String, String) {
    let id = format!("LNX-EXEC-{n:04}");
    let text = HEAD.replace("LOCAL-T", &id) + "event: process.exec\n" + rest;
    (pack_path(&id), text)
}

fn files<'a>(source: Source, items: &'a [(String, String)]) -> Vec<RuleFile<'a>> {
    items
        .iter()
        .map(|(path, text)| RuleFile {
            source,
            path,
            bytes: text.as_bytes(),
        })
        .collect()
}

#[test]
fn rules_per_pack_and_loaded_rules() {
    let pack: Vec<(String, String)> = (0..=limits::PACK_RULES_MAX)
        .map(|n| pack_rule(n, ""))
        .collect();
    let set = load_rule_set(&files(
        Source::PackagedPack,
        &pack[..limits::PACK_RULES_MAX],
    ));
    assert_eq!(
        (set.pack(), set.rules().len()),
        (PackStatus::Loaded, limits::PACK_RULES_MAX)
    );
    let set = load_rule_set(&files(Source::PackagedPack, &pack));
    assert_eq!((set.pack(), set.rules().len()), (PackStatus::Failed, 0));
    let [finding] = set.diagnostics() else {
        panic!("{:#?}", set.diagnostics())
    };
    assert_eq!(finding.code(), Code::R037);
    assert!(finding.message().contains("Rules per pack"));

    // A full pack plus a full local set is exactly the total limit.
    let locals: Vec<(String, String)> = (0..16)
        .map(|f| {
            let text: String = (0..256)
                .map(|i| exec_rule("").replace("LOCAL-T", &format!("LOCAL-F{f}-{i}")) + "---\n")
                .collect();
            (
                format!("f{f:02}.rules.yaml"),
                text.trim_end_matches("---\n").to_owned(),
            )
        })
        .collect();
    let mut all = files(Source::PackagedPack, &pack[..limits::PACK_RULES_MAX]);
    all.extend(files(Source::Local, &locals));
    let set = load_rule_set(&all);
    assert!(
        set.diagnostics().is_empty(),
        "{:#?}",
        &set.diagnostics()[..1]
    );
    assert_eq!(set.rules().len(), limits::LOADED_RULES_MAX);
}

#[test]
fn compiled_regex_total() {
    // Rules of 32 large regexes each; sum their compiled sizes until the
    // total limit is crossed.
    let big = "'\\w{4}'";
    let regexes = format!(
        "match:\n  process.cmdline: {{regex: [{}]}}\n",
        vec![big; 32].join(", ")
    );
    let one = common::rule(&exec_rule(&regexes));
    let per_rule = one.regex_bytes();
    assert!(per_rule > 0);
    let fit = limits::REGEX_COMPILED_TOTAL_MAX_BYTES / per_rule;
    let pack: Vec<(String, String)> = (0..=fit).map(|n| pack_rule(n, &regexes)).collect();
    let set = load_rule_set(&files(Source::PackagedPack, &pack[..fit]));
    assert_eq!(set.pack(), PackStatus::Loaded, "{:#?}", set.diagnostics());
    let set = load_rule_set(&files(Source::PackagedPack, &pack));
    assert_eq!(set.pack(), PackStatus::Failed);
    let finding = set.diagnostics().last().unwrap();
    assert_eq!(finding.code(), Code::R037);
    assert!(finding.message().contains("Compiled regex size, all rules"));
}

/// An override of the pack rule `LNX-EXEC-0000` that puts a file target
/// on an exec rule: R033 once checked against that rule.
const BAD_OVERRIDE: &str =
    "format: 1\noverride: LNX-EXEC-0000\nresponse: [{action: quarantine, target: file}]\n";

#[test]
fn a_file_skipped_for_its_overrides_counts_toward_no_total() {
    // 255 rules and a bad override, 15 files of 256 rules and one more
    // rule: 4097 local documents with the skipped file, 3841 without.
    let rules = |prefix: &str, n: usize| -> String {
        (0..n)
            .map(|i| exec_rule("").replace("LOCAL-T", &format!("LOCAL-{prefix}-{i}")) + "---\n")
            .collect()
    };
    let pack = [pack_rule(0, "")];
    let mut locals = vec![("a.rules.yaml".to_owned(), rules("A", 255) + BAD_OVERRIDE)];
    locals.extend((0..15).map(|f| {
        (
            format!("f{f:02}.rules.yaml"),
            rules(&format!("F{f}"), 256)
                .trim_end_matches("---\n")
                .to_owned(),
        )
    }));
    locals.push((
        "z.rules.yaml".to_owned(),
        exec_rule("").replace("LOCAL-T", "LOCAL-Z"),
    ));
    let mut all = files(Source::PackagedPack, &pack);
    all.extend(files(Source::Local, &locals));
    let set = load_rule_set(&all);
    let found: Vec<(&str, Code)> = set
        .diagnostics()
        .iter()
        .map(|d| (d.path(), d.code()))
        .collect();
    assert_eq!(found, [("a.rules.yaml", Code::R033)]);
    assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
    assert_eq!(set.rules().len(), 1 + 15 * 256 + 1);
}

#[test]
fn a_file_skipped_for_its_overrides_leaves_its_regex_budget() {
    let big = "'\\w{4}'";
    let regexes = format!(
        "match:\n  process.cmdline: {{regex: [{}]}}\n",
        vec![big; 32].join(", ")
    );
    let per_rule = common::rule(&exec_rule(&regexes)).regex_bytes();
    let fit = limits::REGEX_COMPILED_TOTAL_MAX_BYTES / per_rule;
    // The pack leaves room for two such rules and less than a third.
    let pack: Vec<(String, String)> = (0..fit - 2).map(|n| pack_rule(n, &regexes)).collect();
    let rule = |id: &str| exec_rule(&regexes).replace("LOCAL-T", id);
    let a = format!("{}---\n{}", rule("LOCAL-A1"), rule("LOCAL-A2"));
    let rejected = format!("{a}---\n{BAD_OVERRIDE}");
    let b = rule("LOCAL-B");
    let load = |a: &str| {
        let locals = [
            ("a.rules.yaml".to_owned(), a.to_owned()),
            ("b.rules.yaml".to_owned(), b.clone()),
        ];
        let mut all = files(Source::PackagedPack, &pack);
        all.extend(files(Source::Local, &locals));
        load_rule_set(&all)
    };

    // With `a` loaded, `b` stops compiling at what is left of the budget.
    let set = load(&a);
    assert_eq!(set.skipped_files(), [Box::from("b.rules.yaml")]);
    let [finding] = set.diagnostics() else {
        panic!("{:#?}", set.diagnostics())
    };
    assert_eq!(finding.code(), Code::R037);
    assert!(finding.position().is_some(), "{finding:#?}");

    // With `a` skipped for its override, `b` has the budget `a` left.
    let set = load(&rejected);
    let found: Vec<(&str, Code)> = set
        .diagnostics()
        .iter()
        .map(|d| (d.path(), d.code()))
        .collect();
    assert_eq!(found, [("a.rules.yaml", Code::R033)]);
    assert_eq!(set.skipped_files(), [Box::from("a.rules.yaml")]);
    assert_eq!(set.rules().len(), fit - 1);
    assert_eq!(set.rules()[fit - 2].id().as_str(), "LOCAL-B");
}

#[test]
fn literal_bytes_total() {
    // Rules of about 1 MiB of path prefixes each.
    let pattern = format!("/{}", "p".repeat(4000));
    let prefixes = format!(
        "match:\n  process.exe: {{prefix: [{}]}}\n  process.cwd: {{prefix: [{}]}}\n",
        vec![pattern.as_str(); 128].join(", "),
        vec![pattern.as_str(); 127].join(", ")
    );
    let one = common::rule(&exec_rule(&prefixes));
    let per_rule = one.literal_bytes();
    let fit = limits::LITERAL_BYTES_TOTAL_MAX / per_rule;
    let pack: Vec<(String, String)> = (0..=fit).map(|n| pack_rule(n, &prefixes)).collect();
    let set = load_rule_set(&files(Source::PackagedPack, &pack[..fit]));
    assert_eq!(set.pack(), PackStatus::Loaded, "{:#?}", set.diagnostics());
    let set = load_rule_set(&files(Source::PackagedPack, &pack));
    assert_eq!(set.pack(), PackStatus::Failed);
    let finding = set.diagnostics().last().unwrap();
    assert_eq!(finding.code(), Code::R037);
    assert!(finding.message().contains("Literal pattern bytes"));
}

#[test]
fn findings_per_file_are_capped() {
    let keys: String = (0..300).map(|i| format!("k{i}: 1\n")).collect();
    let parsed = local(&exec_rule(&keys));
    assert_eq!(parsed.diagnostics().len(), limits::FINDINGS_PER_FILE_MAX);
    assert_eq!(parsed.dropped_findings(), 200);
    assert!(parsed.has_errors());
}
