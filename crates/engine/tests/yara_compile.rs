//! Rule compilation (YARA.md section 2): valid sets, every finding code
//! at its place, and hostile rule files. Rules are written here; no rule
//! content ships with the repository.
#![cfg(test)]

mod pack_common;

use pack_common::Pack;
use syte_engine::pack::ContentKind;
use syte_engine::yara::limits::{FINDINGS_MAX, MESSAGE_MAX_BYTES};
use syte_engine::yara::{Code, RuleSource, YaraError, compile};

fn source<'a>(name: &'a str, text: &'a str) -> RuleSource<'a> {
    RuleSource {
        name,
        bytes: text.as_bytes(),
    }
}

/// The findings as (code, file, line, column); no position is (0, 0).
fn findings(error: &YaraError) -> Vec<(Code, Option<&str>, u32, u32)> {
    error
        .diagnostics()
        .iter()
        .map(|d| {
            let (line, column) = d.position().map_or((0, 0), |p| (p.line(), p.column()));
            (d.code(), d.file(), line, column)
        })
        .collect()
}

fn refused(files: &[RuleSource<'_>]) -> YaraError {
    compile(files).unwrap_err()
}

#[test]
fn files_compile_into_one_set_with_a_new_generation() {
    let a = "rule same { strings: $a = \"alpha\" condition: $a }\n\
             private rule helper { condition: true }";
    let b = "rule same { strings: $a = \"beta\" $b = \"gamma\" condition: any of them }";
    let first = compile(&[source("a.yar", a), source("b.yar", b)]).unwrap();
    assert_eq!(first.rule_count(), 3);
    assert_eq!(first.pattern_count(), 3);
    assert!(first.compiled_bytes() > 0);
    let second = compile(&[source("a.yar", a)]).unwrap();
    assert!(second.generation() > first.generation());
    let empty = compile(&[]).unwrap();
    assert_eq!((empty.rule_count(), empty.pattern_count()), (0, 0));
    assert!(format!("{first:?}").starts_with("YaraRules { generation: "));
}

#[test]
fn y006_a_rule_that_fails_to_compile_names_file_line_and_column() {
    let good = "rule fine { condition: true }";
    let bad = "rule broken {\n  condition:\n    true and nothing_here\n}\n";
    let error = refused(&[source("good.yar", good), source("bad.yar", bad)]);
    assert_eq!(findings(&error), [(Code::Y006, Some("bad.yar"), 3, 14)]);
    let message = error.diagnostics()[0].message();
    assert!(message.starts_with("E009 unknown identifier"), "{message}");
    assert!(message.contains("nothing_here"), "{message}");
    assert_eq!(
        error.diagnostics()[0].to_string(),
        format!("bad.yar:3:14: error Y006: {message}")
    );
}

#[test]
fn y006_every_file_with_an_error_is_reported() {
    let error = refused(&[
        source("one.yar", "rule a { condition: }"),
        source(
            "two.yar",
            "rule b {\ncondition: true }\nrule b { condition: true }",
        ),
    ]);
    let found = findings(&error);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0], (Code::Y006, Some("one.yar"), 1, 21));
    assert_eq!((found[1].1, found[1].2), (Some("two.yar"), 3));
    assert!(error.diagnostics()[0].message().starts_with("E001 "));
}

#[test]
fn y006_the_content_format_1_restrictions() {
    let cases = [
        ("import \"pe\"\nrule a { condition: pe.is_pe }", "E010"),
        ("import \"console\"\nrule a { condition: true }", "E010"),
        ("import \"dotnet\"\nrule a { condition: true }", "E010"),
        ("include \"other.yar\"\nrule a { condition: true }", "E044"),
        (
            "rule a { strings: $a = /(a{1,1000}){1,1000}/ condition: $a }",
            "E018",
        ),
        (
            "rule a { condition: for any i in (0..filesize): (uint8(i) == 0x41) }",
            "E034",
        ),
        ("rule a { condition: external_flag }", "E009"),
    ];
    for (text, yara_code) in cases {
        let error = refused(&[source("x.yar", text)]);
        let found = findings(&error);
        assert!(found.iter().all(|f| f.0 == Code::Y006), "{text}: {found:?}");
        let message = error.diagnostics()[0].message();
        assert!(message.starts_with(yara_code), "{text}: {message}");
    }
    // The allowed modules.
    for module in ["elf", "hash", "math", "string", "time"] {
        let text = format!("import \"{module}\"\nrule a {{ condition: true }}");
        assert!(compile(&[source("x.yar", &text)]).is_ok(), "{module}");
    }
}

#[test]
fn y004_y005_names_and_namespaces() {
    let rule = "rule a { condition: true }";
    let error = refused(&[
        source("ok.yar", rule),
        source("bad name.yar", rule),
        source("no-suffix.yara", rule),
        source("ok.yar", rule),
    ]);
    assert_eq!(
        findings(&error),
        [
            (Code::Y004, Some("bad name.yar"), 0, 0),
            (Code::Y004, Some("no-suffix.yara"), 0, 0),
            (Code::Y005, Some("ok.yar"), 0, 0),
        ]
    );
}

#[test]
fn findings_are_capped_and_counted() {
    let names: Vec<String> = (0..FINDINGS_MAX + 20)
        .map(|i| format!("f{i}.yar"))
        .collect();
    let files: Vec<RuleSource<'_>> = names.iter().map(|n| source(n, "rule {")).collect();
    let error = refused(&files);
    assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
    assert_eq!(error.dropped_findings(), 20);
}

/// Every message is one bounded line of printable ASCII.
fn assert_safe(error: &YaraError) {
    for d in error.diagnostics() {
        let text = d.to_string();
        assert!(text.bytes().all(|b| (b' '..=b'~').contains(&b)), "{text:?}");
        // Escaping at most quadruples the quoted bytes (`\u{..}` is longer
        // only for characters that are themselves several bytes).
        assert!(d.message().len() <= MESSAGE_MAX_BYTES * 4 + 3, "{text}");
    }
}

#[test]
fn hostile_rule_files_are_refused_without_a_panic() {
    let deep = format!(
        "rule a {{ condition: {}true{} }}",
        "(".repeat(200_000),
        ")".repeat(200_000)
    );
    let nots = format!("rule a {{ condition: {}true }}", "not ".repeat(100_000));
    let long_name = format!("rule {} {{ condition: true }} rule {{", "a".repeat(500_000));
    let control = "rule a { strings: $a = \"\u{1b}[31m\u{0}\" condition: $a and \u{7}bell }";
    let braces = "{".repeat(1 << 20);
    let mut not_utf8 = b"rule a { condition: true }\n// ".to_vec();
    not_utf8.extend_from_slice(&[0xff, 0xfe, 0x00, 0xc3]);
    not_utf8.extend_from_slice(b"\nrule b { strings: $a = \"\xff\" condition: $a }");
    let texts: [&[u8]; 6] = [
        deep.as_bytes(),
        nots.as_bytes(),
        long_name.as_bytes(),
        control.as_bytes(),
        braces.as_bytes(),
        &not_utf8,
    ];
    for bytes in texts {
        let error = compile(&[RuleSource {
            name: "hostile.yar",
            bytes,
        }])
        .unwrap_err();
        let found = findings(&error);
        assert!(!found.is_empty());
        assert!(
            found
                .iter()
                .all(|f| f.0 == Code::Y006 && f.1 == Some("hostile.yar") && f.2 >= 1),
            "{found:?}"
        );
        assert_safe(&error);
    }
}

#[test]
fn many_rules_and_patterns_compile_within_the_limits() {
    let text: String = (0..2000)
        .map(|i| format!("rule r{i} {{ strings: $a = \"pattern-{i:05}\" condition: $a }}\n"))
        .collect();
    let rules = compile(&[source("many.yar", &text)]).unwrap();
    assert_eq!((rules.rule_count(), rules.pattern_count()), (2000, 2000));
}

#[test]
fn a_verified_pack_feeds_its_yara_files_to_the_compiler() {
    assert_eq!(ContentKind::Yara.supported_format(), Some(1));
    let rule = b"rule demo_rule { strings: $a = \"demo-marker\" condition: $a }\n";
    let pack = Pack::new()
        .set("format_yara", "1")
        .file("yara/demo.yar", rule);
    let verified = pack.verify().unwrap();
    let files: Vec<RuleSource<'_>> = verified
        .files_of(ContentKind::Yara)
        .map(|f| RuleSource {
            name: f.relative_path(),
            bytes: f.bytes(),
        })
        .collect();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "demo.yar");
    assert_eq!(compile(&files).unwrap().rule_count(), 1);
}

#[test]
fn the_code_table_matches_yara_md() {
    let path = format!(
        "{}/../../docs/architecture/YARA.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("| Code | Condition |").unwrap();
    let documented: Vec<(String, String)> = text[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split(" | ").map(str::trim).collect();
            (cells[0].to_owned(), cells[1].to_owned())
        })
        .collect();
    let ours: Vec<(String, String)> = Code::ALL
        .iter()
        .map(|c| (c.as_str().to_owned(), c.condition().to_owned()))
        .collect();
    assert_eq!(ours, documented);
}

#[test]
fn y011_alert_ids_fit_whole_or_the_set_is_refused() {
    // `yara:ids:` is 9 bytes; NAME_MAX_BYTES is 256.
    let room = syte_common::limits::NAME_MAX_BYTES - "yara:ids:".len();
    let rule = |name: String| format!("rule {name} {{ condition: true }}\n");
    let fits = rule("a".repeat(room));
    assert!(compile(&[source("ids.yar", &fits)]).is_ok());
    let private = format!("private {}", rule("p".repeat(room + 9)));
    assert!(compile(&[source("ids.yar", &private)]).is_ok());
    // One over, and two names that would cut to the same id.
    let stem = "b".repeat(room);
    let long = [rule(format!("{stem}1")), rule(format!("{stem}2"))].concat();
    let error = refused(&[source("ids.yar", &long)]);
    assert_eq!(
        findings(&error),
        [
            (Code::Y011, Some("ids.yar"), 0, 0),
            (Code::Y011, Some("ids.yar"), 0, 0)
        ]
    );
    let message = error.diagnostics()[0].message();
    assert!(message.contains("is 257 bytes; at most 256"), "{message}");
}

#[test]
fn only_the_first_compiler_errors_are_copied_and_the_rest_counted() {
    let count = FINDINGS_MAX + 30;
    let text: String = (0..count)
        .map(|i| format!("rule r{i} {{ condition: missing_{i} }}\n"))
        .collect();
    let error = refused(&[source("many.yar", &text)]);
    assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
    assert_eq!(error.dropped_findings(), 30);
    assert_eq!(findings(&error)[0], (Code::Y006, Some("many.yar"), 1, 22));
}
