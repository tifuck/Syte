//! Hostile input: every adversarial file returns findings, without a
//! panic, within a generous time bound. Run with `--nocapture` to see the
//! time per input.
#![cfg(test)]

mod common;

use std::time::{Duration, Instant};

use antimalware_engine::rules::limits::FILE_MAX_BYTES;
use antimalware_engine::rules::{Code, RuleFile, Source, load_rule_set, parse_file};
use common::{HEAD, exec_rule};

/// Generous: a debug build on a slow CI machine. Release parses each of
/// these in well under a second.
const BOUND: Duration = Duration::from_secs(20);

/// Fills `unit` up to the file size limit.
fn fill(unit: &str) -> String {
    unit.repeat(FILE_MAX_BYTES / unit.len().max(1))
}

/// A deterministic byte stream (xorshift).
fn noise(len: usize, alphabet: &[u8]) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            alphabet[usize::try_from(state % alphabet.len() as u64).unwrap()]
        })
        .collect()
}

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    let scalar = "x".repeat(8192);
    let big_list: Vec<String> = (0..120).map(|_| scalar.clone()).collect();
    let regex_file = |pattern: &str| -> String {
        (0..256)
            .map(|i| {
                let regexes = vec![pattern; 32].join(", ");
                exec_rule(&format!(
                    "match:\n  process.cmdline: {{regex: [{regexes}]}}\n"
                ))
                .replace("LOCAL-T", &format!("LOCAL-R{i}"))
            })
            .collect::<Vec<_>>()
            .join("---\n")
    };
    let near_limit_regexes = regex_file("'\\w{6}'");
    let too_big_regexes = regex_file("'\\w{9}'");
    let wide_rules: String = (0..256)
        .map(|i| {
            let maps: Vec<String> = (0..64).map(|j| format!("{{process.pid: {j}}}")).collect();
            exec_rule(&format!("match:\n  any: [{}]\n", maps.join(", ")))
                .replace("LOCAL-T", &format!("LOCAL-W{i}"))
        })
        .collect::<Vec<_>>()
        .join("---\n");
    let mut laughs = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..40 {
        let refs = vec![format!("*a{}", i - 1); 10].join(", ");
        laughs.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
    }
    let mut ctrl = fill("a: b\n").into_bytes();
    ctrl.truncate(FILE_MAX_BYTES - 2);
    ctrl.extend_from_slice(b"\0\n");
    let block_nest: String = (0..1400)
        .map(|i| format!("{}k:\n", " ".repeat(i)))
        .collect();
    let flow_keys = format!(
        "{{{}}}",
        (0..90_000)
            .map(|i| format!("k{i}: 1"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    vec![
        (
            "garbage",
            noise(FILE_MAX_BYTES, b" \n\t:-[]{},\"'?&*!|>#%@`abc~\\"),
        ),
        (
            "random bytes",
            noise(FILE_MAX_BYTES, &(0..=255).collect::<Vec<u8>>()),
        ),
        (
            "printable noise",
            noise(FILE_MAX_BYTES, &(0x20..0x7f).collect::<Vec<u8>>()),
        ),
        ("deep flow [", "[".repeat(FILE_MAX_BYTES).into_bytes()),
        ("deep flow {", "{".repeat(FILE_MAX_BYTES).into_bytes()),
        ("deep block seq", fill("- ").into_bytes()),
        ("deep block map", block_nest.into_bytes()),
        ("long scalars", fill(&format!("k: {scalar}\n")).into_bytes()),
        (
            "long values in a rule",
            exec_rule(&format!(
                "match:\n  process.name: [{}]\n",
                big_list.join(", ")
            ))
            .into_bytes(),
        ),
        ("duplicate keys", fill("aaaa: 1\n").into_bytes()),
        (
            "many unique keys",
            (exec_rule("")
                + &(0..60_000)
                    .map(|i| format!("k{i}: 1\n"))
                    .collect::<String>())
                .into_bytes(),
        ),
        ("flow map of 100k keys", flow_keys.into_bytes()),
        ("alias bomb", laughs.into_bytes()),
        ("anchors", fill("- &a x\n").into_bytes()),
        ("aliases", fill("- *a\n").into_bytes()),
        ("tags", fill("- !!str a\n").into_bytes()),
        ("local tags", fill("- !x a\n").into_bytes()),
        ("directives", fill("%YAML 1.2\n---\na: 1\n").into_bytes()),
        ("complex keys", fill("? a\n: b\n").into_bytes()),
        ("merge keys", fill("<<: {a: 1}\n").into_bytes()),
        ("nulls", fill("a: ~\n").into_bytes()),
        ("empty documents", fill("---\n").into_bytes()),
        ("documents over the limit", fill("---\na: 1\n").into_bytes()),
        ("nul at the end", ctrl),
        ("bom", format!("\u{feff}{}", exec_rule("")).into_bytes()),
        ("crlf", exec_rule("").replace('\n', "\r\n").into_bytes()),
        ("lone cr", exec_rule("").replace('\n', "\r").into_bytes()),
        (
            "regexes near the size limit",
            near_limit_regexes.into_bytes(),
        ),
        ("regexes over the size limit", too_big_regexes.into_bytes()),
        ("wide rules", wide_rules.into_bytes()),
        (
            "deep combinators",
            exec_rule(&format!(
                "match: {}{{process.pid: 1}}{}\n",
                "{all: [".repeat(7),
                "]}".repeat(7)
            ))
            .into_bytes(),
        ),
        (
            "long lines of indicators",
            fill("? - [ { ? & * ! | > # ").into_bytes(),
        ),
        (
            "unterminated quotes",
            fill("a: \"xxxxxxxxxxxxxxxx\n").into_bytes(),
        ),
        (
            "escapes",
            fill("a: \"\\u0000\\x1b[31m\\U0010FFFF\"\n").into_bytes(),
        ),
        ("over the size limit", vec![b'a'; FILE_MAX_BYTES + 1]),
    ]
}

#[test]
fn hostile_inputs_end_with_findings_in_bounded_time() {
    let started = Instant::now();
    for (name, bytes) in inputs() {
        assert!(
            bytes.len() <= FILE_MAX_BYTES + 1,
            "{name}: {} bytes",
            bytes.len()
        );
        for source in [Source::Local, Source::PackagedPack] {
            let t = Instant::now();
            let parsed = parse_file(source, "execution/LNX-EXEC-0001.yaml", &bytes);
            let elapsed = t.elapsed();
            println!(
                "{name:32} {source:?}: {elapsed:?}, {} findings, {} dropped, {} documents",
                parsed.diagnostics().len(),
                parsed.dropped_findings(),
                parsed.documents().len()
            );
            assert!(elapsed < BOUND, "{name}: {elapsed:?}");
            assert!(parsed.diagnostics().len() <= 100, "{name}");
            for d in parsed.diagnostics() {
                assert!(d.message().len() <= 400, "{name}: {}", d.message());
                assert!(d.key_path().len() <= 2000, "{name}");
                assert!(
                    !d.message().chars().any(char::is_control),
                    "{name}: {}",
                    d.message()
                );
            }
        }
    }
    println!("total: {:?}", started.elapsed());
}

#[test]
fn hostile_inputs_fail_with_the_expected_first_code() {
    // The first finding says what is wrong with each input, so a parser
    // that rejects it for another reason fails here.
    let expected = [
        ("garbage", Code::R002),
        ("random bytes", Code::R001),
        ("printable noise", Code::R011),
        ("deep flow [", Code::R002),
        ("deep flow {", Code::R002),
        ("deep block seq", Code::R005),
        ("deep block map", Code::R005),
        ("long scalars", Code::R004),
        ("long values in a rule", Code::R022),
        ("duplicate keys", Code::R004),
        ("many unique keys", Code::R009),
        ("flow map of 100k keys", Code::R006),
        ("alias bomb", Code::R003),
        ("anchors", Code::R003),
        ("aliases", Code::R002),
        ("tags", Code::R003),
        ("local tags", Code::R003),
        ("directives", Code::R003),
        ("complex keys", Code::R003),
        ("merge keys", Code::R003),
        ("nulls", Code::R003),
        ("empty documents", Code::R006),
        ("documents over the limit", Code::R005),
        ("nul at the end", Code::R001),
        ("bom", Code::R001),
        ("regexes near the size limit", Code::R025),
        ("regexes over the size limit", Code::R025),
        ("deep combinators", Code::R026),
        ("long lines of indicators", Code::R003),
        ("unterminated quotes", Code::R002),
        ("escapes", Code::R004),
        ("over the size limit", Code::R001),
    ];
    let inputs = inputs();
    assert_eq!(inputs.len(), expected.len() + 3);
    for (name, bytes) in inputs {
        let Some(&(_, code)) = expected.iter().find(|(n, _)| *n == name) else {
            assert!(matches!(name, "crlf" | "lone cr" | "wide rules"), "{name}");
            continue;
        };
        let parsed = parse_file(Source::Local, "t.rules.yaml", &bytes);
        assert_eq!(
            parsed.diagnostics().first().map(|d| d.code()),
            Some(code),
            "{name}"
        );
    }
}

#[test]
fn hostile_inputs_are_errors_except_the_line_end_cases() {
    for (name, bytes) in inputs() {
        let parsed = parse_file(Source::Local, "t.rules.yaml", &bytes);
        let valid = matches!(name, "crlf" | "lone cr" | "wide rules");
        assert_eq!(
            !parsed.has_errors(),
            valid,
            "{name}: {:?}",
            parsed.diagnostics().first()
        );
    }
}

#[test]
fn a_rule_set_of_hostile_files_stays_bounded() {
    let inputs = inputs();
    let names: Vec<String> = (0..inputs.len())
        .map(|i| format!("f{i:02}.rules.yaml"))
        .collect();
    let files: Vec<RuleFile<'_>> = inputs
        .iter()
        .zip(&names)
        .map(|((_, bytes), path)| RuleFile {
            source: Source::Local,
            path,
            bytes,
        })
        .collect();
    let t = Instant::now();
    let set = load_rule_set(&files);
    println!(
        "rule set of {} hostile files: {:?}",
        files.len(),
        t.elapsed()
    );
    assert!(t.elapsed() < BOUND * 4);
    // Only the valid files load; their ids do not collide.
    assert_eq!(set.rules().len(), 1 + 256);
    assert!(set.skipped_files().len() >= inputs.len() - 3);
    assert!(set.diagnostics().iter().any(|d| d.code() == Code::R014));
    let _ = HEAD;
}
