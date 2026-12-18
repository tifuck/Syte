//! Scanning (YARA.md sections 4 to 6) end to end on temp files: match,
//! no match, skips by type and size, timeouts, the result caps and
//! shared rule sets. Rules and files are generated here; the EICAR test
//! string is assembled at run time so the source never holds it in one
//! piece.

#![cfg(test)]

mod ioc_common;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ioc_common::TempDir;
use sha2::Digest;
use syte_common::Sha256;
use syte_engine::ioc::{FileIdentity, FileKind, NotChecked, open_regular};
use syte_engine::yara::limits::{
    HITS_MAX, MATCHES_PER_PATTERN_MAX, META_PER_RULE_MAX, META_TEXT_MAX_BYTES,
};
use syte_engine::yara::{
    ContentType, MetaValue, RuleHit, RuleSource, ScanLimits, Skip, YaraRules, YaraScanner,
    YaraVerdict, compile,
};

/// The EICAR test string's signature part.
fn eicar_marker() -> String {
    ["EICAR-STANDARD-", "ANTIVIRUS-TEST-", "FILE"].concat()
}

fn rules(name: &str, text: &str) -> YaraRules {
    compile(&[RuleSource {
        name,
        bytes: text.as_bytes(),
    }])
    .unwrap()
}

fn demo_rules() -> YaraRules {
    let m = eicar_marker();
    rules(
        "demo.yar",
        &format!(
            "rule eicar_test {{\n\
               meta:\n\
                 author = \"in-house\"\n\
                 score = 75\n\
                 ratio = 0.5\n\
                 live = false\n\
                 raw = \"\\xff\\x01\"\n\
               strings: $a = \"{m}\"\n\
               condition: $a\n\
             }}\n\
             private rule hidden {{ strings: $a = \"{m}\" condition: $a }}\n\
             rule never {{ strings: $a = \"never-present\" condition: $a }}\n"
        ),
    )
}

fn scan(rules: &YaraRules, limits: ScanLimits, path: &Path) -> YaraVerdict {
    let opened = open_regular(path).unwrap();
    let mut scanner = YaraScanner::new(rules, limits).unwrap();
    scanner.scan(path, opened.file())
}

fn sha256(bytes: &[u8]) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(bytes).into())
}

fn hit_names(verdict: &YaraVerdict) -> Vec<String> {
    match verdict {
        YaraVerdict::Matched { hits, .. } => hits.iter().map(|h| h.rule().to_owned()).collect(),
        other => panic!("not a match: {other:?}"),
    }
}

#[test]
fn a_match_names_the_rule_its_metadata_digest_and_generation() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-match");
    let content = format!("#!/bin/sh\n# {}\n", eicar_marker());
    let path = dir.file("dropper.sh", content.as_bytes());
    let verdict = scan(&rules, ScanLimits::default(), &path);
    let identity = FileIdentity::of(&std::fs::File::open(&path).unwrap()).unwrap();
    let YaraVerdict::Matched {
        digest,
        identity: seen,
        generation,
        hits,
        more,
    } = &verdict
    else {
        panic!("{verdict:?}");
    };
    assert_eq!(*digest, sha256(content.as_bytes()));
    assert_eq!(*seen, identity);
    assert_eq!(*generation, rules.generation());
    assert_eq!(*more, 0);
    assert_eq!(hits.len(), 1, "the private rule is never named");
    let hit: &RuleHit = &hits[0];
    assert_eq!((hit.namespace(), hit.rule()), ("demo", "eicar_test"));
    let meta: Vec<(&str, &MetaValue)> = hit.metadata().iter().map(|(k, v)| (&**k, v)).collect();
    assert_eq!(
        meta,
        [
            ("author", &MetaValue::Text("in-house".into())),
            ("score", &MetaValue::Integer(75)),
            ("ratio", &MetaValue::Float(0.5)),
            ("live", &MetaValue::Bool(false)),
            ("raw", &MetaValue::Text("\\u{fffd}\\u{1}".into())),
        ]
    );
    assert_eq!(verdict.to_string(), "matched 1 rules");
}

#[test]
fn no_match_is_clean_with_the_digest() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-clean");
    let content = b"#!/bin/sh\necho hello\n";
    let path = dir.file("hello.sh", content);
    let verdict = scan(&rules, ScanLimits::default(), &path);
    let identity = FileIdentity::of(&std::fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(
        verdict,
        YaraVerdict::Clean {
            digest: sha256(content),
            identity,
            generation: rules.generation(),
        }
    );
    assert_eq!(verdict.to_string(), "clean");
}

#[test]
fn elf_files_and_script_names_are_scanned() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-targets");
    let mut elf = b"\x7FELF\x02\x01\x01\0".to_vec();
    elf.extend_from_slice(eicar_marker().as_bytes());
    for (name, content) in [
        ("libdemo.so.1", elf),
        (
            "tool.PY",
            format!("print('{}')", eicar_marker()).into_bytes(),
        ),
    ] {
        let path = dir.file(name, &content);
        assert_eq!(
            hit_names(&scan(&rules, ScanLimits::default(), &path)),
            ["eicar_test"],
            "{name}"
        );
    }
}

#[test]
fn other_files_and_media_are_skipped_by_type() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-skip-type");
    let marker = eicar_marker();
    let text = dir.file("notes.txt", marker.as_bytes());
    let png = dir.file(
        "image.sh",
        &[b"\x89PNG\r\n\x1A\n", marker.as_bytes()].concat(),
    );
    let empty = dir.file("empty", b"");
    for (path, kind) in [
        (&text, ContentType::Other),
        (&png, ContentType::Media),
        (&empty, ContentType::Other),
    ] {
        let verdict = scan(&rules, ScanLimits::default(), path);
        assert_eq!(verdict, YaraVerdict::Skipped(Skip::NotTarget(kind)));
    }
    assert_eq!(
        scan(&rules, ScanLimits::default(), &png).to_string(),
        "skipped: not a target (Media)"
    );
}

#[test]
fn targets_over_the_size_limit_are_skipped() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-skip-size");
    let content = format!("#!/bin/sh\n# {}\n", eicar_marker());
    let path = dir.file("big.sh", content.as_bytes());
    let size = content.len() as u64;
    let limits = |max_bytes| ScanLimits {
        max_bytes,
        ..ScanLimits::default()
    };
    let verdict = scan(&rules, limits(size - 1), &path);
    assert_eq!(
        verdict,
        YaraVerdict::Skipped(Skip::TooLarge {
            size,
            max: size - 1
        })
    );
    assert_eq!(
        verdict.to_string(),
        format!("skipped: too large ({size} bytes, limit {})", size - 1)
    );
    assert_eq!(
        hit_names(&scan(&rules, limits(size), &path)),
        ["eicar_test"]
    );
}

#[test]
fn a_scan_over_its_time_is_a_timeout_not_clean() {
    let rules = rules(
        "slow.yar",
        "rule slow { condition: for any i in (0..10000000000): (i == -1) }",
    );
    let dir = TempDir::new("yara-timeout");
    let content = b"#!/bin/sh\necho slow\n";
    let path = dir.file("slow.sh", content);
    let limits = ScanLimits {
        timeout: Duration::from_secs(1),
        ..ScanLimits::default()
    };
    let start = Instant::now();
    let verdict = scan(&rules, limits, &path);
    let took = start.elapsed();
    assert_eq!(
        verdict,
        YaraVerdict::TimedOut {
            digest: Some(sha256(content)),
            generation: rules.generation(),
        }
    );
    assert_eq!(verdict.to_string(), "timed out");
    // YARA-X checks its timeout once per second.
    assert!(took < Duration::from_secs(3), "{took:?}");

    // No time at all: the hash does not start.
    let none = ScanLimits {
        timeout: Duration::ZERO,
        ..ScanLimits::default()
    };
    assert_eq!(
        scan(&rules, none, &path),
        YaraVerdict::TimedOut {
            digest: None,
            generation: rules.generation(),
        }
    );
    // An unrepresentable deadline is one already passed.
    let forever = ScanLimits {
        timeout: Duration::MAX,
        ..ScanLimits::default()
    };
    assert!(matches!(
        scan(&rules, forever, &path),
        YaraVerdict::TimedOut { digest: None, .. }
    ));
}

#[test]
fn matched_rules_and_metadata_are_capped() {
    let m = eicar_marker();
    let count = HITS_MAX + 4;
    let meta: String = (0..META_PER_RULE_MAX + 3)
        .map(|i| format!("k{i} = \"{}\"\n", "v".repeat(300)))
        .collect();
    let text: String = (0..count)
        .map(|i| format!("rule r{i:02} {{ meta: {meta} strings: $a = \"{m}\" condition: $a }}\n"))
        .collect();
    let rules = rules("many.yar", &text);
    let dir = TempDir::new("yara-caps");
    let path = dir.file("x.sh", m.as_bytes());
    let verdict = scan(&rules, ScanLimits::default(), &path);
    let YaraVerdict::Matched { hits, more, .. } = &verdict else {
        panic!("{verdict:?}");
    };
    assert_eq!((hits.len(), *more), (HITS_MAX, 4));
    assert_eq!(verdict.to_string(), format!("matched {count} rules"));
    let metadata = hits[0].metadata();
    assert_eq!(metadata.len(), META_PER_RULE_MAX);
    assert_eq!(
        metadata[0].1,
        MetaValue::Text(format!("{}...", "v".repeat(META_TEXT_MAX_BYTES)).into())
    );
}

#[test]
fn pattern_counts_stop_at_the_match_cap() {
    let rules = rules(
        "count.yar",
        &format!(
            "rule at_cap {{ strings: $a = \"abc\" condition: #a == {MATCHES_PER_PATTERN_MAX} }}\n\
             rule over_cap {{ strings: $a = \"abc\" condition: #a > {MATCHES_PER_PATTERN_MAX} }}\n"
        ),
    );
    let dir = TempDir::new("yara-count");
    let path = dir.file(
        "x.sh",
        "abc ".repeat(MATCHES_PER_PATTERN_MAX * 2).as_bytes(),
    );
    assert_eq!(
        hit_names(&scan(&rules, ScanLimits::default(), &path)),
        ["at_cap"]
    );
}

#[test]
fn a_directory_is_not_checked() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-dir");
    let file = std::fs::File::open(dir.path()).unwrap();
    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
    let verdict = scanner.scan(dir.path(), &file);
    assert_eq!(
        verdict,
        YaraVerdict::NotChecked(NotChecked::NotRegular(FileKind::Directory))
    );
    assert_eq!(
        verdict.to_string(),
        "not checked: not a regular file (Directory)"
    );
}

#[test]
fn one_rule_set_serves_scanners_on_several_threads() {
    let rules = Arc::new(demo_rules());
    let dir = TempDir::new("yara-threads");
    let content = format!("#!/bin/sh\n# {}\n", eicar_marker());
    let path = dir.file("x.sh", content.as_bytes());
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let rules = Arc::clone(&rules);
                let path = &path;
                s.spawn(move || {
                    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
                    let opened = open_regular(path).unwrap();
                    (0..3)
                        .map(|_| hit_names(&scanner.scan(path, opened.file())))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for worker in workers {
            for names in worker.join().unwrap() {
                assert_eq!(names, ["eicar_test"]);
            }
        }
    });
}

#[test]
fn a_scanner_is_reused_across_files_of_different_sizes() {
    let rules = demo_rules();
    let dir = TempDir::new("yara-reuse");
    let marker = eicar_marker();
    let big = dir.file(
        "big.sh",
        format!("#!/bin/sh\n{}\n# {marker}\n", "#".repeat(1 << 20)).as_bytes(),
    );
    let small = dir.file("small.sh", b"#!/bin/sh\n");
    let mut scanner = YaraScanner::new(&rules, ScanLimits::default()).unwrap();
    let mut run = |path: &Path| scanner.scan(path, open_regular(path).unwrap().file());
    assert_eq!(hit_names(&run(&big)), ["eicar_test"]);
    // The smaller file does not see the bigger one's bytes.
    assert!(matches!(run(&small), YaraVerdict::Clean { .. }));
    assert!(format!("{scanner:?}").starts_with("YaraScanner { rules: YaraRules {"));
}
