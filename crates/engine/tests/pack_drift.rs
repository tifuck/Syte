//! The code, limit, kind and format tables match PACKS.md, and the format
//! versions the pack module accepts are the ones the content parsers
//! read. A specification edit without a code edit, or the other way
//! round, fails here.
#![cfg(test)]

use antimalware_engine::ioc::{self, parse_list};
use antimalware_engine::pack::limits::Limit;
use antimalware_engine::pack::{Code, ContentKind};
use antimalware_engine::rules::{self, Source, parse_file};

fn spec() -> String {
    let path = format!(
        "{}/../../docs/architecture/PACKS.md",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path}: {err}"))
}

/// The text of section `heading` up to the next heading of the same level.
fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let start = text
        .find(heading)
        .unwrap_or_else(|| panic!("no section {heading}"));
    let level = heading.split(' ').next().unwrap_or_default();
    let rest = &text[start + heading.len()..];
    let end = rest.find(&format!("\n{level} ")).unwrap_or(rest.len());
    &rest[..end]
}

/// The cells of every table row of `text`, without header and separator.
fn rows(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            l.trim_matches('|')
                .split(" | ")
                .map(|c| c.trim().to_owned())
                .collect()
        })
        .collect()
}

#[test]
fn codes_match_packs_md_7_3() {
    let spec = spec();
    let found: Vec<(String, String)> = rows(section(&spec, "### 7.3 Codes"))
        .into_iter()
        .map(|row| (row[0].clone(), row[1].clone()))
        .collect();
    let ours: Vec<(String, String)> = Code::ALL
        .iter()
        .map(|c| (c.as_str().to_owned(), c.condition().to_owned()))
        .collect();
    assert_eq!(ours, found);
    for code in Code::ALL {
        assert_eq!(code.to_string(), code.as_str());
    }
}

#[test]
fn limits_match_packs_md_7_1() {
    let spec = spec();
    let found: Vec<(String, String)> = rows(section(&spec, "### 7.1 Limits"))
        .into_iter()
        .map(|row| (row[0].clone(), row[1].clone()))
        .collect();
    let ours: Vec<(String, String)> = Limit::ALL
        .iter()
        .map(|l| (l.name().to_owned(), l.value()))
        .collect();
    assert_eq!(ours, found);
}

#[test]
fn kinds_match_packs_md_2_2_and_4_2() {
    let spec = spec();
    let kinds: Vec<(String, String, String, usize)> = rows(section(&spec, "### 2.2 Content kinds"))
        .into_iter()
        .map(|row| {
            let form = row[3].trim_matches('`').to_owned();
            let depth = form.split('/').count();
            (row[0].clone(), row[1].clone(), form, depth)
        })
        .collect();
    let ours: Vec<_> = ContentKind::ALL
        .iter()
        .map(|k| (format!("`{}`", k.name()), format!("`{}/`", k.name())))
        .collect();
    assert_eq!(
        kinds
            .iter()
            .map(|k| (k.0.clone(), k.1.clone()))
            .collect::<Vec<_>>(),
        ours
    );
    for (kind, (_, _, form, depth)) in ContentKind::ALL.iter().zip(&kinds) {
        assert!(form.ends_with(kind.suffix()), "{form}");
        assert_eq!(kind.depth(), *depth, "{form}");
    }

    let reads: Vec<(String, String)> = rows(section(&spec, "### 4.2 Content format versions"))
        .into_iter()
        .map(|row| (row[0].clone(), row[1].clone()))
        .collect();
    let ours: Vec<(String, String)> = ContentKind::ALL
        .iter()
        .map(|k| {
            let reads = k
                .supported_format()
                .map_or_else(|| "none yet".to_owned(), |n| n.to_string());
            (format!("`{}`", k.name()), reads)
        })
        .collect();
    assert_eq!(ours, reads);
}

#[test]
fn the_rule_parser_reads_the_behavior_format() {
    let rule = |format: u32| {
        format!(
            "format: {format}\nid: LOCAL-T\ntitle: T\ndescription: D\nfalse_positives: [none]\nseverity: low\nconfidence: low\nevent: process.exec\n"
        )
    };
    let version = ContentKind::Behavior.supported_format().unwrap();
    let ok = parse_file(Source::Local, "t.rules.yaml", rule(version).as_bytes());
    assert!(!ok.has_errors(), "{:?}", ok.diagnostics());
    let newer = parse_file(Source::Local, "t.rules.yaml", rule(version + 1).as_bytes());
    assert_eq!(newer.diagnostics()[0].code(), rules::Code::R008);
}

#[test]
fn the_list_parser_reads_the_ioc_format() {
    let list = |format: u32| {
        format!(
            "#ioc-list {format}\n#type: ip\n#id: local-t\n#source: in-house\n#license: MIT\n192.0.2.1\n"
        )
    };
    let version = ContentKind::Ioc.supported_format().unwrap();
    let ok = parse_list(Source::Local, "t.ioc.txt", list(version).as_bytes());
    assert!(!ok.has_errors(), "{:?}", ok.diagnostics());
    let newer = parse_list(Source::Local, "t.ioc.txt", list(version + 1).as_bytes());
    assert_eq!(newer.diagnostics()[0].code(), ioc::Code::I004);
}

#[test]
fn the_watchlist_format_is_the_one_the_repository_uses() {
    // The watchlist parser is P3.4.1; until then the pack's files say
    // which version they use.
    let version = ContentKind::Fim.supported_format().unwrap();
    let dir = format!("{}/../../rules/fim", env!("CARGO_MANIFEST_DIR"));
    for name in ["sensitive.yaml", "system.yaml"] {
        let text = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        assert!(
            text.lines().any(|l| l == format!("format: {version}")),
            "{name}"
        );
    }
    assert_eq!(ContentKind::Yara.supported_format(), None);
}
