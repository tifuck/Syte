//! The code and limit tables match IOC-LISTS.md, and its examples parse.
//! A specification edit without a code edit, or the other way round,
//! fails here.
#![cfg(test)]

use antimalware_engine::ioc::limits::Limit;
use antimalware_engine::ioc::{Code, parse_list};
use antimalware_engine::rules::{Level, Source};

fn spec() -> String {
    let path = format!(
        "{}/../../docs/architecture/IOC-LISTS.md",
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

/// The cells of every table row of `text`.
fn rows(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter(|l| l.starts_with('|'))
        .map(|l| {
            l.trim_matches('|')
                .split(" | ")
                .map(|c| c.trim().to_owned())
                .collect()
        })
        .collect()
}

#[test]
fn codes_match_ioc_lists_md_7_2() {
    let spec = spec();
    let found: Vec<(String, String)> = rows(section(&spec, "### 7.2 Codes"))
        .into_iter()
        .filter_map(|row| match row.as_slice() {
            [code, condition] if code.len() == 4 && code.starts_with('I') => {
                Some((code.clone(), condition.clone()))
            }
            _ => None,
        })
        .collect();
    let ours: Vec<(String, String)> = Code::ALL
        .iter()
        .map(|c| (c.as_str().to_owned(), c.condition().to_owned()))
        .collect();
    assert_eq!(ours, found);
    for code in Code::ALL {
        assert_eq!(
            code.level() == Level::Warning,
            code.as_str().starts_with("I1"),
            "{code}"
        );
    }
}

#[test]
fn limits_match_ioc_lists_md_6() {
    let spec = spec();
    let found: Vec<(String, String)> = rows(section(&spec, "## 6. Limits"))
        .into_iter()
        .skip(2)
        .map(|row| (row[0].clone(), row[1].clone()))
        .collect();
    let ours: Vec<(String, String)> = Limit::ALL
        .iter()
        .map(|l| (l.name().to_owned(), l.value()))
        .collect();
    assert_eq!(ours, found);
}

/// The fenced ```ioc blocks of a markdown text.
fn ioc_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in markdown.lines() {
        match &mut current {
            None if line == "```ioc" => current = Some(String::new()),
            None => {}
            Some(_) if line == "```" => blocks.extend(current.take()),
            Some(text) => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    blocks
}

#[test]
fn examples_parse() {
    let blocks = ioc_blocks(&spec());
    assert_eq!(blocks.len(), 2);
    let pack = parse_list(
        Source::PackagedPack,
        "example-hashes.ioc.txt",
        blocks[0].as_bytes(),
    );
    assert_eq!(pack.diagnostics(), &[], "{}", blocks[0]);
    assert_eq!(pack.len(), 2);
    let local = parse_list(Source::Local, "c2.ioc.txt", blocks[1].as_bytes());
    assert_eq!(local.diagnostics(), &[], "{}", blocks[1]);
    assert_eq!(local.len(), 4);
}
