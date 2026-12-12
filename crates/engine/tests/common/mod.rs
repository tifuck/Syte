//! Helpers shared by the rule parser tests.
#![cfg(test)]
#![allow(dead_code, reason = "each test binary uses a subset of the helpers")]

use antimalware_engine::rules::{Code, Diagnostic, Document, ParsedFile, Source, parse_file};

/// A valid local rule header: lines 1 to 7. Callers add the form from
/// line 8 on.
pub const HEAD: &str = "format: 1
id: LOCAL-T
title: T
description: D
false_positives: [none known]
severity: low
confidence: low
";

/// [`HEAD`] plus `event: process.exec` on line 8.
pub fn exec_rule(rest: &str) -> String {
    format!("{HEAD}event: process.exec\n{rest}")
}

pub fn local(text: &str) -> ParsedFile {
    parse_file(Source::Local, "t.rules.yaml", text.as_bytes())
}

/// The pack path of an `LNX-` id: `<tactic-dir>/<ID>.yaml`.
pub fn pack_path(id: &str) -> String {
    let tactic = id.split('-').nth(1).unwrap_or_default();
    let dir = match tactic {
        "INIT" => "initial-access",
        "EXEC" => "execution",
        "PERSIST" => "persistence",
        "PRIV" => "privilege-escalation",
        "EVADE" => "defense-evasion",
        "CRED" => "credential-access",
        "DISC" => "discovery",
        "LATMOV" => "lateral-movement",
        "COLLECT" => "collection",
        "C2" => "command-and-control",
        "EXFIL" => "exfiltration",
        "IMPACT" => "impact",
        _ => "unknown",
    };
    format!("{dir}/{id}.yaml")
}

pub fn pack(id: &str, text: &str) -> ParsedFile {
    parse_file(Source::PackagedPack, &pack_path(id), text.as_bytes())
}

/// The findings as (code, line, column).
pub fn findings(diags: &[Diagnostic]) -> Vec<(Code, u32, u32)> {
    diags
        .iter()
        .map(|d| {
            let (line, column) = d.position().map_or((0, 0), |p| (p.line(), p.column()));
            (d.code(), line, column)
        })
        .collect()
}

pub fn codes(parsed: &ParsedFile) -> Vec<(Code, u32, u32)> {
    findings(parsed.diagnostics())
}

/// Parses a local file that must be valid and returns its single rule.
pub fn rule(text: &str) -> antimalware_engine::rules::Rule {
    let parsed = local(text);
    assert!(!parsed.has_errors(), "{:#?}", parsed.diagnostics());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("expected one rule, got {other:?}"),
    }
}

/// The fenced ```yaml blocks of a markdown text, with the line each starts on.
pub fn yaml_blocks(markdown: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, line) in markdown.lines().enumerate() {
        match &mut current {
            None if line.trim_start() == "```yaml" => current = Some((index + 2, String::new())),
            None => {}
            Some(_) if line.trim_start() == "```" => blocks.extend(current.take()),
            Some((_, text)) => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    blocks
}

pub fn read_doc(relative: &str) -> String {
    let path = format!(
        "{}/../../docs/architecture/{relative}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path}: {err}"))
}
