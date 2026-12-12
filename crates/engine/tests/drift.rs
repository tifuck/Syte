//! The code tables match RULES.md: validation codes (11.2), field names
//! (section 4) and limits (section 10). A spec edit without a code edit,
//! or the other way round, fails here.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;

use antimalware_engine::rules::limits::Limit;
use antimalware_engine::rules::{Code, Field, Level, RESERVED_FIELDS};
use common::read_doc;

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

/// The cells of every table row of `text` (header and separator rows
/// included).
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
fn codes_match_rules_md_11_2() {
    let spec = read_doc("RULES.md");
    let codes = section(&spec, "### 11.2 Codes");
    let mut found = Vec::new();
    for row in rows(codes) {
        let [code, condition] = row.as_slice() else {
            continue;
        };
        if code.len() == 4 && (code.starts_with('R') || code.starts_with('W')) {
            found.push((code.clone(), condition.clone()));
        }
    }
    let ours: Vec<(String, String)> = Code::ALL
        .iter()
        .map(|c| (c.as_str().to_owned(), c.condition().to_owned()))
        .collect();
    assert_eq!(ours, found);
    for code in Code::ALL {
        let warning = code.as_str().starts_with('W');
        assert_eq!(code.level() == Level::Warning, warning, "{code}");
    }
}

/// The backticked words of a table cell.
fn ticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// Every field name RULES.md section 4 defines: the first column of its
/// field tables, with the lineage prefixes and the `<id>` and `<set>`
/// placeholders of 4.7 expanded. Returns (fields, reserved fields).
fn spec_fields(spec: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let four = section(spec, "## 4. Field reference");
    let mut fields = BTreeSet::new();
    let mut reserved = BTreeSet::new();
    let ids = [
        "uid", "euid", "suid", "fsuid", "gid", "egid", "sgid", "fsgid",
    ];
    let sets = ["effective", "permitted", "inheritable", "ambient"];
    for sub in four.split("\n### ").skip(1) {
        let title = sub.lines().next().unwrap_or_default();
        let table = rows(sub);
        let header = table.first().map(|r| r[0].clone()).unwrap_or_default();
        if title.starts_with("4.6") {
            let prefixes: Vec<String> = table
                .iter()
                .filter(|r| r[0].starts_with('`') && r[0].ends_with(".`"))
                .flat_map(|r| ticked(&r[0]))
                .collect();
            for row in &table {
                let names = ticked(&row[0]);
                let [name] = names.as_slice() else { continue };
                if name.ends_with('.') {
                    continue;
                } else if name.contains('.') {
                    // `target.key`, `target.pid`: listed in full.
                    fields.insert(name.clone());
                } else if name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                    for prefix in &prefixes {
                        fields.insert(format!("{prefix}{name}"));
                    }
                }
            }
            continue;
        }
        if header != "Field" {
            continue;
        }
        let into = if title.starts_with("4.13") {
            &mut reserved
        } else {
            &mut fields
        };
        for row in table.iter().skip(2) {
            let names = ticked(&row[0]);
            // `(also `process.parent.`, ... `provenance`)`: the last word
            // completes the prefixes before it.
            let has_prefixes = names.iter().any(|n| n.ends_with('.'));
            let base = names.last().cloned().filter(|_| has_prefixes);
            let count = names.len() - usize::from(has_prefixes);
            for name in &names[..count] {
                if name.ends_with('.') {
                    // `(also `process.parent.`, ... `provenance`)`.
                    if let Some(base) = &base {
                        into.insert(format!("{name}{base}"));
                    }
                } else if let Some(stem) = name.strip_suffix("<id>") {
                    into.extend(ids.iter().map(|id| format!("{stem}{id}")));
                } else if let Some(stem) = name.strip_suffix("<set>") {
                    into.extend(sets.iter().map(|set| format!("{stem}{set}")));
                } else {
                    into.insert(name.clone());
                }
            }
        }
    }
    (fields, reserved)
}

#[test]
fn fields_match_rules_md_section_4() {
    let (fields, reserved) = spec_fields(&read_doc("RULES.md"));
    let ours: BTreeSet<String> = Field::ALL.iter().map(|f| f.name().to_owned()).collect();
    assert_eq!(ours, fields, "Field::ALL vs RULES.md section 4");
    let ours_reserved: BTreeSet<String> = RESERVED_FIELDS
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .collect();
    assert_eq!(ours_reserved, reserved, "RESERVED_FIELDS vs RULES.md 4.13");
}

#[test]
fn field_classes_match_rules_md_section_4() {
    // The class column of every row that names one field in full.
    let spec = read_doc("RULES.md");
    let four = section(&spec, "## 4. Field reference");
    let mut checked = 0;
    let field_rows = four.split("\n### ").flat_map(|sub| {
        let table = rows(sub);
        let header = table.first().map(|r| r[0].clone()).unwrap_or_default();
        let keep = header == "Field" || header == "Lineage field";
        table.into_iter().skip(2).filter(move |_| keep)
    });
    for row in field_rows {
        let names = ticked(row.first().map(String::as_str).unwrap_or_default());
        let [name] = names.as_slice() else { continue };
        // Lineage fields (4.6) are listed without their prefix.
        let Some(field) =
            Field::from_name(name).or_else(|| Field::from_name(&format!("process.parent.{name}")))
        else {
            continue;
        };
        let Some(class_cell) = row.iter().skip(1).find(|c| {
            let first = ticked(c).into_iter().next().unwrap_or_default();
            [
                "text", "path", "args", "int", "uid", "gid", "bool", "enum", "ip", "port",
                "file_id", "proc_key",
            ]
            .contains(&first.as_str())
        }) else {
            continue;
        };
        let class = ticked(class_cell).into_iter().next().unwrap_or_default();
        assert_eq!(field.class().name(), class, "{name}");
        checked += 1;
    }
    assert!(checked >= 70, "{checked}");
}

#[test]
fn limits_match_rules_md_section_10() {
    let spec = read_doc("RULES.md");
    let table = section(&spec, "## 10. Limits");
    let found: Vec<(String, String)> = rows(table)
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
