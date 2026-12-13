//! Every pack code of PACKS.md 7.3 at its position.
#![cfg(test)]

mod pack_common;

use antimalware_engine::pack::{AgentVersion, Code, PackEntry, verify_pack};
use pack_common::{Pack, agent, findings, insert_line, inventory_line, replace_line};

// The default pack's manifest: line 1 magic, 2 `pack`, 3 `version`,
// 4 `min_agent`, 5 `created`, 6 `format_ioc`, 7 `format_fim`, 8 blank,
// 9 `fim/system.yaml` (10 bytes), 10 `ioc/a.ioc.txt` (12 bytes). An
// inventory line has its size at column 66 and, for two-digit sizes, its
// path at column 69.

#[test]
fn the_default_pack_verifies() {
    let pack = Pack::new();
    let verified = pack.verify().unwrap();
    assert_eq!(verified.manifest().pack(), "default");
    assert_eq!(verified.manifest().version(), 7);
}

#[test]
fn p001_manifest_bytes() {
    let pack = Pack::new();
    let entries = pack.entries();
    assert_eq!(
        findings(verify_pack(None, &entries, agent())),
        [(Code::P001, 0, 0)]
    );
    let text = pack.manifest();
    let cases = [
        // CR after `#version: 7`.
        (text.replacen("#version: 7\n", "#version: 7\r\n", 1), 3, 12),
        (text.replacen("#pack: default", "#pack:\tdefault", 1), 2, 7),
        (insert_line(&text, 8, "# caf\u{e9}"), 8, 6),
        (insert_line(&text, 8, "\0"), 8, 1),
        (
            insert_line(&text, 8, &format!("# {}", "x".repeat(511))),
            8,
            513,
        ),
    ];
    for (manifest, line, column) in cases {
        assert_eq!(
            findings(pack.verify_with(&manifest)),
            [(Code::P001, line, column)],
            "{manifest}"
        );
    }
    let big = format!("{text}{}", "#\n".repeat(1 << 19));
    assert_eq!(findings(pack.verify_with(&big)), [(Code::P001, 0, 0)]);
}

#[test]
fn p002_magic_line() {
    let pack = Pack::new();
    let text = pack.manifest();
    for first in [
        "hello",
        "",
        "#pack-manifest",
        "#pack-manifest 1 ",
        " #pack-manifest 1",
        "#pack-manifest x",
        "#pack-manifest 01",
        "#ioc-list 1",
    ] {
        let manifest = replace_line(&text, 1, Some(first));
        assert_eq!(
            findings(pack.verify_with(&manifest)),
            [(Code::P002, 1, 1)],
            "{first:?}"
        );
    }
    assert_eq!(findings(pack.verify_with("")), [(Code::P002, 1, 1)]);
    assert_eq!(findings(pack.verify_with("\n")), [(Code::P002, 1, 1)]);
}

#[test]
fn p003_manifest_format_version() {
    let pack = Pack::new();
    // Reported once: the rest is not read, garbage included.
    let manifest = replace_line(&pack.manifest(), 1, Some("#pack-manifest 2")) + "garbage\n";
    let error = pack.verify_with(&manifest).unwrap_err();
    assert_eq!(error.diagnostics().len(), 1);
    assert!(error.diagnostics()[0].message().contains("\"2\""));
    assert_eq!(findings(pack.verify_with(&manifest)), [(Code::P003, 1, 16)]);
}

#[test]
fn p004_header_lines() {
    let pack = Pack::new();
    let text = pack.manifest();
    assert_eq!(
        findings(pack.verify_with(&replace_line(&text, 2, Some("#pack:default")))),
        [(Code::P004, 2, 1), (Code::P005, 1, 1)]
    );
    assert_eq!(
        findings(pack.verify_with(&replace_line(&text, 5, Some("#created: 2026-12-13 ")))),
        [(Code::P004, 5, 1), (Code::P005, 1, 1)]
    );
    assert_eq!(
        findings(pack.verify_with(&replace_line(&text, 5, Some("#created:  2026-12-13")))),
        [(Code::P004, 5, 1), (Code::P005, 1, 1)]
    );
    assert_eq!(
        findings(pack.verify_with(&replace_line(&text, 5, Some("#created: ")))),
        [(Code::P004, 5, 1), (Code::P005, 1, 1)]
    );
    assert_eq!(
        findings(pack.verify_with(&insert_line(&text, 8, "#owner: me"))),
        [(Code::P004, 8, 2)]
    );
    assert_eq!(
        findings(pack.verify_with(&insert_line(&text, 8, "#version: 8"))),
        [(Code::P004, 8, 2)]
    );
    let error = pack
        .verify_with(&insert_line(&text, 8, "#version: 8"))
        .unwrap_err();
    assert!(error.diagnostics()[0].message().contains("line 3"));
    // After the blank line the header has ended.
    assert_eq!(
        findings(pack.verify_with(&insert_line(&text, 9, "#channel: beta"))),
        [(Code::P004, 9, 1)]
    );
    assert_eq!(
        findings(pack.verify_with(&format!("{text}#late: x\n"))),
        [(Code::P004, 11, 1)]
    );
}

#[test]
fn p005_required_keys() {
    for key in ["pack", "version", "min_agent", "created"] {
        let pack = Pack::new().unset(key);
        let error = pack.verify().unwrap_err();
        assert_eq!(findings(pack.verify()), [(Code::P005, 1, 1)], "{key}");
        assert!(
            error.diagnostics()[0]
                .message()
                .contains(&format!("`{key}`")),
            "{key}"
        );
    }
    let pack = Pack::new().unset("pack").unset("created");
    let error = pack.verify().unwrap_err();
    assert!(
        error.diagnostics()[0]
            .message()
            .ends_with("`pack`, `created`"),
        "{error}"
    );
}

#[test]
fn p006_header_values() {
    let cases = [
        ("pack", "Default", 2, 8),
        ("pack", "1pack", 2, 8),
        ("pack", &"a".repeat(33), 2, 8),
        ("version", "0", 3, 11),
        ("version", "07", 3, 11),
        ("version", "18446744073709551616", 3, 11),
        ("version", "-1", 3, 11),
        ("version", "+7", 3, 11),
        ("min_agent", "1.0", 4, 13),
        ("min_agent", "1.0.0.0", 4, 13),
        ("min_agent", "1.0.0-rc.1", 4, 13),
        ("min_agent", "1.00.0", 4, 13),
        ("created", "2026-13-01", 5, 11),
        ("created", "today", 5, 11),
        ("format_ioc", "x", 6, 14),
        ("format_ioc", "0", 6, 14),
        ("format_fim", "4294967296", 7, 14),
        ("channel", "Beta", 8, 11),
        ("channel", "-beta", 8, 11),
    ];
    for (key, value, line, column) in cases {
        let pack = Pack::new().set(key, value);
        assert_eq!(
            findings(pack.verify()),
            [(Code::P006, line, column)],
            "{key}: {value}"
        );
    }
    for (key, value) in [
        ("pack", "a"),
        ("pack", "gpl-content-2"),
        ("channel", "stable"),
        ("version", "18446744073709551615"),
        ("min_agent", "0.0.0"),
    ] {
        let mut pack = Pack::new().set(key, value);
        if key == "min_agent" {
            pack = pack.set("min_agent", value);
        }
        assert!(pack.verify().is_ok(), "{key}: {value}");
    }
    let long = "a".repeat(32);
    assert!(Pack::new().set("pack", &long).verify().is_ok());
}

#[test]
fn p007_format_keys_match_the_kinds() {
    // `format_fim` missing: reported at the first `fim` line.
    let pack = Pack::new().unset("format_fim");
    assert_eq!(findings(pack.verify()), [(Code::P007, 8, 1)]);
    // `format_yara` given without a `yara` file: at its key.
    let pack = Pack::new().set("format_yara", "1");
    assert_eq!(findings(pack.verify()), [(Code::P007, 8, 2)]);
    let pack = Pack::new().set("format_behavior", "1");
    assert_eq!(findings(pack.verify()), [(Code::P007, 8, 2)]);
}

#[test]
fn p008_content_format_versions() {
    let pack = Pack::new().set("format_fim", "2");
    let error = pack.verify().unwrap_err();
    assert!(error.diagnostics()[0].message().contains("reads 1"));
    assert_eq!(findings(pack.verify()), [(Code::P008, 7, 14)]);
    let pack = Pack::new().set("format_ioc", "2");
    assert_eq!(findings(pack.verify()), [(Code::P008, 6, 14)]);
    // No YARA content is read yet.
    let pack = Pack::new()
        .set("format_yara", "1")
        .file("yara/x.yar", b"rule x { condition: false }\n");
    let error = pack.verify().unwrap_err();
    assert!(error.diagnostics()[0].message().contains("none yet"));
    assert_eq!(findings(pack.verify()), [(Code::P008, 8, 15)]);
    let pack = Pack::new()
        .set("format_behavior", "2")
        .file("behavior/execution/LNX-EXEC-0001.yaml", b"x");
    assert_eq!(findings(pack.verify()), [(Code::P008, 8, 19)]);
}

#[test]
fn p009_minimum_agent_version() {
    let pack = Pack::new().set("min_agent", "1.0.1");
    let error = pack.verify().unwrap_err();
    assert_eq!(
        error.diagnostics()[0].message(),
        "the pack needs agent version 1.0.1 or later; this agent is 1.0.0"
    );
    assert_eq!(findings(pack.verify()), [(Code::P009, 4, 13)]);
    // A pre-release of 1.0.0 is older than 1.0.0.
    let pack = Pack::new();
    let manifest = pack.manifest();
    let rc = AgentVersion::parse("1.0.0-rc.1").unwrap();
    let result = verify_pack(Some(manifest.as_bytes()), &pack.entries(), rc);
    let error = result.clone().unwrap_err();
    assert!(
        error.diagnostics()[0]
            .message()
            .ends_with("1.0.0 (pre-release)")
    );
    assert_eq!(findings(result), [(Code::P009, 4, 13)]);
}

#[test]
fn p010_inventory_lines() {
    let pack = Pack::new();
    let text = pack.manifest();
    let fim = inventory_line("fim/system.yaml", b"format: 1\n");
    let cases = [
        ("nonsense".to_owned(), 1),
        (
            fim.to_uppercase()
                .replace("FIM/SYSTEM.YAML", "fim/system.yaml"),
            1,
        ),
        (fim.replacen(" 10 ", " 010 ", 1), 66),
        (fim.replacen(" 10 ", " ten ", 1), 66),
        (fim.replacen(" 10 ", " +10 ", 1), 66),
        (fim.replacen(" 10 ", "  10 ", 1), 66),
        (fim.replacen(' ', "0 ", 1), 1),
        (fim.replacen(" 10 fim/system.yaml", " 10", 1), 1),
    ];
    for (line, column) in cases {
        let manifest = replace_line(&text, 9, Some(&line));
        let found = findings(pack.verify_with(&manifest));
        assert_eq!(found[0], (Code::P010, 9, column as u32), "{line}");
    }
    // No inventory line at all.
    let pack = Pack {
        files: Vec::new(),
        ..Pack::new()
    }
    .unset("format_fim")
    .unset("format_ioc");
    assert_eq!(findings(pack.verify()), [(Code::P010, 0, 0)]);
}

#[test]
fn p011_inventory_paths() {
    let pack = Pack::new().file("fim/sub/x.yaml", b"x");
    // `fim/sub/x.yaml` sorts before `fim/system.yaml`: line 9, path at 68.
    assert_eq!(findings(pack.verify()), [(Code::P011, 9, 68)]);
    let pack = Pack::new().file("fim/x.txt", b"x");
    assert_eq!(findings(pack.verify()), [(Code::P011, 10, 68)]);
}

#[test]
fn p012_duplicate_paths() {
    let pack = Pack::new();
    let manifest = format!(
        "{}{}\n",
        pack.manifest(),
        inventory_line("fim/system.yaml", b"format: 1\n")
    );
    assert_eq!(
        findings(pack.verify_with(&manifest)),
        [(Code::P012, 11, 69)]
    );
}

#[test]
fn p013_inventory_order() {
    let pack = Pack::new();
    let text = pack.manifest();
    let fim = inventory_line("fim/system.yaml", b"format: 1\n");
    let ioc = inventory_line("ioc/a.ioc.txt", b"#ioc-list 1\n");
    let swapped = replace_line(&replace_line(&text, 9, Some(&ioc)), 10, Some(&fim));
    let error = pack.verify_with(&swapped).unwrap_err();
    assert!(
        error.diagnostics()[0]
            .message()
            .contains("\"ioc/a.ioc.txt\"")
    );
    assert_eq!(findings(pack.verify_with(&swapped)), [(Code::P013, 10, 69)]);
}

#[test]
fn p014_missing_file() {
    let pack = Pack::new();
    let manifest = pack.manifest();
    let entries: Vec<PackEntry<'_>> = pack
        .entries()
        .into_iter()
        .filter(|e| e.path != "fim/system.yaml")
        .collect();
    assert_eq!(
        findings(verify_pack(Some(manifest.as_bytes()), &entries, agent())),
        [(Code::P014, 9, 69)]
    );
}

#[test]
fn p015_unlisted_and_irregular_entries() {
    let pack = Pack::new().entry("fim/extra.yaml", Some(b"x"));
    let error = pack.verify().unwrap_err();
    assert_eq!(error.diagnostics()[0].path(), "fim/extra.yaml");
    assert_eq!(findings(pack.verify()), [(Code::P015, 0, 0)]);
    // A symlink, at an unlisted or a listed path.
    let pack = Pack::new().entry("fim/link.yaml", None);
    assert_eq!(findings(pack.verify()), [(Code::P015, 0, 0)]);
    let mut pack = Pack::new();
    let manifest = pack.manifest();
    pack.files.retain(|(p, _)| p != "fim/system.yaml");
    let pack = pack.entry("fim/system.yaml", None);
    let error = pack.verify_with(&manifest).unwrap_err();
    assert_eq!(error.diagnostics().len(), 1);
    assert_eq!(error.diagnostics()[0].code(), Code::P015);
    assert_eq!(error.diagnostics()[0].path(), "fim/system.yaml");
    // An entry given twice.
    let pack = Pack::new();
    let manifest = pack.manifest();
    let mut entries = pack.entries();
    entries.push(entries[0]);
    let error = verify_pack(Some(manifest.as_bytes()), &entries, agent()).unwrap_err();
    assert_eq!(error.diagnostics()[0].code(), Code::P015);
    assert!(error.diagnostics()[0].message().contains("twice"));
}

#[test]
fn p016_wrong_size() {
    let pack = Pack::new();
    let manifest = pack.manifest();
    let mut changed = pack;
    changed.files[0].1 = b"format: 10\n".to_vec();
    let error = changed.verify_with(&manifest).unwrap_err();
    assert!(error.diagnostics()[0].message().contains("is 11 bytes"));
    assert_eq!(
        findings(changed.verify_with(&manifest)),
        [(Code::P016, 9, 66)]
    );
}

#[test]
fn p017_wrong_digest() {
    let pack = Pack::new();
    let manifest = pack.manifest();
    let mut changed = pack;
    changed.files[0].1 = b"format: 2\n".to_vec();
    assert_eq!(
        findings(changed.verify_with(&manifest)),
        [(Code::P017, 9, 1)]
    );
}

#[test]
fn p018_limits() {
    let pack = Pack::new();
    let line = format!("{} {} fim/x.yaml", "0".repeat(64), (64 << 20) + 1);
    let manifest = format!("{}{line}\n", pack.manifest());
    let found = findings(pack.verify_with(&manifest));
    assert_eq!(found[0], (Code::P018, 11, 66));
    assert!(found.contains(&(Code::P014, 11, 75)), "{found:?}");
}
