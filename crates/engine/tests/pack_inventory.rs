//! What a verified pack holds, which files a pack may hold besides its
//! inventory, and the sequence verify, then parse (PACKS.md 2.3, 5.4, 8).
#![cfg(test)]

mod pack_common;

use antimalware_engine::ioc::IocSetBuilder;
use antimalware_engine::pack::{
    Code, ContentKind, MANIFEST_NAME, PackError, SIGNATURE_NAME, verify_pack,
};
use antimalware_engine::rules::{PackStatus, RuleSet, Source, load_rule_set};
use pack_common::{Pack, agent, findings, hex};

const RULE: &str = "format: 1
id: LNX-EXEC-0001
title: Shell with network sockets as standard input and output
description: A reverse shell.
false_positives: [none known]
severity: high
confidence: medium
event: process.exec
match:
  process.name: [sh, bash]
  process.stdin: net_socket
";

const LIST: &str = "#ioc-list 1
#type: sha256
#id: example-hashes
#source: in-house
#license: MIT OR Apache-2.0
0000000000000000000000000000000000000000000000000000000000000001
";

fn full_pack() -> Pack {
    Pack {
        files: vec![
            (
                "ioc/example-hashes.ioc.txt".to_owned(),
                LIST.as_bytes().to_vec(),
            ),
            (
                "behavior/execution/LNX-EXEC-0001.yaml".to_owned(),
                RULE.as_bytes().to_vec(),
            ),
            ("fim/system.yaml".to_owned(), b"format: 1\n".to_vec()),
        ],
        ..Pack::new()
    }
    .set("format_behavior", "1")
    .set("channel", "stable")
}

#[test]
fn a_verified_pack_holds_the_listed_files_in_inventory_order() {
    let pack = full_pack();
    let manifest = pack.manifest();
    let verified = verify_pack(Some(manifest.as_bytes()), &pack.entries(), agent()).unwrap();
    let files: Vec<(ContentKind, &str, &str)> = verified
        .files()
        .iter()
        .map(|f| (f.kind(), f.path(), f.relative_path()))
        .collect();
    assert_eq!(
        files,
        [
            (
                ContentKind::Behavior,
                "behavior/execution/LNX-EXEC-0001.yaml",
                "execution/LNX-EXEC-0001.yaml"
            ),
            (ContentKind::Fim, "fim/system.yaml", "system.yaml"),
            (
                ContentKind::Ioc,
                "ioc/example-hashes.ioc.txt",
                "example-hashes.ioc.txt"
            ),
        ]
    );
    assert_eq!(verified.files()[0].bytes(), RULE.as_bytes());
    let fim: Vec<&str> = verified
        .files_of(ContentKind::Fim)
        .map(|f| f.path())
        .collect();
    assert_eq!(fim, ["fim/system.yaml"]);
    assert_eq!(verified.files_of(ContentKind::Yara).count(), 0);

    let m = verified.manifest();
    assert_eq!(
        (
            m.pack(),
            m.channel(),
            m.version(),
            m.min_agent(),
            m.created()
        ),
        ("default", Some("stable"), 7, [1, 0, 0], "2026-12-13")
    );
    assert_eq!(m.format(ContentKind::Behavior), Some(1));
    assert_eq!(m.format(ContentKind::Ioc), Some(1));
    assert_eq!(m.format(ContentKind::Fim), Some(1));
    assert_eq!(m.format(ContentKind::Yara), None);
    assert_eq!(verified.digest().to_string(), hex(manifest.as_bytes()));

    let record = verified.record();
    assert_eq!(
        (record.pack(), record.version(), record.digest()),
        ("default", 7, verified.digest())
    );
    assert_eq!(Pack::new().verify().unwrap().manifest().channel(), None);
}

#[test]
fn the_digest_covers_the_exact_manifest_bytes() {
    let pack = Pack::new();
    let manifest = pack.manifest();
    let commented = format!("{manifest}# a comment\n");
    let a = pack.verify_with(&manifest).unwrap();
    let b = pack.verify_with(&commented).unwrap();
    assert_ne!(a.digest(), b.digest());
    assert_ne!(a.record(), b.record());
    // Without a final LF the manifest still verifies, as other bytes.
    let trimmed = manifest.trim_end_matches('\n');
    let c = pack.verify_with(trimmed).unwrap();
    assert_ne!(a.digest(), c.digest());
}

#[test]
fn documentation_and_the_root_files_need_no_listing() {
    let pack = Pack::new()
        .entry("behavior/README.md", Some(b"# Rules\n"))
        .entry("fim/notes.md", Some(b"notes\n"))
        .entry(MANIFEST_NAME, Some(b"whatever the loader read\n"))
        .entry(SIGNATURE_NAME, Some(b"untrusted comment: x\n"));
    assert!(pack.verify().is_ok());
    for path in [
        ".notes.md",
        "fim/.notes.md",
        ".git/README.md",
        "README.txt",
        "fim/README",
        "fim/pack.manifest",
        "behavior/x.yml",
        "LICENSE",
    ] {
        let pack = Pack::new().entry(path, Some(b"x"));
        assert_eq!(findings(pack.verify()), [(Code::P015, 0, 0)], "{path}");
    }
    let pack = Pack::new().entry("NOTES.md", None);
    assert_eq!(findings(pack.verify()), [(Code::P015, 0, 0)]);
}

#[test]
fn missing_extra_and_changed_files_are_all_reported_at_once() {
    let pack = full_pack();
    let manifest = pack.manifest();
    let mut tampered = full_pack();
    tampered.files[0].1[1] ^= 1; // ioc list: same size, other content
    tampered.files.remove(2); // fim/system.yaml missing
    let tampered = tampered.entry("fim/added.yaml", Some(b"format: 1\n"));
    let error = tampered.verify_with(&manifest).unwrap_err();
    let mut codes: Vec<(Code, &str)> = error
        .diagnostics()
        .iter()
        .map(|d| (d.code(), d.path()))
        .collect();
    codes.sort();
    assert_eq!(
        codes,
        [
            (Code::P014, MANIFEST_NAME),
            (Code::P015, "fim/added.yaml"),
            (Code::P017, MANIFEST_NAME)
        ]
    );
}

/// The loader's sequence of PACKS.md 8: verify, then parse the rule
/// files of the verified pack with the local files.
fn load(pack: &Pack, manifest: &str) -> Result<RuleSet, PackError> {
    let entries = pack.entries();
    let verified = verify_pack(Some(manifest.as_bytes()), &entries, agent())?;
    Ok(load_rule_set(&verified.rule_files(Source::PackagedPack)))
}

#[test]
fn verify_then_parse_loads_every_kind() {
    let pack = full_pack();
    let set = load(&pack, &pack.manifest()).unwrap();
    assert_eq!(set.pack(), PackStatus::Loaded);
    assert_eq!(set.rules()[0].id().as_str(), "LNX-EXEC-0001");
    assert_eq!(set.rules()[0].source(), Source::PackagedPack);
    assert_eq!(set.rules()[0].path(), "execution/LNX-EXEC-0001.yaml");
    assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());

    let manifest = pack.manifest();
    let entries = pack.entries();
    let verified = verify_pack(Some(manifest.as_bytes()), &entries, agent()).unwrap();
    let updated = verified.rule_files(Source::UpdatedPack);
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].source, Source::UpdatedPack);
    let mut builder = IocSetBuilder::new();
    for file in verified.files_of(ContentKind::Ioc) {
        assert!(builder.add_file(Source::PackagedPack, file.relative_path(), file.bytes()));
    }
    let lists = builder.finish();
    assert_eq!(
        lists.pack(),
        PackStatus::Loaded,
        "{:?}",
        lists.diagnostics()
    );
    assert_eq!(lists.set().sha256_len(), 1);
}

#[test]
fn a_pack_refused_at_the_manifest_parses_no_content() {
    // The rule file is not a rule at all, and still the only finding is
    // the manifest's: nothing is parsed before verification succeeds.
    let mut pack = full_pack();
    pack.files[1].1 = b"not: [a rule".to_vec();
    for (key, value, code) in [
        ("format_behavior", "2", Code::P008),
        ("min_agent", "9.0.0", Code::P009),
    ] {
        let pack = Pack {
            header: pack.header.clone(),
            files: pack.files.clone(),
            extra: pack.extra.clone(),
        }
        .set(key, value);
        let error = load(&pack, &pack.manifest()).unwrap_err();
        let codes: Vec<Code> = error.diagnostics().iter().map(|d| d.code()).collect();
        assert_eq!(codes, [code], "{key}");
    }
    // A verified pack with that file fails in the rule parser instead.
    let set = load(&pack, &pack.manifest()).unwrap();
    assert_eq!(set.pack(), PackStatus::Failed);
}
