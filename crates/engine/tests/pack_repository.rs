//! The repository's pack (`rules/`) matches its manifest: a content file
//! added, removed or changed without the manifest is a failure here
//! (PACKS.md, rules/README.md).
#![cfg(test)]

use std::fs;
use std::path::Path;

use antimalware_common::Sha256;
use antimalware_engine::pack::{AgentVersion, ContentKind, MANIFEST_NAME, PackEntry, verify_pack};
use sha2::Digest;

/// Every entry below `dir` as (path relative to `root`, bytes or `None`
/// for anything but a regular file), in byte order of the paths.
fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            walk(root, &path, out);
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = kind.is_file().then(|| fs::read(&path).unwrap());
        out.push((relative, bytes));
    }
}

/// The inventory lines the manifest should have: every file but
/// documentation and the root files.
fn expected_inventory(entries: &[(String, Option<Vec<u8>>)]) -> String {
    entries
        .iter()
        .filter(|(path, _)| !path.ends_with(".md") && path != MANIFEST_NAME)
        .map(|(path, bytes)| {
            let bytes = bytes.as_deref().unwrap_or_default();
            let digest = Sha256::from_bytes(sha2::Sha256::digest(bytes).into());
            format!("{digest} {} {path}\n", bytes.len())
        })
        .collect()
}

#[test]
fn the_repository_pack_matches_its_manifest() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let manifest = fs::read(root.join(MANIFEST_NAME)).unwrap();
    let mut entries = Vec::new();
    walk(&root, &root, &mut entries);
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let pack_entries: Vec<PackEntry<'_>> = entries
        .iter()
        .map(|(path, bytes)| PackEntry {
            path,
            bytes: bytes.as_deref(),
        })
        .collect();
    let verified = match verify_pack(Some(&manifest), &pack_entries, AgentVersion::current()) {
        Ok(verified) => verified,
        Err(error) => {
            let findings: Vec<String> = error
                .diagnostics()
                .iter()
                .map(ToString::to_string)
                .collect();
            panic!(
                "rules/pack.manifest does not match rules/:\n{}\n\nThe inventory of the files present is:\n{}\nUpdate it and raise #version (rules/README.md).",
                findings.join("\n"),
                expected_inventory(&entries)
            );
        }
    };
    assert_eq!(verified.manifest().pack(), "default");
    // Today's content: the two default watchlists.
    let fim: Vec<&str> = verified
        .files_of(ContentKind::Fim)
        .map(|f| f.path())
        .collect();
    assert_eq!(fim, ["fim/sensitive.yaml", "fim/system.yaml"]);
    assert_eq!(verified.files().len(), 2);
    // The manifest's inventory is exactly what the documented procedure
    // gives, byte for byte.
    let text = String::from_utf8(manifest).unwrap();
    assert!(text.ends_with(&expected_inventory(&entries)), "{text}");
}
