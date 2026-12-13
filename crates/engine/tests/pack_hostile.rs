//! Hostile manifests and packs: sizes at and over the limits, garbage,
//! huge inventories and entry lists, and every single-byte change of a
//! valid manifest (PACKS.md 7.1). Nothing panics, work stays bounded.
#![cfg(test)]

mod pack_common;

use antimalware_engine::pack::limits::{
    CONTENT_FILE_MAX_BYTES, FILES_MAX, FINDINGS_MAX, MANIFEST_MAX_BYTES, PACK_MAX_BYTES,
};
use antimalware_engine::pack::{Code, PackEntry, verify_pack};
use pack_common::{Pack, agent, findings, inventory_line};

#[test]
fn a_manifest_at_its_size_limit_is_read() {
    let pack = Pack::new();
    let mut text = pack.manifest();
    while text.len() + 4 <= MANIFEST_MAX_BYTES {
        text.push_str("# x\n");
    }
    while text.len() < MANIFEST_MAX_BYTES {
        text.push('\n');
    }
    assert_eq!(text.len(), MANIFEST_MAX_BYTES);
    assert!(pack.verify_with(&text).is_ok());
    text.push('\n');
    assert_eq!(findings(pack.verify_with(&text)), [(Code::P001, 0, 0)]);
    let error = pack.verify_with(&text).unwrap_err();
    assert_eq!(
        error.diagnostics()[0].message(),
        "the manifest is 1048577 bytes, over the limit `Manifest file size` (1 MiB)"
    );
}

fn many_lists(count: usize) -> Pack {
    let mut pack = Pack::new().unset("format_fim");
    pack.files = (0..count)
        .map(|n| (format!("ioc/l{n:05}.ioc.txt"), b"x".to_vec()))
        .collect();
    pack
}

#[test]
fn a_line_at_its_length_limit_is_read() {
    let pack = Pack::new();
    let text = pack.manifest();
    let at = format!("{text}# {}\n", "x".repeat(510));
    assert!(pack.verify_with(&at).is_ok());
    let over = format!("{text}# {}\n", "x".repeat(511));
    assert_eq!(findings(pack.verify_with(&over)), [(Code::P001, 11, 513)]);
}

#[test]
fn the_inventory_holds_at_most_its_file_limit() {
    let pack = many_lists(FILES_MAX);
    let verified = pack.verify().unwrap();
    assert_eq!(verified.files().len(), FILES_MAX);

    let pack = many_lists(FILES_MAX + 1);
    let error = pack.verify().unwrap_err();
    // The line past the limit stops the inventory: its file and the ones
    // after it are not listed.
    let first = error.diagnostics()[0].clone();
    assert_eq!(first.code(), Code::P018);
    // Without `format_fim` the inventory starts on line 8.
    let line = u32::try_from(8 + FILES_MAX).unwrap();
    assert_eq!(
        first.position().map(|p| (p.line(), p.column())),
        Some((line, 1))
    );
    assert_eq!(error.diagnostics()[1].code(), Code::P015);
    assert_eq!(error.diagnostics()[1].path(), "ioc/l08192.ioc.txt");
}

#[test]
fn listed_sizes_are_bounded_per_file_and_in_total() {
    // No listed file but these: the inventory starts on line 8.
    let pack = Pack {
        files: Vec::new(),
        ..Pack::new()
    }
    .unset("format_fim");
    let digest = "0".repeat(64);
    let line = |n: u32, size: u64| format!("{digest} {size} ioc/z{n}.ioc.txt");
    // Four files at the content limit: exactly the pack limit.
    assert_eq!(4 * CONTENT_FILE_MAX_BYTES, PACK_MAX_BYTES);
    let four: String = (1..=4)
        .map(|n| line(n, CONTENT_FILE_MAX_BYTES) + "\n")
        .collect();
    let found = findings(pack.verify_with(&format!("{}{four}", pack.manifest())));
    assert!(found.iter().all(|f| f.0 == Code::P014), "{found:?}");
    // A fifth file crosses it, once.
    let five = four.clone() + &line(5, 1) + "\n" + &line(6, 1) + "\n";
    let found = findings(pack.verify_with(&format!("{}{five}", pack.manifest())));
    let over: Vec<_> = found.iter().filter(|f| f.0 == Code::P018).collect();
    assert_eq!(over, [&(Code::P018, 12, 66)]);
    // One file over the content limit.
    let big = line(1, CONTENT_FILE_MAX_BYTES + 1) + "\n";
    let found = findings(pack.verify_with(&format!("{}{big}", pack.manifest())));
    assert!(found.contains(&(Code::P018, 8, 66)), "{found:?}");
    // A size past u64 is malformed, not a limit.
    let huge = format!("{digest} 18446744073709551616 ioc/z.ioc.txt\n");
    let found = findings(pack.verify_with(&format!("{}{huge}", pack.manifest())));
    assert!(found.contains(&(Code::P010, 8, 66)), "{found:?}");
}

#[test]
fn garbage_gives_one_finding() {
    let pack = Pack::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let bytes: Vec<u8> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect();
    let entries = pack.entries();
    let error = verify_pack(Some(&bytes), &entries, agent()).unwrap_err();
    assert_eq!(error.diagnostics().len(), 1);
    assert_eq!(error.diagnostics()[0].code(), Code::P001);
}

#[test]
fn findings_are_capped_and_counted() {
    let pack = Pack::new();
    let text = format!("#pack-manifest 1\n{}", "a\n".repeat(20_000));
    let error = pack.verify_with(&text).unwrap_err();
    assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
    // P005, one P010 per line up to the file limit, P018, then one P015
    // per entry of the pack but the README.
    let total = 1 + FILES_MAX + 1 + pack.entries().len() - 1;
    assert_eq!(error.dropped_findings(), total - FINDINGS_MAX);

    let names: Vec<String> = (0..100_000).map(|n| format!("x/{n}.bin")).collect();
    let entries: Vec<PackEntry<'_>> = names
        .iter()
        .map(|path| PackEntry {
            path,
            bytes: Some(b""),
        })
        .collect();
    let manifest = pack.manifest();
    let error = verify_pack(Some(manifest.as_bytes()), &entries, agent()).unwrap_err();
    assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
    // Two missing listed files, then every entry.
    assert_eq!(error.dropped_findings(), 2 + 100_000 - FINDINGS_MAX);
}

#[test]
fn no_single_byte_change_panics() {
    let pack = Pack::new();
    let manifest = pack.manifest();
    let entries = pack.entries();
    let mut accepted = 0;
    for at in 0..manifest.len() {
        for byte in [b'\n', b' ', b'#', b'a', b'0', b'/', b'.', b':', b'-', 0xff] {
            let mut bytes = manifest.as_bytes().to_vec();
            bytes[at] = byte;
            match verify_pack(Some(&bytes), &entries, agent()) {
                Ok(_) => accepted += 1,
                Err(error) => assert!(!error.diagnostics().is_empty()),
            }
        }
        let mut cut = manifest.as_bytes().to_vec();
        cut.truncate(at);
        let _ = verify_pack(Some(&cut), &entries, agent());
    }
    // Only changes inside the comment-free text that keep it valid pass,
    // such as another version or date digit.
    assert!(accepted > 0);
}

#[test]
fn long_and_odd_lines_are_refused_without_panic() {
    let pack = Pack::new();
    let text = pack.manifest();
    let path = format!("ioc/{}.ioc.txt", "a".repeat(300));
    let long_path = format!("{text}{}\n", inventory_line(&path, b"x"));
    let found = findings(pack.verify_with(&long_path));
    assert!(found.contains(&(Code::P011, 11, 68)), "{found:?}");
    let numbers = pack
        .manifest()
        .replace("#min_agent: 1.0.0", "#min_agent: 99999999999999999999.0.0");
    assert_eq!(findings(pack.verify_with(&numbers)), [(Code::P006, 4, 13)]);
}
