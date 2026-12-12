//! Every IOC list code at its position, header variants, canonical forms,
//! duplicates, the licence rule and the per-file limits at their
//! boundaries.
#![cfg(test)]

mod ioc_common;

use antimalware_common::{Confidence, Severity};
use antimalware_engine::ioc::limits::{
    DESCRIPTION_MAX_BYTES, FILE_MAX_BYTES, ID_MAX_BYTES, LABEL_MAX_BYTES, LABELS_PER_LIST_MAX,
    LINE_MAX_BYTES, SOURCE_MAX_BYTES,
};
use antimalware_engine::ioc::{Code, ListType, Origin, parse_list};
use antimalware_engine::rules::{Level, Source};
use ioc_common::{codes, head, local, pack_head};

const D: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn only(text: &str) -> Vec<(Code, u32, u32)> {
    codes(&local(text))
}

#[test]
fn a_valid_list_has_no_findings() {
    let list = local(&format!(
        "{}#description: Test list, \u{e9}t\u{e9}.\n#date: 2026-12-12\n#severity: critical\n#confidence: high\n\n# comment\n#\n#!also a comment\n{D} Family.A\n  \t{} \t  Family B  \r\n",
        head("sha256"),
        D.replace('0', "1")
    ));
    assert_eq!(codes(&list), vec![]);
    assert!(!list.has_errors());
    assert_eq!(list.len(), 2);
    let info = list.info().unwrap();
    assert_eq!(info.id(), "local-t");
    assert_eq!(info.list_type(), ListType::Sha256);
    assert_eq!(info.origin(), &Origin::InHouse);
    assert_eq!(info.license(), "MIT OR Apache-2.0");
    assert_eq!(info.description(), Some("Test list, \u{e9}t\u{e9}."));
    assert_eq!(info.date(), Some("2026-12-12"));
    assert_eq!(info.severity(), Severity::Critical);
    assert_eq!(info.confidence(), Confidence::High);
    assert_eq!(info.source(), Source::Local);
    assert_eq!(info.path(), "t.ioc.txt");
}

#[test]
fn header_defaults_and_urls() {
    let text = "#ioc-list 1\n#license: CC0-1.0\n#source: https://example.com/list.txt\n#id: local-u\n#type: ip\n192.0.2.1\n";
    let list = local(text);
    assert_eq!(codes(&list), vec![]);
    let info = list.info().unwrap();
    assert_eq!(info.severity(), Severity::High);
    assert_eq!(info.confidence(), Confidence::Medium);
    assert_eq!(
        info.origin(),
        &Origin::Url("https://example.com/list.txt".into())
    );
    assert_eq!(info.description(), None);
}

#[test]
fn each_code_at_its_position() {
    use Code::*;
    let h = head("sha256");
    let ip = head("ip");
    type Finding = (Code, u32, u32);
    let cases: Vec<(String, Vec<Finding>)> = vec![
        // I001: control characters, UTF-8, BOM, lone CR.
        (format!("{h}{D}\0\n"), vec![(I001, 6, 65)]),
        (format!("{h}# ok\n\x1b[31m\n"), vec![(I001, 7, 1)]),
        (format!("\u{feff}{h}{D}\n"), vec![(I001, 1, 1)]),
        (format!("{h}{D}\rx\n"), vec![(I001, 6, 65)]),
        // I002: line length.
        (
            format!("{h}# {}\n{D}\n", "x".repeat(LINE_MAX_BYTES)),
            vec![(I002, 6, 1)],
        ),
        // I003, I004: the magic line.
        (String::new(), vec![(I003, 1, 1)]),
        (format!("#ioc-list\n{D}\n"), vec![(I003, 1, 1)]),
        ("format: 1\nid: x\n".to_owned(), vec![(I003, 1, 1)]),
        (format!("#ioc-list 2\n{D}\n"), vec![(I004, 1, 11)]),
        // I005: header lines.
        (format!("{h}#severity\n{D}\n"), vec![(I005, 6, 1)]),
        (format!("{h}#colour: red\n{D}\n"), vec![(I005, 6, 2)]),
        (format!("{h}#id: local-x\n{D}\n"), vec![(I005, 6, 2)]),
        (format!("{h}#date:\n{D}\n"), vec![(I005, 6, 2)]),
        (format!("{h}\n#date: 2026-01-01\n{D}\n"), vec![(I005, 7, 1)]),
        (format!("{h}{D}\n  #date: 2026-01-01\n"), vec![(I005, 7, 3)]),
        // I006: required keys.
        (
            "#ioc-list 1\n#type: sha256\n#id: local-t\n".to_owned(),
            vec![(I006, 1, 1)],
        ),
        // I007: header values.
        (h.replace("local-t", "local-T"), vec![(I007, 3, 6)]),
        (h.replace("local-t", "local-"), vec![(I007, 3, 6)]),
        (h.replace("local-t", "lists-t"), vec![(I007, 3, 6)]),
        (
            h.replace("in-house", "http://example.com"),
            vec![(I007, 4, 10)],
        ),
        (h.replace("in-house", "https://"), vec![(I007, 4, 10)]),
        (
            h.replace("in-house", "https://example.com/a b"),
            vec![(I007, 4, 10)],
        ),
        (format!("{h}#date: 2026-13-01\n{D}\n"), vec![(I007, 6, 8)]),
        (format!("{h}#severity: severe\n{D}\n"), vec![(I007, 6, 12)]),
        (format!("{h}#confidence: sure\n{D}\n"), vec![(I007, 6, 14)]),
        // I008, I009: list types.
        (head("md5") + D, vec![(I008, 2, 8)]),
        (head("domain") + "example.com\n", vec![(I009, 2, 8)]),
        // I010: licence syntax (local lists accept any licence).
        (
            h.replace("MIT OR Apache-2.0", "MIT OR"),
            vec![(I010, 5, 11)],
        ),
        (
            h.replace("MIT OR Apache-2.0", "(MIT OR ISC)"),
            vec![(I010, 5, 11)],
        ),
        // I011: digests.
        (format!("{h}{}\n", &D[..63]), vec![(I011, 6, 1)]),
        (format!("{h}{}g\n", &D[..63]), vec![(I011, 6, 1)]),
        (format!("{h}  {D}{D}\n"), vec![(I011, 6, 3)]),
        (format!("{h}{D},Family\n"), vec![(I011, 6, 1)]),
        // I012: addresses.
        (format!("{ip}192.0.2.256\n"), vec![(I012, 6, 1)]),
        (format!("{ip}192.0.2.0/33\n"), vec![(I012, 6, 1)]),
        (format!("{ip}192.0.2.0/024\n"), vec![(I012, 6, 1)]),
        (format!("{ip}192.0.2.1/24\n"), vec![(I012, 6, 1)]),
        (format!("{ip}2001:db8::1/32\n"), vec![(I012, 6, 1)]),
        (format!("{ip}fe80::1%eth0\n"), vec![(I012, 6, 1)]),
        (format!("{ip}2001:db8::/129\n"), vec![(I012, 6, 1)]),
        (format!("{ip}example.com\n"), vec![(I012, 6, 1)]),
        // I013: labels.
        (
            format!("{h}{D} {}\n", "x".repeat(LABEL_MAX_BYTES + 1)),
            vec![(I013, 6, 66)],
        ),
        (format!("{h}{D}  # note\n"), vec![(I013, 6, 67)]),
        (format!("{h}{D} caf\u{e9}\n"), vec![(I013, 6, 66)]),
        (format!("{h}{D} a\tb\n"), vec![(I013, 6, 66)]),
        // Warnings.
        (
            format!("{h}{D}\n# x\n{}\n", D.to_uppercase()),
            vec![(I102, 8, 1)],
        ),
        (h.clone(), vec![(I103, 0, 0)]),
        (
            format!("{ip}10.0.0.0/7\n2000::/15\n0.0.0.0/0\n"),
            vec![(I104, 6, 1), (I104, 7, 1), (I104, 8, 1)],
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(only(&text), expected, "{text:?}");
    }
    let mut bytes = format!("{h}# \u{e9}").into_bytes();
    bytes.extend_from_slice(b"\xff\n");
    let list = parse_list(Source::Local, "t.ioc.txt", &bytes);
    assert_eq!(codes(&list), vec![(I001, 6, 4)]);
}

#[test]
fn pack_rules_id_name_and_licence() {
    use Code::*;
    let pack =
        |path: &str, text: &str| codes(&parse_list(Source::PackagedPack, path, text.as_bytes()));
    let ok = pack_head("sha256", "x-hashes") + D + "\n";
    assert_eq!(pack("x-hashes.ioc.txt", &ok), vec![]);
    assert_eq!(pack("y.ioc.txt", &ok), vec![(I007, 3, 6)]);
    assert_eq!(pack("sub/x-hashes.ioc.txt", &ok), vec![(I007, 3, 6)]);
    assert_eq!(
        pack("local-x.ioc.txt", &ok.replace("x-hashes", "local-x")),
        vec![(I007, 3, 6)]
    );
    // In-house pack content is MIT OR Apache-2.0.
    assert_eq!(
        pack("x-hashes.ioc.txt", &ok.replace("MIT OR Apache-2.0", "MIT")),
        vec![(I010, 5, 11)]
    );
    let third = |license: &str| {
        ok.replace("in-house", "https://example.com/feed")
            .replace("MIT OR Apache-2.0", license)
    };
    for allowed in [
        "CC0-1.0",
        "CC-BY-4.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Apache-2.0",
        "GPL-2.0-only OR MIT",
    ] {
        assert_eq!(
            pack("x-hashes.ioc.txt", &third(allowed)),
            vec![],
            "{allowed}"
        );
    }
    for refused in [
        "GPL-2.0-only",
        "CC-BY-NC-4.0",
        "LicenseRef-x",
        "MIT AND GPL-3.0-or-later",
        "NOASSERTION",
    ] {
        assert_eq!(
            pack("x-hashes.ioc.txt", &third(refused)),
            vec![(I010, 5, 11)],
            "{refused}"
        );
    }
    let gpl = parse_list(
        Source::UpdatedPack,
        "x-hashes.ioc.txt",
        third("GPL-3.0-only").as_bytes(),
    );
    assert!(gpl.diagnostics()[0].message().contains("optional pack"));
    // Local lists may carry any licence; it is still reported.
    let mine = local(&(head("sha256").replace("MIT OR Apache-2.0", "LicenseRef-mine") + D));
    assert_eq!(codes(&mine), vec![]);
    assert_eq!(mine.info().unwrap().license(), "LicenseRef-mine");
}

#[test]
fn findings_stop_where_the_rest_is_meaningless() {
    // A domain list is not read at all, so its entries add nothing.
    let domain = local(&(head("domain") + &"bad entry\n".repeat(50)));
    assert_eq!(codes(&domain).len(), 1);
    assert!(domain.is_empty());
    assert!(
        domain.diagnostics()[0]
            .message()
            .contains("not supported yet")
    );
    // A newer format version is one finding.
    assert_eq!(only(&format!("#ioc-list 2\n{}", "x\n".repeat(50))).len(), 1);
    // A list with a bad header keeps checking its entries.
    let text = head("ip").replace("local-t", "BAD") + "192.0.2.1\nnot-an-ip\n";
    assert_eq!(only(&text), vec![(Code::I007, 3, 6), (Code::I012, 7, 1)]);
}

#[test]
fn errors_make_the_list_invalid_and_warnings_do_not() {
    let warn = local(&format!("{}{D}\n{D}\n", head("sha256")));
    assert!(!warn.has_errors());
    assert!(warn.info().is_some());
    assert_eq!(warn.len(), 1);
    let bad = local(&format!("{}{D}\nzz\n", head("sha256")));
    assert!(bad.has_errors());
    assert!(bad.info().is_none());
    for d in bad.diagnostics() {
        assert_eq!(d.list_id(), Some("local-t"));
        assert_eq!(d.path(), "t.ioc.txt");
    }
    assert_eq!(bad.diagnostics()[0].level(), Level::Error);
    assert_eq!(
        bad.diagnostics()[0].to_string(),
        "t.ioc.txt:7:1: error I011: not 64 hex digits: \"zz\" (list local-t)"
    );
}

#[test]
fn md5_and_sha1_are_named() {
    let list = local(&format!(
        "{}{}\n{}\n",
        head("sha256"),
        "a".repeat(32),
        "b".repeat(40)
    ));
    let messages: Vec<&str> = list.diagnostics().iter().map(|d| d.message()).collect();
    assert!(messages[0].contains("MD5"), "{messages:?}");
    assert!(messages[1].contains("SHA-1"), "{messages:?}");
}

#[test]
fn crlf_lists_parse_like_lf_lists() {
    let text = format!("{}{D} Family\n192.0.2.1\n", head("sha256")).replace("192.0.2.1\n", "");
    let crlf = text.replace('\n', "\r\n");
    assert_eq!(codes(&local(&crlf)), vec![]);
    assert_eq!(local(&crlf).len(), 1);
}

#[test]
fn limits_at_the_boundary_and_one_past() {
    use Code::*;
    let h = head("sha256");
    // Line length: the longest comment that fits, then one byte more.
    let fits = format!("{h}#{}\n{D}\n", " ".repeat(LINE_MAX_BYTES - 1));
    assert_eq!(only(&fits), vec![]);
    let over = format!("{h}#{}\n{D}\n", " ".repeat(LINE_MAX_BYTES));
    assert_eq!(only(&over), vec![(I002, 6, 1)]);
    // Label.
    assert_eq!(
        only(&format!("{h}{D} {}\n", "x".repeat(LABEL_MAX_BYTES))),
        vec![]
    );
    // Id.
    let id = format!("local-{}", "x".repeat(ID_MAX_BYTES - 6));
    assert_eq!(only(&format!("{}{D}\n", h.replace("local-t", &id))), vec![]);
    assert_eq!(
        only(&format!("{}{D}\n", h.replace("local-t", &format!("{id}x")))),
        vec![(I007, 3, 6)]
    );
    // Source.
    let url = |len: usize| format!("https://{}", "x".repeat(len - 8));
    assert_eq!(
        only(&format!(
            "{}{D}\n",
            h.replace("in-house", &url(SOURCE_MAX_BYTES))
        )),
        vec![]
    );
    assert_eq!(
        only(&format!(
            "{}{D}\n",
            h.replace("in-house", &url(SOURCE_MAX_BYTES + 1))
        )),
        vec![(I007, 4, 10)]
    );
    // Description.
    let desc = |len: usize| format!("{h}#description: {}\n{D}\n", "d".repeat(len));
    assert_eq!(only(&desc(DESCRIPTION_MAX_BYTES)), vec![]);
    assert_eq!(only(&desc(DESCRIPTION_MAX_BYTES + 1)), vec![(I007, 6, 15)]);
    // File size: checked before anything else.
    let big = vec![b'#'; FILE_MAX_BYTES + 1];
    assert_eq!(
        codes(&parse_list(Source::Local, "t.ioc.txt", &big)),
        vec![(I001, 0, 0)]
    );
    // Distinct labels per list: the last one fits, one more stops the read.
    let mut text = head("ip");
    let mut n = 0u32;
    while n < u32::try_from(LABELS_PER_LIST_MAX).unwrap() {
        text.push_str(&format!("10.{}.{}.0/24 L{n}\n", (n >> 8) & 255, n & 255));
        n += 1;
    }
    let full = local(&text);
    assert_eq!(codes(&full), vec![]);
    assert_eq!(full.len(), LABELS_PER_LIST_MAX);
    text.push_str("192.0.2.0/24 L-new\n");
    let line = u32::try_from(LABELS_PER_LIST_MAX).unwrap() + 6;
    assert_eq!(only(&text), vec![(I015, line, 14)]);
}

#[test]
fn canonical_forms() {
    // Upper and lower case digests are the same entry.
    let list = local(&format!("{}{}\n{D}\n", head("sha256"), D.to_uppercase()));
    assert_eq!(codes(&list), vec![(Code::I102, 7, 1)]);
    // IPv6 spellings of one network are the same entry; mapped is IPv4.
    let list = local(&format!(
        "{}2001:db8::/32\n2001:0db8:0:0::/32\n192.0.2.7\n::ffff:192.0.2.7\n::ffff:198.51.100.0/120\n198.51.100.0/24\n",
        head("ip")
    ));
    assert_eq!(
        codes(&list),
        vec![(Code::I102, 7, 1), (Code::I102, 9, 1), (Code::I102, 11, 1)]
    );
    assert_eq!(list.len(), 3);
}
