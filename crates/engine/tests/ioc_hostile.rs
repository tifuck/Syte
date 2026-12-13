//! Hostile list files: every adversarial input ends with a few bounded
//! findings, without a panic, in bounded time. Run with `--nocapture` to
//! see the time per input.
#![cfg(test)]

mod ioc_common;

use std::time::{Duration, Instant};

use antimalware_engine::ioc::limits::{FILE_MAX_BYTES, FINDINGS_PER_FILE_MAX};
use antimalware_engine::ioc::{Code, IocSetBuilder, parse_list};
use antimalware_engine::rules::Source;
use ioc_common::head;

/// Generous: a debug build on a slow CI machine.
const BOUND: Duration = Duration::from_secs(20);

const MIB: usize = 1 << 20;

/// A deterministic byte stream (xorshift).
fn noise(len: usize, alphabet: &[u8]) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            alphabet[usize::try_from(state % alphabet.len() as u64).unwrap()]
        })
        .collect()
}

fn with_head(list_type: &str, body: Vec<u8>) -> Vec<u8> {
    let mut out = head(list_type).into_bytes();
    out.extend(body);
    out
}

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    let line_chars = b"0123456789abcdefABCDEF:./ \t#,-xyz\n";
    let all: Vec<u8> = (0..=255).collect();
    let printable: Vec<u8> = (0x20..0x7f).chain(*b"\n").collect();
    vec![
        ("garbage", noise(MIB, line_chars)),
        (
            "garbage after a sha256 header",
            with_head("sha256", noise(MIB, line_chars)),
        ),
        (
            "garbage after an ip header",
            with_head("ip", noise(MIB, line_chars)),
        ),
        ("random bytes", noise(MIB, &all)),
        (
            "random bytes after a header",
            with_head("sha256", noise(MIB, &all)),
        ),
        (
            "printable noise after a header",
            with_head("ip", noise(MIB, &printable)),
        ),
        (
            "one line of 32 MiB",
            with_head("sha256", vec![b'a'; 32 * MIB]),
        ),
        (
            "long lines",
            with_head(
                "sha256",
                format!("{}\n", "f".repeat(1100))
                    .repeat(MIB / 1101)
                    .into_bytes(),
            ),
        ),
        ("nuls", with_head("sha256", vec![0; MIB])),
        (
            "invalid utf-8",
            with_head("sha256", b"\xff\xfe\n".repeat(MIB / 3)),
        ),
        (
            "overlong utf-8",
            with_head("sha256", b"# \xc0\xaf\n".repeat(MIB / 5)),
        ),
        ("lone crs", with_head("sha256", b"a\r".repeat(MIB / 2))),
        ("bom", format!("\u{feff}{}", head("sha256")).into_bytes()),
        ("crlf", head("ip").replace('\n', "\r\n").into_bytes()),
        (
            "header keys only",
            format!("#ioc-list 1\n{}", "#type: ip\n".repeat(MIB / 10)).into_bytes(),
        ),
        (
            "misplaced header lines",
            with_head("ip", b"#date: 2026-01-01\n".repeat(MIB / 18)),
        ),
        (
            "short bad entries",
            with_head("sha256", b"x\n".repeat(MIB / 2)),
        ),
        (
            "short bad addresses",
            with_head("ip", b"1.2.3\n".repeat(MIB / 6)),
        ),
        (
            "duplicates",
            with_head(
                "sha256",
                format!("{}\n", "ab".repeat(32))
                    .repeat(MIB / 65)
                    .into_bytes(),
            ),
        ),
        (
            "bad labels",
            with_head(
                "sha256",
                format!("{} \u{e9}\n", "ab".repeat(32))
                    .repeat(MIB / 68)
                    .into_bytes(),
            ),
        ),
        (
            "escapes in values",
            with_head("ip", b"\"\\u0000\\x1b[31m\" \\\n".repeat(MIB / 20)),
        ),
        ("only newlines", vec![b'\n'; MIB]),
        ("over the size limit", vec![b'#'; FILE_MAX_BYTES + 1]),
    ]
}

#[test]
fn hostile_inputs_end_with_bounded_findings_in_bounded_time() {
    let started = Instant::now();
    for (name, bytes) in inputs() {
        for source in [Source::Local, Source::PackagedPack] {
            let t = Instant::now();
            let list = parse_list(source, "local-t.ioc.txt", &bytes);
            let elapsed = t.elapsed();
            println!(
                "{name:32} {source:?}: {elapsed:?}, {} findings, {} dropped, {} entries",
                list.diagnostics().len(),
                list.dropped_findings(),
                list.len()
            );
            assert!(elapsed < BOUND, "{name}: {elapsed:?}");
            assert!(list.diagnostics().len() <= FINDINGS_PER_FILE_MAX, "{name}");
            for d in list.diagnostics() {
                assert!(d.message().len() <= 400, "{name}: {}", d.message());
                assert!(
                    !d.message().chars().any(char::is_control),
                    "{name}: {}",
                    d.message()
                );
                assert!(d.to_string().is_ascii(), "{name}: {d}");
            }
        }
    }
    println!("total: {:?}", started.elapsed());
}

#[test]
fn hostile_inputs_fail_with_the_expected_first_code() {
    // The first finding says what is wrong with each input, so a parser
    // that rejects it for another reason fails here.
    let expected = [
        ("garbage", Code::I003),
        ("garbage after a sha256 header", Code::I011),
        ("garbage after an ip header", Code::I012),
        ("random bytes", Code::I001),
        ("random bytes after a header", Code::I001),
        ("printable noise after a header", Code::I012),
        ("one line of 32 MiB", Code::I002),
        ("long lines", Code::I002),
        ("nuls", Code::I002),
        ("invalid utf-8", Code::I001),
        ("overlong utf-8", Code::I001),
        ("lone crs", Code::I002),
        ("bom", Code::I001),
        ("header keys only", Code::I005),
        ("misplaced header lines", Code::I005),
        ("short bad entries", Code::I011),
        ("short bad addresses", Code::I012),
        ("duplicates", Code::I102),
        ("bad labels", Code::I013),
        ("escapes in values", Code::I012),
        ("only newlines", Code::I003),
        ("over the size limit", Code::I001),
        ("crlf", Code::I103),
    ];
    let inputs = inputs();
    assert_eq!(inputs.len(), expected.len());
    for (name, bytes) in inputs {
        let Some(&(_, code)) = expected.iter().find(|(n, _)| *n == name) else {
            panic!("{name}: no expected code")
        };
        let parsed = parse_list(Source::Local, "t.ioc.txt", &bytes);
        assert_eq!(
            parsed.diagnostics().first().map(|d| d.code()),
            Some(code),
            "{name}"
        );
    }
}

#[test]
fn hostile_inputs_are_errors_except_the_valid_ones() {
    for (name, bytes) in inputs() {
        let list = parse_list(Source::Local, "t.ioc.txt", &bytes);
        let valid = matches!(name, "crlf" | "duplicates");
        assert_eq!(
            !list.has_errors(),
            valid,
            "{name}: {:?}",
            list.diagnostics().first()
        );
    }
}

#[test]
fn the_magic_line_stops_a_foreign_file_at_one_finding() {
    for (name, bytes) in inputs() {
        if bytes.starts_with(b"#ioc-list 1") {
            continue;
        }
        let list = parse_list(Source::Local, "t.ioc.txt", &bytes);
        assert_eq!(list.diagnostics().len(), 1, "{name}");
        assert!(
            matches!(list.diagnostics()[0].code(), Code::I001 | Code::I003),
            "{name}"
        );
    }
}

#[test]
fn a_set_of_hostile_files_stays_bounded() {
    let inputs = inputs();
    let t = Instant::now();
    let mut builder = IocSetBuilder::new();
    for (n, (_, bytes)) in inputs.iter().enumerate() {
        builder.add_file(Source::Local, &format!("f{n:02}.ioc.txt"), bytes);
    }
    let load = builder.finish();
    println!("set of {} hostile files: {:?}", inputs.len(), t.elapsed());
    assert!(t.elapsed() < BOUND * 2);
    // Only the CRLF list (no entries) and the duplicates list load, and
    // their ids collide.
    assert_eq!(load.set().lists().len(), 1);
    assert_eq!(load.skipped_files().len(), inputs.len() - 1);
    assert!(load.diagnostics().iter().any(|d| d.code() == Code::I014));
}
