//! Runs the built agent and scans generated fixtures through its control
//! socket (P3.3.8): a file whose SHA-256 is in a pack IOC list, a file a
//! pack YARA rule matches, clean files, a file over the size limit, a
//! FIFO, a socket, a symlink, an unreadable file and, with the test hooks
//! (`SYTE_TEST_SCAN`), a file out of time. Matches become stored alerts.
//! Unprivileged; nothing here is malware, every fixture is written at run
//! time.
#![cfg(test)]

mod support;

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use rustix::process::Signal;

use sha2::Digest;
use support::{Agent, TempDir, WAIT, poll, write_pack};
use syte_agent::daemon::READY;
use syte_agent::pipeline::SHUTDOWN_DEADLINE;
use syte_common::limits::LINE_MAX_BYTES;
use syte_common::{
    Decoded, EndReason, ErrorCode, LineSplitter, PathText, Request, RequestId, RequestLine,
    Response, ResponseLine, ScanFile, ScanParams, ScanSummary,
};

const MARKER: &[u8] = b"#!/bin/sh\necho syte-scan-marker\n";
const KNOWN_BAD: &[u8] = b"generated known-bad fixture\n";

fn hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The lines the agent answers one request with, up to the last one.
fn ask(socket: &Path, request: Request) -> Vec<ResponseLine> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let line = RequestLine {
        id: RequestId::new(1),
        request,
    };
    stream.write_all(&line.encode().unwrap()).unwrap();
    let mut splitter = LineSplitter::new(LINE_MAX_BYTES);
    let mut buf = vec![0u8; 64 << 10];
    let mut lines = Vec::new();
    loop {
        while let Some(raw) = splitter.pop() {
            let line = match ResponseLine::decode(raw.unwrap()) {
                Ok(Decoded::Message(line)) => line,
                other => panic!("{other:?}"),
            };
            let last = matches!(line.response, Response::End(_) | Response::Error(_));
            lines.push(line);
            if last {
                return lines;
            }
        }
        match stream.read(&mut buf) {
            Ok(0) => panic!("closed after {lines:?}"),
            Ok(n) => splitter.push(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("no answer within {WAIT:?}: {lines:?}")
            }
            Err(e) => panic!("read: {e}"),
        }
    }
}

/// The scan's entries by path, and its summary.
fn scan(socket: &Path, path: &Path) -> (HashMap<String, ScanFile>, ScanSummary) {
    let request = Request::Scan(ScanParams {
        path: PathText::from(path.to_str().unwrap()),
    });
    let mut lines = ask(socket, request).into_iter().map(|l| l.response);
    let mut files = HashMap::new();
    loop {
        match lines.next() {
            Some(Response::ScanFile(file)) => {
                assert!(files.insert(file.path.to_string(), *file).is_none());
            }
            Some(Response::Scan(summary)) => {
                let end = lines.next();
                assert!(
                    matches!(&end, Some(Response::End(e)) if e.reason == EndReason::Complete),
                    "{end:?}"
                );
                assert_eq!(usize::try_from(summary.files).unwrap(), files.len());
                assert_eq!(
                    summary.files,
                    summary.clean + summary.matched + summary.skipped + summary.timed_out
                );
                return (files, *summary);
            }
            other => panic!("{other:?}"),
        }
    }
}

fn result(files: &HashMap<String, ScanFile>, path: &Path) -> (String, Option<String>) {
    let file = files
        .get(path.to_str().unwrap())
        .unwrap_or_else(|| panic!("{} not reported: {files:#?}", path.display()));
    (
        file.outcome.to_string(),
        file.reason.as_ref().map(ToString::to_string),
    )
}

fn owned(outcome: &str, reason: Option<&str>) -> (String, Option<String>) {
    (outcome.to_owned(), reason.map(str::to_owned))
}

/// A configuration whose pack holds the YARA rule `demo:marker` and the IOC list
/// `demo-hashes` with the digest of [`KNOWN_BAD`].
fn configure(tmp: &TempDir) -> PathBuf {
    let config = tmp.config("", 0o600);
    let list = format!(
        "#ioc-list 1\n#type: sha256\n#id: demo-hashes\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{} Fixture\n",
        hex(KNOWN_BAD)
    );
    let rule = b"rule marker { strings: $a = \"syte-scan-marker\" condition: $a }\n";
    write_pack(
        &tmp.pack(),
        1,
        &[
            ("fim/demo.yaml", b"verified, not parsed\n"),
            ("ioc/demo-hashes.ioc.txt", list.as_bytes()),
            ("yara/demo.yar", rule),
        ],
    );
    config
}

#[test]
fn generated_fixtures_show_matches_clean_files_and_skips_and_raise_alerts() {
    let tmp = TempDir::new("scan-fixtures");
    let mut agent = Agent::start(&configure(&tmp));
    agent.wait_for(READY);
    let dir = tmp.0.join("fixtures");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("bad.bin"), KNOWN_BAD).unwrap();
    fs::write(dir.join("marker.sh"), MARKER).unwrap();
    fs::write(dir.join("clean.sh"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::write(dir.join("notes.txt"), b"not a YARA target\n").unwrap();
    fs::File::create(dir.join("big.sh"))
        .unwrap()
        .set_len((32 << 20) + 1)
        .unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let _listener = UnixListener::bind(dir.join("socket")).unwrap();
    symlink(dir.join("marker.sh"), dir.join("link")).unwrap();
    fs::write(dir.join("locked.sh"), MARKER).unwrap();
    fs::set_permissions(dir.join("locked.sh"), fs::Permissions::from_mode(0o000)).unwrap();
    let root = rustix::process::geteuid().is_root();

    let (files, summary) = scan(&tmp.socket(), &dir);
    assert_eq!(
        (summary.ioc_hashes, summary.yara_rules),
        (1, 1),
        "{summary:?}"
    );
    let bad = &files[dir.join("bad.bin").to_str().unwrap()];
    assert_eq!(bad.outcome.as_str(), "matched");
    assert_eq!(bad.matches.items()[0].to_string(), "ioc:demo-hashes");
    assert_eq!(bad.sha256.map(|d| d.to_string()), Some(hex(KNOWN_BAD)));
    assert_eq!(bad.ioc_check.as_ref().unwrap().as_str(), "checked");
    assert_eq!(bad.yara_check.as_ref().unwrap().as_str(), "not_target");
    let marker = &files[dir.join("marker.sh").to_str().unwrap()];
    assert_eq!(marker.outcome.as_str(), "matched");
    assert_eq!(marker.matches.items()[0].to_string(), "yara:demo:marker");
    assert_eq!(marker.ioc_check.as_ref().unwrap().as_str(), "checked");
    assert_eq!(marker.yara_check.as_ref().unwrap().as_str(), "checked");
    for (name, expected) in [
        ("clean.sh", owned("clean", None)),
        ("notes.txt", owned("clean", None)),
        ("big.sh", owned("skipped", Some("too_large"))),
        ("fifo", owned("skipped", Some("special"))),
        ("socket", owned("skipped", Some("special"))),
        ("link", owned("skipped", Some("symlink"))),
    ] {
        assert_eq!(result(&files, &dir.join(name)), expected, "{name}");
    }
    if !root {
        assert_eq!(
            result(&files, &dir.join("locked.sh")),
            owned("skipped", Some("unreadable"))
        );
    }
    let matched = if root { 3 } else { 2 };
    assert_eq!(
        (
            summary.files,
            summary.matched,
            summary.clean,
            summary.timed_out
        ),
        (9, matched, 2, 0),
        "{summary:?}"
    );
    assert_eq!(summary.stopped, None);
    assert_eq!(summary.complete, Some(false), "the walk skipped entries");
    assert_eq!(summary.findings_queued, Some(matched));
    assert_eq!(summary.findings_dropped, Some(0));

    let (files, summary) = scan(&tmp.socket(), &dir.join("clean.sh"));
    let clean = files.values().next().unwrap();
    assert_eq!(clean.ioc_check.as_ref().unwrap().as_str(), "checked");
    assert_eq!(clean.yara_check.as_ref().unwrap().as_str(), "checked");
    assert_eq!(summary.clean, 1);
    assert_eq!(summary.complete, Some(true));
    assert_eq!(summary.findings_queued, Some(0));
    assert_eq!(summary.findings_dropped, Some(0));

    // Different files can hit the same rule. Compare every committed
    // finding with its path and digest, including the extra match as root.
    let mut expected = Vec::new();
    for (name, rule, bytes) in [
        ("bad.bin", "ioc:demo-hashes", KNOWN_BAD),
        ("marker.sh", "yara:demo:marker", MARKER),
        ("locked.sh", "yara:demo:marker", MARKER),
    ] {
        if name != "locked.sh" || root {
            expected.push((
                dir.join(name).display().to_string(),
                rule.to_owned(),
                hex(bytes),
            ));
        }
    }
    expected.sort();
    let stored = poll("the scan alerts", || {
        let lines = ask(
            &tmp.socket(),
            Request::AlertsList(syte_common::AlertsListParams::default()),
        );
        let mut found = Vec::new();
        for line in lines {
            let Response::Alert(item) = line.response else {
                continue;
            };
            let alert = item.alert.alert().unwrap();
            let rule = alert.rule_id.to_string();
            if !rule.starts_with("ioc:") && !rule.starts_with("yara:") {
                continue;
            }
            assert_eq!(alert.count.get(), 1);
            assert!(item.alert.proc.is_none());
            assert!(alert.evidence.events.items().is_empty());
            let [file] = alert.evidence.files.items() else {
                panic!("expected one scan file")
            };
            found.push((
                file.path.to_string(),
                rule,
                file.sha256.unwrap().to_string(),
            ));
        }
        found.sort();
        if found.len() >= expected.len() {
            Ok(found)
        } else {
            Err(format!("{found:?}"))
        }
    });
    assert_eq!(stored, expected);

    // The scanner thread stops with the agent.
    agent.signal(Signal::TERM);
    let (code, seen, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{seen:#?}");
}

#[test]
fn empty_and_digest_only_scans_are_incomplete_even_with_a_verified_pack() {
    let tmp = TempDir::new("scan-no-detector");
    let mut agent = Agent::start(&tmp.config("", 0o600));
    agent.wait_for(READY);
    let dir = tmp.0.join("fixtures");
    fs::create_dir(&dir).unwrap();
    let (files, summary) = scan(&tmp.socket(), &dir);
    assert!(files.is_empty());
    assert_eq!(summary.complete, Some(false));
    let path = dir.join("marker.sh");
    fs::write(&path, MARKER).unwrap();
    let (files, summary) = scan(&tmp.socket(), &path);
    let file = &files[path.to_str().unwrap()];
    assert_eq!(result(&files, &path), owned("skipped", Some("no_detector")));
    assert_eq!(file.sha256.unwrap().to_string(), hex(MARKER));
    assert_eq!(file.ioc_check.as_ref().unwrap().as_str(), "unavailable");
    assert_eq!(file.yara_check.as_ref().unwrap().as_str(), "unavailable");
    assert_eq!((summary.ioc_hashes, summary.yara_rules), (0, 0));
    assert_eq!((summary.clean, summary.skipped), (0, 1));
    assert_eq!(summary.complete, Some(false));
    assert_eq!(summary.findings_queued, Some(0));
    assert_eq!(summary.findings_dropped, Some(0));
}

#[test]
fn private_only_yara_preserves_the_definition_count_without_claiming_a_check() {
    let tmp = TempDir::new("scan-private");
    let config = tmp.config("", 0o600);
    write_pack(
        &tmp.pack(),
        1,
        &[
            ("fim/demo.yaml", b"verified, not parsed\n"),
            ("yara/demo.yar", b"private rule helper { condition: true }"),
        ],
    );
    let mut agent = Agent::start(&config);
    agent.wait_for(READY);
    let path = tmp.0.join("marker.sh");
    fs::write(&path, MARKER).unwrap();
    let (files, summary) = scan(&tmp.socket(), &path);
    let file = &files[path.to_str().unwrap()];
    assert_eq!((summary.ioc_hashes, summary.yara_rules), (0, 1));
    assert_eq!(summary.complete, Some(false));
    assert_eq!((summary.clean, summary.skipped), (0, 1));
    assert_eq!(result(&files, &path), owned("skipped", Some("no_detector")));
    assert_eq!(file.yara_check.as_ref().unwrap().as_str(), "unavailable");
    assert_eq!(file.sha256.unwrap().to_string(), hex(MARKER));
    assert!(file.matches.items().is_empty());
}

#[test]
fn a_file_out_of_time_is_timed_out_and_bad_paths_are_refused() {
    let tmp = TempDir::new("scan-timeout");
    let mut agent = Agent::start_with(&configure(&tmp), &[("SYTE_TEST_SCAN", "file=0")]);
    agent.wait_for(READY);
    let dir = tmp.0.join("fixtures");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("slow.sh"), MARKER).unwrap();
    let (files, summary) = scan(&tmp.socket(), &dir);
    assert_eq!(
        result(&files, &dir.join("slow.sh")),
        owned("timed_out", None)
    );
    assert_eq!((summary.files, summary.timed_out), (1, 1));
    assert_eq!(summary.complete, Some(false));
    let slow = &files[dir.join("slow.sh").to_str().unwrap()];
    assert_eq!(slow.ioc_check.as_ref().unwrap().as_str(), "skipped");
    assert_eq!(slow.yara_check.as_ref().unwrap().as_str(), "timed_out");

    let refused = |path: &str| {
        let request = Request::Scan(ScanParams {
            path: PathText::from(path),
        });
        match &ask(&tmp.socket(), request)[..] {
            [line] => match &line.response {
                Response::Error(body) => body.code.clone(),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(refused("fixtures"), ErrorCode::InvalidRequest);
    let gone = dir.join("gone");
    assert_eq!(refused(gone.to_str().unwrap()), ErrorCode::NotFound);
}
