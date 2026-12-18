use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;

use sha2::Digest;
use syte_engine::ioc::{IocSetBuilder, parse_list};
use syte_engine::rules::Source;
use syte_engine::yara::{RuleSource, YaraRules, compile};

use super::*;
use crate::test_support::TempDir;

const MARKER: &[u8] = b"#!/bin/sh\necho syte-scan-marker\n";
const KNOWN_BAD: &[u8] = b"generated known-bad fixture\n";

fn hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn ioc_set() -> Arc<IocSet> {
    let text = format!(
        "#ioc-list 1\n#type: sha256\n#id: local-scan\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{} Fixture\n",
        hex(KNOWN_BAD)
    );
    let mut builder = IocSetBuilder::new();
    builder.add(parse_list(Source::Local, "scan.ioc.txt", text.as_bytes()));
    Arc::new(builder.finish().into_set())
}

fn yara_rules() -> YaraRules {
    let rule = b"rule marker { strings: $a = \"syte-scan-marker\" condition: $a }";
    compile(&[RuleSource {
        name: "demo.yar",
        bytes: rule,
    }])
    .unwrap()
}

struct Scan {
    files: Vec<ScanFile>,
    stopped: Option<&'static str>,
    counts: Counts,
}

impl Scan {
    fn of(&self, path: &Path) -> &ScanFile {
        let shown = PathText::from_bytes(path.as_os_str().as_bytes());
        self.files
            .iter()
            .find(|f| f.path == shown)
            .unwrap_or_else(|| panic!("{} not reported: {:?}", path.display(), self.files))
    }

    /// Outcome and reason of `path`.
    fn result(&self, path: &Path) -> (String, Option<String>) {
        let file = self.of(path);
        (
            file.outcome.as_str().to_owned(),
            file.reason.as_ref().map(|r| r.as_str().to_owned()),
        )
    }
}

fn scan_with(
    path: &Path,
    bounds: ScanBounds,
    alerts: Option<&ScanAlerts>,
    stop: bool,
) -> Result<Scan, (ErrorCode, String)> {
    let ioc = ioc_set();
    let rules = yara_rules();
    let limits = ScanLimits {
        max_bytes: bounds.file_bytes,
        timeout: bounds.file_timeout,
    };
    let stop = AtomicBool::new(stop);
    let mut walk = Walk {
        bounds,
        deadline: Instant::now() + bounds.total_timeout,
        stop: &stop,
        alerts,
        ioc: &ioc,
        yara: YaraScanner::new(&rules, limits),
        hasher: FileHasher::new(),
        root_dev: 0,
        entries: 0,
        files: Vec::new(),
        summary: Counts::default(),
        stopped: None,
    };
    walk.root(path)?;
    Ok(Scan {
        files: walk.files,
        stopped: walk.stopped,
        counts: walk.summary,
    })
}

fn scan(path: &Path) -> Scan {
    scan_with(path, ScanBounds::default(), None, false).unwrap()
}

fn outcome(outcome: &str, reason: Option<&str>) -> (String, Option<String>) {
    (outcome.to_owned(), reason.map(str::to_owned))
}

#[test]
fn matches_clean_files_and_skips_are_reported_distinctly() {
    let tmp = TempDir::new("scan-kinds");
    let dir = tmp.path();
    fs::write(dir.join("bad.bin"), KNOWN_BAD).unwrap();
    fs::write(dir.join("marker.sh"), MARKER).unwrap();
    fs::write(dir.join("clean.sh"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::write(dir.join("notes.txt"), b"not a YARA target\n").unwrap();
    fs::File::create(dir.join("big.sh"))
        .unwrap()
        .set_len(SCAN_MAX_BYTES + 1)
        .unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join("fifo"),
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let _socket = UnixListener::bind(dir.join("socket")).unwrap();
    symlink(dir.join("marker.sh"), dir.join("link")).unwrap();
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/locked.sh"), MARKER).unwrap();
    fs::set_permissions(dir.join("sub/locked.sh"), fs::Permissions::from_mode(0o000)).unwrap();

    let result = scan(dir);
    let bad = result.of(&dir.join("bad.bin"));
    assert_eq!(bad.outcome.as_str(), "matched");
    assert_eq!(bad.sha256.map(|d| d.to_string()), Some(hex(KNOWN_BAD)));
    assert_eq!(
        bad.matches.items(),
        [NameText::from("ioc:local-scan")].as_slice()
    );
    let marker = result.of(&dir.join("marker.sh"));
    assert_eq!(marker.outcome.as_str(), "matched");
    assert_eq!(
        marker.matches.items(),
        [NameText::from("yara:demo:marker")].as_slice()
    );
    for clean in ["clean.sh", "notes.txt"] {
        assert_eq!(
            result.result(&dir.join(clean)),
            outcome("clean", None),
            "{clean}"
        );
        assert!(result.of(&dir.join(clean)).sha256.is_some());
    }
    for (name, reason) in [
        ("big.sh", "too_large"),
        ("fifo", "special"),
        ("socket", "special"),
        ("link", "symlink"),
    ] {
        assert_eq!(
            result.result(&dir.join(name)),
            outcome("skipped", Some(reason)),
            "{name}"
        );
    }
    if !rustix::process::geteuid().is_root() {
        assert_eq!(
            result.result(&dir.join("sub/locked.sh")),
            outcome("skipped", Some("unreadable"))
        );
    }
    // Sorted by name per directory, the subdirectory's entries in place.
    let names: Vec<String> = result
        .files
        .iter()
        .map(|f| f.path.to_string()[dir.as_os_str().len() + 1..].to_owned())
        .collect();
    assert_eq!(
        names,
        [
            "bad.bin",
            "big.sh",
            "clean.sh",
            "fifo",
            "link",
            "marker.sh",
            "notes.txt",
            "socket",
            "sub/locked.sh"
        ]
    );
    assert_eq!(result.stopped, None);
    assert_eq!(
        (result.counts.matched, result.counts.clean),
        (2, 2),
        "{:?}",
        result.counts
    );
    let mut read = KNOWN_BAD.len() + MARKER.len() + 21 + 18;
    if rustix::process::geteuid().is_root() {
        read += MARKER.len();
    }
    assert_eq!(result.counts.bytes, u64::try_from(read).unwrap());
}

#[test]
fn a_requested_symlink_or_file_is_reported_alone() {
    let tmp = TempDir::new("scan-root");
    let file = tmp.path().join("marker.sh");
    fs::write(&file, MARKER).unwrap();
    let link = tmp.path().join("link");
    symlink(&file, &link).unwrap();
    let result = scan(&link);
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.result(&link), outcome("skipped", Some("symlink")));
    let result = scan(&file);
    assert_eq!(result.files.len(), 1);
    assert_eq!(result.result(&file), outcome("matched", None));
    let missing = scan_with(&tmp.path().join("gone"), ScanBounds::default(), None, false);
    assert!(matches!(missing, Err((ErrorCode::NotFound, _))));
}

#[test]
fn virtual_file_systems_are_excluded() {
    for path in ["/proc", "/proc/self/status"] {
        let result = scan(Path::new(path));
        assert_eq!(result.files.len(), 1, "{path}");
        assert_eq!(
            result.result(Path::new(path)),
            outcome("skipped", Some("excluded")),
            "{path}"
        );
    }
}

#[test]
fn a_file_out_of_time_is_timed_out_not_clean() {
    let tmp = TempDir::new("scan-timeout");
    fs::write(tmp.path().join("slow.sh"), MARKER).unwrap();
    fs::write(tmp.path().join("slow.txt"), b"some text\n").unwrap();
    let bounds = ScanBounds {
        file_timeout: Duration::ZERO,
        ..ScanBounds::default()
    };
    let result = scan_with(tmp.path(), bounds, None, false).unwrap();
    for name in ["slow.sh", "slow.txt"] {
        assert_eq!(
            result.result(&tmp.path().join(name)),
            outcome("timed_out", None),
            "{name}"
        );
    }
    assert_eq!(result.counts.timed_out, 2);
}

#[test]
fn bounds_stop_the_scan_and_say_which() {
    let tmp = TempDir::new("scan-bounds");
    let dir = tmp.path();
    fs::create_dir_all(dir.join("a/b")).unwrap();
    for name in ["1", "2", "3", "a/b/deep"] {
        fs::write(dir.join(name), name).unwrap();
    }
    let run = |bounds: ScanBounds| scan_with(dir, bounds, None, false).unwrap();
    let deep = run(ScanBounds {
        depth: 1,
        ..ScanBounds::default()
    });
    assert_eq!(
        deep.result(&dir.join("a/b")),
        outcome("skipped", Some("too_deep"))
    );
    assert_eq!(deep.stopped, None);
    let files = run(ScanBounds {
        files: 2,
        ..ScanBounds::default()
    });
    assert_eq!((files.files.len(), files.stopped), (2, Some("file_limit")));
    let entries = run(ScanBounds {
        entries: 2,
        ..ScanBounds::default()
    });
    assert_eq!(
        (entries.files.len(), entries.stopped),
        (0, Some("entry_limit"))
    );
    let bytes = run(ScanBounds {
        bytes: 2,
        ..ScanBounds::default()
    });
    assert_eq!((bytes.files.len(), bytes.stopped), (2, Some("byte_limit")));
    let time = run(ScanBounds {
        total_timeout: Duration::ZERO,
        ..ScanBounds::default()
    });
    assert_eq!((time.files.len(), time.stopped), (0, Some("time_limit")));
    let stopped = scan_with(dir, ScanBounds::default(), None, true).unwrap();
    assert_eq!(stopped.stopped, Some("shutdown"));
}

#[test]
fn matches_go_to_the_inbox_until_it_is_full() {
    let tmp = TempDir::new("scan-inbox");
    fs::write(tmp.path().join("both.sh"), MARKER).unwrap();
    fs::write(tmp.path().join("bad.bin"), KNOWN_BAD).unwrap();
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&woken);
    let alerts = ScanAlerts {
        inbox: Arc::new(Inbox::default()),
        wake: Box::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        }),
    };
    let result = scan_with(tmp.path(), ScanBounds::default(), Some(&alerts), false).unwrap();
    assert_eq!(result.counts.dropped, 0);
    let found: Vec<Finding> = alerts.inbox.drain().into();
    assert_eq!(found.len(), 2);
    assert!(matches!(&found[0].matched, Matched::Ioc(_)));
    assert_eq!(found[0].digest.to_string(), hex(KNOWN_BAD));
    assert!(matches!(&found[1].matched, Matched::Yara(hit) if hit.rule() == "marker"));
    assert_eq!(woken.load(Ordering::Relaxed), 2);

    for _ in 0..INBOX_MAX {
        let finding = Finding {
            path: PathText::from("/x"),
            file_id: found[0].file_id,
            digest: found[0].digest,
            matched: Matched::Ioc(ioc_set()),
            at: found[0].at,
        };
        assert!(alerts.inbox.push(finding));
    }
    let result = scan_with(tmp.path(), ScanBounds::default(), Some(&alerts), false).unwrap();
    assert_eq!(result.counts.dropped, 2);
    assert_eq!(result.counts.matched, 2, "results stay whole");
}

#[test]
fn one_scan_runs_at_a_time() {
    let scanner = Scanner {
        config: Arc::new(ConfigState::new(
            syte_common::Config::default(),
            syte_trusted_files::config_file::Origin::File,
            crate::rules::Rules::empty(),
        )),
        hub: Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
        boot_id: BootId::from_bytes([1; 16]),
        bounds: ScanBounds::default(),
        alerts: None,
        stop: AtomicBool::new(false),
        state: Mutex::new(State::default()),
        wake: Condvar::new(),
    };
    let first = scanner.request(PathBuf::from("/a")).unwrap();
    assert_eq!(scanner.request(PathBuf::from("/b")), None);
    assert!(scanner.take(first).is_none());
    lock(&scanner.state).running = false;
    lock(&scanner.state).done = Some((first, Err((ErrorCode::Internal, String::new()))));
    let second = scanner.request(PathBuf::from("/b")).unwrap();
    assert_ne!(first, second);
    assert!(
        scanner.take(first).is_none(),
        "a new scan drops the old answer"
    );
}
