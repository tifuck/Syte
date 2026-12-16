use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use antimalware_common::{AbsPath, Sha256};
use sha2::Digest;

use super::walk::{Bounds, Problem, open_dir, open_file, walk};
use super::*;
use crate::test_support::TempDir;

/// A pack rule with id `id` (`LNX-<TACTIC>-<n>`), valid in a pack.
fn pack_rule(id: &str) -> String {
    format!(
        "format: 1\nid: {id}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: process.exec\n"
    )
}

/// A valid local rule with id `LOCAL-<name>`.
fn local_rule(name: &str) -> String {
    pack_rule(&format!("LOCAL-{name}"))
}

/// Creates the directories of `rel` below `root`, each mode `0755`.
fn mkdirs(root: &Path, rel: &str) {
    let mut dir = root.to_path_buf();
    for part in Path::new(rel).iter() {
        dir.push(part);
        match DirBuilder::new().mode(0o755).create(&dir) {
            Ok(()) => fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap(),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("{}: {e}", dir.display()),
        }
    }
}

/// Writes `bytes` at `rel` below `root`, mode `0644`.
fn put(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = Path::new(rel).parent() {
        mkdirs(root, &parent.to_string_lossy());
    }
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    path
}

fn sha256(bytes: &[u8]) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(bytes).into())
}

/// Writes a pack of `files` (path, content) and its manifest at `version`.
fn write_pack(root: &Path, version: u64, files: &[(&str, &[u8])]) {
    let mut listed: Vec<&(&str, &[u8])> = files.iter().collect();
    listed.sort_by_key(|(path, _)| *path);
    let mut manifest = format!(
        "#pack-manifest 1\n#pack: default\n#version: {version}\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n"
    );
    for kind in ["behavior", "fim"] {
        if listed
            .iter()
            .any(|(p, _)| p.starts_with(&format!("{kind}/")))
        {
            manifest.push_str(&format!("#format_{kind}: 1\n"));
        }
    }
    manifest.push('\n');
    for (path, bytes) in listed {
        put(root, path, bytes);
        manifest.push_str(&format!("{} {} {path}\n", sha256(bytes), bytes.len()));
    }
    put(root, MANIFEST_NAME, manifest.as_bytes());
}

/// A temp dir with a pack root `pack` and a local directory `rules.d`,
/// both `0755`.
struct Dirs {
    tmp: TempDir,
    config: RulesConfig,
}

impl Dirs {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
        mkdirs(tmp.path(), "pack");
        mkdirs(tmp.path(), "rules.d");
        let abs = |name: &str| AbsPath::new(&tmp.path().join(name).to_string_lossy()).unwrap();
        let config = RulesConfig {
            packaged_dir: abs("pack"),
            local_dir: abs("rules.d"),
        };
        Self { tmp, config }
    }

    fn pack(&self) -> PathBuf {
        self.tmp.path().join("pack")
    }

    fn local(&self) -> PathBuf {
        self.tmp.path().join("rules.d")
    }

    /// A good pack at `version`: one behavior rule, one watchlist, a
    /// README.
    fn good_pack(&self, version: u64) {
        let rule = pack_rule("LNX-EXEC-0001");
        write_pack(
            &self.pack(),
            version,
            &[
                ("behavior/execution/LNX-EXEC-0001.yaml", rule.as_bytes()),
                ("fim/demo.yaml", b"anything: verified, not parsed here\n"),
            ],
        );
        put(&self.pack(), "README.md", b"# docs\n");
        put(&self.pack(), "behavior/README.md", b"# docs\n");
    }
}

fn ids(rules: &Rules) -> Vec<&str> {
    rules
        .set()
        .rules()
        .iter()
        .map(|r| r.id().as_str())
        .collect()
}

fn counter(rules: &Rules, name: &str) -> Option<u64> {
    rules
        .counters()
        .into_iter()
        .find(|c| c.name.as_str() == name)
        .map(|c| c.value)
}

/// Loads at start and checks the pack was refused: local rules only.
fn refused_at_start(dirs: &Dirs) -> Rules {
    let rules = load_at_start(&dirs.config);
    assert!(rules.pack_refused());
    assert_eq!(rules.pack(), None);
    assert!(!ids(&rules).contains(&"LNX-EXEC-0001"), "{:?}", ids(&rules));
    rules
}

/// The reason `load` gives for refusing the pack.
fn refusal(dirs: &Dirs) -> String {
    let (_, why) = load(&dirs.config, None);
    why.expect("the pack is refused")
}

#[test]
fn a_good_pack_and_local_files_load_together() {
    let dirs = Dirs::new("good");
    dirs.good_pack(3);
    put(&dirs.local(), "10-a.rules.yaml", local_rule("A").as_bytes());
    put(&dirs.local(), "notes.txt", b"not read");
    put(&dirs.local(), ".hidden.rules.yaml", b"not read either");
    let rules = load_at_start(&dirs.config);
    assert!(!rules.pack_refused());
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-A"]);
    let pack = rules.pack().unwrap();
    assert_eq!((pack.pack(), pack.version()), ("default", 3));
    assert_eq!(rules.local_skipped(), 0);
    assert_eq!(counter(&rules, "rules.loaded"), Some(2));
    assert_eq!(counter(&rules, "rules.overrides"), Some(0));
    assert_eq!(counter(&rules, "rules.local_skipped"), Some(0));
    assert_eq!(counter(&rules, "rules.pack.default.version"), Some(3));
}

#[test]
fn the_repository_pack_loads() {
    fn copy(from: &Path, to: &Path, rel: &str) {
        for entry in fs::read_dir(from.join(rel)).unwrap() {
            let entry = entry.unwrap();
            let rel = format!("{rel}{}", entry.file_name().to_str().unwrap());
            if entry.file_type().unwrap().is_dir() {
                mkdirs(to, &rel);
                copy(from, to, &format!("{rel}/"));
            } else {
                put(to, &rel, &fs::read(entry.path()).unwrap());
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let dirs = Dirs::new("repo");
    copy(&root, &dirs.pack(), "");
    let rules = load_at_start(&dirs.config);
    assert!(!rules.pack_refused());
    assert_eq!(rules.pack().map(PackRecord::pack), Some("default"));
    assert_eq!(rules.pack().map(PackRecord::version), Some(2));
    assert_eq!(ids(&rules), ["LNX-EXEC-0004"]);
    assert_eq!(counter(&rules, "rules.loaded"), Some(1));
}

#[test]
fn an_empty_set_has_no_pack() {
    let rules = Rules::empty();
    assert!(rules.set().rules().is_empty());
    assert_eq!(rules.pack(), None);
    assert!(!rules.pack_refused());
    assert_eq!(counter(&rules, "rules.loaded"), Some(0));
    assert!(
        rules
            .counters()
            .iter()
            .all(|c| !c.name.as_str().starts_with("rules.pack."))
    );
}

#[test]
fn a_missing_pack_or_manifest_is_refused() {
    let dirs = Dirs::new("missing");
    fs::remove_dir(dirs.pack()).unwrap();
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let rules = refused_at_start(&dirs);
    assert_eq!(ids(&rules), ["LOCAL-A"], "local files still load");
    assert_eq!(rules.local_skipped(), 0);

    mkdirs(dirs.tmp.path(), "pack");
    dirs.good_pack(1);
    fs::remove_file(dirs.pack().join(MANIFEST_NAME)).unwrap();
    assert!(refusal(&dirs).contains("P001"), "{}", refusal(&dirs));
}

#[test]
fn an_altered_missing_or_extra_file_refuses_the_pack() {
    let dirs = Dirs::new("altered");
    dirs.good_pack(1);
    let rule = dirs.pack().join("behavior/execution/LNX-EXEC-0001.yaml");
    let text = fs::read_to_string(&rule).unwrap();
    fs::write(&rule, text.replace("title: T", "title: X")).unwrap();
    refused_at_start(&dirs);
    assert!(refusal(&dirs).contains("P017"), "{}", refusal(&dirs));

    dirs.good_pack(1);
    put(&dirs.pack(), "fim/extra.yaml", b"x\n");
    assert!(refusal(&dirs).contains("P015"), "{}", refusal(&dirs));

    fs::remove_file(dirs.pack().join("fim/extra.yaml")).unwrap();
    fs::remove_file(dirs.pack().join("fim/demo.yaml")).unwrap();
    assert!(refusal(&dirs).contains("P014"), "{}", refusal(&dirs));
}

#[test]
fn an_invalid_pack_rule_refuses_the_pack() {
    let dirs = Dirs::new("invalid");
    let bad = pack_rule("LNX-EXEC-0001").replace("severity: low", "severity: loud");
    write_pack(
        &dirs.pack(),
        1,
        &[("behavior/execution/LNX-EXEC-0001.yaml", bad.as_bytes())],
    );
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let rules = refused_at_start(&dirs);
    assert_eq!(ids(&rules), ["LOCAL-A"]);
    let why = refusal(&dirs);
    assert!(why.contains("a rule file of the pack is invalid"), "{why}");
}

#[test]
fn a_symlink_in_the_pack_refuses_it_and_is_not_followed() {
    let dirs = Dirs::new("pack-link");
    dirs.good_pack(1);
    let outside = put(dirs.tmp.path(), "outside.md", b"# elsewhere\n");
    symlink(&outside, dirs.pack().join("LINK.md")).unwrap();
    refused_at_start(&dirs);
    let why = refusal(&dirs);
    assert!(why.contains("P015"), "{why}");

    // The root itself as a symlink.
    fs::remove_file(dirs.pack().join("LINK.md")).unwrap();
    let real = dirs.tmp.path().join("real-pack");
    fs::rename(dirs.pack(), &real).unwrap();
    symlink(&real, dirs.pack()).unwrap();
    let tree = walk(&dirs.pack(), PACK_BOUNDS, &pack_want);
    assert!(tree.items.is_empty());
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::Symlink,
            ..
        }]
    ));
    refused_at_start(&dirs);
}

#[test]
fn a_too_deep_tree_refuses_the_pack() {
    let dirs = Dirs::new("deep");
    dirs.good_pack(1);
    put(
        &dirs.pack(),
        "behavior/execution/sub/README.md",
        b"# deep\n",
    );
    let tree = walk(&dirs.pack(), PACK_BOUNDS, &pack_want);
    let finding = tree
        .findings
        .iter()
        .find(|f| f.path == "behavior/execution/sub")
        .unwrap();
    assert!(matches!(finding.problem, Problem::Directory));
    assert!(
        tree.items
            .iter()
            .any(|i| i.path == "behavior/execution/sub" && i.bytes.is_none())
    );
    assert!(!tree.items.iter().any(|i| i.path.ends_with("sub/README.md")));
    refused_at_start(&dirs);
}

#[test]
fn unsafe_modes_refuse_the_pack_and_skip_local_files() {
    let dirs = Dirs::new("modes");
    dirs.good_pack(1);
    let rule = dirs.pack().join("behavior/execution/LNX-EXEC-0001.yaml");
    fs::set_permissions(&rule, Permissions::from_mode(0o664)).unwrap();
    refused_at_start(&dirs);
    assert!(refusal(&dirs).contains("P014"), "{}", refusal(&dirs));
    fs::set_permissions(&rule, Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(dirs.pack().join("fim"), Permissions::from_mode(0o757)).unwrap();
    refused_at_start(&dirs);
    fs::set_permissions(dirs.pack().join("fim"), Permissions::from_mode(0o755)).unwrap();
    // A finding the verifier cannot see (an unsafe directory holding only
    // documentation) refuses the pack too.
    put(&dirs.pack(), "docs/README.md", b"# docs\n");
    fs::set_permissions(dirs.pack().join("docs"), Permissions::from_mode(0o775)).unwrap();
    assert_eq!(refusal(&dirs), "1 finding(s) reading the directory");
    fs::remove_dir_all(dirs.pack().join("docs")).unwrap();

    let a = put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    put(&dirs.local(), "b.rules.yaml", local_rule("B").as_bytes());
    fs::set_permissions(&a, Permissions::from_mode(0o646)).unwrap();
    let rules = load_at_start(&dirs.config);
    assert!(!rules.pack_refused());
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-B"]);
    assert_eq!(rules.local_skipped(), 1);

    // A writable local directory: nothing local loads.
    fs::set_permissions(dirs.local(), Permissions::from_mode(0o775)).unwrap();
    let rules = load_at_start(&dirs.config);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001"]);
    assert_eq!(rules.local_skipped(), 1);
}

#[test]
fn local_symlinks_directories_and_sockets_are_skipped_and_counted() {
    let dirs = Dirs::new("local");
    dirs.good_pack(1);
    let outside = put(
        dirs.tmp.path(),
        "outside.rules.yaml",
        local_rule("OUT").as_bytes(),
    );
    symlink(&outside, dirs.local().join("link.rules.yaml")).unwrap();
    symlink("/nonexistent", dirs.local().join("dangling")).unwrap();
    mkdirs(&dirs.local(), "sub.rules.yaml");
    put(
        &dirs.local(),
        "sub.rules.yaml/c.rules.yaml",
        local_rule("C").as_bytes(),
    );
    let _socket = UnixListener::bind(dirs.local().join("s.rules.yaml")).unwrap();
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let rules = load_at_start(&dirs.config);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-A"]);
    assert_eq!(rules.local_skipped(), 4);
    assert_eq!(counter(&rules, "rules.local_skipped"), Some(4));

    let tree = walk(&dirs.local(), LOCAL_BOUNDS, &local_want);
    let problems: Vec<(&str, String)> = tree
        .findings
        .iter()
        .map(|f| (f.path.as_str(), f.problem.to_string()))
        .collect();
    assert_eq!(
        problems,
        [
            ("dangling", "a symbolic link; not followed".to_owned()),
            (
                "link.rules.yaml",
                "a symbolic link; not followed".to_owned()
            ),
            ("s.rules.yaml", "not a regular file; not read".to_owned()),
            (
                "sub.rules.yaml",
                "a directory where only files are read; not read".to_owned()
            ),
        ]
    );
    assert!(
        tree.items.iter().all(|i| i.bytes.is_some()),
        "nothing irregular listed"
    );
}

#[test]
fn an_oversized_or_invalid_local_file_is_skipped() {
    let dirs = Dirs::new("oversized");
    dirs.good_pack(1);
    let big = format!("{}#{}\n", local_rule("BIG"), "x".repeat(FILE_MAX_BYTES));
    put(&dirs.local(), "big.rules.yaml", big.as_bytes());
    put(&dirs.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    put(&dirs.local(), "ok.rules.yaml", local_rule("OK").as_bytes());
    let tree = walk(&dirs.local(), LOCAL_BOUNDS, &local_want);
    let read = tree
        .items
        .iter()
        .find(|i| i.path == "big.rules.yaml")
        .unwrap();
    assert_eq!(
        read.bytes.as_ref().unwrap().len(),
        FILE_MAX_BYTES + 1,
        "cap plus one"
    );
    let rules = load_at_start(&dirs.config);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-OK"]);
    assert_eq!(rules.local_skipped(), 2);
    assert!(!rules.pack_refused(), "local files never refuse the pack");
}

#[test]
fn a_missing_local_directory_is_no_finding() {
    let dirs = Dirs::new("no-local");
    dirs.good_pack(1);
    fs::remove_dir(dirs.local()).unwrap();
    let rules = load_at_start(&dirs.config);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001"]);
    assert_eq!(rules.local_skipped(), 0);

    // A local path that is a file is a finding.
    put(dirs.tmp.path(), "rules.d", b"");
    let rules = load_at_start(&dirs.config);
    assert_eq!(rules.local_skipped(), 1);
    let tree = walk(&dirs.local(), LOCAL_BOUNDS, &local_want);
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::NotADirectory,
            ..
        }]
    ));

    // A root the agent may not read is a read error.
    if !rustix::process::geteuid().is_root() {
        fs::remove_file(dirs.local()).unwrap();
        mkdirs(dirs.tmp.path(), "rules.d");
        fs::set_permissions(dirs.local(), Permissions::from_mode(0o000)).unwrap();
        let tree = walk(&dirs.local(), LOCAL_BOUNDS, &local_want);
        fs::set_permissions(dirs.local(), Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(
                tree.findings[..],
                [walk::Finding {
                    problem: Problem::Io(_),
                    ..
                }]
            ),
            "{:?}",
            tree.findings
        );
    }
}

#[test]
fn reload_keeps_the_running_set_when_the_pack_fails_and_swaps_on_success() {
    let dirs = Dirs::new("reload");
    dirs.good_pack(2);
    let running = load_at_start(&dirs.config);
    assert_eq!(running.pack().unwrap().version(), 2);

    // The same pack, a new local file: reloaded.
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let next = reload(&dirs.config, &running).unwrap();
    assert_eq!(ids(&next), ["LNX-EXEC-0001", "LOCAL-A"]);

    // An older pack: refused, the caller keeps `running`.
    dirs.good_pack(1);
    let why = reload(&dirs.config, &next).unwrap_err();
    assert!(why.contains("older than the active pack"), "{why}");

    // Same version, other manifest: a conflict.
    write_pack(&dirs.pack(), 2, &[("fim/other.yaml", b"x\n")]);
    fs::remove_dir_all(dirs.pack().join("behavior")).unwrap();
    fs::remove_file(dirs.pack().join("fim/demo.yaml")).unwrap();
    let why = reload(&dirs.config, &next).unwrap_err();
    assert!(why.contains("same version, different manifest"), "{why}");

    // A broken pack while one is active: refused.
    dirs.good_pack(3);
    fs::write(dirs.pack().join("fim/demo.yaml"), b"tampered\n").unwrap();
    let why = reload(&dirs.config, &next).unwrap_err();
    assert!(
        why.starts_with("rule pack ") && why.contains("P01"),
        "{why}"
    );

    // A newer good pack: swapped.
    dirs.good_pack(3);
    fs::remove_file(dirs.pack().join("fim/other.yaml")).unwrap();
    let newer = reload(&dirs.config, &next).unwrap();
    assert_eq!(newer.pack().unwrap().version(), 3);
    assert!(!newer.pack_refused());
}

#[test]
fn reload_without_an_active_pack_goes_on_with_local_rules() {
    let dirs = Dirs::new("reload-nopack");
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let running = refused_at_start(&dirs);
    put(&dirs.local(), "b.rules.yaml", local_rule("B").as_bytes());
    let next = reload(&dirs.config, &running).unwrap();
    assert!(next.pack_refused());
    assert_eq!(ids(&next), ["LOCAL-A", "LOCAL-B"]);

    // The pack appears: activated.
    dirs.good_pack(1);
    let next = reload(&dirs.config, &next).unwrap();
    assert_eq!(ids(&next), ["LNX-EXEC-0001", "LOCAL-A", "LOCAL-B"]);
}

#[test]
fn the_walk_stops_at_its_entry_and_byte_bounds() {
    let tmp = TempDir::new("bounds");
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
    for name in ["a", "b", "c"] {
        put(tmp.path(), name, b"12345");
    }
    let read = |_: &str| Want::Read(10);
    let bounds = |entries, total_bytes| Bounds {
        depth: 1,
        entries,
        total_bytes,
        list_irregular: false,
    };
    let tree = walk(tmp.path(), bounds(3, 15), &read);
    assert_eq!(tree.items.len(), 3);
    assert!(tree.findings.is_empty(), "{:?}", tree.findings);

    let tree = walk(tmp.path(), bounds(2, 15), &read);
    assert_eq!(tree.items.len(), 2);
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::Entries(2),
            ..
        }]
    ));

    let tree = walk(tmp.path(), bounds(3, 14), &read);
    let paths: Vec<&str> = tree.items.iter().map(|i| i.path.as_str()).collect();
    assert_eq!(paths, ["a", "b"], "the file over the bound is left out");
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::Bytes(14),
            ..
        }]
    ));

    // A file over its cap is read to the cap plus one byte.
    let tree = walk(tmp.path(), bounds(3, 100), &|_| Want::Read(3));
    assert!(
        tree.items
            .iter()
            .all(|i| i.bytes.as_deref() == Some(b"1234".as_slice()))
    );
}

#[test]
fn the_walk_reads_three_pack_levels_and_lists_documentation_unread() {
    let tmp = TempDir::new("levels");
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
    put(tmp.path(), "a/b/c", b"x");
    put(tmp.path(), "a/b/d/e", b"x");
    put(tmp.path(), "a/README.md", b"never read");
    fs::set_permissions(
        tmp.path().join("a/README.md"),
        Permissions::from_mode(0o000),
    )
    .unwrap();
    let tree = walk(tmp.path(), PACK_BOUNDS, &pack_want);
    let items: Vec<(&str, Option<&[u8]>)> = tree
        .items
        .iter()
        .map(|i| (i.path.as_str(), i.bytes.as_deref()))
        .collect();
    assert_eq!(
        items,
        [
            ("a/README.md", Some(b"".as_slice())),
            ("a/b/c", Some(b"x".as_slice())),
            ("a/b/d", None),
        ]
    );
    assert_eq!(tree.findings.len(), 1);
}

#[test]
fn names_that_are_not_utf8_are_findings() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dirs = Dirs::new("utf8");
    dirs.good_pack(1);
    let name = OsStr::from_bytes(b"bad\xff.rules.yaml");
    fs::write(dirs.local().join(name), local_rule("X")).unwrap();
    fs::set_permissions(dirs.local().join(name), Permissions::from_mode(0o644)).unwrap();
    let rules = load_at_start(&dirs.config);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001"]);
    assert_eq!(rules.local_skipped(), 1);
    let tree = walk(&dirs.local(), LOCAL_BOUNDS, &local_want);
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::NotUtf8,
            ..
        }]
    ));

    fs::rename(dirs.local().join(name), dirs.pack().join(name)).unwrap();
    refused_at_start(&dirs);
}

#[test]
fn owners_and_modes_follow_the_configuration_rule() {
    assert!(walk::check_access(0, 0o644, 1000).is_ok());
    assert!(walk::check_access(1000, 0o755, 1000).is_ok());
    assert!(matches!(
        walk::check_access(1001, 0o644, 1000),
        Err(Problem::Owner(1001))
    ));
    assert!(matches!(
        walk::check_access(0, 0o100664, 1000),
        Err(Problem::Writable(0o664))
    ));
    assert!(matches!(
        walk::check_access(0, 0o646, 1000),
        Err(Problem::Writable(0o646))
    ));
    assert_eq!(
        Problem::Owner(7).to_string(),
        "owned by uid 7; must be owned by root or the agent's user"
    );
    assert_eq!(
        Problem::Writable(0o664).to_string(),
        "mode 0664 is writable by group or others"
    );
}

#[test]
fn opens_never_follow_block_or_leak_a_descriptor() {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::FdFlags;
    use std::os::fd::AsFd;
    let tmp = TempDir::new("open");
    put(tmp.path(), "f", b"x");
    mkdirs(tmp.path(), "d");
    symlink(tmp.path().join("f"), tmp.path().join("lf")).unwrap();
    symlink(tmp.path().join("d"), tmp.path().join("ld")).unwrap();
    let root = rustix::fs::open(
        tmp.path(),
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::mknodat(
        &root,
        "p",
        rustix::fs::FileType::Fifo,
        Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    assert!(matches!(
        open_file(root.as_fd(), c"lf"),
        Err(Problem::Symlink)
    ));
    assert!(matches!(
        open_dir(root.as_fd(), c"ld"),
        Err(Problem::Symlink)
    ));
    assert!(matches!(open_dir(root.as_fd(), c"f"), Err(Problem::Io(_))));
    let dir = open_dir(root.as_fd(), c"d").unwrap();
    let file = open_file(root.as_fd(), c"f").unwrap();
    for fd in [&dir, &file] {
        assert!(
            rustix::io::fcntl_getfd(fd)
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
    }
    // A FIFO opens without blocking and is refused on its descriptor.
    let fifo = crate::test_support::within("open a FIFO", move || {
        matches!(open_file(root.as_fd(), c"p"), Err(Problem::NotRegular))
    });
    assert!(fifo);
}

#[test]
fn bounds_are_the_documented_ones() {
    let bounds = |b: Bounds| (b.depth, b.entries, b.total_bytes, b.list_irregular);
    assert_eq!(bounds(PACK_BOUNDS), (3, 16384, 256 << 20, true));
    assert_eq!(bounds(LOCAL_BOUNDS), (1, 8192, 64 << 20, false));
}

#[test]
fn local_names_choose_what_is_read() {
    assert_eq!(local_want(".a.rules.yaml"), Want::Hidden);
    assert_eq!(local_want("a.rules.yaml"), Want::Read(len(FILE_MAX_BYTES)));
    assert_eq!(local_want("a.yaml"), Want::Skip);
    assert_eq!(pack_want("x/README.md"), Want::List);
    assert_eq!(
        pack_want(MANIFEST_NAME),
        Want::Read(len(MANIFEST_MAX_BYTES))
    );
    assert_eq!(pack_want("fim/a.yaml"), Want::Read(CONTENT_FILE_MAX_BYTES));
}
