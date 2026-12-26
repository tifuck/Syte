use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::Digest;
use syte_common::{
    Argv, BootId, EventPayload, EventStamper, Exec, HostId, Priority, RuleHealth, Sha256,
};
use syte_engine::alert::AgentAlert;
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::{Code, EvaluationScratch};
use syte_trusted_files::config_file::Origin;

use super::walk::{Bounds, Problem, open_dir, open_file, walk};
use super::*;
use crate::reload::{ConfigState, Outcome};
use crate::test_support::{TempDir, event};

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
    for kind in ["behavior", "fim", "ioc", "yara"] {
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
    config: Config,
}

impl Dirs {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
        mkdirs(tmp.path(), "pack");
        mkdirs(tmp.path(), "rules.d");
        let config = fixture_config(tmp.path(), "audit");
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

fn fixture_config(root: &Path, mode: &str) -> Config {
    Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {:?}\nlocal_dir = {:?}\n[response]\nmode = {mode:?}\n",
        root.join("pack"),
        root.join("rules.d")
    ))
    .unwrap()
}

fn passwd(config: &Config) -> PathBuf {
    config
        .rules()
        .packaged_dir
        .as_path()
        .with_file_name("passwd")
}

fn load_at_start(config: &Config) -> Rules {
    load(config, None, &passwd(config)).unwrap()
}

fn reload(config: &Config, running: &Rules) -> Result<Rules, String> {
    load(config, Some(running), &passwd(config)).map_err(|error| error.reason)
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
    load_at_start(&dirs.config)
        .pack_refusal
        .expect("the pack is refused")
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
fn rule_pages_report_only_loaded_metadata_and_follow_successful_publications() {
    use syte_common::{RequestId, Response, ResponseLine, Severity};

    let dirs = Dirs::new("rule-pages");
    dirs.good_pack(3);
    put(
        &dirs.local(),
        "private-override.rules.yaml",
        b"format: 1\noverride: LNX-EXEC-0001\nmode: protect\n\
          severity: high\ncomment: private-note\n",
    );
    put(&dirs.local(), "private-bad.rules.yaml", b"private-error");
    let mut docs = Vec::new();
    for n in 0..RULE_PAGE_SIZE {
        docs.push(local_rule(&format!("EXAMPLE{n}")) + "status: disabled\nattack: [T1059.004]\n");
    }
    put(
        &dirs.local(),
        "private-local.rules.yaml",
        docs.join("---\n").as_bytes(),
    );
    let state = ConfigState::new(
        dirs.config.clone(),
        Origin::File,
        load_at_start(&dirs.config),
    );
    let boot = BootId::from_bytes([7; 16]);
    let (generation, config, rules) = state.published();
    let first = rules.page(boot, generation, 0);
    assert_eq!(first.generation, 0);
    assert_eq!(first.configured_mode, config.response().mode);
    assert_eq!(first.pack.as_ref().unwrap().version, 3);
    assert!(!first.pack_refused);
    assert_eq!(first.local_skipped, 1);
    assert!(first.diagnostics > 0);
    assert_eq!(first.overrides, 1);
    assert_eq!(first.rules.items().len(), RULE_PAGE_SIZE);
    assert_eq!(first.total, 65);
    assert_eq!(first.next_offset, Some(64));
    let row = &first.rules.items()[0];
    assert_eq!(row.id.as_str(), Some("LNX-EXEC-0001"));
    assert_eq!(row.source, RuleSource::Packaged);
    assert_eq!(row.status, RuleStatus::Stable);
    assert_eq!(row.base_severity, Severity::Low);
    assert_eq!(row.severity, Severity::High);
    assert_eq!(row.overrides.as_ref().unwrap().mode, Some(Mode::Protect));
    assert_eq!(row.policy_mode, Mode::Protect);
    assert_eq!(row.effective_mode, Mode::Audit);
    let last = rules.page(boot, generation, first.next_offset.unwrap());
    assert_eq!(last.rules.items().len(), 1);
    assert_eq!(last.next_offset, None);
    let local = &last.rules.items()[0];
    assert_eq!(local.id.as_str(), Some("LOCAL-EXAMPLE63"));
    assert_eq!(local.source, RuleSource::Local);
    assert_eq!(local.techniques.items()[0].to_string(), "T1059.004");
    assert_eq!(local.effective_mode, Mode::Off);
    let past = rules.page(boot, generation, u32::MAX);
    assert!(past.rules.items().is_empty());
    assert_eq!(past.next_offset, None);
    let bytes = ResponseLine {
        id: Some(RequestId::new(1)),
        response: Response::Rules(first),
    }
    .encode()
    .unwrap();
    let json = String::from_utf8(bytes).unwrap();
    assert!(!json.contains("private-"));
    assert!(!json.contains(dirs.tmp.path().to_str().unwrap()));

    dirs.good_pack(4);
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Reloaded { .. }
    ));
    let (generation, _, current) = state.published();
    assert_eq!(generation, 1);
    assert_eq!(current.page(boot, generation, 0).pack.unwrap().version, 4);
    dirs.good_pack(2);
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Refused(_)
    ));
    let (retained, _, active) = state.published();
    assert_eq!(retained, generation);
    assert!(Arc::ptr_eq(&active, &current));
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
    assert_eq!(rules.pack().map(PackRecord::version), Some(11));
    assert_eq!(
        ids(&rules),
        [
            "LNX-C2-0001",
            "LNX-C2-0002",
            "LNX-C2-0003",
            "LNX-EXEC-0001",
            "LNX-EXEC-0004",
            "LNX-EXEC-0008",
            "LNX-EXEC-0009",
            "LNX-PERSIST-0001",
            "LNX-PERSIST-0002",
            "LNX-PERSIST-0003",
            "LNX-PERSIST-0005",
            "LNX-PERSIST-0006",
            "LNX-PERSIST-0007"
        ]
    );
    assert_eq!(counter(&rules, "rules.loaded"), Some(13));
    // The starter scan content loads with the pack: every entry of the
    // list and every YARA file.
    let list = fs::read_to_string(root.join("ioc/eset-linux.ioc.txt")).unwrap();
    let entries = list
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count();
    assert!(entries > 100, "{entries}");
    assert_eq!(list_ids(&rules), ["eset-linux"]);
    assert_eq!(rules.ioc().sha256_len(), entries);
    assert_eq!(rules.yara().map(|y| y.rule_count()), Some(67));

    // A local list streamed beside the pack's list: a digest of a file
    // generated here matches it, the pack's lists do not.
    let fixture = put(
        dirs.tmp.path(),
        "fixture.txt",
        b"benign starter content fixture
",
    );
    let digest = sha256(&fs::read(&fixture).unwrap());
    let local = ioc_list("local-fixture", "sha256", &[digest.to_string()]);
    put(&dirs.local(), "fixture.ioc.txt", local.as_bytes());
    let rules = load_at_start(&dirs.config);
    assert_eq!(list_ids(&rules), ["local-fixture", "eset-linux"]);
    let hit = rules.ioc().lookup_sha256(&digest).unwrap();
    assert_eq!(hit.list().id(), "local-fixture");
    assert!(rules.ioc().lookup_sha256(&sha256(b"other")).is_none());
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

fn publish(state: &ConfigState, config: Config) -> Outcome {
    crate::reload::reload(
        state,
        Path::new("agent.toml"),
        Ok((config, Origin::File)),
        |next, running| load(next, Some(running), &passwd(next)),
        |_| {},
    )
}

fn matches<'a>(rules: &'a Rules, cwd: &str) -> Vec<(&'a str, Mode)> {
    let mut input = event(Priority::Normal, 1);
    input.payload = EventPayload::ProcessExec(Exec {
        argv: Argv::from_args(["example"]),
        requested_path: None,
        cwd: Some(cwd.into()),
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    });
    let event = EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]))
        .stamp(input)
        .unwrap();
    let mut tree = ProcessTree::new(4, 1 << 16);
    tree.observe(&event);
    rules
        .generation()
        .evaluate(&event, &tree, &mut EvaluationScratch::default())
        .unwrap()
        .into_iter()
        .map(|hit| (hit.rule.id().as_str(), hit.mode))
        .collect()
}

#[test]
fn mode_only_reload_recompiles_and_held_readers_keep_their_homes_and_settings() {
    let dirs = Dirs::new("generation");
    let root = dirs.tmp.path();
    mkdirs(root, "home");
    let home = fs::canonicalize(root.join("home")).unwrap();
    let alias = root.join("alias");
    symlink(&home, &alias).unwrap();
    let db = passwd(&dirs.config);
    fs::write(&db, format!("service:x:1:1::{}:\n", alias.display())).unwrap();
    let rule = local_rule("HOME") + "match:\n  process.cwd: '~/work'\n";
    put(&dirs.local(), "home.rules.yaml", rule.as_bytes());
    write_pack(&dirs.pack(), 1, &[("fim/demo.yaml", b"ok")]);
    let start = load_at_start(&dirs.config);
    let state = ConfigState::new(dirs.config.clone(), Origin::File, start);
    let held = state.rules();
    let next = fixture_config(root, "protect");
    let cwd = format!("{}/work", home.display());
    let outcome = std::thread::scope(|scope| {
        let writer = scope.spawn(|| publish(&state, next.clone()));
        assert_eq!(matches(&held, &cwd), [("LOCAL-HOME", Mode::Audit)]);
        writer.join().unwrap()
    });
    let Outcome::Reloaded { changes } = outcome else {
        panic!("mode-only reload refused")
    };
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].key, "response.mode");
    let active = state.rules();
    assert_eq!(active.mode(), Mode::Protect);
    assert_eq!(active.pack(), held.pack());
    assert!(!Arc::ptr_eq(&held, &active));
    assert_eq!(matches(&active, &cwd), [("LOCAL-HOME", Mode::Protect)]);
    assert!(matches(&active, &format!("{}/work", alias.display())).is_empty());

    // A refused candidate's empty home set must not replace the good snapshot.
    fs::write(&db, b"").unwrap();
    let bad = pack_rule("LNX-EXEC-0001").replace("event: process.exec", THRESHOLD);
    write_pack(
        &dirs.pack(),
        2,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", bad.as_bytes()),
            ("fim/demo.yaml", b"ok"),
        ],
    );
    let before = state.current();
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Refused(_)
    ));
    assert!(Arc::ptr_eq(&before, &state.current()));
    assert!(Arc::ptr_eq(&active, &state.rules()));
    assert_eq!(state.pack_refusals(), 1);

    fs::remove_file(&db).unwrap();
    fs::remove_file(dirs.pack().join("behavior/execution/LNX-EXEC-0001.yaml")).unwrap();
    write_pack(&dirs.pack(), 3, &[("fim/demo.yaml", b"ok")]);
    assert!(matches!(
        publish(&state, next.clone()),
        Outcome::Reloaded { .. }
    ));
    let recovered = state.rules();
    assert!(recovered.home_diagnostics().failure.is_some());
    assert!(!recovered.home_diagnostics().fallback);
    assert_eq!(matches(&recovered, &cwd), [("LOCAL-HOME", Mode::Protect)]);
    fs::write(&db, b"").unwrap();
    assert!(matches!(publish(&state, next), Outcome::Reloaded { .. }));
    assert!(matches(&state.rules(), &cwd).is_empty());
    assert_eq!(matches(&held, &cwd), [("LOCAL-HOME", Mode::Audit)]);
}

const THRESHOLD: &str = "threshold:\n  event: auth.login\n  by: []\n  window: 1m\n  count: 2";

#[test]
fn unsupported_rules_are_isolated_and_pack_fallback_keeps_source_diagnostics() {
    let dirs = Dirs::new("unsupported");
    let bad = local_rule("A").replace("event: process.exec", THRESHOLD);
    put(&dirs.local(), "a.rules.yaml", bad.as_bytes());
    let good = local_rule("A") + "match:\n  process.cwd: '~'\n";
    put(&dirs.local(), "b.rules.yaml", good.as_bytes());
    dirs.good_pack(1);
    let rules = load_at_start(&dirs.config);
    assert!(rules.home_diagnostics().fallback);
    assert!(!rules.pack_refused());
    assert_eq!(rules.local_skipped(), 1);
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-A"]);
    assert_eq!(rules.set().skipped_files(), [Box::from("a.rules.yaml")]);
    assert!(
        rules
            .set()
            .diagnostics()
            .iter()
            .any(|d| d.path() == "a.rules.yaml" && d.code() == Code::R012)
    );

    let bad = pack_rule("LNX-EXEC-0001").replace("event: process.exec", THRESHOLD);
    write_pack(
        &dirs.pack(),
        2,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", bad.as_bytes()),
            ("fim/demo.yaml", b"ok"),
        ],
    );
    let fallback = refused_at_start(&dirs);
    assert_eq!(fallback.set().pack(), PackStatus::Failed);
    assert_eq!(fallback.local_skipped(), 1);
    assert_eq!(matches(&fallback, "/root"), [("LOCAL-A", Mode::Audit)]);
    assert!(
        fallback
            .set()
            .diagnostics()
            .iter()
            .any(|d| d.path() == "execution/LNX-EXEC-0001.yaml" && d.code() == Code::R012)
    );

    // Without an active pack, reload still publishes the local generation.
    let state = ConfigState::new(dirs.config.clone(), Origin::File, fallback);
    let held = state.rules();
    let next = fixture_config(dirs.tmp.path(), "protect");
    assert!(matches!(publish(&state, next), Outcome::Reloaded { .. }));
    let active = state.rules();
    assert_eq!(state.pack_refusals(), 2);
    assert_eq!(state.rule_health().home_read_failures, 2);
    assert_eq!(counter(&active, "rules.local_skipped"), Some(1));
    assert_eq!(matches(&active, "/root"), [("LOCAL-A", Mode::Protect)]);
    assert_eq!(matches(&held, "/root"), [("LOCAL-A", Mode::Audit)]);
}

/// Local files that exhaust the 16 shared build attempts: each exceeds the
/// shared matcher reservation during preflight, without allocating large
/// automata.
fn exhaust_isolation(dirs: &Dirs) {
    let mut db = String::new();
    for i in 0..16 {
        let home = dirs.tmp.path().join(format!("{}-{i}", "h".repeat(200)));
        fs::create_dir(&home).unwrap();
        db.push_str(&format!("service:x:1:1::{}:\n", home.display()));
    }
    fs::write(passwd(&dirs.config), db).unwrap();
    let patterns = vec!["'~/**'"; 32].join(", ");
    for i in 0..8 {
        let rule = local_rule(&format!("A{i}"))
            + &format!("match:\n  process.exe: {{glob: [{patterns}]}}\n");
        put(&dirs.local(), &format!("{i}.rules.yaml"), rule.as_bytes());
    }
}

#[test]
fn isolation_exhaustion_refuses_the_reload_without_blaming_the_pack() {
    let dirs = Dirs::new("exhausted");
    dirs.good_pack(2);
    let start = load_at_start(&dirs.config);
    let state = ConfigState::new(dirs.config.clone(), Origin::File, start);
    let config = state.current();
    let rules = state.rules();
    exhaust_isolation(&dirs);
    let next = fixture_config(dirs.tmp.path(), "protect");
    let Outcome::Refused(why) = publish(&state, next.clone()) else {
        panic!("partial candidate published")
    };
    assert!(why.contains("IsolationExhausted"), "{why}");
    assert_eq!(state.pack_refusals(), 0);
    assert!(Arc::ptr_eq(&config, &state.current()));
    assert!(Arc::ptr_eq(&rules, &state.rules()));

    // A refused downgrade leaves the same local inputs. Their failure must
    // not hide the pack decision or turn it into a second refusal.
    dirs.good_pack(1);
    let Outcome::Refused(why) = publish(&state, next) else {
        panic!("downgrade published")
    };
    assert!(why.contains("older than the active pack"), "{why}");
    assert!(why.contains("IsolationExhausted"), "{why}");
    assert_eq!(state.pack_refusals(), 1);
    assert!(Arc::ptr_eq(&config, &state.current()));
    assert!(Arc::ptr_eq(&rules, &state.rules()));
}

#[test]
fn an_invalid_pack_rule_keeps_its_reason_when_the_local_fallback_fails() {
    let dirs = Dirs::new("invalid-exhausted");
    dirs.good_pack(2);
    let start = load_at_start(&dirs.config);
    let state = ConfigState::new(dirs.config.clone(), Origin::File, start);
    let config = state.current();
    let rules = state.rules();
    exhaust_isolation(&dirs);
    // Verified and newer, but a rule is invalid: the pack fails inside the
    // compiler, then its local-only fallback runs out of attempts.
    let bad = pack_rule("LNX-EXEC-0001").replace("event: process.exec", THRESHOLD);
    write_pack(
        &dirs.pack(),
        3,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", bad.as_bytes()),
            ("fim/demo.yaml", b"ok"),
        ],
    );
    let check = |why: &str| {
        assert!(
            why.contains("version 3: a rule file of the pack is invalid"),
            "{why}"
        );
        assert!(why.contains("IsolationExhausted"), "{why}");
        assert!(!why.contains("older than the active pack"), "{why}");
    };
    let next = fixture_config(dirs.tmp.path(), "protect");
    let Outcome::Refused(why) = publish(&state, next) else {
        panic!("invalid pack published")
    };
    check(&why);
    assert_eq!(state.pack_refusals(), 1);
    assert!(Arc::ptr_eq(&config, &state.current()));
    assert!(Arc::ptr_eq(&rules, &state.rules()));

    // At start there is no active pack: startup is refused for both reasons.
    let error = load(&dirs.config, None, &passwd(&dirs.config)).unwrap_err();
    assert!(error.pack_refused);
    check(&error.reason);
}

#[test]
fn home_health_counts_each_lookup_even_when_the_pack_is_refused() {
    use crate::control::access::DB_LINE_MAX_BYTES;

    let dirs = Dirs::new("home-health");
    dirs.good_pack(2);
    let db = passwd(&dirs.config);
    let start = load_at_start(&dirs.config);
    assert!(start.home_diagnostics().fallback);
    let state = ConfigState::new(dirs.config.clone(), Origin::File, start);
    let mut before = RuleHealth::default();
    let mut check = |dropped, unresolved, failures, expected: &[AgentAlert]| {
        let mut alerts = Vec::new();
        state.raise_home_health(&before, |kind| alerts.push(kind));
        assert_eq!(alerts, expected);
        before = state.rule_health();
        assert_eq!(
            before,
            RuleHealth {
                homes_dropped: dropped,
                homes_unresolved: unresolved,
                home_read_failures: failures,
                evaluations_exhausted: 0,
                content: None,
                ip_quality: None,
            }
        );
    };
    check(0, 0, 1, &[AgentAlert::RuleHomesReadFailed]);

    let missing = format!(
        "service:x:1:1::{}:\n",
        dirs.tmp.path().join("missing").display()
    );
    fs::write(&db, &missing).unwrap();
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Reloaded { .. }
    ));
    check(0, 1, 1, &[]);

    let oversized = "x".repeat(DB_LINE_MAX_BYTES + 1);
    fs::write(&db, format!("{oversized}\n{missing}")).unwrap();
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Reloaded { .. }
    ));
    check(1, 2, 1, &[AgentAlert::RuleHomesDropped]);
    let active = state.rules();
    dirs.good_pack(1);
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Refused(_)
    ));
    check(2, 3, 1, &[AgentAlert::RuleHomesDropped]);
    fs::remove_file(&db).unwrap();
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Refused(_)
    ));
    check(2, 3, 2, &[AgentAlert::RuleHomesReadFailed]);
    assert!(Arc::ptr_eq(&active, &state.rules()));

    dirs.good_pack(3);
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Reloaded { .. }
    ));
    check(2, 3, 3, &[AgentAlert::RuleHomesReadFailed]);
    assert!(!state.rules().home_diagnostics().fallback);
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
fn the_streaming_walk_hands_over_each_file_before_reading_the_next() {
    let tmp = TempDir::new("stream");
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
    for name in ["c", "a", "b"] {
        put(tmp.path(), name, b"12345");
    }
    let bounds = Bounds {
        depth: 1,
        entries: 3,
        total_bytes: 14,
        list_irregular: false,
    };
    let mut seen = Vec::new();
    let tree = walk::walk_each(tmp.path(), bounds, &|_| Want::Read(10), &mut |item| {
        if item.path == "a" {
            // Not read yet: the walk reads `b` after `a` is handed over.
            put(tmp.path(), "b", b"123");
        }
        seen.push((item.path, item.bytes.unwrap()));
    });
    let seen: Vec<(&str, &[u8])> = seen.iter().map(|(p, b)| (p.as_str(), &b[..])).collect();
    assert_eq!(seen, [("a", &b"12345"[..]), ("b", b"123"), ("c", b"12345")]);
    assert!(tree.items.is_empty(), "nothing is kept");
    // The byte bound counts the bytes handed over: `c` would make 13.
    let bounds = Bounds {
        total_bytes: 12,
        ..bounds
    };
    let tree = walk::walk_each(tmp.path(), bounds, &|_| Want::Read(10), &mut |_| {});
    assert!(matches!(
        tree.findings[..],
        [walk::Finding {
            problem: Problem::Bytes(12),
            ..
        }]
    ));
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

/// A made-up digest: 32 bytes of `n`.
const fn digest(n: u8) -> Sha256 {
    Sha256::from_bytes([n; 32])
}

/// An IOC list of `id` and `kind` with `entries`, licensed for a pack.
fn ioc_list(id: &str, kind: &str, entries: &[String]) -> String {
    format!(
        "#ioc-list 1\n#type: {kind}\n#id: {id}\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{}",
        entries
            .iter()
            .map(|e| format!("{e} Demo\n"))
            .collect::<String>()
    )
}

/// A pack hash list `demo-hashes` with the digests `ns`.
fn pack_hashes(ns: &[u8]) -> String {
    let entries: Vec<String> = ns.iter().map(|n| digest(*n).to_string()).collect();
    ioc_list("demo-hashes", "sha256", &entries)
}

/// A local IP list `id` with the network `net`.
fn local_net(id: &str, net: &str) -> String {
    ioc_list(id, "ip", &[net.to_owned()])
}

impl Dirs {
    /// A pack at `version` with one behavior rule and the IOC list `list`
    /// at `ioc/demo-hashes.ioc.txt`.
    fn ioc_pack(&self, version: u64, list: &str) {
        let rule = pack_rule("LNX-EXEC-0001");
        write_pack(
            &self.pack(),
            version,
            &[
                ("behavior/execution/LNX-EXEC-0001.yaml", rule.as_bytes()),
                ("ioc/demo-hashes.ioc.txt", list.as_bytes()),
            ],
        );
    }
}

fn list_ids(rules: &Rules) -> Vec<&str> {
    rules.ioc().lists().iter().map(|l| l.id()).collect()
}

/// The id of the list that holds the address `ip`.
fn listed(rules: &Rules, ip: &str) -> Option<String> {
    rules
        .ioc()
        .lookup_ip(ip.parse().unwrap())
        .map(|m| m.list().id().to_owned())
}

#[test]
fn pack_and_local_lists_load_and_bad_local_entries_are_skipped() {
    let dirs = Dirs::new("ioc-good");
    dirs.ioc_pack(1, &pack_hashes(&[1, 2]));
    let local = dirs.local();
    put(
        &local,
        "a.ioc.txt",
        local_net("local-a", "198.51.100.0/24").as_bytes(),
    );
    put(&local, "b.ioc.txt", b"#ioc-list 1\n#type: ip\n");
    put(
        &local,
        "c.ioc.txt",
        local_net("local-a", "203.0.113.0/24").as_bytes(),
    );
    put(
        &local,
        ".h.ioc.txt",
        local_net("local-h", "192.0.2.0/24").as_bytes(),
    );
    put(
        &local,
        "d.txt",
        local_net("local-d", "192.0.2.0/24").as_bytes(),
    );
    let outside = put(
        dirs.tmp.path(),
        "o.ioc.txt",
        local_net("local-o", "192.0.2.0/24").as_bytes(),
    );
    symlink(&outside, local.join("link.ioc.txt")).unwrap();
    put(&local, "r.rules.yaml", local_rule("A").as_bytes());

    let rules = load_at_start(&dirs.config);
    assert!(!rules.pack_refused());
    assert_eq!(ids(&rules), ["LNX-EXEC-0001", "LOCAL-A"]);
    assert_eq!(list_ids(&rules), ["local-a", "demo-hashes"]);
    let set = rules.ioc();
    assert_eq!((set.sha256_len(), set.ip_len()), (2, 1));
    let hit = set.lookup_sha256(&digest(2)).unwrap();
    assert_eq!(hit.list().path(), "demo-hashes.ioc.txt");
    let a = local.join("a.ioc.txt");
    assert_eq!(set.lists()[0].path(), a.to_str().unwrap());
    assert_eq!(listed(&rules, "198.51.100.9").as_deref(), Some("local-a"));
    for unread in ["203.0.113.1", "192.0.2.1"] {
        assert_eq!(listed(&rules, unread), None, "{unread}");
    }
    // b: invalid; c: a duplicate id; the symlink: a walk finding.
    assert_eq!(rules.ioc_local_skipped(), 3);
    let counts = rules.content_counters().unwrap();
    assert!(!counts.is_truncated());
    assert_eq!(
        counts
            .items()
            .iter()
            .map(|c| (c.name.as_str(), c.value))
            .collect::<Vec<_>>(),
        [
            ("ioc.lists", 2),
            ("ioc.sha256", 2),
            ("ioc.ip", 1),
            ("ioc.local_skipped", 3),
            ("yara.rules", 0),
        ]
    );
    assert!(rules.has_skipped_local());
    assert_eq!(
        rules.local_skipped(),
        0,
        "IOC names are not the rule walk's"
    );
    assert_eq!(rules.counters().len(), 4, "no extra pipeline counters");
}

#[test]
fn an_invalid_pack_list_refuses_the_whole_pack() {
    let dirs = Dirs::new("ioc-bad-pack");
    let bad = pack_hashes(&[1]).replace("Demo", "# not a label");
    dirs.ioc_pack(1, &bad);
    put(
        &dirs.local(),
        "a.ioc.txt",
        local_net("local-a", "198.51.100.0/24").as_bytes(),
    );
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    let rules = refused_at_start(&dirs);
    assert_eq!(ids(&rules), ["LOCAL-A"]);
    assert_eq!(list_ids(&rules), ["local-a"], "local lists still load");
    assert_eq!(rules.ioc().sha256_len(), 0);
    assert_eq!(
        refusal(&dirs),
        "pack default version 1: an IOC list of the pack is invalid"
    );

    // A pack list with a `local-` id fails too.
    dirs.ioc_pack(1, &pack_hashes(&[1]).replace("demo-hashes", "local-x"));
    assert!(refusal(&dirs).contains("IOC list"), "{}", refusal(&dirs));
}

#[test]
fn an_oversized_local_list_is_skipped_and_the_rest_loads() {
    use syte_engine::ioc::limits::FILE_MAX_BYTES as LIST_MAX_BYTES;
    let dirs = Dirs::new("ioc-big");
    dirs.ioc_pack(1, &pack_hashes(&[1]));
    // Sparse: the test holds no copy of the file.
    let big = put(
        &dirs.local(),
        "big.ioc.txt",
        local_net("local-big", "192.0.2.0/24").as_bytes(),
    );
    let size = u64::try_from(LIST_MAX_BYTES).unwrap() + 1;
    fs::File::options()
        .write(true)
        .open(&big)
        .unwrap()
        .set_len(size)
        .unwrap();
    put(
        &dirs.local(),
        "ok.ioc.txt",
        local_net("local-ok", "198.51.100.0/24").as_bytes(),
    );
    let rules = load_at_start(&dirs.config);
    assert_eq!(list_ids(&rules), ["local-ok", "demo-hashes"]);
    assert_eq!(rules.ioc_local_skipped(), 1);
    assert_eq!(listed(&rules, "192.0.2.1"), None);
    fs::remove_file(dirs.local().join("big.ioc.txt")).unwrap();
}

#[test]
fn reload_keeps_the_running_lists_or_swaps_them_with_a_new_generation() {
    let dirs = Dirs::new("ioc-reload");
    dirs.ioc_pack(1, &pack_hashes(&[1]));
    let running = load_at_start(&dirs.config);
    let first = running.ioc().generation();
    assert_eq!(running.ioc().sha256_len(), 1);

    // A newer pack with a bad list: refused, the caller keeps `running`,
    // without the local list streamed in for the refused candidate.
    dirs.ioc_pack(2, &pack_hashes(&[1]).replace("#type: sha256", "#type: md5"));
    put(
        &dirs.local(),
        "a.ioc.txt",
        local_net("local-a", "198.51.100.0/24").as_bytes(),
    );
    let why = reload(&dirs.config, &running).unwrap_err();
    assert!(why.contains("an IOC list of the pack is invalid"), "{why}");
    assert_eq!(running.ioc().generation(), first);
    assert_eq!(list_ids(&running), ["demo-hashes"]);
    assert_eq!(listed(&running, "198.51.100.9"), None);

    // Fixed, with one more digest: swapped with the local list.
    dirs.ioc_pack(3, &pack_hashes(&[1, 3]));
    let next = reload(&dirs.config, &running).unwrap();
    assert_eq!(next.pack().unwrap().version(), 3);
    assert_eq!(next.ioc().sha256_len(), 2);
    assert!(next.ioc().lookup_sha256(&digest(3)).is_some());
    assert!(next.ioc().generation() > first);
    assert_eq!(list_ids(&next), ["local-a", "demo-hashes"]);
}

#[test]
fn an_empty_set_has_no_lists() {
    let rules = Rules::empty();
    assert!(rules.ioc().lists().is_empty());
    assert_eq!(rules.ioc_local_skipped(), 0);
    assert_eq!(rules.content_counters(), None);
    assert!(!rules.has_skipped_local());
    assert_eq!((rules.ioc().sha256_len(), rules.ioc().ip_len()), (0, 0));
    assert!(rules.yara().is_none());
}

#[test]
fn local_ip_quality_uses_declared_utc_days_without_expiring_lists() {
    use std::time::{Duration, UNIX_EPOCH};

    let dirs = Dirs::new("ioc-dates");
    dirs.ioc_pack(1, &local_net("demo-hashes", "203.0.113.0/24"));
    put(
        &dirs.local(),
        "hash.ioc.txt",
        ioc_list("local-hash", "sha256", &[]).as_bytes(),
    );
    for (id, date, addr) in [
        ("old", "2024-02-28", "192.0.2.1"),
        ("leap", "2024-02-29", "192.0.2.2"),
        ("next", "2024-03-31", "192.0.2.3"),
        ("impossible", "2023-02-29", "192.0.2.4"),
        ("bad", "not-a-date", "192.0.2.5"),
    ] {
        let text = local_net(&format!("local-{id}"), addr)
            .replace("#type: ip", &format!("#type: ip\n#date: {date}"));
        put(&dirs.local(), &format!("{id}.ioc.txt"), text.as_bytes());
    }
    let rules = load_at_start(&dirs.config);
    assert!(!rules.pack_refused());
    assert_eq!(rules.ioc_local_skipped(), 1);
    assert_eq!(listed(&rules, "192.0.2.5"), None);
    let counts = |now| {
        let counts = rules.ip_quality(now);
        counts.items().iter().map(|c| c.value).collect::<Vec<_>>()
    };
    // March 30 UTC: February 29 is exactly 30 days ago, not stale.
    let today = UNIX_EPOCH + Duration::from_secs(1_711_756_800);
    assert_eq!(counts(today - Duration::from_nanos(1)), [4, 0, 1, 1]);
    assert_eq!(counts(today), [4, 1, 1, 1]);
    assert_eq!(counts(today + Duration::from_secs(86_400)), [4, 2, 0, 1]);
    assert_eq!(counts(UNIX_EPOCH - Duration::from_secs(1)), [4, 0, 0, 4]);
    assert_eq!(listed(&rules, "192.0.2.1").as_deref(), Some("local-old"));
    assert_eq!(listed(&rules, "192.0.2.3").as_deref(), Some("local-next"));
}

#[test]
fn status_distinguishes_a_skipped_list_from_no_input() {
    let dirs = Dirs::new("ioc-status");
    dirs.good_pack(1);
    assert_eq!(load_at_start(&dirs.config).content_counters(), None);
    put(&dirs.local(), "bad.ioc.txt", b"invalid");
    let rules = load_at_start(&dirs.config);
    let quality = rules.ip_quality(SystemTime::now());
    assert_eq!(quality.items().len(), 4);
    assert!(quality.items().iter().all(|c| c.value == 0));
    let skipped = rules.content_counters().unwrap();
    assert!(
        skipped
            .items()
            .iter()
            .any(|c| c.name.as_str() == "ioc.local_skipped" && c.value == 1)
    );
    put(
        &dirs.local(),
        "bad.ioc.txt",
        local_net("local-fixed", "192.0.2.0/24").as_bytes(),
    );
    let loaded = load_at_start(&dirs.config).content_counters().unwrap();
    assert!(
        loaded
            .items()
            .iter()
            .any(|c| c.name.as_str() == "ioc.local_skipped" && c.value == 0)
    );
    assert!(
        loaded
            .items()
            .iter()
            .any(|c| c.name.as_str() == "ioc.ip" && c.value == 1)
    );
}

#[test]
fn the_ioc_walk_reads_only_lists() {
    use syte_engine::ioc::limits::FILE_MAX_BYTES as LIST_MAX_BYTES;
    let bounds = |b: Bounds| (b.depth, b.entries, b.total_bytes, b.list_irregular);
    assert_eq!(bounds(ioc::LOCAL_BOUNDS), (1, 8192, 128 << 20, false));
    assert_eq!(ioc::LOCAL_BOUNDS.total_bytes, 2 * len(LIST_MAX_BYTES));
    assert_eq!(ioc::want("a.ioc.txt"), Want::Read(len(LIST_MAX_BYTES)));
    for other in [".a.ioc.txt", "a.rules.yaml", "a.txt", "dir"] {
        assert_eq!(ioc::want(other), Want::Hidden, "{other}");
    }
    assert_eq!(local_want("a.ioc.txt"), Want::Hidden);
    assert!(ioc::in_pack("demo.ioc.txt"));
    assert!(!ioc::in_pack("/etc/x/rules.d/demo.ioc.txt"));
}

/// A local item as the walk lists it.
fn item(path: &str, bytes: &str) -> walk::Item {
    walk::Item {
        path: path.to_owned(),
        bytes: Some(bytes.as_bytes().to_vec()),
    }
}

#[test]
fn local_lists_are_parsed_one_at_a_time_in_walk_order() {
    let items = [
        item("a.ioc.txt", &local_net("local-a", "198.51.100.0/24")),
        item("b.ioc.txt", "#ioc-list 1\n#type: ip\n"),
        walk::Item {
            path: "c.ioc.txt".to_owned(),
            bytes: None,
        },
    ];
    let mut pending = ioc::Pending::default();
    for item in items {
        pending.local("/x/rules.d/", item);
    }
    let lists = pending.finish();
    let set = lists.load.set();
    let paths: Vec<&str> = set.lists().iter().map(|l| l.path()).collect();
    assert_eq!(paths, ["/x/rules.d/a.ioc.txt"]);
    assert_eq!(lists.entries_of("/x/rules.d/a.ioc.txt"), 1);
    assert_eq!(lists.entries_of("/x/rules.d/b.ioc.txt"), 0);
    assert_eq!(lists.load.skipped_files().len(), 1);
    let mut report = Report::default();
    report.ioc_diagnostics(&lists, Config::default().rules());
    assert_eq!(report.lines, lists.load.diagnostics().len());
    report.ioc_lists(&lists);
    assert_eq!(report.lines, lists.load.diagnostics().len() + 1);
}

#[test]
fn failed_pack_lists_leave_the_local_lists_of_the_same_build() {
    let bad = pack_hashes(&[1]).replace("Demo", "# not a label");
    let mut pending = ioc::Pending::pack([("demo-hashes.ioc.txt", bad.as_bytes())]);
    pending.local(
        "/x/rules.d",
        item("a.ioc.txt", &local_net("local-a", "198.51.100.0/24")),
    );
    let lists = pending.finish();
    assert_eq!(lists.load.pack(), PackStatus::Failed);
    let ids: Vec<&str> = lists.load.set().lists().iter().map(|l| l.id()).collect();
    assert_eq!(ids, ["local-a"]);
    assert_eq!(lists.load.set().sha256_len(), 0);
    let pack_errors = lists
        .load
        .diagnostics()
        .iter()
        .filter(|d| ioc::in_pack(d.path()) && d.level() == Level::Error)
        .count();
    assert_eq!(pack_errors, 1);
}

const FIRST: &str = r#"rule demo { strings: $a = "first marker" condition: $a }"#;
const SECOND: &str = r#"rule demo { strings: $a = "second marker" condition: $a }"#;
const BROKEN: &str = "rule demo { condition: unknown_identifier }";

fn mixed_pack(dirs: &Dirs, version: u64, behavior: &str, list: &str, yara: &str) {
    write_pack(
        &dirs.pack(),
        version,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", behavior.as_bytes()),
            ("ioc/demo-hashes.ioc.txt", list.as_bytes()),
            ("yara/another.yar", b"rule demo { condition: false }"),
            ("yara/example.yar", yara.as_bytes()),
        ],
    );
}

#[test]
fn a_failed_yara_compilation_counts_even_the_omitted_findings() {
    let dirs = Dirs::new("yara-many");
    let n = yara::limits::FINDINGS_MAX + 5;
    let bad: String = (0..n)
        .map(|i| format!("rule r{i} {{ condition: missing_{i} }}\n"))
        .collect();
    mixed_pack(
        &dirs,
        1,
        &pack_rule("LNX-EXEC-0001"),
        &pack_hashes(&[1]),
        &bad,
    );
    let tree = walk::walk(&dirs.pack(), PACK_BOUNDS, &pack_want);
    let mut report = Report::default();
    let config = dirs.config.rules();
    let verified = verify(&tree, None, config, &mut report).unwrap();
    assert!(
        compile_yara(&verified, config, &mut report)
            .unwrap_err()
            .contains("Y006")
    );
    assert_eq!(report.lines, n);
}

#[test]
fn failure_in_any_pack_kind_leaves_only_the_local_generation() {
    let dirs = Dirs::new("mixed-start");
    let rule = pack_rule("LNX-EXEC-0001");
    let hashes = pack_hashes(&[1]);
    put(&dirs.local(), "a.rules.yaml", local_rule("A").as_bytes());
    put(
        &dirs.local(),
        "override.rules.yaml",
        b"format: 1\noverride: LNX-EXEC-0001\nmode: off\n",
    );
    put(
        &dirs.local(),
        "a.ioc.txt",
        local_net("local-a", "192.0.2.0/24").as_bytes(),
    );
    put(&dirs.local(), "ignored.yar", FIRST.as_bytes());
    for (behavior, list, yara, reason) in [
        (rule.as_str(), hashes.as_str(), BROKEN, "Y006"),
        (&rule, "invalid", FIRST, "IOC list"),
        ("invalid", &hashes, FIRST, "rule file"),
    ] {
        mixed_pack(&dirs, 1, behavior, list, yara);
        let rules = refused_at_start(&dirs);
        let why = rules.pack_refusal.as_deref().unwrap();
        assert!(why.contains(reason), "{why}");
        assert_eq!(ids(&rules), ["LOCAL-A"]);
        assert_eq!(matches(&rules, "/"), [("LOCAL-A", Mode::Audit)]);
        assert_eq!(rules.set().overrides().len(), 1);
        assert!(
            rules
                .set()
                .diagnostics()
                .iter()
                .any(|d| d.path() == "override.rules.yaml" && d.code() == Code::W003)
        );
        assert_eq!(list_ids(&rules), ["local-a"]);
        assert!(rules.ioc().lookup_sha256(&digest(1)).is_none());
        assert!(rules.yara().is_none());
    }

    // A file changed after the manifest was written fails verification,
    // not compilation. Even the other, valid YARA file is withheld.
    mixed_pack(&dirs, 2, &rule, &hashes, FIRST);
    put(&dirs.pack(), "yara/example.yar", BROKEN.as_bytes());
    let rules = refused_at_start(&dirs);
    assert!(rules.pack_refusal.as_deref().unwrap().contains("P016"));
    assert!(rules.yara().is_none());
}

fn check_scan(rules: &Rules, matched: &Path, clean: &Path) {
    use syte_engine::yara::{ScanLimits, YaraScanner, YaraVerdict};

    let yara = rules.yara().unwrap();
    assert_eq!(yara.rule_count(), 2);
    let mut scanner = YaraScanner::new(yara, ScanLimits::default()).unwrap();
    let verdict = scanner.scan(matched, &fs::File::open(matched).unwrap());
    let YaraVerdict::Matched {
        generation, hits, ..
    } = verdict
    else {
        panic!("{verdict:?}");
    };
    assert_eq!(generation, yara.generation());
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].namespace(), hits[0].rule()), ("example", "demo"));
    assert!(matches!(
        scanner.scan(clean, &fs::File::open(clean).unwrap()),
        YaraVerdict::Clean { generation, .. } if generation == yara.generation()
    ));
}

#[test]
fn verified_yara_rules_and_iocs_swap_only_with_their_behavior_generation() {
    let dirs = Dirs::new("mixed-reload");
    let first = put(dirs.tmp.path(), "first.sh", b"#!/bin/sh\n# first marker\n");
    let second = put(
        dirs.tmp.path(),
        "second.sh",
        b"#!/bin/sh\n# second marker\n",
    );
    let rule = pack_rule("LNX-EXEC-0001");
    mixed_pack(&dirs, 1, &rule, &pack_hashes(&[1]), FIRST);
    let state = ConfigState::new(
        dirs.config.clone(),
        Origin::File,
        load_at_start(&dirs.config),
    );
    let (number, config, held) = state.published();
    check_scan(&held, &first, &second);
    let next = fixture_config(dirs.tmp.path(), "protect");
    let hashes = pack_hashes(&[2]);
    for (list, yara, reason) in [
        (hashes.as_str(), BROKEN, "Y006"),
        ("bad", SECOND, "IOC list"),
    ] {
        mixed_pack(&dirs, 2, &rule, list, yara);
        let Outcome::Refused(why) = publish(&state, next.clone()) else {
            panic!("invalid pack published");
        };
        assert!(why.contains(reason), "{why}");
        let (after, current, rules) = state.published();
        assert_eq!(after, number);
        assert!(Arc::ptr_eq(&current, &config));
        assert!(Arc::ptr_eq(&rules, &held));
    }
    assert_eq!(state.pack_refusals(), 2);
    assert_eq!(state.status_counters().1.content, held.content_counters());
    assert!(
        held.content_counters()
            .unwrap()
            .items()
            .iter()
            .any(|c| c.name.as_str() == "yara.rules" && c.value == 2)
    );
    mixed_pack(&dirs, 3, &rule, &hashes, SECOND);
    assert!(matches!(publish(&state, next), Outcome::Reloaded { .. }));
    let (after, _, current) = state.published();
    assert_eq!(after, number + 1);
    assert_eq!(current.pack().unwrap().version(), 3);
    assert_eq!(held.pack().unwrap().version(), 1);
    assert_eq!(matches(&held, "/"), [("LNX-EXEC-0001", Mode::Audit)]);
    assert_eq!(matches(&current, "/"), [("LNX-EXEC-0001", Mode::Protect)]);
    assert!(current.ioc().generation() > held.ioc().generation());
    assert!(current.yara().unwrap().generation() > held.yara().unwrap().generation());
    for (rules, yes, no) in [(&held, 1, 2), (&current, 2, 1)] {
        assert!(rules.ioc().lookup_sha256(&digest(yes)).is_some());
        assert!(rules.ioc().lookup_sha256(&digest(no)).is_none());
    }
    check_scan(&current, &second, &first);
    check_scan(&held, &first, &second);

    fs::remove_dir_all(dirs.pack().join("yara")).unwrap();
    dirs.ioc_pack(4, &hashes);
    assert!(matches!(
        publish(&state, dirs.config.clone()),
        Outcome::Reloaded { .. }
    ));
    assert!(state.rules().yara().is_none());
    check_scan(&current, &second, &first);
}

#[test]
fn policy_preview_checks_the_whole_pack_without_changing_the_running_sets() {
    let dirs = Dirs::new("mixed-preview");
    let rule = pack_rule("LNX-EXEC-0001");
    let hashes = pack_hashes(&[1]);
    mixed_pack(&dirs, 1, &rule, &hashes, FIRST);
    let running = load_at_start(&dirs.config);
    let change = LocalChange {
        name: "ctl-LNX-EXEC-0001.rules.yaml",
        bytes: Some(b"format: 1\noverride: LNX-EXEC-0001\nmode: off\n"),
    };
    let preview = || {
        load_changed(
            &dirs.config,
            Some(&running),
            &passwd(&dirs.config),
            Some(&change),
        )
    };
    let candidate = preview().unwrap();
    assert!(matches(&candidate, "/").is_empty());
    assert!(candidate.ioc().lookup_sha256(&digest(1)).is_some());
    assert!(candidate.yara().is_some());
    mixed_pack(&dirs, 2, &rule, &hashes, BROKEN);
    assert!(preview().unwrap_err().pack_refused);
    assert_eq!(matches(&running, "/"), [("LNX-EXEC-0001", Mode::Audit)]);
    assert!(!dirs.local().join(change.name).exists());
}
