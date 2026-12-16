//! The repository's pack (`rules/`) matches its manifest: a content file
//! added, removed or changed without the manifest is a failure here
//! (PACKS.md, rules/README.md).
#![cfg(test)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use antimalware_common::{
    Argv, BootId, Category, Confidence, Event, EventId, EventPayload, Exec, HostId, Mode, MonoTime,
    PathText, ProcessKey, ProcessRef, ProcessSnapshot, Severity, Sha256, TechniqueId, WallTime,
};
use antimalware_engine::alert::build_rule_alert;
use antimalware_engine::pack::{AgentVersion, ContentKind, MANIFEST_NAME, PackEntry, verify_pack};
use antimalware_engine::process_tree::ProcessTree;
use antimalware_engine::rules::{
    CompiledRules, EvaluationScratch, EventMatches, PackStatus, RuleSet, Source, Status,
    load_rule_set,
};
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

fn repository_rules() -> RuleSet {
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
    assert_eq!(verified.manifest().version(), 2);
    assert_eq!(verified.manifest().format(ContentKind::Behavior), Some(1));
    let fim: Vec<&str> = verified
        .files_of(ContentKind::Fim)
        .map(|f| f.path())
        .collect();
    assert_eq!(fim, ["fim/sensitive.yaml", "fim/system.yaml"]);
    assert_eq!(verified.files().len(), 3);
    let files = verified.rule_files(Source::PackagedPack);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "execution/LNX-EXEC-0004.yaml");
    let set = load_rule_set(&files);
    assert_eq!(set.pack(), PackStatus::Loaded, "{:?}", set.diagnostics());
    assert!(set.diagnostics().is_empty(), "{:?}", set.diagnostics());
    // The manifest's inventory is exactly what the documented procedure
    // gives, byte for byte.
    let text = String::from_utf8(manifest).unwrap();
    assert!(text.ends_with(&expected_inventory(&entries)), "{text}");
    set
}

#[test]
fn the_repository_pack_matches_its_manifest() {
    let set = repository_rules();
    assert_eq!(set.rules().len(), 1);
    let rule = &set.rules()[0];
    assert_eq!(rule.id().as_str(), "LNX-EXEC-0004");
    assert_eq!(rule.status(), Status::Experimental);
    assert!(rule.response().is_empty());
    assert_eq!(set.effective_mode(rule, Mode::Protect), Mode::Audit);
}

const BASH: &str = "/usr/bin/bash";
const SCRIPT: &str = "/dev/shm/build.12/stage-one.sh";

fn exec(exe: Option<PathText>, argv: Argv) -> Event {
    let snapshot = ProcessSnapshot {
        name: Some("bash".into()),
        exe,
        ..ProcessSnapshot::default()
    };
    let actor = ProcessRef::with_snapshot(ProcessKey::new(42, 1), Arc::new(snapshot));
    Event {
        event_id: EventId::new(1),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(1),
        proc: Some(actor),
        payload: EventPayload::ProcessExec(Exec {
            argv,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
    }
}

fn matches<'a>(rules: &'a CompiledRules, event: &'a Event) -> EventMatches<'a> {
    let mut tree = ProcessTree::new(8, 1 << 20);
    tree.observe(event);
    rules
        .rule_matches(event, &tree, &mut EvaluationScratch::default())
        .unwrap()
}

#[test]
fn direct_bash_invocation_raises_an_audit_alert() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    for program in [BASH, "bash", "/bin/bash"] {
        let argv = Argv::from_args([program, SCRIPT]);
        let event = exec(Some(BASH.into()), argv.clone());
        let hits = matches(&rules, &event);
        assert_eq!(hits.iter().len(), 1);
        let (mode, hit) = hits.iter().next().unwrap();
        assert_eq!(mode, Mode::Audit);
        let EventPayload::AlertRaise(alert) = build_rule_alert(&hit).payload else {
            panic!("expected alert.raise")
        };
        assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0004"));
        assert_eq!(
            alert.title.as_str(),
            Some("Bash invocation with a script path under /dev/shm")
        );
        assert_eq!(alert.category, Category::Behavior);
        assert_eq!(alert.severity, Severity::Low);
        assert_eq!(alert.confidence, Confidence::Low);
        let attack = TechniqueId::new(1059, Some(4)).unwrap();
        assert_eq!(alert.attack.items(), [attack]);
        assert_eq!(alert.evidence.events.items(), [event.key()]);
        let actor = alert.evidence.processes.items().last().unwrap();
        assert_eq!(actor.key, ProcessKey::new(42, 1));
        assert_eq!(actor.argv.as_ref(), Some(&argv));
    }
}

#[test]
fn bash_invocation_requires_the_actor_and_a_complete_direct_argument() {
    let rules = CompiledRules::new(Arc::new(repository_rules()), Mode::Audit, &[]).unwrap();
    let reject = |event: Event| {
        let hits = matches(&rules, &event);
        assert_eq!(hits.iter().len(), 0, "{event:?}");
    };
    let argv = Argv::from_args([BASH, SCRIPT]);
    for exe in [
        None,
        Some("/bin/bash".into()),
        Some("/usr/local/bin/bash".into()),
        Some("/usr/bin/dash".into()),
        Some(PathText::from_partial_bytes(BASH.as_bytes())),
    ] {
        reject(exec(exe, argv.clone()));
    }
    let mut absent = exec(None, argv);
    absent.proc = None;
    reject(absent);
    let partial = Argv::from_partial_args([BASH, SCRIPT]);
    reject(exec(Some(BASH.into()), partial));

    // A single argument can have exactly the same joined command line.
    let joined = format!("{BASH} {SCRIPT}");
    for args in [
        &[joined.as_str()][..],
        &[BASH],
        &["sh", SCRIPT],
        &[BASH, "-c", SCRIPT],
        &[BASH, "--", SCRIPT],
        &[BASH, "-x", SCRIPT],
        &[BASH, SCRIPT, "extra"],
        &[BASH, SCRIPT, ""],
        &[BASH, "/tmp/build/stage.sh"],
        &[BASH, "/dev/shm2/build/stage.sh"],
        &[BASH, "/dev/shm/stage.sh"],
        &[BASH, "/dev/shm/./stage.sh"],
        &[BASH, "/dev/shm/../stage.sh"],
        &[BASH, "/dev/shm/build/../stage.sh"],
        &[BASH, "/dev/shm/build/stage.txt"],
        &[BASH, "/dev/shm/build/stage.sh\n"],
    ] {
        reject(exec(Some(BASH.into()), Argv::from_args(args)));
    }
}
