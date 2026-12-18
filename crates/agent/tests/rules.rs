//! Runs the built agent with real rule directories in a temp directory:
//! the rule set loaded at start, swapped on SIGHUP when the new pack
//! loads, kept when it does not, and visible in `status`. Unprivileged;
//! every wait ends after `support::WAIT`.
#![cfg(test)]

mod support;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::Path;

use rustix::process::Signal;
use support::{Agent, TempDir, WAIT, put, write_pack};
use syte_agent::daemon::READY;
use syte_agent::pipeline::SHUTDOWN_DEADLINE;
use syte_common::{Decoded, Response, ResponseLine, Status};

const RELOADED: &str = "configuration reloaded from";
const REFUSED: &str = "reload: configuration refused:";

fn pack_rule(id: &str) -> String {
    format!(
        "format: 1\nid: {id}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: process.exec\n"
    )
}

/// The pack at `version` with one behavior rule and one watchlist.
fn pack(tmp: &TempDir, version: u64) {
    let rule = pack_rule("LNX-EXEC-0001");
    write_pack(
        &tmp.pack(),
        version,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", rule.as_bytes()),
            ("fim/demo.yaml", b"verified, not parsed\n"),
        ],
    );
}

/// `status` over a raw connection, as `ctl status` sends it.
fn status(socket: &Path) -> Status {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
        .write_all(b"{\"v\":1,\"id\":\"1\",\"type\":\"status\",\"body\":{}}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("no status answer within {WAIT:?}: {e}"));
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(ResponseLine {
            response: Response::Status(status),
            ..
        })) => status,
        other => panic!("{other:?}: {line}"),
    }
}

fn counter(status: &Status, name: &str) -> Option<u64> {
    status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == name)
        .map(|c| c.value)
}

/// The rule counters of `status`: loaded, local skipped, pack version,
/// refusals, last refused.
fn rules(status: &Status) -> [Option<u64>; 5] {
    [
        "rules.loaded",
        "rules.local_skipped",
        "rules.pack.default.version",
        "rules.pack_refusals",
        "rules.last_pack_refused",
    ]
    .map(|name| counter(status, name))
}

fn start(config: &Path) -> Agent {
    let mut agent = Agent::start(config);
    agent.wait_for(READY);
    agent
}

fn stop(agent: Agent) -> Vec<String> {
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    lines
}

#[test]
fn reload_swaps_the_rules_on_success_and_keeps_them_on_failure() {
    let tmp = TempDir::new("rules-reload");
    let config = tmp.config("", 0o600);
    pack(&tmp, 1);
    put(
        &tmp.local(),
        "a.rules.yaml",
        pack_rule("LOCAL-A").as_bytes(),
    );
    let mut agent = start(&config);
    assert!(
        agent.seen.iter().any(|l| l.starts_with("<6>info")
            && l.contains("rules loaded: pack default version 1 (manifest SHA-256 ")
            && l.contains("1 rules), 1 local rules, 0 overrides, 0 local files skipped")),
        "{:#?}",
        agent.seen
    );
    let socket = tmp.socket();
    assert_eq!(
        rules(&status(&socket)),
        [Some(2), Some(0), Some(1), Some(0), Some(0)]
    );

    // A newer pack and one more local rule: swapped.
    pack(&tmp, 2);
    put(
        &tmp.local(),
        "b.rules.yaml",
        pack_rule("LOCAL-B").as_bytes(),
    );
    agent.signal(Signal::HUP);
    agent.wait_for("rules loaded: pack default version 2");
    agent.wait_for(RELOADED);
    assert_eq!(
        rules(&status(&socket)),
        [Some(3), Some(0), Some(2), Some(0), Some(0)]
    );

    // An altered pack file and a configuration change: both refused.
    fs::write(tmp.pack().join("fim/demo.yaml"), b"tampered\n").unwrap();
    fs::write(
        &config,
        fs::read_to_string(&config).unwrap() + "[response]\nmode = \"off\"\n",
    )
    .unwrap();
    put(
        &tmp.local(),
        "c.rules.yaml",
        pack_rule("LOCAL-C").as_bytes(),
    );
    agent.signal(Signal::HUP);
    agent.wait_for(REFUSED);
    let line = agent.seen.last().unwrap().clone();
    assert!(line.starts_with("<3>error "), "{line}");
    assert!(
        line.contains("rule pack ") && line.contains("refused: pack refused"),
        "{line}"
    );
    assert!(
        agent
            .seen
            .iter()
            .any(|l| l.starts_with("<3>error") && l.contains("error P016")),
        "{:#?}",
        agent.seen
    );
    let after = status(&socket);
    assert_eq!(rules(&after), [Some(3), Some(0), Some(2), Some(1), Some(1)]);
    assert_eq!(counter(&after, "config.reloads"), Some(1));
    assert_eq!(counter(&after, "config.reload_failures"), Some(1));
    assert!(
        !agent
            .seen
            .iter()
            .any(|l| l.contains("response.mode changed")),
        "the refused reload applied nothing: {:#?}",
        agent.seen
    );

    // Fixed: everything applies.
    pack(&tmp, 3);
    agent.signal(Signal::HUP);
    agent.wait_for("reload: response.mode changed from audit to off");
    agent.wait_for(RELOADED);
    assert_eq!(
        rules(&status(&socket)),
        [Some(4), Some(0), Some(3), Some(1), Some(0)]
    );
    stop(agent);
}

/// Lines of `seen` from index `from` on that contain `needle`.
fn count(seen: &[String], from: usize, needle: &str) -> usize {
    seen[from..].iter().filter(|l| l.contains(needle)).count()
}

#[test]
fn findings_are_logged_with_their_directory_and_capped() {
    let tmp = TempDir::new("rules-log");
    let config = tmp.config("", 0o600);
    let bad = pack_rule("LNX-EXEC-0001").replace("severity: low", "severity: loud");
    fs::remove_dir_all(tmp.pack()).unwrap();
    write_pack(
        &tmp.pack(),
        1,
        &[("behavior/execution/LNX-EXEC-0001.yaml", bad.as_bytes())],
    );
    put(
        &tmp.local(),
        "a.rules.yaml",
        pack_rule("LOCAL-A").as_bytes(),
    );
    put(
        &tmp.local(),
        "b.rules.yaml",
        pack_rule("LOCAL-B").as_bytes(),
    );
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    let mut agent = start(&config);
    let (pack_dir, local_dir) = (
        tmp.pack().display().to_string(),
        tmp.local().display().to_string(),
    );
    let seen = agent.seen.clone();
    let rule_error = format!("rule pack {pack_dir}/behavior: execution/LNX-EXEC-0001.yaml:");
    assert_eq!(count(&seen, 0, &rule_error), 1, "{seen:#?}");
    assert!(
        seen.iter()
            .any(|l| l.starts_with("<3>error") && l.contains(&rule_error))
    );
    let local_error =
        format!("<4>warn syte_agent::rules: local rules {local_dir}: bad.rules.yaml:");
    assert_eq!(count(&seen, 0, &local_error), 1, "{seen:#?}");
    assert!(
        seen.iter()
            .any(|l| l.contains(&format!("rule pack {pack_dir}: refused: pack default"))),
        "{seen:#?}"
    );
    assert!(
        seen.iter().any(|l| l
            .contains("rules loaded: no pack, 2 local rules, 0 overrides, 1 local files skipped")),
        "{seen:#?}"
    );
    assert_eq!(count(&seen, 0, "more findings not logged"), 0);

    // Exactly the cap: every finding logged, no count line.
    fs::remove_file(tmp.local().join("bad.rules.yaml")).unwrap();
    pack(&tmp, 1);
    for i in 0..100 {
        symlink("/nonexistent", tmp.local().join(format!("l{i:03}"))).unwrap();
    }
    let from = agent.seen.len();
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    assert_eq!(
        count(&agent.seen, from, "a symbolic link; not followed"),
        100
    );
    assert_eq!(count(&agent.seen, from, "more findings not logged"), 0);
    assert_eq!(count(&agent.seen, from, "(manifest SHA-256 "), 1);
    assert_eq!(
        count(
            &agent.seen,
            from,
            "1 rules), 2 local rules, 0 overrides, 100 local"
        ),
        1
    );

    // Over it: 100 lines and a count of the rest.
    for i in 100..120 {
        symlink("/nonexistent", tmp.local().join(format!("l{i:03}"))).unwrap();
    }
    let from = agent.seen.len();
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    assert_eq!(
        count(&agent.seen, from, "a symbolic link; not followed"),
        100
    );
    assert_eq!(
        count(
            &agent.seen,
            from,
            "<4>warn syte_agent::rules: rules: 20 more findings not logged"
        ),
        1
    );
    stop(agent);
}

#[test]
fn a_refused_pack_at_start_runs_the_local_rules_and_reports_skipped_files() {
    let tmp = TempDir::new("rules-start");
    let config = tmp.config("", 0o600);
    // An extra file in the pack and a hostile name in rules.d.
    put(&tmp.pack(), "fim/extra.yaml", b"not listed\n");
    put(
        &tmp.local(),
        "a.rules.yaml",
        pack_rule("LOCAL-A").as_bytes(),
    );
    symlink(
        tmp.pack().join("pack.manifest"),
        tmp.local().join("x\n<3>forged.rules.yaml"),
    )
    .unwrap();
    let mut agent = start(&config);
    let seen = agent.seen.clone();
    assert!(
        seen.iter().any(|l| l.starts_with("<3>error")
            && l.contains("error P015")
            && l.contains("fim/extra.yaml")),
        "{seen:#?}"
    );
    assert!(
        seen.iter().any(|l| l.starts_with("<3>error")
            && l.contains("refused: pack refused")
            && l.contains("running with the local rules only")),
        "{seen:#?}"
    );
    assert!(
        seen.iter().any(|l| l.starts_with("<4>warn")
            && l.contains("x\\n<3>forged.rules.yaml: a symbolic link; not followed; skipped")),
        "{seen:#?}"
    );
    assert!(
        !seen.iter().any(|l| l.starts_with("<3>forged")),
        "{seen:#?}"
    );
    assert_eq!(
        rules(&status(&tmp.socket())),
        [Some(1), Some(1), None, Some(1), Some(1)]
    );

    // Repaired: a reload activates the pack.
    fs::remove_file(tmp.pack().join("fim/extra.yaml")).unwrap();
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    assert_eq!(
        rules(&status(&tmp.socket())),
        [Some(1), Some(1), Some(1), Some(1), Some(0)]
    );
    stop(agent);
}

/// An IOC list of `id` and `kind` with `entries` labelled `Demo`.
fn ioc_list(id: &str, kind: &str, entries: &[&str]) -> String {
    format!(
        "#ioc-list 1\n#type: {kind}\n#id: {id}\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{}",
        entries
            .iter()
            .map(|e| format!("{e} Demo\n"))
            .collect::<String>()
    )
}

/// The pack at `version` with one behavior rule and the hash list
/// `demo-hashes` holding `list`.
fn ioc_pack(tmp: &TempDir, version: u64, list: &str) {
    let rule = pack_rule("LNX-EXEC-0001");
    write_pack(
        &tmp.pack(),
        version,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", rule.as_bytes()),
            ("fim/demo.yaml", b"verified, not parsed\n"),
            ("ioc/demo-hashes.ioc.txt", list.as_bytes()),
        ],
    );
}

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[test]
fn ioc_lists_load_at_start_and_are_swapped_or_kept_on_reload() {
    let tmp = TempDir::new("rules-ioc");
    let config = tmp.config("", 0o600);
    ioc_pack(&tmp, 1, &ioc_list("demo-hashes", "sha256", &[H1]));
    let local = tmp.local();
    put(
        &local,
        "a.ioc.txt",
        ioc_list("local-a", "ip", &["198.51.100.0/24", "2001:db8::/32"]).as_bytes(),
    );
    put(&local, "bad.ioc.txt", b"#ioc-list 1\n#type: ip\n");
    symlink(local.join("a.ioc.txt"), local.join("x\n<3>forged.ioc.txt")).unwrap();
    let mut agent = start(&config);
    let seen = agent.seen.clone();
    let local_dir = local.display().to_string();
    for line in [
        "<6>info syte_agent::rules: IOC list demo-hashes (sha256, 1 entries): \
         demo-hashes.ioc.txt"
            .to_owned(),
        format!(
            "<6>info syte_agent::rules: IOC list local-a (ip, 2 entries): \
             {local_dir}/a.ioc.txt"
        ),
        format!(
            "<4>warn syte_agent::rules: local IOC lists: {local_dir}/bad.ioc.txt:1:1: error I006"
        ),
        format!(
            "<4>warn syte_agent::rules: local IOC lists {local_dir}: \
             x\\n<3>forged.ioc.txt: a symbolic link; not followed; skipped"
        ),
    ] {
        assert_eq!(count(&seen, 0, &line), 1, "{line}: {seen:#?}");
    }
    assert!(
        seen.iter().any(|l| l.contains(
            "IOC lists loaded: 1 pack lists, 1 local lists, 1 SHA-256 digests, 2 IP \
                      networks, 2 local files skipped"
        )),
        "{seen:#?}"
    );
    assert_eq!(
        count(&seen, 0, "a symbolic link"),
        1,
        "the rule walk leaves IOC names alone"
    );
    let socket = tmp.socket();
    assert_eq!(
        rules(&status(&socket)),
        [Some(1), Some(0), Some(1), Some(0), Some(0)]
    );

    // A newer pack whose list is invalid: the reload is refused, the
    // running lists stay.
    fs::remove_file(local.join("bad.ioc.txt")).unwrap();
    ioc_pack(&tmp, 2, &ioc_list("demo-hashes", "sha256", &[H1, "abc"]));
    let from = agent.seen.len();
    agent.signal(Signal::HUP);
    agent.wait_for(REFUSED);
    let line = agent.seen.last().unwrap().clone();
    assert!(
        line.contains("refused: pack default version 2: an IOC list of the pack is invalid"),
        "{line}"
    );
    let pack_dir = tmp.pack().display().to_string();
    let error = format!(
        "<3>error syte_agent::rules: rule pack {pack_dir}/ioc: demo-hashes.ioc.txt:7:1: \
         error I011"
    );
    assert_eq!(count(&agent.seen, from, &error), 1, "{:#?}", agent.seen);
    assert_eq!(count(&agent.seen, from, "local IOC lists: "), 0);
    assert_eq!(
        rules(&status(&socket)),
        [Some(1), Some(0), Some(1), Some(1), Some(1)]
    );

    assert_eq!(count(&agent.seen, from, "IOC lists loaded:"), 0);

    // Fixed with one more digest: swapped.
    ioc_pack(&tmp, 3, &ioc_list("demo-hashes", "sha256", &[H1, H2]));
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    assert_eq!(
        count(
            &agent.seen,
            from,
            "IOC lists loaded: 1 pack lists, 1 local lists, 2 SHA-256 digests, 2 IP networks, 1 local files skipped"
        ),
        1
    );
    assert_eq!(
        rules(&status(&socket)),
        [Some(1), Some(0), Some(3), Some(1), Some(0)]
    );
    stop(agent);
}
