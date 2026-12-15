//! Runs the built agent on a real state directory: health alerts raised
//! by rule loading are stored while the agent runs (`alerts.stored` in
//! `status`, asked only after the health event, so the agent starts with
//! no client), once, and stay across a stop and a restart. The store is
//! opened only while no agent runs, so it never has a second owner.
//! Unprivileged; every wait ends after `support::WAIT`.
#![cfg(test)]

mod support;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use antimalware_agent::daemon::READY;
use antimalware_agent::pipeline::SHUTDOWN_DEADLINE;
use antimalware_common::{Category, Decoded, Response, ResponseLine, Severity, Status};
use antimalware_store::{AlertQuery, Store, StoredAlert};
use rustix::process::Signal;
use support::{Agent, TempDir, WAIT, poll, put, write_pack};

const REFUSED: &str = "reload: configuration refused:";
const RELOADED: &str = "configuration reloaded from";

/// The alert counters that must stay 0 when every write succeeds.
const FAILURES: [&str; 6] = [
    "alerts.store_failed",
    "alerts.store_refused",
    "alerts.update_failed",
    "alerts.update_refused",
    "alerts.unstamped",
    "alerts.failed",
];

fn start(config: &Path) -> Agent {
    let mut agent = Agent::start(config);
    agent.wait_for(READY);
    agent
}

/// SIGTERM and a clean exit: the agent stores the alerts queued before it
/// ends.
fn stop(agent: Agent) -> Vec<String> {
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    lines
}

/// Every stored alert, newest first; only while no agent runs.
fn stored(tmp: &TempDir) -> Vec<StoredAlert> {
    Store::open(&tmp.0.join("state"))
        .unwrap()
        .list_alerts(&AlertQuery::default())
        .unwrap()
}

fn rule_id(alert: &StoredAlert) -> String {
    String::from_utf8(alert.alert().unwrap().rule_id.as_bytes().to_vec()).unwrap()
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

/// Polls `status` until `alerts.stored` is `n`: committed by the
/// running agent, not at shutdown. Then checks that nothing failed.
fn wait_stored(socket: &Path, n: u64) -> Status {
    let status = poll("alerts.stored", || {
        let status = status(socket);
        match counter(&status, "alerts.stored") {
            Some(stored) if stored == n => Ok(status),
            other => Err(format!("alerts.stored {other:?}")),
        }
    });
    for name in FAILURES {
        assert_eq!(counter(&status, name), Some(0), "{name}");
    }
    assert_eq!(counter(&status, "alerts.store_available"), Some(1));
    status
}

fn pack_rule(id: &str) -> String {
    format!(
        "format: 1\nid: {id}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: process.exec\n"
    )
}

#[test]
fn a_skipped_local_rule_file_is_stored_once_and_kept_across_a_restart() {
    let tmp = TempDir::new("alerts-skipped");
    let config = tmp.config("", 0o600);
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    let agent = start(&config);
    // The first client connects after the health event.
    let running = wait_stored(&tmp.socket(), 1);
    assert_eq!(counter(&running, "alerts.raised"), Some(1));
    assert_eq!(counter(&running, "alerts.merged"), Some(0));
    assert_eq!(counter(&running, "alerts.updated"), Some(0));
    let lines = stop(agent);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("0 overrides, 1 local files skipped")),
        "{lines:#?}"
    );

    let alerts = stored(&tmp);
    assert_eq!(alerts.len(), 1, "one occurrence, one alert: {alerts:#?}");
    let first = &alerts[0];
    assert_eq!(rule_id(first), "agent:local-rules-skipped");
    let payload = first.alert().unwrap();
    assert_eq!(payload.count.get(), 1);
    assert_eq!(payload.severity, Severity::Low);
    assert_eq!(payload.category, Category::Anomaly);
    assert!(first.acknowledged.is_none());
    let key = first.event.key();

    // Repaired, same state directory: nothing new, the alert stays.
    fs::remove_file(tmp.local().join("bad.rules.yaml")).unwrap();
    let agent = start(&config);
    let running = wait_stored(&tmp.socket(), 0);
    assert_eq!(counter(&running, "alerts.raised"), Some(0));
    let lines = stop(agent);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("0 overrides, 0 local files skipped")),
        "{lines:#?}"
    );
    let alerts = stored(&tmp);
    assert_eq!(alerts.len(), 1, "{alerts:#?}");
    assert_eq!(alerts[0].event.key(), key);
    assert_eq!(alerts[0].alert().unwrap().count.get(), 1);
}

#[test]
fn a_pack_refused_on_reload_keeps_the_rules_and_stores_a_critical_alert() {
    let tmp = TempDir::new("alerts-pack");
    let config = tmp.config("", 0o600);
    let rule = pack_rule("LNX-EXEC-0001");
    write_pack(
        &tmp.pack(),
        2,
        &[
            ("behavior/execution/LNX-EXEC-0001.yaml", rule.as_bytes()),
            ("fim/demo.yaml", b"verified, not parsed\n"),
        ],
    );
    let mut agent = start(&config);
    let socket = tmp.socket();
    let before = status(&socket);
    assert_eq!(counter(&before, "alerts.store_available"), Some(1));
    assert_eq!(counter(&before, "rules.loaded"), Some(1));
    assert_eq!(counter(&before, "rules.pack_refusals"), Some(0));

    // An altered pack file: the reload is refused as a whole.
    fs::write(tmp.pack().join("fim/demo.yaml"), b"tampered\n").unwrap();
    agent.signal(Signal::HUP);
    agent.wait_for(REFUSED);
    let after = status(&socket);
    assert_eq!(counter(&after, "rules.loaded"), Some(1), "rules kept");
    assert_eq!(counter(&after, "rules.pack.default.version"), Some(2));
    assert_eq!(counter(&after, "rules.pack_refusals"), Some(1));
    assert_eq!(counter(&after, "rules.last_pack_refused"), Some(1));
    assert_eq!(counter(&after, "config.reload_failures"), Some(1));
    assert_eq!(counter(&after, "config.reloads"), Some(0));
    let running = wait_stored(&socket, 1);
    assert_eq!(counter(&running, "alerts.raised"), Some(1));
    stop(agent);

    let alerts = stored(&tmp);
    assert_eq!(alerts.len(), 1, "{alerts:#?}");
    assert_eq!(rule_id(&alerts[0]), "agent:pack-refused");
    let payload = alerts[0].alert().unwrap();
    assert_eq!(payload.severity, Severity::Critical);
    assert_eq!(payload.count.get(), 1);
}

#[test]
fn a_reload_refused_for_its_configuration_raises_no_pack_alert() {
    let tmp = TempDir::new("alerts-config");
    let config = tmp.config("", 0o600);
    let valid = fs::read_to_string(&config).unwrap();
    let mut agent = start(&config);

    // An unknown key: the configuration is refused before the rules load.
    fs::write(&config, format!("{valid}bogus = 1\n")).unwrap();
    agent.signal(Signal::HUP);
    agent.wait_for(REFUSED);
    let socket = tmp.socket();
    let after = status(&socket);
    assert_eq!(counter(&after, "config.reload_failures"), Some(1));
    assert_eq!(counter(&after, "rules.pack_refusals"), Some(0));
    assert_eq!(counter(&after, "rules.last_pack_refused"), Some(0));

    // A later health event as a barrier: a flag raised earlier is
    // handled no later than this one, so a false pack alert would count.
    fs::write(&config, valid).unwrap();
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    let running = wait_stored(&socket, 1);
    assert_eq!(counter(&running, "alerts.raised"), Some(1));
    assert_eq!(counter(&running, "rules.pack_refusals"), Some(0));
    stop(agent);

    let alerts = stored(&tmp);
    assert_eq!(alerts.len(), 1, "{alerts:#?}");
    assert_eq!(rule_id(&alerts[0]), "agent:local-rules-skipped");
}
