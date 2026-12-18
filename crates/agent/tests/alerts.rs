//! Runs the built agent on a real state directory: health alerts raised
//! by rule loading are stored while the agent runs (`alerts.stored` in
//! `status`, asked only after the health event, so the agent starts with
//! no client), once, and stay across a stop and a restart. The store is
//! opened only while no agent runs, so it never has a second owner.
//! Stored allowlist entries load at start and expire while the agent runs,
//! and incidents left open by a run are closed at the next start (P1.6.5),
//! after alerts that lost their incident get one (P1.6.6).
//! A single mock event also exercises live evaluation, cited evidence over
//! the control socket and aggregate logging when the store cannot open.
//! Unprivileged; every wait ends after `support::WAIT`.
#![cfg(test)]

mod support;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::process::Signal;
use support::{Agent, TempDir, WAIT, poll, put, write_pack};
use syte_agent::daemon::READY;
use syte_agent::pipeline::SHUTDOWN_DEADLINE;
use syte_common::{
    AlertItem, AuditAction, Category, Cursor, Decoded, EndReason, ErrorCode, EventId, EventKey,
    EventPayload, NameText, Response, ResponseLine, Severity, Status, User, UserId, WallTime,
};
use syte_store::{
    AlertQuery, IncidentRecord, NewAllowlistEntry, RECOVERED_REASON, RESTART_REASON, Store,
    StoredAlert,
};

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

/// One request over a new connection, as `ctl` sends it, and every line
/// of its answer up to its `end` or `error`.
fn ask(socket: &Path, ty: &str, body: &str) -> Vec<ResponseLine> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let request = format!("{{\"v\":1,\"id\":\"1\",\"type\":\"{ty}\",\"body\":{body}}}\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("{ty}: no answer within {WAIT:?}: {e}"));
        assert!(n > 0, "{ty}: closed after {lines:#?}");
        let Ok(Decoded::Message(message)) = ResponseLine::decode(line.trim_end().as_bytes()) else {
            panic!("{ty}: {line}");
        };
        let last = matches!(message.response, Response::End(_) | Response::Error(_));
        lines.push(message);
        if last {
            return lines;
        }
    }
}

fn item(line: &ResponseLine) -> &AlertItem {
    match &line.response {
        Response::Alert(item) => item,
        other => panic!("not an alert: {other:?}"),
    }
}

fn end_cursor(line: &ResponseLine) -> Cursor {
    match &line.response {
        Response::End(end) => end.cursor.clone().expect("a list's end has a cursor"),
        other => panic!("not an end: {other:?}"),
    }
}

fn error_code(lines: &[ResponseLine]) -> ErrorCode {
    match lines {
        [
            ResponseLine {
                response: Response::Error(body),
                ..
            },
        ] => body.code.clone(),
        other => panic!("not one error: {other:#?}"),
    }
}

/// The change position in a cursor of this agent (`c` and a number).
fn position(cursor: &Cursor) -> u64 {
    cursor.as_str()[1..].parse().unwrap()
}

fn since(cursor: &Cursor) -> String {
    format!(r#"{{"since":"{}"}}"#, cursor.as_str())
}

fn key_body(key: EventKey) -> String {
    format!(
        r#"{{"alert":{{"boot_id":"{}","event_id":"{}"}}}}"#,
        key.boot_id, key.event_id
    )
}

fn one_file_event(tmp: &TempDir) -> Agent {
    let config = tmp.config("", 0o600);
    put(
        &tmp.local(),
        "file.rules.yaml",
        b"format: 1\nid: LOCAL-FILE\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
          severity: low\nconfidence: low\nevent: file.create\nresponse: []\n",
    );
    let trigger = tmp.0.join("burst");
    fs::write(&trigger, "1").unwrap();
    let mut agent = Agent::start_with(
        &config,
        &[
            ("SYTE_TEST_SENSOR", "burst"),
            ("SYTE_TEST_BURST", trigger.to_str().unwrap()),
        ],
    );
    agent.wait_for(READY);
    agent
}

#[test]
fn live_rule_evidence_round_trips_through_the_socket_and_reopened_store() {
    let tmp = TempDir::new("alerts-live");
    let agent = one_file_event(&tmp);
    let socket = tmp.socket();
    wait_stored(&socket, 1);
    let listed = ask(&socket, "alerts.list", "{}");
    let alert = &item(&listed[0]).alert;
    let payload = alert.alert().unwrap();
    assert_eq!(payload.rule_id.as_bytes(), b"LOCAL-FILE");
    let shown = ask(&socket, "alerts.get", &key_body(alert.key()));
    assert_eq!(item(&shown[0]).alert, *alert);
    let Response::Event(event) = &shown[1].response else {
        panic!("missing cited event: {shown:#?}");
    };
    assert_eq!(event.kind().as_str(), "file.create");
    assert_eq!(payload.evidence.events.items(), [event.key()]);
    assert!(matches!(shown[2].response, Response::End(_)));
    stop(agent);
    let store = Store::open(&tmp.0.join("state")).unwrap();
    let detail = store.get_alert(alert.key()).unwrap().unwrap();
    assert_eq!(detail.alert.event, *alert);
    assert_eq!(
        detail.events.as_slice(),
        std::slice::from_ref(event.as_ref())
    );
}

#[test]
fn live_match_without_a_store_logs_only_counts_and_offers_no_feed() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("alerts-live-local");
    let state = tmp.0.join("state");
    fs::create_dir_all(state.join("store.db")).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let mut agent = one_file_event(&tmp);
    let socket = tmp.socket();
    assert_eq!(counter(&status(&socket), "alerts.store_available"), Some(0));
    assert_eq!(
        error_code(&ask(&socket, "alerts.tail", "{}")),
        ErrorCode::Unavailable
    );
    agent.wait_for("1 rule matches without allowlist checks, 0 events exhausted");
    let lines = stop(agent);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("no alerts stored"))
            .count(),
        1
    );
    assert!(!lines.iter().any(|l| l.contains("/tmp/burst-")));
}

#[test]
fn stored_alerts_are_listed_shown_and_acknowledged_over_the_socket() {
    let tmp = TempDir::new("alerts-socket");
    let config = tmp.config("", 0o600);
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    let agent = start(&config);
    let socket = tmp.socket();
    // Stored before the first alert request (only `status` asked).
    wait_stored(&socket, 1);
    let me = UserId::from_uid(rustix::process::geteuid().as_raw());

    let listed = ask(&socket, "alerts.list", "{}");
    assert_eq!(listed.len(), 2, "one alert and the end: {listed:#?}");
    let first = item(&listed[0]);
    let key = first.alert.key();
    let payload = first.alert.alert().unwrap();
    assert_eq!(payload.rule_id.as_bytes(), b"agent:local-rules-skipped");
    let state = first.state.as_ref().unwrap();
    assert!(state.acknowledged.is_none() && !state.reopened);
    let first_end = end_cursor(&listed[1]);
    assert!(position(&first_end) >= position(&first.cursor));
    let nothing_new = ask(&socket, "alerts.list", &since(&first_end));
    assert_eq!(nothing_new.len(), 1, "{nothing_new:#?}");
    assert_eq!(
        end_cursor(&nothing_new[0]),
        first_end,
        "no progress past the end"
    );
    assert_eq!(
        ask(&socket, "alerts.list", r#"{"acknowledged":true}"#).len(),
        1
    );

    let body = key_body(key);
    let shown = ask(&socket, "alerts.get", &body);
    assert_eq!(shown.len(), 2, "a health alert cites no events: {shown:#?}");
    assert!(
        item(&shown[0])
            .state
            .as_ref()
            .unwrap()
            .history
            .records()
            .is_empty()
    );

    let acked = ask(&socket, "alerts.ack", &body);
    assert_eq!(acked.len(), 2, "{acked:#?}");
    assert!(matches!(acked[1].response, Response::End(_)));
    let ack = item(&acked[0]).state.clone().unwrap().acknowledged.unwrap();
    assert_eq!(ack.by.id, Some(me), "the peer's uid");
    let again = ask(&socket, "alerts.ack", &body);
    let kept = item(&again[0]).state.clone().unwrap().acknowledged;
    assert_eq!(
        kept,
        Some(ack.clone()),
        "acknowledging again changes nothing"
    );

    let shown = ask(&socket, "alerts.get", &body);
    let history = item(&shown[0]).state.clone().unwrap().history;
    assert_eq!(history.records().len(), 1, "audited once: {history:?}");
    assert_eq!(history.records()[0].action, AuditAction::Acknowledge);
    assert_eq!(
        history.records()[0].user.as_ref().and_then(|u| u.id),
        Some(me)
    );
    assert!(!history.earlier_omitted());

    // The acknowledgement is a change: the alert comes again after the
    // first end, at a later position, with its new state.
    let later = ask(&socket, "alerts.list", &since(&first_end));
    assert_eq!(later.len(), 2, "{later:#?}");
    assert_eq!(item(&later[0]).alert.key(), key);
    assert!(position(&item(&later[0]).cursor) > position(&first_end));
    assert!(
        item(&later[0])
            .state
            .as_ref()
            .unwrap()
            .acknowledged
            .is_some()
    );
    assert_eq!(
        ask(&socket, "alerts.list", r#"{"acknowledged":false}"#).len(),
        1
    );
    let last_end = end_cursor(&later[1]);

    let missing = key_body(EventKey {
        event_id: EventId::new(key.event_id.get() + 1000),
        ..key
    });
    assert_eq!(
        error_code(&ask(&socket, "alerts.get", &missing)),
        ErrorCode::NotFound
    );
    assert_eq!(
        error_code(&ask(&socket, "alerts.ack", &missing)),
        ErrorCode::NotFound
    );
    let foreign = ask(&socket, "alerts.list", r#"{"since":"x1"}"#);
    assert_eq!(error_code(&foreign), ErrorCode::InvalidRequest);
    // `alerts.tail` after the first end: `subscribed` with the live
    // boundary, the list's end, then the acknowledgement replayed.
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let request = format!(
        "{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.tail\",\"body\":{}}}\n",
        since(&first_end)
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut tail = BufReader::new(stream);
    let mut next = || {
        let mut line = String::new();
        tail.read_line(&mut line)
            .unwrap_or_else(|e| panic!("alerts.tail: no line within {WAIT:?}: {e}"));
        let Ok(Decoded::Message(message)) = ResponseLine::decode(line.trim_end().as_bytes()) else {
            panic!("alerts.tail: {line}");
        };
        message
    };
    let Response::Subscribed(subscribed) = next().response else {
        panic!("alerts.tail: not subscribed first");
    };
    assert_eq!(subscribed.cursor, Some(last_end.clone()));
    let replayed = next();
    assert_eq!(item(&replayed).alert.key(), key);
    assert_eq!(item(&replayed).cursor, item(&later[0]).cursor);
    assert!(
        item(&replayed)
            .state
            .as_ref()
            .unwrap()
            .acknowledged
            .is_some()
    );
    drop(tail);
    stop(agent);

    // Repaired and restarted: the acknowledgement and the positions stay.
    fs::remove_file(tmp.local().join("bad.rules.yaml")).unwrap();
    let agent = start(&config);
    wait_stored(&socket, 0);
    let acknowledged = ask(&socket, "alerts.list", r#"{"acknowledged":true}"#);
    assert_eq!(acknowledged.len(), 2, "{acknowledged:#?}");
    assert_eq!(item(&acknowledged[0]).alert.key(), key);
    let kept = item(&acknowledged[0]).state.clone().unwrap().acknowledged;
    assert_eq!(kept, Some(ack));
    let unchanged = ask(&socket, "alerts.list", &since(&last_end));
    assert_eq!(unchanged.len(), 1, "nothing changed since: {unchanged:#?}");
    stop(agent);
}

#[test]
fn stored_allowlist_entries_load_at_start_and_expire_while_the_agent_runs() {
    let tmp = TempDir::new("alerts-allowlist");
    let config = tmp.config("", 0o600);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = WallTime::from_unix_nanos(u64::try_from(now.as_nanos()).unwrap());
    let soon = WallTime::from_unix_nanos(now.as_unix_nanos() + 3_000_000_000);
    {
        let mut store = Store::open(&tmp.0.join("state")).unwrap();
        let by = User {
            id: Some(UserId::from_uid(1000)),
            name: Some(NameText::from("operator")),
        };
        for (scope, value, expires) in [
            ("rule", &b"LOCAL-KEEP"[..], None),
            // Within the store's bounds, refused by the engine.
            ("user", &b"0"[..], None),
            ("rule", &b"LOCAL-SOON"[..], Some(soon)),
        ] {
            let entry = NewAllowlistEntry {
                scope,
                value,
                rule: None,
                expires,
                reason: "test",
            };
            store.add_allowlist_entry(&entry, &by, now).unwrap();
        }
    }
    let agent = start(&config);
    let socket = tmp.socket();
    // All three rows loaded and none expired at start: the removal below
    // is the running agent's timer, not the expiry run at start.
    let started = status(&socket);
    assert_eq!(counter(&started, "alerts.allowlist_expired"), Some(0));
    assert_eq!(counter(&started, "alerts.allowlist_entries"), Some(2));
    assert_eq!(counter(&started, "alerts.allowlist_invalid"), Some(1));
    let running = poll("allowlist refreshed after expiry", || {
        let status = status(&socket);
        let expired = counter(&status, "alerts.allowlist_expired");
        let entries = counter(&status, "alerts.allowlist_entries");
        let invalid = counter(&status, "alerts.allowlist_invalid");
        match (expired, entries, invalid) {
            (Some(1), Some(1), Some(1)) => Ok(status),
            other => Err(format!("(expired, entries, invalid) {other:?}")),
        }
    });
    assert_eq!(counter(&running, "alerts.allowlist_entries"), Some(1));
    assert_eq!(counter(&running, "alerts.allowlist_invalid"), Some(1));
    assert_eq!(counter(&running, "alerts.allowlist_load_failed"), Some(0));
    assert_eq!(counter(&running, "alerts.allowlist_expire_failed"), Some(0));
    stop(agent);

    let rows = Store::open(&tmp.0.join("state"))
        .unwrap()
        .list_allowlist_entries()
        .unwrap();
    let ids: Vec<u64> = rows.iter().map(|row| row.id.get()).collect();
    assert_eq!(ids, [1, 2], "only the expired entry is removed");
}

#[test]
fn incidents_left_open_are_closed_once_when_the_agent_starts_again() {
    let tmp = TempDir::new("alerts-incidents");
    let config = tmp.config("", 0o600);
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    let agent = start(&config);
    let running = wait_stored(&tmp.socket(), 1);
    // A health alert opens no incident.
    assert_eq!(counter(&running, "alerts.incidents_opened"), Some(0));
    assert_eq!(
        counter(&running, "alerts.incidents_restart_closed"),
        Some(0)
    );
    stop(agent);
    fs::remove_file(tmp.local().join("bad.rules.yaml")).unwrap();

    // An incident a crashed run left open, around the stored alert, and
    // an alert whose incident write the crash cut off.
    let health = stored(&tmp)[0].event.clone();
    let key = health.key();
    let mut lost = health.clone();
    lost.event_id = EventId::new(health.event_id.get() + 1_000);
    if let EventPayload::AlertRaise(alert) = &mut lost.payload {
        alert.rule_id = NameText::from("LNX-TEST-0001");
    }
    {
        let mut store = Store::open(&tmp.0.join("state")).unwrap();
        store.store_alert(&lost, &[]).unwrap();
        let incident = IncidentRecord {
            id: key,
            severity: Severity::Medium,
            first_seen: WallTime::from_unix_nanos(1),
            last_seen: WallTime::from_unix_nanos(2),
            root: None,
            session: None,
            closed: None,
        };
        store.record_incident(&incident, Some(key)).unwrap();
    }
    let agent = start(&config);
    let started = status(&tmp.socket());
    assert_eq!(
        counter(&started, "alerts.incidents_restart_closed"),
        Some(1)
    );
    assert_eq!(
        counter(&started, "alerts.incidents_restart_failed"),
        Some(0)
    );
    assert_eq!(counter(&started, "alerts.incidents_restart_split"), Some(1));
    assert_eq!(counter(&started, "alerts.incidents_open"), Some(0));
    stop(agent);
    let store = Store::open(&tmp.0.join("state")).unwrap();
    let stored_incident = store.get_incident(key).unwrap().unwrap();
    let closed = stored_incident.incident.closed.unwrap();
    assert_eq!(closed.reason, RESTART_REASON);
    assert_eq!(stored_incident.alerts, [key], "the link stays");
    let own = store.get_incident(lost.key()).unwrap().unwrap();
    assert_eq!(own.alerts, [lost.key()]);
    assert_eq!(own.incident.closed.unwrap().reason, RECOVERED_REASON);
    drop(store);

    // Closed for good: the next start finds nothing open.
    let agent = start(&config);
    let started = status(&tmp.socket());
    assert_eq!(
        counter(&started, "alerts.incidents_restart_closed"),
        Some(0)
    );
    assert_eq!(counter(&started, "alerts.incidents_restart_split"), Some(0));
    stop(agent);
}

/// `alerts.tail` with `body` over a new connection, as `ctl alerts tail`
/// sends it, and its `subscribed` boundary.
fn tail(socket: &Path, body: &str) -> (BufReader<UnixStream>, Cursor) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let request = format!("{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.tail\",\"body\":{body}}}\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let Response::Subscribed(subscribed) = next(&mut reader).response else {
        panic!("alerts.tail: not subscribed first");
    };
    let boundary = subscribed.cursor.expect("alerts.tail sends its boundary");
    (reader, boundary)
}

/// The next line of a stream, within `WAIT`.
fn next(reader: &mut BufReader<UnixStream>) -> ResponseLine {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("alerts.tail: no line within {WAIT:?}: {e}"));
    assert!(n > 0, "alerts.tail: closed without a line");
    let Ok(Decoded::Message(message)) = ResponseLine::decode(line.trim_end().as_bytes()) else {
        panic!("alerts.tail: {line}");
    };
    message
}

#[test]
fn a_tail_follows_live_changes_across_its_boundary_until_shutdown() {
    let tmp = TempDir::new("alerts-tail");
    let config = tmp.config("", 0o600);
    put(&tmp.local(), "bad.rules.yaml", b"format: 1\nid: [\n");
    let mut agent = start(&config);
    let socket = tmp.socket();
    wait_stored(&socket, 1);
    let listed = ask(&socket, "alerts.list", "{}");
    assert_eq!(listed.len(), 2, "{listed:#?}");
    let key = item(&listed[0]).alert.key();
    let stored_at = position(&item(&listed[0]).cursor);

    // Subscribed from the start; the alert is acknowledged over a second
    // connection before the replay is read, so the change can come in the
    // replay's place or after it, never both missing.
    let (mut follower, boundary) = tail(&socket, r#"{"since":"c0"}"#);
    let boundary = position(&boundary);
    assert!(boundary >= stored_at);
    let acked = ask(&socket, "alerts.ack", &key_body(key));
    assert_eq!(acked.len(), 2, "{acked:#?}");
    let acked_at = position(&item(&acked[0]).cursor);
    assert!(
        acked_at > boundary,
        "the acknowledgement is past the boundary"
    );
    let mut last = 0;
    loop {
        let line = next(&mut follower);
        let alert = item(&line);
        let at = position(&alert.cursor);
        assert!(at > last, "positions only grow: {at} after {last}");
        last = at;
        assert_eq!(alert.alert.key(), key);
        if alert.state.as_ref().unwrap().acknowledged.is_some() {
            assert_eq!(at, acked_at, "the acknowledgement at its position");
            break;
        }
        assert!(at <= boundary, "replayed up to the boundary: {at}");
    }
    let between = ask(
        &socket,
        "alerts.list",
        &format!(r#"{{"since":"c{boundary}"}}"#),
    );
    assert_eq!(
        between.len(),
        2,
        "one change past the boundary: {between:#?}"
    );
    assert_eq!(position(&item(&between[0]).cursor), acked_at);

    // Clients gone abruptly, one before reading its replay, one live.
    drop(tail(&socket, r#"{"since":"c0"}"#));
    drop(tail(&socket, "{}"));

    // A change after the disconnects still reaches the live follower.
    agent.signal(Signal::HUP);
    agent.wait_for(RELOADED);
    let repeated = next(&mut follower);
    let changed_at = position(&item(&repeated).cursor);
    assert!(changed_at > acked_at, "{repeated:#?}");
    assert_eq!(
        item(&repeated).alert.alert().unwrap().rule_id.as_bytes(),
        b"agent:local-rules-skipped"
    );
    let since_ack = ask(
        &socket,
        "alerts.list",
        &format!(r#"{{"since":"c{acked_at}"}}"#),
    );
    assert_eq!(since_ack.len(), 2, "no change missed: {since_ack:#?}");
    assert_eq!(item(&since_ack[0]).cursor, item(&repeated).cursor);
    let running = status(&socket);
    for name in FAILURES {
        assert_eq!(counter(&running, name), Some(0), "{name}");
    }
    assert_eq!(counter(&running, "control.alerts.lost"), Some(0));

    // Shutdown while attached: the follower gets `end` with `shutdown`.
    stop(agent);
    match next(&mut follower).response {
        Response::End(end) => assert_eq!(end.reason, EndReason::Shutdown),
        other => panic!("not the shutdown end: {other:?}"),
    }

    // Restarted on the same store: nothing changed after the last live
    // position, which is still the latest.
    fs::remove_file(tmp.local().join("bad.rules.yaml")).unwrap();
    let agent = start(&config);
    wait_stored(&socket, 0);
    let all = ask(&socket, "alerts.list", "{}");
    assert_eq!(all.len(), 2, "{all:#?}");
    assert_eq!(position(&item(&all[0]).cursor), changed_at);
    let after = ask(
        &socket,
        "alerts.list",
        &format!(r#"{{"since":"c{changed_at}"}}"#),
    );
    assert_eq!(after.len(), 1, "{after:#?}");
    stop(agent);
}
