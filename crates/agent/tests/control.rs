//! Runs the built agent and talks to its control socket over raw
//! connections: socket file, identity, protocol errors, hostile clients,
//! limits, slow subscribers. Unprivileged; every file lives in a fresh
//! temp directory. Timeouts under test are shortened through the test
//! hooks (`ANTIMALWARE_TEST_CONTROL`, debug builds with the `test-hooks`
//! feature only); every wait ends on the state it waits for, not on a
//! sleep, and fails the test after `support::WAIT`.
#![cfg(test)]

mod support;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use antimalware_agent::control::MAX_CLIENTS;
use antimalware_agent::control::server::{ALERTS_UNAVAILABLE, STORE_UNAVAILABLE};
use antimalware_agent::daemon::{EXIT_STARTUP, READY};
use antimalware_agent::pipeline::SHUTDOWN_DEADLINE;
use antimalware_common::limits::{LINE_MAX_BYTES, REQUEST_LINE_MAX_BYTES};
use antimalware_common::{
    Decoded, EndReason, ErrorCode, LineSplitter, Response, ResponseLine, Status, Subscribed,
};
use rustix::process::Signal;
use support::{Agent, TempDir, WAIT, join_within, poll, run, text};

/// A raw connection to the agent.
struct Raw {
    stream: UnixStream,
    splitter: LineSplitter,
}

impl Raw {
    fn connect(path: &Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        Self {
            stream,
            splitter: LineSplitter::new(LINE_MAX_BYTES),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    /// The next line, or `None` once the agent closed the connection.
    fn line(&mut self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 64 << 10];
        loop {
            if let Some(line) = self.splitter.pop() {
                return Some(line.unwrap().to_vec());
            }
            match self.stream.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => self.splitter.push(&buf[..n]),
                // Closed with requests of ours still unread on its side.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return None,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    panic!("no line and no end from the agent within {WAIT:?}")
                }
                Err(e) => panic!("read: {e}"),
            }
        }
    }

    fn response(&mut self) -> ResponseLine {
        let line = self.line().expect("a line before the end");
        match ResponseLine::decode(&line) {
            Ok(Decoded::Message(message)) => message,
            other => panic!("{other:?}: {}", String::from_utf8_lossy(&line)),
        }
    }
}

fn request(id: u64, ty: &str, body: &str) -> String {
    format!("{{\"v\":1,\"id\":\"{id}\",\"type\":\"{ty}\",\"body\":{body}}}\n")
}

fn error(line: &ResponseLine) -> (ErrorCode, String) {
    match &line.response {
        Response::Error(body) => (body.code.clone(), body.message.to_string()),
        other => panic!("not an error: {other:?}"),
    }
}

/// Reads the first line of subscription `id`: its acknowledgement.
fn acknowledged(raw: &mut Raw, id: u64) -> Subscribed {
    let line = raw.response();
    assert_eq!(line.id.map(|id| id.get()), Some(id));
    match line.response {
        Response::Subscribed(ack) => ack,
        other => panic!("not an acknowledgement: {other:?}"),
    }
}

fn status(path: &Path) -> Status {
    try_status(path).expect("a status answer")
}

/// `status`, or `None` if the agent refused the connection (client
/// limit).
fn try_status(path: &Path) -> Option<Status> {
    let mut raw = Raw::connect(path);
    // Over the limit the agent may have written its refusal and closed
    // before the request goes out; the refusal is still there to read.
    let _ = raw.stream.write_all(request(1, "status", "{}").as_bytes());
    match raw.response().response {
        Response::Status(status) => Some(status),
        Response::Error(e) if e.message.to_string().contains("too many clients") => None,
        other => panic!("{other:?}"),
    }
}

fn counter(status: &Status, name: &str) -> u64 {
    status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == name)
        .unwrap_or_else(|| panic!("no counter {name}"))
        .value
}

/// Polls `status` until `done` holds; the outcome does not depend on
/// timing, only how long it takes. Fails naming `what` and the last
/// counters seen after [`WAIT`].
fn wait_status(path: &Path, what: &str, done: impl Fn(&Status) -> bool) -> Status {
    poll(what, || match try_status(path) {
        Some(status) if done(&status) => Ok(status),
        Some(status) => Err(format!("{:?}", status.pipeline.items())),
        None => Err("too many clients".to_owned()),
    })
}

/// Starts an agent with a config in `tmp` and the given test hooks.
fn start(tmp: &TempDir, extra: &str, env: &[(&str, &str)]) -> Agent {
    let config = tmp.config(extra, 0o600);
    let mut agent = Agent::start_with(&config, env);
    agent.wait_for(READY);
    agent
}

/// The name of the group `gid` in `/etc/group`, if listed there.
fn group_name(gid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 4 && fields[2] == gid.to_string()).then(|| fields[0].to_owned())
    })
}

#[test]
fn the_socket_has_its_owner_and_mode_and_is_removed_on_stop() {
    let tmp = TempDir::new("ctl-mode");
    let agent = start(&tmp, "", &[]);
    let meta = fs::symlink_metadata(tmp.socket()).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(meta.mode() & 0o7777, 0o600, "no admin group: root only");
    let dir = fs::metadata(tmp.0.join("run")).unwrap();
    assert_eq!(dir.mode() & 0o7777, 0o711);
    assert!(
        agent
            .seen
            .iter()
            .any(|l| l.contains("not found in /etc/group"))
    );
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(!tmp.socket().exists(), "removed on a clean stop");

    // With the agent user's own group as the admin group: 0660.
    let gid = rustix::process::getegid().as_raw();
    let Some(name) = group_name(gid) else {
        return; // the group is not in /etc/group (NSS only): nothing to check
    };
    let tmp = TempDir::new("ctl-mode-group");
    let agent = start(&tmp, &format!("admin_group = \"{name}\"\n"), &[]);
    let meta = fs::symlink_metadata(tmp.socket()).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o660);
    assert_eq!(meta.gid(), gid);
    drop(agent);
}

#[test]
fn status_reports_the_agent_identity() {
    let tmp = TempDir::new("ctl-status");
    let agent = start(&tmp, "", &[]);
    let ready = agent.seen.iter().find(|l| l.contains(READY)).unwrap();
    let status = status(&tmp.socket());
    assert!(
        ready.contains(&format!("host id {}", status.host_id)),
        "{ready}"
    );
    assert!(
        ready.contains(&format!("boot id {}", status.boot_id)),
        "{ready}"
    );
    assert_eq!(
        status.agent_version.as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(counter(&status, "control.clients"), 1);
    assert_eq!(counter(&status, "queue.capacity"), 16384);
    let host_id = fs::read_to_string(tmp.0.join("state/host-id")).unwrap();
    assert_eq!(host_id.trim(), status.host_id.to_string());
}

#[test]
fn a_second_agent_on_the_same_socket_refuses_to_start() {
    let tmp = TempDir::new("ctl-second");
    let _first = start(&tmp, "", &[]);
    let config = tmp.0.join("agent.toml");
    let out = run(&["--config", config.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_STARTUP)));
    assert!(
        text(&out.stderr).contains("another process"),
        "{}",
        text(&out.stderr)
    );
    status(&tmp.socket()); // the first one still serves
}

#[test]
fn a_socket_problem_other_than_another_agent_leaves_the_agent_running() {
    let tmp = TempDir::new("ctl-nosocket");
    // A file where the socket's directory should be (ADR-0016: protection
    // does not depend on a client).
    fs::write(tmp.0.join("run"), b"").unwrap();
    let mut agent = Agent::start(&tmp.config("", 0o600));
    agent.wait_for("control socket unavailable");
    agent.wait_for(READY);
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(
        fs::metadata(tmp.0.join("run")).unwrap().is_file(),
        "left alone"
    );
}

#[test]
fn a_stale_socket_from_a_killed_agent_is_replaced() {
    let tmp = TempDir::new("ctl-stale");
    let agent1 = start(&tmp, "", &[]);
    agent1.signal(Signal::KILL);
    let (code, _, _) = agent1.wait_exit(WAIT);
    assert_eq!(code, None, "killed");
    assert!(fs::symlink_metadata(tmp.socket()).is_ok(), "left behind");
    let mut agent2 = Agent::start(&tmp.0.join("agent.toml"));
    agent2.wait_for("removed the stale socket");
    agent2.wait_for(READY);
    status(&tmp.socket());
}

#[test]
fn garbage_and_over_long_lines_get_malformed_and_are_closed() {
    let tmp = TempDir::new("ctl-garbage");
    let _agent = start(&tmp, "", &[]);
    let long = vec![b'a'; REQUEST_LINE_MAX_BYTES + 100];
    for input in [&b"\x00\xff\x1b[2J not json"[..], &long[..]] {
        let mut raw = Raw::connect(&tmp.socket());
        // The agent may close before the rest of an over-long line is sent.
        let _ = raw.stream.write_all(&[input, b"\n"].concat());
        let line = raw.response();
        assert_eq!(line.id, None);
        assert_eq!(error(&line).0, ErrorCode::Malformed);
        assert_eq!(raw.line(), None, "closed after malformed");
    }
    let status = status(&tmp.socket());
    assert_eq!(counter(&status, "control.requests.invalid"), 2);
}

#[test]
fn an_unknown_request_keeps_the_connection_usable() {
    let tmp = TempDir::new("ctl-unknown");
    let _agent = start(&tmp, "", &[]);
    let mut raw = Raw::connect(&tmp.socket());
    raw.send(request(7, "frobnicate", r#"{"x":1}"#).as_bytes());
    let line = raw.response();
    assert_eq!(line.id.unwrap().get(), 7);
    assert_eq!(error(&line).0, ErrorCode::UnknownRequest);
    raw.send(request(8, "status", "{}").as_bytes());
    assert!(matches!(raw.response().response, Response::Status(_)));
}

#[test]
fn alert_requests_without_a_store_are_unavailable() {
    let tmp = TempDir::new("ctl-alerts");
    // A directory where the database file must be: the store does not
    // open, the agent runs without it (daemon module docs).
    let state = tmp.0.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(state.join("store.db")).unwrap();
    let _agent = start(&tmp, "", &[]);
    assert_eq!(counter(&status(&tmp.socket()), "alerts.store_available"), 0);
    let mut raw = Raw::connect(&tmp.socket());
    let key = r#"{"alert":{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"1"}}"#;
    raw.send(
        [
            request(1, "alerts.list", r#"{"limit":10}"#),
            request(2, "alerts.get", key),
            request(3, "alerts.tail", "{}"),
            request(4, "alerts.ack", key),
        ]
        .concat()
        .as_bytes(),
    );
    for id in 1..=4 {
        let line = raw.response();
        assert_eq!(line.id.unwrap().get(), id);
        let message = if id == 3 {
            ALERTS_UNAVAILABLE
        } else {
            STORE_UNAVAILABLE
        };
        assert_eq!(error(&line), (ErrorCode::Unavailable, message.to_owned()));
    }
    raw.send(request(5, "status", "{}").as_bytes());
    assert!(matches!(raw.response().response, Response::Status(_)));
}

#[test]
fn a_half_written_request_is_closed_after_the_timeout() {
    let tmp = TempDir::new("ctl-partial");
    let _agent = start(
        &tmp,
        "",
        &[("ANTIMALWARE_TEST_CONTROL", "request=500,idle=60000")],
    );
    let mut raw = Raw::connect(&tmp.socket());
    let sent = Instant::now();
    raw.send(br#"{"v":1,"id":"1","type":"sta"#);
    assert_eq!(raw.line(), None, "closed without an answer");
    assert!(
        sent.elapsed() >= Duration::from_millis(500),
        "{:?}",
        sent.elapsed()
    );
    // The shortened timeout applies, not the 10 s default.
    assert!(
        sent.elapsed() < Duration::from_secs(8),
        "{:?}",
        sent.elapsed()
    );
    let status = status(&tmp.socket());
    assert_eq!(counter(&status, "control.timeouts"), 1);
}

#[test]
fn an_idle_connection_is_closed_after_the_timeout() {
    let tmp = TempDir::new("ctl-idle");
    let _agent = start(&tmp, "", &[("ANTIMALWARE_TEST_CONTROL", "idle=500")]);
    // Before the connect: the agent starts the timeout when it accepts,
    // which can be before this thread runs again after its connect.
    let opened = Instant::now();
    let mut raw = Raw::connect(&tmp.socket());
    assert_eq!(raw.line(), None);
    assert!(opened.elapsed() >= Duration::from_millis(500));
}

#[test]
fn connections_over_the_limit_are_told_and_closed() {
    let tmp = TempDir::new("ctl-limit");
    let _agent = start(&tmp, "", &[]);
    let mut held: Vec<Raw> = (0..MAX_CLIENTS)
        .map(|_| Raw::connect(&tmp.socket()))
        .collect();
    for (i, raw) in held.iter_mut().enumerate() {
        raw.send(request(i as u64, "status", "{}").as_bytes());
        assert!(matches!(raw.response().response, Response::Status(_)));
    }
    // Requests sent at once are not served: the refusal comes first, has
    // no id and is retryable, and the connection ends.
    let mut extra = Raw::connect(&tmp.socket());
    let _ = extra.stream.write_all(
        [request(1, "status", "{}"), request(2, "status", "{}")]
            .concat()
            .as_bytes(),
    );
    let line = extra.response();
    assert_eq!(line.id, None);
    let (code, message) = error(&line);
    assert_eq!(code, ErrorCode::Busy);
    assert!(message.contains("too many clients"), "{message}");
    assert_eq!(extra.line(), None);
    held.pop();
    let status = wait_status(&tmp.socket(), "a slot freed", |s| {
        counter(s, "control.clients") == MAX_CLIENTS as u64
    });
    assert!(counter(&status, "control.rejected") >= 1);
}

#[test]
fn a_client_that_never_reads_its_answers_is_closed() {
    let tmp = TempDir::new("ctl-noread");
    let _agent = start(&tmp, "", &[("ANTIMALWARE_TEST_CONTROL", "write=300")]);
    let mut raw = Raw::connect(&tmp.socket());
    let started = Instant::now();
    let requests = request(1, "status", "{}").repeat(20_000);
    let writer = thread::spawn(move || {
        // Fails once the agent closes the connection.
        let _ = raw.stream.write_all(requests.as_bytes());
        raw
    });
    let status = wait_status(&tmp.socket(), "the write timeout", |s| {
        counter(s, "control.timeouts") >= 1
    });
    // The shortened timeout applies, not the 10 s default.
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(counter(&status, "control.timeouts"), 1);
    // Earlier probes may still be counted until the agent sees them close.
    wait_status(&tmp.socket(), "the probes closed", |s| {
        counter(s, "control.clients") == 1
    });
    drop(join_within(writer, "the writer"));
}

#[test]
fn a_frozen_subscriber_never_stalls_the_pipeline() {
    let tmp = TempDir::new("ctl-frozen");
    let _agent = start(
        &tmp,
        "client_buffer_bytes = 1048576\n",
        &[
            ("ANTIMALWARE_TEST_SENSOR", "flood"),
            ("ANTIMALWARE_TEST_CONTROL", "too_slow=600000"),
        ],
    );
    let mut frozen = Raw::connect(&tmp.socket());
    frozen.send(request(5, "events.tail", "{}").as_bytes());
    acknowledged(&mut frozen, 5);
    let before = wait_status(&tmp.socket(), "events lost", |s| {
        counter(s, "control.events.lost") > 0
    });
    let after = wait_status(&tmp.socket(), "more events consumed and lost", |s| {
        counter(s, "queue.consumed") > counter(&before, "queue.consumed")
            && counter(s, "control.events.lost") > counter(&before, "control.events.lost")
    });
    for status in [&before, &after] {
        assert!(counter(status, "control.buffered_bytes") <= 1 << 20);
        assert!(counter(status, "control.buffered_high_water") <= 1 << 20);
        assert_eq!(counter(status, "control.subscribers"), 1);
    }
    // The frozen client wakes up: it gets what was buffered, then `lost`.
    let deadline = Instant::now() + WAIT;
    loop {
        let line = frozen.response();
        assert_eq!(line.id.unwrap().get(), 5);
        match line.response {
            Response::Event(_) => {}
            Response::Lost(lost) => {
                assert!(lost.count > 0);
                break;
            }
            other => panic!("{other:?}"),
        }
        assert!(Instant::now() < deadline, "no lost line");
    }
}

#[test]
fn a_subscriber_full_for_too_long_is_ended_too_slow() {
    let tmp = TempDir::new("ctl-tooslow");
    let _agent = start(
        &tmp,
        "client_buffer_bytes = 1048576\n",
        &[
            ("ANTIMALWARE_TEST_SENSOR", "flood"),
            ("ANTIMALWARE_TEST_CONTROL", "too_slow=300"),
        ],
    );
    let mut slow = Raw::connect(&tmp.socket());
    slow.send(request(6, "events.tail", "{}").as_bytes());
    acknowledged(&mut slow, 6);
    let status = wait_status(&tmp.socket(), "a subscriber ended too slow", |s| {
        counter(s, "control.subscribers.too_slow") >= 1
    });
    assert_eq!(counter(&status, "control.subscribers"), 0);
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < deadline, "no end line within {WAIT:?}");
        let line = slow.response();
        match line.response {
            Response::Event(_) => {}
            Response::End(end) => {
                assert_eq!(end.reason, EndReason::TooSlow);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(slow.line(), None);
}

#[test]
fn a_subscriber_gets_end_shutdown_on_sigterm() {
    let tmp = TempDir::new("ctl-shutdown");
    let agent = start(&tmp, "", &[("ANTIMALWARE_TEST_SENSOR", "tick")]);
    let mut sub = Raw::connect(&tmp.socket());
    sub.send(request(3, "events.tail", "{}").as_bytes());
    acknowledged(&mut sub, 3);
    assert!(matches!(sub.response().response, Response::Event(_)));
    agent.signal(Signal::TERM);
    let deadline = Instant::now() + WAIT;
    let end = loop {
        assert!(Instant::now() < deadline, "no end line within {WAIT:?}");
        let line = sub.response();
        if let Response::End(end) = line.response {
            break end;
        }
    };
    assert_eq!(end.reason, EndReason::Shutdown);
    assert_eq!(sub.line(), None);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}

#[test]
fn every_line_of_a_request_has_its_id_and_connection_errors_none() {
    let tmp = TempDir::new("ctl-ids");
    let _agent = start(&tmp, "", &[]);
    let mut raw = Raw::connect(&tmp.socket());
    raw.send(
        [
            request(1, "status", "{}"),
            request(2, "frobnicate", "{}"),
            request(3, "alerts.list", "{}"),
            "not json\n".to_owned(),
            request(5, "status", "{}"),
        ]
        .concat()
        .as_bytes(),
    );
    let first = raw.response();
    assert_eq!(first.id.unwrap().get(), 1);
    assert!(matches!(first.response, Response::Status(_)));
    let unknown = raw.response();
    assert_eq!(unknown.id.unwrap().get(), 2);
    assert_eq!(error(&unknown).0, ErrorCode::UnknownRequest);
    // A list from the store: every line of it carries its id, up to its
    // `end`.
    loop {
        let line = raw.response();
        assert_eq!(line.id.unwrap().get(), 3);
        match line.response {
            Response::End(_) => break,
            Response::Alert(_) => {}
            other => panic!("not a list line: {other:?}"),
        }
    }
    let last = raw.response();
    assert_eq!(last.id, None, "a connection error");
    assert_eq!(error(&last).0, ErrorCode::Malformed);
    assert_eq!(raw.line(), None, "closed; request 5 was not served");
}

/// Subscribes `rounds` times while the mock sensor runs and checks the
/// acknowledgement's guarantee: no event before `next_event_id`, and
/// without a filter and without `lost` the first event is exactly it.
fn check_acknowledgements(sensor: &str, rounds: u64) -> u64 {
    let tmp = TempDir::new(&format!("ctl-ack-{sensor}"));
    let _agent = start(&tmp, "", &[("ANTIMALWARE_TEST_SENSOR", sensor)]);
    let boot = status(&tmp.socket()).boot_id;
    let mut exact = 0;
    let mut last_next = 0;
    for round in 0..rounds {
        let filtered = round % 4 == 3;
        let mut raw = Raw::connect(&tmp.socket());
        let body = if filtered {
            r#"{"kinds":["net.connect"]}"#
        } else {
            "{}"
        };
        let id = round + 10;
        raw.send(request(id, "events.tail", body).as_bytes());
        let ack = acknowledged(&mut raw, id);
        assert_eq!(ack.boot_id, boot);
        assert_eq!(ack.cursor, None);
        let next = ack
            .next_event_id
            .expect("events.tail names its first id")
            .get();
        assert!(
            next >= last_next,
            "positions only grow: {next} < {last_next}"
        );
        last_next = next;
        let line = raw.response();
        assert_eq!(line.id.unwrap().get(), id);
        match line.response {
            Response::Event(event) => {
                let got = event.event_id.get();
                if filtered {
                    assert!(got >= next, "round {round}: event {got} before {next}");
                    assert_eq!(event.kind().as_str(), "net.connect");
                } else {
                    assert_eq!(got, next, "round {round}");
                    exact += 1;
                }
                assert_eq!(event.boot_id, boot);
            }
            Response::Lost(_) => {}
            other => panic!("round {round}: {other:?}"),
        }
    }
    exact
}

#[test]
fn every_subscription_starts_with_its_acknowledgement() {
    let exact = check_acknowledgements("tick", 24);
    assert_eq!(
        exact, 18,
        "every unfiltered round starts at the acknowledged id"
    );
}

#[test]
fn the_acknowledged_position_holds_under_a_flood() {
    // Events stamped while the subscription attaches: the first one sent
    // is still the acknowledged one, unless the buffer overflowed first.
    let exact = check_acknowledgements("flood", 40);
    assert!(exact > 0, "no round started with an event");
}
