//! The helper's agent request against fake agents on local socket pairs:
//! never the real socket, never a running agent.
#![cfg(test)]

use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_alert_ack::agent::{connect_trusted, exchange};
use antimalware_alert_ack::protocol::{Outcome, Reason, Target};
use antimalware_common::{
    AckCondition, Acknowledged, Alert, AlertItem, AlertState, AlertsAckParams, Category,
    Confidence, Cursor, Event, EventPayload, Evidence, List, MonoTime, NameText, Request,
    RequestId, RequestLine, Response, ResponseLine, Severity, TitleText, User, WallTime,
};

const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const AGENT: &str = "11111111-2222-4333-8444-555555555555";
const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";
const HELPER_UID: u32 = 0;

fn target() -> Target {
    Target::parse(&format!("{BOOT}/9"), "c9", AGENT).unwrap()
}

fn item(event_id: u64, by: Option<u32>) -> AlertItem {
    let alert = Alert {
        rule_id: NameText::from("LNX-0001"),
        title: TitleText::from("Shell from web"),
        category: Category::Behavior,
        severity: Severity::High,
        confidence: Confidence::Medium,
        attack: List::new(),
        count: NonZeroU32::MIN,
        evidence: Evidence::default(),
    };
    AlertItem {
        cursor: Cursor::new("c10").unwrap(),
        alert: Event {
            event_id: antimalware_common::EventId::new(event_id),
            boot_id: BOOT.parse().unwrap(),
            host_id: HOST.parse().unwrap(),
            ts_mono_ns: MonoTime::from_nanos(100),
            ts_wall: WallTime::from_unix_nanos(200),
            proc: None,
            payload: EventPayload::AlertRaise(alert),
        },
        state: Some(AlertState {
            acknowledged: by.map(|uid| Acknowledged {
                at: WallTime::from_unix_nanos(300),
                by: User {
                    id: Some(uid.to_string().parse().unwrap()),
                    name: None,
                },
            }),
            ..AlertState::default()
        }),
    }
}

fn line(id: Option<u64>, response: Response) -> String {
    let line = ResponseLine {
        id: id.map(RequestId::new),
        response,
    };
    String::from_utf8(line.encode().unwrap()).unwrap()
}

fn alert_line(event_id: u64, by: Option<u32>) -> String {
    line(Some(1), Response::Alert(Box::new(item(event_id, by))))
}

fn end_line(reason: &str) -> String {
    format!("{{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{{\"reason\":\"{reason}\"}}}}\n")
}

fn error_line(id: &str, code: &str) -> String {
    format!(
        "{{\"v\":1,{id}\"type\":\"error\",\"body\":{{\"code\":\"{code}\",\"message\":\"m\"}}}}\n"
    )
}

/// How the fake agent behaves after it read the request.
enum After {
    /// Write the reply and close.
    Close,
    /// Write the reply and keep the connection open until the helper
    /// closes it.
    Hold,
}

/// Runs one exchange against a fake agent that answers `reply`: the
/// outcome and the request line the fake received.
fn run(reply: &[u8], after: After, deadline: Duration) -> ((Outcome, Reason), String) {
    let (mut helper, agent) = UnixStream::pair().unwrap();
    let reply = reply.to_vec();
    let fake = thread::spawn(move || {
        let mut reader = BufReader::new(agent.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut agent = agent;
        let _ = agent.write_all(&reply);
        if let After::Hold = after {
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
        }
        request
    });
    let outcome = exchange(
        &mut helper,
        &target(),
        HELPER_UID,
        Instant::now() + deadline,
    );
    drop(helper);
    (outcome, fake.join().unwrap())
}

fn outcome_of(reply: &str) -> (Outcome, Reason) {
    run(reply.as_bytes(), After::Close, Duration::from_secs(5)).0
}

#[test]
fn sends_exactly_one_conditional_ack_and_accepts_a_matching_answer() {
    let reply = [alert_line(9, Some(HELPER_UID)), end_line("complete")].concat();
    let (outcome, request) = run(reply.as_bytes(), After::Close, Duration::from_secs(5));
    assert_eq!(outcome, (Outcome::Acknowledged, Reason::Acknowledged));
    assert!(request.ends_with('\n'));
    let decoded = RequestLine::decode(request.trim_end().as_bytes()).unwrap();
    assert_eq!(
        decoded,
        RequestLine {
            id: RequestId::new(1),
            request: Request::AlertsAck(AlertsAckParams {
                alert: target().key,
                condition: Some(AckCondition {
                    cursor: Cursor::new("c9").unwrap(),
                    agent_boot_id: AGENT.parse().unwrap(),
                }),
            }),
        }
    );
    assert_eq!(
        request,
        format!(
            "{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.ack\",\"body\":{{\"alert\":{{\"boot_id\":\"{BOOT}\",\"event_id\":\"9\"}},\"if_cursor\":\"c9\",\"if_agent_boot_id\":\"{AGENT}\"}}}}\n"
        )
    );
}

#[test]
fn definitive_refusals_are_refused_or_stale() {
    for (code, expected) in [
        ("stale", (Outcome::Stale, Reason::AgentStale)),
        ("not_found", (Outcome::Refused, Reason::AgentRefused)),
        ("invalid_request", (Outcome::Refused, Reason::AgentRefused)),
        (
            "permission_denied",
            (Outcome::Refused, Reason::AgentRefused),
        ),
        ("unknown_request", (Outcome::Refused, Reason::AgentRefused)),
        (
            "unsupported_version",
            (Outcome::Refused, Reason::AgentRefused),
        ),
    ] {
        assert_eq!(
            outcome_of(&error_line("\"id\":\"1\",", code)),
            expected,
            "{code}"
        );
    }
}

#[test]
fn post_dispatch_failures_are_unknown() {
    for code in ["busy", "unavailable", "internal", "rate_limited"] {
        assert_eq!(
            outcome_of(&error_line("\"id\":\"1\",", code)),
            (Outcome::Unknown, Reason::AgentFailed),
            "{code}"
        );
    }
}

#[test]
fn a_connection_error_means_no_request_was_served() {
    assert_eq!(
        outcome_of(&error_line("", "busy")),
        (Outcome::Unavailable, Reason::AgentBusy)
    );
    assert_eq!(
        outcome_of(&error_line("", "malformed")),
        (Outcome::Refused, Reason::AgentRefused)
    );
}

#[test]
fn mismatched_or_incomplete_answers_are_unknown() {
    let ok = alert_line(9, Some(HELPER_UID));
    for (label, reply, reason) in [
        (
            "other alert",
            [alert_line(10, Some(HELPER_UID)), end_line("complete")].concat(),
            Reason::AgentMismatch,
        ),
        (
            "other user",
            [alert_line(9, Some(1000)), end_line("complete")].concat(),
            Reason::AgentMismatch,
        ),
        (
            "not acknowledged",
            [alert_line(9, None), end_line("complete")].concat(),
            Reason::AgentMismatch,
        ),
        (
            "no state",
            [
                line(
                    Some(1),
                    Response::Alert(Box::new(AlertItem {
                        state: None,
                        ..item(9, None)
                    })),
                ),
                end_line("complete"),
            ]
            .concat(),
            Reason::AgentMismatch,
        ),
        (
            "too slow",
            [ok.clone(), end_line("too_slow")].concat(),
            Reason::AgentMalformed,
        ),
        (
            "shutdown",
            [ok.clone(), end_line("shutdown")].concat(),
            Reason::AgentMalformed,
        ),
        ("end first", end_line("complete"), Reason::AgentMalformed),
        (
            "two alerts",
            [ok.clone(), ok.clone()].concat(),
            Reason::AgentMalformed,
        ),
        ("closed after alert", ok.clone(), Reason::AgentLost),
        ("closed at once", String::new(), Reason::AgentLost),
        ("half a line", ok.trim_end().to_owned(), Reason::AgentLost),
        ("garbage", "not json\n".to_owned(), Reason::AgentMalformed),
        (
            "other id",
            ok.replace("\"id\":\"1\"", "\"id\":\"2\""),
            Reason::AgentMalformed,
        ),
        (
            "unknown type",
            "{\"v\":1,\"id\":\"1\",\"type\":\"future\",\"body\":{}}\n".to_owned(),
            Reason::AgentMalformed,
        ),
    ] {
        assert_eq!(outcome_of(&reply), (Outcome::Unknown, reason), "{label}");
    }
}

#[test]
fn an_overlong_line_is_unknown() {
    let mut reply = vec![b'x'; (1 << 20) + 16];
    reply.push(b'\n');
    let (outcome, _) = run(&reply, After::Close, Duration::from_secs(5));
    assert_eq!(outcome, (Outcome::Unknown, Reason::AgentMalformed));
}

#[test]
fn a_silent_agent_is_unknown_at_the_deadline() {
    let started = Instant::now();
    let (outcome, _) = run(b"", After::Hold, Duration::from_millis(200));
    assert_eq!(outcome, (Outcome::Unknown, Reason::AgentTimeout));
    assert!(started.elapsed() < Duration::from_secs(5));
    // The deadline is total, not per line: a slow drip still ends.
    let alert = alert_line(9, Some(HELPER_UID));
    let (outcome, _) = run(alert.as_bytes(), After::Hold, Duration::from_millis(200));
    assert_eq!(outcome, (Outcome::Unknown, Reason::AgentTimeout));
}

#[test]
fn a_past_deadline_sends_nothing() {
    let (mut helper, agent) = UnixStream::pair().unwrap();
    let outcome = exchange(&mut helper, &target(), HELPER_UID, Instant::now());
    assert_eq!(outcome, (Outcome::Unavailable, Reason::Expired));
    drop(helper);
    let mut sent = Vec::new();
    BufReader::new(agent).read_to_end(&mut sent).unwrap();
    assert!(sent.is_empty());
}

#[test]
fn untrusted_or_missing_sockets_are_not_contacted() {
    let dir = std::env::temp_dir().join(format!("antimalware-alert-ack-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("ctl.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    // A user-owned directory and socket (and a sticky, world-writable
    // temp dir above): refused before connecting.
    assert_eq!(connect_trusted(&path).unwrap_err(), Reason::AgentUntrusted);
    assert!(listener.accept().is_err(), "no connection was made");
    assert_eq!(
        connect_trusted(&dir.join("missing.sock")).unwrap_err(),
        Reason::AgentUntrusted
    );
    assert_eq!(
        connect_trusted(std::path::Path::new("relative.sock")).unwrap_err(),
        Reason::AgentUntrusted
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
