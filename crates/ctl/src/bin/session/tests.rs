//! Socket pairs and fake delivery. Only the timeout test starts a child,
//! a stand-in for a hung notifier. No session bus, agent or desktop.

use std::io::{BufRead, BufReader};
use std::net::Shutdown;
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt;

use syte_common::{
    Acknowledged, Alert, AlertState, BootId, Category, Confidence, Counter, End, ErrorBody, Event,
    EventId, EventPayload, Evidence, HostId, Ident, List, LogLevel, Lost, MessageText, Mode,
    MonoTime, NameText, PublicConfig, Status, Subscribed, TitleText, User, WallTime,
};

use super::*;

fn cursor(text: &str) -> Cursor {
    Cursor::new(text).unwrap()
}

fn alert(id: u64, severity: Severity) -> AlertItem {
    AlertItem {
        cursor: cursor(&format!("change-{id}")),
        alert: Event {
            event_id: EventId::new(id),
            boot_id: BootId::from_bytes([1; 16]),
            host_id: HostId::from_bytes([2; 16]),
            ts_mono_ns: MonoTime::from_nanos(100),
            ts_wall: WallTime::from_unix_nanos(200),
            proc: None,
            payload: EventPayload::AlertRaise(Alert {
                rule_id: NameText::from("--icon=private"),
                title: TitleText::from("<b>private</b>\n\u{202e}\u{1b}"),
                category: Category::Behavior,
                severity,
                confidence: Confidence::Medium,
                attack: List::new(),
                count: NonZeroU32::MIN,
                evidence: Evidence::default(),
            }),
        },
        state: Some(AlertState::default()),
    }
}

fn ack(mut item: AlertItem) -> AlertItem {
    item.cursor = cursor("acked");
    item.state = Some(AlertState {
        acknowledged: Some(Acknowledged {
            at: WallTime::from_unix_nanos(300),
            by: User {
                id: None,
                name: None,
            },
        }),
        ..AlertState::default()
    });
    item
}

fn subscribed() -> Response {
    Response::Subscribed(Subscribed {
        boot_id: BootId::from_bytes([3; 16]),
        next_event_id: None,
        cursor: Some(cursor("live-boundary")),
    })
}

fn page_end() -> Response {
    page_end_at("page-end")
}

fn page_end_at(at: &str) -> Response {
    Response::End(End {
        reason: EndReason::Complete,
        cursor: Some(cursor(at)),
    })
}

fn error(code: ErrorCode) -> Response {
    Response::Error(ErrorBody {
        code,
        message: MessageText::from("private"),
    })
}

fn change(item: AlertItem) -> Response {
    Response::Alert(Box::new(item))
}

fn scripted_pair(
    replies: impl IntoIterator<Item = (RequestId, Response)>,
) -> (UnixStream, UnixStream) {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let mut bytes = Vec::new();
    for (id, response) in replies {
        let reply = ResponseLine {
            id: Some(id),
            response,
        };
        bytes.extend(reply.encode().unwrap());
    }
    peer.set_write_timeout(Some(TIMEOUT)).unwrap();
    peer.write_all(&bytes).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    (client, peer)
}

fn exchange(
    session: &mut Session,
    replies: impl IntoIterator<Item = (RequestId, Response)>,
    stop: Stop,
) -> Vec<Request> {
    let (client, peer) = scripted_pair(replies);
    // Hold the deadline beyond this exchange. Drive flush with the exact
    // deadline in each test rather than sleeping or racing the reader.
    session.next_allowed = Some(Instant::now() + Duration::from_secs(3600));
    assert_eq!(session.follow(client, |_| unreachable!()), Err(stop));
    requests(peer)
}

fn requests(peer: UnixStream) -> Vec<Request> {
    BufReader::new(peer)
        .lines()
        .map(|line| {
            RequestLine::decode(line.unwrap().as_bytes())
                .unwrap()
                .request
        })
        .collect()
}

fn flush(session: &mut Session, success: bool) -> (Severity, usize) {
    let mut notices = Vec::new();
    session.flush(session.due.unwrap(), |notice| {
        notices.push((notice.severity, notice.count));
        success
    });
    assert_eq!(notices.len(), 1);
    notices[0]
}

#[test]
fn catch_up_then_resume_before_loss_not_at_the_live_boundary() {
    let mut session = Session::default();
    let mut replies = (1..=32)
        .map(|id| (LIST, change(alert(id, Severity::High))))
        .collect::<Vec<_>>();
    replies.extend([
        (LIST, page_end()),
        (TAIL, subscribed()),
        (TAIL, change(alert(33, Severity::High))),
        (TAIL, change(alert(34, Severity::Critical))),
        (TAIL, Response::Lost(Lost { count: 1 })),
    ]);
    let requests = exchange(&mut session, replies, Stop::Gap);
    assert_eq!(
        requests,
        [
            Request::AlertsList(AlertsListParams {
                since: None,
                limit: PageSize::new(LOGIN_LIMIT),
                acknowledged: Some(false),
            }),
            Request::AlertsTail(AlertsTailParams {
                since: Some(cursor("page-end")),
            }),
        ]
    );
    assert_eq!(session.checkpoint, None);
    let due = session.due.unwrap();
    session.flush(due - Duration::from_nanos(1), |_| unreachable!());
    assert_eq!(flush(&mut session, true), (Severity::Critical, 34));
    assert_eq!(session.next_allowed, Some(due + NOTICE_INTERVAL));
    let resumed = exchange(&mut session, [(TAIL, subscribed())], Stop::Link);
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-34")),
        })]
    );
    assert_eq!(session.checkpoint, Some(cursor("change-34")));
}

#[test]
fn pending_ack_removes_the_highest_and_a_final_ack_cancels_delivery() {
    let mut session = Session::default();
    let critical = alert(9, Severity::Critical);
    exchange(
        &mut session,
        [
            (LIST, change(critical.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(alert(8, Severity::High))),
            (TAIL, change(ack(critical.clone()))),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(critical.clone())),
            (TAIL, change(ack(critical))),
        ],
        Stop::Link,
    );
    assert!(session.due.is_none());
    assert!(session.pending.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("acked")));
}

#[test]
fn failed_delivery_retries_without_committing_or_suppressing_replay() {
    let mut session = Session::default();
    exchange(
        &mut session,
        [
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(alert(1, Severity::Critical))),
            (TAIL, change(alert(2, Severity::Medium))),
        ],
        Stop::Link,
    );
    let due = session.due.unwrap();
    assert_eq!(flush(&mut session, false), (Severity::Critical, 1));
    assert_eq!(session.due, Some(due + NOTICE_INTERVAL));
    assert!(session.recent.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("page-end")));
    let resumed = exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(alert(1, Severity::Critical))),
            (TAIL, change(alert(2, Severity::Medium))),
        ],
        Stop::Link,
    );
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("page-end")),
        })]
    );
    assert_eq!(flush(&mut session, false), (Severity::Critical, 1));
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    assert_eq!(session.checkpoint, Some(cursor("change-2")));
}

#[test]
fn dedupe_uses_alert_boot_and_id_and_notifies_on_reopen() {
    let mut session = Session::default();
    let item = alert(7, Severity::High);
    let mut repeat = item.clone();
    repeat.cursor = cursor("repeat");
    let mut other = item.clone();
    other.alert.boot_id = BootId::from_bytes([4; 16]);
    let mut unknown = alert(8, Severity::High);
    unknown.state = None;
    exchange(
        &mut session,
        [
            (LIST, change(item.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(repeat)),
            (TAIL, change(other)),
            (TAIL, change(unknown)),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::High, 2));
    let mut reopened = item.clone();
    reopened.state.as_mut().unwrap().reopened = true;
    reopened.cursor = cursor("reopened");
    // The acknowledgement happened offline. The first reopen is visible.
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(item)),
            (TAIL, change(reopened.clone())),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
    // Another offline cycle looks just like a repeat, but an observed
    // acknowledgement makes the next reopen identifiable again.
    exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(reopened.clone()))],
        Stop::Link,
    );
    assert!(session.due.is_none());
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(ack(reopened.clone()))),
            (TAIL, change(reopened)),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
}

#[test]
fn threshold_and_burst_deadlines_do_not_slide() {
    let mut session = Session::default();
    let now = Instant::now();
    for severity in [Severity::Info, Severity::Low, Severity::Medium] {
        session.change(&alert(1, severity)).unwrap();
        session.schedule(now);
        assert!(session.due.is_none());
    }
    session.change(&alert(1, Severity::High)).unwrap();
    session.schedule(now);
    session.change(&alert(1, Severity::Critical)).unwrap();
    session.schedule(now + COALESCE / 2);
    assert_eq!(session.due, Some(now + COALESCE));
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    session.change(&alert(2, Severity::High)).unwrap();
    session.schedule(now + COALESCE);
    assert_eq!(session.due, Some(now + COALESCE + NOTICE_INTERVAL));
}

#[test]
fn burst_bounds_memory_and_never_checkpoints_the_overflow() {
    let mut session = Session::default();
    for id in 1..=BATCH_LIMIT as u64 {
        let item = alert(id, Severity::High);
        session.change(&item).unwrap();
        session.advance(item.cursor);
    }
    let critical = alert(999, Severity::Critical);
    assert_eq!(session.change(&critical), Err(Stop::Full));
    assert_eq!(session.pending.len(), BATCH_LIMIT);
    assert!(session.checkpoint.is_none());
    session.schedule(Instant::now());
    assert_eq!(flush(&mut session, true), (Severity::High, BATCH_LIMIT));
    assert_eq!(session.recent.len(), BATCH_LIMIT);
    assert_eq!(session.checkpoint, Some(cursor("change-256")));
    exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(critical))],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    assert_eq!(session.recent.len(), BATCH_LIMIT);
    assert_eq!(session.checkpoint, Some(cursor("change-999")));
    let (program, args) = notification(Notice {
        severity: Severity::Critical,
        count: 1,
        chain: None,
    });
    assert_eq!(program, "/usr/bin/notify-send");
    assert_eq!(
        args,
        [
            "--urgency=critical",
            "--icon=syte",
            "--app-name=Syte",
            "--",
            "Syte",
            "1 alert. Highest severity: critical. Open Syte to review.",
        ]
    );
}

#[test]
fn deadline_wakes_a_quiet_stream_and_additive_replies_do_not_end_it() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let mut reader = Reader::new(client);
    assert_eq!(reader.next(TAIL, true, Some(Instant::now())), Ok(None));
    let new_type = br#"{"v":1,"id":"2","type":"progress","body":{}}"#;
    peer.write_all(new_type).unwrap();
    peer.write_all(b"\n").unwrap();
    let line = ResponseLine {
        id: Some(TAIL),
        response: subscribed(),
    };
    peer.write_all(&line.encode().unwrap()).unwrap();
    assert_eq!(reader.reply(TAIL), Ok(subscribed()));
    assert_eq!(reader.skipped, 1);
    assert_eq!(decode(new_type, LIST, false), Err(Stop::Protocol));
    let bad_alert = br#"{"v":1,"id":"2","type":"alert","body":{}}"#;
    assert_eq!(decode(bad_alert, TAIL, true), Err(Stop::Protocol));
}

#[test]
fn shutdown_during_login_restarts_the_list_until_there_is_a_safe_cursor() {
    let mut session = Session::default();
    let shutdown = Response::End(End {
        reason: EndReason::Shutdown,
        cursor: None,
    });
    let first = (LIST, change(alert(1, Severity::High)));
    exchange(
        &mut session,
        [first.clone(), (LIST, shutdown.clone())],
        Stop::Link,
    );
    assert!(session.checkpoint.is_none() && session.due.is_none());
    let retry = exchange(
        &mut session,
        [first, (LIST, page_end()), (TAIL, shutdown.clone())],
        Stop::Link,
    );
    assert!(matches!(retry[0], Request::AlertsList(_)));
    assert!(session.checkpoint.is_none() && session.due.is_none());
    // No pending items on the next page: its end is safe even without
    // a subscription. Neither interruption may dispatch the old batch.
    exchange(
        &mut session,
        [(LIST, page_end()), (TAIL, shutdown)],
        Stop::Link,
    );
    assert!(session.pending.is_empty() && session.due.is_none());
    let resumed = exchange(&mut session, [(TAIL, subscribed())], Stop::Link);
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("page-end")),
        })]
    );
}

#[test]
fn interrupted_frame_replays_from_last_complete_change() {
    let mut session = Session::default();
    let (client, mut peer) = UnixStream::pair().unwrap();
    for (id, response) in [
        (LIST, page_end()),
        (TAIL, subscribed()),
        (TAIL, change(alert(4, Severity::Low))),
    ] {
        peer.write_all(
            &ResponseLine {
                id: Some(id),
                response,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    }
    let critical = change(alert(5, Severity::Critical));
    let line = ResponseLine {
        id: Some(TAIL),
        response: critical.clone(),
    }
    .encode()
    .unwrap();
    peer.write_all(line.trim_ascii_end()).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    assert_eq!(session.follow(client, |_| unreachable!()), Err(Stop::Link));
    assert!(session.pending.is_empty());
    let resumed = exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, critical)],
        Stop::Link,
    );
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-4")),
        })]
    );
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    assert_eq!(session.checkpoint, Some(cursor("change-5")));
}

#[test]
fn deadline_drains_buffered_ack_but_never_refills_before_dispatch() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let mut reader = Reader::new(client);
    let mut session = Session::default();
    let critical = alert(7, Severity::Critical);
    session.change(&critical).unwrap();
    session.change(&alert(8, Severity::High)).unwrap();
    session.due = Some(Instant::now());
    let line = ResponseLine {
        id: Some(TAIL),
        response: change(ack(critical)),
    }
    .encode()
    .unwrap();
    reader.lines.push(&line);
    reader.lines.push(&line[..5]);
    peer.write_all(&line[5..]).unwrap();
    let Some(Response::Alert(item)) = reader.next(TAIL, true, session.due).unwrap() else {
        unreachable!()
    };
    session.change(&item).unwrap();
    session.advance(item.cursor.clone());
    assert_eq!(reader.next(TAIL, true, session.due), Ok(None));
    assert!(reader.lines.has_partial());
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
    assert_eq!(reader.reply(TAIL), Ok(change(*item)));
}

#[test]
fn wrong_request_and_oversize_are_terminal_but_partial_eof_retries() {
    let mut session = Session {
        checkpoint: Some(cursor("previous")),
        ..Session::default()
    };
    exchange(&mut session, [(LIST, subscribed())], Stop::Protocol);
    exchange(
        &mut session,
        [(TAIL, change(alert(9, Severity::High)))],
        Stop::Protocol,
    );
    assert_eq!(session.checkpoint, Some(cursor("previous")));
    let (client, peer) = UnixStream::pair().unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut reader = Reader::new(client);
    reader.lines.push(&vec![b'a'; LINE_MAX_BYTES + 100]);
    assert_eq!(reader.reply(TAIL), Err(Stop::Protocol));
    reader.lines.push(b"\n{\"v\":1");
    assert_eq!(reader.reply(TAIL), Err(Stop::Link));
}

#[test]
fn denial_is_terminal_even_without_an_id_and_never_delivers_the_list() {
    for id in [None, Some(TAIL)] {
        for (code, stop) in [
            (ErrorCode::PermissionDenied, Stop::Denied),
            (ErrorCode::Unavailable, Stop::Unavailable),
            (ErrorCode::Busy, Stop::Busy),
        ] {
            let raw = ResponseLine {
                id,
                response: error(code),
            }
            .encode()
            .unwrap();
            assert_eq!(decode(raw.trim_ascii_end(), TAIL, false), Err(stop));
        }
    }
    let mut session = Session::default();
    exchange(
        &mut session,
        [
            (LIST, change(alert(1, Severity::Critical))),
            (LIST, page_end()),
            (TAIL, error(ErrorCode::PermissionDenied)),
        ],
        Stop::Denied,
    );
    assert!(session.due.is_none());
    assert!(session.checkpoint.is_none());
    exchange(
        &mut session,
        [(LIST, page_end()), (TAIL, error(ErrorCode::InvalidRequest))],
        Stop::Reset,
    );
    assert_eq!(session.checkpoint, Some(cursor("page-end")));
}

#[test]
fn login_coalesces_offline_and_live_alerts_then_reconnects_until_denied() {
    let (login, login_peer) = scripted_pair([
        (LIST, change(alert(1, Severity::High))),
        (LIST, page_end()),
        (TAIL, subscribed()),
        (TAIL, change(alert(2, Severity::Critical))),
        (
            TAIL,
            Response::End(End {
                reason: EndReason::Shutdown,
                cursor: None,
            }),
        ),
    ]);
    let (restart, restart_peer) = scripted_pair([
        (TAIL, subscribed()),
        (TAIL, change(ack(alert(2, Severity::Critical)))),
    ]);
    let mut connections = [
        Err(ErrorKind::ConnectionRefused.into()),
        Ok(login),
        Ok(restart),
        Err(ErrorKind::PermissionDenied.into()),
    ]
    .into_iter();
    let mut notices = Vec::new();
    let mut delays = Vec::new();
    let exit = run(
        &mut Session::default(),
        || connections.next().unwrap(),
        |notice| {
            notices.push((notice.severity, notice.count));
            true
        },
        |delay| delays.push(delay.as_secs()),
    );
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(connections.next().is_none());
    assert_eq!(delays, [1, 2, 4]);
    assert_eq!(notices, [(Severity::Critical, 2)]);
    assert!(matches!(
        requests(login_peer).as_slice(),
        [Request::AlertsList(_), Request::AlertsTail(_)]
    ));
    assert_eq!(
        requests(restart_peer),
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-2")),
        })]
    );
}

#[test]
fn hung_notifier_is_killed_and_reaped_before_retry() {
    use std::os::unix::process::ExitStatusExt;

    use rustix::process::{Signal, WaitOptions, waitpid};

    let mut child = spawn::spawn(
        OsStr::new("/usr/bin/sleep"),
        &["5".into()],
        Vec::new(),
        None,
    )
    .unwrap();
    let pid = child.id();
    assert!(!wait_for_notification(&mut child, Instant::now()));
    assert_eq!(
        waitpid(Some(pid), WaitOptions::NOHANG).unwrap_err(),
        rustix::io::Errno::CHILD
    );
    assert_eq!(
        child.try_wait().unwrap().unwrap().signal(),
        Some(Signal::KILL.as_raw())
    );
}

#[test]
fn graphical_launchers_start_the_same_standalone_helper() {
    let xdg = include_str!("../../../../../packaging/session/syte-session.desktop");
    let unit = include_str!("../../../../../packaging/session/syte-session.service");
    for entry in [
        "Type=Application",
        "TryExec=/usr/bin/syte-session",
        "Exec=/usr/bin/syte-session",
        "Terminal=false",
    ] {
        assert!(xdg.lines().any(|line| line == entry));
    }
    assert!(!xdg.lines().any(|line| line == "Hidden=true"));
    for entry in [
        "PartOf=graphical-session.target",
        "WantedBy=graphical-session.target",
        "ExecStart=/usr/bin/syte-session",
        "Restart=on-abnormal",
        "NoNewPrivileges=yes",
    ] {
        assert!(unit.lines().any(|line| line == entry));
    }
}

#[test]
fn runtime_lock_excludes_a_second_launcher_until_exit() {
    let dir = std::env::temp_dir().join(format!("session-test-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let first = instance(&dir).unwrap().unwrap();
    assert!(instance(&dir).unwrap().is_none());
    drop(first);
    assert!(instance(&dir).unwrap().is_some());
    fs::remove_dir(dir.join("syte-session")).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn retry_waits_double_but_stay_bounded() {
    let mut delay = FIRST_RETRY;
    for seconds in [1, 2, 4, 8, 16, 30, 30] {
        assert_eq!(delay, Duration::from_secs(seconds));
        delay = next_delay(delay);
    }
}

fn status_with(counters: &[(&str, u64)]) -> Response {
    Response::Status(Status {
        agent_version: NameText::from("0.0.0"),
        schema_version: 1,
        host_id: HostId::from_bytes([2; 16]),
        boot_id: BootId::from_bytes([3; 16]),
        uptime_ns: 1,
        sensors: List::new(),
        pipeline: List::from_items(counters.iter().map(|&(name, value)| Counter {
            name: Ident::new(name).unwrap(),
            value,
        })),
        capabilities: List::new(),
        rule_health: None,
    })
}

fn config(mode: Mode) -> Response {
    Response::Config(PublicConfig {
        boot_id: BootId::from_bytes([3; 16]),
        generation: 0,
        configured_mode: mode,
        effective_mode: mode,
        enforcement_supported: false,
        log_level: LogLevel::Warn,
        queue_capacity: 1,
        queue_bytes: 1,
        client_buffer_bytes: 1,
        capabilities: List::new(),
    })
}

const COVERED: [(&str, u64); 4] = [
    ("alerts.store_available", 1),
    ("alerts.failed", 0),
    ("consumer.failed", 0),
    ("sensor.process.attached", 1),
];

fn probe_with(
    replies: impl IntoIterator<Item = (RequestId, Response)>,
) -> (Result<status::Reading, Stop>, Vec<Request>) {
    probe_again(&mut None, replies)
}

fn probe_again(
    progress: &mut Option<status::Progress>,
    replies: impl IntoIterator<Item = (RequestId, Response)>,
) -> (Result<status::Reading, Stop>, Vec<Request>) {
    let (client, peer) = scripted_pair(replies);
    let result = status::probe(client, progress);
    (result, requests(peer))
}

#[test]
fn probe_reads_mode_coverage_and_unacknowledged_alerts_only() {
    let (status_id, config_id, open_id) = (RequestId::new(1), RequestId::new(2), RequestId::new(3));
    let (reading, sent) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Audit)),
        (open_id, page_end()),
    ]);
    assert_eq!(reading.unwrap().indication(), status::Indication::Watching);
    assert_eq!(
        sent[2],
        Request::AlertsList(AlertsListParams {
            since: None,
            limit: PageSize::new(32),
            acknowledged: Some(false),
        })
    );
    let (reading, _) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Off)),
        (open_id, change(alert(1, Severity::Low))),
        (open_id, page_end()),
    ]);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Alert {
            paused: true,
            limited: false
        }
    );
    // A dev build without the process sensor, or a missing counter, is
    // never watching.
    let (reading, _) = probe_with([
        (
            status_id,
            status_with(&[
                ("alerts.store_available", 1),
                ("sensor.process.built_in", 0),
            ]),
        ),
        (config_id, config(Mode::Protect)),
        (open_id, page_end()),
    ]);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Limited(status::Limit::Coverage)
    );
    let (reading, _) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Audit)),
        (open_id, error(ErrorCode::Unavailable)),
    ]);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Limited(status::Limit::Store)
    );
    // An acknowledged alert in an unacknowledged-only page is invalid.
    let (reading, _) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Audit)),
        (open_id, change(ack(alert(1, Severity::High)))),
    ]);
    assert_eq!(reading, Err(Stop::Protocol));
    let (reading, _) = probe_with([(status_id, error(ErrorCode::PermissionDenied))]);
    assert_eq!(reading, Err(Stop::Denied));
    let (reading, _) = probe_with([(status_id, status_with(&COVERED))]);
    assert_eq!(reading, Err(Stop::Link));
}

fn activity(id: u64, severity: Severity) -> AlertItem {
    let mut item = alert(id, severity);
    let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
        unreachable!()
    };
    alert.rule_id = NameText::from("LNX-EXEC-0009");
    alert.category = Category::Anomaly;
    alert.confidence = Confidence::Low;
    item
}

fn probe_replies() -> Vec<(RequestId, Response)> {
    vec![
        (RequestId::new(1), status_with(&COVERED)),
        (RequestId::new(2), config(Mode::Audit)),
    ]
}

#[test]
fn probe_skips_only_exact_low_confidence_activity() {
    let id = RequestId::new(3);
    let mut replies = probe_replies();
    replies.extend((1..=30).map(|n| (id, change(activity(n, Severity::Low)))));
    replies.push((id, change(activity(31, Severity::Info))));
    replies.push((id, page_end()));
    let (reading, sent) = probe_with(replies);
    assert_eq!(reading.unwrap().indication(), status::Indication::Watching);
    assert_eq!(sent.len(), 3);

    for variant in 0..5 {
        let mut item = activity(1, Severity::Low);
        let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
            unreachable!()
        };
        match variant {
            0 => alert.rule_id = NameText::from("LNX-EXEC-00090"),
            1 => alert.rule_id = NameText::from_partial_bytes(b"LNX-EXEC-0009"),
            2 => alert.category = Category::Behavior,
            3 => alert.confidence = Confidence::Medium,
            _ => alert.severity = Severity::Medium,
        }
        let mut replies = probe_replies();
        replies.extend([(id, change(item)), (id, page_end())]);
        assert_eq!(probe_with(replies).0.unwrap().open, Some(true), "{variant}");
    }
}

#[test]
fn probe_skips_only_exact_informational_integrity_changes() {
    let open = |rule_id, category, severity| {
        let mut item = alert(1, severity);
        let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
            unreachable!()
        };
        alert.rule_id = rule_id;
        alert.category = category;
        let id = RequestId::new(3);
        let mut replies = probe_replies();
        replies.extend([(id, change(item)), (id, page_end())]);
        probe_with(replies).0.unwrap().open
    };
    let rule = || NameText::from("fim:content-changed");
    let partial = NameText::from_partial_bytes(b"fim:content-changed");
    let other = NameText::from("fim:content-changed-extra");
    assert_eq!(
        open(rule(), Category::Integrity, Severity::Info),
        Some(false)
    );
    assert_eq!(
        open(partial, Category::Integrity, Severity::Info),
        Some(true)
    );
    assert_eq!(open(other, Category::Integrity, Severity::Info), Some(true));
    assert_eq!(open(rule(), Category::Behavior, Severity::Info), Some(true));
    for severity in [
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ] {
        assert_eq!(open(rule(), Category::Integrity, severity), Some(true));
    }
}

#[test]
fn probe_follows_activity_page_cursor_to_a_later_urgent_alert() {
    let first = RequestId::new(3);
    let next = RequestId::new(4);
    let mut replies = probe_replies();
    replies.extend((1..=32).map(|n| (first, change(activity(n, Severity::Low)))));
    replies.push((first, page_end()));
    let mut interrupted = replies.clone();
    interrupted.push((next, error(ErrorCode::Busy)));
    assert_eq!(probe_with(interrupted).0, Err(Stop::Busy));
    let mut stalled = replies.clone();
    stalled.extend([
        (next, change(activity(33, Severity::Low))),
        (next, page_end()),
    ]);
    assert_eq!(probe_with(stalled).0, Err(Stop::Protocol));

    replies.extend([
        (next, change(activity(33, Severity::Critical))),
        (next, page_end_at("next-page")),
    ]);
    let (reading, sent) = probe_with(replies);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Alert {
            paused: false,
            limited: false,
        }
    );
    assert_eq!(
        sent[3],
        Request::AlertsList(AlertsListParams {
            since: Some(cursor("page-end")),
            limit: PageSize::new(32),
            acknowledged: Some(false),
        })
    );
}

#[test]
fn notifications_keep_high_and_critical_alerts_after_activity() {
    let mut session = Session::default();
    let mut replies = (1..=31)
        .map(|n| (LIST, change(activity(n, Severity::Low))))
        .collect::<Vec<_>>();
    replies.extend([
        (LIST, change(activity(32, Severity::High))),
        (LIST, page_end()),
        (TAIL, subscribed()),
        (TAIL, change(activity(33, Severity::Critical))),
    ]);
    exchange(&mut session, replies, Stop::Link);
    assert_eq!(flush(&mut session, true), (Severity::Critical, 2));
}

fn chain_alert(rule: &str) -> AlertItem {
    use syte_common::{ProcessKey, ProcessRef, ProcessSnapshot};

    let mut item = alert(7, Severity::High);
    let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
        unreachable!()
    };
    alert.rule_id = NameText::from(rule);
    item.alert.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(4242, 1),
        ProcessSnapshot {
            name: Some(NameText::from("<b>private</b>\n\u{202e}")),
            ..ProcessSnapshot::default()
        }
        .into(),
    ));
    item
}

fn delivered_args(session: &mut Session) -> Vec<String> {
    let mut deliveries = Vec::new();
    session.flush(session.due.unwrap(), |notice| {
        deliveries.push(notification(notice).1);
        true
    });
    assert_eq!(deliveries.len(), 1);
    deliveries.pop().unwrap()
}

#[test]
fn chain_catch_up_notifies_once_despite_activity_replay_and_reconnect() {
    let mut session = Session::default();
    let item = chain_alert("LNX-C2-0002");
    exchange(
        &mut session,
        [
            (LIST, change(activity(1, Severity::Low))),
            (LIST, change(item.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(item.clone())),
        ],
        Stop::Link,
    );
    assert_eq!(
        delivered_args(&mut session),
        [
            "--icon=syte",
            "--app-name=Syte",
            "--",
            "Syte",
            "1 alert. Highest severity: high. PID 4242: launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review.",
        ]
    );
    let mut replay = item.clone();
    replay.alert.proc = None;
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(replay)),
            (TAIL, change(activity(2, Severity::Info))),
        ],
        Stop::Link,
    );
    assert!(session.due.is_none() && session.pending.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("change-2")));

    // Denial cancels undelivered work. Re-listing still dedupes by mark.
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(alert(8, Severity::Critical))),
            (TAIL, error(ErrorCode::PermissionDenied)),
        ],
        Stop::Denied,
    );
    assert!(session.due.is_some());
    session.refresh();
    assert!(session.due.is_none() && session.pending.is_empty());
    exchange(
        &mut session,
        [
            (LIST, change(item.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
        ],
        Stop::Link,
    );
    assert!(session.due.is_none() && session.pending.is_empty());
    let mut reopened = item.clone();
    reopened.state.as_mut().unwrap().reopened = true;
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(ack(item))),
            (TAIL, change(reopened)),
            (TAIL, change(alert(8, Severity::Critical))),
        ],
        Stop::Link,
    );
    let args = delivered_args(&mut session);
    assert_eq!(args[0], "--urgency=critical");
    assert_eq!(
        args.last().unwrap(),
        "2 alerts. Highest severity: critical. High alert: PID 4242: launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review."
    );
}

#[test]
fn batch_labels_a_critical_chain_after_a_high_alert() {
    let mut item = chain_alert("LNX-PERSIST-0005");
    let EventPayload::AlertRaise(alert_body) = &mut item.alert.payload else {
        unreachable!()
    };
    alert_body.severity = Severity::Critical;
    let mut session = Session::default();
    session.change(&alert(1, Severity::High)).unwrap();
    session.change(&item).unwrap();
    session.schedule(Instant::now());
    assert_eq!(
        delivered_args(&mut session).last().unwrap(),
        "2 alerts. Highest severity: critical. Critical alert: PID 4242: temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte."
    );
}

#[test]
fn persistence_notice_uses_only_exact_rule_and_never_guesses_a_missing_pid() {
    let mut item = chain_alert("LNX-PERSIST-0005");
    item.alert.proc = None;
    let mut session = Session::default();
    session.change(&item).unwrap();
    session.schedule(Instant::now());
    assert_eq!(
        delivered_args(&mut session).last().unwrap(),
        "1 alert. Highest severity: high. PID unavailable: temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte."
    );
    for rule in [
        NameText::from_partial_bytes(b"LNX-PERSIST-0005"),
        NameText::from("LNX-PERSIST-0005-extra"),
        NameText::from("LNX-C2-0001"),
    ] {
        let mut item = chain_alert("LNX-PERSIST-0005");
        let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
            unreachable!()
        };
        alert.rule_id = rule;
        let mut session = Session::default();
        session.change(&item).unwrap();
        session.schedule(Instant::now());
        assert_eq!(
            delivered_args(&mut session).last().unwrap(),
            "1 alert. Highest severity: high. Open Syte to review."
        );
    }
}

fn passive_pages(offset: u64, pages: u64) -> Vec<(RequestId, Response)> {
    let mut replies = probe_replies();
    for page in 0..pages {
        let id = RequestId::new(3 + page);
        replies.extend(
            (1..=32).map(|n| (id, change(activity(offset + page * 32 + n, Severity::Low)))),
        );
        replies.push((id, page_end_at(&format!("page-{}", offset + page))));
    }
    replies
}

fn probe_since(request: &Request) -> Option<Cursor> {
    let Request::AlertsList(list) = request else {
        unreachable!()
    };
    assert_eq!(list.acknowledged, Some(false));
    list.since.clone()
}

#[test]
fn probe_resumes_after_the_cap_and_never_skips_the_critical_row() {
    for caps in [1, 2] {
        let mut progress = None;
        for cap in 0..caps {
            let (reading, sent) = probe_again(&mut progress, passive_pages(cap * 255, 8));
            let reading = reading.unwrap();
            assert_eq!(sent.len(), 10);
            if cap == 1 {
                assert_eq!(probe_since(&sent[2]), Some(cursor("change-255")));
            }
            assert_eq!(reading.open, None);
            assert_eq!(
                reading.indication(),
                status::Indication::Limited(status::Limit::Review)
            );
        }
        let through = caps * 255;
        let id = RequestId::new(3);
        for urgent in [true, true, false] {
            let mut replies = probe_replies();
            replies.push((id, change(activity(through + 1, Severity::Low))));
            if urgent {
                replies.push((id, change(alert(through + 2, Severity::Critical))));
            }
            replies.push((id, page_end()));
            let (reading, sent) = probe_again(&mut progress, replies);
            assert_eq!(
                probe_since(&sent[2]),
                Some(cursor(&format!("change-{through}")))
            );
            assert_eq!(reading.unwrap().open, Some(urgent));
        }
    }
}

#[test]
fn probe_cap_does_not_mask_a_failed_component() {
    let mut replies = passive_pages(0, 8);
    let mut counters = COVERED;
    counters[2] = ("consumer.failed", 1);
    replies[0].1 = status_with(&counters);
    let (reading, _) = probe_with(replies);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Limited(status::Limit::Failed)
    );
}

fn probe_checkpoint() -> Option<status::Progress> {
    let mut progress = None;
    let mut replies = passive_pages(0, 1);
    replies.push((RequestId::new(4), page_end()));
    let (reading, _) = probe_again(&mut progress, replies);
    assert_eq!(reading.unwrap().open, Some(false));
    assert!(progress.is_some());
    progress
}

#[test]
fn probe_restarts_if_the_store_no_longer_contains_the_overlap() {
    // The store may echo the old position or return a different boundary.
    for boundary in ["change-31", "change-1"] {
        let mut progress = probe_checkpoint();
        let mut replies = probe_replies();
        replies.extend([
            (RequestId::new(3), page_end_at(boundary)),
            (RequestId::new(4), change(alert(1, Severity::Critical))),
            (RequestId::new(4), page_end()),
        ]);
        let (reading, sent) = probe_again(&mut progress, replies);
        assert_eq!(probe_since(&sent[2]), Some(cursor("change-31")));
        assert_eq!(probe_since(&sent[3]), None);
        assert_eq!(reading.unwrap().open, Some(true));
        assert!(progress.is_none());
    }
}

#[test]
fn probe_discards_progress_on_error_restart_or_generation_change() {
    let mut progress = probe_checkpoint();
    let mut replies = probe_replies();
    replies.push((RequestId::new(3), error(ErrorCode::Busy)));
    assert_eq!(probe_again(&mut progress, replies).0, Err(Stop::Busy));
    assert!(progress.is_none());

    for change in 0..3 {
        let mut progress = probe_checkpoint();
        let mut replies = probe_replies();
        let [(_, Response::Status(status)), (_, Response::Config(config))] = replies.as_mut_slice()
        else {
            unreachable!()
        };
        match change {
            0 => {
                status.boot_id = BootId::from_bytes([4; 16]);
                config.boot_id = status.boot_id;
            }
            1 => config.generation += 1,
            _ => status.uptime_ns = 0,
        }
        replies.push((RequestId::new(3), page_end()));
        let (reading, sent) = probe_again(&mut progress, replies);
        assert_eq!(probe_since(&sent[2]), None);
        assert_eq!(reading.unwrap().open, Some(false));
        assert!(progress.is_none());
    }
}

#[test]
fn alert_changes_wake_the_status_reader_without_blocking() {
    let (tx, rx) = mpsc::sync_channel(1);
    let mut session = Session {
        changed: Some(tx),
        ..Session::default()
    };
    exchange(
        &mut session,
        [
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(alert(1, Severity::Low))),
            (TAIL, change(alert(2, Severity::Low))),
            (TAIL, change(alert(3, Severity::Low))),
        ],
        Stop::Link,
    );
    assert_eq!(rx.try_recv(), Ok(()));
    assert!(rx.try_recv().is_err());
}

#[test]
fn login_catch_up_reports_repeats_once_and_live_repeats_stay_quiet() {
    let with_count = |mut item: AlertItem, count: u32, at: &str| {
        if let EventPayload::AlertRaise(alert) = &mut item.alert.payload {
            alert.count = NonZeroU32::new(count).unwrap();
        }
        item.cursor = cursor(at);
        item
    };
    // Raised five times while logged out, and a critical one reopened.
    let repeated = with_count(alert(1, Severity::High), 5, "change-1");
    let mut reopened = alert(2, Severity::Critical);
    reopened.state.as_mut().unwrap().reopened = true;
    let mut session = Session::default();
    exchange(
        &mut session,
        [
            (LIST, change(repeated.clone())),
            (LIST, change(reopened)),
            (LIST, page_end()),
            (TAIL, subscribed()),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::Critical, 2));
    // The same open alert repeating live is not news; the checkpoint moves.
    let again = with_count(repeated, 6, "change-9");
    let resumed = exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(again))],
        Stop::Link,
    );
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("page-end")),
        })]
    );
    assert!(session.due.is_none() && session.pending.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("change-9")));
}
