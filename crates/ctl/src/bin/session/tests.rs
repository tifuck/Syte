//! In-memory protocol fixtures and a socket pair. No session bus, agent,
//! subprocess, root privileges or desktop required.

use std::net::Shutdown;
use std::num::NonZeroU32;

use antimalware_common::{
    Acknowledged, Alert, AlertState, BootId, Category, Confidence, End, ErrorBody, Event, EventId,
    EventPayload, Evidence, HostId, List, Lost, MessageText, MonoTime, NameText, Subscribed,
    TitleText, User, WallTime,
};

use super::*;

fn cursor(text: &str) -> Cursor {
    Cursor::new(text).unwrap()
}

fn alert(id: u64) -> AlertItem {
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
                severity: Severity::High,
                confidence: Confidence::Medium,
                attack: List::new(),
                count: NonZeroU32::MIN,
                evidence: Evidence::default(),
            }),
        },
        state: Some(AlertState::default()),
    }
}

fn subscribed() -> Response {
    Response::Subscribed(Subscribed {
        boot_id: BootId::from_bytes([3; 16]),
        next_event_id: None,
        cursor: Some(cursor("live-boundary")),
    })
}

fn exchange(
    session: &mut Session,
    tx: &SyncSender<Severity>,
    replies: impl IntoIterator<Item = (RequestId, Response)>,
    stop: Stop,
) -> Vec<Request> {
    let (client, mut peer) = UnixStream::pair().unwrap();
    for (id, response) in replies {
        let reply = ResponseLine {
            id: Some(id),
            response,
        };
        peer.write_all(&reply.encode().unwrap()).unwrap();
    }
    peer.shutdown(Shutdown::Write).unwrap();
    assert_eq!(session.follow(client, tx), Err(stop));
    BufReader::new(peer)
        .lines()
        .map(|line| {
            RequestLine::decode(line.unwrap().as_bytes())
                .unwrap()
                .request
        })
        .collect()
}

#[test]
fn catch_up_then_resume_before_loss_not_at_the_live_boundary() {
    let mut session = Session::default();
    let (tx, rx) = sync_channel(4);
    let end = Response::End(End {
        reason: EndReason::Complete,
        cursor: Some(cursor("page-end")),
    });
    let requests = exchange(
        &mut session,
        &tx,
        [
            (LIST, Response::Alert(Box::new(alert(1)))),
            (LIST, end),
            (TAIL, subscribed()),
            (TAIL, Response::Alert(Box::new(alert(2)))),
            (TAIL, Response::Lost(Lost { count: 1 })),
        ],
        Stop::Gap,
    );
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
    assert_eq!(rx.try_iter().count(), 2);
    let resumed = exchange(&mut session, &tx, [(TAIL, subscribed())], Stop::Link);
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-2")),
        })]
    );
    assert_eq!(session.checkpoint, Some(cursor("change-2")));
}

#[test]
fn dedupe_uses_alert_boot_and_id_not_cursor_or_subscription_boot() {
    let mut session = Session::default();
    let (tx, rx) = sync_channel(8);
    let mut item = alert(7);
    session.change(&item, &tx).unwrap();
    item.cursor = cursor("repeat");
    session.change(&item, &tx).unwrap();
    assert_eq!(rx.try_iter().count(), 1);
    item.alert.boot_id = BootId::from_bytes([4; 16]);
    session.change(&item, &tx).unwrap();
    assert_eq!(rx.try_iter().count(), 1);
    item.state = None;
    session.change(&item, &tx).unwrap();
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
    session.change(&item, &tx).unwrap();
    assert!(rx.try_recv().is_err());
    item.state = Some(AlertState {
        reopened: true,
        ..AlertState::default()
    });
    session.change(&item, &tx).unwrap();
    session.change(&item, &tx).unwrap();
    assert_eq!(rx.try_iter().count(), 1);
}

#[test]
fn burst_bounds_memory_and_passes_only_fixed_text_and_severity() {
    let mut session = Session::default();
    let (tx, rx) = sync_channel(1);
    for id in 1..=RECENT_LIMIT as u64 + 10 {
        session.change(&alert(id), &tx).unwrap();
    }
    assert_eq!(session.recent.len(), RECENT_LIMIT);
    assert_eq!(session.suppressed, RECENT_LIMIT as u64 + 9);
    let command = notification(rx.try_recv().unwrap());
    assert!(rx.try_recv().is_err());
    assert_eq!(command.get_program(), "/usr/bin/notify-send");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "--app-name=Antimalware",
            "--",
            "Antimalware",
            "high severity alert. Open Antimalware to review alerts.",
        ]
    );
}

#[test]
fn reject_wrong_request_truncation_and_oversize_without_advancing() {
    let mut session = Session {
        checkpoint: Some(cursor("previous")),
        ..Session::default()
    };
    let (tx, rx) = sync_channel(1);
    exchange(&mut session, &tx, [(LIST, subscribed())], Stop::Protocol);
    exchange(
        &mut session,
        &tx,
        [(TAIL, Response::Alert(Box::new(alert(9))))],
        Stop::Protocol,
    );
    assert_eq!(session.checkpoint, Some(cursor("previous")));
    assert!(rx.try_recv().is_err());
    let mut huge = vec![b'a'; LINE_MAX_BYTES + 100];
    huge.push(b'\n');
    let mut input = huge.as_slice();
    assert_eq!(next(&mut input, TAIL, true), Err(Stop::Protocol));
    assert!(!input.is_empty());
    let mut partial = &b"{\"v\":1"[..];
    assert_eq!(next(&mut partial, TAIL, true), Err(Stop::Protocol));
}

#[test]
fn empty_list_still_checkpoints_and_denial_is_not_a_store_reset() {
    let mut session = Session::default();
    let (tx, rx) = sync_channel(1);
    let error = |code| {
        Response::Error(ErrorBody {
            code,
            message: MessageText::from("private"),
        })
    };
    let end = Response::End(End {
        reason: EndReason::Complete,
        cursor: Some(cursor("empty")),
    });
    exchange(
        &mut session,
        &tx,
        [(LIST, end), (TAIL, error(ErrorCode::PermissionDenied))],
        Stop::Denied,
    );
    assert_eq!(session.checkpoint, Some(cursor("empty")));
    exchange(
        &mut session,
        &tx,
        [(TAIL, error(ErrorCode::InvalidRequest))],
        Stop::Reset,
    );
    assert!(rx.try_recv().is_err());
}

#[test]
fn retry_waits_double_but_stay_bounded() {
    let mut delay = FIRST_RETRY;
    for seconds in [1, 2, 4, 8, 16, 30, 30] {
        assert_eq!(delay, Duration::from_secs(seconds));
        delay = next_delay(delay);
    }
}
