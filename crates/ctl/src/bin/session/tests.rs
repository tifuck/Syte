//! Socket pairs and fake delivery. Only the timeout test starts a child,
//! a stand-in for a hung notifier. No session bus, agent or desktop.

#[path = "../../output/fixture.rs"]
pub(super) mod fixture;

use std::io::{BufRead, BufReader};
use std::net::Shutdown;
use std::num::NonZeroU32;
use std::os::unix::fs::DirBuilderExt;

use syte_common::{
    Acknowledged, Alert, AlertState, BootId, Category, Confidence, Counter, End, ErrorBody, Event,
    EventId, EventPayload, Evidence, HostId, Ident, List, LogLevel, Lost, MessageText, Mode,
    MonoTime, NameText, PublicConfig, Subscribed, TitleText, User, WallTime,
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
        (LIST, page_end_at("change-32")),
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
                since: Some(cursor("change-32")),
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
    let mut first_ack = ack(critical.clone());
    first_ack.cursor = cursor("first-ack");
    exchange(
        &mut session,
        [
            (LIST, change(critical.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(alert(8, Severity::High))),
            (TAIL, change(first_ack)),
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
    other.cursor = cursor("other-boot");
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
    reopened.cursor = cursor("newer-repeat");
    // Another offline cycle looks just like a repeat, but an observed
    // acknowledgement makes the next reopen identifiable again.
    exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(reopened.clone()))],
        Stop::Link,
    );
    assert!(session.due.is_none());
    reopened.cursor = cursor("observed-reopen");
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
fn same_key_unknown_preserves_pending_and_failed_notices_without_committing_the_gap() {
    let mut session = Session::default();
    let open = alert(1, Severity::Critical);
    let mut unknown = alert(1, Severity::Low);
    unknown.cursor = cursor("unknown");
    unknown.state = None;
    exchange(
        &mut session,
        [
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(open.clone())),
            (TAIL, change(unknown.clone())),
        ],
        Stop::Link,
    );
    assert!(session.incomplete);
    assert_eq!(session.through, Some(open.cursor.clone()));
    assert_eq!(flush(&mut session, false), (Severity::Critical, 1));
    assert_eq!(session.checkpoint, Some(cursor("page-end")));

    // Replay collapsed the original raise into an unknown state. Keep
    // the known-open notice and deliver a later valid alert too.
    let second = alert(2, Severity::High);
    let replay = || {
        [
            (TAIL, subscribed()),
            (TAIL, change(unknown.clone())),
            (TAIL, change(second.clone())),
        ]
    };
    exchange(&mut session, replay(), Stop::Link);
    assert_eq!(flush(&mut session, true), (Severity::Critical, 2));
    assert_eq!(session.checkpoint, Some(cursor("page-end")));
    exchange(&mut session, replay(), Stop::Link);
    assert!(session.due.is_none() && session.pending.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("page-end")));

    // A complete replay resolves the gap without a second notice.
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(open)),
            (TAIL, change(second)),
        ],
        Stop::Link,
    );
    assert!(!session.incomplete);
    assert_eq!(session.checkpoint, Some(cursor("change-2")));
    assert!(session.due.is_none() && session.pending.is_empty());
}

#[test]
fn interrupted_retry_of_one_key_preserves_the_other_failed_notice() {
    for submitted in [false, true] {
        let mut session = Session::default();
        let a = alert(1, Severity::High);
        let b = alert(2, Severity::Critical);
        let a_key = a.alert.key();
        let b_key = b.alert.key();
        exchange(
            &mut session,
            [
                (LIST, page_end()),
                (TAIL, subscribed()),
                (TAIL, change(a.clone())),
                (TAIL, change(b.clone())),
            ],
            Stop::Link,
        );
        assert_eq!(flush(&mut session, false), (Severity::Critical, 2));
        exchange(
            &mut session,
            [(TAIL, subscribed()), (TAIL, change(a.clone()))],
            Stop::Link,
        );
        assert_eq!(flush(&mut session, submitted), (Severity::High, 1));
        assert_eq!(session.failed.contains_key(&a_key), !submitted);
        assert!(session.failed.contains_key(&b_key));
        let safe = session.checkpoint.clone();
        let mut unknown = b.clone();
        unknown.state = None;
        let replay = || [(TAIL, subscribed()), (TAIL, change(unknown.clone()))];
        exchange(&mut session, replay(), Stop::Link);
        assert_eq!(session.pending.len(), 1);
        assert_eq!(session.pending[0].mark.key, b_key);
        assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
        assert_eq!(session.checkpoint, safe);
        assert!(!session.failed.contains_key(&b_key));
        assert_eq!(session.failed.contains_key(&a_key), !submitted);
        exchange(&mut session, replay(), Stop::Link);
        assert!(session.pending.is_empty() && session.due.is_none());
        session.change(&ack(a)).unwrap();
        assert!(session.failed.is_empty());
    }
}

fn failed_batch() -> Session {
    let mut session = Session::default();
    let login = [(LIST, page_end()), (TAIL, subscribed())];
    let rows = (1..=BATCH_LIMIT as u64).map(|id| (TAIL, change(alert(id, Severity::High))));
    exchange(&mut session, login.into_iter().chain(rows), Stop::Link);
    assert_eq!(flush(&mut session, false), (Severity::High, BATCH_LIMIT));
    assert_eq!(session.failed.len(), BATCH_LIMIT);
    assert_eq!(session.checkpoint, Some(cursor("page-end")));
    session
}

#[test]
fn full_retry_history_holds_new_rows_until_a_failed_key_is_acknowledged() {
    let mut session = failed_batch();
    let new = alert(999, Severity::Critical);
    // Later repeats can move the original keys behind the new alert.
    // An interrupted tail, unlike a complete short list, proves no absence.
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(new.clone())),
            (TAIL, change(ack(alert(1, Severity::High)))),
        ],
        Stop::Gap,
    );
    assert_eq!(session.checkpoint, Some(cursor("page-end")));
    assert!(session.pending.is_empty());
    assert_eq!(session.failed.len(), BATCH_LIMIT - 1);
    let requests = exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(new))],
        Stop::Link,
    );
    assert_eq!(
        requests,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("page-end")),
        })]
    );
    assert_eq!(flush(&mut session, false), (Severity::Critical, 1));
    assert_eq!(session.failed.len(), BATCH_LIMIT);
    assert!(
        session
            .failed
            .contains_key(&alert(2, Severity::High).alert.key())
    );
}

#[test]
fn unconfirmed_boot_never_consumes_failed_keys_or_blocks_a_fresh_notice() {
    let mut session = Session::default();
    for id in 1..=BATCH_LIMIT as u64 {
        session.change(&alert(id, Severity::High)).unwrap();
    }
    session.schedule(Instant::now());
    assert_eq!(flush(&mut session, false), (Severity::High, BATCH_LIMIT));
    session.refresh();
    let new = alert(999, Severity::Critical);
    let replay = [
        (LIST, change(new)),
        (LIST, page_end()),
        (TAIL, subscribed()),
    ];
    for n in [1, 2] {
        exchange(&mut session, replay[..n].iter().cloned(), Stop::Link);
        assert!(session.boot.is_none() && session.checkpoint.is_none());
        assert!(session.due.is_none() && session.prior.is_empty());
        assert_eq!(session.failed.len(), BATCH_LIMIT);
    }
    exchange(&mut session, replay, Stop::Link);
    assert_eq!(session.prior.len(), BATCH_LIMIT);
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    let mut unknown = alert(2, Severity::High);
    unknown.state = None;
    exchange(
        &mut session,
        [
            (TAIL, subscribed()),
            (TAIL, change(ack(alert(1, Severity::High)))),
            (TAIL, change(unknown.clone())),
        ],
        Stop::Link,
    );
    assert_eq!(session.prior.len(), BATCH_LIMIT - 2);
    assert_eq!(session.pending[0].mark.key, unknown.alert.key());
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
    assert_eq!(session.checkpoint, Some(cursor("acked")));
}

#[test]
fn interrupted_saturated_tail_relists_without_waiting_for_a_missing_ack() {
    let mut session = failed_batch();
    let new = alert(999, Severity::Critical);
    exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(new.clone()))],
        Stop::Link,
    );
    assert!(session.deferred && session.pending.is_empty());
    assert_eq!(session.failed.len(), BATCH_LIMIT);
    // A fresh list with an unknown state is not proof that other keys
    // disappeared. Restore the known failure, deliver the new alert too.
    let mut unknown = alert(2, Severity::Low);
    unknown.state = None;
    let requests = exchange(
        &mut session,
        [
            (LIST, change(new)),
            (LIST, change(unknown)),
            (LIST, page_end_at("retry")),
            (TAIL, subscribed()),
        ],
        Stop::Link,
    );
    assert_eq!(probe_since(&requests[0]), None);
    assert_eq!(session.prior.len(), BATCH_LIMIT - 1);
    assert_eq!(flush(&mut session, true), (Severity::Critical, 2));
    assert!(session.checkpoint.is_none());
}

fn restart_after_failed_batch() -> (Session, Response) {
    let mut session = failed_batch();
    let Response::Subscribed(mut ack) = subscribed() else {
        unreachable!()
    };
    ack.boot_id = BootId::from_bytes([4; 16]);
    let restart = Response::Subscribed(ack);
    exchange(&mut session, [(TAIL, restart.clone())], Stop::Reset);
    session.refresh();
    assert_eq!(session.failed.len(), BATCH_LIMIT);
    (session, restart)
}

#[test]
fn offline_acks_at_capacity_release_slots_only_after_a_confirmed_fresh_replay() {
    let (mut session, restart) = restart_after_failed_batch();
    // All earlier alerts were acknowledged offline. The unacknowledged
    // listing contains just the new critical alert, never their ack rows.
    let new = alert(999, Severity::Critical);
    let rows = [
        (LIST, change(new.clone())),
        (LIST, page_end_at("fresh")),
        (TAIL, restart.clone()),
    ];
    for n in [1, 2] {
        exchange(&mut session, rows[..n].iter().cloned(), Stop::Link);
        assert_eq!(session.failed.len(), BATCH_LIMIT);
        assert!(session.checkpoint.is_none() && session.due.is_none());
    }
    exchange(&mut session, rows, Stop::Link);
    assert!(session.failed.is_empty());
    assert!(session.prior.is_empty());
    assert_eq!(session.pending.len(), 1);
    assert_eq!(session.pending[0].mark.key, new.alert.key());
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    assert_eq!(session.checkpoint, Some(cursor("fresh")));
    exchange(
        &mut session,
        [
            (TAIL, restart),
            (TAIL, change(alert(1000, Severity::Critical))),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
}

#[test]
fn restart_cannot_retire_a_failed_key_beyond_an_interrupted_first_page() {
    let (mut session, restart) = restart_after_failed_batch();
    let mut remaining = alert(256, Severity::High);
    remaining.state = None;
    let mut rows: Vec<_> = (501..=532)
        .map(|id| (LIST, change(activity(id, Severity::Low))))
        .collect();
    rows.push((LIST, page_end_at("change-532")));
    exchange(&mut session, rows.clone(), Stop::Link);
    assert_eq!(session.failed.len(), BATCH_LIMIT);
    assert!(session.checkpoint.is_none());
    rows.extend([
        (TAIL, restart),
        (TAIL, change(remaining.clone())),
        (TAIL, change(alert(999, Severity::Critical))),
    ]);
    let requests = exchange(&mut session, rows, Stop::Link);
    assert_eq!(
        requests,
        [
            Request::AlertsList(AlertsListParams {
                since: None,
                limit: PageSize::new(LOGIN_LIMIT),
                acknowledged: Some(false),
            }),
            Request::AlertsTail(AlertsTailParams {
                since: Some(cursor("change-532")),
            }),
        ]
    );
    assert_eq!(session.failed.len(), 1);
    assert!(session.failed.contains_key(&remaining.alert.key()));
    assert_eq!(flush(&mut session, true), (Severity::Critical, 2));
    assert!(session.failed.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("change-532")));
}

#[test]
fn full_prior_failures_do_not_reserve_slots_or_require_a_backlog_scan() {
    let (mut session, restart) = restart_after_failed_batch();
    let first = (501..=532).map(|id| (LIST, change(alert(id, Severity::High))));
    let tail = (533..=756).map(|id| (TAIL, change(alert(id, Severity::Critical))));
    let rows = first
        .chain([(LIST, page_end_at("change-532")), (TAIL, restart.clone())])
        .chain(tail);
    let requests = exchange(&mut session, rows, Stop::Link);
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1],
        Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-532")),
        })
    );
    assert_eq!(session.prior.len(), BATCH_LIMIT);
    assert!(session.failed.is_empty());
    assert_eq!(flush(&mut session, true), (Severity::Critical, BATCH_LIMIT));
    assert_eq!(session.checkpoint, Some(cursor("change-756")));

    // Across another disconnect, a confirmed ack retires only its key.
    // A different prior failure with an unknown state is still recoverable.
    let first = alert(1, Severity::High);
    let second = alert(2, Severity::High);
    let mut unknown = second.clone();
    unknown.state = None;
    exchange(
        &mut session,
        [
            (TAIL, restart),
            (TAIL, change(ack(first.clone()))),
            (TAIL, change(unknown)),
        ],
        Stop::Link,
    );
    assert!(!session.prior.contains_key(&first.alert.key()));
    assert_eq!(session.pending[0].mark.key, second.alert.key());
    assert_eq!(flush(&mut session, true), (Severity::High, 1));
    assert_eq!(session.checkpoint, Some(cursor("acked")));
    assert!(!session.prior.contains_key(&second.alert.key()));
    assert!(session.failed.is_empty());
}

#[test]
fn a_pinned_checkpoint_does_not_force_a_replay_for_every_successful_batch() {
    let mut session = Session::default();
    session.advance(cursor("safe"));
    let mut unknown = alert(0, Severity::Critical);
    unknown.state = None;
    session.change(&unknown).unwrap();
    session.advance(unknown.cursor);
    for id in 1..=BATCH_LIMIT as u64 {
        let item = alert(id, Severity::High);
        session.change(&item).unwrap();
        session.advance(item.cursor);
    }
    let next = alert(999, Severity::Critical);
    session.due = Some(Instant::now());
    assert_eq!(session.tail_change(&next, |_| false), Err(Stop::Full));
    assert_eq!(session.pending.len(), BATCH_LIMIT);
    session.due = Some(Instant::now());
    session
        .tail_change(&next, |notice| {
            assert_eq!(notice.count, BATCH_LIMIT);
            true
        })
        .unwrap();
    session.advance(next.cursor);
    assert_eq!(session.recent.len(), BATCH_LIMIT);
    session.schedule(Instant::now());
    assert_eq!(flush(&mut session, true), (Severity::Critical, 1));
    assert_eq!(session.checkpoint, Some(cursor("safe")));
}

#[test]
fn an_unknown_login_row_does_not_block_valid_rows_or_supply_a_resume_cursor() {
    let mut session = Session::default();
    let mut unknown = alert(1, Severity::Critical);
    unknown.state = None;
    for attempt in 0..2 {
        let requests = exchange(
            &mut session,
            [
                (LIST, change(unknown.clone())),
                (LIST, change(alert(2, Severity::High))),
                (LIST, page_end()),
                (TAIL, subscribed()),
                (TAIL, change(alert(3, Severity::High))),
            ],
            Stop::Link,
        );
        assert_eq!(probe_since(&requests[0]), None);
        if attempt == 0 {
            assert_eq!(flush(&mut session, true), (Severity::High, 2));
        }
        assert!(session.incomplete && session.due.is_none());
        assert!(session.checkpoint.is_none() && session.through.is_none());
    }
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
    let mut session = Session {
        boot: Some(BootId::from_bytes([3; 16])),
        ..Session::default()
    };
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
    assert_eq!(session.recent.len(), BATCH_LIMIT + 1);
    assert_eq!(session.checkpoint, Some(cursor("change-999")));
    let (program, args) = notification(Notice {
        severity: Severity::Critical,
        count: 1,
        chain: None,
        reference: alert(999, Severity::Critical).alert.key(),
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
            "1 alert. Highest severity: critical. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/999",
        ]
    );
}

#[test]
fn restart_with_a_valid_but_aliased_cursor_relists_and_only_notifies_unseen_keys() {
    let mut session = Session::default();
    exchange(
        &mut session,
        [(LIST, page_end()), (TAIL, subscribed())],
        Stop::Link,
    );
    for start in (1..=401).step_by(100) {
        let rows = (start..start + 100).map(|n| (TAIL, change(activity(n, Severity::Low))));
        exchange(
            &mut session,
            std::iter::once((TAIL, subscribed())).chain(rows),
            Stop::Link,
        );
        assert!(session.due.is_none());
    }
    assert_eq!(session.checkpoint, Some(cursor("change-500")));
    for start in [501, 757] {
        let page = || {
            std::iter::once((TAIL, subscribed()))
                .chain((start..start + 256).map(|n| (TAIL, change(alert(n, Severity::High)))))
        };
        exchange(&mut session, page(), Stop::Link);
        let before = session.checkpoint.clone();
        assert_eq!(flush(&mut session, false), (Severity::High, BATCH_LIMIT));
        assert_eq!(session.checkpoint, before);
        exchange(&mut session, page(), Stop::Link);
        assert_eq!(flush(&mut session, true), (Severity::High, BATCH_LIMIT));
    }
    assert_eq!(session.recent.len(), 512);
    let Response::Subscribed(mut new_boot) = subscribed() else {
        unreachable!()
    };
    new_boot.boot_id = BootId::from_bytes([4; 16]);
    let restart = Response::Subscribed(new_boot);
    let (tx, rx) = mpsc::sync_channel(1);
    session.changed = Some(tx);
    let requests = exchange(&mut session, [(TAIL, restart.clone())], Stop::Reset);
    assert_eq!(rx.try_recv(), Ok(()));
    assert_eq!(
        requests,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("change-1012")),
        })]
    );
    session.refresh();
    assert_eq!(session.checkpoint, None);
    let mut unseen = alert(u64::MAX, Severity::Critical);
    unseen.cursor = cursor("--icon=/private");
    let requests = exchange(
        &mut session,
        [
            (LIST, change(alert(501, Severity::High))),
            (LIST, change(alert(757, Severity::High))),
            (LIST, change(unseen)),
            (LIST, page_end()),
            (TAIL, restart),
        ],
        Stop::Link,
    );
    assert_eq!(probe_since(&requests[0]), None);
    assert_eq!(session.pending.len(), 1);
    let args = delivered_args(&mut session);
    assert_eq!(args.len(), 6);
    assert!(!args.join(" ").contains("private"));
    assert_eq!(
        args.last().unwrap(),
        "1 alert. Highest severity: critical. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/18446744073709551615"
    );
}

#[test]
fn duplicate_history_is_bounded_and_an_ack_releases_the_key() {
    let mut session = Session::default();
    let newest = u64::try_from(RECENT_LIMIT).unwrap() + 1;
    for id in 1..=newest {
        session.change(&alert(id, Severity::High)).unwrap();
        if session.pending.len() == BATCH_LIMIT || id == newest {
            session.schedule(Instant::now());
            flush(&mut session, true);
        }
    }
    assert_eq!(session.recent.len(), RECENT_LIMIT);
    assert_eq!(session.order.len(), RECENT_LIMIT);
    assert!(
        !session
            .recent
            .contains_key(&alert(1, Severity::High).alert.key())
    );
    let item = alert(2, Severity::High);
    session.change(&item).unwrap();
    assert!(session.pending.is_empty());
    session.change(&ack(item.clone())).unwrap();
    assert_eq!(session.order.len(), RECENT_LIMIT - 1);
    session.change(&item).unwrap();
    assert_eq!(session.pending.len(), 1);
}

#[test]
fn stalled_cursors_cannot_advance_or_dispatch_a_partial_page() {
    let mut session = Session::default();
    let mut stalled = alert(2, Severity::Critical);
    stalled.cursor = cursor("change-1");
    exchange(
        &mut session,
        [
            (LIST, change(alert(1, Severity::High))),
            (LIST, change(stalled.clone())),
        ],
        Stop::Protocol,
    );
    assert!(session.checkpoint.is_none() && session.due.is_none());
    let page = (1..=32).map(|n| (LIST, change(activity(n, Severity::Low))));
    exchange(
        &mut session,
        page.chain([(LIST, page_end_at("change-99"))]),
        Stop::Protocol,
    );
    assert!(session.checkpoint.is_none());
    exchange(
        &mut session,
        [
            (LIST, page_end_at("change-1")),
            (TAIL, subscribed()),
            (TAIL, change(stalled)),
        ],
        Stop::Protocol,
    );
    assert_eq!(session.checkpoint, Some(cursor("change-1")));
    assert!(session.due.is_none());
}

#[test]
fn cyclic_tail_cursor_cannot_move_the_checkpoint_backwards() {
    for prefix in [true, false] {
        let mut session = Session::default();
        let mut rows = if prefix {
            vec![(LIST, page_end_at("change-1")), (TAIL, subscribed())]
        } else {
            vec![
                (LIST, page_end()),
                (TAIL, subscribed()),
                (TAIL, change(activity(1, Severity::Low))),
            ]
        };
        rows.extend([
            (TAIL, change(activity(2, Severity::Info))),
            (TAIL, change(alert(1, Severity::Critical))),
        ]);
        exchange(&mut session, rows, Stop::Protocol);
        assert_eq!(session.checkpoint, Some(cursor("change-2")));
        assert!(session.pending.is_empty() && session.due.is_none());
    }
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
    // A checkpoint taken before the subscription has no confirmed boot.
    let resumed = exchange(&mut session, [(TAIL, subscribed())], Stop::Reset);
    assert_eq!(
        resumed,
        [Request::AlertsTail(AlertsTailParams {
            since: Some(cursor("page-end")),
        })]
    );
    session.refresh();
    exchange(
        &mut session,
        [(LIST, page_end()), (TAIL, subscribed())],
        Stop::Link,
    );
    assert_eq!(
        exchange(&mut session, [(TAIL, subscribed())], Stop::Link),
        resumed
    );
    assert!(session.pending.is_empty() && session.due.is_none());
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
    let mut status = fixture::healthy();
    status.uptime_ns = 1;
    let keep = status.pipeline.items().iter().filter(|c| {
        !COVERED
            .iter()
            .chain(counters)
            .any(|&(name, _)| c.name.as_str() == name)
    });
    let supplied = counters.iter().map(|&(name, value)| Counter {
        name: Ident::new(name).unwrap(),
        value,
    });
    status.pipeline = List::from_items(keep.cloned().chain(supplied));
    Response::Status(status)
}

pub const fn policy(mode: Mode) -> status::Policy {
    status::Policy {
        configured: mode,
        effective: match mode {
            Mode::Protect => Mode::Audit,
            other => other,
        },
        overrides: Some(0),
        armed: None,
        monitor_gaps: Some(0),
    }
}

fn config(mode: Mode) -> Response {
    Response::Config(PublicConfig {
        boot_id: BootId::from_bytes([3; 16]),
        generation: 0,
        configured_mode: mode,
        effective_mode: policy(mode).effective,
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
    let result = status::probe(client, progress, |_| {});
    (result, requests(peer))
}

#[test]
fn independent_delivery_warning_works_without_an_open_store_or_an_alert_stream() {
    let mut counters = COVERED;
    counters[0] = ("alerts.store_available", 0);
    let Response::Status(mut status) = status_with(&counters) else {
        unreachable!()
    };
    status.coverage.as_mut().unwrap().delivery = None;
    let (client, peer) = scripted_pair([
        (RequestId::new(1), Response::Status(status)),
        (RequestId::new(2), config(Mode::Off)),
        (RequestId::new(3), error(ErrorCode::Unavailable)),
    ]);
    let mut connection = Some(client);
    let (tx, rx) = mpsc::sync_channel(1);
    drop(tx);
    let mut states = Vec::new();
    let mut notices = Vec::new();
    status::watch(
        || Ok(connection.take().unwrap()),
        &rx,
        |state| states.push(state),
        |warning| {
            notices.push(notice_args(warning.urgent(), warning.body().into()));
            true
        },
    );
    assert_eq!(requests(peer).len(), 3);
    assert_eq!(
        states,
        [status::Indication::Limited(
            status::Limit::Store,
            policy(Mode::Off)
        )]
    );
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0, "/usr/bin/notify-send");
    assert_eq!(notices[0].1[0], "--urgency=critical");
    assert_eq!(
        notices[0].1.last().unwrap(),
        "Alert delivery failed. Alerts may be missing. Check Syte status."
    );
}

#[test]
fn optional_restart_and_actual_arming_are_independent_of_behavior_policy() {
    let mut counters = COVERED.to_vec();
    counters.extend([
        ("rules.overrides", 2),
        ("preexec.configured", 1),
        ("preexec.armed", 1),
    ]);
    let Response::Status(mut status) = status_with(&counters) else {
        unreachable!()
    };
    let mut coverage = status.coverage.take().unwrap();
    coverage.requested.scan_downloads = true;
    coverage.observe(&status, |_| true);
    status.coverage = Some(coverage);
    let (reading, _) = probe_with([
        (RequestId::new(1), Response::Status(status)),
        (RequestId::new(2), config(Mode::Protect)),
        (RequestId::new(3), page_end()),
    ]);
    let label = reading.unwrap().indication().label();
    assert!(label.starts_with("Watching"), "{label}");
    assert!(label.contains("Optional monitor gaps: 1"), "{label}");
    assert!(label.contains("Rule default protect; effective audit (report only)"));
    assert!(label.contains("Overrides: 2. Pre-exec armed"));
}

#[test]
fn probe_reads_mode_coverage_and_unacknowledged_alerts_only() {
    let (status_id, config_id, open_id) = (RequestId::new(1), RequestId::new(2), RequestId::new(3));
    let (reading, sent) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Audit)),
        (open_id, page_end()),
    ]);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Watching(policy(Mode::Audit))
    );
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
            policy: policy(Mode::Off),
            limit: None,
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
        status::Indication::Limited(status::Limit::Coverage, policy(Mode::Protect))
    );
    let (reading, _) = probe_with([
        (status_id, status_with(&COVERED)),
        (config_id, config(Mode::Audit)),
        (open_id, error(ErrorCode::Unavailable)),
    ]);
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Limited(status::Limit::Store, policy(Mode::Audit))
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
    assert_eq!(
        reading.unwrap().indication(),
        status::Indication::Watching(policy(Mode::Audit))
    );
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
    replies.push((first, page_end_at("change-32")));
    let mut interrupted = replies.clone();
    interrupted.push((next, error(ErrorCode::Busy)));
    assert_eq!(probe_with(interrupted).0, Err(Stop::Busy));
    let mut stalled = replies.clone();
    stalled.extend([
        (next, change(activity(33, Severity::Low))),
        (next, page_end_at("change-32")),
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
            policy: policy(Mode::Audit),
            limit: None,
        }
    );
    assert_eq!(
        sent[3],
        Request::AlertsList(AlertsListParams {
            since: Some(cursor("change-32")),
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
        (LIST, page_end_at("change-32")),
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
    let mut repeated = item.clone();
    repeated.cursor = cursor("changed-live");
    exchange(
        &mut session,
        [
            (LIST, change(activity(1, Severity::Low))),
            (LIST, change(item.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(repeated)),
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
            "1 alert. Highest severity: high. PID 4242: launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7",
        ]
    );
    let mut replay = item.clone();
    replay.cursor = cursor("changed-again");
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
        "2 alerts. Highest severity: critical. High alert: PID 4242: launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7"
    );
}

fn network_alert(rule: &str, severity: Severity) -> AlertItem {
    let mut item = chain_alert(rule);
    let EventPayload::AlertRaise(alert) = &mut item.alert.payload else {
        unreachable!()
    };
    alert.category = Category::Anomaly;
    alert.severity = severity;
    alert.title = TitleText::from("<b>private</b> 203.0.113.24:443 example.com");
    item
}

#[test]
fn network_catch_up_retries_one_fixed_reason_with_its_own_review_id() {
    let mut session = Session::default();
    let item = network_alert("network:exfiltration", Severity::High);
    let mut repeat = item.clone();
    repeat.cursor = cursor("repeat");
    exchange(
        &mut session,
        [
            (LIST, change(item.clone())),
            (LIST, page_end()),
            (TAIL, subscribed()),
            (TAIL, change(repeat.clone())),
            (TAIL, change(alert(9, Severity::Critical))),
        ],
        Stop::Link,
    );
    assert_eq!(flush(&mut session, false), (Severity::Critical, 2));
    assert!(session.checkpoint.is_none());
    assert_eq!(
        delivered_args(&mut session).last().unwrap(),
        "2 alerts. Highest severity: critical. High alert: PID 4242: unusual upload with supporting evidence. Review the destination and byte counts in Syte.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7"
    );
    exchange(
        &mut session,
        [(TAIL, subscribed()), (TAIL, change(repeat))],
        Stop::Link,
    );
    assert!(session.pending.is_empty());
    assert_eq!(session.checkpoint, Some(cursor("repeat")));
    session.change(&ack(item)).unwrap();
    assert!(session.pending.is_empty());
}

#[test]
fn network_notices_require_open_high_and_exact_corroborated_rules() {
    for (rule, reason) in [
        ("network:beacon", "Review the timing and peer"),
        ("network:dns-tunnel", "No visit confirmed"),
        ("network:fan-out", "Review the process and peers"),
        ("network:unexpected-service", "Review the process and port"),
        (
            "network:download-surge",
            "Review the source and byte counts",
        ),
        (
            "network:generated-domains",
            "Review the requester and timing",
        ),
    ] {
        let mut session = Session::default();
        let mut item = network_alert(rule, Severity::Critical);
        item.alert.proc = None;
        session.change(&item).unwrap();
        session.schedule(Instant::now());
        let args = delivered_args(&mut session);
        assert_eq!(args[0], "--urgency=critical");
        let body = args.last().unwrap();
        assert!(body.contains(reason) && body.contains("PID unavailable"));
        assert!(
            !body.contains("private")
                && !body.contains("203.0.113")
                && !body.contains("example.com")
        );
    }
    let mut session = Session::default();
    for rule in [
        "network:first-peer",
        "network:peer-limit",
        "network:periodic",
        "network:score",
        "network:beacon-extra",
    ] {
        session
            .change(&network_alert(rule, Severity::High))
            .unwrap();
        assert!(session.pending.is_empty(), "{rule}");
    }
    let mut cut = network_alert("network:beacon", Severity::High);
    if let EventPayload::AlertRaise(alert) = &mut cut.alert.payload {
        alert.rule_id = NameText::from_partial_bytes(b"network:beacon");
    }
    let mut low = network_alert("network:beacon", Severity::High);
    if let EventPayload::AlertRaise(alert) = &mut low.alert.payload {
        alert.confidence = Confidence::Low;
    }
    let mut unknown = network_alert("network:beacon", Severity::High);
    unknown.state = None;
    for item in [
        cut,
        low,
        chain_alert("network:beacon"),
        network_alert("network:beacon", Severity::Medium),
        ack(network_alert("network:beacon", Severity::High)),
        unknown,
    ] {
        session.change(&item).unwrap();
        assert!(session.pending.is_empty());
    }
    assert!(session.incomplete);
}

#[test]
fn fileless_notice_uses_only_the_pid_and_static_reason_once() {
    let mut session = Session::default();
    let item = chain_alert("LNX-C2-0003");
    session.change(&item).unwrap();
    session.schedule(Instant::now());
    assert_eq!(
        delivered_args(&mut session),
        [
            "--icon=syte",
            "--app-name=Syte",
            "--",
            "Syte",
            "1 alert. Highest severity: high. PID 4242: memory-backed or deleted program launch and TCP attempt observed. Success unknown. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7",
        ]
    );
    session.change(&item).unwrap();
    assert!(session.pending.is_empty());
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
        "2 alerts. Highest severity: critical. Critical alert: PID 4242: temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7"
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
        "1 alert. Highest severity: high. PID unavailable: temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7"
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
            "1 alert. Highest severity: high. Open Syte to review.\nsyte-ctl alerts show 01010101-0101-0101-0101-010101010101/7"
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
        replies.push((
            id,
            page_end_at(&format!("change-{}", offset + (page + 1) * 32)),
        ));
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
                status::Indication::Limited(status::Limit::Review, policy(Mode::Audit))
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
        status::Indication::Limited(status::Limit::Failed, policy(Mode::Audit))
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
fn subscription_alert_and_link_end_wake_status_separately() {
    let (tx, rx) = mpsc::sync_channel(1);
    let mut session = Session {
        changed: Some(tx),
        ..Session::default()
    };
    let shutdown = Some(Response::End(End {
        reason: EndReason::Shutdown,
        cursor: None,
    }));
    let complete = Some(page_end());
    for (login, end) in [(true, None), (false, shutdown), (false, complete)] {
        thread::scope(|scope| {
            let (client, mut peer) = UnixStream::pair().unwrap();
            let mut reply = |id, response| {
                let line = ResponseLine {
                    id: Some(id),
                    response,
                };
                peer.write_all(&line.encode().unwrap()).unwrap();
            };
            let reader = scope.spawn(|| session.follow(client, |_| unreachable!()));
            if login {
                reply(LIST, page_end());
            }
            // Drain each wake so the subscription cannot mask a missing alert wake.
            reply(TAIL, subscribed());
            assert_eq!(rx.recv_timeout(TIMEOUT), Ok(()));
            if login {
                reply(TAIL, change(alert(1, Severity::Low)));
                assert_eq!(rx.recv_timeout(TIMEOUT), Ok(()));
            }
            if let Some(end) = end {
                reply(TAIL, end);
            } else {
                peer.shutdown(Shutdown::Write).unwrap();
            }
            assert_eq!(rx.recv_timeout(TIMEOUT), Ok(()));
            assert_eq!(reader.join().unwrap(), Err(Stop::Link));
            assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        });
    }
}

#[test]
fn failed_connections_and_unconfirmed_subscriptions_do_not_wake_status() {
    let (tx, rx) = mpsc::sync_channel(1);
    let mut session = Session {
        changed: Some(tx),
        ..Session::default()
    };
    let (interrupted, _peer) = scripted_pair([(LIST, page_end())]);
    // Resuming the list cursor without a confirmed boot forces a fresh list.
    let (reset, _reset_peer) = scripted_pair([(TAIL, subscribed())]);
    let mut attempts = [
        Err(ErrorKind::ConnectionRefused.into()),
        Ok(interrupted),
        Ok(reset),
        Err(ErrorKind::ConnectionRefused.into()),
        Err(ErrorKind::PermissionDenied.into()),
    ]
    .into_iter();
    let exit = run(
        &mut session,
        || attempts.next().unwrap(),
        |_| unreachable!(),
        |_| {},
    );
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(attempts.next().is_none());
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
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
