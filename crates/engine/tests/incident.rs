//! Incident grouping (INCIDENTS.md): keys and precedence, lifecycle,
//! severity, limits, on alert events built directly.
#![cfg(test)]

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use antimalware_common::{
    Alert, BootId, Category, Confidence, Event, EventId, EventKey, EventPayload, Evidence, HostId,
    List, MonoTime, NameText, ProcessEvidence, ProcessKey, ProcessRef, ProcessSnapshot, Severity,
    TitleText, WallTime,
};
use antimalware_engine::alert::AlertUpdate;
use antimalware_engine::incident::{
    CloseReason, Closed, INCIDENT_ALERTS_MAX, INCIDENT_IDLE, INCIDENT_SPAN_MAX, INCIDENTS_OPEN_MAX,
    Incident, IncidentChange, IncidentCounters, IncidentId, Incidents,
};

const BOOT: BootId = BootId::from_bytes([4; 16]);
const IDLE: u64 = 1_800_000_000_000;
const SPAN: u64 = 86_400_000_000_000;

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn id(alert: u64) -> IncidentId {
    IncidentId::new(key(alert))
}

fn wall(mono: u64) -> WallTime {
    WallTime::from_unix_nanos(1_000_000 + mono)
}

/// A process in a chain, without a snapshot.
fn p(pid: u32, start: u64) -> ProcessEvidence {
    ProcessEvidence {
        key: ProcessKey::new(pid, start),
        snapshot: None,
        argv: None,
        provenance: None,
    }
}

/// A process in kernel session `sid`, with a tty when `tty`.
fn s(pid: u32, start: u64, sid: u32, tty: bool) -> ProcessEvidence {
    ProcessEvidence {
        snapshot: Some(Arc::new(ProcessSnapshot {
            session_id: Some(sid),
            tty: tty.then(|| NameText::from("pts/0")),
            ..ProcessSnapshot::default()
        })),
        ..p(pid, start)
    }
}

/// An `alert.raise` event with key `id` at `mono` (wall `1_000_000 +
/// mono`), its process the last of `chain`.
fn alert(id: u64, mono: u64, rule: &str, severity: Severity, chain: Vec<ProcessEvidence>) -> Event {
    let proc = chain.last().map(|last| ProcessRef::new(last.key));
    Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HostId::from_bytes([5; 16]),
        ts_mono_ns: MonoTime::from_nanos(mono),
        ts_wall: wall(mono),
        proc,
        payload: EventPayload::AlertRaise(Alert {
            rule_id: NameText::from(rule),
            title: TitleText::from("t"),
            category: Category::Behavior,
            severity,
            confidence: Confidence::High,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence {
                processes: List::from_items(chain),
                first_seen: Some(wall(mono)),
                last_seen: Some(wall(mono)),
                ..Evidence::default()
            },
        }),
    }
}

/// A medium alert of rule `R`.
fn medium(id: u64, mono: u64, chain: Vec<ProcessEvidence>) -> Event {
    alert(id, mono, "R", Severity::Medium, chain)
}

/// The incident the alert's change put it in (the last change).
fn placed(changes: &[IncidentChange]) -> Incident {
    changes.last().unwrap().incident
}

fn update(alert: u64, count: u32, mono: u64) -> AlertUpdate {
    AlertUpdate {
        alert: key(alert),
        count: NonZeroU32::new(count).unwrap(),
        last_seen: wall(mono),
        last_mono: MonoTime::from_nanos(mono),
    }
}

#[test]
fn an_alert_opens_an_incident_named_after_it() {
    let mut t = Incidents::new();
    assert!(t.is_empty());
    let changes = t.raised(&medium(1, 100, vec![p(1, 1), p(10, 10)]));
    let expected = Incident {
        id: id(1),
        severity: Severity::Medium,
        first_seen: wall(100),
        last_seen: wall(100),
        root: Some(ProcessKey::new(10, 10)),
        session: None,
        alerts: 1,
        closed: None,
    };
    assert_eq!(
        changes,
        [IncidentChange {
            incident: expected,
            alert: Some(key(1)),
        }]
    );
    assert_eq!(id(1).get(), key(1));
    assert_eq!(t.get(id(1)), Some(&expected));
    assert_eq!(t.get(id(2)), None);
    assert_eq!(t.len(), 1);
    assert!(!t.is_empty());
}

#[test]
fn unrelated_trees_stay_apart() {
    let mut t = Incidents::new();
    // Siblings under one parent that never alerted.
    t.raised(&medium(1, 100, vec![p(1, 1), p(10, 10)]));
    let other = placed(&t.raised(&medium(2, 200, vec![p(1, 1), p(20, 20)])));
    assert_eq!(other.id, id(2));
    assert_eq!(other.alerts, 1);
    assert_eq!(t.len(), 2);
    assert_eq!(
        t.counters(),
        IncidentCounters {
            opened: 2,
            ..IncidentCounters::default()
        }
    );
}

#[test]
fn a_childs_alert_joins_its_ancestors_incident() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 100, vec![p(1, 1), p(10, 10)]));
    let changes = t.raised(&medium(
        2,
        200,
        vec![p(1, 1), p(10, 10), p(11, 11), p(12, 12)],
    ));
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].alert, Some(key(2)));
    let joined = changes[0].incident;
    assert_eq!(joined.id, id(1));
    assert_eq!(joined.alerts, 2);
    assert_eq!(
        (joined.first_seen, joined.last_seen),
        (wall(100), wall(200))
    );
    assert_eq!(joined.root, Some(ProcessKey::new(10, 10)));
    // The same process alerting again joins too, and so does a child of
    // the joined process.
    assert_eq!(
        placed(&t.raised(&medium(3, 300, vec![p(10, 10)]))).id,
        id(1)
    );
    assert_eq!(
        placed(&t.raised(&medium(4, 400, vec![p(12, 12), p(13, 13)]))).id,
        id(1)
    );
    assert_eq!(t.counters().joined, 3);
    // A parent alerting after its child is not in the child's tree.
    assert_eq!(placed(&t.raised(&medium(5, 500, vec![p(1, 1)]))).id, id(5));
}

#[test]
fn a_reused_pid_never_joins_the_old_process() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 100, vec![p(1, 1), p(10, 100)]));
    let reused = placed(&t.raised(&medium(2, 200, vec![p(1, 1), p(10, 200), p(11, 300)])));
    assert_eq!(reused.id, id(2));
}

#[test]
fn the_nearest_alerted_ancestor_decides() {
    let mut t = Incidents::new();
    // Q alerts first, then its parent P: two incidents.
    t.raised(&medium(1, 100, vec![p(1, 1), p(2, 2), p(3, 3)]));
    t.raised(&medium(2, 200, vec![p(1, 1), p(2, 2)]));
    // A child of Q is in both trees: Q is nearer.
    let child = placed(&t.raised(&medium(3, 300, vec![p(1, 1), p(2, 2), p(3, 3), p(4, 4)])));
    assert_eq!(child.id, id(1));
    // A child of P only is P's.
    let other = placed(&t.raised(&medium(4, 400, vec![p(1, 1), p(2, 2), p(5, 5)])));
    assert_eq!(other.id, id(2));
}

#[test]
fn alerts_of_one_login_session_group() {
    let mut t = Incidents::new();
    let leader = || s(500, 5, 500, true);
    let first = placed(&t.raised(&medium(1, 100, vec![leader(), s(600, 6, 500, false)])));
    assert_eq!(first.session, Some(ProcessKey::new(500, 5)));
    // A sibling subtree of the same login.
    let sibling = placed(&t.raised(&medium(
        2,
        200,
        vec![leader(), s(700, 7, 500, false), s(701, 7, 500, false)],
    )));
    assert_eq!(sibling.id, id(1));
    assert_eq!(sibling.alerts, 2);
    // The leader itself.
    assert_eq!(placed(&t.raised(&medium(3, 300, vec![leader()]))).id, id(1));
    // A new login that reuses the leader's pid is another session.
    let later = placed(&t.raised(&medium(
        4,
        400,
        vec![s(500, 9, 500, true), s(800, 8, 500, false)],
    )));
    assert_eq!(later.id, id(4));
    assert_eq!(later.session, Some(ProcessKey::new(500, 9)));
}

#[test]
fn a_login_address_marks_a_login_session_too() {
    let mut t = Incidents::new();
    let leader = || {
        let mut leader = s(500, 5, 500, false);
        leader.snapshot = Some(Arc::new(ProcessSnapshot {
            session_id: Some(500),
            login_ip: Some(IpAddr::from([192, 0, 2, 1])),
            ..ProcessSnapshot::default()
        }));
        leader
    };
    t.raised(&medium(1, 100, vec![leader(), s(600, 6, 500, false)]));
    let sibling = placed(&t.raised(&medium(2, 200, vec![leader(), s(700, 7, 500, false)])));
    assert_eq!(sibling.id, id(1));
    assert_eq!(sibling.session, Some(ProcessKey::new(500, 5)));
}

#[test]
fn sessions_without_a_login_or_a_proven_leader_do_not_group() {
    type Chain = fn(u32) -> Vec<ProcessEvidence>;
    let cases: [(&str, Chain); 5] = [
        // A service session: no tty, no login address.
        ("no login", |pid| {
            vec![s(500, 5, 500, false), s(pid, 1, 500, false)]
        }),
        // The leader's own snapshot names another session.
        ("leader moved", |pid| {
            vec![s(500, 5, 400, true), s(pid, 1, 500, false)]
        }),
        // The leader is not in the chain.
        ("no leader", |pid| {
            vec![s(400, 4, 400, true), s(pid, 1, 500, false)]
        }),
        // The alert's process has no session id.
        ("no session id", |pid| vec![s(500, 5, 500, true), p(pid, 1)]),
        // The leader has no snapshot.
        ("no snapshot", |pid| vec![p(500, 5), s(pid, 1, 500, false)]),
    ];
    for (name, chain) in cases {
        let mut t = Incidents::new();
        let first = placed(&t.raised(&medium(1, 100, chain(600))));
        assert_eq!(first.session, None, "{name}");
        assert_eq!(
            placed(&t.raised(&medium(2, 200, chain(700)))).id,
            id(2),
            "{name}"
        );
    }
}

#[test]
fn the_event_process_completes_the_chain() {
    let mut t = Incidents::new();
    // No chain in the evidence: the event's process is the chain, and its
    // snapshot names its session.
    let mut lone = medium(1, 100, vec![]);
    lone.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(500, 5),
        Arc::new(ProcessSnapshot {
            session_id: Some(500),
            tty: Some(NameText::from("tty1")),
            ..ProcessSnapshot::default()
        }),
    ));
    let first = placed(&t.raised(&lone));
    assert_eq!(first.root, Some(ProcessKey::new(500, 5)));
    assert_eq!(first.session, Some(ProcessKey::new(500, 5)));
    // A chain that does not end with the event's process gets it
    // appended, so the process's children join.
    let mut foreign = medium(2, 200, vec![p(1, 1), p(2, 2)]);
    foreign.proc = Some(ProcessRef::new(ProcessKey::new(30, 3)));
    let second = placed(&t.raised(&foreign));
    assert_eq!(
        (second.id, second.root),
        (id(2), Some(ProcessKey::new(30, 3)))
    );
    assert_eq!(
        placed(&t.raised(&medium(3, 300, vec![p(30, 3), p(31, 3)]))).id,
        id(2)
    );
    // The last chain entry without a snapshot takes the event's.
    let mut bare = medium(4, 400, vec![s(500, 5, 500, true), p(600, 6)]);
    bare.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(600, 6),
        Arc::new(ProcessSnapshot {
            session_id: Some(500),
            ..ProcessSnapshot::default()
        }),
    ));
    assert_eq!(placed(&t.raised(&bare)).id, id(1));
}

#[test]
fn an_alert_without_a_process_stands_alone() {
    let mut t = Incidents::new();
    let first = placed(&t.raised(&medium(1, 100, vec![])));
    assert_eq!((first.root, first.session), (None, None));
    let second = placed(&t.raised(&medium(2, 200, vec![])));
    assert_eq!(second.id, id(2));
    assert_eq!(t.len(), 2);
}

#[test]
fn the_tree_takes_precedence_over_the_session() {
    let mut t = Incidents::new();
    // S is in L2's login session, under P; nothing in the tree alerted yet.
    let l1 = || s(100, 1, 100, false);
    let p2 = || s(200, 2, 100, false);
    let l2 = || s(300, 3, 300, true);
    t.raised(&medium(
        1,
        100,
        vec![l1(), p2(), l2(), s(400, 4, 300, false)],
    ));
    // P alerts: no login session, so a tree of its own.
    assert_eq!(
        placed(&t.raised(&medium(2, 200, vec![l1(), p2()]))).id,
        id(2)
    );
    // Q is under P (tree: incident 2) and in L2's session (incident 1).
    let q = placed(&t.raised(&medium(
        3,
        300,
        vec![l1(), p2(), l2(), s(500, 5, 300, false)],
    )));
    assert_eq!(q.id, id(2));
}

#[test]
fn a_key_held_by_another_incident_stays_with_it() {
    let mut t = Incidents::new();
    let leader = || s(500, 5, 500, true);
    // Incident 1 holds process 10; incident 2 holds the session.
    t.raised(&medium(1, 100, vec![p(1, 1), p(10, 10)]));
    t.raised(&medium(2, 200, vec![leader(), s(600, 6, 500, false)]));
    // Process 11 under 10 joins 1 by tree; it is in the session too.
    let joined = placed(&t.raised(&medium(
        3,
        300,
        vec![p(10, 10), leader(), s(11, 11, 500, false)],
    )));
    assert_eq!(joined.id, id(1));
    // The session still leads to incident 2.
    assert_eq!(
        placed(&t.raised(&medium(4, 400, vec![leader(), s(700, 7, 500, false)]))).id,
        id(2)
    );
    // Closing incident 1 releases only its own keys.
    let mut changes = t.expire(MonoTime::from_nanos(300 + IDLE), wall(300 + IDLE));
    assert_eq!(changes.len(), 1);
    let closed = changes.remove(0).incident;
    assert_eq!(closed.id, id(1));
    assert_eq!(
        placed(&t.raised(&medium(
            5,
            301 + IDLE,
            vec![leader(), s(800, 8, 500, false)]
        )))
        .id,
        id(2)
    );
}

#[test]
fn severity_follows_the_highest_alert() {
    let mut t = Incidents::new();
    let chain = || vec![p(10, 10)];
    let first = placed(&t.raised(&alert(1, 1, "A", Severity::Low, chain())));
    assert_eq!(first.severity, Severity::Low);
    let high = placed(&t.raised(&alert(2, 2, "B", Severity::High, chain())));
    assert_eq!(high.severity, Severity::High);
    // A lower alert never lowers it.
    let after = placed(&t.raised(&alert(3, 3, "A", Severity::Info, chain())));
    assert_eq!(after.severity, Severity::High);
}

fn severity_after(alerts: &[(&str, Severity)]) -> Severity {
    let mut t = Incidents::new();
    let mut severity = None;
    for (n, (rule, level)) in (1..).zip(alerts) {
        severity = Some(placed(&t.raised(&alert(n, n, rule, *level, vec![p(10, 10)]))).severity);
    }
    severity.unwrap()
}

#[test]
fn three_distinct_rules_escalate_one_level_up_to_high() {
    use Severity::{Critical, High, Info, Low, Medium};
    for (alerts, expected) in [
        (&[("A", Low), ("B", Low)][..], Low),
        (&[("A", Low), ("B", Low), ("C", Low)][..], Medium),
        (&[("A", Low), ("B", Low), ("C", Medium)][..], High),
        (&[("A", Medium), ("B", Low), ("C", Low)][..], High),
        (&[("A", High), ("B", Low), ("C", Low)][..], High),
        (&[("A", Critical), ("B", Low), ("C", Low)][..], Critical),
        // The same rule counts once.
        (&[("A", Low), ("A", Low), ("B", Low)][..], Low),
        // Info alerts do not count.
        (&[("A", Info), ("B", Info), ("C", Info)][..], Info),
        (&[("A", Info), ("B", Low), ("C", Low)][..], Low),
        // Rules past the third change nothing more.
        (
            &[("A", Low), ("B", Low), ("C", Low), ("D", Low)][..],
            Medium,
        ),
    ] {
        assert_eq!(severity_after(alerts), expected, "{alerts:?}");
    }
}

#[test]
fn an_incident_closes_when_idle() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 0, vec![p(10, 10)]));
    t.raised(&medium(2, IDLE - 1, vec![p(10, 10), p(11, 11)]));
    // One nanosecond before the end it is still open.
    assert!(
        t.expire(MonoTime::from_nanos(2 * IDLE - 2), wall(0))
            .is_empty()
    );
    let changes = t.raised(&medium(3, 2 * IDLE - 1, vec![p(10, 10), p(12, 12)]));
    assert_eq!(changes.len(), 2);
    let closed = changes[0].incident;
    assert_eq!(changes[0].alert, None);
    assert_eq!(closed.id, id(1));
    assert_eq!(closed.alerts, 2);
    assert_eq!(
        closed.closed,
        Some(Closed {
            at: wall(2 * IDLE - 1),
            reason: CloseReason::Idle,
        })
    );
    // The late alert opens a new incident.
    assert_eq!(placed(&changes).id, id(3));
    assert_eq!(placed(&changes).closed, None);
    assert_eq!(t.len(), 1);
    assert_eq!(t.counters().closed, 1);
}

#[test]
fn an_incident_closes_after_its_span() {
    let mut t = Incidents::new();
    let step = IDLE / 2;
    t.raised(&medium(1, 0, vec![p(10, 10)]));
    // Repeats keep it active up to a quarter hour before the span ends.
    for (n, mono) in (2..).zip((1..96).map(|i| i * step)) {
        assert_eq!(t.repeated(&update(1, n, mono)).len(), 1, "open at {mono}");
    }
    assert!(t.expire(MonoTime::from_nanos(SPAN - 1), wall(0)).is_empty());
    assert_eq!(t.len(), 1);
    let changes = t.expire(MonoTime::from_nanos(SPAN), wall(SPAN));
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].incident.closed,
        Some(Closed {
            at: wall(SPAN),
            reason: CloseReason::Span,
        })
    );
    assert!(t.is_empty());
}

#[test]
fn a_full_incident_closes_and_the_next_alert_opens_a_new_one() {
    let mut t = Incidents::new();
    let limit = u64::try_from(INCIDENT_ALERTS_MAX).unwrap();
    for n in 1..=limit {
        assert_eq!(placed(&t.raised(&medium(n, n, vec![p(10, 10)]))).id, id(1));
    }
    assert_eq!(t.get(id(1)).unwrap().alerts, INCIDENT_ALERTS_MAX);
    let changes = t.raised(&medium(limit + 1, limit + 1, vec![p(10, 10), p(11, 11)]));
    assert_eq!(changes.len(), 2);
    assert_eq!(
        changes[0].incident.closed,
        Some(Closed {
            at: wall(limit + 1),
            reason: CloseReason::Full,
        })
    );
    assert_eq!(changes[0].incident.alerts, INCIDENT_ALERTS_MAX);
    let next = changes[1];
    assert_eq!(
        (next.incident.id, next.alert),
        (id(limit + 1), Some(key(limit + 1)))
    );
    assert_eq!(next.incident.root, Some(ProcessKey::new(11, 11)));
    // The full incident's process now leads nowhere: its next alert opens
    // another incident.
    assert_eq!(
        placed(&t.raised(&medium(limit + 2, limit + 2, vec![p(10, 10)]))).id,
        id(limit + 2)
    );
}

#[test]
fn a_full_table_opens_incidents_closed_at_once() {
    let mut t = Incidents::new();
    let limit = u32::try_from(INCIDENTS_OPEN_MAX).unwrap();
    for pid in 1..=limit {
        let n = u64::from(pid);
        t.raised(&medium(n, n, vec![p(pid, 1)]));
    }
    assert_eq!(t.len(), INCIDENTS_OPEN_MAX);
    let over = u64::from(limit) + 1;
    let changes = t.raised(&medium(over, over, vec![p(9_999, 1)]));
    assert_eq!(changes.len(), 1);
    let alone = changes[0];
    assert_eq!(alone.alert, Some(key(over)));
    assert_eq!(alone.incident.alerts, 1);
    assert_eq!(
        alone.incident.closed,
        Some(Closed {
            at: wall(over),
            reason: CloseReason::Overflow,
        })
    );
    assert_eq!(t.len(), INCIDENTS_OPEN_MAX);
    assert_eq!(t.get(id(over)), None);
    // Tracked incidents still grow.
    assert_eq!(
        placed(&t.raised(&medium(over + 1, over + 1, vec![p(1, 1), p(2, 2)]))).id,
        id(1)
    );
    assert_eq!(
        t.counters(),
        IncidentCounters {
            opened: over,
            joined: 1,
            closed: 0,
            overflow: 1,
        }
    );
    // Once they go idle, new alerts are tracked again.
    let changes = t.raised(&medium(over + 2, IDLE + over + 2, vec![p(9_999, 1)]));
    assert_eq!(changes.len(), INCIDENTS_OPEN_MAX + 1);
    assert_eq!(placed(&changes).closed, None);
    assert_eq!(t.len(), 1);
}

#[test]
fn health_alerts_join_no_incident() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 100, vec![p(10, 10)]));
    let health = alert(
        2,
        200,
        "agent:queue-loss",
        Severity::Medium,
        vec![p(10, 10)],
    );
    assert!(t.raised(&health).is_empty());
    assert_eq!(t.get(id(1)).unwrap().alerts, 1);
    assert!(t.repeated(&update(2, 2, 300)).is_empty());
    // Even long after, a health alert closes nothing: it is not seen.
    assert!(
        t.raised(&alert(3, 10 * IDLE, "agent:x", Severity::Medium, vec![]))
            .is_empty()
    );
    assert_eq!(t.len(), 1);
}

#[test]
fn an_event_that_is_not_an_alert_or_is_grouped_already_changes_nothing() {
    let mut t = Incidents::new();
    let first = medium(1, 100, vec![p(10, 10)]);
    t.raised(&first);
    assert!(t.raised(&first).is_empty());
    assert_eq!(t.get(id(1)).unwrap().alerts, 1);
    let mut fork = first.clone();
    fork.payload = EventPayload::ProcessFork(antimalware_common::Fork {
        child: ProcessKey::new(11, 11),
    });
    fork.event_id = EventId::new(2);
    assert!(t.raised(&fork).is_empty());
    assert_eq!(t.counters().opened, 1);
}

#[test]
fn repeats_extend_an_incident() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 0, vec![p(10, 10)]));
    t.raised(&medium(2, 10, vec![p(10, 10), p(11, 11)]));
    let changes = t.repeated(&update(1, 2, IDLE - 1));
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].alert, None);
    assert_eq!(changes[0].incident.last_seen, wall(IDLE - 1));
    assert_eq!(changes[0].incident.alerts, 2);
    // Activity moved: still open where it would have gone idle.
    assert!(
        t.expire(MonoTime::from_nanos(IDLE + 10), wall(0))
            .is_empty()
    );
    // An older repeat moves nothing back.
    let changes = t.repeated(&update(2, 2, 5));
    assert_eq!(changes[0].incident.last_seen, wall(IDLE - 1));
    // Unknown alert: no change.
    assert!(t.repeated(&update(9, 2, IDLE)).is_empty());
    // A repeat after the idle time closes the incident and changes no
    // other.
    let changes = t.repeated(&update(1, 3, 2 * IDLE - 1));
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].incident.closed.map(|c| c.reason),
        Some(CloseReason::Idle)
    );
    assert!(t.is_empty());
}

#[test]
fn an_earlier_alert_moves_first_seen_back() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 500, vec![p(10, 10)]));
    // Out of order: an alert whose evidence starts before the first.
    let mut early = medium(2, 600, vec![p(10, 10)]);
    if let EventPayload::AlertRaise(a) = &mut early.payload {
        a.evidence.first_seen = Some(wall(100));
        a.evidence.last_seen = None;
    }
    let joined = placed(&t.raised(&early));
    assert_eq!(
        (joined.first_seen, joined.last_seen),
        (wall(100), wall(600))
    );
}

#[test]
fn the_clock_never_goes_back() {
    let mut t = Incidents::new();
    t.raised(&medium(1, 0, vec![p(10, 10)]));
    // A late alert from the future moves the clock; an older one after it
    // does not bring the incident back.
    let changes = t.raised(&medium(2, IDLE, vec![p(20, 20)]));
    assert_eq!(
        changes[0].incident.closed.map(|c| c.reason),
        Some(CloseReason::Idle)
    );
    let back = placed(&t.raised(&medium(3, 5, vec![p(10, 10)])));
    assert_eq!(back.id, id(3));
    assert!(t.expire(MonoTime::from_nanos(0), wall(0)).is_empty());
}

#[test]
fn close_reasons_have_their_store_names() {
    assert_eq!(CloseReason::Idle.as_str(), "idle");
    assert_eq!(CloseReason::Span.as_str(), "span");
    assert_eq!(CloseReason::Full.as_str(), "full");
    assert_eq!(CloseReason::Overflow.as_str(), "overflow");
    assert_eq!(INCIDENT_IDLE.as_nanos(), u128::from(IDLE));
    assert_eq!(INCIDENT_SPAN_MAX.as_nanos(), u128::from(SPAN));
}
