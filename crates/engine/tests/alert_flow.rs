//! The alert flow as the agent (P1.6.1) will drive it: build, stamp, bind,
//! store, update; with stamping out of order, a store that fails and a
//! full dedupe table.
#![cfg(test)]

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use antimalware_common::{
    BootId, Event, EventId, EventKey, EventPayload, EventStamper, FileEvent, HostId, MonoTime,
    PathText, ProcessKey, ProcessRef, ProcessSnapshot, WallTime,
};
use antimalware_engine::alert::{
    AlertOutcome, AlertUpdate, Alerter, Context, DEDUPE_ENTRIES_MAX, Matched, Raise, RuleMatch,
};
use antimalware_engine::rules::{Document, Rule, Source, parse_file};

fn rule() -> Rule {
    let text = "format: 1\nid: LOCAL-WRITE\ntitle: Write\ndescription: D\n\
                false_positives: [none known]\nseverity: medium\nconfidence: high\n\
                event: file.write_close\n";
    let parsed = parse_file(Source::Local, "w.rules.yaml", text.as_bytes());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("{other:?}"),
    }
}

/// A stamped `file.write_close` of `path` at `mono` (the input the
/// evaluator sees).
fn write(id: u64, mono: u64, path: &str) -> Event {
    Event {
        event_id: EventId::new(id),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(mono),
        ts_wall: WallTime::from_unix_nanos(10_000 + mono),
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(4242, 1),
            Arc::new(ProcessSnapshot::default()),
        )),
        payload: EventPayload::FileWriteClose(FileEvent {
            path: PathText::from(path),
            id: None,
            meta: None,
        }),
    }
}

fn outcome(alerter: &mut Alerter, rule: &Rule, event: &Event) -> AlertOutcome {
    alerter.rule_match(&RuleMatch {
        rule,
        severity_override: None,
        matched: Matched::Single(event),
        context: Context::default(),
    })
}

fn raise(outcome: AlertOutcome) -> Raise {
    match outcome {
        AlertOutcome::Raise(raise) => *raise,
        other => panic!("{other:?}"),
    }
}

/// A stand-in for the store: count and last seen per alert key.
#[derive(Default)]
struct Store(HashMap<EventKey, (u32, WallTime)>);

impl Store {
    fn insert(&mut self, alert: &Event) {
        let payload = alert.alert().unwrap();
        let last = payload.evidence.last_seen.unwrap();
        assert!(
            self.0
                .insert(alert.key(), (payload.count.get(), last))
                .is_none()
        );
    }

    /// Applies an update; `false` for an unknown alert. Stale updates are
    /// ignored, as the real store does.
    fn update(&mut self, update: AlertUpdate) -> bool {
        match self.0.get_mut(&update.alert) {
            Some(row) => {
                if update.count.get() > row.0 {
                    *row = (update.count.get(), update.last_seen);
                }
                true
            }
            None => false,
        }
    }
}

#[test]
fn stamping_out_of_order_never_misdirects_an_update() {
    let rule = rule();
    let mut alerter = Alerter::new();
    let mut stamper = EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
    let mut store = Store::default();

    let a = raise(outcome(&mut alerter, &rule, &write(1, 100, "/etc/a")));
    let b = raise(outcome(&mut alerter, &rule, &write(2, 110, "/etc/b")));
    // Repeats of both arrive before either alert is stamped.
    assert_eq!(
        outcome(&mut alerter, &rule, &write(3, 120, "/etc/a")),
        AlertOutcome::Merged
    );
    assert_eq!(
        outcome(&mut alerter, &rule, &write(4, 130, "/etc/b")),
        AlertOutcome::Merged
    );
    assert_eq!(
        outcome(&mut alerter, &rule, &write(5, 140, "/etc/b")),
        AlertOutcome::Merged
    );

    // B is stamped (and stored) before A.
    let b_event = stamper.stamp(b.event).unwrap();
    let a_event = stamper.stamp(a.event).unwrap();
    assert!(b_event.event_id < a_event.event_id);
    store.insert(&b_event);
    store.insert(&a_event);
    let b_update = alerter.bind(b.ticket.unwrap(), b_event.key()).unwrap();
    let a_update = alerter.bind(a.ticket.unwrap(), a_event.key()).unwrap();
    assert_eq!(b_update.alert, b_event.key());
    assert_eq!(a_update.alert, a_event.key());
    assert!(store.update(b_update));
    assert!(store.update(a_update));
    assert_eq!(
        store.0[&a_event.key()],
        (2, WallTime::from_unix_nanos(10_120))
    );
    assert_eq!(
        store.0[&b_event.key()],
        (3, WallTime::from_unix_nanos(10_140))
    );

    // Later repeats name the right alert.
    let AlertOutcome::Update(update) = outcome(&mut alerter, &rule, &write(6, 150, "/etc/a"))
    else {
        panic!()
    };
    assert_eq!(update.alert, a_event.key());
    assert_eq!(update.count, NonZeroU32::new(3).unwrap());
    assert!(store.update(update));
    // A replayed (stale) update changes nothing.
    assert!(store.update(a_update));
    assert_eq!(store.0[&a_event.key()].0, 3);
    assert_eq!(store.0.len(), 2, "no duplicate alerts");
}

#[test]
fn a_failed_store_raises_a_full_alert_on_the_next_match() {
    let rule = rule();
    let mut alerter = Alerter::new();
    let mut stamper = EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
    let mut store = Store::default();

    let first = raise(outcome(&mut alerter, &rule, &write(1, 100, "/etc/a")));
    let stamped = stamper.stamp(first.event).unwrap();
    assert_eq!(alerter.bind(first.ticket.unwrap(), stamped.key()), None);
    // Storing failed: nothing in the store. The next repeat's update finds
    // nothing; the caller forgets the alert.
    let AlertOutcome::Update(update) = outcome(&mut alerter, &rule, &write(2, 110, "/etc/a"))
    else {
        panic!()
    };
    assert!(!store.update(update));
    alerter.forget(update.alert);
    // The next match is a whole new alert with evidence, not an update.
    let again = raise(outcome(&mut alerter, &rule, &write(3, 120, "/etc/a")));
    let evidence = &again.event.payload;
    let EventPayload::AlertRaise(alert) = evidence else {
        panic!()
    };
    assert_eq!(alert.evidence.events.items().len(), 1);
    let stamped = stamper.stamp(again.event).unwrap();
    store.insert(&stamped);
    assert_eq!(alerter.bind(again.ticket.unwrap(), stamped.key()), None);
    assert_eq!(alerter.counters().raised, 2);
}

#[test]
fn an_alert_that_was_never_emitted_is_abandoned() {
    let rule = rule();
    let mut alerter = Alerter::new();
    let first = raise(outcome(&mut alerter, &rule, &write(1, 100, "/etc/a")));
    assert_eq!(
        outcome(&mut alerter, &rule, &write(2, 110, "/etc/a")),
        AlertOutcome::Merged
    );
    alerter.abandon(first.ticket.unwrap());
    assert!(alerter.is_empty());
    assert!(matches!(
        outcome(&mut alerter, &rule, &write(3, 120, "/etc/a")),
        AlertOutcome::Raise(_)
    ));
}

#[test]
fn a_full_table_never_loses_an_alert() {
    let rule = rule();
    let mut alerter = Alerter::new();
    let total = DEDUPE_ENTRIES_MAX + 3;
    let mut raised = 0;
    let mut without_ticket = 0;
    for i in 0..total {
        let id = u64::try_from(i).unwrap();
        let path = format!("/tmp/flood-{i}");
        let raise = raise(outcome(&mut alerter, &rule, &write(id, id, &path)));
        raised += 1;
        if raise.ticket.is_none() {
            without_ticket += 1;
        }
        assert!(matches!(raise.event.payload, EventPayload::AlertRaise(_)));
    }
    assert_eq!(raised, total);
    assert_eq!(without_ticket, 3);
    assert_eq!(alerter.len(), DEDUPE_ENTRIES_MAX);
    let counters = alerter.counters();
    assert_eq!(counters.raised, u64::try_from(total).unwrap());
    assert_eq!(counters.table_full, 3);
    assert_eq!(counters.evicted, 0);
    // A key the table holds still merges.
    assert_eq!(
        outcome(&mut alerter, &rule, &write(0, 5_000, "/tmp/flood-0")),
        AlertOutcome::Merged
    );
}
