//! The allowlist check in the alerter (ALLOWLISTS.md section 5): before
//! dedupe, by the triggering event's wall time, never for health or
//! critical alerts.
#![cfg(test)]

use std::sync::Arc;

use antimalware_common::{
    BootId, Event, EventId, EventPayload, FileEvent, HostId, MonoTime, PathText, ProcessKey,
    ProcessRef, ProcessSnapshot, Severity, Sha256, WallTime,
};
use antimalware_engine::alert::{
    AgentAlert, AlertOutcome, Alerter, Context, KnownBad, Matched, RuleMatch, Trigger,
};
use antimalware_engine::allowlist::{Allowlist, Entry, EntryError, EntryId};
use antimalware_engine::ioc::{IocSet, IocSetBuilder};
use antimalware_engine::rules::{Document, Rule, Source, parse_file};

fn rule(severity: &str) -> Rule {
    let text = format!(
        "format: 1\nid: LOCAL-WRITE\ntitle: Write\ndescription: D\n\
         false_positives: [none known]\nseverity: {severity}\nconfidence: high\n\
         event: file.write_close\n"
    );
    let parsed = parse_file(Source::Local, "w.rules.yaml", text.as_bytes());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("{other:?}"),
    }
}

/// A `file.write_close` of `path` at `mono`; its wall time is
/// `10_000 + mono`.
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

fn matched(alerter: &mut Alerter, rule: &Rule, event: &Event) -> AlertOutcome {
    alerter.rule_match(&RuleMatch {
        rule,
        severity_override: None,
        matched: Matched::Single(event),
        context: Context::default(),
    })
}

fn allow(id: u64, scope: &str, value: &[u8], expires: Option<u64>) -> Arc<Allowlist> {
    let entry = Entry::parse(
        EntryId::new(id),
        scope,
        value,
        None,
        expires.map(WallTime::from_unix_nanos),
    )
    .unwrap();
    Arc::new(Allowlist::new(vec![entry]).unwrap())
}

#[test]
fn a_suppressed_match_takes_no_dedupe_entry() {
    let rule = rule("medium");
    let mut alerter = Alerter::new();
    alerter.set_allowlist(allow(7, "path", b"/srv/app/", None));
    for (id, mono) in [(1, 100), (2, 200), (3, 300)] {
        assert_eq!(
            matched(&mut alerter, &rule, &write(id, mono, "/srv/app/log")),
            AlertOutcome::Suppressed(EntryId::new(7))
        );
    }
    assert!(alerter.is_empty());
    assert_eq!(alerter.counters().raised, 0);
    assert_eq!(alerter.counters().merged, 0);
    // A near miss is raised.
    assert!(matches!(
        matched(&mut alerter, &rule, &write(4, 400, "/srv/application/log")),
        AlertOutcome::Raise(_)
    ));
    assert_eq!(alerter.len(), 1);
}

#[test]
fn an_entry_added_while_an_alert_is_open_stops_its_repeats() {
    let rule = rule("medium");
    let mut alerter = Alerter::new();
    let AlertOutcome::Raise(raise) = matched(&mut alerter, &rule, &write(1, 100, "/srv/app/log"))
    else {
        panic!("not raised");
    };
    let key = antimalware_common::EventKey {
        boot_id: BootId::from_bytes([1; 16]),
        event_id: EventId::new(50),
    };
    assert_eq!(alerter.bind(raise.ticket.unwrap(), key), None);
    let AlertOutcome::Update(update) = matched(&mut alerter, &rule, &write(2, 200, "/srv/app/log"))
    else {
        panic!("not an update");
    };
    assert_eq!(update.count.get(), 2);

    alerter.set_allowlist(allow(3, "path", b"/srv/app/log", None));
    assert_eq!(
        matched(&mut alerter, &rule, &write(3, 300, "/srv/app/log")),
        AlertOutcome::Suppressed(EntryId::new(3))
    );

    // Removed again: repeats count on from where they stopped.
    alerter.set_allowlist(Arc::new(Allowlist::default()));
    let AlertOutcome::Update(update) = matched(&mut alerter, &rule, &write(4, 400, "/srv/app/log"))
    else {
        panic!("not an update");
    };
    assert_eq!(update.count.get(), 3);
    assert_eq!(update.last_seen, WallTime::from_unix_nanos(10_400));
}

#[test]
fn expiry_is_judged_by_the_event_wall_time() {
    let rule = rule("medium");
    let mut alerter = Alerter::new();
    // Expires at wall 10_500: the event at mono 499 is before it.
    alerter.set_allowlist(allow(1, "rule", b"LOCAL-WRITE", Some(10_500)));
    assert_eq!(
        matched(&mut alerter, &rule, &write(1, 499, "/a/b")),
        AlertOutcome::Suppressed(EntryId::new(1))
    );
    assert!(matches!(
        matched(&mut alerter, &rule, &write(2, 500, "/a/b")),
        AlertOutcome::Raise(_)
    ));
}

#[test]
fn critical_and_health_alerts_are_never_suppressed() {
    let mut alerter = Alerter::new();
    alerter.set_allowlist(allow(1, "rule", b"LOCAL-WRITE", None));
    let critical = rule("critical");
    assert!(matches!(
        matched(&mut alerter, &critical, &write(1, 100, "/a/b")),
        AlertOutcome::Raise(_)
    ));
    // An override that raises the severity to critical counts too.
    let medium = rule("medium");
    let outcome = alerter.rule_match(&RuleMatch {
        rule: &medium,
        severity_override: Some(Severity::Critical),
        matched: Matched::Single(&write(2, 100, "/c/d")),
        context: Context::default(),
    });
    assert!(matches!(outcome, AlertOutcome::Raise(_)), "{outcome:?}");

    // No entry can name a health alert, and none applies to one.
    assert_eq!(
        Entry::parse(EntryId::new(2), "rule", b"agent:queue-loss", None, None),
        Err(EntryError::AgentRule)
    );
    let outcome = alerter.agent(
        AgentAlert::QueueLoss,
        MonoTime::from_nanos(1),
        WallTime::from_unix_nanos(1),
    );
    assert!(matches!(outcome, AlertOutcome::Raise(_)), "{outcome:?}");
}

fn ioc_set(header: &str, digest: &str) -> IocSet {
    let text = format!(
        "#ioc-list 1\n#type: sha256\n#id: local-t\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{header}{digest}\n"
    );
    let mut builder = IocSetBuilder::new();
    builder.add_file(Source::Local, "t.ioc.txt", text.as_bytes());
    builder.finish().into_set()
}

#[test]
fn a_hash_entry_suppresses_a_known_bad_file() {
    let hex = "5a".repeat(32);
    let digest = Sha256::from_bytes([0x5a; 32]);
    let path = PathText::from("/tmp/tool");
    let outcome = |set: &IocSet, allowlist: Arc<Allowlist>| {
        let mut alerter = Alerter::new();
        alerter.set_allowlist(allowlist);
        alerter.known_bad(&KnownBad {
            hit: set.lookup_sha256(&digest).unwrap(),
            path: &path,
            file_id: None,
            trigger: Trigger::Scan {
                mono: MonoTime::from_nanos(1),
                wall: WallTime::from_unix_nanos(1),
            },
            context: Context::default(),
        })
    };
    let high = ioc_set("#severity: high\n", &hex);
    assert_eq!(
        outcome(&high, allow(4, "hash", hex.as_bytes(), None)),
        AlertOutcome::Suppressed(EntryId::new(4))
    );
    let other = "5b".repeat(32);
    assert!(matches!(
        outcome(&high, allow(4, "hash", other.as_bytes(), None)),
        AlertOutcome::Raise(_)
    ));
    let critical = ioc_set("#severity: critical\n", &hex);
    assert!(matches!(
        outcome(&critical, allow(4, "hash", hex.as_bytes(), None)),
        AlertOutcome::Raise(_)
    ));
}
