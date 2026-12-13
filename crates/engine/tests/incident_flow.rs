//! The incident flow as the agent (P1.6.1) will drive it (INCIDENTS.md
//! section 6): alerter outcomes, stamping, the allowlist and the incident
//! tracker together.
#![cfg(test)]

use std::sync::Arc;

use antimalware_common::{
    BootId, Event, EventId, EventPayload, EventStamper, FileEvent, HostId, MonoTime, PathText,
    ProcessEvidence, ProcessKey, ProcessRef, ProcessSnapshot, Severity, Sha256, WallTime,
};
use antimalware_engine::alert::{
    AgentAlert, AlertOutcome, Alerter, Context, KnownBad, Matched, RuleMatch, Trigger,
};
use antimalware_engine::allowlist::{Allowlist, Entry, EntryId};
use antimalware_engine::incident::{CloseReason, IncidentChange, IncidentId, Incidents};
use antimalware_engine::ioc::IocSetBuilder;
use antimalware_engine::rules::{Document, Rule, Source, parse_file};

const IDLE: u64 = 1_800_000_000_000;

fn rule(id: &str, severity: &str) -> Rule {
    let text = format!(
        "format: 1\nid: {id}\ntitle: Write\ndescription: D\n\
         false_positives: [none known]\nseverity: {severity}\nconfidence: high\n\
         event: file.write_close\n"
    );
    let parsed = parse_file(Source::Local, "w.rules.yaml", text.as_bytes());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("{other:?}"),
    }
}

fn process(pid: u32) -> ProcessEvidence {
    ProcessEvidence {
        key: ProcessKey::new(pid, u64::from(pid)),
        snapshot: Some(Arc::new(ProcessSnapshot {
            exe: Some(PathText::from(format!("/usr/bin/p{pid}").as_str())),
            ..ProcessSnapshot::default()
        })),
        argv: None,
        provenance: None,
    }
}

/// A `file.write_close` of `path` at `mono` by the last process of
/// `lineage`.
fn write(mono: u64, path: &str, lineage: &[ProcessEvidence]) -> Event {
    let last = lineage.last().unwrap();
    Event {
        event_id: EventId::new(mono),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(mono),
        ts_wall: WallTime::from_unix_nanos(10_000 + mono),
        proc: Some(ProcessRef::with_snapshot(
            last.key,
            Arc::clone(last.snapshot.as_ref().unwrap()),
        )),
        payload: EventPayload::FileWriteClose(FileEvent {
            path: PathText::from(path),
            id: None,
            meta: None,
        }),
    }
}

/// The agent's side: the alerter, the stamper and the incident tracker,
/// with every change it would store.
struct Agent {
    alerter: Alerter,
    stamper: EventStamper,
    incidents: Incidents,
    stored: Vec<IncidentChange>,
}

impl Agent {
    fn new() -> Self {
        Self {
            alerter: Alerter::new(),
            stamper: EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
            incidents: Incidents::new(),
            stored: Vec::new(),
        }
    }

    /// Drives one outcome; returns the key of a raised alert.
    fn drive(&mut self, outcome: AlertOutcome) -> Option<antimalware_common::EventKey> {
        match outcome {
            AlertOutcome::Raise(raise) => {
                let stamped = self.stamper.stamp(raise.event).unwrap();
                let update = raise
                    .ticket
                    .and_then(|ticket| self.alerter.bind(ticket, stamped.key()));
                // Stored; then grouped.
                let changes = self.incidents.raised(&stamped);
                self.stored.extend(changes);
                if let Some(update) = update {
                    let changes = self.incidents.repeated(&update);
                    self.stored.extend(changes);
                }
                Some(stamped.key())
            }
            AlertOutcome::Update(update) => {
                let changes = self.incidents.repeated(&update);
                self.stored.extend(changes);
                None
            }
            AlertOutcome::Merged | AlertOutcome::Suppressed(_) => None,
        }
    }

    fn rule_match(
        &mut self,
        rule: &Rule,
        event: &Event,
        lineage: &[ProcessEvidence],
    ) -> Option<antimalware_common::EventKey> {
        let outcome = self.alerter.rule_match(&RuleMatch {
            rule,
            severity_override: None,
            matched: Matched::Single(event),
            context: Context {
                lineage,
                ..Context::default()
            },
        });
        self.drive(outcome)
    }

    /// The latest stored state of an incident.
    fn incident(&self, id: IncidentId) -> IncidentChange {
        *self
            .stored
            .iter()
            .rev()
            .find(|c| c.incident.id == id)
            .unwrap()
    }
}

#[test]
fn a_tree_of_alerts_becomes_one_incident_that_escalates() {
    let mut agent = Agent::new();
    let (a, b, c) = (
        rule("LOCAL-A", "low"),
        rule("LOCAL-B", "low"),
        rule("LOCAL-C", "medium"),
    );
    let shell = [process(1), process(10)];
    let child = [process(1), process(10), process(11)];
    let other = [process(1), process(20)];

    let first = agent
        .rule_match(&a, &write(100, "/etc/a", &shell), &shell)
        .unwrap();
    let id = IncidentId::new(first);
    assert_eq!(agent.incident(id).incident.severity, Severity::Low);
    let second = agent
        .rule_match(&b, &write(200, "/etc/b", &child), &child)
        .unwrap();
    // An unrelated sibling under the same parent stays apart.
    let apart = agent
        .rule_match(&a, &write(250, "/etc/c", &other), &other)
        .unwrap();
    let third = agent
        .rule_match(&c, &write(300, "/etc/d", &child), &child)
        .unwrap();
    let state = agent.incident(id);
    assert_eq!(state.alert, Some(third));
    assert_eq!(state.incident.alerts, 3);
    assert_eq!(state.incident.severity, Severity::High, "3 rules escalate");
    assert_eq!(agent.incident(IncidentId::new(apart)).incident.alerts, 1);
    let linked: Vec<_> = agent
        .stored
        .iter()
        .filter(|c| c.incident.id == id)
        .filter_map(|c| c.alert)
        .collect();
    assert_eq!(linked, [first, second, third]);
}

#[test]
fn repeats_reach_the_incident_through_updates_and_bind() {
    let mut agent = Agent::new();
    let a = rule("LOCAL-A", "medium");
    let tree = [process(1), process(10)];
    // A merged repeat before the bind comes back from bind.
    let AlertOutcome::Raise(raise) = agent.alerter.rule_match(&RuleMatch {
        rule: &a,
        severity_override: None,
        matched: Matched::Single(&write(100, "/etc/a", &tree)),
        context: Context {
            lineage: &tree,
            ..Context::default()
        },
    }) else {
        panic!("not raised")
    };
    assert_eq!(
        agent.rule_match(&a, &write(150, "/etc/a", &tree), &tree),
        None
    );
    let first = agent.drive(AlertOutcome::Raise(raise)).unwrap();
    let id = IncidentId::new(first);
    assert_eq!(
        agent.incident(id).incident.last_seen,
        WallTime::from_unix_nanos(10_150)
    );
    // A later repeat is an update.
    assert_eq!(
        agent.rule_match(&a, &write(400, "/etc/a", &tree), &tree),
        None
    );
    let state = agent.incident(id);
    assert_eq!(state.alert, None);
    assert_eq!(state.incident.alerts, 1);
    assert_eq!(state.incident.last_seen, WallTime::from_unix_nanos(10_400));
}

#[test]
fn suppressed_and_health_alerts_join_no_incident() {
    let mut agent = Agent::new();
    let a = rule("LOCAL-A", "medium");
    let tree = [process(1), process(10)];
    let child = [process(1), process(10), process(11)];
    let first = agent
        .rule_match(&a, &write(100, "/etc/a", &tree), &tree)
        .unwrap();
    let before = agent.stored.len();
    let entry = Entry::parse(EntryId::new(1), "path", b"/srv/app/", None, None).unwrap();
    agent
        .alerter
        .set_allowlist(Arc::new(Allowlist::new(vec![entry]).unwrap()));
    assert_eq!(
        agent.alerter.rule_match(&RuleMatch {
            rule: &a,
            severity_override: None,
            matched: Matched::Single(&write(200, "/srv/app/x", &child)),
            context: Context {
                lineage: &child,
                ..Context::default()
            },
        }),
        AlertOutcome::Suppressed(EntryId::new(1))
    );
    let outcome = agent.alerter.agent(
        AgentAlert::QueueLoss,
        MonoTime::from_nanos(300),
        WallTime::from_unix_nanos(300),
    );
    assert!(agent.drive(outcome).is_some(), "the health alert is raised");
    assert_eq!(agent.stored.len(), before, "no incident change");
    assert_eq!(
        agent.incidents.get(IncidentId::new(first)).unwrap().alerts,
        1
    );
    assert_eq!(agent.incidents.len(), 1);
}

#[test]
fn alerts_past_a_full_dedupe_table_and_without_a_process_are_grouped_too() {
    let mut agent = Agent::new();
    // A scan finding without a process opens an incident of its own.
    let hex = "5a".repeat(32);
    let text = format!(
        "#ioc-list 1\n#type: sha256\n#id: local-t\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n#severity: high\n{hex}\n"
    );
    let mut builder = IocSetBuilder::new();
    builder.add_file(Source::Local, "t.ioc.txt", text.as_bytes());
    let set = builder.finish().into_set();
    let path = PathText::from("/tmp/tool");
    let outcome = agent.alerter.known_bad(&KnownBad {
        hit: set.lookup_sha256(&Sha256::from_bytes([0x5a; 32])).unwrap(),
        path: &path,
        file_id: None,
        trigger: Trigger::Scan {
            mono: MonoTime::from_nanos(50),
            wall: WallTime::from_unix_nanos(50),
        },
        context: Context::default(),
    });
    let scan = agent.drive(outcome).unwrap();
    let scanned = agent.incident(IncidentId::new(scan)).incident;
    assert_eq!((scanned.root, scanned.severity), (None, Severity::High));

    // Fill the dedupe table: the next alerts come without a ticket and are
    // still grouped.
    let a = rule("LOCAL-A", "medium");
    let tree = [process(1), process(10)];
    for i in 0..1_025u64 {
        let event = write(100 + i, &format!("/tmp/f{i}"), &tree);
        agent.rule_match(&a, &event, &tree);
    }
    // The scan holds one entry: the last two alerts find the table full.
    assert_eq!(agent.alerter.counters().table_full, 2);
    assert_eq!(agent.incidents.counters().opened, 1 + 17);
    let last = agent.stored.last().unwrap();
    assert_eq!(last.incident.closed, None);
    assert_eq!(last.incident.alerts, 1, "the 64-alert cap opened new ones");
}

#[test]
fn a_repeat_after_the_incident_closed_changes_no_incident() {
    let mut agent = Agent::new();
    let a = rule("LOCAL-A", "medium");
    let tree = [process(1), process(10)];
    let first = agent
        .rule_match(&a, &write(100, "/etc/a", &tree), &tree)
        .unwrap();
    // Another tree's alert after the idle time closes the first incident.
    let other = [process(1), process(20)];
    agent.rule_match(&a, &write(100 + IDLE, "/etc/b", &other), &other);
    let closed = agent.incident(IncidentId::new(first));
    assert_eq!(
        closed.incident.closed.map(|c| c.reason),
        Some(CloseReason::Idle)
    );
    // The old alert's dedupe window is over too: a new alert, which opens
    // a new incident.
    let again = agent
        .rule_match(&a, &write(200 + IDLE, "/etc/a", &tree), &tree)
        .unwrap();
    assert_eq!(agent.incident(IncidentId::new(again)).incident.alerts, 1);
    assert_ne!(again, first);
}
