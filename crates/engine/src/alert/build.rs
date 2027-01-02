//! From a match to an `alert.raise` payload (RULES.md 8.1, 8.2).
//!
//! Pure: no clock, no I/O, no lookups. Times come from the triggering
//! event (or, for a scan without one, from the caller); process facts the
//! event does not carry come from the caller as a [`Context`].

use std::iter;
use std::num::NonZeroU32;
use std::sync::Arc;

use syte_common::limits::{
    ALERT_ATTACK_MAX, ALERT_CONNECTIONS_MAX, ALERT_EVENTS_MAX, ALERT_FILES_MAX, ALERT_PROCESSES_MAX,
};
use syte_common::{
    Alert, Category, Confidence, Connection, DedupeKey, Event, EventKey, EventPayload, Evidence,
    FileEvidence, FileId, KeyPart, List, MonoTime, NameText, PathText, ProcessEvidence, ProcessKey,
    ProcessRef, SensorEvent, Severity, Sha256, TechniqueId, TitleText, User, WallTime,
};

use crate::alert::object::{file_object, key_part, object_of};
use crate::ioc::HashMatch;
use crate::network::{Corroboration, ListEvidence, NetworkFinding, Pattern, Signal};
use crate::rules::Rule;
use crate::yara::RuleHit;

/// An event a sequence or threshold match cites: the event itself while
/// the caller still holds it, else only its key. Facts (files,
/// connections) come only from held events; keys are cited either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cited<'a> {
    /// The event.
    Event(&'a Event),
    /// The key of an event the caller no longer holds.
    Key(EventKey),
}

impl Cited<'_> {
    fn key(self) -> EventKey {
        match self {
            Self::Event(event) => event.key(),
            Self::Key(key) => key,
        }
    }
}

/// What a rule matched, by form (RULES.md 7, 8.1). `last` is the event
/// whose acting process is the alert's: the single event, the last step's
/// event, or the event that reached `count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matched<'a> {
    /// A single-event rule matched `event`.
    Single(&'a Event),
    /// A sequence completed with `last`; `earlier` holds the events of
    /// the steps before it, in step order.
    Sequence {
        /// The events of steps 1 to n-1, in step order.
        earlier: &'a [Cited<'a>],
        /// The last step's event.
        last: &'a Event,
    },
    /// A threshold group reached `count` with `last`.
    Threshold {
        /// The other events of the group, newest first; with `distinct`,
        /// the newest event per value (RULES.md 8.2). The evaluator
        /// selects them; this builder keeps at most
        /// [`ALERT_EVENTS_MAX`] including `last`.
        earlier: &'a [Cited<'a>],
        /// The event that reached `count`.
        last: &'a Event,
        /// The group's `by` values, one part per `by` field in rule order
        /// (see [`key_part`](crate::alert::key_part)); the dedupe key of
        /// a threshold match (RULES.md 8.3).
        group: &'a [KeyPart],
    },
}

impl<'a> Matched<'a> {
    /// The event whose acting process is the alert's (RULES.md 8.1).
    pub const fn last(&self) -> &'a Event {
        match *self {
            Self::Single(event) => event,
            Self::Sequence { last, .. } | Self::Threshold { last, .. } => last,
        }
    }
}

/// Facts about the alert's process that the event does not carry and the
/// caller resolved from its process tree. Every field may be empty: the
/// builder then uses what the event has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Context<'a> {
    /// The process chain from the session leader (or the oldest known
    /// ancestor) down to the alert's process, oldest first, with argv and
    /// provenance where known. If it does not end with the alert's
    /// process, the builder appends that process from the event. A chain
    /// longer than [`ALERT_PROCESSES_MAX`] keeps its newest entries (the
    /// alert's process and its nearest ancestors) and is flagged
    /// truncated.
    pub lineage: &'a [ProcessEvidence],
    /// What the caller knows of the second process (the ptrace or
    /// `vm_write` target, the fork child, the reader's target). Used only
    /// when its key is the one the event names.
    pub target: Option<&'a ProcessEvidence>,
    /// The account name of the alert process's real uid, when known.
    /// Auth kinds use `auth.user` instead.
    pub account: Option<&'a NameText>,
    /// Content digests by file id, for files in the evidence.
    pub digests: &'a [(FileId, Sha256)],
}

/// A behavior rule match: what the evaluator (P3.1.3, P3.1.4) passes.
#[derive(Debug, Clone, Copy)]
pub struct RuleMatch<'a> {
    /// The rule that matched.
    pub rule: &'a Rule,
    /// The `severity` of a local override naming the rule (RULES.md 9.4):
    /// it replaces the rule's severity on the alert.
    pub severity_override: Option<Severity>,
    /// What matched.
    pub matched: Matched<'a>,
    /// What the caller knows beyond the events.
    pub context: Context<'a>,
}

/// When and through what a known-bad file was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger<'a> {
    /// An event made the scanner look at the file (`file.write_close`,
    /// `process.exec`): its process is the alert's, its times the
    /// alert's, and it is cited.
    Event(&'a Event),
    /// A scan no event caused (on demand, scheduled): no process, the
    /// verdict's times.
    Scan {
        /// When, on the monotonic clock of the events.
        mono: MonoTime,
        /// When, on the wall clock.
        wall: WallTime,
    },
}

/// A known-bad content match from the IOC check (IOC-LISTS.md 1): the
/// scanner (P3.3.3) passes it.
#[derive(Debug, Clone, Copy)]
pub struct KnownBad<'a> {
    /// The digest, list and label.
    pub hit: HashMatch<'a>,
    /// The scanned file's path.
    pub path: &'a PathText,
    /// The scanned file's identity, when known.
    pub file_id: Option<FileId>,
    /// What led to the scan.
    pub trigger: Trigger<'a>,
    /// What the caller knows of the trigger event's process.
    pub context: Context<'a>,
}

/// An alert the agent raises about itself, with no rule (OVERVIEW.md,
/// pipeline: "raise a health alert"). Rule ids are `agent:<name>`, a
/// namespace rule files cannot use (RULES.md 2.4, 8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AgentAlert {
    /// The event queue lost events (`Queue::note_loss`, P1.4.2): some
    /// activity was not analyzed.
    QueueLoss,
    /// The configured rule pack was refused at start or reload (RULES.md
    /// 11.3): the agent runs without the packaged rules.
    PackRefused,
    /// Local rule entries or files were skipped (RULES.md 11.3): some of
    /// the operator's rules do not run.
    LocalRulesSkipped,
    /// A sensor the build promises (the process sensor of a build with its
    /// eBPF program) could not start or stopped with an error or a panic:
    /// the activity it watches is not monitored (P1.3.1). A clean stop is
    /// not a failure.
    SensorFailed,
    /// Home input exceeded a limit for rule compilation (RULES.md 5.6).
    RuleHomesDropped,
    /// The home list for rule compilation could not be read (RULES.md 5.6).
    RuleHomesReadFailed,
    /// The evaluator ran out of work budget for an event it received.
    RuleEvaluationExhausted,
    /// The store passed its size cap and removed alerts whatever their
    /// age or state (P5.3.3): evidence of past activity is gone.
    StoreCapped,
}

impl AgentAlert {
    /// Every health alert, in declaration order.
    pub const ALL: [Self; 8] = [
        Self::QueueLoss,
        Self::PackRefused,
        Self::LocalRulesSkipped,
        Self::SensorFailed,
        Self::RuleHomesDropped,
        Self::RuleHomesReadFailed,
        Self::RuleEvaluationExhausted,
        Self::StoreCapped,
    ];

    /// The rule id on the alert.
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::QueueLoss => "agent:queue-loss",
            Self::PackRefused => "agent:pack-refused",
            Self::LocalRulesSkipped => "agent:local-rules-skipped",
            Self::SensorFailed => "agent:sensor-failed",
            Self::RuleHomesDropped => "agent:rule-homes-dropped",
            Self::RuleHomesReadFailed => "agent:rule-homes-read-failed",
            Self::RuleEvaluationExhausted => "agent:rule-evaluation-exhausted",
            Self::StoreCapped => "agent:store-capped",
        }
    }

    /// The fixed title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::QueueLoss => "Events were lost: the event queue was full",
            Self::PackRefused => "The rule pack was refused: packaged rules are not running",
            Self::LocalRulesSkipped => "Local rule files were skipped",
            Self::SensorFailed => "A sensor failed: the activity it watches is not monitored",
            Self::RuleHomesDropped => "Home directory input exceeded the rule expansion limits",
            Self::RuleHomesReadFailed => "The home directory list for rules could not be read",
            Self::RuleEvaluationExhausted => "Rule evaluation exhausted its work budget",
            Self::StoreCapped => "The alert store reached its size cap: alerts were removed",
        }
    }

    /// The severity: `medium` for lost events, exhausted evaluations or
    /// alerts removed at the store's cap, a gap in visibility or evidence
    /// an attacker may have caused on purpose
    /// (THREAT-MODEL.md, floods);
    /// `critical` for a refused pack, which leaves the host without its
    /// packaged detection; `low` for skipped local rules or incomplete
    /// home input; `high` for a failed sensor, a whole kind of activity
    /// unseen.
    pub const fn severity(self) -> Severity {
        match self {
            Self::QueueLoss | Self::RuleEvaluationExhausted | Self::StoreCapped => Severity::Medium,
            Self::PackRefused => Severity::Critical,
            Self::LocalRulesSkipped | Self::RuleHomesDropped | Self::RuleHomesReadFailed => {
                Severity::Low
            }
            Self::SensorFailed => Severity::High,
        }
    }

    /// The confidence: `high`, the agent observed the problem itself.
    pub const fn confidence(self) -> Confidence {
        match self {
            Self::QueueLoss
            | Self::PackRefused
            | Self::LocalRulesSkipped
            | Self::SensorFailed
            | Self::RuleHomesDropped
            | Self::RuleHomesReadFailed
            | Self::RuleEvaluationExhausted
            | Self::StoreCapped => Confidence::High,
        }
    }

    /// The category: `anomaly`, which never makes automatic response
    /// eligible by default (RULES.md 9.2).
    pub const fn category(self) -> Category {
        match self {
            Self::QueueLoss
            | Self::PackRefused
            | Self::LocalRulesSkipped
            | Self::SensorFailed
            | Self::RuleHomesDropped
            | Self::RuleHomesReadFailed
            | Self::RuleEvaluationExhausted
            | Self::StoreCapped => Category::Anomaly,
        }
    }
}

/// The rule id prefix of the agent's health alerts: `agent:<name>`
/// (RULES.md 8.5). Allowlists never exempt them.
pub const AGENT_RULE_PREFIX: &str = "agent:";

/// The rule id prefix of known-bad content alerts: `ioc:<list id>`.
pub const IOC_RULE_PREFIX: &str = "ioc:";

/// The title of a known-bad content alert without a label; with a label it
/// is followed by `: <label>`. Labels are list content, never text from
/// the monitored system.
pub const KNOWN_BAD_TITLE: &str = "Known bad file content";

/// The rule id prefix of YARA match alerts: `yara:<namespace>:<rule>`
/// (YARA.md section 8).
pub const YARA_RULE_PREFIX: &str = "yara:";

/// The title of a YARA match alert, followed by `: <rule>`. Rule names are
/// pack content, never text from the monitored system.
pub const YARA_TITLE: &str = "YARA rule matched";

/// One matched YARA rule on a scanned file (YARA.md section 8): a
/// `Matched` verdict raises one per rule. The scanner (P3.3.3) passes it.
#[derive(Debug, Clone, Copy)]
pub struct YaraMatch<'a> {
    /// The matched rule.
    pub hit: &'a RuleHit,
    /// The digest of the scanned bytes.
    pub digest: Sha256,
    /// The scanned file's path.
    pub path: &'a PathText,
    /// The scanned file's identity, when known.
    pub file_id: Option<FileId>,
    /// What led to the scan.
    pub trigger: Trigger<'a>,
    /// What the caller knows of the trigger event's process.
    pub context: Context<'a>,
}

impl Trigger<'_> {
    /// The alert's times: the event's, or the scan's.
    pub(crate) const fn times(self) -> (MonoTime, WallTime) {
        match self {
            Self::Event(event) => (event.ts_mono_ns, event.ts_wall),
            Self::Scan { mono, wall } => (mono, wall),
        }
    }
}

/// The fields of an alert that do not depend on the evidence.
struct Head {
    rule_id: NameText,
    title: TitleText,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    attack: List<TechniqueId, ALERT_ATTACK_MAX>,
}

impl Head {
    fn of_rule(rule: &Rule, severity_override: Option<Severity>) -> Self {
        Self {
            rule_id: NameText::from(rule.id().as_str()),
            title: TitleText::from(rule.title()),
            category: rule.category(),
            severity: severity_override.unwrap_or(rule.severity()),
            confidence: rule.confidence(),
            attack: List::from_items(rule.attack().iter().copied()),
        }
    }
}

/// The dedupe key of a rule match (RULES.md 8.3) with its rule id.
pub(crate) fn rule_key(m: &RuleMatch<'_>) -> (NameText, DedupeKey) {
    let key = match m.matched {
        Matched::Threshold { group, .. } => DedupeKey {
            process: None,
            object: List::from_items(group.iter().cloned()),
        },
        Matched::Single(last) | Matched::Sequence { last, .. } => DedupeKey {
            process: process_key(last),
            object: object_of(last),
        },
    };
    (NameText::from(m.rule.id().as_str()), key)
}

/// The dedupe key of a known-bad match: the list's rule id, the trigger's
/// process and the file (`file.id`, else `file.path`).
pub(crate) fn known_bad_key(m: &KnownBad<'_>) -> (NameText, DedupeKey) {
    (
        known_bad_rule_id(&m.hit),
        content_key(m.trigger, m.file_id, m.path),
    )
}

/// The dedupe key of a YARA match: the rule id, the trigger's process and
/// the file, as for a known-bad match.
pub(crate) fn yara_key(m: &YaraMatch<'_>) -> (NameText, DedupeKey) {
    (
        yara_rule_id(m.hit),
        content_key(m.trigger, m.file_id, m.path),
    )
}

/// The dedupe key of a content match: the trigger's process and the file
/// (`file.id`, else `file.path`).
fn content_key(trigger: Trigger<'_>, file_id: Option<FileId>, path: &PathText) -> DedupeKey {
    let process = match trigger {
        Trigger::Event(event) => process_key(event),
        Trigger::Scan { .. } => None,
    };
    DedupeKey {
        process,
        object: file_object(file_id, path),
    }
}

/// The dedupe key of an agent alert: its rule id alone.
pub(crate) fn agent_key(alert: AgentAlert) -> (NameText, DedupeKey) {
    (NameText::from(alert.rule_id()), DedupeKey::default())
}

fn known_bad_rule_id(hit: &HashMatch<'_>) -> NameText {
    NameText::from(format!("{IOC_RULE_PREFIX}{}", hit.list().id()).as_str())
}

fn yara_rule_id(hit: &RuleHit) -> NameText {
    NameText::from(format!("{YARA_RULE_PREFIX}{}:{}", hit.namespace(), hit.rule()).as_str())
}

fn process_key(event: &Event) -> Option<ProcessKey> {
    event.proc.as_ref().map(|proc| proc.key)
}

/// The alert for a rule match: RULES.md 8.1 for the fields, 8.2 for the
/// evidence, 8.3 for the dedupe key. Count 1, first and last seen the
/// last event's `ts_wall`.
pub fn build_rule_alert(m: &RuleMatch<'_>) -> SensorEvent {
    let last = m.matched.last();
    let mut evidence = process_evidence(last, &m.context);
    let (events, full): (Vec<EventKey>, Vec<&Event>) = match m.matched {
        Matched::Single(event) => (vec![event.key()], vec![event]),
        Matched::Sequence { earlier, last } => {
            let mut keys: Vec<EventKey> = earlier.iter().map(|c| c.key()).collect();
            keys.push(last.key());
            let mut full: Vec<&Event> = earlier.iter().filter_map(|c| held(*c)).collect();
            full.push(last);
            (keys, full)
        }
        Matched::Threshold { earlier, last, .. } => {
            let cited: Vec<Cited<'_>> = iter::once(Cited::Event(last))
                .chain(earlier.iter().copied())
                .take(ALERT_EVENTS_MAX + 1)
                .collect();
            let keys = cited.iter().map(|c| c.key()).collect();
            let full = cited
                .iter()
                .take(ALERT_EVENTS_MAX)
                .filter_map(|c| held(*c))
                .collect();
            (keys, full)
        }
    };
    evidence.events = distinct_keys(events);
    evidence.files = files(&full, m.context.digests);
    evidence.connections = connections(&full);
    // The second process: the last event's, else the latest held step's.
    evidence.target = full
        .iter()
        .rev()
        .find_map(|event| target(event, m.context.target));
    let (_, key) = rule_key(m);
    evidence.dedupe = Some(Box::new(key));
    assemble(Head::of_rule(m.rule, m.severity_override), last, evidence)
}

/// The alert for a known-bad file: rule id `ioc:<list id>`, the fixed
/// title with the entry's label, category `malware`, the list's severity
/// and confidence hints, no ATT&CK ids; the file with its digest, the
/// trigger event and its process.
pub fn build_known_bad_alert(m: &KnownBad<'_>) -> SensorEvent {
    let title = match m.hit.label() {
        Some(label) => format!("{KNOWN_BAD_TITLE}: {label}"),
        None => KNOWN_BAD_TITLE.to_owned(),
    };
    let list = m.hit.list();
    let head = Head {
        rule_id: known_bad_rule_id(&m.hit),
        title: TitleText::from(title.as_str()),
        category: Category::Malware,
        severity: list.severity(),
        confidence: list.confidence(),
        attack: List::new(),
    };
    let file = FileEvidence {
        path: m.path.clone(),
        id: m.file_id,
        sha256: Some(m.hit.digest()),
    };
    let (_, key) = known_bad_key(m);
    content_alert(head, file, key, m.trigger, &m.context)
}

fn network_list_id(list: &ListEvidence) -> String {
    let prefix = list
        .prefix
        .map(|n| format!(" {}/{}", n.addr(), n.prefix()))
        .unwrap_or_default();
    format!(
        "{:?}:{}:{}{prefix}",
        list.source, list.list, list.generation
    )
}

// Keep the basis in the dedupe object: stronger evidence must not merge into
// a weaker alert. Counts, exact measurements and times are not identity.
fn correlation(pattern: Pattern, support: &Corroboration) -> (String, String) {
    let mut title = match pattern {
        Pattern::Beacon {
            interval_ns,
            samples,
            ..
        } => {
            format!(
                "{samples} outbound operations ~{} ms apart",
                interval_ns / 1_000_000
            )
        }
        Pattern::FanOut { .. } => "8 new outbound IPs in under 60s".to_owned(),
        Pattern::UnexpectedService { count, .. } => {
            format!("New outbound service after {count} observations")
        }
        Pattern::Movement { upload, bytes, .. } => {
            let direction = if upload { "sent" } else { "received" };
            format!("{bytes} syscall bytes {direction} in under 60s")
        }
        Pattern::DnsTunnel { .. } => {
            "10 long mixed DNS labels under one parent in under 60s".to_owned()
        }
        Pattern::GeneratedDomains { .. } => {
            "10 mixed DNS prefixes under one suffix in under 60s".to_owned()
        }
    };
    let mut reasons = Vec::new();
    if support.listed.is_some() {
        reasons.push("listed");
    }
    if support.sensitive {
        reasons.push("sensitive open");
    }
    if let Some(image) = support.fileless {
        reasons.push(image.as_str());
    }
    if support.new_peer {
        reasons.push("new peer");
    }
    if support.new_service {
        reasons.push("new service");
    }
    if support.peak.is_some() {
        reasons.push(">=8x peak");
    }
    let mut basis = reasons.join(", ");
    title.push_str("; ");
    title.push_str(&basis);
    if support.samples != 0 {
        title.push_str(&format!(" (profile n={})", support.samples));
    }
    if let Some(list) = &support.listed {
        basis.push_str(": ");
        basis.push_str(&network_list_id(list));
    }
    (title, basis)
}

/// Persist only original event keys and measured operation data. A linked
/// originator is not the acting process and must not become a response target.
pub(super) fn network_alert(m: &NetworkFinding) -> Option<(NameText, DedupeKey, SensorEvent)> {
    use syte_common::{NetActor, NetPhase, PeerSource};

    let ev = m.evidence();
    let mut parts = Vec::new();
    if let Some(ns) = ev.netns {
        parts.push(key_part("net.netns", ns.to_string().as_bytes())?);
    }
    if let (Some(phase), Some(connection)) = (ev.phase, &ev.connection) {
        parts.push(key_part("net.phase", phase.as_str().as_bytes())?);
        let local = matches!(
            m.signal(),
            Signal::Inbound { .. } | Signal::Listener { .. } | Signal::Bind { .. }
        );
        let endpoint = if local {
            connection.local?
        } else {
            connection.remote?
        };
        let endpoint = crate::network::canonical(endpoint);
        // The weaker source never joins an alert about a named peer.
        let source = match ev.peer_source {
            Some(PeerSource::ConnectedSocket) => " connected_socket",
            _ => "",
        };
        let key = format!("{}:{endpoint}{source}", connection.protocol.as_str());
        // Fan-out is a group of addresses, not a property of the last one.
        if !matches!(
            m.signal(),
            Signal::Correlated {
                pattern: Pattern::FanOut { .. },
                ..
            }
        ) {
            parts.push(key_part("net.endpoint", key.as_bytes())?);
        }
    } else if let Some((resolver, qtype)) = ev.question {
        parts.push(key_part("net.resolver", resolver.to_string().as_bytes())?);
        parts.push(key_part("net.qtype", qtype.to_string().as_bytes())?);
    }
    let mut title = match m.signal() {
        // For `ActivityLog`. A browser's peers would flood the alert store.
        Signal::FirstPeer | Signal::PeerLimit | Signal::Periodic { .. } => return None,
        Signal::Correlated { pattern, support } => {
            let (title, basis) = correlation(*pattern, support);
            parts.push(key_part("net.support", basis.as_bytes())?);
            title
        }
        Signal::ListedPeer(list) | Signal::ListedDomain(list) => {
            let id = network_list_id(list);
            parts.push(key_part("net.list", id.as_bytes())?);
            let operation = match ev.phase {
                Some(NetPhase::Attempt) => "Outbound TCP attempt",
                Some(NetPhase::Accept) => "Inbound TCP accept",
                Some(NetPhase::UdpSend) => "UDP send",
                Some(NetPhase::UdpReceive) => "UDP receive",
                None => "DNS question",
                _ => return None,
            };
            format!("{operation} matched an indicator at {}", list.matched)
        }
        Signal::Failures { .. } => {
            if ev.actor == NetActor::Originator {
                parts.push(key_part(
                    "net.originator",
                    ev.process?.to_string().as_bytes(),
                )?);
            }
            "Five failed outbound TCP sockets to one endpoint within a minute".to_owned()
        }
        Signal::Listener { count, .. } => {
            format!("TCP listener changed port or exposure after {count} observations")
        }
        Signal::Inbound { count, .. } => {
            format!("Inbound TCP accept changed service after {count} observations")
        }
        Signal::Bind { count, .. } => {
            format!("UDP socket bound to a new port after {count} binds; no traffic implied")
        }
        Signal::Service { count, .. } => {
            format!("Process changed outbound service after {count} observations")
        }
        Signal::AfterRead => {
            "Outbound peer first seen in this window within a minute of a sensitive file open"
                .to_owned()
        }
        Signal::DnsBurst { .. } => {
            "Ten distinct long mixed DNS labels under one parent within a minute".to_owned()
        }
        Signal::Transfer {
            source,
            upload,
            bytes,
            peak,
            ..
        } => {
            parts.push(key_part("net.byte_source", source.as_str().as_bytes())?);
            let direction = if *upload { "sent" } else { "received" };
            format!(
                "{bytes} observed bytes {direction}; peak of four previous observation minutes: {peak}"
            )
        }
    };
    if ev.peer_source == Some(PeerSource::ConnectedSocket) {
        title.push_str(" (peer from the connected socket, not the message)");
    }
    let process = ev.process.filter(|_| ev.actor == NetActor::Caller);
    let proc = process.map(ProcessRef::new);
    let key = DedupeKey {
        process,
        object: List::from_items(parts),
    };
    let evidence = Evidence {
        processes: chain(&[], proc.as_ref()),
        connections: List::from_items(ev.connection.iter().cloned()),
        events: List::from_items(ev.citations.iter().map(|c| c.key)),
        dedupe: Some(Box::new(key.clone())),
        ..Evidence::default()
    };
    let rule_id = NameText::from(m.rule_id());
    let head = Head {
        rule_id: rule_id.clone(),
        title: TitleText::from(title.as_str()),
        category: Category::Anomaly,
        severity: m.severity(),
        confidence: m.confidence(),
        attack: List::new(),
    };
    Some((rule_id, key, emit(head, ev.at, ev.wall, proc, evidence)))
}

/// Only the current file is evidence for hash allowlisting. The baseline
/// belongs to the watched path, possibly a different inode. Keep both
/// hashes in the dedupe object so only identical transitions merge.
pub(super) fn integrity_alert(
    event: &Event,
    path: &PathText,
    id: FileId,
    previous: Sha256,
    digest: Sha256,
) -> (NameText, DedupeKey, SensorEvent) {
    let rule_id = NameText::from("fim:content-changed");
    let head = Head {
        rule_id: rule_id.clone(),
        title: TitleText::from("Watched file content changed"),
        category: Category::Integrity,
        severity: Severity::Info,
        confidence: Confidence::Medium,
        attack: List::new(),
    };
    let file = FileEvidence {
        path: path.clone(),
        id: Some(id),
        sha256: Some(digest),
    };
    let parts = [
        key_part("file.id", id.to_string().as_bytes()),
        key_part("fim.previous_sha256", previous.to_string().as_bytes()),
        key_part("fim.current_sha256", digest.to_string().as_bytes()),
    ];
    let key = DedupeKey {
        process: process_key(event),
        object: file_object(None, path)
            .items()
            .iter()
            .cloned()
            .chain(parts.into_iter().flatten())
            .collect(),
    };
    let alert = content_alert(
        head,
        file,
        key.clone(),
        Trigger::Event(event),
        &Context::default(),
    );
    (rule_id, key, alert)
}

/// The alert for a matched YARA rule (YARA.md section 8): rule id
/// `yara:<namespace>:<rule>`, the fixed title with the rule name,
/// category `malware`, severity `high`, confidence `medium`, no ATT&CK
/// ids; the file with its digest, the trigger event and its process.
pub fn build_yara_alert(m: &YaraMatch<'_>) -> SensorEvent {
    let head = Head {
        rule_id: yara_rule_id(m.hit),
        title: TitleText::from(format!("{YARA_TITLE}: {}", m.hit.rule()).as_str()),
        category: Category::Malware,
        severity: Severity::High,
        confidence: Confidence::Medium,
        attack: List::new(),
    };
    let file = FileEvidence {
        path: m.path.clone(),
        id: m.file_id,
        sha256: Some(m.digest),
    };
    let (_, key) = yara_key(m);
    content_alert(head, file, key, m.trigger, &m.context)
}

/// The alert for a content match on `file`: with an event trigger, the
/// event, its process and its times; with a scan, the scan's times only.
fn content_alert(
    head: Head,
    file: FileEvidence,
    key: DedupeKey,
    trigger: Trigger<'_>,
    context: &Context<'_>,
) -> SensorEvent {
    match trigger {
        Trigger::Event(event) => {
            let mut evidence = process_evidence(event, context);
            evidence.events = List::from_items([event.key()]);
            evidence.files = List::from_items([file]);
            evidence.dedupe = Some(Box::new(key));
            assemble(head, event, evidence)
        }
        Trigger::Scan { mono, wall } => {
            let evidence = Evidence {
                files: List::from_items([file]),
                dedupe: Some(Box::new(key)),
                ..Evidence::default()
            };
            emit(head, mono, wall, None, evidence)
        }
    }
}

/// The alert the agent raises about itself at `mono` and `wall`: no
/// process, no events, an empty dedupe object (so repeats inside the
/// window merge).
pub fn build_agent_alert(alert: AgentAlert, mono: MonoTime, wall: WallTime) -> SensorEvent {
    let head = Head {
        rule_id: NameText::from(alert.rule_id()),
        title: TitleText::from(alert.title()),
        category: alert.category(),
        severity: alert.severity(),
        confidence: alert.confidence(),
        attack: List::new(),
    };
    let evidence = Evidence {
        dedupe: Some(Box::new(agent_key(alert).1)),
        ..Evidence::default()
    };
    emit(head, mono, wall, None, evidence)
}

/// The cited event if the caller still holds it.
fn held<'a>(cited: Cited<'a>) -> Option<&'a Event> {
    match cited {
        Cited::Event(event) => Some(event),
        Cited::Key(_) => None,
    }
}

/// The alert event at `last`'s times and process.
fn assemble(head: Head, last: &Event, evidence: Evidence) -> SensorEvent {
    emit(
        head,
        last.ts_mono_ns,
        last.ts_wall,
        last.proc.clone(),
        evidence,
    )
}

fn emit(
    head: Head,
    mono: MonoTime,
    wall: WallTime,
    proc: Option<ProcessRef>,
    mut evidence: Evidence,
) -> SensorEvent {
    evidence.first_seen = Some(wall);
    evidence.last_seen = Some(wall);
    let Head {
        rule_id,
        title,
        category,
        severity,
        confidence,
        attack,
    } = head;
    SensorEvent {
        ts_mono_ns: mono,
        ts_wall: wall,
        proc,
        payload: EventPayload::AlertRaise(Alert {
            rule_id,
            title,
            category,
            severity,
            confidence,
            attack,
            count: NonZeroU32::MIN,
            evidence,
        }),
    }
}

/// The evidence of the alert's process: the chain, the user and the login
/// address (RULES.md 8.2, rows `processes`, `user`, `login_ip`).
fn process_evidence(last: &Event, context: &Context<'_>) -> Evidence {
    let snapshot = last.proc.as_ref().and_then(|proc| proc.snapshot.as_deref());
    let (user, login_ip) = match &last.payload {
        EventPayload::AuthLogin(auth)
        | EventPayload::AuthSudo(auth)
        | EventPayload::AuthSu(auth) => (auth.user.clone(), auth.source),
        _ => {
            let uid = snapshot.and_then(|s| s.creds).map(|creds| creds.uid);
            let account = context.account.cloned();
            let user = (uid.is_some() || account.is_some()).then_some(User {
                id: uid,
                name: account,
            });
            (user, snapshot.and_then(|s| s.login_ip))
        }
    };
    Evidence {
        processes: chain(context.lineage, last.proc.as_ref()),
        user,
        login_ip,
        ..Evidence::default()
    }
}

/// The lineage chain ending with the alert's process, its newest
/// [`ALERT_PROCESSES_MAX`] entries kept.
fn chain(
    lineage: &[ProcessEvidence],
    proc: Option<&ProcessRef>,
) -> List<ProcessEvidence, ALERT_PROCESSES_MAX> {
    let mut chain = lineage.to_vec();
    if let Some(proc) = proc
        && chain.last().map(|p| p.key) != Some(proc.key)
    {
        chain.push(ProcessEvidence {
            key: proc.key,
            snapshot: proc.snapshot.as_ref().map(Arc::clone),
            argv: None,
            provenance: None,
        });
    }
    let cut = chain.len().saturating_sub(ALERT_PROCESSES_MAX);
    match cut.checked_sub(1) {
        None => List::from_items(chain),
        // `List` flags truncation when it is given more items than it
        // keeps, and keeps the first ones: hand it the newest entries
        // followed by one dropped entry, which it discards.
        Some(dropped) => {
            let filler = chain[dropped].clone();
            List::from_items(chain.drain(cut..).chain(iter::once(filler)))
        }
    }
}

/// The keys in order without repeats, cut at [`ALERT_EVENTS_MAX`].
fn distinct_keys(keys: Vec<EventKey>) -> List<EventKey, ALERT_EVENTS_MAX> {
    let mut seen = Vec::with_capacity(keys.len());
    for key in keys {
        if !seen.contains(&key) {
            seen.push(key);
        }
    }
    List::from_items(seen)
}

/// The files of the events (RULES.md 8.2, row `files`), without repeats,
/// with a digest where the caller knows one.
fn files(events: &[&Event], digests: &[(FileId, Sha256)]) -> List<FileEvidence, ALERT_FILES_MAX> {
    let mut files: Vec<FileEvidence> = Vec::new();
    for event in events {
        if let Some((path, id)) = file_of(event)
            && !files.iter().any(|f| f.path == *path && f.id == id)
        {
            let sha256 = id.and_then(|id| {
                digests
                    .iter()
                    .find(|(known, _)| *known == id)
                    .map(|(_, digest)| *digest)
            });
            files.push(FileEvidence {
                path: path.clone(),
                id,
                sha256,
            });
        }
    }
    List::from_items(files)
}

/// The file an event names: file kinds, the exec'd binary, module and
/// kexec loads.
fn file_of(event: &Event) -> Option<(&PathText, Option<FileId>)> {
    match &event.payload {
        EventPayload::FileCreate(f)
        | EventPayload::FileWriteClose(f)
        | EventPayload::FileDelete(f)
        | EventPayload::FileAttrChange(f) => Some((&f.path, f.id)),
        EventPayload::FileRenameTo(f) => Some((&f.path, f.id)),
        EventPayload::FileSensitiveRead(f) => Some((&f.path, f.id)),
        EventPayload::ProcessExec(_) => {
            let snapshot = event.proc.as_ref()?.snapshot.as_deref()?;
            Some((snapshot.exe.as_ref()?, snapshot.exe_id))
        }
        EventPayload::KernelModuleLoad(module) => Some((module.path.as_ref()?, module.id)),
        EventPayload::KernelKexecLoad(kexec) => Some((kexec.path.as_ref()?, kexec.id)),
        _ => None,
    }
}

/// The connections of the events (RULES.md 8.2, row `connections`).
fn connections(events: &[&Event]) -> List<Connection, ALERT_CONNECTIONS_MAX> {
    List::from_items(events.iter().filter_map(|event| match &event.payload {
        EventPayload::NetConnect(c)
        | EventPayload::NetAccept(c)
        | EventPayload::NetListen(c)
        | EventPayload::NetClose(c) => Some(c.clone()),
        _ => None,
    }))
}

/// The second process an event names, with the caller's facts when they
/// are about that process.
fn target(event: &Event, known: Option<&ProcessEvidence>) -> Option<Box<ProcessEvidence>> {
    let key = match &event.payload {
        EventPayload::ProcessPtrace(access) | EventPayload::ProcessVmWrite(access) => access.target,
        EventPayload::ProcessFork(fork) => fork.child,
        EventPayload::FileSensitiveRead(read) => read.target?,
        _ => return None,
    };
    let evidence = match known {
        Some(known) if known.key == key => known.clone(),
        _ => ProcessEvidence {
            key,
            snapshot: None,
            argv: None,
            provenance: None,
        },
    };
    Some(Box::new(evidence))
}
