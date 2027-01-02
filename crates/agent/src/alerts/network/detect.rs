//! Audit detection on the consumer thread: one [`NetworkDetector`] per run,
//! fed by the live network stream and the stamped events, never by pages,
//! retained history or raised alerts.
//!
//! # Citations
//!
//! A TCP attempt, accept or listener is normally also a stamped event. The
//! fact waits up to [`HOLD`] for the event with the same process, instant,
//! operation and peer; nothing weaker links the two. A linked finding cites
//! that event, after the earlier exec, file and login events the detector
//! names. Any other finding says in its title that it has no original event
//! and what it cites instead. A cited event that is no longer held is cited
//! by key alone, as elsewhere.
//!
//! The direct rule for listed peers already reports a linked event, so its
//! fact uses a current indicator only for corroboration, not a second listed alert.
//!
//! # Approved and ordinary lists
//!
//! The ordinary IP lists match through the rules as without detection, whatever
//! the state of an approval. An approved list only adds matches. The rule
//! alert it explains names it with its validity, and apart from it the ordinary
//! list that also has the peer; an alert that names no list rests on the
//! ordinary ones ([`Approval`]).

use syte_common::limits::TITLE_MAX_BYTES;
use syte_common::{
    Connection, DnsEvidence, NetPhase, NetworkFact, NetworkRecord, ProcessKey, TitleText,
};
use syte_engine::ioc::ListInfo;
use syte_engine::ioc::network::{Gap, Hit, Lookup};
use syte_engine::network::{ActiveIndicator, IndicatorValue, NetworkDetector, NetworkFinding};
use syte_engine::rules::{Cidr, Rule, Source as ListSource};

use super::*;

/// The pack's direct rule for listed peers.
const LISTED_PEER: &str = "LNX-C2-0001";

/// How often an idle consumer looks for live evidence.
const POLL: Duration = Duration::from_millis(100);
/// Facts and questions between two events; the rest waits its turn.
const TURN_MAX: usize = 16;
/// How long a TCP start waits for its stamped event, and how many wait.
const HOLD: Duration = Duration::from_millis(500);
const HELD_MAX: usize = 64;

/// Events kept for citations: the detector cites none older than a minute.
const STARTS_MAX: usize = 128;
/// Compact direct matches only, allowing for both the feed and worker backlogs.
const REPORTS_MAX: usize = 4 * LIVE_MAX;
const CONTEXT_MAX: usize = 256;
const CONTEXT_BYTES_MAX: usize = 1 << 20;
const RECENT_NS: u64 = 60_000_000_000;

pub(in crate::alerts) struct Detection {
    link: Arc<Link>,
    live: Receiver<Live>,
    detector: NetworkDetector,
    source: Source,
    /// `None` while detection is off or paused.
    generation: Option<u64>,
    upstream_losses: u64,
    last_poll: Option<WallTime>,
    held: VecDeque<NetworkRecord>,
    recent: Recent,
}

/// Keep the link after the much larger cited event leaves the cache.
struct Report {
    key: EventKey,
    at: MonoTime,
    process: Option<ProcessKey>,
    phase: NetPhase,
    connection: Connection,
}

#[derive(Default)]
struct Recent {
    starts: VecDeque<Event>,
    reports: VecDeque<Report>,
    context: VecDeque<Event>,
    context_bytes: usize,
}

fn tcp_start(event: &Event) -> Option<(NetPhase, &Connection)> {
    let (phase, connection) = match &event.payload {
        EventPayload::NetConnect(c) => (NetPhase::Attempt, c),
        EventPayload::NetAccept(c) => (NetPhase::Accept, c),
        EventPayload::NetListen(c) => (NetPhase::Listen, c),
        _ => return None,
    };
    (connection.protocol == syte_common::Protocol::Tcp).then_some((phase, connection))
}

/// The same operation, seen by both streams.
fn same(
    at: MonoTime,
    process: Option<ProcessKey>,
    phase: NetPhase,
    c: &Connection,
    fact: &NetworkFact,
) -> bool {
    let f = &fact.connection;
    at == fact.at
        && phase == fact.phase
        && fact.process.is_some()
        && process == fact.process
        && c.protocol == f.protocol
        && c.direction == f.direction
        && c.remote == f.remote
        && (c.local == f.local || (phase != NetPhase::Listen && c.local.is_none()))
}

impl Recent {
    fn push(&mut self, event: &Event) {
        if tcp_start(event).is_some() {
            if self.starts.len() == STARTS_MAX {
                self.starts.pop_front();
            }
            self.starts.push_back(event.clone());
        } else if event.proc.is_some()
            && matches!(
                event.payload,
                EventPayload::ProcessExec(_)
                    | EventPayload::FileSensitiveRead(_)
                    | EventPayload::FileWriteClose(_)
                    | EventPayload::AuthLogin(_)
                    | EventPayload::AuthSu(_)
                    | EventPayload::AuthSudo(_)
            )
        {
            self.context_bytes += event.size_estimate();
            self.context.push_back(event.clone());
            while self.context.len() > CONTEXT_MAX || self.context_bytes > CONTEXT_BYTES_MAX {
                self.pop_context();
            }
        }
    }

    fn pop_context(&mut self) {
        if let Some(old) = self.context.pop_front() {
            self.context_bytes = self.context_bytes.saturating_sub(old.size_estimate());
        }
    }

    fn expire(&mut self, now: MonoTime) {
        let old =
            |event: &Event| now.as_nanos().saturating_sub(event.ts_mono_ns.as_nanos()) >= RECENT_NS;
        while self.starts.front().is_some_and(old) {
            self.starts.pop_front();
        }
        while self
            .reports
            .front()
            .is_some_and(|r| now.as_nanos().saturating_sub(r.at.as_nanos()) >= RECENT_NS)
        {
            self.reports.pop_front();
        }
        while self.context.front().is_some_and(old) {
            self.pop_context();
        }
    }

    fn start(&self, record: &NetworkRecord) -> Option<EventKey> {
        self.starts.iter().rev().find_map(|event| {
            let (phase, c) = tcp_start(event)?;
            let process = event.proc.as_ref().map(|p| p.key);
            (event.boot_id == record.boot_id
                && same(event.ts_mono_ns, process, phase, c, &record.fact))
            .then(|| event.key())
        })
    }

    fn direct(&self, record: &NetworkRecord, trigger: Option<EventKey>) -> Option<EventKey> {
        if !matches!(record.fact.phase, NetPhase::Attempt | NetPhase::Accept) {
            return None;
        }
        // Stamping order, not clock order. An explicit citation never falls
        // back to another event, even one with identical endpoints and time.
        if let Some(key) = trigger {
            let i = self
                .reports
                .binary_search_by_key(&key.event_id, |r| r.key.event_id)
                .ok()?;
            return (self.reports.get(i)?.key == key).then_some(key);
        }
        // Only scan when neither stream retained the event key, once on
        // delivery, not on every poll for held records.
        self.reports.iter().rev().find_map(|r| {
            (r.key.boot_id == record.boot_id
                && same(r.at, r.process, r.phase, &r.connection, &record.fact))
            .then_some(r.key)
        })
    }

    fn get(&self, key: EventKey) -> Option<&Event> {
        self.context
            .iter()
            .chain(&self.starts)
            .rev()
            .find(|event| event.key() == key)
    }
}

/// The set in force, once per lookup. An error revokes the publication.
fn current<'a>(
    source: &'a mut Source,
    link: &Link,
    now: Option<WallTime>,
) -> Option<&'a NetworkIndicators> {
    match source.as_mut()?.current(now) {
        Ok(set) => set,
        Err(_) => {
            bump(&link.stats.lost);
            None
        }
    }
}

/// The match, counting a lookup that could not tell.
fn hit<'a, T>(link: &Link, lookup: Result<Lookup<'a, T>, Gap>) -> Option<Hit<'a, T>> {
    let (hit, gap) = match lookup {
        Ok(Lookup { hit, expired }) => {
            let gap = hit.is_none() && expired != 0;
            (hit, gap)
        }
        Err(gap) => (
            None,
            matches!(gap, Gap::Clock | Gap::Expired | Gap::Ambiguous),
        ),
    };
    if gap {
        bump(&link.stats.lost);
    }
    hit
}

/// Whether the direct rule for listed peers is among the matches.
pub(in crate::alerts) fn listed(matches: &EventMatches<'_>) -> bool {
    matches
        .iter()
        .any(|(_, hit)| hit.rule.id().as_str() == LISTED_PEER)
}

/// An approved match of one TCP start and the rules it explains.
pub(in crate::alerts) struct Approval<'a> {
    hit: Hit<'a, Cidr>,
    ordinary: Option<&'a ListInfo>,
    added: Vec<&'a Rule>,
}

impl<'a> Approval<'a> {
    pub(in crate::alerts) fn new(
        lookup: Result<Lookup<'a, Cidr>, Gap>,
        ordinary: Option<&'a ListInfo>,
        added: Vec<&'a Rule>,
    ) -> Option<Self> {
        let hit = lookup.ok()?.hit?;
        Some(Self {
            hit,
            ordinary,
            added,
        })
    }

    /// Names the lists in the title of an alert for `rule`, shortening the
    /// rule's own title if both do not fit. The dedupe key stays the same.
    pub(in crate::alerts) fn annotate(&self, rule: &Rule, alert: &mut SensorEvent) {
        let explained = rule.id().as_str() == LISTED_PEER
            || self.added.iter().any(|&added| std::ptr::eq(added, rule));
        let EventPayload::AlertRaise(alert) = &mut alert.payload else {
            return;
        };
        if !explained {
            return;
        }
        let Hit {
            indicator,
            list,
            approval,
            ..
        } = &self.hit;
        let day = |time: WallTime| time.to_string().chars().take(10).collect::<String>();
        let mut lists = format!(
            "; approved list {list} ({}/{}, published {}, expires {})",
            indicator.addr(),
            indicator.prefix(),
            day(approval.published),
            day(approval.expires)
        );
        if let Some(ordinary) = self.ordinary {
            let kind = if ordinary.source().is_pack() {
                "pack"
            } else {
                "local"
            };
            lists.push_str(&format!("; also on ordinary {kind} list {}", ordinary.id()));
        }
        let title = alert.title.to_string();
        let room = TITLE_MAX_BYTES.saturating_sub(lists.len());
        let title = &title[..title.floor_char_boundary(room)];
        alert.title = TitleText::from(format!("{title}{lists}").as_str());
    }
}

fn active<'a, T>(hit: &Hit<'a, T>, value: IndicatorValue<'a>) -> ActiveIndicator<'a> {
    ActiveIndicator {
        value,
        list: hit.list,
        // Only operator lists with a `local-` id are approved.
        source: ListSource::Local,
        generation: hit.generation,
        published: hit.approval.published,
        expires: hit.approval.expires,
    }
}

impl Drop for Detection {
    fn drop(&mut self) {
        if let Some(net) = self.link.net.get() {
            net.disconnect_detection();
        }
    }
}

impl Detection {
    pub(super) fn new(link: Arc<Link>, live: Receiver<Live>, boot: BootId) -> Self {
        Self {
            link,
            live,
            detector: NetworkDetector::new(boot),
            source: None,
            generation: None,
            upstream_losses: 0,
            last_poll: None,
            held: VecDeque::new(),
            recent: Recent::default(),
        }
    }

    /// Follows the policy: any change forgets all evidence.
    pub(in crate::alerts) fn sync(&mut self) {
        let (generation, offer) = {
            let mut policy = self.link.policy();
            let on = policy.scope.detection && !policy.scope.paused;
            let net = self.link.net.get().filter(|_| on);
            (net.map(Network::generation), policy.offer.take())
        };
        let replaced = offer.is_some();
        if let Some(source) = offer {
            self.source = source;
        }
        if replaced || generation != self.generation {
            if self.generation != generation {
                self.upstream_losses = 0;
                self.last_poll = None;
            }
            self.generation = generation;
            self.detector.clear();
            self.held.clear();
            self.recent = Recent::default();
        }
    }

    /// Every stamped event, once, in stamping order.
    pub(in crate::alerts) fn observe(&mut self, event: &Event) {
        if self.generation.is_some() {
            self.detector.observe_event(event);
            self.recent.push(event);
        }
    }

    /// The approved set and the one clock reading for a TCP start. `None`
    /// leaves the event to the ordinary passes.
    pub(in crate::alerts) fn indicators(
        &mut self,
        event: &Event,
    ) -> Option<(&NetworkIndicators, Option<WallTime>)> {
        self.generation?;
        let (phase, _) = tcp_start(event)?;
        if phase == NetPhase::Listen {
            return None;
        }
        let now = self.link.utc();
        Some((current(&mut self.source, &self.link, now)?, now))
    }

    /// Notes that the direct rule already reported the event last observed.
    pub(in crate::alerts) fn reported(&mut self, key: EventKey) {
        if let Some(event) = self.recent.starts.back()
            && event.key() == key
            && let Some((phase, connection)) = tcp_start(event)
        {
            if self.recent.reports.len() == REPORTS_MAX {
                self.recent.reports.pop_front();
                bump(&self.link.stats.lost);
            }
            self.recent.reports.push_back(Report {
                key,
                at: event.ts_mono_ns,
                process: event.proc.as_ref().map(|p| p.key),
                phase,
                connection: connection.clone(),
            });
        }
    }

    pub(in crate::alerts) fn idle(&mut self, now: MonoTime) {
        if self.generation.is_some() {
            if let Some(source) = self.source.as_mut() {
                // Refresh the publication even without a lookup. No match
                // was attempted, so this cannot count as a detection loss.
                let _ = source.current(self.link.utc());
            }
            self.detector.expire(now);
            self.recent.expire(now);
            self.link.publish(self.detector.losses());
        }
    }

    pub(in crate::alerts) fn poll_losses(&mut self, now: WallTime) {
        if let (Some(generation), Some(net)) = (self.generation, self.link.net.get()) {
            let losses = net.upstream_loss_count();
            if losses > self.upstream_losses {
                self.link.learning.loss(generation, self.last_poll, now);
            }
            self.last_poll = Some(now);
            self.upstream_losses = losses;
        }
    }

    /// Observes what waits, bounded by [`TURN_MAX`] and the room left for
    /// writes. Returns when to call again; with `last`, only if work is left.
    pub(in crate::alerts) fn turn(
        &mut self,
        path: &mut AlertPath,
        stamper: &mut EventStamper,
        last: bool,
    ) -> Option<Duration> {
        let Some(generation) = self.generation else {
            // Withdrawn with their scope, not lost.
            for _ in self.live.try_iter().take(LIVE_MAX) {}
            let wanted = self.link.policy().scope.detection;
            return (wanted && !last).then_some(HEALTH_INTERVAL);
        };
        let last_poll = self.last_poll;
        if self.link.learning.enabled.load(Ordering::Acquire) {
            self.poll_losses(health_clock().1);
        }
        let wait = (!last).then_some(POLL);
        let limit = if last { WRITES_MAX / 2 } else { WRITES_MAX / 4 };
        for _ in 0..TURN_MAX {
            if !path.has_room(limit) {
                return Some(SCAN_POLL);
            }
            if let Some(record) = self.due(last) {
                self.fact(&record, path, stamper);
                continue;
            }
            let Ok(live) = self.live.try_recv() else {
                return wait;
            };
            let queued = match &live {
                Live::Fact(ticket) => ticket.generation(),
                Live::Dns(ticket) => ticket.generation(),
            };
            if queued != generation {
                continue;
            }
            let taken = match live {
                Live::Fact(ticket) => ticket.take().map(|r| self.admit(r, path, stamper, last)),
                Live::Dns(ticket) => ticket.take().map(|d| self.dns(&d, path, stamper)),
            };
            if taken.is_none() {
                self.link
                    .learning
                    .loss(generation, last_poll, health_clock().1);
                self.link.missed(1);
            }
        }
        // The last drain has a deadline instead of a pace.
        Some(if last { Duration::ZERO } else { SCAN_POLL })
    }

    /// Counts what shutdown leaves behind.
    pub(in crate::alerts) fn abandon(&mut self) {
        let queued = self.live.try_iter().take(LIVE_MAX).count();
        if let Some(generation) = self.generation {
            if queued > 0 {
                self.link
                    .learning
                    .loss(generation, self.last_poll, health_clock().1);
            }
            for record in &self.held {
                if let Some(op) = syte_store::NetworkObservation::from_live(record) {
                    self.link.learning.offer((generation, op), true);
                }
            }
        }
        self.link.missed(queued + self.held.len());
        self.held.clear();
    }

    fn admit(
        &mut self,
        record: NetworkRecord,
        path: &mut AlertPath,
        stamper: &mut EventStamper,
        last: bool,
    ) {
        let start = record.event.is_none()
            && matches!(
                record.fact.phase,
                NetPhase::Attempt | NetPhase::Accept | NetPhase::Listen
            );
        if start && !last && self.held.len() < HELD_MAX && self.recent.start(&record).is_none() {
            self.held.push_back(record);
        } else {
            self.fact(&record, path, stamper);
        }
    }

    /// A held start whose event arrived, or that waited long enough.
    fn due(&mut self, last: bool) -> Option<NetworkRecord> {
        if self.held.is_empty() {
            return None;
        }
        let now = boot_ns();
        let ready = self.held.iter().position(|record| {
            let age = Duration::from_nanos(now.saturating_sub(record.fact.at.as_nanos()));
            last || age >= HOLD || self.recent.start(record).is_some()
        })?;
        self.held.remove(ready)
    }

    pub(in crate::alerts) fn fact(
        &mut self,
        record: &NetworkRecord,
        path: &mut AlertPath,
        stamper: &mut EventStamper,
    ) {
        let fact = &record.fact;
        let trigger = record.event.or_else(|| self.recent.start(record));
        let reported = self.recent.direct(record, trigger);
        let now = self.link.utc();
        // Never the remote itself: a receive need not prove its sender.
        let peer = fact.peer_evidence().filter(|_| {
            matches!(
                fact.phase,
                NetPhase::Attempt
                    | NetPhase::Accept
                    | NetPhase::UdpSend
                    | NetPhase::UdpReceive
                    | NetPhase::Transfer
            )
        });
        let listed = peer.and_then(|peer| {
            let set = current(&mut self.source, &self.link, now)?;
            let hit = hit(&self.link, set.lookup_peer(peer, now))?;
            Some(active(&hit, IndicatorValue::Ip(hit.indicator)))
        });
        let (sample, prior) = self
            .link
            .learning
            .prepare(&self.link, self.generation, record, now);
        let before = self.detector.losses();
        let findings = self.detector.observe_linked(
            fact,
            now.unwrap_or(fact.wall),
            listed,
            prior,
            reported.is_some(),
        );
        // Reject duplicate, stale and conflicting actor observations just as
        // the detector did. Indicator matches still reach the alert path.
        let after = self.detector.losses();
        if let Some(sample) = sample {
            let rejected = before.stale != after.stale
                || before.invalid != after.invalid
                || before.accounting != after.accounting;
            self.link.learning.offer(sample, rejected);
        }
        self.raise(
            findings,
            record.executable,
            trigger.or(reported),
            "live socket record",
            path,
            stamper,
        );
    }

    fn dns(&mut self, dns: &DnsEvidence, path: &mut AlertPath, stamper: &mut EventStamper) {
        let now = self.link.utc();
        let listed = dns.question.as_str().filter(|_| dns.answer.is_none());
        let listed = listed.and_then(|name| {
            let set = current(&mut self.source, &self.link, now)?;
            let hit = hit(&self.link, set.lookup_domain(&dns.question, now))?;
            // The lookup owns `*.` patterns; the detector takes the exact
            // question it matched and keeps neither.
            Some(active(&hit, IndicatorValue::Domain(name)))
        });
        let (mono, wall) = health_clock();
        let findings = self
            .detector
            .observe_dns(dns, mono, now.unwrap_or(wall), listed);
        self.raise(findings, None, None, "live DNS question", path, stamper);
    }

    fn raise(
        &mut self,
        findings: Vec<NetworkFinding>,
        image: Option<FileId>,
        trigger: Option<EventKey>,
        basis: &str,
        path: &mut AlertPath,
        stamper: &mut EventStamper,
    ) {
        bump(&self.link.stats.observed);
        self.link.publish(self.detector.losses());
        let Some(net) = self.link.net.get() else {
            return;
        };
        for finding in findings {
            if net.activity(self.generation, &finding, image) {
                continue;
            }
            let (mono, wall) = health_clock();
            let Some(mut outcome) = path.alerter().network(finding, mono, wall) else {
                self.link.missed(1);
                continue;
            };
            let mut cited = Vec::new();
            if let AlertOutcome::Raise(raise) = &mut outcome {
                cited = self.cite(&mut raise.event, trigger, basis);
            }
            path.handle(outcome, cited, |alert| stamper.stamp(alert));
        }
    }

    /// Adds the original event to the citations, or says that there is none.
    /// Returns the cited events still held.
    fn cite(&self, alert: &mut SensorEvent, trigger: Option<EventKey>, basis: &str) -> Vec<Event> {
        let EventPayload::AlertRaise(alert) = &mut alert.payload else {
            return Vec::new();
        };
        let earlier = alert.evidence.events.items();
        if trigger.is_none() {
            let context = match earlier.len() {
                0 => String::new(),
                n => format!(" and earlier events of the process: {n}"),
            };
            let title = format!(
                "{}; no original event, cites the {basis}{context}",
                alert.title
            );
            alert.title = TitleText::from(title.as_str());
        }
        alert.evidence.events = earlier.iter().copied().chain(trigger).collect();
        let events = alert.evidence.events.items();
        events
            .iter()
            .filter_map(|key| self.recent.get(*key).cloned())
            .collect()
    }
}
