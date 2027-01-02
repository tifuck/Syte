//! Audit-only detection on the opt-in **live** stream. Never feed this from
//! network.list, retained history, a holder sample, a scan or alert replay.
//! One consumer per run. Drop queued inputs and call [`NetworkDetector::clear`]
//! on publication, pause or loss of scope. The caller gates UDP, DNS and
//! accounting separately. No I/O, clocks, name resolution or actions here.

mod activity;
mod correlation;
mod evidence;
#[cfg(test)]
mod tests;
mod windows;

use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use syte_common::{
    BootId, ByteSource, Direction, DnsEvidence, Event, EventId, EventKind, EventPayload, MonoTime,
    NetActor, NetPhase, NetworkFact, PeerSource, ProcessKey, Protocol, SocketKey, Traffic,
    WallTime,
};

pub use activity::ActivityLog;
pub use correlation::{Corroboration, Pattern};
pub use evidence::{
    ActiveIndicator, Citation, IndicatorValue, ListEvidence, NetworkEvidence, NetworkFinding,
    Signal,
};
use windows::{Baseline, Counters, Distinct, Novelty, Period, Table, Volumes};

const SECOND: u64 = 1_000_000_000;
const MINUTE: u64 = 60 * SECOND;
const HISTORY: u64 = 30 * MINUTE;

/// Trusted summary for this verified caller image and peer, **before** the
/// current observation. Absent measurements are not zero-byte minutes.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorProfile {
    /// Distinct prior minutes for this image in the supplied scope.
    pub samples: u32,
    /// Whether this peer was observed.
    pub peer_seen: bool,
    /// Whether this service was observed.
    pub service_seen: bool,
    /// Previous peak sent bytes per measured minute.
    pub typical_sent: Option<u64>,
    /// Previous peak received bytes per measured minute.
    pub typical_received: Option<u64>,
}

/// Cumulative losses across clears. None of these count an agent queue drop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkLosses {
    /// Invalid fact, DNS evidence or supplied indicator.
    pub invalid: u64,
    /// Old, duplicate or out-of-order evidence not used.
    pub stale: u64,
    /// State removed before its normal expiry, including duplicate guards.
    pub evicted: u64,
    /// Saturated destination, service or per-socket caller sets.
    pub saturated: u64,
    /// Discontinuous counters, uncovered directions or unrepresentable sums.
    pub accounting: u64,
    /// Findings refused by a per-operation or per-minute output budget.
    pub refused: u64,
}

fn bump(count: &mut u64) {
    *count = count.saturating_add(1);
}

#[derive(Default)]
struct Actor {
    // Fresh on admission and on every image change. Losing an actor cannot
    // reattach its old windows to a new entry, even with the same process key.
    epoch: u64,
    // Only the last image, with exclusive bounds on the operation clock.
    exec_at: u64,
    exit_at: Option<u64>,
    exec: Option<Citation>,
    file: Option<Citation>,
    auth: Option<Citation>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Subject {
    epoch: u64,
    netns: u64,
}

type Route = (Subject, bool, SocketAddr);
type VolumeRoute = (Route, Option<Direction>);

/// Direction coverage of one tracked TCP lifetime. A socket can count
/// retransmissions or unread data: never subtract calls from socket bytes.
#[derive(Default)]
pub struct TcpMeasurements {
    baseline: [Option<u64>; 2],
    measured: [bool; 2],
}

impl TcpMeasurements {
    /// Observe an initial counter sample or a completed operation.
    pub fn observe(&mut self, traffic: Traffic) {
        let bytes = [traffic.sent, traffic.received];
        match traffic.source {
            ByteSource::SocketCounter => self.baseline = bytes,
            ByteSource::Syscall => {
                for (seen, n) in self.measured.iter_mut().zip(bytes) {
                    *seen |= n.is_some_and(|v| v > 0);
                }
            }
        }
    }

    /// A close shows activity in a direction with no measured calls. Allow
    /// one sequence byte for FIN. Without a baseline (e.g. accept) only the
    /// presence of socket activity is known, not a delta or its caller.
    pub fn uncovered(&self, close: Traffic) -> bool {
        close.source == ByteSource::SocketCounter
            && [close.sent, close.received]
                .into_iter()
                .enumerate()
                .any(|(i, end)| {
                    !self.measured[i]
                        && match (self.baseline[i], end) {
                            (Some(start), Some(end)) => end > start.saturating_add(1),
                            (None, Some(end)) => end > 1,
                            (_, None) => false,
                        }
                })
    }
}

#[derive(Default)]
struct SocketTraffic {
    counters: Counters,
    coverage: TcpMeasurements,
    operations: bool,
    routes: Vec<VolumeRoute>,
    ended: bool,
}

#[derive(Default)]
struct State {
    clock: u64,
    last_event: Option<EventId>,
    epoch: u64,
    hash: RandomState,
    seen: Table<u64, bool, 4096>,
    actors: Table<ProcessKey, Actor, 1024>,
    services: Table<(Subject, NetPhase), Baseline, 1024>,
    periods: Table<(Route, Option<PeerSource>), Period, 2048>,
    failures: Table<Route, Distinct<5>, 1024>,
    counters: Table<SocketKey, SocketTraffic, 2048>,
    volumes: Table<(VolumeRoute, ByteSource, Option<PeerSource>), Volumes, 1024>,
    labels: Table<(Subject, SocketAddr, u64), Distinct<10>, 256>,
    budgets: [(u64, usize); 3],
}

/// Bounded, run-local state. Each call returns at most six findings. A
/// finding contains no question, payload, command line, account or path.
pub struct NetworkDetector {
    boot: BootId,
    scope: Arc<AtomicU64>,
    state: State,
    losses: NetworkLosses,
}

impl NetworkDetector {
    /// Construct only for enabled detection, with the agent's event boot id.
    pub fn new(boot: BootId) -> Self {
        Self {
            boot,
            scope: Arc::default(),
            state: State::default(),
            losses: NetworkLosses::default(),
        }
    }

    /// Forget all evidence and invalidate even outstanding findings.
    pub fn clear(&mut self) {
        self.scope = Arc::default();
        self.state = State::default();
    }

    /// Measured loss, not proof that the input was complete.
    pub fn losses(&self) -> NetworkLosses {
        self.losses
    }

    // The alert consumer may be on another thread. Publish only a watermark,
    // not a lock on the detector or a copy of its state.
    fn advance(&mut self, at: u64) {
        if at > self.state.clock {
            self.state.clock = at;
            self.scope.store(at, Ordering::Release);
        }
    }

    /// Advance the boot clock when idle. Each table also checks age on use.
    pub fn expire(&mut self, now: MonoTime) {
        self.advance(now.as_nanos());
        let state = &mut self.state;
        let now = state.clock;
        state.seen.expire(now, MINUTE);
        state.actors.expire(now, HISTORY);
        state.services.expire(now, HISTORY);
        state.periods.expire(now, HISTORY);
        state.failures.expire(now, HISTORY);
        state.counters.expire(now, HISTORY);
        state.volumes.expire(now, HISTORY);
        state.labels.expire(now, MINUTE);
    }

    // Independent inputs may arrive out of order. Do not move expiry back,
    // or retain identifiers (in particular DNS names) to reject duplicates.
    fn fresh(&mut self, at: u64, fingerprint: u64) -> bool {
        self.advance(at);
        let state = &mut self.state;
        if state.clock - at >= MINUTE
            || std::mem::replace(
                state
                    .seen
                    .slot(fingerprint, state.clock, MINUTE, &mut self.losses),
                true,
            )
        {
            bump(&mut self.losses.stale);
            return false;
        }
        true
    }

    fn actor(&mut self, key: ProcessKey, replace: bool) -> Option<&mut Actor> {
        let state = &mut self.state;
        let actor = state
            .actors
            .slot(key, state.clock, HISTORY, &mut self.losses);
        if actor.epoch == 0 || replace {
            state.epoch = state.epoch.checked_add(1)?;
            *actor = Actor {
                epoch: state.epoch,
                ..Actor::default()
            };
        }
        Some(actor)
    }

    /// Observe once, in stamping order. These events add context, never a
    /// second network operation. A login event identifies its reporting
    /// process only; no association by username, IP or presumed session.
    pub fn observe_event(&mut self, event: &Event) {
        let Some(key) = event.proc.as_ref().map(|p| p.key) else {
            return;
        };
        let at = event.ts_mono_ns.as_nanos();
        let barrier = matches!(
            event.kind(),
            EventKind::ProcessExec | EventKind::ProcessExit
        );
        let mut citation = Citation {
            key: event.key(),
            at: event.ts_mono_ns,
            kind: event.kind(),
            file: None,
            fileless: None,
            outcome: None,
        };
        match &event.payload {
            EventPayload::ProcessExec(exec) => {
                citation.file = event
                    .proc
                    .as_ref()
                    .and_then(|p| p.snapshot.as_ref()?.exe_id);
                citation.fileless = exec
                    .fileless
                    .filter(|_| citation.file.is_some_and(|id| id.object() != 0));
            }
            EventPayload::ProcessExit(_) => {}
            EventPayload::FileSensitiveRead(read) => citation.file = read.id,
            EventPayload::FileWriteClose(write) => citation.file = write.id,
            EventPayload::AuthLogin(auth)
            | EventPayload::AuthSu(auth)
            | EventPayload::AuthSudo(auth) => {
                citation.outcome = Some(auth.outcome);
            }
            _ => return,
        }
        if event.boot_id != self.boot || key.pid() == 0 || key.start_ns() > at || at == 0 {
            bump(&mut self.losses.invalid);
            return;
        }
        if self
            .state
            .last_event
            .is_some_and(|last| last >= event.event_id)
        {
            bump(&mut self.losses.stale);
            return;
        }
        self.state.last_event = Some(event.event_id);
        self.advance(at);
        let old = self.state.clock - at >= MINUTE;
        let Some(actor) = self.actor(key, false) else {
            return;
        };
        if actor.exit_at.is_some()
            || actor.exec_at > at
            || (!barrier && (old || actor.exec_at == at))
        {
            bump(&mut self.losses.stale);
            return;
        }
        if event.kind() == EventKind::ProcessExit {
            // The live feed may still hold earlier operations. Seal the image
            // without discarding its citations or starting another epoch.
            actor.exit_at = Some(at);
        } else if barrier {
            let Some(actor) = self.actor(key, true) else {
                return;
            };
            actor.exec_at = at;
            if !old && citation.file.is_some() {
                actor.exec = Some(citation);
            }
        } else if citation.outcome.is_some() {
            actor.auth = Some(citation);
        } else if citation.file.is_some() {
            actor.file = Some(citation);
        }
    }

    fn subject(&mut self, at: u64, evidence: &mut NetworkEvidence) -> Option<Subject> {
        let actor = self.actor(evidence.process?, false)?;
        // A socket can outlive its originator. Check both image bounds at
        // the linked operation, not the later socket transition.
        let after_exit = actor.exit_at.is_some_and(|end| at >= end);
        if after_exit || actor.exec_at >= at {
            if after_exit {
                // Preserve an independent indicator match, not the conflicting attribution.
                evidence.process = None;
                evidence.actor = NetActor::Unknown;
            }
            bump(&mut self.losses.stale);
            return None;
        }
        let netns = evidence.netns?;
        if evidence.actor == NetActor::Caller {
            evidence.citations = [actor.exec, actor.file, actor.auth]
                .into_iter()
                .flatten()
                .filter(|c| c.at.as_nanos() < at && at - c.at.as_nanos() < MINUTE)
                .collect();
            evidence.citations.sort_unstable_by_key(|c| c.at);
        }
        Some(Subject {
            epoch: actor.epoch,
            netns,
        })
    }

    /// Observe a validated live socket operation without an indicator.
    pub fn observe(&mut self, fact: &NetworkFact) -> Vec<NetworkFinding> {
        self.observe_with(fact, fact.wall, None)
    }

    /// Observe **instead of** `observe` when checking the peer at `wall`.
    /// An absent or invalid indicator never suppresses another rule.
    pub fn observe_with(
        &mut self,
        fact: &NetworkFact,
        wall: WallTime,
        hit: Option<ActiveIndicator<'_>>,
    ) -> Vec<NetworkFinding> {
        self.observe_profiled(fact, wall, hit, None)
    }

    /// Observe one live operation. Supply a trusted pre-observation summary
    /// only for a verified caller image and known peer, never a history row.
    /// A missing profile cannot prevent a live rule from matching.
    pub fn observe_profiled(
        &mut self,
        fact: &NetworkFact,
        wall: WallTime,
        hit: Option<ActiveIndicator<'_>>,
        prior: Option<PriorProfile>,
    ) -> Vec<NetworkFinding> {
        self.observe_linked(fact, wall, hit, prior, false)
    }

    /// As above, but a linked direct rule may already have reported this peer.
    pub fn observe_linked(
        &mut self,
        fact: &NetworkFact,
        wall: WallTime,
        hit: Option<ActiveIndicator<'_>>,
        prior: Option<PriorProfile>,
        reported: bool,
    ) -> Vec<NetworkFinding> {
        if !fact.valid() {
            bump(&mut self.losses.invalid);
            return Vec::new();
        }
        let at = fact.at.as_nanos();
        let fingerprint = self.state.hash.hash_one((
            fact.at,
            fact.socket,
            fact.phase,
            &fact.connection,
            fact.process,
            // A read and a write can share all of the above, even the clock tick.
            fact.traffic.filter(|_| fact.phase == NetPhase::Transfer),
        ));
        if !self.fresh(at, fingerprint) {
            return Vec::new();
        }
        let mut ev = NetworkEvidence::socket(self.boot, fact);
        let linked = if fact.actor == NetActor::Originator {
            fact.started.unwrap_or(fact.at)
        } else {
            fact.at
        };
        let subject = self.subject(linked.as_nanos(), &mut ev);
        let prior = prior.filter(|p| {
            p.samples >= 4
                && subject.is_some()
                && ev.actor == NetActor::Caller
                && fact.peer_evidence().is_some()
        });
        let mut out = Vec::new();
        let corroboration_only = reported || fact.phase == NetPhase::Transfer;
        // A peer only associated with a receive is not a sender to look up.
        if let Some(hit) = hit
            && (fact.connection.remote.is_none() || fact.peer_evidence().is_some())
        {
            if let Some(list) = hit.for_peer(fact, wall) {
                let signal = Signal::ListedPeer(list);
                if corroboration_only {
                    // Available to correlation only; no standalone alert budget.
                    out.push(NetworkFinding::new(&self.scope, ev.clone(), signal));
                } else {
                    self.push(&mut out, &ev, signal);
                }
            } else {
                bump(&mut self.losses.invalid);
            }
        }
        let pattern = subject.and_then(|subject| self.activity(fact, subject, &ev, &mut out));
        if fact.traffic.is_some() {
            self.transfers(fact, subject, &ev, prior, &mut out);
        }
        if let Some(pattern) = pattern {
            self.correlate(&mut out, &ev, pattern, prior);
        }
        if corroboration_only {
            out.retain(|f| !matches!(f.signal(), Signal::ListedPeer(_)));
        }
        out
    }

    fn activity(
        &mut self,
        fact: &NetworkFact,
        subject: Subject,
        ev: &NetworkEvidence,
        out: &mut Vec<NetworkFinding>,
    ) -> Option<Pattern> {
        use NetPhase::*;
        let at = fact.at.as_nanos();
        let connection = &fact.connection;
        let udp = connection.protocol == Protocol::Udp;
        let remote = connection.remote.map(canonical);
        let now = self.state.clock;
        if fact.phase == Failed && connection.direction == Some(Direction::Outbound) {
            if let (Some(peer), Some(socket)) = (remote, fact.socket)
                && (fact.actor == NetActor::Caller || fact.started.is_some())
                && !peer.ip().is_loopback()
            {
                let group =
                    self.state
                        .failures
                        .slot((subject, udp, peer), now, HISTORY, &mut self.losses);
                if let Some(start) = group.add(at, socket.lifetime) {
                    self.push(out, ev, Signal::Failures { start });
                }
            }
            return None;
        }
        if fact.actor != NetActor::Caller {
            return None;
        }
        let endpoint = match fact.phase {
            Listen | Accept | UdpBind => connection.local.map(canonical),
            // A send to an unknown peer has no destination to compare.
            Attempt | UdpSend => remote,
            _ => None,
        }?;
        let local = endpoint.ip().is_loopback() || remote.is_some_and(|p| p.ip().is_loopback());
        let outbound = matches!(fact.phase, Attempt | UdpSend);
        let baseline =
            self.state
                .services
                .slot((subject, fact.phase), now, HISTORY, &mut self.losses);
        let (changed, novelty) = baseline.observe(at, endpoint, outbound, local, &mut self.losses);
        let mut pattern = if novelty == Novelty::First
            && (!udp || fact.peer_source == Some(PeerSource::Message))
        {
            baseline.fan_out(at)
        } else {
            None
        };
        if let Some((start, count)) = changed {
            let signal = match fact.phase {
                Listen => Signal::Listener { start, count },
                Accept => Signal::Inbound { start, count },
                UdpBind => Signal::Bind { start, count },
                _ => {
                    pattern.get_or_insert(Pattern::UnexpectedService { start, count });
                    Signal::Service { start, count }
                }
            };
            self.push(out, ev, signal);
        }
        if novelty == Novelty::Limit {
            self.push(out, ev, Signal::PeerLimit);
        }
        if novelty == Novelty::First {
            self.push(out, ev, Signal::FirstPeer);
            if ev
                .citations
                .iter()
                .any(|c| c.kind == EventKind::FileSensitiveRead)
            {
                self.push(out, ev, Signal::AfterRead);
            }
        }
        if outbound && !local && !matches!(endpoint.port(), 53 | 123 | 5353) {
            let group = self.state.periods.slot(
                ((subject, udp, endpoint), fact.peer_source),
                now,
                HISTORY,
                &mut self.losses,
            );
            if let Some(
                signal @ Signal::Periodic {
                    start,
                    interval_ns,
                    samples,
                },
            ) = group.add(at)
            {
                self.push(out, ev, signal);
                pattern = Some(Pattern::Beacon {
                    start,
                    interval_ns,
                    samples,
                });
            }
        }
        pattern
    }

    fn transfers(
        &mut self,
        fact: &NetworkFact,
        subject: Option<Subject>,
        ev: &NetworkEvidence,
        prior: Option<PriorProfile>,
        out: &mut Vec<NetworkFinding>,
    ) {
        // Volume baselines are per peer. Never pool or guess unknown peers, or
        // credit received bytes to a peer the message did not name.
        let (Some(socket), Some(peer), Some(traffic)) =
            (fact.socket, fact.peer_evidence(), fact.traffic)
        else {
            return;
        };
        let now = self.state.clock;
        let at = fact.at.as_nanos();
        let mut evidence = ev.clone();
        let (scope, bytes) = match traffic.source {
            ByteSource::Syscall => {
                if fact.connection.protocol == Protocol::Tcp {
                    let base = self
                        .state
                        .counters
                        .slot(socket, now, HISTORY, &mut self.losses);
                    if base.ended {
                        bump(&mut self.losses.stale);
                        return;
                    }
                    base.operations = true;
                    base.coverage.observe(traffic);
                    let Some(scope) = subject else { return };
                    let route = ((scope, false, canonical(peer)), fact.connection.direction);
                    if !base.routes.contains(&route) {
                        // Bound the reverse links needed to invalidate partial
                        // baselines even for a heavily shared socket.
                        if base.routes.len() == 8 {
                            bump(&mut self.losses.saturated);
                            *self.state.volumes.slot(
                                (route, traffic.source, None),
                                now,
                                HISTORY,
                                &mut self.losses,
                            ) = Volumes::default();
                            return;
                        }
                        base.routes.push(route);
                    }
                }
                let Some(scope) = subject else { return };
                (scope, [traffic.sent, traffic.received])
            }
            ByteSource::SocketCounter => {
                // A UDP socket can exchange data with several peers between
                // two samples. Only operation deltas identify its peer.
                if fact.connection.protocol == Protocol::Udp {
                    bump(&mut self.losses.accounting);
                    return;
                }
                // Deltas can span owners. Aggregate by namespace and peer only.
                evidence.actor = NetActor::Unknown;
                evidence.process = None;
                evidence.citations.clear();
                let base = self
                    .state
                    .counters
                    .slot(socket, now, HISTORY, &mut self.losses);
                // A cumulative terminal transition would replay the socket's
                // operations into the unattributed peer baseline. Standalone
                // counter samples still have their independent source window.
                if base.ended {
                    bump(&mut self.losses.stale);
                    return;
                }
                base.ended = matches!(fact.phase, NetPhase::Closed | NetPhase::Failed);
                if !base.ended {
                    base.coverage.observe(traffic);
                } else if base.operations {
                    let routes = std::mem::take(&mut base.routes);
                    if fact.phase == NetPhase::Closed && base.coverage.uncovered(traffic) {
                        bump(&mut self.losses.accounting);
                        // A shared socket proves neither the missing caller nor
                        // its bytes. Relearn only the participating routes.
                        for route in routes {
                            *self.state.volumes.slot(
                                (route, ByteSource::Syscall, None),
                                now,
                                HISTORY,
                                &mut self.losses,
                            ) = Volumes::default();
                        }
                    }
                    return;
                } else if fact.phase == NetPhase::Closed
                    && base.coverage.baseline == [None; 2]
                    && base.coverage.uncovered(traffic)
                {
                    bump(&mut self.losses.accounting);
                }
                let delta = base
                    .counters
                    .delta(at, &fact.connection, traffic, &mut self.losses);
                (
                    Subject {
                        epoch: 0,
                        netns: socket.netns,
                    },
                    delta,
                )
            }
        };
        if !bytes.iter().flatten().any(|n| *n > 0) {
            return;
        }
        let route = (
            scope,
            fact.connection.protocol == Protocol::Udp,
            canonical(peer),
        );
        let key = (
            (route, fact.connection.direction),
            traffic.source,
            fact.peer_source,
        );
        let group = self.state.volumes.slot(key, now, HISTORY, &mut self.losses);
        let mut measured = group.add(
            at,
            bytes,
            traffic.source,
            fact.connection.direction,
            &mut self.losses,
        );
        for (signal, _) in &mut measured {
            if let Some(signal) = signal.take() {
                self.push(out, &evidence, signal);
            }
        }
        for (index, (_, pattern)) in measured.into_iter().enumerate() {
            if let Some(pattern) = pattern {
                let before = out.len();
                self.correlate(out, &evidence, pattern, prior);
                if out.len() > before {
                    self.state
                        .volumes
                        .slot(key, now, HISTORY, &mut self.losses)
                        .movement_reported(index);
                }
            }
        }
    }

    /// Only validated questions count. Answers are not queries or visits.
    /// `now` and `wall` are the lookup clocks, not inferred reply times.
    pub fn observe_dns(
        &mut self,
        dns: &DnsEvidence,
        now: MonoTime,
        wall: WallTime,
        hit: Option<ActiveIndicator<'_>>,
    ) -> Vec<NetworkFinding> {
        if !dns.valid_at(now) {
            bump(&mut self.losses.invalid);
            return Vec::new();
        }
        if dns.answer.is_some() {
            return Vec::new();
        }
        self.advance(now.as_nanos());
        let at = dns.at.as_nanos();
        let fingerprint = self.state.hash.hash_one((
            dns.at,
            dns.local,
            dns.remote,
            dns.netns,
            dns.qtype,
            &dns.question,
        ));
        if !self.fresh(at, fingerprint) {
            return Vec::new();
        }
        let mut ev = NetworkEvidence::question(self.boot, dns, wall);
        let subject = self.subject(at, &mut ev);
        let mut out = Vec::new();
        if let Some(hit) = hit {
            if let Some(list) = hit.for_question(dns, wall) {
                self.push(&mut out, &ev, Signal::ListedDomain(list));
            } else {
                bump(&mut self.losses.invalid);
            }
        }
        if let Some(subject) = subject
            && let Some((label, parent, direct)) = windows::unusual_label(dns, &self.state.hash)
        {
            let group = self.state.labels.slot(
                (subject, dns.remote, parent),
                self.state.clock,
                MINUTE,
                &mut self.losses,
            );
            if let Some(start) = group.add(at, label) {
                let pattern = if direct {
                    Pattern::GeneratedDomains { start }
                } else {
                    self.push(&mut out, &ev, Signal::DnsBurst { start });
                    Pattern::DnsTunnel { start }
                };
                self.correlate(&mut out, &ev, pattern, None);
            }
        }
        out
    }

    fn correlate(
        &mut self,
        out: &mut Vec<NetworkFinding>,
        ev: &NetworkEvidence,
        pattern: Pattern,
        prior: Option<PriorProfile>,
    ) {
        if let Some(support) = Corroboration::assess(pattern, ev, out, prior) {
            // Independent findings have first claim on the per-operation cap.
            if out.len() >= 6 {
                bump(&mut self.losses.refused);
                return;
            }
            self.push(out, ev, Signal::Correlated { pattern, support });
        }
    }

    // Independent caps: a browser's first destinations cannot starve a
    // trusted list match or exhaust the shared alert dedupe table. Transient
    // activity never gets there; `ActivityLog` bounds it by process instead.
    fn push(&mut self, out: &mut Vec<NetworkFinding>, ev: &NetworkEvidence, signal: Signal) {
        let class = match signal {
            Signal::ListedPeer(_) | Signal::ListedDomain(_) => 0,
            Signal::FirstPeer | Signal::PeerLimit | Signal::Periodic { .. } => {
                out.push(NetworkFinding::new(&self.scope, ev.clone(), signal));
                return;
            }
            Signal::Bind { .. } => 1,
            _ => 2,
        };
        let (start, count) = &mut self.state.budgets[class];
        if *start == 0 || self.state.clock - *start >= MINUTE {
            *start = self.state.clock;
            *count = 0;
        }
        if *count >= 64 {
            bump(&mut self.losses.refused);
            return;
        }
        *count += 1;
        out.push(NetworkFinding::new(&self.scope, ev.clone(), signal));
    }
}

pub(crate) fn canonical(peer: SocketAddr) -> SocketAddr {
    match peer.ip().to_canonical() {
        IpAddr::V4(v4) => SocketAddr::new(v4.into(), peer.port()),
        IpAddr::V6(_) => peer,
    }
}
