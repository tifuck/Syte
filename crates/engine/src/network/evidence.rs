//! The evidence admitted to a finding; no free-form text from the wire.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use syte_common::{
    BootId, ByteSource, Confidence, Connection, DnsEvidence, EventKey, EventKind, FileId, Fileless,
    MonoTime, NetActor, NetPhase, NetworkFact, Outcome, PeerSource, ProcessKey, Severity,
    SocketKey, WallTime,
};

use super::{Corroboration, MINUTE, Pattern};
use crate::ioc::limits::ID_MAX_BYTES;
use crate::rules::{Cidr, Source};

/// The exact lookup result from the active trusted local indicator worker.
#[derive(Clone, Copy)]
pub enum IndicatorValue<'a> {
    /// The winning prefix, as returned by `IpMatch::network`.
    Ip(Cidr),
    /// Exact canonical name. No suffix expansion or CNAME inference.
    Domain(&'a str),
}

/// Supply only approved, enabled matches. The worker owns provenance, licence,
/// generation selection and revocation; a list header alone cannot establish
/// these times. The detector rechecks the interval and subject on admission.
#[derive(Clone, Copy)]
pub struct ActiveIndicator<'a> {
    /// Matched value, borrowed only during evaluation.
    pub value: IndicatorValue<'a>,
    /// Validated list id, not a path or URL.
    pub list: &'a str,
    /// Pack or operator list.
    pub source: Source,
    /// Identity of the checked generation.
    pub generation: u64,
    /// Trusted publication time.
    pub published: WallTime,
    /// Exclusive validity limit.
    pub expires: WallTime,
}

/// Public-safe provenance. Never contains the queried DNS name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEvidence {
    /// Matching IP prefix, absent for DNS.
    pub prefix: Option<Cidr>,
    /// List identifier.
    pub list: Box<str>,
    /// List source class.
    pub source: Source,
    /// Checked generation.
    pub generation: u64,
    /// Trusted publication time.
    pub published: WallTime,
    /// Time of lookup, which may differ from the socket operation.
    pub matched: WallTime,
    /// Exclusive expiry.
    pub expires: WallTime,
}

impl ActiveIndicator<'_> {
    fn checked(self, prefix: Option<Cidr>, wall: WallTime) -> Option<ListEvidence> {
        if self.published > wall
            || wall >= self.expires
            || self.list.is_empty()
            || self.list.len() > ID_MAX_BYTES
            || self.list.starts_with('-')
            || self.list.ends_with('-')
            || self.list.starts_with("local-") == self.source.is_pack()
            || !self
                .list
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        Some(ListEvidence {
            prefix,
            list: self.list.into(),
            source: self.source,
            generation: self.generation,
            published: self.published,
            matched: wall,
            expires: self.expires,
        })
    }

    pub(super) fn for_peer(self, fact: &NetworkFact, wall: WallTime) -> Option<ListEvidence> {
        let IndicatorValue::Ip(net) = self.value else {
            return None;
        };
        if !matches!(
            fact.phase,
            NetPhase::Attempt
                | NetPhase::Accept
                | NetPhase::UdpSend
                | NetPhase::UdpReceive
                | NetPhase::Transfer
        ) {
            return None;
        }
        let peer = fact.peer_evidence()?.ip().to_canonical();
        let common = match (peer, net.addr()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return None,
        };
        if common < u32::from(net.prefix()) {
            return None;
        }
        self.checked(Some(net), wall)
    }

    pub(super) fn for_question(self, dns: &DnsEvidence, wall: WallTime) -> Option<ListEvidence> {
        let IndicatorValue::Domain(name) = self.value else {
            return None;
        };
        if dns.question.as_bytes() != name.as_bytes() {
            return None;
        }
        self.checked(None, wall)
    }
}

/// A previous stamped event of this exact actor, not inferred session context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Citation {
    /// Original key for history lookup.
    pub key: EventKey,
    /// Actual event time.
    pub at: MonoTime,
    /// Exec, file or authentication kind.
    pub kind: EventKind,
    /// Verified file or image id when present.
    pub file: Option<FileId>,
    /// Observed fileless mechanism on an identified image only.
    pub fileless: Option<Fileless>,
    /// Observed authentication result only.
    pub outcome: Option<Outcome>,
}

/// Triggering operation, or the resolver and query type for DNS. The socket
/// is the last sample, not necessarily the only one in a threshold group.
#[derive(Clone, Debug)]
pub struct NetworkEvidence {
    /// The agent run that observed this operation.
    pub boot_id: BootId,
    /// Observation time on the current boot clock.
    pub at: MonoTime,
    /// Operation wall time, or detection wall time for DNS.
    pub wall: WallTime,
    /// Process role, not a claim of ownership.
    pub actor: NetActor,
    /// Verified process key if known, interpreted according to `actor`.
    pub process: Option<ProcessKey>,
    /// Socket namespace.
    pub netns: Option<u64>,
    /// Triggering lifetime, if known.
    pub socket: Option<SocketKey>,
    /// An actual socket transition; a question has none.
    pub phase: Option<NetPhase>,
    /// Original endpoints of the triggering socket operation.
    pub connection: Option<Connection>,
    /// Source of a UDP peer, weaker when taken from the connected socket.
    pub peer_source: Option<PeerSource>,
    /// Positive observed errno, never inferred from timing.
    pub errno: Option<i32>,
    /// DNS resolver and numeric question type; no answer or visit inferred.
    pub question: Option<(SocketAddr, u16)>,
    /// Up to three facts from the same caller in the previous minute.
    pub citations: Vec<Citation>,
}

impl NetworkEvidence {
    pub(super) fn socket(boot_id: BootId, fact: &NetworkFact) -> Self {
        Self {
            boot_id,
            at: fact.at,
            wall: fact.wall,
            actor: fact.actor,
            process: fact.process,
            netns: fact.socket.map(|s| s.netns),
            socket: fact.socket,
            phase: Some(fact.phase),
            connection: Some(fact.connection.clone()),
            peer_source: fact.peer_source,
            errno: fact.errno,
            question: None,
            citations: Vec::new(),
        }
    }

    pub(super) fn question(boot_id: BootId, dns: &DnsEvidence, wall: WallTime) -> Self {
        Self {
            boot_id,
            at: dns.at,
            wall,
            actor: if dns.requester.is_some() {
                NetActor::Caller
            } else {
                NetActor::Unknown
            },
            process: dns.requester,
            netns: dns.netns,
            socket: None,
            phase: None,
            connection: None,
            peer_source: None,
            errno: None,
            question: Some((dns.remote, dns.qtype)),
            citations: Vec::new(),
        }
    }
}

/// Audit observations, never diagnoses. Times and intervals use boot nanoseconds.
#[derive(Debug, PartialEq, Eq)]
pub enum Signal {
    /// A live pattern with additional evidence; never a verdict.
    Correlated {
        /// Measured timing, breadth or volume.
        pattern: Pattern,
        /// Independent reasons for review.
        support: Corroboration,
    },
    /// Peer address matched at lookup, not evidence of a successful connection.
    ListedPeer(ListEvidence),
    /// A question matched, not evidence of a visit.
    ListedDomain(ListEvidence),
    /// First observed outbound address in this process/namespace/transport window.
    FirstPeer,
    /// This window holds no more addresses: later first contacts are unknown.
    PeerLimit,
    /// First peer after an actual sensitive file open by this same process.
    AfterRead,
    /// Different listener service after a stable baseline.
    Listener {
        /// Beginning of the baseline.
        start: MonoTime,
        /// Earlier observations.
        count: u32,
    },
    /// Different local accept service after a stable baseline.
    Inbound {
        /// Beginning of the baseline.
        start: MonoTime,
        /// Earlier observations.
        count: u32,
    },
    /// Different bound UDP port after a stable baseline. Not a listener, a
    /// received datagram or an exposed service.
    Bind {
        /// Beginning of the baseline.
        start: MonoTime,
        /// Earlier observations.
        count: u32,
    },
    /// Different outbound service for a previously stable process.
    Service {
        /// Beginning of the baseline.
        start: MonoTime,
        /// Earlier observations.
        count: u32,
    },
    /// Five explicit failures on different socket lifetimes to this peer.
    Failures {
        /// First of five failures.
        start: MonoTime,
    },
    /// Above both an absolute threshold and the previous four observed windows.
    Transfer {
        /// Start of the current accumulation interval.
        start: MonoTime,
        /// Measurement basis; socket counters are never attributed to a process.
        source: ByteSource,
        /// Sent bytes if true; received otherwise.
        upload: bool,
        /// Checked sum of observed deltas in this interval.
        bytes: u64,
        /// Largest of the four earlier sums.
        peak: u64,
    },
    /// Six or more outbound observations at similar intervals, repeated while
    /// they continue; polling is common.
    Periodic {
        /// First observation in the run.
        start: MonoTime,
        /// Observed reference interval in nanoseconds.
        interval_ns: u64,
        /// Observations in the run so far.
        samples: u32,
    },
    /// Ten distinct, long, mixed labels under a common parent in a minute.
    DnsBurst {
        /// First question of the burst.
        start: MonoTime,
    },
}

/// A one-use finding. Offer it to [`super::ActivityLog::push`] first, then
/// pass what that leaves to [`crate::alert::Alerter::network`].
#[derive(Debug)]
pub struct NetworkFinding {
    scope: Weak<AtomicU64>,
    evidence: NetworkEvidence,
    signal: Signal,
}

impl NetworkFinding {
    pub(super) fn new(scope: &Arc<AtomicU64>, evidence: NetworkEvidence, signal: Signal) -> Self {
        Self {
            scope: Arc::downgrade(scope),
            evidence,
            signal,
        }
    }

    /// Trigger and citations.
    pub fn evidence(&self) -> &NetworkEvidence {
        &self.evidence
    }

    /// Measured condition.
    pub fn signal(&self) -> &Signal {
        &self.signal
    }

    /// Stable, non-pack identifier.
    pub fn rule_id(&self) -> &'static str {
        match self.signal {
            Signal::Correlated { pattern, .. } => match pattern {
                Pattern::Beacon { .. } => "network:beacon",
                Pattern::FanOut { .. } => "network:fan-out",
                Pattern::Movement { upload: true, .. } => "network:exfiltration",
                Pattern::Movement { upload: false, .. } => "network:download-surge",
                Pattern::UnexpectedService { .. } => "network:unexpected-service",
                Pattern::DnsTunnel { .. } => "network:dns-tunnel",
                Pattern::GeneratedDomains { .. } => "network:generated-domains",
            },
            Signal::ListedPeer(_) => "network:listed-peer",
            Signal::ListedDomain(_) => "network:listed-domain",
            Signal::FirstPeer => "network:first-peer",
            Signal::PeerLimit => "network:peer-limit",
            Signal::AfterRead => "network:after-read",
            Signal::Listener { .. } => "network:listener-change",
            Signal::Inbound { .. } => "network:inbound-change",
            Signal::Bind { .. } => "network:udp-bind-change",
            Signal::Service { .. } => "network:service-change",
            Signal::Failures { .. } => "network:failures",
            Signal::Transfer { upload: true, .. } => "network:upload",
            Signal::Transfer { upload: false, .. } => "network:download",
            Signal::Periodic { .. } => "network:periodic",
            Signal::DnsBurst { .. } => "network:dns-burst",
        }
    }

    /// Activity for [`super::ActivityLog`] only. Every other finding can
    /// become an alert, including informational ones.
    pub fn transient(&self) -> bool {
        matches!(
            self.signal,
            Signal::FirstPeer | Signal::PeerLimit | Signal::Periodic { .. }
        )
    }

    /// Novelty or regular timing alone must not raise an alert.
    pub fn severity(&self) -> Severity {
        match &self.signal {
            Signal::Correlated { support, .. } => support.severity(),
            Signal::ListedPeer(_) | Signal::ListedDomain(_) => Severity::Medium,
            Signal::Bind { .. } => Severity::Info,
            _ if self.transient() => Severity::Info,
            _ => Severity::Low,
        }
    }

    /// Confidence in the correlation, not a verdict about the peer.
    pub fn confidence(&self) -> Confidence {
        match &self.signal {
            Signal::Correlated { support, .. } => support.confidence(),
            Signal::ListedPeer(_) | Signal::ListedDomain(_) => Confidence::Medium,
            _ => Confidence::Low,
        }
    }

    /// Exclusive boot-clock deadline. Listed evidence additionally expires
    /// by wall time; clearing the detector invalidates every outstanding hit.
    pub fn expires(&self) -> MonoTime {
        MonoTime::from_nanos(self.evidence.at.as_nanos().saturating_add(MINUTE))
    }

    /// Check both clocks and the original policy scope before publication.
    pub fn current(&self, now: MonoTime, wall: WallTime) -> bool {
        self.evidence.at <= now
            && now < self.expires()
            && self
                .scope
                .upgrade()
                .is_some_and(|clock| clock.load(Ordering::Acquire) < self.expires().as_nanos())
            && match &self.signal {
                Signal::ListedPeer(hit)
                | Signal::ListedDomain(hit)
                | Signal::Correlated {
                    support:
                        Corroboration {
                            listed: Some(hit), ..
                        },
                    ..
                } => hit.matched <= wall && wall < hit.expires,
                _ => true,
            }
    }
}
