//! Opt-in socket evidence, independent of events and sampled holders. No payloads.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize, de};

#[cfg(test)]
mod tests;

use crate::control::valid_question_name;
use crate::payload::closed_enum;
use crate::{
    BootId, Config, Connection, CoverageCheck, Direction, EventKey, FileId, List, MonoTime,
    NameText, NetworkHistoryMs, ProcessKey, Protocol, WallTime, wire,
};

/// Maximum records and maximum entries in each companion list in one `network` reply.
pub const NETWORK_PAGE_SIZE: usize = 64;

/// Socket identity within one agent boot. Never a kernel address or a descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SocketKey {
    /// Socket network namespace inode, not the current task's namespace.
    #[serde(with = "wire::decimal_u64")]
    pub netns: u64,
    /// Nonzero opaque generation assigned to this socket lifetime.
    #[serde(with = "wire::decimal_u64")]
    pub lifetime: u64,
}

impl SocketKey {
    /// Both parts must be known.
    pub fn valid(&self) -> bool {
        self.netns != 0 && self.lifetime != 0
    }
}

closed_enum! {
    /// One observed operation or transition, never a state inferred from silence.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    NetPhase {
        /// Successful TCP listen.
        Listen => "listen",
        /// Successful TCP accept by the caller, not just a completed handshake.
        Accept => "accept",
        /// Outbound TCP attempt, not success.
        Attempt => "attempt",
        /// TCP establishment, not evidence of an accept call.
        Established => "established",
        /// Explicit TCP failure, never absence of establishment.
        Failed => "failed",
        /// TCP close, not necessarily a failure.
        Closed => "closed",
        /// UDP socket opened.
        UdpOpen => "udp_open",
        /// Successful UDP bind, not a listener or evidence of inbound traffic.
        UdpBind => "udp_bind",
        /// Successful UDP send operation, not proof of delivery.
        UdpSend => "udp_send",
        /// Successful UDP receive operation.
        UdpReceive => "udp_receive",
        /// UDP socket closed.
        UdpClose => "udp_close",
        /// Traffic measurement independent of lifecycle transitions.
        Transfer => "transfer",
    }
}

closed_enum! {
    /// What the recorded process did. No variant establishes current ownership.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    NetActor {
        /// Per-operation caller.
        Caller => "caller",
        /// Earlier caller linked to a socket lifetime, not the current sender.
        Originator => "originator",
        /// No reliable process link.
        Unknown => "unknown",
    }
}

closed_enum! {
    /// Measurement basis. Neither represents wire totals.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    ByteSource {
        /// Cumulative counters on a socket.
        SocketCounter => "socket_counter",
        /// Successful operation deltas, not packet counts inferred from calls.
        Syscall => "syscall",
    }
}

closed_enum! {
    /// Where the remote endpoint of a UDP send or receive came from.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    PeerSource {
        /// Supplied or returned with the message itself.
        Message => "message",
        /// The message named no address. Destination of the connected socket
        /// when the operation returned, which can differ from the one used:
        /// another thread may reconnect it during the call, a corked send
        /// keeps an earlier destination, and a datagram queued before the
        /// connect may come from elsewhere. Never proof of a sender.
        ConnectedSocket => "connected_socket",
    }
}

/// Independently measured counts. Missing does not mean zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Traffic {
    /// Do not sum across measurement bases.
    pub source: ByteSource,
    /// Bytes sent.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub sent: Option<u64>,
    /// Bytes received.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub received: Option<u64>,
    /// Measured outgoing packets.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub sent_packets: Option<u64>,
    /// Measured incoming packets.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub received_packets: Option<u64>,
}

impl Traffic {
    /// At least one measured value. Zero-byte datagrams are possible.
    pub fn valid(&self) -> bool {
        let consistent = |bytes, packets| !matches!((bytes, packets), (Some(1..), Some(0)));
        (self.sent.is_some()
            || self.received.is_some()
            || self.sent_packets.is_some()
            || self.received_packets.is_some())
            && consistent(self.sent, self.sent_packets)
            && consistent(self.received, self.received_packets)
    }
}

/// Sensor input to the live worker. Times are on `CLOCK_BOOTTIME` except `wall`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkFact {
    /// Observation time, not time of publication.
    pub at: MonoTime,
    /// Display timestamp of the observation.
    pub wall: WallTime,
    /// What was actually observed.
    pub phase: NetPhase,
    /// Absent if the namespace or lifetime could not be verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<SocketKey>,
    /// Local and peer endpoints. UDP direction is that of the operation; a
    /// direction without a peer means the peer is unknown, never a placeholder.
    pub connection: Connection,
    /// Source of a UDP peer. Absent for TCP, without a peer or if unreported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_source: Option<PeerSource>,
    /// Only a verified lifetime, never a sampled holder or pid alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessKey>,
    /// Basis for the process association.
    pub actor: NetActor,
    /// Linux cgroup id of the identified actor, not a container identity.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub cgroup: Option<u64>,
    /// Observed interface index in the socket namespace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    /// Linked start; never estimated from an unrelated sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<MonoTime>,
    /// Observed positive Linux error number, not a guessed reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    /// Optional counters at observation or successful operation deltas.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<Traffic>,
}

fn actor_at(key: ProcessKey, at: MonoTime) -> bool {
    key.pid() != 0 && key.start_ns() <= at.as_nanos()
}

fn unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

fn endpoints(c: &Connection) -> bool {
    c.local.is_none_or(|local| {
        local.port() != 0
            && (local.ip().is_unspecified() || unicast(local.ip()))
            && c.remote
                .is_none_or(|peer| local.is_ipv4() == peer.is_ipv4())
    }) && c
        .remote
        .is_none_or(|peer| peer.port() != 0 && unicast(peer.ip()))
}

fn sourced(c: &Connection, source: Option<PeerSource>, operation: bool) -> bool {
    source.is_none() || (operation && c.protocol == Protocol::Udp && c.remote.is_some())
}

impl NetworkFact {
    /// The peer as evidence about this operation: indicator lookups, novelty,
    /// timing and volume. A receive proves its sender only if the message
    /// named it; a connected or unreported source is an association for
    /// labelled display and totals.
    pub fn peer_evidence(&self) -> Option<SocketAddr> {
        self.connection.remote.filter(|_| {
            self.phase != NetPhase::UdpReceive || self.peer_source == Some(PeerSource::Message)
        })
    }

    /// Cross-field validation for sensor input, persistence and display.
    pub fn valid(&self) -> bool {
        use NetPhase::*;
        let c = &self.connection;
        if self.at.as_nanos() == 0
            || self
                .started
                .is_some_and(|t| t.as_nanos() == 0 || t > self.at)
            || self.socket.is_some_and(|s| !s.valid())
            || self.ifindex == Some(0)
            || self.cgroup == Some(0)
            || self
                .errno
                .is_some_and(|e| !matches!(self.phase, Failed | Closed) || !(1..=4095).contains(&e))
            || !endpoints(c)
            || !sourced(
                c,
                self.peer_source,
                matches!(self.phase, UdpSend | UdpReceive),
            )
        {
            return false;
        }
        let actor = match (self.actor, self.process) {
            (NetActor::Unknown, None) => self.cgroup.is_none(),
            (NetActor::Caller, Some(key)) => {
                actor_at(key, self.at) && !matches!(self.phase, Established | Closed)
            }
            (NetActor::Originator, Some(key)) => {
                self.socket.is_some()
                    && actor_at(key, self.started.unwrap_or(self.at))
                    && matches!(
                        self.phase,
                        Established | Failed | Closed | UdpClose | Transfer
                    )
            }
            _ => false,
        };
        let caller = self.actor == NetActor::Caller;
        let peer = c.remote.is_some() && c.direction.is_some();
        let local = c.local.is_some() && c.remote.is_none() && c.direction.is_none();
        // A send or receive without an explicit peer still belongs to its socket.
        let operation = c.remote.is_some() || self.socket.is_some();
        let phase = match (&c.protocol, self.phase) {
            (Protocol::Tcp, Listen) => caller && local,
            (Protocol::Tcp, Accept) => caller && peer && c.direction == Some(Direction::Inbound),
            (Protocol::Tcp, Attempt) => peer && c.direction == Some(Direction::Outbound),
            (Protocol::Tcp, Established | Failed) => peer,
            (Protocol::Tcp, Closed) => peer || local,
            (Protocol::Udp, UdpOpen | UdpClose) => self.socket.is_some() && c.direction.is_none(),
            (Protocol::Udp, UdpBind) => caller && local,
            (Protocol::Udp, UdpSend) => operation && c.direction == Some(Direction::Outbound),
            (Protocol::Udp, UdpReceive) => operation && c.direction == Some(Direction::Inbound),
            (Protocol::Tcp | Protocol::Udp, Transfer) => peer && self.traffic.is_some(),
            _ => false,
        };
        actor
            && phase
            && self.traffic.is_none_or(|t| {
                t.valid()
                    && match (self.phase, t.source) {
                        (UdpSend, ByteSource::Syscall) => {
                            t.received.is_none() && t.received_packets.is_none()
                        }
                        (UdpReceive, ByteSource::Syscall) => {
                            t.sent.is_none() && t.sent_packets.is_none()
                        }
                        (Transfer, ByteSource::Syscall) => self.actor != NetActor::Originator,
                        (
                            Established | Failed | Closed | UdpClose | Transfer,
                            ByteSource::SocketCounter,
                        ) => self.socket.is_some(),
                        _ => false,
                    }
            })
    }
}

/// Boot-scoped evidence. Contains neither DNS names nor display enrichment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRecord {
    /// Agent run that observed this fact.
    pub boot_id: BootId,
    /// Positive, increasing sequence within the run; not a database cursor.
    #[serde(with = "wire::decimal_u64")]
    pub seq: u64,
    /// Original measurement, not derived from history.
    pub fact: NetworkFact,
    /// An actual related event, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<EventKey>,
    /// Verified actor image at observation, never inferred from a later snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<FileId>,
}

impl NetworkRecord {
    /// Check boot-local citations and attribution as well as the measurement.
    pub fn valid(&self) -> bool {
        self.seq != 0
            && self.fact.valid()
            && self.event.is_none_or(|key| key.boot_id == self.boot_id)
            && (self.executable.is_none() || self.fact.process.is_some())
    }
}

/// Observed deltas for one bounded interval of the current run, not lifetime counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBucket {
    /// Start of measured interval.
    pub start: MonoTime,
    /// End of measured interval. Divide by the actual interval for a rate.
    pub end: MonoTime,
    /// Socket lifetime, where available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<SocketKey>,
    /// Peer and transport of the measured activity. An absent peer is unknown
    /// and separate from every known one.
    pub connection: Connection,
    /// Source of a UDP peer, never merged with another. See [`PeerSource`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_source: Option<PeerSource>,
    /// Verified caller only, never the originator of a shared socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessKey>,
    /// Verified image of that caller, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<FileId>,
    /// Deltas, grouped by source. Socket counters require a linked baseline.
    pub traffic: Traffic,
}

impl TrafficBucket {
    /// Only per-operation evidence can attribute traffic to a caller.
    pub fn valid(&self) -> bool {
        let unknown_peer = self.connection.protocol == Protocol::Udp
            && self.connection.direction.is_some()
            && self.socket.is_some()
            && self.traffic.source == ByteSource::Syscall;
        self.start < self.end
            && self.socket.is_none_or(|s| s.valid())
            && matches!(self.connection.protocol, Protocol::Tcp | Protocol::Udp)
            && endpoints(&self.connection)
            && sourced(
                &self.connection,
                self.peer_source,
                self.traffic.source == ByteSource::Syscall,
            )
            && (self.connection.remote.is_some() || unknown_peer)
            && self.process.is_none_or(|key| actor_at(key, self.end))
            && (self.executable.is_none() || self.process.is_some())
            && self.traffic.valid()
            && (self.traffic.source == ByteSource::Syscall
                || (self.socket.is_some() && self.process.is_none()))
    }
}

/// Measured byte subtotals in the current accounting scope, never wire totals.
/// Do not add different sources, pages, or the intervals in [`TrafficBucket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTotal {
    /// Start of this accounting scope, not a claim of uninterrupted coverage.
    pub since: MonoTime,
    /// Most recent included observation, including in-progress seconds.
    pub last: MonoTime,
    /// Socket namespace, not the caller's current namespace.
    #[serde(with = "wire::decimal_u64")]
    pub netns: u64,
    /// TCP or enabled UDP, across peers and sockets in this namespace.
    pub protocol: Protocol,
    /// Successful operations or linked TCP counter deltas, never combined.
    pub source: ByteSource,
    /// Verified operation caller. Absent means unassigned, never the originator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessKey>,
    /// Caller image verified at observation time. Unknown is a separate group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<FileId>,
    /// Bytes sent, absent if not measured.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub sent: Option<u64>,
    /// Bytes received, absent if not measured.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub received: Option<u64>,
    /// A sum saturated or this group could have been evicted earlier.
    /// Always check page losses as well.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

impl TrafficTotal {
    /// Same grouping key within one boot and policy generation.
    pub fn same_group(&self, other: &Self) -> bool {
        self.netns == other.netns
            && self.protocol == other.protocol
            && self.source == other.source
            && self.process == other.process
            && self.executable == other.executable
    }

    fn valid_at(&self, at: MonoTime) -> bool {
        self.since.as_nanos() != 0
            && self.since <= self.last
            && self.last <= at
            && self.netns != 0
            && matches!(self.protocol, Protocol::Tcp | Protocol::Udp)
            && (self.sent.is_some() || self.received.is_some())
            && self.process.is_none_or(|key| actor_at(key, self.last))
            && self
                .executable
                .is_none_or(|id| self.process.is_some() && id.object() != 0)
            && (self.source == ByteSource::Syscall
                || (self.protocol == Protocol::Tcp && self.process.is_none()))
    }
}

/// Transient DNS question or one matched A/AAAA answer. No payload or inferred visit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEvidence {
    /// Observation time of this question or reply, respectively.
    pub at: MonoTime,
    /// Query source, even on replies.
    pub local: SocketAddr,
    /// Query destination, even on replies.
    pub remote: SocketAddr,
    /// Verified socket namespace inode when known.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub netns: Option<u64>,
    /// Canonical lowercase ASCII question, without the root dot.
    pub question: NameText,
    /// Numeric IN question type.
    pub qtype: u16,
    /// Matched address only; omitted on questions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<IpAddr>,
    /// TTL from the matched answer, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<u32>,
    /// Local link expiry, never later than the answer's TTL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<MonoTime>,
    /// Unique observed requester, not a presumed client of a resolver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester: Option<ProcessKey>,
}

impl DnsEvidence {
    /// Check the question, complete answer tuple, address family and expiry bound.
    pub fn valid(&self) -> bool {
        self.at.as_nanos() != 0
            && self.netns != Some(0)
            && self.local.port() != 0
            && self.remote.port() == 53
            && self.local.is_ipv4() == self.remote.is_ipv4()
            && unicast(self.local.ip())
            && unicast(self.remote.ip())
            && valid_question_name(&self.question)
            && self.qtype != 0
            && self
                .requester
                .is_none_or(|key| self.netns.is_some() && actor_at(key, self.at))
            && match (self.answer, self.ttl_s, self.expires) {
                (None, None, None) => true,
                (Some(ip), Some(ttl), Some(end)) => {
                    self.netns.is_some()
                        && unicast(ip)
                        && matches!((self.qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)))
                        && end > self.at
                        && end.as_nanos() - self.at.as_nanos() <= u64::from(ttl) * 1_000_000_000
                }
                _ => false,
            }
    }

    /// Whether still usable now. Never retain even a long-lived answer beyond five minutes.
    pub fn valid_at(&self, now: MonoTime) -> bool {
        self.valid()
            && self.at <= now
            && now.as_nanos() - self.at.as_nanos() < 300_000_000_000
            && self.expires.is_none_or(|end| now < end)
    }
}

/// Display-only local snapshot match. Never an indicator or identity claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerContext {
    /// Canonical peer address.
    pub peer: IpAddr,
    /// Network address of the matched prefix.
    pub prefix: IpAddr,
    /// CIDR prefix length.
    pub prefix_len: u8,
    /// Local dataset label, not a lookup URL.
    pub source: NameText,
    /// Immutable local generation.
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// Trusted publication time of this generation.
    pub published: WallTime,
    /// Generation expiry, checked at lookup.
    pub expires: WallTime,
    /// Country name, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<NameText>,
    /// Two-letter uppercase country code, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<NameText>,
    /// Autonomous system number, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// ASN organization, not the service operator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<NameText>,
}

impl PeerContext {
    /// Structural checks only. Source approval and special-use exclusions belong at lookup.
    pub fn valid_at(&self, now: WallTime) -> bool {
        let label = |s: &NameText| {
            !s.is_truncated()
                && !s.is_empty()
                && s.as_str().is_some_and(|s| !s.chars().any(char::is_control))
        };
        let bits = self.prefix_len;
        let matches = match (self.peer, self.prefix) {
            (IpAddr::V4(peer), IpAddr::V4(prefix)) if bits <= 32 => {
                peer.to_bits() & !(u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0))
                    == prefix.to_bits()
            }
            (IpAddr::V6(peer), IpAddr::V6(prefix)) if bits <= 128 => {
                peer.to_bits() & !(u128::MAX.checked_shr(u32::from(bits)).unwrap_or(0))
                    == prefix.to_bits()
            }
            _ => false,
        };
        matches
            && unicast(self.peer)
            && self.peer == self.peer.to_canonical()
            && self.published <= now
            && now < self.expires
            && label(&self.source)
            && self.country.as_ref().is_none_or(label)
            && self.organization.as_ref().is_none_or(label)
            && self.country_code.as_ref().is_none_or(|code| {
                !code.is_truncated()
                    && code.len() == 2
                    && code.as_bytes().iter().all(u8::is_ascii_uppercase)
            })
            && self.asn != Some(0)
            && (self.organization.is_none() || self.asn.is_some())
            && (self.country.is_some() || self.country_code.is_some() || self.asn.is_some())
    }
}

closed_enum! {
    /// An informational pattern of one process, never a verdict or an alert.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    ActivityKind {
        /// First outbound contact with this address by this process, in this
        /// namespace, while the detector remembered it. Not a first contact
        /// by the host: memory starts with the agent and lasts 30 minutes.
        FirstPeer => "first_peer",
        /// Outbound operations at similar intervals. Polling and keepalives
        /// look the same.
        Periodic => "periodic",
    }
}

/// How long the detector, and so a [`NetworkActivity`], is kept.
pub const NETWORK_ACTIVITY_NS: u64 = 30 * 60 * 1_000_000_000;

/// Transient, current-run activity. Never stored, scored or an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkActivity {
    /// What was seen.
    pub kind: ActivityKind,
    /// The first contact, or the latest of the similar operations.
    pub at: MonoTime,
    /// Display time of the same operation.
    pub wall: WallTime,
    /// Verified caller. Patterns are never compared across processes.
    pub process: ProcessKey,
    /// Verified image of that caller at the operation, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<FileId>,
    /// Socket network namespace inode.
    #[serde(with = "wire::decimal_u64")]
    pub netns: u64,
    /// Transport of the outbound operation.
    pub protocol: Protocol,
    /// Destination of a TCP attempt or UDP send, not proof of a reply.
    pub peer: SocketAddr,
    /// Source of a UDP peer. See [`PeerSource`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_source: Option<PeerSource>,
    /// First operation of a periodic run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<MonoTime>,
    /// Reference interval of a periodic run; the others are within 5%.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub interval_ns: Option<u64>,
    /// Operations in the periodic run so far.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<u32>,
    /// More entries of this process and kind that are not listed. The same
    /// on each of its rows, so never sum it.
    #[serde(default, with = "wire::decimal_u64", skip_serializing_if = "zero")]
    pub omitted: u64,
    /// The process reached the detector's peer limit: `omitted` is a minimum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes a reference"
)]
fn zero(n: &u64) -> bool {
    *n == 0
}

impl NetworkActivity {
    /// Check the fields of the kind, and whether it is still remembered.
    pub fn valid_at(&self, now: MonoTime) -> bool {
        let periodic = match (self.started, self.interval_ns, self.samples) {
            (None, None, None) => false,
            (Some(start), Some(1..), Some(2..)) if start.as_nanos() != 0 && start < self.at => true,
            _ => return false,
        };
        periodic == (self.kind == ActivityKind::Periodic)
            && self.at <= now
            && now.as_nanos() - self.at.as_nanos() < NETWORK_ACTIVITY_NS
            && actor_at(self.process, self.at)
            && self.netns != 0
            && self.peer.port() != 0
            && unicast(self.peer.ip())
            && match self.protocol {
                Protocol::Tcp => self.peer_source.is_none(),
                Protocol::Udp => true,
                _ => false,
            }
    }
}

/// Parameters of the read-only `network.list`. Omit both for the newest full page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkParams {
    /// Positive exclusive continuation from the preceding page.
    #[serde(
        serialize_with = "wire::opt_decimal_u64::serialize",
        deserialize_with = "before",
        skip_serializing_if = "Option::is_none"
    )]
    pub before: Option<u64>,
    /// Maximum records, 1 through 64.
    #[serde(deserialize_with = "limit")]
    pub limit: u16,
}

impl Default for NetworkParams {
    fn default() -> Self {
        Self {
            before: None,
            limit: 64,
        }
    }
}

impl NetworkParams {
    /// Check locally constructed requests before use.
    pub fn valid(&self) -> bool {
        self.before != Some(0) && self.limit != 0 && usize::from(self.limit) <= NETWORK_PAGE_SIZE
    }
}

fn before<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let value = wire::decimal_u64::deserialize(d)?;
    if value == 0 {
        return Err(de::Error::custom("expected a positive network cursor"));
    }
    Ok(Some(value))
}

fn limit<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let value = u16::deserialize(d)?;
    if value == 0 || usize::from(value) > NETWORK_PAGE_SIZE {
        return Err(de::Error::custom("expected a network limit from 1 to 64"));
    }
    Ok(value)
}

/// Effective opt-ins for this stream, not proof of attachment or delivery.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCoverage {
    /// New socket evidence enabled.
    pub enabled: bool,
    /// UDP operation evidence enabled in addition to socket monitoring.
    pub udp: bool,
    /// Transient DNS enabled in addition to UDP.
    pub dns: bool,
    /// Byte and packet accounting enabled.
    pub accounting: bool,
    /// Audit detection enabled.
    pub detection: bool,
    /// Effective persistent retention in milliseconds; zero means memory only.
    pub history_ms: u32,
    /// No evidence accessible while paused.
    pub paused: bool,
    /// Per-source state, reason and last successful check age, if known.
    pub checks: List<CoverageCheck, 16>,
}

impl From<&Config> for NetworkCoverage {
    fn from(config: &Config) -> Self {
        let agent = config.agent();
        if !agent.network_monitor {
            return Self::default();
        }
        Self {
            enabled: true,
            udp: agent.udp_monitor,
            dns: agent.udp_monitor && agent.dns_queries,
            accounting: agent.network_accounting,
            detection: agent.network_detection,
            history_ms: config.store().network_history_ms.get(),
            ..Self::default()
        }
    }
}

impl NetworkCoverage {
    /// Intersect with an accepted file immediately, never expand scope until restart.
    /// On `true`, invalidate queues, caches and continuations before serving another read.
    pub fn restrict(&mut self, requested: &Config) -> bool {
        let file = Self::from(requested);
        let changed = (self.enabled && !file.enabled)
            || (self.udp && !file.udp)
            || (self.dns && !file.dns)
            || (self.accounting && !file.accounting)
            || (self.detection && !file.detection)
            || self.history_ms > file.history_ms;
        if changed {
            self.enabled &= file.enabled;
            self.udp &= file.udp;
            self.dns &= file.dns;
            self.accounting &= file.accounting;
            self.detection &= file.detection;
            self.history_ms = self.history_ms.min(file.history_ms);
            self.checks = List::new();
        }
        changed
    }
}

/// Losses in this scope. A missing count is unknown, not zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGaps {
    /// A continuation was lost to rotation, retention or a scope change.
    pub cursor_lost: bool,
    /// Socket associations missed or refused.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub tracking: Option<u64>,
    /// Kernel ring losses.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub ring: Option<u64>,
    /// Rejected or unreadable records.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub invalid: Option<u64>,
    /// Worker admission losses.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub queue: Option<u64>,
    /// Memory history omissions.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub history: Option<u64>,
    /// Accounting gaps, including lost baselines.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub traffic: Option<u64>,
    /// Lost or ambiguous DNS evidence.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub dns: Option<u64>,
    /// Persistent history losses.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub store: Option<u64>,
    /// Activity dropped for other processes or refused as too old. Entries
    /// beyond the limit of one process are in its `omitted` instead.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub activity: Option<u64>,
}

/// One host packet group. No socket, process, port or delivery inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketPeer {
    /// Remote unicast IP, relative to the host interface.
    pub peer: IpAddr,
    /// Host interface index, including the zone for link-local addresses.
    pub ifindex: u32,
    /// Observed direction, not connection initiation.
    pub direction: Direction,
    /// IPv4 protocol or IPv6 next header, not an application protocol.
    pub protocol: u8,
    /// ICMP type and code, only for ICMP or ICMPv6.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp: Option<[u8; 2]>,
    /// Observed host packets, not a wire count (offload can change it).
    #[serde(with = "wire::decimal_u64")]
    pub count: u64,
}

impl PacketPeer {
    /// Only fixed IP headers. No IPv6 extension-chain or fragment inference.
    pub fn valid(&self, udp: bool) -> bool {
        let v4 = self.peer.is_ipv4();
        self.count != 0
            && (1..=i32::MAX.unsigned_abs()).contains(&self.ifindex)
            && self.peer.to_canonical() == self.peer
            && unicast(self.peer)
            && !matches!(self.peer, IpAddr::V4(ip) if !(1..224).contains(&ip.octets()[0]))
            && (!self.peer.is_loopback() || self.direction == Direction::Outbound)
            && match self.protocol {
                1 => v4 && self.icmp.is_some(),
                58 => !v4 && self.icmp.is_some(),
                17 => udp && self.icmp.is_none(),
                0 | 43 | 44 | 59 | 60 | 135 | 139 | 140 | 255 => false,
                _ => self.icmp.is_none(),
            }
    }

    /// Group identity excludes the measurement.
    pub fn same_group(&self, other: &Self) -> bool {
        *self
            == Self {
                count: self.count,
                ..*other
            }
    }
}

/// Nonpersistent host packet counters in one fixed, verified window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketWindow {
    /// Start of this collection interval, on the boot clock.
    pub since: MonoTime,
    /// Most recent completed drain and locality check, not packet time.
    pub checked: MonoTime,
    /// At least one local endpoint could not be verified and was excluded.
    pub partial: bool,
    /// Kernel packet-socket drops reported in this window.
    #[serde(with = "wire::decimal_u64")]
    pub kernel_dropped: u64,
    /// Received but rejected during validation.
    #[serde(with = "wire::decimal_u64")]
    pub rejected: u64,
    /// Valid packets omitted because the group or count limit was reached.
    #[serde(with = "wire::decimal_u64")]
    pub omitted: u64,
    /// One row per interface, peer, direction, protocol and ICMP type/code.
    pub peers: List<PacketPeer, NETWORK_PAGE_SIZE>,
}

impl PacketWindow {
    /// Exclusive end of both the measurement and its freshness proof.
    pub fn expires(&self) -> u64 {
        self.since
            .as_nanos()
            .saturating_add(60_000_000_000)
            .min(self.checked.as_nanos().saturating_add(5_000_000_000))
    }

    /// Measured losses only; this is never proof of wire completeness.
    pub fn loss(&self) -> bool {
        self.kernel_dropped != 0 || self.rejected != 0 || self.omitted != 0
    }

    fn valid_at(&self, now: MonoTime, udp: bool) -> bool {
        let peers = self.peers.items();
        self.since.as_nanos() != 0
            && self.since <= self.checked
            && self.checked <= now
            && now.as_nanos() < self.expires()
            && !self.peers.is_truncated()
            && peers.iter().enumerate().all(|(i, peer)| {
                peer.valid(udp) && !peers[..i].iter().any(|other| peer.same_group(other))
            })
    }
}

/// One immutable network snapshot. Never feed these lists back into detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPage {
    /// Current agent boot, including when reading earlier retained records.
    pub boot_id: BootId,
    /// Current boot clock at the snapshot.
    pub at: MonoTime,
    /// Wall clock at the snapshot, for cross-run expiry only.
    pub wall: WallTime,
    /// Policy generation. Invalidate cached pages and cursors when this or the boot changes.
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// Exclusive cursor for older records, absent at end. Opaque for durable history.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_before: Option<u64>,
    /// Newest first by admission, not necessarily by occurrence.
    pub records: List<NetworkRecord, NETWORK_PAGE_SIZE>,
    /// Current-run accounting window, independent of the record cursor.
    pub traffic: List<TrafficBucket, NETWORK_PAGE_SIZE>,
    /// Current-scope subtotals, independent of the cursor. Missing means
    /// unavailable, empty means no bytes measured in this scope yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totals: Option<List<TrafficTotal, NETWORK_PAGE_SIZE>>,
    /// Unexpired current-run names, never persistent history.
    pub dns: List<DnsEvidence, NETWORK_PAGE_SIZE>,
    /// Optional display-only matches by peer. Absent without an approved source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<List<PeerContext, NETWORK_PAGE_SIZE>>,
    /// Current-run patterns, newest first, independent of the record cursor.
    /// Only with detection on: absent means not available, empty nothing seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<List<NetworkActivity, NETWORK_PAGE_SIZE>>,
    /// Current host packet metadata, only with a current packet coverage check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets: Option<PacketWindow>,
    /// Policy and source evidence.
    pub coverage: NetworkCoverage,
    /// Measured losses, not a guarantee of completeness.
    pub gaps: NetworkGaps,
}

impl NetworkPage {
    fn packets_valid(&self) -> bool {
        let scope = &self.coverage;
        let mut checks = scope
            .checks
            .items()
            .iter()
            .filter(|c| c.name.as_str() == "network_packets");
        let first = checks.next();
        if checks.next().is_some() {
            return false;
        }
        let state = first.map(|c| c.state.as_str());
        match &self.packets {
            None => !matches!(state, Some("live" | "degraded")),
            Some(window) => {
                scope.enabled
                    && !scope.paused
                    && state
                        == Some(if window.loss() || window.partial {
                            "degraded"
                        } else {
                            "live"
                        })
                    && window.valid_at(self.at, scope.udp)
            }
        }
    }

    /// Validate scope, timestamps, lists and record order before display.
    pub fn valid(&self) -> bool {
        let scope = &self.coverage;
        let rows = self.records.items();
        if self.at.as_nanos() == 0
            || self.records.is_truncated()
            || self.traffic.is_truncated()
            || self.dns.is_truncated()
            || scope.checks.is_truncated()
            || !self.packets_valid()
            || scope.history_ms > NetworkHistoryMs::MAX
            || (scope.dns && !scope.udp)
            || (!scope.enabled
                && (scope.udp || scope.accounting || scope.detection || scope.history_ms != 0))
            || self.next_before.is_some_and(|n| {
                n == 0
                    || rows.is_empty()
                    || self.gaps.cursor_lost
                    || (scope.history_ms == 0 && rows.last().is_none_or(|r| r.seq != n))
            })
        {
            return false;
        }
        if !scope.enabled || scope.paused {
            return rows.is_empty()
                && self.traffic.items().is_empty()
                && self.totals.is_none()
                && self.dns.items().is_empty()
                && self.context.is_none()
                && self.activity.is_none();
        }
        let within_scope = |c: &Connection| scope.udp || c.protocol != Protocol::Udp;
        rows.iter().enumerate().all(|(i, r)| {
            let current = r.boot_id == self.boot_id;
            let retained = if scope.history_ms == 0 {
                current
            } else {
                self.wall
                    .as_unix_nanos()
                    .checked_sub(r.fact.wall.as_unix_nanos())
                    .is_some_and(|age| age < u64::from(scope.history_ms) * 1_000_000)
            };
            retained
                && (!current || r.fact.at <= self.at)
                && r.valid()
                && within_scope(&r.fact.connection)
                && (scope.accounting || r.fact.traffic.is_none())
                && rows[..i]
                    .iter()
                    .all(|prev| prev.boot_id != r.boot_id || prev.seq > r.seq)
        }) && self.traffic.items().iter().all(|b| {
            scope.accounting && b.valid() && b.end <= self.at && within_scope(&b.connection)
        }) && self.totals.as_ref().is_none_or(|list| {
            let totals = list.items();
            scope.accounting
                && !list.is_truncated()
                && totals.iter().enumerate().all(|(i, t)| {
                    t.valid_at(self.at)
                        && (scope.udp || t.protocol != Protocol::Udp)
                        && totals[..i]
                            .iter()
                            .all(|other| t.since == other.since && !t.same_group(other))
                })
        }) && self
            .dns
            .items()
            .iter()
            .all(|d| scope.dns && d.valid_at(self.at))
            && self.context.as_ref().is_none_or(|items| {
                !items.is_truncated()
                    && items.items().iter().all(|item| {
                        item.valid_at(self.wall)
                            && rows.iter().any(|r| {
                                r.fact
                                    .connection
                                    .remote
                                    .is_some_and(|peer| peer.ip().to_canonical() == item.peer)
                            })
                    })
            })
            && self.activity.as_ref().is_none_or(|list| {
                let rows = list.items();
                scope.detection
                    && !list.is_truncated()
                    && rows.iter().enumerate().all(|(i, a)| {
                        a.valid_at(self.at)
                            && (scope.udp || a.protocol != Protocol::Udp)
                            && rows[..i].iter().all(|prev| {
                                prev.at >= a.at
                                    && ((prev.process, prev.kind) != (a.process, a.kind)
                                        || (prev.omitted, prev.incomplete)
                                            == (a.omitted, a.incomplete))
                            })
                    })
            })
    }

    /// Check a continuation against the last validated page. A lost cursor requires a fresh read.
    pub fn continues(&self, previous: &Self, params: &NetworkParams) -> bool {
        params.before.is_some()
            && params.before == previous.next_before
            && self.boot_id == previous.boot_id
            && self.generation == previous.generation
            && self.at >= previous.at
            && self.coverage.enabled
            && !self.coverage.paused
            && !self.gaps.cursor_lost
            && self.valid_for(params)
            && self.records.items().iter().all(|r| {
                previous
                    .records
                    .items()
                    .iter()
                    .all(|prev| prev.boot_id != r.boot_id || prev.seq > r.seq)
            })
    }

    /// Also enforce the requested size and forward progress of an exclusive cursor.
    pub fn valid_for(&self, params: &NetworkParams) -> bool {
        params.valid()
            && self.valid()
            && self.records.items().len() <= usize::from(params.limit)
            && params.before.is_none_or(|before| {
                self.next_before.is_none_or(|n| n < before)
                    && (self.coverage.history_ms != 0
                        || self.records.items().iter().all(|r| r.seq < before))
            })
    }
}
