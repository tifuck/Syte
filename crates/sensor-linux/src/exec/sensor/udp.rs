//! Optional UDP socket evidence. This ring never enters the process queue
//! or the packet sampler. No caller is inferred from a previous operation.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::fentry::FEntryLink;
use aya::programs::fexit::FExitLink;
use aya::programs::{FEntry, FExit};
use aya::{Btf, Ebpf};
use syte_common::{
    ByteSource, Connection, Direction, MonoTime, NetActor, NetPhase, NetworkFact, PeerSource,
    ProcessKey, Protocol, SendError, SocketKey, Traffic, WallTime,
};
use syte_sensor_linux_ebpf::{
    connect::{AF_INET, AF_INET6},
    udp::{
        ACCOUNTING, ACTIVE, BIND, DNS_LENGTHS, OPEN, PEER_CONNECTED, PEER_MESSAGE, RECEIVE,
        RELEASE, SEND, UdpRecord, counts,
    },
};

use super::{Clock, ExecCounters, ExecSensor, sum};
use crate::procfs::start_ns_from_boottime;

/// Maximum ring records examined per process-reader pass, including rejects.
pub const BATCH: usize = 32;

/// Grace period for a preempted or delayed hook. Not a hard deadline:
/// a record observed after this watermark invalidates previous proof.
const IN_FLIGHT: u64 = 500_000_000;

/// Program and target names, in order of the bits in [`Snapshot`].
pub const HOOKS: [(&str, &str); 10] = [
    ("udp4_open", "inet_create"),
    ("udp4_bind", "inet_bind"),
    ("udp4_send", "inet_sendmsg"),
    ("udp4_recv", "inet_recvmsg"),
    ("udp4_release", "inet_release"),
    ("udp6_open", "inet6_create"),
    ("udp6_bind", "inet6_bind"),
    ("udp6_send", "inet6_sendmsg"),
    ("udp6_recv", "inet6_recvmsg"),
    ("udp6_release", "inet6_release"),
];
const ALL: u64 = (1 << HOOKS.len()) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Successful protocol creation, not a guarantee of fd installation.
    Open,
    Bind,
    Send,
    Receive,
    /// Final socket release started. Not an individual close(2) result.
    Release,
}

/// Evidence at a socket operation, not wire traffic or delivery. The local
/// endpoint is the socket's bind snapshot (possibly wildcard). The remote is
/// the peer supplied or returned with this message or, without one, the
/// destination of the connected socket; `peer_source` tells which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFacts {
    pub at: MonoTime,
    pub wall: WallTime,
    pub operation: Operation,
    pub netns: u64,
    pub cookie: u64,
    pub process: Option<ProcessKey>,
    pub cgroup: Option<u64>,
    pub ipv6_socket: bool,
    pub connection: Connection,
    pub peer_source: Option<PeerSource>,
    /// One measured return, including zero. None without accounting.
    pub bytes: Option<u64>,
}

fn endpoint(family: u16, addr: [u8; 16], port: u16, scope: u32) -> SocketAddr {
    let ip = if family == AF_INET {
        IpAddr::from([addr[0], addr[1], addr[2], addr[3]])
    } else {
        IpAddr::V6(Ipv6Addr::from(addr)).to_canonical()
    };
    let mut addr = SocketAddr::new(ip, port);
    if let SocketAddr::V6(v6) = &mut addr {
        v6.set_scope_id(scope);
    }
    addr
}

impl UdpFacts {
    /// Convert only evidence the common protocol can express. A bind is
    /// not an open, and an operation without any known peer keeps it absent.
    pub fn into_network(self) -> Option<NetworkFact> {
        const UDP_TAG: u64 = 1 << 63;
        if self.cookie == 0 || self.cookie >= UDP_TAG || self.wall.as_unix_nanos() == 0 {
            return None;
        }
        let phase = match self.operation {
            Operation::Open => NetPhase::UdpOpen,
            Operation::Bind => NetPhase::UdpBind,
            Operation::Send => NetPhase::UdpSend,
            Operation::Receive => NetPhase::UdpReceive,
            Operation::Release => NetPhase::UdpClose,
        };
        let mut connection = self.connection;
        if let (Some(local), Some(peer)) = (connection.local, connection.remote)
            && local.is_ipv6()
            && local.ip().is_unspecified()
            && peer.is_ipv4()
        {
            // A dual-stack wildcard is not a measured IPv4 source.
            connection.local = None;
        }
        let fact = NetworkFact {
            at: self.at,
            wall: self.wall,
            phase,
            socket: Some(SocketKey {
                netns: self.netns,
                lifetime: UDP_TAG | self.cookie,
            }),
            connection,
            peer_source: self.peer_source,
            actor: if self.operation == Operation::Release {
                NetActor::Unknown
            } else {
                NetActor::Caller
            },
            process: self.process,
            cgroup: self.cgroup,
            ifindex: None,
            started: None,
            errno: None,
            traffic: self.bytes.map(|bytes| Traffic {
                source: ByteSource::Syscall,
                sent: (self.operation == Operation::Send).then_some(bytes),
                received: (self.operation == Operation::Receive).then_some(bytes),
                sent_packets: None,
                received_packets: None,
            }),
        };
        fact.valid().then_some(fact)
    }

    fn from_record(r: UdpRecord, clock: &Clock) -> Option<Self> {
        let (operation, direction) = match r.operation {
            OPEN => (Operation::Open, None),
            BIND => (Operation::Bind, None),
            SEND => (Operation::Send, Some(Direction::Outbound)),
            RECEIVE => (Operation::Receive, Some(Direction::Inbound)),
            RELEASE => (Operation::Release, None),
            _ => return None,
        };
        Some(Self {
            at: MonoTime::from_nanos(r.at_ns),
            wall: clock.network_wall(r.at_ns)?,
            operation,
            netns: u64::from(r.netns),
            cookie: r.cookie,
            process: (r.tgid != 0)
                .then(|| ProcessKey::new(r.tgid, start_ns_from_boottime(r.start_boottime_ns))),
            cgroup: (r.cgroup != 0).then_some(r.cgroup),
            ipv6_socket: r.family == AF_INET6,
            connection: Connection {
                protocol: Protocol::Udp,
                direction,
                local: (r.local_port != 0).then(|| endpoint(r.family, r.local, r.local_port, 0)),
                remote: (r.remote_family != 0)
                    .then(|| endpoint(r.remote_family, r.remote, r.remote_port, r.remote_scope)),
            },
            peer_source: match r.peer {
                PEER_MESSAGE => Some(PeerSource::Message),
                PEER_CONNECTED => Some(PeerSource::ConnectedSocket),
                _ => None,
            },
            bytes: (r.measured == 1).then_some(u64::from(r.bytes)),
        })
    }
}

pub(super) struct Sink {
    accounting: bool,
    active: Box<dyn Fn() -> bool + Send>,
    publish: Box<dyn Fn(UdpFacts) -> Result<bool, SendError> + Send>,
}

impl Sink {
    pub(super) fn network(tx: SyncSender<NetworkFact>, accounting: bool) -> Self {
        Self {
            accounting,
            active: Box::new(|| true),
            publish: Box::new(move |facts| {
                let Some(fact) = facts.into_network() else {
                    return Ok(false);
                };
                match tx.try_send(fact) {
                    Ok(()) => Ok(true),
                    Err(TrySendError::Full(_)) => Err(SendError::Full),
                    Err(TrySendError::Disconnected(_)) => Err(SendError::Closed),
                }
            }),
        }
    }

    fn enabled(&self, c: &Counters) -> bool {
        !c.revoked.load(Ordering::Acquire) && (self.active)()
    }
}

impl ExecSensor {
    /// Explicit opt-in to raw UDP facts including operation byte counts.
    /// Both callbacks run on the process reader and must
    /// not block. Use a generation check and try_send; invalidate the
    /// consumer separately on scope changes. Inactivity or a closed sink
    /// detaches UDP and discards its backlog until the next sensor start.
    pub fn with_udp(
        mut self,
        active: impl Fn() -> bool + Send + 'static,
        publish: impl Fn(UdpFacts) -> Result<(), SendError> + Send + 'static,
    ) -> Self {
        self.udp = Some(Sink {
            accounting: true,
            active: Box::new(active),
            publish: Box::new(move |facts| publish(facts).map(|()| true)),
        });
        self
    }
}

#[derive(Debug, Default)]
pub(super) struct Counters {
    revoked: AtomicBool,
    unrepresented: AtomicU64,
    attached: AtomicU64,
    failed: AtomicU64,
    kernel: [AtomicU64; counts::LEN as usize],
    /// Boot times of [`Snapshot::drained`] and [`Snapshot::sampled`].
    drained: AtomicU64,
    sampled: AtomicU64,
    late: AtomicU64,
    /// An accounting opt-out at runtime.
    totals_revoked: AtomicBool,
    lengths: AtomicBool,
    /// Whether `lengths` was ever set: such records may still be in the ring.
    had_lengths: AtomicBool,
    hidden_sends: AtomicU64,
    count_read_failed: AtomicU64,
    malformed: AtomicU64,
    unknown_peer: AtomicU64,
    forwarded: AtomicU64,
    rejected: AtomicU64,
    backlog_unknown: AtomicU64,
}

/// Zero attached and failed masks means no hook was tried or all successful
/// links have stopped. Neither attachment nor zero losses proves coverage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub revoked: bool,
    /// Valid raw records that cannot be represented on the selected sink,
    /// such as a multicast endpoint on the common sink; not queue losses.
    pub unrepresented: u64,
    pub attached: u64,
    pub failed: u64,
    pub ring_lost: u64,
    pub unreadable: u64,
    pub worker: u64,
    pub excluded: u64,
    pub count_read_failed: u64,
    pub malformed: u64,
    /// Sends and receives without any peer, also counted by outcome.
    pub unknown_peer: u64,
    /// Sends the sink could not represent whose message named no peer, so
    /// even their destination is uncertain.
    pub hidden_sends: u64,
    pub forwarded: u64,
    pub rejected: u64,
    /// Records discovered at or before a previously completed watermark.
    /// Still offered normally; not queue losses.
    pub late: u64,
    /// Includes `late`: each increase invalidates earlier DNS caller proof.
    pub backlog_unknown: u64,
    /// The ring was empty after this boot time; everything read before is
    /// counted by outcome above and has already been offered to the sink.
    pub drained: Option<u64>,
    /// Every kernel count above was read after this boot time.
    pub sampled: Option<u64>,
}

impl Snapshot {
    /// Provisional completion time. Before relying on it compare loss and
    /// `backlog_unknown` counts with the earlier snapshot. A late record can
    /// disprove an earlier watermark, even when its delivery succeeds.
    pub fn complete_through(&self) -> Option<u64> {
        self.drained?.min(self.sampled?).checked_sub(IN_FLIGHT)
    }
}

impl Counters {
    fn totals(&self, sink: &Sink) -> bool {
        sink.accounting && !self.totals_revoked.load(Ordering::Acquire)
    }

    fn policy(&self, sink: &Sink) -> u32 {
        if self.totals(sink) {
            ACTIVE | ACCOUNTING
        } else if self.lengths.load(Ordering::Acquire) {
            ACTIVE | DNS_LENGTHS
        } else {
            ACTIVE
        }
    }
}

impl ExecCounters {
    /// Revoke UDP for this run. Also invalidate the consumer's queue;
    /// a send already in progress can race this gate.
    pub fn disable_udp(&self) {
        self.udp.revoked.store(true, Ordering::Release);
    }

    /// Stop byte totals for this run, also in the programs at the reader's
    /// next pass. DNS send lengths have a separate, narrower permission.
    pub fn disable_udp_accounting(&self) {
        self.udp.totals_revoked.store(true, Ordering::Release);
    }

    /// Without accounting, measure only to report the length of sends to port
    /// 53, which identify a DNS question. Every other count is dropped before
    /// the sink. Takes effect at start or at the reader's next pass.
    pub fn set_dns_lengths(&self, wanted: bool) {
        self.udp.had_lengths.fetch_or(wanted, Ordering::Release);
        self.udp.lengths.store(wanted, Ordering::Release);
    }

    pub fn udp(&self) -> Snapshot {
        let c = &self.udp;
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        // Before the counts they vouch for. Later counts do no harm.
        let stamp = |n: &AtomicU64| Some(n.load(Ordering::Acquire)).filter(|&t| t != 0);
        let (drained, sampled) = (stamp(&c.drained), stamp(&c.sampled));
        let [lost, unreadable, worker, excluded] = &c.kernel;
        let late = get(&c.late);
        let revoked = c.revoked.load(Ordering::Acquire);
        Snapshot {
            revoked,
            unrepresented: get(&c.unrepresented),
            attached: if revoked {
                0
            } else {
                c.attached.load(Ordering::Acquire)
            },
            failed: get(&c.failed),
            ring_lost: get(lost),
            unreadable: get(unreadable),
            worker: get(worker),
            excluded: get(excluded),
            count_read_failed: get(&c.count_read_failed),
            malformed: get(&c.malformed),
            unknown_peer: get(&c.unknown_peer),
            hidden_sends: get(&c.hidden_sends),
            forwarded: get(&c.forwarded),
            rejected: get(&c.rejected),
            late,
            backlog_unknown: get(&c.backlog_unknown).saturating_add(late),
            drained,
            sampled,
        }
    }
}

#[derive(Default)]
struct Links {
    release: Vec<FEntryLink>,
    success: Vec<FExitLink>,
}

impl Links {
    fn attach(&mut self, ebpf: &mut Ebpf, btf: &Btf, name: &str, target: &str) -> Option<()> {
        let program = ebpf.program_mut(name)?;
        if target.ends_with("_release") {
            let probe: &mut FEntry = program.try_into().ok()?;
            probe.load(target, btf).ok()?;
            let link = probe.attach().ok()?;
            self.release.push(probe.take_link(link).ok()?);
        } else {
            let probe: &mut FExit = program.try_into().ok()?;
            probe.load(target, btf).ok()?;
            let link = probe.attach().ok()?;
            self.success.push(probe.take_link(link).ok()?);
        }
        Some(())
    }
}

pub(super) struct Reader<'a> {
    policy: Array<MapData, u32>,
    flags: u32,
    ring: RingBuf<MapData>,
    counts: PerCpuArray<MapData, u64>,
    links: Links,
    sink: &'a Sink,
    counters: &'a Counters,
}

impl<'a> Reader<'a> {
    pub(super) fn enable(
        ebpf: Option<&mut Ebpf>,
        sink: &'a Sink,
        counters: &'a Counters,
    ) -> Option<Self> {
        if !sink.enabled(counters) {
            return None;
        }
        counters.failed.store(ALL, Ordering::Relaxed);
        let ebpf = ebpf?;
        let ring = RingBuf::try_from(ebpf.take_map("UDP_EVENTS")?).ok()?;
        let counts = PerCpuArray::try_from(ebpf.take_map("UDP_COUNTS")?).ok()?;
        let mut policy = Array::<MapData, u32>::try_from(ebpf.take_map("UDP_POLICY")?).ok()?;
        if counts.len() != counts::LEN || policy.len() != 1 {
            return None;
        }
        let btf = Btf::from_sys_fs().ok()?;
        let mut links = Links::default();
        let mut attached = 0;
        for (i, (name, target)) in HOOKS.iter().enumerate() {
            if !sink.enabled(counters) {
                counters.failed.store(0, Ordering::Relaxed);
                return None;
            }
            if links.attach(ebpf, &btf, name, target).is_some() {
                attached |= 1 << i;
            }
        }
        if attached == 0 || !sink.enabled(counters) {
            return None;
        }
        let flags = counters.policy(sink);
        policy.set(0, &flags, 0).ok()?;
        counters.failed.store(ALL ^ attached, Ordering::Relaxed);
        counters.attached.store(attached, Ordering::Release);
        Some(Self {
            policy,
            flags,
            ring,
            counts,
            links,
            sink,
            counters,
        })
    }

    pub(super) fn sample(&self) {
        let at = Clock::boot_ns();
        let mut complete = true;
        for (index, counter) in (0..counts::LEN).zip(&self.counters.kernel) {
            match sum(&self.counts, index) {
                Some(value) => counter.store(value, Ordering::Relaxed),
                None => {
                    complete = false;
                    ExecCounters::add(&self.counters.count_read_failed, 1);
                }
            }
        }
        if let Some(at) = at.filter(|_| complete) {
            self.counters.sampled.store(at, Ordering::Release);
        }
    }

    pub(super) fn drain(reader: &mut Option<Self>) -> bool {
        let Some(r) = reader else { return false };
        let flags = r.counters.policy(r.sink);
        if flags != r.flags {
            // Never leave a broader measurement permission running while
            // dropping its results only at the sink. Drop detaches all links.
            if r.policy.set(0, &flags, 0).is_err() {
                ExecCounters::add(&r.counters.backlog_unknown, 1);
                *reader = None;
                return false;
            }
            r.flags = flags;
        }
        match drain(
            || r.ring.next().map(|item| UdpRecord::decode(&item)),
            r.sink,
            r.counters,
        ) {
            Some(full) => full,
            None => {
                *reader = None;
                false
            }
        }
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.counters.attached.store(0, Ordering::Release);
        if self.policy.set(0, &0, 0).is_err() {
            ExecCounters::add(&self.counters.backlog_unknown, 1);
        }
        self.links.release.clear();
        self.links.success.clear();
        self.sample();
        if self.ring.next().is_some() {
            ExecCounters::add(&self.counters.backlog_unknown, 1);
        }
    }
}

/// None stops UDP only. Rejected or malformed records still spend quota.
fn drain(
    mut next: impl FnMut() -> Option<Option<UdpRecord>>,
    sink: &Sink,
    c: &Counters,
) -> Option<bool> {
    for _ in 0..BATCH {
        if !sink.enabled(c) {
            return None;
        }
        let before = Clock::boot_ns();
        let Some(record) = next() else {
            if let Some(at) = before {
                c.drained.store(at, Ordering::Release);
            }
            return Some(false);
        };
        let through = c
            .drained
            .load(Ordering::Acquire)
            .min(c.sampled.load(Ordering::Acquire))
            .saturating_sub(IN_FLIGHT);
        if record.is_some_and(|r| r.at_ns <= through) {
            ExecCounters::add(&c.late, 1);
        }
        let expected = sink.accounting || c.had_lengths.load(Ordering::Acquire);
        let Some(mut facts) = record
            .filter(|r| expected || r.measured == 0)
            .and_then(|r| UdpFacts::from_record(r, &Clock::now()))
        else {
            ExecCounters::add(&c.malformed, 1);
            continue;
        };
        if !sink.enabled(c) {
            ExecCounters::add(&c.rejected, 1);
            return None;
        }
        if facts.connection.direction.is_some() && facts.connection.remote.is_none() {
            ExecCounters::add(&c.unknown_peer, 1);
        }
        let send = facts.operation == Operation::Send;
        if !c.totals(sink) {
            let dns = send && facts.connection.remote.is_some_and(|p| p.port() == 53);
            facts.bytes = facts
                .bytes
                .filter(|_| dns && c.lengths.load(Ordering::Acquire));
        }
        let uncertain = send && facts.peer_source != Some(PeerSource::Message);
        match (sink.publish)(facts) {
            Ok(true) => ExecCounters::add(&c.forwarded, 1),
            Ok(false) => {
                ExecCounters::add(&c.unrepresented, 1);
                if uncertain {
                    ExecCounters::add(&c.hidden_sends, 1);
                }
            }
            Err(e) => {
                ExecCounters::add(&c.rejected, 1);
                if e == SendError::Closed {
                    return None;
                }
            }
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::AtomicBool};
    use syte_sensor_linux_ebpf::udp::UDP_ABI;

    fn transfer() -> UdpRecord {
        let mut remote = [0; 16];
        remote[..4].copy_from_slice(&[192, 0, 2, 43]);
        UdpRecord {
            abi: UDP_ABI,
            operation: SEND,
            measured: 1,
            family: AF_INET,
            local_port: 50_000,
            remote_family: AF_INET,
            remote_port: 5500,
            remote,
            peer: PEER_MESSAGE,
            tgid: 7,
            start_boottime_ns: 12_345_678,
            at_ns: 15_000_000,
            cookie: 90,
            netns: 4,
            cgroup: 6,
            ..UdpRecord::default()
        }
    }

    fn decode(r: UdpRecord) -> Option<UdpFacts> {
        let clock = Clock {
            boot_ns: Some(15_000_030),
            wall_ns: 150,
        };
        UdpFacts::from_record(UdpRecord::decode(&r.to_bytes())?, &clock)
    }

    #[test]
    fn same_socket_does_not_transfer_identity_between_callers() {
        let first = decode(transfer()).unwrap();
        assert_eq!(first.process, Some(ProcessKey::new(7, 10_000_000)));
        assert_eq!(first.cgroup, Some(6));
        assert_eq!(first.at, MonoTime::from_nanos(15_000_000));
        assert_eq!(first.wall, WallTime::from_unix_nanos(120));
        assert_eq!(
            first.connection.local,
            Some("0.0.0.0:50000".parse().unwrap())
        );
        assert_eq!(
            first.connection.remote,
            Some("192.0.2.43:5500".parse().unwrap())
        );
        assert_eq!(first.connection.direction, Some(Direction::Outbound));
        assert_eq!(first.bytes, Some(0));
        let second = decode(UdpRecord {
            operation: RECEIVE,
            tgid: 8,
            cgroup: 0,
            bytes: 30,
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
            peer: 0,
            ..transfer()
        })
        .unwrap();
        assert_eq!((first.netns, first.cookie), (4, 90));
        assert_eq!((second.netns, second.cookie), (4, 90));
        assert_eq!(second.process, Some(ProcessKey::new(8, 10_000_000)));
        assert_eq!(second.cgroup, None);
        assert_eq!(second.connection.direction, Some(Direction::Inbound));
        assert_eq!(second.connection.remote, None);
        assert_eq!(second.bytes, Some(30));
    }

    #[test]
    fn scoped_v6_and_mapped_endpoints() {
        let peer: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let r = UdpRecord {
            operation: RECEIVE,
            family: AF_INET6,
            remote_family: AF_INET6,
            local: local.octets(),
            remote: peer.octets(),
            remote_scope: 12,
            ..transfer()
        };
        let f = decode(r).unwrap();
        assert!(f.ipv6_socket);
        assert_eq!(
            f.connection.local,
            Some("[2001:db8::1]:50000".parse().unwrap())
        );
        assert_eq!(
            f.connection.remote,
            Some("[2001:db8::10%12]:5500".parse().unwrap())
        );
        let mapped = "::ffff:192.0.2.43".parse::<Ipv6Addr>().unwrap();
        let mapped = decode(UdpRecord {
            remote: mapped.octets(),
            remote_scope: 0,
            ..r
        })
        .unwrap();
        assert!(mapped.ipv6_socket);
        assert_eq!(
            mapped.connection.remote,
            decode(transfer()).unwrap().connection.remote
        );
    }

    #[test]
    fn connected_socket_peers_keep_their_weaker_source_in_both_families() {
        let peer = "2001:db8::10".parse::<Ipv6Addr>().unwrap();
        let mapped = "::ffff:192.0.2.43".parse::<Ipv6Addr>().unwrap();
        let v4 = UdpRecord {
            peer: PEER_CONNECTED,
            ..transfer()
        };
        let v6 = |remote: Ipv6Addr| UdpRecord {
            family: AF_INET6,
            remote_family: AF_INET6,
            local: "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
            remote: remote.octets(),
            ..v4
        };
        for (record, remote) in [
            (v4, "192.0.2.43:5500"),
            (v6(peer), "[2001:db8::10]:5500"),
            (
                UdpRecord {
                    local: "::ffff:192.0.2.9".parse::<Ipv6Addr>().unwrap().octets(),
                    ..v6(mapped)
                },
                "192.0.2.43:5500",
            ),
        ] {
            for operation in [SEND, RECEIVE] {
                let fact = decode(UdpRecord {
                    operation,
                    ..record
                })
                .unwrap()
                .into_network()
                .unwrap();
                assert_eq!(fact.connection.remote, Some(remote.parse().unwrap()));
                assert_eq!(fact.peer_source, Some(PeerSource::ConnectedSocket));
                assert_eq!(fact.peer_evidence().is_some(), operation == SEND);
            }
        }
        let named = decode(transfer()).unwrap().into_network().unwrap();
        assert_eq!(named.peer_source, Some(PeerSource::Message));
    }

    #[test]
    fn protocol_lifecycle_never_invents_an_owner_or_traffic() {
        let mut r = UdpRecord {
            operation: OPEN,
            measured: 0,
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
            peer: 0,
            local_port: 0,
            ..transfer()
        };
        let open = decode(r).unwrap();
        assert_eq!(open.operation, Operation::Open);
        assert!(open.process.is_some());
        assert!(open.connection.local.is_none());
        assert!(open.bytes.is_none());
        r.operation = BIND;
        r.local_port = 5500;
        let bind = decode(r).unwrap();
        assert_eq!(bind.operation, Operation::Bind);
        assert!(bind.connection.local.is_some());
        assert!(bind.connection.direction.is_none());
        r.operation = RELEASE;
        assert!(decode(r).is_none());
        r.tgid = 0;
        r.cgroup = 0;
        r.start_boottime_ns = 0;
        let release = decode(r).unwrap();
        assert_eq!(release.operation, Operation::Release);
        assert_eq!(
            (release.process, release.cgroup, release.bytes),
            (None, None, None)
        );
    }

    #[test]
    fn common_stream_preserves_operation_bytes_and_refuses_aliases() {
        let send = decode(transfer()).unwrap().into_network().unwrap();
        let receive = decode(UdpRecord {
            operation: RECEIVE,
            tgid: 8,
            bytes: 42,
            ..transfer()
        })
        .unwrap()
        .into_network()
        .unwrap();
        assert!(send.valid() && receive.valid());
        assert_eq!(send.actor, NetActor::Caller);
        assert_eq!(send.socket, receive.socket);
        assert_eq!(
            send.socket,
            Some(SocketKey {
                netns: 4,
                lifetime: (1 << 63) | 90
            })
        );
        assert_ne!(send.process, receive.process);
        assert_eq!(send.phase, NetPhase::UdpSend);
        assert_eq!(receive.phase, NetPhase::UdpReceive);
        let a = send.traffic.unwrap();
        let b = receive.traffic.unwrap();
        assert_eq!(
            (a.source, b.source),
            (ByteSource::Syscall, ByteSource::Syscall)
        );
        assert_eq!(
            (a.sent, a.received, b.sent, b.received),
            (Some(0), None, None, Some(42))
        );
        assert_eq!((a.sent_packets, b.received_packets), (None, None));
        assert!(
            decode(UdpRecord {
                cookie: (1 << 63) | 90,
                ..transfer()
            })
            .unwrap()
            .into_network()
            .is_none()
        );
        let mapped = decode(UdpRecord {
            family: AF_INET6,
            ..transfer()
        })
        .unwrap()
        .into_network()
        .unwrap();
        assert_eq!(mapped.connection.local, None);
        assert_eq!(mapped.connection.remote, send.connection.remote);
    }

    #[test]
    fn common_sink_keeps_binds_and_unknown_peers_apart_from_gaps_without_accounting() {
        let (tx, rx) = std::sync::mpsc::sync_channel(5);
        let sink = Sink::network(tx, false);
        let stats = ExecCounters::default();
        let message = UdpRecord {
            measured: 0,
            ..transfer()
        };
        let unnamed = UdpRecord {
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
            peer: 0,
            ..message
        };
        let open = UdpRecord {
            operation: OPEN,
            local_port: 0,
            ..unnamed
        };
        let bind = UdpRecord {
            operation: BIND,
            ..unnamed
        };
        let release = UdpRecord {
            operation: RELEASE,
            tgid: 0,
            start_boottime_ns: 0,
            cgroup: 0,
            ..unnamed
        };
        let mut group = [0; 16];
        group[..4].copy_from_slice(&[224, 0, 0, 251]);
        let multicast = UdpRecord {
            remote: group,
            ..message
        };
        let mut items = [
            open,
            bind,
            message,
            unnamed,
            multicast,
            release,
            message,
            transfer(),
        ]
        .into_iter()
        .map(|r| UdpRecord::decode(&r.to_bytes()));
        assert_eq!(drain(|| items.next(), &sink, &stats.udp), Some(false));
        let facts: Vec<_> = rx.try_iter().collect();
        assert_eq!(facts.len(), 5);
        assert_eq!(facts[0].phase, NetPhase::UdpOpen);
        assert_eq!(facts[1].phase, NetPhase::UdpBind);
        assert_eq!(facts[1].actor, NetActor::Caller);
        assert_eq!(
            facts[1].connection,
            Connection {
                protocol: Protocol::Udp,
                direction: None,
                local: Some("0.0.0.0:50000".parse().unwrap()),
                remote: None,
            }
        );
        assert_eq!(facts[2].phase, NetPhase::UdpSend);
        assert!(facts[2].connection.remote.is_some());
        assert_eq!(facts[3].phase, NetPhase::UdpSend);
        assert_eq!(facts[3].connection.remote, None);
        assert_eq!(facts[3].peer_source, None);
        assert_eq!(facts[3].connection.direction, Some(Direction::Outbound));
        assert_eq!(facts[3].process, facts[2].process);
        assert_eq!(facts[4].phase, NetPhase::UdpClose);
        assert_eq!(facts[4].actor, NetActor::Unknown);
        assert_eq!((facts[4].process, facts[4].cgroup), (None, None));
        assert!(
            facts
                .iter()
                .all(|f| f.valid() && f.traffic.is_none() && f.socket == facts[0].socket)
        );
        let c = stats.udp();
        assert_eq!((c.forwarded, c.unrepresented, c.unknown_peer), (5, 1, 1));
        assert_eq!((c.rejected, c.malformed), (1, 1));
        stats.disable_udp();
        assert_eq!(drain(|| panic!("revoked"), &sink, &stats.udp), None);
    }

    #[test]
    fn only_dns_lengths_survive_without_totals() {
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let sink = Sink::network(tx, true);
        let stats = ExecCounters::default();
        let c = &stats.udp;
        let dns = UdpRecord {
            remote_port: 53,
            bytes: 29,
            ..transfer()
        };
        let reply = UdpRecord {
            operation: RECEIVE,
            ..dns
        };
        let sent = || {
            let mut items = [dns, reply, transfer()]
                .into_iter()
                .map(|r| UdpRecord::decode(&r.to_bytes()));
            assert_eq!(drain(|| items.next(), &sink, c), Some(false));
            let facts: Vec<_> = rx.try_iter().collect();
            facts
                .iter()
                .map(|f| f.traffic.is_some())
                .collect::<Vec<_>>()
        };
        assert_eq!(c.policy(&sink), ACTIVE | ACCOUNTING);
        assert_eq!(sent(), [true; 3]);
        stats.set_dns_lengths(true);
        stats.disable_udp_accounting();
        assert_eq!(c.policy(&sink), ACTIVE | DNS_LENGTHS);
        assert_eq!(sent(), [true, false, false]);
        stats.set_dns_lengths(false);
        assert_eq!(c.policy(&sink), ACTIVE, "nothing left to measure");
        assert_eq!(sent(), [false; 3]);
        assert_eq!(stats.udp().malformed, 0);

        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let never = Sink::network(tx, false);
        let stats = ExecCounters::default();
        assert_eq!(stats.udp.policy(&never), ACTIVE);
        stats.set_dns_lengths(true);
        assert_eq!(stats.udp.policy(&never), ACTIVE | DNS_LENGTHS);
        let mut items = [dns, reply]
            .into_iter()
            .map(|r| UdpRecord::decode(&r.to_bytes()));
        drain(|| items.next(), &never, &stats.udp);
        let facts: Vec<_> = rx.try_iter().collect();
        assert_eq!(facts[0].traffic.unwrap().sent, Some(29));
        assert!(facts[1].traffic.is_none());
    }

    #[test]
    fn only_an_empty_ring_and_a_full_count_read_complete_the_stream() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(64);
        let sink = Sink::network(tx, true);
        let stats = ExecCounters::default();
        let none = Some(None::<UdpRecord>);
        let mut busy = std::iter::repeat_n(Some(Some(transfer())), BATCH);
        assert_eq!(
            drain(|| busy.next().flatten(), &sink, &stats.udp),
            Some(true)
        );
        assert_eq!(stats.udp().drained, None, "more may be waiting");
        let before = Clock::boot_ns().unwrap();
        let mut items = [none, None].into_iter();
        assert_eq!(
            drain(|| items.next().flatten(), &sink, &stats.udp),
            Some(false)
        );
        let s = stats.udp();
        assert!(s.drained.unwrap() >= before);
        assert_eq!((s.sampled, s.complete_through()), (None, None));
        let at = |drained, sampled| {
            Snapshot {
                drained: Some(drained),
                sampled: Some(sampled),
                ..Snapshot::default()
            }
            .complete_through()
        };
        assert_eq!(at(IN_FLIGHT + 9, IN_FLIGHT + 5), Some(5));
        assert_eq!(at(IN_FLIGHT + 2, IN_FLIGHT + 5), Some(2));
        assert_eq!(at(1, 2), None);
    }

    #[test]
    fn late_records_invalidate_the_watermark_even_if_delivery_succeeds() {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let sink = Sink::network(tx, true);
        let stats = ExecCounters::default();
        let r = transfer();
        let stamp = r.at_ns + IN_FLIGHT;
        stats.udp.drained.store(stamp + 10, Ordering::Release);
        stats.udp.sampled.store(stamp, Ordering::Release);
        assert_eq!(stats.udp().complete_through(), Some(r.at_ns));
        let mut items = [r.at_ns + 1, r.at_ns, r.at_ns - 1]
            .into_iter()
            .map(|at_ns| Some(UdpRecord { at_ns, ..r }));
        assert_eq!(drain(|| items.next(), &sink, &stats.udp), Some(false));
        let snapshot = stats.udp();
        assert_eq!(rx.try_iter().count(), 3);
        assert_eq!((snapshot.late, snapshot.backlog_unknown), (2, 2));
        assert_eq!((snapshot.malformed, snapshot.rejected), (0, 0));
    }

    #[test]
    fn a_send_the_sink_cannot_express_is_hidden_only_with_an_uncertain_peer() {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let sink = Sink::network(tx, true);
        let stats = ExecCounters::default();
        let multicast = |peer| {
            let mut remote = [0; 16];
            remote[..4].copy_from_slice(&[224, 0, 0, 251]);
            UdpRecord {
                remote,
                peer,
                ..transfer()
            }
        };
        let mut items = [multicast(PEER_MESSAGE), multicast(PEER_CONNECTED)]
            .into_iter()
            .map(|r| UdpRecord::decode(&r.to_bytes()));
        drain(|| items.next(), &sink, &stats.udp);
        assert!(rx.try_recv().is_err());
        assert_eq!(
            (stats.udp().unrepresented, stats.udp().hidden_sends),
            (2, 1)
        );
    }

    #[test]
    fn quota_includes_malformed_and_rejected_records() {
        let stats = ExecCounters::default();
        let sink = Sink {
            accounting: true,
            active: Box::new(|| true),
            publish: Box::new(|_| Err(SendError::Full)),
        };
        let mut records = (0..BATCH + 1).map(|n| (n != 0).then(transfer));
        assert_eq!(drain(|| records.next(), &sink, &stats.udp), Some(true));
        assert_eq!(records.len(), 1);
        let c = stats.udp();
        assert_eq!(c.rejected, u64::try_from(BATCH - 1).unwrap());
        assert_eq!(c.malformed, 1);
        assert_eq!(c.forwarded, 0);
        assert_eq!(stats.snapshot().malformed, 0);
        assert_eq!(drain(|| records.next(), &sink, &stats.udp), Some(false));
    }

    #[test]
    fn revoked_scope_drops_in_flight_record_and_closed_sink_stops() {
        let stats = ExecCounters::default();
        let active = Arc::new(AtomicBool::new(true));
        let check = Arc::clone(&active);
        let sink = Sink {
            accounting: true,
            active: Box::new(move || check.load(Ordering::Acquire)),
            publish: Box::new(|_| panic!("published after revocation")),
        };
        let revoke = || {
            active.store(false, Ordering::Release);
            Some(Some(transfer()))
        };
        assert_eq!(drain(revoke, &sink, &stats.udp), None);
        assert_eq!(
            drain(|| panic!("read while disabled"), &sink, &stats.udp),
            None
        );
        let closed = Sink {
            accounting: true,
            active: Box::new(|| true),
            publish: Box::new(|_| Err(SendError::Closed)),
        };
        assert_eq!(drain(|| Some(Some(transfer())), &closed, &stats.udp), None);
        assert_eq!(stats.udp().rejected, 2);
    }

    #[test]
    fn unaddressed_messages_are_forwarded_without_packet_guesses() {
        let stats = ExecCounters::default();
        let sink = Sink {
            accounting: true,
            active: Box::new(|| true),
            publish: Box::new(|facts| {
                assert!(facts.connection.remote.is_none());
                assert_eq!(facts.bytes, Some(0));
                Ok(true)
            }),
        };
        let mut item = Some(Some(UdpRecord {
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
            peer: 0,
            ..transfer()
        }));
        assert_eq!(drain(|| item.take(), &sink, &stats.udp), Some(false));
        assert_eq!(stats.udp().forwarded, 1);
        assert_eq!(stats.udp().unknown_peer, 1);
    }
}
