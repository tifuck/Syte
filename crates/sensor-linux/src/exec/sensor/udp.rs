//! Optional UDP socket evidence. This ring never enters the process queue
//! or the packet sampler. No caller is inferred from a previous operation.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use aya::maps::{MapData, PerCpuArray, RingBuf};
use aya::programs::fentry::FEntryLink;
use aya::programs::fexit::FExitLink;
use aya::programs::{FEntry, FExit};
use aya::{Btf, Ebpf};
use syte_common::{Connection, Direction, MonoTime, ProcessKey, Protocol, SendError, WallTime};
use syte_sensor_linux_ebpf::{
    connect::{AF_INET, AF_INET6},
    udp::{BIND, OPEN, RECEIVE, RELEASE, SEND, UdpRecord, counts},
};

use super::{Clock, ExecCounters, ExecSensor, sum};
use crate::procfs::start_ns_from_boottime;

/// Maximum ring records examined per process-reader pass, including rejects.
pub const BATCH: usize = 32;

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
/// endpoint is the socket's bind snapshot (possibly wildcard), the remote
/// only the explicit peer supplied or returned with this message. In
/// particular a connected socket without msg_name has no claimed peer.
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
    /// One successful return, including zero. Never a packet count.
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
            wall: clock.wall(r.at_ns),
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
            bytes: direction.map(|_| u64::from(r.bytes)),
        })
    }
}

pub(super) struct Sink {
    active: Box<dyn Fn() -> bool + Send>,
    publish: Box<dyn Fn(UdpFacts) -> Result<(), SendError> + Send>,
}

impl ExecSensor {
    /// Explicit opt-in. Both callbacks run on the process reader and must
    /// not block. Use a generation check and try_send; invalidate the
    /// consumer separately on scope changes. Inactivity or a closed sink
    /// detaches UDP and discards its backlog until the next sensor start.
    pub fn with_udp(
        mut self,
        active: impl Fn() -> bool + Send + 'static,
        publish: impl Fn(UdpFacts) -> Result<(), SendError> + Send + 'static,
    ) -> Self {
        self.udp = Some(Sink {
            active: Box::new(active),
            publish: Box::new(publish),
        });
        self
    }
}

#[derive(Debug, Default)]
pub(super) struct Counters {
    attached: AtomicU64,
    failed: AtomicU64,
    kernel: [AtomicU64; counts::LEN as usize],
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
    pub attached: u64,
    pub failed: u64,
    pub ring_lost: u64,
    pub unreadable: u64,
    pub worker: u64,
    pub excluded: u64,
    pub count_read_failed: u64,
    pub malformed: u64,
    pub unknown_peer: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub backlog_unknown: u64,
}

impl ExecCounters {
    pub fn udp(&self) -> Snapshot {
        let c = &self.udp;
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let [lost, unreadable, worker, excluded] = &c.kernel;
        Snapshot {
            attached: c.attached.load(Ordering::Acquire),
            failed: get(&c.failed),
            ring_lost: get(lost),
            unreadable: get(unreadable),
            worker: get(worker),
            excluded: get(excluded),
            count_read_failed: get(&c.count_read_failed),
            malformed: get(&c.malformed),
            unknown_peer: get(&c.unknown_peer),
            forwarded: get(&c.forwarded),
            rejected: get(&c.rejected),
            backlog_unknown: get(&c.backlog_unknown),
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
        if !(sink.active)() {
            return None;
        }
        counters.failed.store(ALL, Ordering::Relaxed);
        let ebpf = ebpf?;
        let ring = RingBuf::try_from(ebpf.take_map("UDP_EVENTS")?).ok()?;
        let counts = PerCpuArray::try_from(ebpf.take_map("UDP_COUNTS")?).ok()?;
        if counts.len() != counts::LEN {
            return None;
        }
        let btf = Btf::from_sys_fs().ok()?;
        let mut links = Links::default();
        let mut attached = 0;
        for (i, (name, target)) in HOOKS.iter().enumerate() {
            if !(sink.active)() {
                counters.failed.store(0, Ordering::Relaxed);
                return None;
            }
            if links.attach(ebpf, &btf, name, target).is_some() {
                attached |= 1 << i;
            }
        }
        counters.failed.store(ALL ^ attached, Ordering::Relaxed);
        counters.attached.store(attached, Ordering::Release);
        (attached != 0).then_some(Self {
            ring,
            counts,
            links,
            sink,
            counters,
        })
    }

    pub(super) fn sample(&self) {
        for (index, counter) in (0..counts::LEN).zip(&self.counters.kernel) {
            match sum(&self.counts, index) {
                Some(value) => counter.store(value, Ordering::Relaxed),
                None => ExecCounters::add(&self.counters.count_read_failed, 1),
            }
        }
    }

    pub(super) fn drain(reader: &mut Option<Self>) -> bool {
        let Some(r) = reader else { return false };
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
    let mut clock = None;
    for _ in 0..BATCH {
        if !(sink.active)() {
            return None;
        }
        let Some(record) = next() else {
            return Some(false);
        };
        let Some(facts) =
            record.and_then(|r| UdpFacts::from_record(r, clock.get_or_insert_with(Clock::now)))
        else {
            ExecCounters::add(&c.malformed, 1);
            continue;
        };
        if !(sink.active)() {
            ExecCounters::add(&c.rejected, 1);
            return None;
        }
        if facts.bytes.is_some() && facts.connection.remote.is_none() {
            ExecCounters::add(&c.unknown_peer, 1);
        }
        match (sink.publish)(facts) {
            Ok(()) => ExecCounters::add(&c.forwarded, 1),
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
            family: AF_INET,
            local_port: 50_000,
            remote_family: AF_INET,
            remote_port: 5500,
            remote,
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
    fn protocol_lifecycle_never_invents_an_owner_or_traffic() {
        let mut r = UdpRecord {
            operation: OPEN,
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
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
    fn quota_includes_malformed_and_rejected_records() {
        let stats = ExecCounters::default();
        let sink = Sink {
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
            active: Box::new(|| true),
            publish: Box::new(|facts| {
                assert!(facts.connection.remote.is_none());
                assert_eq!(facts.bytes, Some(0));
                Ok(())
            }),
        };
        let mut item = Some(Some(UdpRecord {
            remote_family: 0,
            remote: [0; 16],
            remote_port: 0,
            ..transfer()
        }));
        assert_eq!(drain(|| item.take(), &sink, &stats.udp), Some(false));
        assert_eq!(stats.udp().forwarded, 1);
        assert_eq!(stats.udp().unknown_peer, 1);
    }
}
