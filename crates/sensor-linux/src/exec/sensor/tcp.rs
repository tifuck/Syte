//! Optional TCP observations. The private lifetime map is never read by
//! userspace. A separate ring and bounded sink carry live facts, not history.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::FExit;
use aya::programs::fexit::FExitLinkId;
use aya::programs::raw_trace_point::RawTracePointLinkId;
use aya::{Btf, Ebpf};
use syte_common::{
    ByteSource, Connection, Direction, EventPayload, MonoTime, NetActor, NetPhase, NetworkFact,
    ProcessKey, ProcessRef, Protocol, SensorEvent, SocketKey, Traffic, WallTime,
};
use syte_sensor_linux_ebpf::connect::DecodeError;
use syte_sensor_linux_ebpf::tcp::{self as abi, TcpRecord, counts};

use super::{CONNECT, Clock, ExecCounters, ExecSensor, Source, raw_tracepoint, sum};
use crate::connect::endpoint;
use crate::procfs::start_ns_from_boottime;

pub(super) const BATCH: usize = 32;
const STATE: &str = "tcp_state";
const OPERATIONS: [(&str, &str); 4] = [
    ("tcp_listen_ok", "inet_listen"),
    ("tcp_accept_ok", "inet_accept"),
    ("tcp_sent", "tcp_sendmsg"),
    ("tcp_received", "tcp_recvmsg"),
];

/// Independent permissions within an explicitly enabled TCP stream.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpOptions {
    /// Sample socket counters on transitions and caller deltas on successful IO.
    pub accounting: bool,
    /// Also queue net.listen, net.accept and net.close in process ring order.
    /// The existing net.connect program is never duplicated.
    pub events: bool,
}

impl TcpOptions {
    fn policy(self, connect: bool, deltas: bool) -> u32 {
        let mut flags = abi::ACTIVE;
        if connect {
            flags |= abi::WITH_CONNECT;
        }
        if self.events {
            flags |= abi::EVENTS;
        }
        if self.accounting {
            flags |= abi::ACCOUNTING;
            if deltas {
                flags |= abi::DELTAS;
            }
        }
        flags
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpPhase {
    Listen,
    Accept,
    Attempt,
    Established,
    Failed,
    Closed,
    Transfer,
}

/// Bytes accepted or copied by one successful TCP operation, not a wire total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpDelta {
    Sent(u64),
    Received(u64),
}

/// One validated socket observation. No payload, ownership inference or
/// reconstruction. The serial is scoped to this sensor load, not the boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpFact {
    pub at: MonoTime,
    pub wall: WallTime,
    pub started: MonoTime,
    pub phase: TcpPhase,
    pub netns: u64,
    pub lifetime: u64,
    pub connection: Connection,
    /// Caller of this delta, otherwise the actor at the original operation.
    pub process: ProcessKey,
    pub cgroup: Option<u64>,
    /// Positive socket error sampled at the transition, not syscall errno.
    pub errno: Option<i32>,
    /// Cumulative socket bytes (sent, received), not process or wire totals.
    pub bytes: Option<(u64, u64)>,
    /// Mutually exclusive with `bytes`. The opposite direction is unmeasured.
    pub delta: Option<TcpDelta>,
}

impl TcpFact {
    pub fn caller(&self) -> bool {
        matches!(
            self.phase,
            TcpPhase::Listen | TcpPhase::Accept | TcpPhase::Attempt
        ) || (self.phase == TcpPhase::Transfer && self.delta.is_some())
    }

    /// Validated common evidence. The process on a transition is the earlier
    /// caller only. Socket counters never identify an individual sender.
    pub fn into_network(self) -> Option<NetworkFact> {
        if self.lifetime >> 63 != 0
            || self.wall.as_unix_nanos() == 0
            || self.connection.protocol != Protocol::Tcp
            || (self.caller() && self.delta.is_none() && self.started != self.at)
        {
            return None;
        }
        let traffic = match (self.bytes, self.delta) {
            (None, None) => None,
            (Some((sent, received)), None) => Some(Traffic {
                source: ByteSource::SocketCounter,
                sent: Some(sent),
                received: Some(received),
                sent_packets: None,
                received_packets: None,
            }),
            (None, Some(delta)) if self.phase == TcpPhase::Transfer => {
                let (sent, received) = match delta {
                    TcpDelta::Sent(n) if (1..=i32::MAX as u64).contains(&n) => (Some(n), None),
                    TcpDelta::Received(n) if (1..=i32::MAX as u64).contains(&n) => (None, Some(n)),
                    _ => return None,
                };
                Some(Traffic {
                    source: ByteSource::Syscall,
                    sent,
                    received,
                    sent_packets: None,
                    received_packets: None,
                })
            }
            _ => return None,
        };
        let fact = NetworkFact {
            at: self.at,
            wall: self.wall,
            phase: match self.phase {
                TcpPhase::Listen => NetPhase::Listen,
                TcpPhase::Accept => NetPhase::Accept,
                TcpPhase::Attempt => NetPhase::Attempt,
                TcpPhase::Established => NetPhase::Established,
                TcpPhase::Failed => NetPhase::Failed,
                TcpPhase::Closed => NetPhase::Closed,
                TcpPhase::Transfer => NetPhase::Transfer,
            },
            socket: Some(SocketKey {
                netns: self.netns,
                lifetime: self.lifetime,
            }),
            actor: if self.caller() {
                NetActor::Caller
            } else {
                NetActor::Originator
            },
            connection: self.connection,
            peer_source: None,
            process: Some(self.process),
            cgroup: self.cgroup,
            ifindex: None,
            started: Some(self.started),
            errno: self.errno,
            traffic,
        };
        fact.valid().then_some(fact)
    }

    /// Time since the observed operation. Accept is not the handshake time.
    pub fn elapsed_ns(&self) -> Option<u64> {
        self.at.as_nanos().checked_sub(self.started.as_nanos())
    }

    fn convert(record: TcpRecord, wall: WallTime, accounting: bool) -> Option<Self> {
        let phase = match record.phase {
            abi::LISTEN => TcpPhase::Listen,
            abi::ACCEPT => TcpPhase::Accept,
            abi::ATTEMPT => TcpPhase::Attempt,
            abi::ESTABLISHED => TcpPhase::Established,
            abi::FAILED => TcpPhase::Failed,
            abi::CLOSED => TcpPhase::Closed,
            abi::TRANSFER if accounting => TcpPhase::Transfer,
            _ => return None,
        };
        let e = record.endpoints;
        let local = (e.local_port != 0).then(|| endpoint(e.family, e.local, e.local_port));
        let remote = (e.remote_port != 0).then(|| endpoint(e.family, e.remote, e.remote_port));
        if remote.is_some_and(|addr| addr.ip().is_unspecified())
            || local
                .zip(remote)
                .is_some_and(|(a, b)| a.is_ipv4() != b.is_ipv4())
        {
            return None;
        }
        let direction = match record.origin {
            abi::LISTEN => None,
            abi::ACCEPT => Some(Direction::Inbound),
            abi::ATTEMPT => Some(Direction::Outbound),
            _ => return None,
        };
        Some(Self {
            at: MonoTime::from_nanos(record.at_ns),
            wall,
            started: MonoTime::from_nanos(record.started_ns),
            phase,
            netns: u64::from(e.netns),
            lifetime: record.lifetime,
            connection: Connection {
                protocol: Protocol::Tcp,
                direction,
                local,
                remote,
            },
            process: ProcessKey::new(
                record.tgid,
                start_ns_from_boottime(record.start_boottime_ns),
            ),
            cgroup: (record.cgroup != 0).then_some(record.cgroup),
            errno: (record.errno != 0).then_some(record.errno),
            bytes: (accounting && record.flags == abi::BYTES)
                .then_some((record.sent, record.received)),
            delta: match record.flags {
                abi::SENT => Some(TcpDelta::Sent(record.sent)),
                abi::RECEIVED => Some(TcpDelta::Received(record.received)),
                _ => None,
            },
        })
    }
}

/// A mirrored event already admitted to the ordered process ring. Keep the
/// scope gate until emission, including pending batches and shutdown.
pub(super) struct Pending {
    fact: TcpFact,
    revoked: Arc<AtomicBool>,
}

impl Pending {
    pub(super) fn event(self, clock: &Clock) -> Option<SensorEvent> {
        if self.revoked.load(Ordering::Acquire) {
            return None;
        }
        let f = self.fact;
        let proc = f.caller().then(|| ProcessRef::new(f.process));
        Some(SensorEvent {
            ts_mono_ns: f.at,
            ts_wall: clock.wall(f.at.as_nanos()),
            proc,
            payload: match f.phase {
                TcpPhase::Listen => EventPayload::NetListen(f.connection),
                TcpPhase::Accept => EventPayload::NetAccept(f.connection),
                TcpPhase::Closed | TcpPhase::Failed => EventPayload::NetClose(f.connection),
                _ => return None,
            },
        })
    }
}

pub(super) struct Maps {
    policy: Array<MapData, u32>,
    flags: u32,
    ring: RingBuf<MapData>,
    counts: PerCpuArray<MapData, u64>,
    state: Option<RawTracePointLinkId>,
    operations: [Option<FExitLinkId>; 4],
}

fn fexit<'a>(ebpf: &'a mut Ebpf, name: &str) -> Option<&'a mut FExit> {
    ebpf.program_mut(name)?.try_into().ok()
}

impl Maps {
    /// Older objects have none of these maps. The state hook is needed for
    /// lifetime tracking; missing FEXIT support affects only its own hooks.
    pub(super) fn attach(ebpf: &mut Ebpf, options: TcpOptions, connect: bool) -> Option<Self> {
        for name in ["TCP_STATE", "TCP_SERIAL", "TCP_SAMPLE"] {
            ebpf.map(name)?;
        }
        let mut policy = Array::<MapData, u32>::try_from(ebpf.take_map("TCP_POLICY")?).ok()?;
        let counts = PerCpuArray::<MapData, u64>::try_from(ebpf.take_map("TCP_COUNTS")?).ok()?;
        let ring = RingBuf::try_from(ebpf.take_map("TCP_EVENTS")?).ok()?;
        if policy.len() != 1 || counts.len() != counts::LEN {
            return None;
        }
        // Only new objects have the delta budget map. Keep legacy socket
        // samples usable without claiming caller accounting is available.
        let flags = options.policy(connect, ebpf.map("TCP_BUDGET").is_some());
        let state = raw_tracepoint(ebpf, STATE).ok()?;
        state.load().ok()?;
        let link = state.attach(CONNECT).ok()?;
        // Never enable a producer in the legacy program if this hook failed.
        if policy.set(0, &flags, 0).is_err() {
            let _ = state.detach(link);
            return None;
        }
        let state = Some(link);
        let btf = Btf::from_sys_fs().ok();
        let operations = std::array::from_fn(|i| {
            if i >= 2 && !options.accounting {
                return None;
            }
            let (name, target) = OPERATIONS[i];
            let p = fexit(ebpf, name)?;
            p.load(target, btf.as_ref()?).ok()?;
            p.attach().ok()
        });
        Some(Self {
            policy,
            flags,
            counts,
            ring,
            state,
            operations,
        })
    }

    pub(super) fn hooks(&self) -> u64 {
        let mut bits = 1;
        for (i, link) in self.operations.iter().enumerate() {
            if link.is_some() && (i < 2 || self.flags & abi::DELTAS != 0) {
                bits |= 2 << i;
            }
        }
        bits
    }

    pub(super) fn stop(&mut self, ebpf: &mut Ebpf) -> bool {
        let Some(link) = self.state.take() else {
            return true;
        };
        let mut ok = self.policy.set(0, &0, 0).is_ok();
        for ((name, _), slot) in OPERATIONS.into_iter().zip(&mut self.operations) {
            if let Some(link) = slot.take() {
                ok &= fexit(ebpf, name).is_some_and(|p| p.detach(link).is_ok());
            }
        }
        ok & raw_tracepoint(ebpf, STATE).is_ok_and(|p| p.detach(link).is_ok())
    }

    /// Stop reading byte counters, here and in the state hook. `None` if the
    /// programs could not be told; a failed detach leaves an idle hook.
    pub(super) fn stop_accounting(&mut self, ebpf: &mut Ebpf) -> Option<bool> {
        if self.state.is_none() {
            return Some(true);
        }
        let flags = self.flags & !(abi::ACCOUNTING | abi::DELTAS);
        self.policy.set(0, &flags, 0).ok()?;
        self.flags = flags;
        let mut ok = true;
        for ((name, _), slot) in OPERATIONS.into_iter().zip(&mut self.operations).skip(2) {
            if let Some(link) = slot.take() {
                ok &= fexit(ebpf, name).is_some_and(|p| p.detach(link).is_ok());
            }
        }
        Some(ok)
    }

    pub(super) fn next(&mut self) -> Option<Result<TcpRecord, DecodeError>> {
        self.ring.next().map(|item| TcpRecord::decode(&item))
    }

    pub(super) fn sample(&self, counters: &Counters) {
        counters.sample(self.state.is_none(), |index| sum(&self.counts, index));
    }
}

#[derive(Debug, Default)]
pub(super) struct Counters {
    revoked: Arc<AtomicBool>,
    /// An accounting opt-out at runtime, and whether the programs follow it.
    totals_revoked: AtomicBool,
    totals_stopped: AtomicBool,
    hooks: AtomicU64,
    settled: AtomicBool,
    attach_failed: AtomicU64,
    detach_failed: AtomicU64,
    kernel: [AtomicU64; counts::LEN as usize],
    malformed: AtomicU64,
    delivered: AtomicU64,
    refused: AtomicU64,
    read_failed: AtomicU64,
    backlog_unknown: AtomicU64,
}

impl Counters {
    pub(super) fn clear(&self) {
        self.hooks.store(0, Ordering::Release);
    }

    fn sample(&self, detached: bool, read: impl Fn(u32) -> Option<u64>) {
        let mut complete = detached && self.detach_failed.load(Ordering::Relaxed) == 0;
        for (slot, index) in self.kernel.iter().zip(0..counts::LEN) {
            match read(index) {
                Some(n) => slot.store(n, Ordering::Relaxed),
                None => {
                    complete = false;
                    ExecCounters::add(&self.read_failed, 1);
                }
            }
        }
        self.settled.store(complete, Ordering::Release);
    }
}

/// Active hooks, known gaps and cumulative measurements. A zero loss count
/// cannot rule out kernel-skipped invocations or events after detachment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpStatus {
    pub state: bool,
    pub listen: bool,
    pub accept: bool,
    /// Successful send/receive hooks with caller delta support, not just counters.
    pub send_sample: bool,
    pub recv_sample: bool,
    pub revoked: bool,
    pub attach_failed: u64,
    pub detach_failed: u64,
    pub admitted: u64,
    pub removed: u64,
    /// Associations left after a verified detach and final count read.
    /// Not a count of open sockets or of actual later closes.
    pub unresolved_at_detach: Option<u64>,
    pub tracking_refused: u64,
    pub missed: u64,
    pub invalid: u64,
    pub ring_lost: u64,
    pub event_lost: u64,
    pub field_error: u64,
    pub filtered: u64,
    pub malformed: u64,
    pub delivered: u64,
    pub sink_refused: u64,
    pub count_read_failed: u64,
    pub backlog_unknown: u64,
}

impl ExecCounters {
    /// Permanently revoke this run's optional TCP scope. Delivery checks the
    /// gate on every record. The reader detaches at its next pass. The owner
    /// of the receiving queue must invalidate its own pending records too.
    pub fn disable_tcp(&self) {
        self.tcp.revoked.store(true, Ordering::Release);
    }

    /// Stop socket counters and caller deltas, in the programs at the reader's
    /// next pass and here at once. Lifetimes and events go on.
    pub fn disable_tcp_accounting(&self) {
        self.tcp.totals_revoked.store(true, Ordering::Release);
    }

    pub fn tcp_status(&self) -> TcpStatus {
        let c = &self.tcp;
        let settled = c.settled.load(Ordering::Acquire);
        let revoked = c.revoked.load(Ordering::Acquire);
        let hooks = if revoked {
            0
        } else {
            c.hooks.load(Ordering::Acquire)
        };
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let kernel = |i: u32| get(&c.kernel[i as usize]);
        TcpStatus {
            state: hooks & 1 != 0,
            listen: hooks & 2 != 0,
            accept: hooks & 4 != 0,
            send_sample: hooks & 8 != 0,
            recv_sample: hooks & 16 != 0,
            revoked,
            attach_failed: get(&c.attach_failed),
            detach_failed: get(&c.detach_failed),
            admitted: kernel(counts::ADMITTED),
            removed: kernel(counts::REMOVED),
            unresolved_at_detach: if settled {
                kernel(counts::ADMITTED).checked_sub(kernel(counts::REMOVED))
            } else {
                None
            },
            tracking_refused: kernel(counts::REFUSED),
            missed: kernel(counts::MISSED),
            invalid: kernel(counts::INVALID),
            ring_lost: kernel(counts::LOST),
            event_lost: kernel(counts::EVENT_LOST),
            field_error: kernel(counts::READ_ERROR),
            filtered: kernel(counts::FILTERED),
            malformed: get(&c.malformed),
            delivered: get(&c.delivered),
            sink_refused: get(&c.refused),
            count_read_failed: get(&c.read_failed),
            backlog_unknown: get(&c.backlog_unknown),
        }
    }
}

enum Delivery {
    Sent,
    Full,
    Closed,
    Invalid,
}

pub(super) struct Outlet {
    pub(super) options: TcpOptions,
    send: Box<dyn Fn(TcpFact) -> Delivery + Send>,
}

impl ExecSensor {
    /// Explicit opt-in. `convert` must be nonblocking and bounded. Use `Some`
    /// for an unmodified `SyncSender<TcpFact>`, or validate and convert to a
    /// shared evidence type. No new programs are attached without this call.
    pub fn with_tcp<T: Send + 'static>(
        mut self,
        options: TcpOptions,
        tx: SyncSender<T>,
        convert: impl Fn(TcpFact) -> Option<T> + Send + 'static,
    ) -> Self {
        self.tcp = Some(Outlet {
            options,
            send: Box::new(move |fact| {
                let Some(value) = convert(fact) else {
                    return Delivery::Invalid;
                };
                match tx.try_send(value) {
                    Ok(()) => Delivery::Sent,
                    Err(TrySendError::Full(_)) => Delivery::Full,
                    Err(TrySendError::Disconnected(_)) => Delivery::Closed,
                }
            }),
        });
        self
    }

    pub(super) fn start_tcp(&self, source: &mut dyn Source) {
        let Some(out) = &self.tcp else { return };
        let c = &self.counters.tcp;
        if !c.revoked.load(Ordering::Acquire) {
            c.settled.store(false, Ordering::Release);
            let mut options = out.options;
            if c.totals_revoked.load(Ordering::Acquire) {
                options.accounting = false;
                c.totals_stopped.store(true, Ordering::Relaxed);
            }
            let hooks = source.attach_tcp(options);
            let expected = if options.accounting { 31 } else { 7 };
            if hooks != expected {
                ExecCounters::add(&c.attach_failed, 1);
            }
            c.hooks.store(hooks, Ordering::Release);
        }
    }

    pub(super) fn stop_tcp(&self, source: &mut dyn Source) {
        if self.tcp.is_some() && !source.stop_tcp() {
            ExecCounters::add(&self.counters.tcp.detach_failed, 1);
            ExecCounters::add(&self.counters.tcp.backlog_unknown, 1);
        }
    }

    pub(super) fn tcp_event(&self, bytes: &[u8]) -> Option<Pending> {
        let c = &self.counters.tcp;
        if !self.tcp.as_ref()?.options.events || c.revoked.load(Ordering::Acquire) {
            return None;
        }
        let record = TcpRecord::decode(bytes).ok().filter(|r| {
            matches!(
                r.phase,
                abi::LISTEN | abi::ACCEPT | abi::CLOSED | abi::FAILED
            )
        });
        let Some(fact) =
            record.and_then(|r| TcpFact::convert(r, WallTime::from_unix_nanos(0), false))
        else {
            ExecCounters::add(&c.malformed, 1);
            return None;
        };
        Some(Pending {
            fact,
            revoked: Arc::clone(&c.revoked),
        })
    }

    pub(super) fn drain_tcp(&self, source: &mut dyn Source, limit: usize) -> bool {
        let Some(out) = &self.tcp else { return false };
        let c = &self.counters.tcp;
        let accounting = || out.options.accounting && !c.totals_revoked.load(Ordering::Acquire);
        if out.options.accounting
            && !accounting()
            && c.hooks.load(Ordering::Acquire) != 0
            && !c.totals_stopped.load(Ordering::Relaxed)
            && let Some(detached) = source.stop_tcp_accounting()
        {
            c.totals_stopped.store(true, Ordering::Relaxed);
            c.hooks.fetch_and(7, Ordering::AcqRel);
            if !detached {
                ExecCounters::add(&c.detach_failed, 1);
            }
        }
        for _ in 0..limit {
            if c.revoked.load(Ordering::Acquire) {
                if c.hooks.swap(0, Ordering::AcqRel) != 0 {
                    self.stop_tcp(source);
                    ExecCounters::add(&c.backlog_unknown, 1);
                }
                return false;
            }
            let Some(record) = source.next_tcp() else {
                return false;
            };
            let accounting = accounting();
            if out.options.accounting
                && !accounting
                && record.as_ref().is_ok_and(|r| r.phase == abi::TRANSFER)
            {
                // Measured before the opt-out reached the programs.
                continue;
            }
            let fact = record
                .ok()
                .and_then(|r| TcpFact::convert(r, Clock::now().network_wall(r.at_ns)?, accounting));
            if c.revoked.load(Ordering::Acquire) {
                ExecCounters::add(&c.backlog_unknown, 1);
                return false;
            }
            let counter = match fact.map_or(Delivery::Invalid, &out.send) {
                Delivery::Sent => &c.delivered,
                Delivery::Invalid => &c.malformed,
                Delivery::Full => &c.refused,
                Delivery::Closed => {
                    self.counters.disable_tcp();
                    &c.refused
                }
            };
            ExecCounters::add(counter, 1);
        }
        if limit == super::SHUTDOWN_MAX {
            ExecCounters::add(&c.backlog_unknown, 1);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use syte_sensor_linux_ebpf::connect::{AF_INET, AF_INET6};

    use super::*;

    #[test]
    fn outbound_failure_has_only_a_sampled_error_and_never_current_ownership() {
        let mut r = TcpRecord {
            abi: abi::TCP_ABI,
            phase: abi::FAILED,
            origin: abi::ATTEMPT,
            lifetime: 1 << 16,
            at_ns: 80,
            started_ns: 30,
            start_boottime_ns: 20,
            tgid: 42,
            endpoints: abi::Endpoints {
                family: AF_INET6,
                protocol: 6,
                netns: 9,
                state: 7,
                remote: "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
                remote_port: 443,
                ..abi::Endpoints::default()
            },
            ..TcpRecord::default()
        };
        let decode = |r: TcpRecord, accounting| {
            let r = TcpRecord::decode(&r.to_bytes()).ok()?;
            TcpFact::convert(r, WallTime::from_unix_nanos(1), accounting)
        };
        let failed = decode(r, false).unwrap();
        assert_eq!(failed.phase, TcpPhase::Failed);
        assert!(!failed.caller());
        assert_eq!(failed.connection.local, None);
        assert_eq!(
            failed.connection.remote,
            Some("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(failed.connection.direction, Some(Direction::Outbound));
        assert_eq!(failed.elapsed_ns(), Some(50));
        assert_eq!(
            (failed.errno, failed.cgroup, failed.bytes),
            (None, None, None)
        );
        r.errno = 111;
        r.flags = abi::BYTES;
        assert_eq!(decode(r, false).unwrap().bytes, None);
        let measured = decode(r, true).unwrap();
        assert_eq!((measured.errno, measured.bytes), (Some(111), Some((0, 0))));
        let failed = measured.into_network().unwrap();
        assert_eq!((failed.phase, failed.errno), (NetPhase::Failed, Some(111)));
        assert_eq!(failed.actor, NetActor::Originator);
        r.phase = abi::TRANSFER;
        r.endpoints.state = 1;
        r.endpoints.local_port = 30_000;
        r.endpoints.local = "2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        assert!(decode(r, true).is_none());
        r.errno = 0;
        assert!(decode(r, false).is_none());
        assert_eq!(decode(r, true).unwrap().phase, TcpPhase::Transfer);
        let mut transfer = decode(r, true).unwrap();
        assert_eq!(
            transfer.clone().into_network().unwrap().phase,
            NetPhase::Transfer
        );
        transfer.connection.protocol = Protocol::Udp;
        assert!(transfer.into_network().is_none());
    }

    #[test]
    fn deltas_require_both_consent_and_support() {
        let mut options = TcpOptions::default();
        assert_eq!(options.policy(false, true), abi::ACTIVE);
        options.events = true;
        let base = abi::ACTIVE | abi::WITH_CONNECT | abi::EVENTS;
        assert_eq!(options.policy(true, true), base);
        options.accounting = true;
        assert_eq!(options.policy(true, false), base | abi::ACCOUNTING);
        assert_eq!(
            options.policy(true, true),
            base | abi::ACCOUNTING | abi::DELTAS
        );
    }

    #[test]
    fn shared_socket_deltas_identify_callers_not_the_originator() {
        let decode = |r: TcpRecord, accounting| {
            let record = TcpRecord::decode(&r.to_bytes()).unwrap();
            TcpFact::convert(record, WallTime::from_unix_nanos(99), accounting)
        };
        for (family, origin, direction, local, peer) in [
            (
                AF_INET,
                abi::ATTEMPT,
                Direction::Outbound,
                "192.0.2.1:30000",
                "192.0.2.2:443",
            ),
            (
                AF_INET6,
                abi::ACCEPT,
                Direction::Inbound,
                "[2001:db8::1]:30000",
                "[2001:db8::2]:443",
            ),
        ] {
            let mut ep = abi::Endpoints {
                family,
                netns: 19,
                protocol: 6,
                local_port: 30000,
                remote_port: 443,
                state: 1,
                ..Default::default()
            };
            if family == AF_INET {
                ep.local[..4].copy_from_slice(&[192, 0, 2, 1]);
                ep.remote[..4].copy_from_slice(&[192, 0, 2, 2]);
            } else {
                ep.local = "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets();
                ep.remote = "2001:db8::2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets();
            }
            let counter = TcpRecord {
                abi: abi::TCP_ABI,
                phase: abi::TRANSFER,
                origin,
                flags: abi::BYTES,
                lifetime: 17,
                at_ns: 51_000_000,
                started_ns: 20_000_000,
                start_boottime_ns: 10_000_000,
                tgid: 42,
                cgroup: 8,
                endpoints: ep,
                sent: 197,
                received: 1543,
                ..Default::default()
            };
            let old = decode(counter, true).unwrap();
            assert!(!old.caller());
            assert_eq!((old.bytes, old.delta), (Some((197, 1543)), None));
            let old = old.into_network().unwrap();
            assert_eq!(old.actor, NetActor::Originator);
            assert_eq!(old.traffic.unwrap().source, ByteSource::SocketCounter);
            for (flags, pid, sent, received) in [
                (abi::SENT, 44, Some(197), None),
                (abi::RECEIVED, 45, None, Some(1543)),
            ] {
                let r = TcpRecord {
                    flags,
                    tgid: pid,
                    start_boottime_ns: 31_000_000,
                    cgroup: 9,
                    sent: sent.unwrap_or_default(),
                    received: received.unwrap_or_default(),
                    ..counter
                };
                assert!(decode(r, false).is_none());
                let raw = decode(r, true).unwrap();
                assert!(raw.caller());
                assert_eq!(raw.bytes, None);
                let mut mixed = raw.clone();
                mixed.bytes = Some((197, 1543));
                assert!(mixed.into_network().is_none());
                let fact = raw.into_network().unwrap();
                assert_eq!(
                    (fact.phase, fact.actor),
                    (NetPhase::Transfer, NetActor::Caller)
                );
                assert_eq!(fact.process, Some(ProcessKey::new(pid, 30_000_000)));
                assert_eq!(fact.cgroup, Some(9));
                assert_eq!(
                    fact.socket,
                    Some(SocketKey {
                        netns: 19,
                        lifetime: 17
                    })
                );
                assert_eq!((fact.started, fact.at), (old.started, old.at));
                assert_eq!(fact.connection.direction, Some(direction));
                assert_eq!(fact.connection.local, Some(local.parse().unwrap()));
                assert_eq!(fact.connection.remote, Some(peer.parse().unwrap()));
                assert_eq!(
                    fact.traffic,
                    Some(Traffic {
                        source: ByteSource::Syscall,
                        sent,
                        received,
                        sent_packets: None,
                        received_packets: None,
                    })
                );
            }
        }
    }

    #[test]
    fn count_read_failure_retains_prior_losses_without_claiming_success() {
        let c = ExecCounters::default();
        let read = |index| Some(100 + u64::from(index));
        c.tcp.sample(false, read);
        assert_eq!(c.tcp_status().unresolved_at_detach, None);
        c.tcp.sample(true, |_| None);
        let status = c.tcp_status();
        assert_eq!((status.admitted, status.removed), (100, 101));
        assert_eq!((status.tracking_refused, status.missed), (102, 103));
        assert_eq!(
            (status.invalid, status.ring_lost, status.event_lost),
            (104, 105, 106)
        );
        assert_eq!(status.count_read_failed, u64::from(counts::LEN));
        assert_eq!(status.delivered, 0);
        assert_eq!(status.unresolved_at_detach, None);
        assert!(!status.state);
        c.tcp
            .sample(true, |i| Some(if i == counts::ADMITTED { 4 } else { 1 }));
        assert_eq!(c.tcp_status().unresolved_at_detach, Some(3));
        c.tcp.sample(true, read);
        assert_eq!(c.tcp_status().unresolved_at_detach, None);
    }
}
