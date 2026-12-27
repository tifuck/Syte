//! Optional socket observations. No flow record enters the event pipeline.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aya::Ebpf;
use aya::maps::{MapData, PerCpuArray, RingBuf};
use syte_common::{CheckScope, MonoTime, TcpFlow};
use syte_sensor_linux_ebpf::connect::{
    DecodeError, FLOW_BYTES, FLOW_CLOSED, FLOW_FAILED, FlowRecord, flow_counts,
};

use super::{ExecCounters, Source, sum};

pub(super) const BATCH: usize = 32;
const KEEP: usize = 64;

pub(super) struct Maps {
    ring: RingBuf<MapData>,
    counts: PerCpuArray<MapData, u64>,
}

impl Maps {
    pub(super) fn take(ebpf: &mut Ebpf) -> Option<Self> {
        // Check presence only. The tracking map stays private to the program.
        ebpf.map("FLOW_STATE")?;
        let counts = PerCpuArray::<MapData, u64>::try_from(ebpf.take_map("FLOW_COUNTS")?).ok()?;
        if counts.len() != flow_counts::LEN {
            return None;
        }
        let ring = RingBuf::try_from(ebpf.take_map("FLOW_EVENTS")?).ok()?;
        Some(Self { ring, counts })
    }

    pub(super) fn next(&mut self) -> Option<Result<FlowRecord, DecodeError>> {
        self.ring.next().map(|item| FlowRecord::decode(&item))
    }

    pub(super) fn sample(&self, counters: &Counters) {
        counters.sample(|index| sum(&self.counts, index));
    }
}

#[derive(Debug, Default)]
pub(super) struct Counters {
    available: AtomicBool,
    established: AtomicU64,
    closed: AtomicU64,
    failed: AtomicU64,
    kernel: [AtomicU64; 3],
    invalid: AtomicU64,
    published: Mutex<Vec<TcpFlow>>,
}

impl Counters {
    pub(super) fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::Release);
    }

    fn sample(&self, read: impl Fn(u32) -> Option<u64>) {
        for (index, counter) in (0..flow_counts::LEN).zip(&self.kernel) {
            match read(index) {
                Some(value) => counter.store(value, Ordering::Relaxed),
                None => ExecCounters::add(&self.invalid, 1),
            }
        }
    }
}

impl ExecCounters {
    /// Up to 64 outbound TCP sockets, newest observed transition first.
    pub fn recent_flows(&self) -> Vec<TcpFlow> {
        let published = &self.flows.published;
        published
            .lock()
            .unwrap_or_else(|err| {
                published.clear_poison();
                err.into_inner()
            })
            .clone()
    }

    /// Availability, establishment records, closes, explicit failures (part
    /// of closes), missed tracking, ring loss and invalid/unreadable data.
    pub fn flow_counts(&self) -> [u64; 7] {
        let c = &self.flows;
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let [missed, lost, invalid] = &c.kernel;
        let failed = c.failed.load(Ordering::Acquire);
        [
            u64::from(c.available.load(Ordering::Acquire)),
            get(&c.established),
            get(&c.closed),
            failed,
            get(missed),
            get(lost),
            get(invalid).saturating_add(get(&c.invalid)),
        ]
    }
}

struct Entry {
    // Keep full resolution for matching even though ProcessKey uses ticks.
    start_boottime_ns: u64,
    flow: TcpFlow,
}

impl Entry {
    fn from_record(r: FlowRecord) -> Option<Self> {
        // Use exactly the connect reader's validation, key and mapped-IP rules.
        let attempt = crate::connect::convert(&r.attempt.to_bytes()).ok()?;
        let start_boottime_ns = r.attempt.start_boottime_ns;
        let closed = r.flags & FLOW_CLOSED != 0;
        let bytes = r.flags & FLOW_BYTES != 0;
        let flow = TcpFlow {
            process: attempt.key,
            remote: attempt.remote,
            started: MonoTime::from_nanos(attempt.boot_ns),
            established: (r.established_ns != 0).then(|| MonoTime::from_nanos(r.established_ns)),
            closed: closed.then(|| MonoTime::from_nanos(r.at_ns)),
            failed: r.flags & FLOW_FAILED != 0,
            sent: bytes.then_some(r.sent),
            received: bytes.then_some(r.received),
        };
        flow.valid().then_some(Self {
            start_boottime_ns,
            flow,
        })
    }

    fn latest(&self) -> MonoTime {
        self.flow
            .closed
            .or(self.flow.established)
            .unwrap_or(self.flow.started)
    }

    fn same_socket(&self, other: &Self) -> bool {
        self.start_boottime_ns == other.start_boottime_ns
            && self.flow.process == other.flow.process
            && self.flow.remote == other.flow.remote
            && self.flow.started == other.flow.started
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Transition {
    New,
    Stale,
    Invalid,
}

/// The reader owns the history. An observer holding the snapshot lock
/// delays publication until another pass, never processing or merging.
#[derive(Default)]
pub(super) struct Recent {
    entries: Vec<Entry>,
    dirty: bool,
}

impl Recent {
    /// Only new transitions in this drain count, not a delayed publication.
    pub(super) fn drain(
        &mut self,
        source: &mut dyn Source,
        c: &Counters,
        limit: usize,
    ) -> (bool, Option<CheckScope>) {
        let mut success = None;
        let mut read = 0;
        while read < limit {
            let Some(record) = source.next_flow() else {
                break;
            };
            read += 1;
            match record.map_or(Transition::Invalid, |r| self.observe(c, r)) {
                Transition::New => success = Some(CheckScope::TcpFlows),
                Transition::Stale => {}
                Transition::Invalid => ExecCounters::add(&c.invalid, 1),
            }
        }
        self.publish(c);
        (read == limit, success)
    }

    fn publish(&mut self, c: &Counters) {
        if self.dirty
            && let Ok(mut snapshot) = c.published.try_lock()
        {
            snapshot.clear();
            snapshot.extend(self.entries.iter().map(|entry| entry.flow.clone()));
            self.dirty = false;
        }
    }

    fn observe(&mut self, c: &Counters, record: FlowRecord) -> Transition {
        let Some(mut entry) = Entry::from_record(record) else {
            return Transition::Invalid;
        };
        let closed = entry.flow.closed.is_some();
        let failed = entry.flow.failed;
        let mut fresh = true;
        if let Some(i) = self.entries.iter().position(|old| old.same_socket(&entry)) {
            let old = &self.entries[i].flow;
            // A reordered transition can fill a gap. A replay adds no evidence.
            fresh = if closed {
                old.closed.is_none()
            } else {
                old.established.is_none()
            };
            let new = &mut entry.flow;
            if let (Some(previous), Some(incoming)) = (old.established, new.established)
                && previous != incoming
            {
                return Transition::Invalid;
            }
            new.established = old.established.or(new.established);
            new.closed = old.closed.or(new.closed);
            new.failed |= old.failed;
            new.sent = old.sent.or(new.sent);
            new.received = old.received.or(new.received);
            if !new.valid() {
                return Transition::Invalid;
            }
            self.entries.remove(i);
        }
        if closed {
            ExecCounters::add(&c.closed, 1);
            if failed {
                c.failed.fetch_add(1, Ordering::Release);
            }
        } else {
            ExecCounters::add(&c.established, 1);
        }
        let at = entry.latest();
        let i = self.entries.partition_point(|old| old.latest() > at);
        if i < KEEP {
            if self.entries.len() == KEEP {
                self.entries.pop();
            }
            self.entries.insert(i, entry);
            self.dirty = true;
        }
        if i < KEEP && fresh {
            Transition::New
        } else {
            Transition::Stale
        }
    }
}

#[cfg(test)]
mod tests {
    use syte_common::ProcessKey;
    use syte_sensor_linux_ebpf::connect::{AF_INET6, CONNECT_ABI, ConnectRecord};

    use super::*;

    fn established() -> FlowRecord {
        FlowRecord {
            attempt: ConnectRecord {
                abi: CONNECT_ABI,
                family: AF_INET6,
                remote_port: 443,
                remote_addr: std::net::Ipv4Addr::new(192, 0, 2, 7)
                    .to_ipv6_mapped()
                    .octets(),
                start_boottime_ns: 12_345_678,
                ktime_boot_ns: 15_000_000,
                tgid: 42,
                pid: 43,
            },
            at_ns: 20_000_000,
            established_ns: 20_000_000,
            ..FlowRecord::default()
        }
    }

    #[test]
    fn conflicting_establishment_times_are_not_new_flow_evidence() {
        let first = established();
        let close = FlowRecord {
            flags: FLOW_CLOSED,
            at_ns: 30_000_000,
            established_ns: 25_000_000,
            ..first
        };
        for [seen, conflict] in [[first, close], [close, first]] {
            let stats = ExecCounters::default();
            let c = &stats.flows;
            let mut recent = Recent::default();
            assert_eq!(recent.observe(c, seen), Transition::New);
            recent.publish(c);
            let before = stats.recent_flows();
            assert_eq!(recent.observe(c, conflict), Transition::Invalid);
            recent.publish(c);
            assert_eq!(stats.recent_flows(), before);
        }
    }

    #[test]
    fn delayed_publication_and_reordering_preserve_close_and_counters() {
        let first = established();
        let close = FlowRecord {
            flags: FLOW_CLOSED | FLOW_BYTES,
            established_ns: 0,
            at_ns: 30_000_000,
            sent: 0,
            received: 123,
            ..first
        };
        for pair in [[first, close], [close, first]] {
            let stats = ExecCounters::default();
            let c = &stats.flows;
            let mut recent = Recent::default();
            let held = c.published.lock().unwrap();
            for r in pair {
                assert_eq!(recent.observe(c, r), Transition::New);
                recent.publish(c);
            }
            assert!(held.is_empty());
            drop(held);
            recent.publish(c);
            let snapshot = stats.recent_flows();
            assert_eq!(snapshot.len(), 1);
            let f = &snapshot[0];
            assert_eq!(f.process, ProcessKey::new(42, 10_000_000));
            assert_eq!(f.remote, "192.0.2.7:443".parse().unwrap());
            assert_eq!(f.started, MonoTime::from_nanos(15_000_000));
            assert_eq!(f.established, Some(MonoTime::from_nanos(first.at_ns)));
            assert_eq!(f.closed, Some(MonoTime::from_nanos(close.at_ns)));
            assert_eq!((f.sent, f.received, f.failed), (Some(0), Some(123), false));
            assert_eq!(stats.flow_counts(), [0, 1, 1, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn poisoned_snapshot_preserves_history_and_allows_later_publication() {
        let stats = ExecCounters::default();
        let c = &stats.flows;
        let mut recent = Recent::default();
        assert_eq!(recent.observe(c, established()), Transition::New);
        recent.publish(c);
        let result = std::panic::catch_unwind(|| {
            let _held = c.published.lock().unwrap();
            panic!("interrupted observer");
        });
        assert!(result.is_err());
        assert_eq!(stats.recent_flows().len(), 1);
        let mut another = established();
        another.attempt.remote_port += 1;
        assert_eq!(recent.observe(c, another), Transition::New);
        recent.publish(c);
        assert_eq!(stats.recent_flows().len(), 2);
    }

    #[test]
    fn full_resolution_lifetime_peer_and_attempt_must_all_match() {
        let stats = ExecCounters::default();
        let mut recent = Recent::default();
        let first = established();
        let mut reused = first;
        reused.attempt.start_boottime_ns += 1;
        let mut another = first;
        another.attempt.remote_port += 1;
        let mut later = first;
        later.attempt.ktime_boot_ns += 1;
        for r in [first, reused, another, later] {
            assert_eq!(recent.observe(&stats.flows, r), Transition::New);
        }
        assert_eq!(recent.entries.len(), 4);
    }

    #[test]
    fn only_the_latest_64_transitions_survive_out_of_order_delivery() {
        let stats = ExecCounters::default();
        let mut recent = Recent::default();
        for i in (0..70).rev() {
            let mut r = established();
            r.attempt.ktime_boot_ns += i;
            r.at_ns += i;
            r.established_ns += i;
            let expected = if i >= 6 {
                Transition::New
            } else {
                Transition::Stale
            };
            assert_eq!(recent.observe(&stats.flows, r), expected);
        }
        recent.publish(&stats.flows);
        let snapshot = stats.recent_flows();
        assert_eq!(snapshot.len(), 64);
        assert_eq!(snapshot[0].started, MonoTime::from_nanos(15_000_069));
        assert_eq!(snapshot[63].started, MonoTime::from_nanos(15_000_006));
        assert_eq!(stats.flow_counts()[1], 70);
    }

    #[test]
    fn kernel_losses_and_read_errors_are_not_failed_connections() {
        let stats = ExecCounters::default();
        stats.flows.sample(|index| Some(10 + u64::from(index)));
        stats.flows.sample(|_| None);
        assert_eq!(stats.flow_counts(), [0, 0, 0, 0, 10, 11, 15]);
        assert_eq!(stats.lifecycle().count_read_failed, 0);
    }
}
