//! Operation deltas use completed one-second BOOTTIME buckets. Socket
//! counters instead span their actual sampling interval. Never spread a
//! counter over intervening seconds or assign it to an earlier caller.

use std::collections::{HashMap, VecDeque};

use syte_common::{
    ByteSource, Connection, List, MonoTime, NETWORK_PAGE_SIZE, NetActor, NetPhase, NetworkGaps,
    NetworkRecord, Protocol, SocketKey, Traffic, TrafficBucket, TrafficTotal,
};
use syte_engine::network::TcpMeasurements;

use super::{MEMORY_NS, SECOND, bump};

const TRACKED: usize = 512;
const WINDOW: u64 = 60 * SECOND;

struct Track {
    at: MonoTime,
    basis: Basis,
}

enum Basis {
    Operations {
        coverage: TcpMeasurements,
        groups: u64,
    },
    Counter {
        connection: Connection,
        baseline: Traffic,
        // The next trustworthy reading after a regression only restores the baseline.
        interrupted: bool,
    },
    // An already published terminal delta can overlap a late operation.
    Final,
}

#[derive(Default)]
pub(super) struct Windows {
    tracked: HashMap<SocketKey, Track>,
    buckets: VecDeque<TrafficBucket>,
    // One stable bit per complete group, independent of LRU order. A
    // socket tracks its participants without retaining extra identities.
    totals: VecDeque<(u64, TrafficTotal)>,
}

impl Windows {
    pub(super) fn expire(&mut self, at: MonoTime) {
        self.expire_buckets(at);
        // Idleness isn't evidence of a lost delta. Keep a baseline beyond
        // the rate window but never keep its endpoints past memory retention.
        let cutoff = at.as_nanos().saturating_sub(MEMORY_NS);
        self.tracked.retain(|_, t| t.at.as_nanos() > cutoff);
    }

    fn expire_buckets(&mut self, at: MonoTime) {
        let cutoff = at.as_nanos().saturating_sub(WINDOW);
        self.buckets.retain(|b| b.end.as_nanos() > cutoff);
    }

    pub(super) fn totals(&self) -> List<TrafficTotal, NETWORK_PAGE_SIZE> {
        List::from_items(self.totals.iter().rev().map(|(_, t)| t.clone()))
    }

    // Update before bucket coalescing: even a bucket we can't display
    // contributes to the running subtotal exactly once. Return any loss.
    fn accumulate(&mut self, socket: SocketKey, mut total: TrafficTotal) -> bool {
        if total.sent.is_none() && total.received.is_none() {
            return false;
        }
        let mut lost = false;
        let bit;
        if let Some(i) = self.totals.iter().position(|(_, t)| t.same_group(&total))
            && let Some((existing, old)) = self.totals.remove(i)
        {
            bit = existing;
            total.last = old.last.max(total.last);
            let mut add = |a, b| match (a, b) {
                (Some(x), Some(y)) => Some(u64::checked_add(x, y).unwrap_or_else(|| {
                    lost = true;
                    u64::MAX
                })),
                _ => a.or(b),
            };
            total.sent = add(old.sent, total.sent);
            total.received = add(old.received, total.received);
            total.incomplete = old.incomplete || lost;
        } else if self.totals.len() == NETWORK_PAGE_SIZE {
            // No unbounded set of evicted identities. After reaching the
            // cap any new group could be one that was previously evicted.
            self.totals.pop_front();
            total.incomplete = true;
            lost = true;
            // Never reuse an evicted bit. New rows at capacity are already incomplete.
            bit = 0;
        } else {
            const { assert!(NETWORK_PAGE_SIZE <= 64) };
            bit = 1 << self.totals.len();
        }
        if let Some(Track {
            basis: Basis::Operations { groups, .. },
            ..
        }) = self.tracked.get_mut(&socket)
        {
            *groups |= bit;
        }
        self.totals.push_back((bit, total));
        lost
    }

    pub(super) fn snapshot(&self, at: MonoTime) -> List<TrafficBucket, NETWORK_PAGE_SIZE> {
        List::from_items(self.buckets.iter().rev().filter(|b| b.end <= at).cloned())
    }

    pub(super) fn record(&mut self, row: &NetworkRecord, since: MonoTime, gaps: &mut NetworkGaps) {
        let f = &row.fact;
        let Some(socket) = f.socket else {
            if f.traffic.is_some() {
                bump(&mut gaps.traffic);
            }
            return;
        };
        let terminal = matches!(
            f.phase,
            NetPhase::Closed | NetPhase::UdpClose | NetPhase::Failed
        );
        let Some(t) = f.traffic else {
            if terminal
                && self
                    .tracked
                    .remove(&socket)
                    .is_some_and(|v| matches!(v.basis, Basis::Counter { .. }))
            {
                bump(&mut gaps.traffic);
            }
            return;
        };
        if t.source == ByteSource::SocketCounter
            && (f.connection.protocol != Protocol::Tcp || f.connection.remote.is_none())
        {
            // A socket total cannot identify which of several UDP peers was active.
            bump(&mut gaps.traffic);
            return;
        }
        if self.tracked.get(&socket).is_some_and(|prev| {
            matches!(prev.basis, Basis::Final)
                || prev.at > f.at
                || (prev.at == f.at
                    && (!matches!(prev.basis, Basis::Operations { .. })
                        || (t.source != ByteSource::Syscall && !terminal)))
        }) {
            bump(&mut gaps.traffic);
            return;
        }
        let previous = self.tracked.remove(&socket);
        if !terminal
            && self.tracked.len() == TRACKED
            && let Some((&oldest, _)) = self.tracked.iter().min_by_key(|(_, v)| v.at)
        {
            self.tracked.remove(&oldest);
            bump(&mut gaps.traffic);
        }
        let mut bucket = TrafficBucket {
            start: f.at,
            end: f.at,
            socket: Some(socket),
            connection: f.connection.clone(),
            peer_source: f.peer_source,
            process: None,
            executable: None,
            traffic: t,
        };
        match t.source {
            ByteSource::SocketCounter => {
                if let Some(mut prev) = previous {
                    let Basis::Counter {
                        connection,
                        baseline,
                        interrupted,
                    } = &mut prev.basis
                    else {
                        // A cumulative close after operation deltas is normal.
                        // Keep the raw transition but never add it a second time.
                        if !terminal {
                            self.tracked.insert(socket, prev);
                            bump(&mut gaps.traffic);
                        } else if f.phase == NetPhase::Closed
                            && let Basis::Operations { coverage, groups } = prev.basis
                            && coverage.uncovered(t)
                        {
                            bump(&mut gaps.traffic);
                            for (bit, total) in &mut self.totals {
                                if *bit & groups != 0 {
                                    total.incomplete = true;
                                }
                            }
                            self.tracked.insert(
                                socket,
                                Track {
                                    at: f.at,
                                    basis: Basis::Final,
                                },
                            );
                        }
                        return;
                    };
                    let delta = combine(t, *baseline, u64::checked_sub);
                    if connection != &f.connection || delta.is_none() {
                        // Keep the high-water mark. A lower replacement could
                        // count the same bytes twice on a subsequent recovery.
                        if !terminal {
                            *interrupted = true;
                            self.tracked.insert(socket, prev);
                        }
                        bump(&mut gaps.traffic);
                        return;
                    }
                    if *interrupted {
                        bump(&mut gaps.traffic);
                    } else if let Some(delta) = delta {
                        bucket.start = prev.at;
                        bucket.traffic = delta;
                    }
                } else if f.phase == NetPhase::Closed && TcpMeasurements::default().uncovered(t) {
                    // Even an observed accept with a start time supplies no
                    // counter baseline. Report the gap, not a made-up delta.
                    bump(&mut gaps.traffic);
                }
                if !terminal {
                    self.tracked.insert(
                        socket,
                        Track {
                            at: f.at,
                            basis: Basis::Counter {
                                connection: f.connection.clone(),
                                baseline: t,
                                interrupted: false,
                            },
                        },
                    );
                }
                if bucket.start == bucket.end {
                    return;
                }
                if terminal
                    && [bucket.traffic.sent, bucket.traffic.received]
                        .into_iter()
                        .flatten()
                        .any(|n| n > 0)
                {
                    self.tracked.insert(
                        socket,
                        Track {
                            at: f.at,
                            basis: Basis::Final,
                        },
                    );
                }
            }
            ByteSource::Syscall => {
                let (mut coverage, groups) = match previous.map(|p| p.basis) {
                    Some(Basis::Operations { coverage, groups }) => (coverage, groups),
                    Some(Basis::Counter {
                        connection,
                        baseline,
                        ..
                    }) if connection == f.connection => {
                        let mut coverage = TcpMeasurements::default();
                        coverage.observe(baseline);
                        (coverage, 0)
                    }
                    _ => (TcpMeasurements::default(), 0),
                };
                coverage.observe(t);
                self.tracked.insert(
                    socket,
                    Track {
                        at: f.at,
                        basis: Basis::Operations { coverage, groups },
                    },
                );
                let base = f.at.as_nanos() / SECOND * SECOND;
                bucket.start = MonoTime::from_nanos(base).max(since);
                bucket.end = MonoTime::from_nanos(base.saturating_add(SECOND));
                if f.actor == NetActor::Caller {
                    bucket.process = f.process;
                    bucket.executable = row.executable;
                }
            }
        }
        if !bucket.valid() {
            bump(&mut gaps.traffic);
            return;
        }
        let lost = self.accumulate(
            socket,
            TrafficTotal {
                since,
                last: f.at,
                netns: socket.netns,
                protocol: f.connection.protocol.clone(),
                source: t.source,
                process: bucket.process,
                executable: bucket.executable,
                sent: bucket.traffic.sent,
                received: bucket.traffic.received,
                incomplete: false,
            },
        );
        if lost {
            bump(&mut gaps.traffic);
        }
        if t.source == ByteSource::Syscall
            && let Some(existing) = self.buckets.iter_mut().rev().find(|b| {
                // TCP reads and writes can have the same connection
                // direction. Keep differing measurement sets separate,
                // so no operation is lost or filled in with zero.
                b.traffic.source == t.source
                    && fields(b.traffic) == fields(t)
                    && b.socket == bucket.socket
                    && b.start == bucket.start
                    && b.connection == bucket.connection
                    && b.peer_source == bucket.peer_source
                    && b.process == bucket.process
                    && b.executable == bucket.executable
            })
        {
            if let Some(sum) = combine(existing.traffic, t, u64::checked_add) {
                existing.traffic = sum;
            } else if !lost {
                bump(&mut gaps.traffic);
            }
            return;
        }
        if self.buckets.len() == NETWORK_PAGE_SIZE {
            self.expire_buckets(f.at);
            if self.buckets.len() == NETWORK_PAGE_SIZE {
                self.buckets.pop_front();
                bump(&mut gaps.traffic);
            }
        }
        self.buckets.push_back(bucket);
    }
}

fn fields(t: Traffic) -> [bool; 4] {
    [t.sent, t.received, t.sent_packets, t.received_packets].map(|v| v.is_some())
}

// If the measured fields change, neither zero-fill a missing field nor
// report a partial sum as a complete count.
fn combine(a: Traffic, b: Traffic, op: fn(u64, u64) -> Option<u64>) -> Option<Traffic> {
    let field = |left, right| match (left, right) {
        (Some(x), Some(y)) => op(x, y).map(Some),
        (None, None) => Some(None),
        _ => None,
    };
    let value = Traffic {
        source: a.source,
        sent: field(a.sent, b.sent)?,
        received: field(a.received, b.received)?,
        sent_packets: field(a.sent_packets, b.sent_packets)?,
        received_packets: field(a.received_packets, b.received_packets)?,
    };
    value.valid().then_some(value)
}

#[cfg(test)]
mod tests {
    use syte_common::{BootId, Direction, FileId, NetworkFact, PeerSource, ProcessKey, WallTime};

    use super::*;

    fn operation(at: u64, phase: NetPhase, peer: Option<&str>, bytes: u64) -> NetworkRecord {
        let send = phase == NetPhase::UdpSend;
        let bind = phase == NetPhase::UdpBind;
        let row = NetworkRecord {
            boot_id: BootId::from_bytes([7; 16]),
            seq: at,
            fact: NetworkFact {
                at: MonoTime::from_nanos(SECOND + at),
                wall: WallTime::from_unix_nanos(1),
                phase,
                socket: Some(SocketKey {
                    netns: 5,
                    lifetime: 6,
                }),
                connection: Connection {
                    protocol: Protocol::Udp,
                    direction: (!bind).then_some(if send {
                        Direction::Outbound
                    } else {
                        Direction::Inbound
                    }),
                    local: Some("192.0.2.1:40000".parse().unwrap()),
                    remote: peer.map(|p| p.parse().unwrap()),
                },
                peer_source: None,
                process: Some(ProcessKey::new(7, 1)),
                actor: NetActor::Caller,
                cgroup: None,
                ifindex: None,
                started: None,
                errno: None,
                traffic: (!bind).then_some(Traffic {
                    source: ByteSource::Syscall,
                    sent: send.then_some(bytes),
                    received: (!send).then_some(bytes),
                    sent_packets: None,
                    received_packets: None,
                }),
            },
            event: None,
            executable: Some(FileId::new(4, 10)),
        };
        assert!(row.valid());
        row
    }

    #[test]
    fn idle_counters_are_not_losses_or_caller_evidence() {
        let mut windows = Windows::default();
        let mut gaps = NetworkGaps::default();
        let since = MonoTime::from_nanos(1);
        let mut row = operation(1, NetPhase::UdpSend, Some("192.0.2.4:443"), 10);
        row.fact.connection.protocol = Protocol::Tcp;
        row.fact.phase = NetPhase::Transfer;
        row.fact.actor = NetActor::Originator;
        row.fact.traffic.as_mut().unwrap().source = ByteSource::SocketCounter;
        assert!(row.valid());
        windows.record(&row, since, &mut gaps);
        assert!(windows.totals().items().is_empty());
        windows.expire(MonoTime::from_nanos(2 * WINDOW));
        row.fact.at = MonoTime::from_nanos(2 * WINDOW + 1);
        row.fact.traffic.as_mut().unwrap().sent = Some(14);
        windows.record(&row, since, &mut gaps);
        windows.expire(MonoTime::from_nanos(2 * MEMORY_NS));
        assert!(windows.buckets.is_empty() && windows.tracked.is_empty());
        let totals = windows.totals();
        let t = &totals.items()[0];
        assert_eq!(
            (t.sent, t.received, t.process, t.executable),
            (Some(4), None, None, None)
        );
        row.fact.phase = NetPhase::Failed;
        row.fact.at = MonoTime::from_nanos(2 * MEMORY_NS + 1);
        row.fact.socket.as_mut().unwrap().lifetime += 1;
        windows.record(&row, since, &mut gaps);
        assert_eq!(gaps, NetworkGaps::default());
        assert_eq!(windows.totals(), totals);
    }

    #[test]
    fn evicted_subtotals_are_not_silently_restarted_after_normal_bucket_rotation() {
        let mut windows = Windows::default();
        let mut gaps = NetworkGaps::default();
        let since = MonoTime::from_nanos(1);
        for i in 1..=66 {
            let mut row = operation(i * SECOND, NetPhase::UdpSend, None, 5);
            row.fact.process = Some(ProcessKey::new(7, if i == 66 { 1 } else { i }));
            windows.expire(row.fact.at);
            windows.record(&row, since, &mut gaps);
            if i <= 64 {
                assert!(gaps.traffic.is_none());
            }
        }
        let totals = windows.totals();
        assert_eq!(totals.items().len(), NETWORK_PAGE_SIZE);
        assert!(!totals.is_truncated());
        assert_eq!(gaps.traffic, Some(2));
        let newest = &totals.items()[0];
        assert_eq!(newest.process, Some(ProcessKey::new(7, 1)));
        assert!(newest.incomplete);
        assert_eq!(newest.sent, Some(5));
        assert!(!totals.items()[2].incomplete);
    }

    #[test]
    fn a_connected_socket_peer_has_its_own_labelled_bucket() {
        let mut windows = Windows::default();
        let mut gaps = NetworkGaps::default();
        let peer = Some("192.0.2.4:443");
        for (at, source, bytes) in [
            (1, PeerSource::Message, 5),
            (2, PeerSource::ConnectedSocket, 7),
            (3, PeerSource::Message, 1),
            (4, PeerSource::ConnectedSocket, 2),
        ] {
            let mut row = operation(at, NetPhase::UdpReceive, peer, bytes);
            row.fact.peer_source = Some(source);
            windows.record(&row, MonoTime::from_nanos(1), &mut gaps);
        }
        let snapshot = windows.snapshot(MonoTime::from_nanos(2 * SECOND));
        let rows: Vec<_> = snapshot
            .items()
            .iter()
            .map(|b| (b.valid(), b.peer_source, b.traffic.received))
            .collect();
        assert_eq!(
            rows,
            [
                (true, Some(PeerSource::ConnectedSocket), Some(9)),
                (true, Some(PeerSource::Message), Some(6)),
            ]
        );
        assert_eq!(gaps, NetworkGaps::default());
    }

    #[test]
    fn unknown_peers_count_for_the_caller_and_socket_but_no_known_peer() {
        let mut windows = Windows::default();
        let mut gaps = NetworkGaps::default();
        let known = Some("192.0.2.4:443");
        for row in [
            operation(1, NetPhase::UdpBind, None, 0),
            operation(2, NetPhase::UdpSend, None, 7),
            operation(3, NetPhase::UdpSend, known, 5),
            operation(4, NetPhase::UdpSend, None, 11),
            operation(5, NetPhase::UdpReceive, None, 3),
            operation(6, NetPhase::UdpReceive, known, 2),
        ] {
            windows.record(&row, MonoTime::from_nanos(1), &mut gaps);
        }
        let snapshot = windows.snapshot(MonoTime::from_nanos(2 * SECOND));
        let rows = snapshot.items();
        let totals = windows.totals();
        assert_eq!(totals.items().len(), 1);
        let t = &totals.items()[0];
        assert_eq!((t.sent, t.received), (Some(23), Some(5)));
        assert_eq!(gaps, NetworkGaps::default());
        assert!(rows.iter().all(|b| b.valid()
            && b.process == Some(ProcessKey::new(7, 1))
            && b.socket.is_some()
            && b.executable.is_some()));
        let shown: Vec<_> = rows
            .iter()
            .rev()
            .map(|b| {
                (
                    b.connection.remote.map(|p| p.to_string()),
                    b.traffic.sent,
                    b.traffic.received,
                )
            })
            .collect();
        let known = known.map(str::to_owned);
        assert_eq!(
            shown,
            [
                (None, Some(18), None),
                (known.clone(), Some(5), None),
                (None, None, Some(3)),
                (known, None, Some(2)),
            ]
        );
    }
}
