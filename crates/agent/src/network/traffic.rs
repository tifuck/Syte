//! Operation deltas use completed one-second BOOTTIME buckets. Socket
//! counters instead span their actual sampling interval. Never spread a
//! counter over intervening seconds or assign it to an earlier caller.

use std::collections::{HashMap, VecDeque};

use syte_common::{
    ByteSource, Connection, List, MonoTime, NETWORK_PAGE_SIZE, NetActor, NetPhase, NetworkGaps,
    NetworkRecord, Protocol, SocketKey, Traffic, TrafficBucket,
};

use super::{SECOND, bump};

const TRACKED: usize = 512;
const WINDOW: u64 = 60 * SECOND;

struct Track {
    at: MonoTime,
    // None after a successful operation measurement: do not add overlapping
    // socket counters, even when reported by a different hook at close.
    counter: Option<(Connection, Traffic)>,
}

#[derive(Default)]
pub(super) struct Windows {
    tracked: HashMap<SocketKey, Track>,
    buckets: VecDeque<TrafficBucket>,
}

impl Windows {
    pub(super) fn expire(&mut self, at: MonoTime, gaps: &mut NetworkGaps) {
        let cutoff = at.as_nanos().saturating_sub(WINDOW);
        self.buckets.retain(|b| b.end.as_nanos() > cutoff);
        self.tracked.retain(|_, t| {
            if t.at.as_nanos() > cutoff {
                return true;
            }
            if t.counter.is_some() {
                bump(&mut gaps.traffic);
            }
            false
        });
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
                    .is_some_and(|v| v.counter.is_some())
            {
                bump(&mut gaps.traffic);
            }
            return;
        };
        if self
            .tracked
            .get(&socket)
            .is_some_and(|prev| prev.at >= f.at)
        {
            bump(&mut gaps.traffic);
            return;
        }
        let previous = self.tracked.remove(&socket);
        if !terminal && self.tracked.len() == TRACKED {
            bump(&mut gaps.traffic);
            return;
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
                // UDP sockets can carry traffic to unrelated peers. A socket
                // total and the current peer do not establish a peer delta.
                if f.connection.protocol != Protocol::Tcp || f.connection.remote.is_none() {
                    bump(&mut gaps.traffic);
                    return;
                }
                if let Some(prev) = previous {
                    let Some((connection, baseline)) = prev.counter else {
                        if !terminal {
                            self.tracked.insert(socket, prev);
                        }
                        bump(&mut gaps.traffic);
                        return;
                    };
                    if connection != f.connection || f.at.as_nanos() - prev.at.as_nanos() > WINDOW {
                        bump(&mut gaps.traffic);
                        return;
                    }
                    // A regressing counter is not the next baseline. Otherwise
                    // recovery to its old value would count the same bytes twice.
                    let Some(delta) = combine(t, baseline, u64::checked_sub) else {
                        bump(&mut gaps.traffic);
                        return;
                    };
                    bucket.start = prev.at;
                    bucket.traffic = delta;
                }
                if !terminal {
                    self.tracked.insert(
                        socket,
                        Track {
                            at: f.at,
                            counter: Some((f.connection.clone(), t)),
                        },
                    );
                }
                if bucket.start == bucket.end {
                    if f.phase != NetPhase::Established {
                        bump(&mut gaps.traffic);
                    }
                    return;
                }
            }
            ByteSource::Syscall => {
                self.tracked.insert(
                    socket,
                    Track {
                        at: f.at,
                        counter: None,
                    },
                );
                let base = f.at.as_nanos() / SECOND * SECOND;
                bucket.start = MonoTime::from_nanos(base).max(since);
                bucket.end = MonoTime::from_nanos(base.saturating_add(SECOND));
                if f.actor == NetActor::Caller {
                    bucket.process = f.process;
                    bucket.executable = row.executable;
                }
                if let Some(existing) = self.buckets.iter_mut().rev().find(|b| {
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
                }) {
                    if let Some(sum) = combine(existing.traffic, t, u64::checked_add) {
                        existing.traffic = sum;
                    } else {
                        bump(&mut gaps.traffic);
                    }
                    return;
                }
            }
        }
        if !bucket.valid() {
            bump(&mut gaps.traffic);
            return;
        }
        if self.buckets.len() == NETWORK_PAGE_SIZE {
            self.buckets.pop_front();
            bump(&mut gaps.traffic);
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
