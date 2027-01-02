//! Fixed-size histories. Count only what was measured, never fill a missing
//! interval with zero or promote an old sample into a current one.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::{IpAddr, SocketAddr};

use syte_common::{ByteSource, Connection, Direction, DnsEvidence, MonoTime, Traffic};

use super::{MINUTE, NetworkLosses, Pattern, SECOND, Signal, bump};

/// FIFO by admission on the nondecreasing consumer clock. One index entry
/// per key even for a long-running flow. No hot-path scans for a victim.
pub(super) struct Table<K, V, const N: usize> {
    entries: HashMap<K, V>,
    order: VecDeque<(K, u64)>,
}

impl<K, V, const N: usize> Default for Table<K, V, N> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: Copy + Eq + Hash, V: Default, const N: usize> Table<K, V, N> {
    pub fn expire(&mut self, now: u64, ttl: u64) {
        while self.order.front().is_some_and(|(_, at)| now - at >= ttl) {
            self.pop();
        }
    }

    fn pop(&mut self) {
        if let Some((key, _)) = self.order.pop_front() {
            self.entries.remove(&key);
        }
    }

    pub fn slot(&mut self, key: K, now: u64, ttl: u64, losses: &mut NetworkLosses) -> &mut V {
        self.expire(now, ttl);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= N {
                bump(&mut losses.evicted);
                self.pop();
            }
            self.order.push_back((key, now));
        }
        self.entries.entry(key).or_default()
    }
}

#[derive(Default)]
pub(super) struct Baseline {
    start: u64,
    last: u64,
    count: u32,
    services: Vec<(u16, bool)>,
    peers: Vec<IpAddr>,
    first_contacts: Distinct<8>,
    limited: bool,
}

/// What one operation says about its peer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Novelty {
    None,
    First,
    /// Reported once: later peers can no longer be told apart from known ones.
    Limit,
}

impl Baseline {
    /// Called only on a first address with a directly observed destination.
    pub fn fan_out(&mut self, at: u64) -> Option<Pattern> {
        let start = self.first_contacts.add(at, at)?;
        Some(Pattern::FanOut { start })
    }

    /// Compare like operations only. Local-only observations can establish
    /// a baseline, but cannot raise a change or a first peer themselves.
    pub fn observe(
        &mut self,
        at: u64,
        endpoint: SocketAddr,
        outbound: bool,
        local: bool,
        losses: &mut NetworkLosses,
    ) -> (Option<(MonoTime, u32)>, Novelty) {
        if at <= self.last {
            bump(&mut losses.stale);
            return (None, Novelty::None);
        }
        let mature = self.count >= 4 && self.last - self.start >= MINUTE;
        self.last = at;
        if self.start == 0 {
            self.start = at;
        }
        let service = (endpoint.port(), local);
        let mut change = None;
        if !self.services.contains(&service) {
            if self.services.len() == 4 {
                bump(&mut losses.saturated);
            } else {
                if !local && mature {
                    change = Some((MonoTime::from_nanos(self.start), self.count));
                }
                self.services.push(service);
            }
        }
        self.count = self.count.saturating_add(1);
        let mut novelty = Novelty::None;
        if outbound && !local && !self.peers.contains(&endpoint.ip()) {
            if self.peers.len() == 32 {
                bump(&mut losses.saturated);
                if !std::mem::replace(&mut self.limited, true) {
                    novelty = Novelty::Limit;
                }
            } else {
                self.peers.push(endpoint.ip());
                novelty = Novelty::First;
            }
        }
        (change, novelty)
    }
}

#[derive(Default)]
pub(super) struct Distinct<const N: usize>(VecDeque<(u64, u64)>);

impl<const N: usize> Distinct<N> {
    pub fn add(&mut self, at: u64, value: u64) -> Option<MonoTime> {
        if self.0.back().is_some_and(|(last, _)| at < *last) {
            return None;
        }
        while self
            .0
            .front()
            .is_some_and(|(first, _)| at - *first >= MINUTE)
        {
            self.0.pop_front();
        }
        if self.0.len() == N || self.0.iter().any(|(_, other)| value == *other) {
            return None;
        }
        self.0.push_back((at, value));
        (self.0.len() == N).then(|| MonoTime::from_nanos(self.0[0].0))
    }
}

/// Operations at similar intervals before a run is reported.
pub(super) const PERIODIC_MIN: u32 = 6;

#[derive(Default)]
pub(super) struct Period {
    first: u64,
    last: u64,
    interval: u64,
    count: u32,
}

impl Period {
    pub fn add(&mut self, at: u64) -> Option<Signal> {
        if at <= self.last {
            return None;
        }
        let gap = at - self.last;
        if self.last == 0 || !(10 * SECOND..=5 * MINUTE).contains(&gap) {
            self.first = at;
            self.count = 1;
        } else if self.count == 1 || self.interval.abs_diff(gap) > self.interval / 20 {
            self.first = self.last;
            self.interval = gap;
            self.count = 2;
        } else {
            self.count = self.count.saturating_add(1);
        }
        self.last = at;
        (self.count >= PERIODIC_MIN).then(|| Signal::Periodic {
            start: MonoTime::from_nanos(self.first),
            interval_ns: self.interval,
            samples: self.count,
        })
    }
}

#[derive(Default)]
pub(super) struct Counters {
    last: u64,
    connection: Option<Connection>,
    totals: [Option<u64>; 2],
}

impl Counters {
    pub fn delta(
        &mut self,
        at: u64,
        connection: &Connection,
        traffic: Traffic,
        losses: &mut NetworkLosses,
    ) -> [Option<u64>; 2] {
        if at <= self.last {
            bump(&mut losses.stale);
            return [None; 2];
        }
        let next = [traffic.sent, traffic.received];
        let mut delta = [None; 2];
        if self.connection.as_ref() == Some(connection) && at - self.last <= MINUTE {
            for i in 0..2 {
                if let (Some(current), Some(base)) = (next[i], self.totals[i]) {
                    delta[i] = current.checked_sub(base);
                    if delta[i].is_none() {
                        bump(&mut losses.accounting);
                    }
                }
            }
        } else if self.connection.is_some() {
            bump(&mut losses.accounting);
        }
        self.connection = Some(connection.clone());
        self.last = at;
        self.totals = next;
        delta
    }
}

#[derive(Default)]
pub(super) struct Volumes([Volume; 2]);

impl Volumes {
    pub fn movement_reported(&mut self, index: usize) {
        self.0[index].movement_reported = true;
    }

    pub fn add(
        &mut self,
        at: u64,
        bytes: [Option<u64>; 2],
        source: ByteSource,
        direction: Option<Direction>,
        losses: &mut NetworkLosses,
    ) -> [(Option<Signal>, Option<Pattern>); 2] {
        std::array::from_fn(|i| {
            bytes[i].map_or((None, None), |n| {
                self.0[i].add(at, n, source, direction, i == 0, losses)
            })
        })
    }
}

#[derive(Default)]
struct Volume {
    start: u64,
    first: u64,
    last: u64,
    bytes: u64,
    prior: [u64; 4],
    movement_reported: bool,
    reported: bool,
}

impl Volume {
    // Bucket deltas by observation time, not purported wire time. Four
    // previous non-empty minutes and an absolute floor avoid cold-start hits.
    fn add(
        &mut self,
        at: u64,
        bytes: u64,
        source: ByteSource,
        direction: Option<Direction>,
        upload: bool,
        losses: &mut NetworkLosses,
    ) -> (Option<Signal>, Option<Pattern>) {
        const FLOOR: u64 = 64 * 1024 * 1024;
        if at < self.last || bytes == 0 {
            return (None, None);
        }
        self.last = at;
        if self.start == 0 || at - self.start >= 2 * MINUTE {
            self.prior = [0; 4];
            self.start = at;
            self.movement_reported = false;
            self.bytes = 0;
            self.reported = false;
        } else if at - self.start >= MINUTE {
            self.prior.rotate_left(1);
            self.prior[3] = self.bytes;
            self.start += MINUTE;
            self.movement_reported = false;
            self.bytes = 0;
            self.reported = false;
        }
        let Some(total) = self.bytes.checked_add(bytes) else {
            bump(&mut losses.accounting);
            *self = Self::default();
            return (None, None);
        };
        if self.bytes == 0 {
            self.first = at;
        }
        let movement = (source == ByteSource::Syscall
            && direction.is_some()
            && !self.movement_reported
            && total >= FLOOR)
            .then(|| Pattern::Movement {
                start: MonoTime::from_nanos(self.first),
                upload,
                bytes: total,
            });
        self.bytes = total;
        let peak = self.prior.iter().copied().max().unwrap_or_default();
        if self.reported || self.prior.contains(&0) || total < FLOOR || total / 8 < peak {
            return (None, movement);
        }
        self.reported = true;
        (
            Some(Signal::Transfer {
                start: MonoTime::from_nanos(self.start),
                source,
                upload,
                bytes: total,
                peak,
            }),
            movement,
        )
    }
}

/// Return only ephemeral fingerprints. Exclude reverse lookups, local
/// discovery, IDNs and simple counters. A single unusual name is not a hit.
pub(super) fn unusual_label(dns: &DnsEvidence, hash: &RandomState) -> Option<(u64, u64, bool)> {
    let (label, parent) = dns.question.as_str()?.split_once('.')?;
    let direct = !parent.contains('.');
    if label.len() < (if direct { 16 } else { 32 })
        || (direct
            && (!matches!(dns.qtype, 1 | 28)
                || parent.len() < 2
                || !parent.bytes().all(|b| b.is_ascii_alphabetic())))
        || matches!(
            parent.rsplit('.').next(),
            Some("arpa" | "local" | "localhost")
        )
    {
        return None;
    }
    let mut digits = 0;
    let mut symbols = 0_u64;
    for b in label.bytes() {
        if !b.is_ascii_alphanumeric() {
            return None;
        }
        if b.is_ascii_digit() {
            digits += 1;
        }
        symbols |= 1 << (b % 64);
    }
    if digits < 4 || label.len() - digits < 4 || symbols.count_ones() < 12 {
        return None;
    }
    // Count distinct prefixes for direct names, not just changing suffix counters.
    let value = if direct {
        &label.as_bytes()[..12]
    } else {
        label.as_bytes()
    };
    Some((hash.hash_one(value), hash.hash_one(parent), direct))
}
