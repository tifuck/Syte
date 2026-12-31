//! Host UDP/53 only. A packet is not a socket operation, a question is not
//! a visit and the process sending to a resolver need not be its client.
//! No encrypted DNS, aliases, authority data or resolver-chain inference.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use syte_common::{MonoTime, NameText, ProcessKey, UdpObservation};

use super::packet::{unicast, word};

#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Scope {
    Off,
    #[default]
    Questions,
    Answers,
}

pub(super) const QUERY_MAX: usize = 12 + 255 + 4 + 11;
pub(super) const REPLY_MAX: usize = 512;
pub(super) const RR_MAX: u16 = 8;
pub(super) const QUERY_FORBIDDEN: u16 = !(0x0100 | 0x0020 | 0x0010); // RD, AD, CD
pub(super) const REPLY_MASK: u16 = !(0x0400 | 0x0100 | 0x0080 | 0x0020 | 0x0010);
const WINDOW: u64 = 2_000_000_000;
const RETRY_GUARD: u64 = 5_000_000_000;
pub(super) const SEND_SKEW: u64 = 250_000_000;
pub(super) const RETENTION: u64 = 60_000_000_000;
const PENDING: usize = 128;
const SENDS: usize = 256;
const PAGE: usize = 64;

#[derive(PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
struct Question {
    id: u16,
    name: NameText,
    qtype: u16,
}

#[cfg_attr(test, derive(Clone))]
struct Address {
    ip: IpAddr,
    ttl: u32,
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct Message {
    question: Question,
    addresses: Vec<Address>,
}

impl Address {
    fn deadline(&self, at: MonoTime) -> u64 {
        at.as_nanos()
            .saturating_add(u64::from(self.ttl) * 1_000_000_000)
    }
}

impl Message {
    pub(super) fn query(&self) -> Option<NameText> {
        self.addresses
            .is_empty()
            .then(|| self.question.name.clone())
    }
}

// Only the single pointer to the start of the question is recognized for
// answer owners. No pointer following or expansion of attacker-sized data.
fn name(mut rest: &[u8]) -> Option<(NameText, &[u8])> {
    let mut name = Vec::new();
    loop {
        let (&len, body) = rest.split_first()?;
        if len == 0 {
            return (!name.is_empty()).then(|| (NameText::from_bytes(&name), body));
        }
        let (label, next) = body.split_at_checked(usize::from(len))?;
        if len > 63
            || label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        if name.len() + label.len() > 253 {
            return None;
        }
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        rest = next;
    }
}

// Reject the entire message on a malformed or unsupported record, including
// trailing records. Permit one empty EDNS(0) OPT with just the DO flag.
pub(super) fn parse(dns: &[u8], reply: bool) -> Option<Message> {
    let count = word(dns, 6)?;
    let flags = word(dns, 2)?;
    if word(dns, 4)? != 1 || word(dns, 8)? != 0 {
        return None;
    }
    if reply {
        if dns.len() > REPLY_MAX || flags & REPLY_MASK != 0x8000 || !(1..=RR_MAX).contains(&count) {
            return None;
        }
    } else if dns.len() > QUERY_MAX || flags & QUERY_FORBIDDEN != 0 || count != 0 {
        return None;
    }
    let (qname, fields) = name(dns.get(12..)?)?;
    let qtype = word(fields, 0)?;
    if matches!(qtype, 0 | 41 | 249..=254 | 65535) || word(fields, 2)? != 1 {
        return None;
    }
    let mut rest = fields.get(4..)?;
    let mut addresses = Vec::with_capacity(count.into());
    for _ in 0..count {
        if let Some(body) = rest.strip_prefix(&[0xc0, 12]) {
            rest = body;
        } else {
            let (owner, body) = name(rest)?;
            if owner != qname {
                return None;
            }
            rest = body;
        }
        if word(rest, 0)? != qtype || word(rest, 2)? != 1 {
            return None;
        }
        let ttl = u32::from_be_bytes(rest.get(4..8)?.try_into().ok()?);
        let len = word(rest, 8)?;
        let (data, next) = rest.get(10..)?.split_at_checked(len.into())?;
        let ip = match qtype {
            1 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
            28 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => return None,
        };
        if ttl == 0
            || ttl > i32::MAX as u32
            || !unicast(ip)
            || addresses.iter().any(|a: &Address| a.ip == ip)
        {
            return None;
        }
        addresses.push(Address { ip, ttl });
        rest = next;
    }
    match word(dns, 10)? {
        0 if rest.is_empty() => {}
        1 if rest.len() == 11
            && rest[0] == 0
            && word(rest, 1)? == 41
            && word(rest, 3)? >= 512
            && word(rest, 5)? == 0
            && word(rest, 7)? & !0x8000 == 0
            && word(rest, 9)? == 0 => {}
        _ => return None,
    }
    Some(Message {
        question: Question {
            id: word(dns, 0)?,
            name: qname,
            qtype,
        },
        addresses,
    })
}

/// One successful UDP send, never a sampled holder or an aggregate. `at` is
/// the operation's CLOCK_BOOTTIME timestamp, not metadata arrival. Supply
/// unknown callers too, so they cannot be silently attributed to a neighbor.
#[derive(Clone, Copy)]
pub(crate) struct DnsSend {
    pub at: MonoTime,
    pub netns: u64,
    pub lifetime: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub bytes: u64,
    pub requester: Option<ProcessKey>,
}

/// Separate IN question and address rows. `expires` caps even long TTLs; no
/// row may be used after its scope epoch changes. Deliberately no Debug.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "DTO consumed by the optional live network worker")
)]
#[derive(Clone)]
pub(crate) struct DnsEvidence {
    pub at: MonoTime,
    pub query_at: MonoTime,
    pub netns: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub question: NameText,
    pub txid: u16,
    pub qtype: u16,
    pub answer: Option<IpAddr>,
    pub ttl_s: Option<u32>,
    pub expires: MonoTime,
    /// Conflicting transactions have no answer. Overlapping send candidates
    /// can leave an exact packet pair but never identify a caller.
    pub ambiguous: bool,
    pub requester: Option<ProcessKey>,
    pub lifetime: Option<u64>,
}

struct Pending {
    at: MonoTime,
    local: SocketAddr,
    remote: SocketAddr,
    bytes: u32,
    question: Question,
    overlap: bool,
    ambiguous: bool,
    reply: Option<(MonoTime, Vec<Address>)>,
}

impl Pending {
    fn matches(&self, local: SocketAddr, remote: SocketAddr, at: MonoTime) -> bool {
        self.local == local
            && self.remote == remote
            && at >= self.at
            && at.as_nanos() - self.at.as_nanos() < WINDOW
    }

    fn caller(&mut self, sends: &[DnsSend]) -> Option<(ProcessKey, u64)> {
        if self.overlap || self.ambiguous {
            return None;
        }
        let mut candidates = sends.iter().filter(|s| {
            self.local == s.local
                && self.remote == s.remote
                && u64::from(self.bytes) == s.bytes
                && s.at <= self.at
                && self.at.as_nanos() - s.at.as_nanos() <= SEND_SKEW
        });
        let send = candidates.next()?;
        if candidates.next().is_some() {
            self.overlap = true;
            return None;
        }
        let key = send.requester?;
        (send.lifetime != 0
            && key.pid() != 0
            && key.start_ns() != 0
            && key.start_ns() <= send.at.as_nanos())
        .then_some((key, send.lifetime))
    }
}

#[derive(Default)]
pub(super) struct Counts {
    pub matched: u64,
    pub unsupported: u64,
    pub unmatched: u64,
    pub ambiguous: u64,
    pub timeout: u64,
    pub unattributed: u64,
    pub expired: u64,
    pub dropped: u64,
    pub gaps: u64,
}

#[derive(Default)]
pub(super) struct Tracker {
    netns: Option<u64>,
    epoch: u64,
    since: u64,
    checked: u64,
    pending: VecDeque<Pending>,
    // A retry can arrive after the first question was drained. Keep only
    // the tuple and ID, not a second copy of the name or reply.
    recent_ids: VecDeque<(u64, SocketAddr, SocketAddr, u16)>,
    sends: Vec<DnsSend>,
    pub counts: Counts,
}

impl Tracker {
    pub(super) fn reset(&mut self, netns: Option<u64>, since: u64) {
        self.epoch = self.epoch.saturating_add(1);
        self.netns = netns.filter(|&n| n != 0);
        self.since = since;
        self.checked = 0;
        self.counts.dropped = self
            .counts
            .dropped
            .saturating_add(self.pending.len() as u64);
        self.pending.clear();
        self.recent_ids.clear();
        self.sends.clear();
    }

    pub(super) fn epoch(&self) -> Option<u64> {
        self.netns.map(|_| self.epoch)
    }

    // A loss might hide a conflicting sender, retry or second response. Do
    // not match across it, nor let a late response seed the next window.
    pub(super) fn gap(&mut self, now: u64) {
        if self.netns.is_some() {
            self.counts.gaps = self.counts.gaps.saturating_add(1);
            self.reset(self.netns, now.saturating_add(RETRY_GUARD));
        }
    }

    pub(super) fn send(&mut self, send: DnsSend) {
        if self.netns != Some(send.netns)
            || send.remote.port() != 53
            || send.at.as_nanos() < self.since
            || send.bytes > QUERY_MAX as u64
        {
            return;
        }
        if self.sends.len() == SENDS || send.local.ip().is_unspecified() || send.local.port() == 0 {
            self.gap(self.checked.max(send.at.as_nanos()));
            return;
        }
        self.sends.push(send);
    }

    pub(super) fn record(&mut self, packet: &UdpObservation, message: Option<Message>) {
        if self.netns.is_none() {
            return;
        }
        // Loopback has just one (outgoing) copy, including for replies.
        let reply = packet.outbound && packet.local.ip().is_loopback() && packet.local.port() == 53;
        let (local, remote) = if reply {
            (packet.remote, packet.local)
        } else {
            (packet.local, packet.remote)
        };
        if remote.port() != 53 {
            return;
        }
        if local.port() == 53 {
            self.counts.unsupported = self.counts.unsupported.saturating_add(1);
            return;
        }
        let at = packet.at;
        if at.as_nanos() < self.since {
            self.counts.dropped = self.counts.dropped.saturating_add(1);
            return;
        }
        let Some(message) = message else {
            self.counts.unsupported = self.counts.unsupported.saturating_add(1);
            // Header-only and malformed candidates may hide a retry or
            // conflict. The transaction id need not even have been copied.
            for q in &mut self.pending {
                if q.matches(local, remote, at) {
                    q.ambiguous = true;
                    q.reply = None;
                }
            }
            return;
        };
        if !message.addresses.is_empty() {
            let Some(q) = self
                .pending
                .iter_mut()
                .find(|q| q.matches(local, remote, at) && q.question.id == message.question.id)
            else {
                self.counts.unmatched = self.counts.unmatched.saturating_add(1);
                return;
            };
            if q.ambiguous || q.question != message.question || q.reply.is_some() {
                q.ambiguous = true;
                q.reply = None;
            } else {
                q.reply = Some((at, message.addresses));
            }
            return;
        }
        if self.pending.len() == PENDING || self.recent_ids.len() == 4 * PENDING {
            self.counts.dropped = self.counts.dropped.saturating_add(1);
            self.gap(at.as_nanos());
            return;
        }
        let id = message.question.id;
        let retry = self
            .recent_ids
            .iter()
            .any(|&(time, client, server, transaction)| {
                (local, remote, id) == (client, server, transaction)
                    && at.as_nanos().saturating_sub(time) < RETRY_GUARD
            });
        self.recent_ids
            .push_back((at.as_nanos(), local, remote, id));
        let mut next = Pending {
            at,
            local,
            remote,
            bytes: packet.bytes,
            question: message.question,
            overlap: false,
            ambiguous: retry,
            reply: None,
        };
        for q in &mut self.pending {
            if !q.matches(local, remote, at) {
                continue;
            }
            if q.question.id == next.question.id {
                q.ambiguous = true;
                q.reply = None;
                next.ambiguous = true;
            }
            // Socket metadata has no transaction id. One send must never
            // support two packet questions, even with distinct DNS ids.
            if q.bytes == next.bytes && at.as_nanos() - q.at.as_nanos() <= SEND_SKEW {
                q.overlap = true;
                next.overlap = true;
            }
        }
        self.pending.push_back(next);
    }

    // Called on idle batches too. Keep sends through settlement, but never
    // retain an attribution longer than its competing send candidates.
    pub(super) fn checked(&mut self, now: u64) {
        self.checked = now;
        while self
            .recent_ids
            .front()
            .is_some_and(|r| now.saturating_sub(r.0) >= RETRY_GUARD)
        {
            self.recent_ids.pop_front();
        }
        while self
            .pending
            .front()
            .is_some_and(|q| now.saturating_sub(q.at.as_nanos()) >= RETENTION)
        {
            self.pending.pop_front();
            self.counts.expired = self.counts.expired.saturating_add(1);
        }
        for q in &mut self.pending {
            if let Some((at, addresses)) = &mut q.reply {
                let before = addresses.len();
                addresses.retain(|a| a.deadline(*at) > now);
                self.counts.expired = self
                    .counts
                    .expired
                    .saturating_add((before - addresses.len()) as u64);
            }
        }
        let oldest = self.pending.front().map_or(now, |q| q.at.as_nanos());
        self.sends
            .retain(|s| s.at.as_nanos().saturating_add(SEND_SKEW) >= oldest);
    }

    // Let packet revalidation pass the whole matching window before
    // emitting anything. UDP metadata can arrive before or after a reply.
    pub(super) fn drain(&mut self, now: u64, sends_through: Option<MonoTime>) -> Vec<DnsEvidence> {
        let mut rows = Vec::new();
        let Some(netns) = self.netns else { return rows };
        while let Some(q) = self.pending.front() {
            if self.checked.min(now).saturating_sub(q.at.as_nanos()) < WINDOW
                || sends_through.is_some_and(|watermark| watermark < q.at)
                || rows.len() + 1 + q.reply.as_ref().map_or(0, |(_, addrs)| addrs.len()) > PAGE
            {
                break;
            }
            let Some(mut q) = self.pending.pop_front() else {
                break;
            };
            let until = q.at.as_nanos().saturating_add(RETENTION);
            if now >= until {
                self.counts.expired = self.counts.expired.saturating_add(1);
                continue;
            }
            let caller = q.caller(&self.sends).filter(|_| sends_through.is_some());
            if caller.is_none() {
                self.counts.unattributed = self.counts.unattributed.saturating_add(1);
            }
            let query = DnsEvidence {
                at: q.at,
                query_at: q.at,
                netns,
                local: q.local,
                remote: q.remote,
                question: q.question.name,
                txid: q.question.id,
                qtype: q.question.qtype,
                answer: None,
                ttl_s: None,
                expires: MonoTime::from_nanos(until),
                ambiguous: q.ambiguous || q.overlap,
                requester: caller.map(|c| c.0),
                lifetime: caller.map(|c| c.1),
            };
            rows.push(query.clone());
            if query.ambiguous {
                self.counts.ambiguous = self.counts.ambiguous.saturating_add(1);
            }
            if q.ambiguous {
                continue;
            }
            if let Some((at, addresses)) = q.reply {
                for address in addresses {
                    let deadline = address.deadline(at);
                    if now >= deadline {
                        self.counts.expired = self.counts.expired.saturating_add(1);
                        continue;
                    }
                    rows.push(DnsEvidence {
                        at,
                        answer: Some(address.ip),
                        ttl_s: Some(address.ttl),
                        expires: MonoTime::from_nanos(deadline.min(until)),
                        ..query.clone()
                    });
                    self.counts.matched = self.counts.matched.saturating_add(1);
                }
            } else {
                self.counts.timeout = self.counts.timeout.saturating_add(1);
            }
        }
        rows
    }
}
