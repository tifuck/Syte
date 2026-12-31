//! Opt-in local network indicators. No file access, provider, DNS resolution
//! or attribution. The caller supplies independently approved publications
//! and a trustworthy UTC reading **at lookup**, not the event timestamp.
//!
//! Files use the `#ioc-list 1` framing with exactly `#type: ip` or
//! `#type: domain`, a `local-` id, `#source: in-house`,
//! `#license: MIT OR Apache-2.0` and the trusted publication's UTC `#date`.
//! Labels are checked, not retained. Domains are exact ASCII hostnames;
//! `*.example.com` explicitly includes descendants but not the apex.
//! Ordinary pack and local IOC parsing does not opt into this profile.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::Digest;
use syte_common::{Direction, Event, EventPayload, NameText, Protocol, Sha256, WallTime};

use super::parse::{IN_HOUSE_LICENSE, Net, mask4, mask6, network_file, parse_net};
use super::set::NEXT_GENERATION;
use crate::rules::Cidr;

/// One source bit per list, including lists that later expire.
pub const MAX_LISTS: usize = u16::BITS as usize;
/// Aggregate input limit per immutable generation.
pub const MAX_BYTES: usize = 2 << 20;
/// Aggregate lines, including headers, comments and duplicates.
pub const MAX_LINES: usize = 32_768;
const MAX_LIFETIME_NS: u64 = 30 * 86_400 * 1_000_000_000;

/// Approval from a trusted operator channel, separate from the file. The
/// caller must check ownership, licence, authorization and revocation; a
/// digest calculated from the candidate itself is **not** an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// Expected digest of the complete file, including its header.
    pub sha256: Sha256,
    /// Trusted publication instant, not a file timestamp or reload date.
    pub published: WallTime,
    /// Exclusive validity limit, no more than 30 days after publication.
    pub expires: WallTime,
}

/// Refusal of a whole candidate generation. No user-supplied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    /// Too many lists, bytes or lines.
    Limit,
    /// Missing clock, future publication, expiry or invalid lifetime.
    Time,
    /// The supplied bytes do not match the trusted digest.
    Digest,
    /// Invalid header, entry, duplicate list id or empty file.
    Invalid,
}

/// Unknown is distinct from an actual miss against active data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// Not a TCP attempt or accept.
    NotStart,
    /// Inconsistent direction, missing or unusable endpoint.
    InvalidPeer,
    /// Malformed or incomplete DNS name.
    InvalidName,
    /// Missing or regressed UTC clock.
    Clock,
    /// No approved lists of this kind.
    Absent,
    /// No unexpired lists of this kind.
    Expired,
    /// Several active lists claim the same most specific indicator.
    Ambiguous,
}

/// A unique, valid match. Attach alongside the original event citation;
/// the list says nothing about the outcome or actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit<'a, T> {
    /// Matched prefix or canonical domain pattern.
    pub indicator: T,
    /// Validated local identifier, not a path or URL.
    pub list: &'a str,
    /// Only in-house data is accepted.
    pub source: &'static str,
    /// Licence bound by the approved digest.
    pub license: &'static str,
    /// Digest, publication and expiry of the matched list.
    pub approval: Approval,
    /// Process-local generation, not a persistent id.
    pub generation: u64,
    /// UTC clock used for this decision.
    pub matched_at: WallTime,
}

/// At least one active list was checked. A partial miss is not a clean bill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup<'a, T> {
    /// Most specific active match, if any.
    pub hit: Option<Hit<'a, T>>,
    /// Lists of this kind excluded at lookup because they expired.
    pub expired: u32,
}

/// A bounded, immutable set of operator-approved lists. Replace the whole
/// snapshot on reload, including removal, scope change or revocation. Never
/// reuse hits across calls or fall back to the ordinary set on a gap.
pub struct NetworkIndicators {
    generation: u64,
    latest: AtomicU64,
    lists: Vec<(Box<str>, Approval)>,
    ip_lists: u16,
    domain_lists: u16,
    networks: BTreeMap<Net, u16>,
    domains: BTreeMap<Box<str>, u16>,
}

impl NetworkIndicators {
    /// Validate off the event path. An empty slice explicitly removes all
    /// lists. On error the caller may keep an earlier publication only
    /// while still authorized; its original expiry continues to apply.
    pub fn load(files: &[(&[u8], Approval)], now: Option<WallTime>) -> Result<Self, LoadError> {
        let now = now.ok_or(LoadError::Time)?;
        if files.len() > MAX_LISTS {
            return Err(LoadError::Limit);
        }
        let mut set = Self {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            latest: AtomicU64::new(now.as_unix_nanos()),
            lists: Vec::new(),
            ip_lists: 0,
            domain_lists: 0,
            networks: BTreeMap::new(),
            domains: BTreeMap::new(),
        };
        let (mut bytes_left, mut lines_left) = (MAX_BYTES, MAX_LINES);
        for &(bytes, approval) in files {
            bytes_left = bytes_left
                .checked_sub(bytes.len())
                .ok_or(LoadError::Limit)?;
            let lines = bytes.split_inclusive(|&b| b == b'\n').count();
            lines_left = lines_left.checked_sub(lines).ok_or(LoadError::Limit)?;
            if approval.published > now
                || now >= approval.expires
                || approval.expires.as_unix_nanos() - approval.published.as_unix_nanos()
                    > MAX_LIFETIME_NS
            {
                return Err(LoadError::Time);
            }
            if Sha256::from_bytes(sha2::Sha256::digest(bytes).into()) != approval.sha256 {
                return Err(LoadError::Digest);
            }
            let date = approval.published.to_string();
            let day = date.split_once('T').ok_or(LoadError::Time)?.0;
            let file = network_file(bytes, day).ok_or(LoadError::Invalid)?;
            if set.lists.iter().any(|(id, _)| id.as_ref() == file.id) {
                return Err(LoadError::Invalid);
            }
            let bit = 1u16 << set.lists.len();
            set.lists.push((file.id.into(), approval));
            if file.ip {
                set.ip_lists |= bit;
                for text in file.entries {
                    let net = parse_net(text).map_err(|_| LoadError::Invalid)?;
                    *set.networks.entry(net).or_default() |= bit;
                }
            } else {
                set.domain_lists |= bit;
                for text in file.entries {
                    let pattern = canonical(text, true).ok_or(LoadError::Invalid)?;
                    *set.domains.entry(pattern.into()).or_default() |= bit;
                }
            }
        }
        Ok(set)
    }

    /// Identifier of this generation, including when empty.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Only actual connection starts, never listeners, closes or holders.
    pub fn lookup_event(
        &self,
        event: &Event,
        now: Option<WallTime>,
    ) -> Result<Lookup<'_, Cidr>, Gap> {
        let (connection, direction) = match &event.payload {
            EventPayload::NetConnect(c) => (c, Direction::Outbound),
            EventPayload::NetAccept(c) => (c, Direction::Inbound),
            _ => return Err(Gap::NotStart),
        };
        if connection.protocol != Protocol::Tcp || connection.direction != Some(direction) {
            return Err(Gap::InvalidPeer);
        }
        self.lookup_peer(connection.remote.ok_or(Gap::InvalidPeer)?, now)
    }

    /// For a validated operation's remote endpoint only. Mapped addresses
    /// use IPv4. At most 33 or 129 ordered map probes, longest prefix first.
    pub fn lookup_peer(
        &self,
        peer: SocketAddr,
        now: Option<WallTime>,
    ) -> Result<Lookup<'_, Cidr>, Gap> {
        let ip = peer.ip().to_canonical();
        if peer.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(Gap::InvalidPeer);
        }
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let candidates = (0..=width).rev().filter_map(|prefix| {
            let (net, addr) = match ip {
                IpAddr::V4(v4) => {
                    let bits = u32::from(v4) & mask4(prefix);
                    (Net::V4(bits, prefix), IpAddr::V4(bits.into()))
                }
                IpAddr::V6(v6) => {
                    let bits = u128::from(v6) & mask6(prefix);
                    (Net::V6(bits, prefix), IpAddr::V6(bits.into()))
                }
            };
            Some((Cidr { addr, prefix }, *self.networks.get(&net)?))
        });
        self.lookup(self.ip_lists, now, candidates)
    }

    /// Match a complete DNS question. Does not infer a visit, an owner or
    /// a relationship between a name and an address. Exact before suffix.
    pub fn lookup_domain(
        &self,
        question: &NameText,
        now: Option<WallTime>,
    ) -> Result<Lookup<'_, &str>, Gap> {
        let name = question
            .as_str()
            .filter(|_| !question.is_truncated())
            .and_then(|s| canonical(s, false))
            .ok_or(Gap::InvalidName)?;
        let exact = self.domains.get_key_value(name.as_str());
        // Reserve one byte before the canonical ASCII name. Move the star
        // just before each dot, reusing the buffer for every suffix probe.
        let mut pattern = format!("*{name}");
        let suffixes = name.match_indices('.').filter_map(|(index, _)| {
            pattern.replace_range(index..=index, "*");
            self.domains.get_key_value(&pattern[index..])
        });
        let candidates = exact
            .into_iter()
            .chain(suffixes)
            .map(|(key, &bits)| (key.as_ref(), bits));
        self.lookup(self.domain_lists, now, candidates)
    }

    fn lookup<T>(
        &self,
        lists: u16,
        now: Option<WallTime>,
        candidates: impl Iterator<Item = (T, u16)>,
    ) -> Result<Lookup<'_, T>, Gap> {
        let now = now.ok_or(Gap::Clock)?;
        let ns = now.as_unix_nanos();
        if self.latest.fetch_max(ns, Ordering::Relaxed) > ns {
            return Err(Gap::Clock);
        }
        if lists == 0 {
            return Err(Gap::Absent);
        }
        let mut active = lists;
        for (i, (_, approval)) in self.lists.iter().enumerate() {
            if now >= approval.expires {
                active &= !(1 << i);
            }
        }
        if active == 0 {
            return Err(Gap::Expired);
        }
        let expired = (lists ^ active).count_ones();
        for (indicator, bits) in candidates {
            let live = bits & active;
            if live == 0 {
                continue;
            }
            if !live.is_power_of_two() {
                return Err(Gap::Ambiguous);
            }
            let index = live.trailing_zeros() as usize;
            let (list, approval) = &self.lists[index];
            let hit = Hit {
                indicator,
                list,
                source: "in-house",
                license: IN_HOUSE_LICENSE,
                approval: *approval,
                generation: self.generation,
                matched_at: now,
            };
            return Ok(Lookup {
                hit: Some(hit),
                expired,
            });
        }
        Ok(Lookup { hit: None, expired })
    }
}

fn canonical(text: &str, pattern: bool) -> Option<String> {
    let name = text.strip_suffix('.').unwrap_or(text);
    let host = if pattern {
        name.strip_prefix("*.").unwrap_or(name)
    } else {
        name
    };
    if name.len() > 253 || !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in host.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(name.to_ascii_lowercase())
}
