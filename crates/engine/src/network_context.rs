//! Optional offline peer **display estimates**. No I/O, clock reads, IOC
//! matching, scores or actions. A prefix does not identify the operator of
//! a service, a person or a precise location. Never persist or cache hits.
//!
//! # Local contract
//!
//! Leave [`NetworkContext`] empty unless explicitly enabled. Only operator-
//! authored data for local display is supported, not provider files or feeds.
//! The loader must obtain a [`ContextPin`] from independently trusted local
//! configuration, never from the candidate or its directory. Review ownership,
//! dates, terms and removal before pinning. Use trusted parent directories,
//! open without following symlinks or blocking on a FIFO, verify the descriptor
//! (regular, root-owned, not group/other writable), and read at most
//! [`MAX_BYTES`] + 1 under a deadline. Refuse an extra byte or changed file.
//! Load off the event path, one candidate at a time. Clear on disable, pause,
//! revocation, missing file, failed read or loss of trust. Pass current trusted
//! wall time, not event time or mtime; pass `None` if uncertain.
//!
//! # Format 1
//!
//! ASCII, exactly one TAB between fields, LF after every line. Header then
//! 1..=[`MAX_ROWS`] records, no comments or blank lines:
//!
//! ```text
//! syte-network-context-v1  operator-authored  local-display-only  edition  published_ns  expires_ns
//! CIDR  country_code  country_name  ASN  organization
//! ```
//!
//! The first three fields are literals. Numbers are positive canonical decimal;
//! edition and ASN are `u32`, dates Unix nanoseconds. Validity is at most 30 days
//! from publication. Country codes are two uppercase letters excluding private
//! assignments. Country and organization labels are at most 64 and 96 bytes,
//! respectively. Start with a letter or digit, include at least one letter,
//! and use only ASCII letters, digits, spaces (not trailing) and `.,'-()`.
//! Private ASNs, AS_TRANS and the last number of each ASN space are refused.
//! Codes, names and ASNs are not checked against registries. Reject the whole
//! file on ambiguous labels, overlapping ranges or special-use space, including
//! documentation addresses. Lookup is allocation-free, O(log rows).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use sha2::Digest;
use syte_common::{Sha256, WallTime};

/// Maximum bytes, including header and line endings.
pub const MAX_BYTES: usize = 512 * 1024;
/// Maximum distinct, disjoint prefixes in one generation.
pub const MAX_ROWS: usize = 4096;
const MAX_AGE_NS: u64 = 30 * 86_400 * 1_000_000_000;
const SOURCE: &str = "operator-authored";
const TERMS: &str = "local-display-only";

/// Independent approval for exactly one snapshot and validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextPin {
    /// SHA-256 of the complete file, including its header.
    pub digest: Sha256,
    /// Trusted publication time, inclusive.
    pub published: WallTime,
    /// Trusted removal deadline, exclusive.
    pub expires: WallTime,
}

/// An approximate prefix association at lookup time, not historical evidence.
#[derive(Debug, PartialEq, Eq)]
pub struct PeerContext<'a> {
    /// Matched canonical CIDR, with mapped IPv4 represented as IPv4.
    pub prefix: &'a str,
    /// Operator-supplied two-letter country code.
    pub country_code: &'a str,
    /// Country label, distinct from the data source.
    pub country_name: &'a str,
    /// Autonomous system number, not an assertion of service ownership.
    pub asn: u32,
    /// Organization associated with the ASN.
    pub organization: &'a str,
    /// First-party origin.
    pub source: &'static str,
    /// Permitted use of this snapshot.
    pub terms: &'static str,
    /// Operator's edition number.
    pub edition: u32,
    /// Digest, publication and expiry of the matching generation.
    pub pin: ContextPin,
    /// Age since trusted publication, in nanoseconds.
    pub age_ns: u64,
    /// Mandatory display qualification, not a confidence or risk score.
    pub uncertainty: &'static str,
}

/// Fixed refusal reasons; never log untrusted file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    /// Too many bytes or rows.
    Limit,
    /// Bytes differ from the independently pinned digest.
    Digest,
    /// Malformed header, row, label, ASN or non-public network.
    Format,
    /// Duplicate or overlapping networks, or inconsistent labels.
    Conflict,
    /// Missing, mismatched, future or overlong validity window.
    Validity,
    /// No trusted clock or wall time moved backwards.
    Clock,
    /// The removal deadline has been reached.
    Expired,
}

/// At most one approved snapshot. Empty by default.
#[derive(Default)]
pub struct NetworkContext {
    active: Option<Generation>,
    rows: Vec<Row>,
}

struct Generation {
    pin: ContextPin,
    edition: u32,
    checked: WallTime,
}

struct Row {
    first: IpAddr,
    last: IpAddr,
    prefix: Box<str>,
    code: Box<str>,
    country: Box<str>,
    asn: u32,
    organization: Box<str>,
}

impl NetworkContext {
    /// Drop the generation and its entire index, including after revocation.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Replace all entries or leave context disabled on **any** refusal.
    /// No fallback to an old pin, stale labels or a partially parsed file.
    pub fn replace(
        &mut self,
        bytes: &[u8],
        pin: ContextPin,
        now: Option<WallTime>,
    ) -> Result<(), ContextError> {
        let previous = self.active.take();
        self.clear();
        if bytes.len() > MAX_BYTES {
            return Err(ContextError::Limit);
        }
        let now = now.ok_or(ContextError::Clock)?;
        if previous.is_some_and(|old| now < old.checked) {
            return Err(ContextError::Clock);
        }
        let published = pin.published.as_unix_nanos();
        let expires = pin.expires.as_unix_nanos();
        if published == 0
            || expires <= published
            || expires - published > MAX_AGE_NS
            || now < pin.published
        {
            return Err(ContextError::Validity);
        }
        if now >= pin.expires {
            return Err(ContextError::Expired);
        }
        if Sha256::from_bytes(sha2::Sha256::digest(bytes).into()) != pin.digest {
            return Err(ContextError::Digest);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ContextError::Format)?;
        let mut lines = text
            .strip_suffix('\n')
            .ok_or(ContextError::Format)?
            .split('\n');
        let [magic, source, terms, edition, start, end] =
            fields(lines.next().ok_or(ContextError::Format)?)?;
        if magic != "syte-network-context-v1" || source != SOURCE || terms != TERMS {
            return Err(ContextError::Format);
        }
        let edition = positive(edition).ok_or(ContextError::Format)?;
        if positive(start) != Some(published) || positive(end) != Some(expires) {
            return Err(ContextError::Validity);
        }
        let rows = parse_rows(lines)?;
        self.rows = rows;
        self.active = Some(Generation {
            pin,
            edition,
            checked: now,
        });
        Ok(())
    }

    /// `Ok(None)` means disabled or unknown. A clock fault or expiry discards
    /// the whole snapshot; a later clock change cannot resurrect it.
    pub fn lookup(
        &mut self,
        peer: IpAddr,
        now: Option<WallTime>,
    ) -> Result<Option<PeerContext<'_>>, ContextError> {
        let Some(active) = &mut self.active else {
            return Ok(None);
        };
        let Some(now) = now.filter(|time| *time >= active.checked) else {
            self.clear();
            return Err(ContextError::Clock);
        };
        if now >= active.pin.expires {
            self.clear();
            return Err(ContextError::Expired);
        }
        active.checked = now;
        let peer = peer.to_canonical();
        let end = self.rows.partition_point(|row| row.first <= peer);
        let Some(row) = self.rows[..end].last().filter(|row| peer <= row.last) else {
            return Ok(None);
        };
        Ok(Some(PeerContext {
            prefix: &row.prefix,
            country_code: &row.code,
            country_name: &row.country,
            asn: row.asn,
            organization: &row.organization,
            source: SOURCE,
            terms: TERMS,
            edition: active.edition,
            pin: active.pin,
            age_ns: now.as_unix_nanos() - active.pin.published.as_unix_nanos(),
            uncertainty: "Approximate prefix association",
        }))
    }
}

fn positive<T: FromStr>(text: &str) -> Option<T> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn fields<const N: usize>(line: &str) -> Result<[&str; N], ContextError> {
    if line.len() > 256 {
        return Err(ContextError::Limit);
    }
    if !line.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(ContextError::Format);
    }
    let mut parts = line.split('\t');
    let mut values = [""; N];
    for value in &mut values {
        *value = parts.next().ok_or(ContextError::Format)?;
    }
    if parts.next().is_some() {
        return Err(ContextError::Format);
    }
    Ok(values)
}

fn label(name: &str, max: usize) -> bool {
    name.len() <= max
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !name.ends_with(' ')
        && name.bytes().any(|b| b.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .,'-()".contains(&b))
}

fn parse_rows<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Vec<Row>, ContextError> {
    let mut countries = BTreeMap::new();
    let mut codes = BTreeMap::new();
    let mut organizations = BTreeMap::new();
    let mut rows = Vec::new();
    for line in lines {
        if rows.len() == MAX_ROWS {
            return Err(ContextError::Limit);
        }
        let [cidr, code, country, number, organization] = fields(line)?;
        let (first, last, length) = network(cidr).ok_or(ContextError::Format)?;
        let asn: u32 = positive(number).ok_or(ContextError::Format)?;
        if code.len() != 2
            || !code.bytes().all(|b| b.is_ascii_uppercase())
            || matches!(
                code.as_bytes(),
                b"AA" | b"ZZ" | [b'X', _] | [b'Q', b'M'..=b'Z']
            )
            || !label(country, 64)
            || !label(organization, 96)
            || matches!(asn, 23456 | 64512..=65535 | 4_200_000_000..)
        {
            return Err(ContextError::Format);
        }
        if countries
            .insert(code, country)
            .is_some_and(|old| old != country)
            || codes.insert(country, code).is_some_and(|old| old != code)
            || organizations
                .insert(asn, organization)
                .is_some_and(|old| old != organization)
        {
            return Err(ContextError::Conflict);
        }
        rows.push(Row {
            first,
            last,
            prefix: format!("{first}/{length}").into(),
            code: code.into(),
            country: country.into(),
            asn,
            organization: organization.into(),
        });
    }
    if rows.is_empty() {
        return Err(ContextError::Format);
    }
    rows.sort_unstable_by_key(|row| row.first);
    if rows.windows(2).any(|pair| pair[0].last >= pair[1].first) {
        return Err(ContextError::Conflict);
    }
    Ok(rows)
}

// Reject even a *containing* prefix of special-use space. Two CIDRs overlap
// iff their leading bits agree through the shorter of the two lengths.
fn network(cidr: &str) -> Option<(IpAddr, IpAddr, u8)> {
    let (address, length) = cidr.split_once('/')?;
    let raw = address.parse::<IpAddr>().ok()?;
    let first = raw.to_canonical();
    let mut length: u8 = positive(length)?;
    if raw != first {
        length = length.checked_sub(96)?;
    }
    let last = match first {
        IpAddr::V4(ip) => {
            let bits = ip.to_bits();
            if length > 32
                || SPECIAL_V4.iter().any(|&(base, len)| {
                    (bits ^ u32::from_be_bytes(base)).leading_zeros() >= u32::from(length.min(len))
                })
            {
                return None;
            }
            let host = u32::MAX.checked_shr(u32::from(length)).unwrap_or_default();
            if bits & host != 0 {
                return None;
            }
            IpAddr::V4(Ipv4Addr::from_bits(bits | host))
        }
        IpAddr::V6(ip) => {
            let bits = ip.to_bits();
            // Only global unicast 2000::/3, minus special assignments.
            if !(3..=128).contains(&length)
                || bits >> 125 != 1
                || SPECIAL_V6
                    .iter()
                    .any(|&(base, len)| (bits ^ base).leading_zeros() >= u32::from(length.min(len)))
            {
                return None;
            }
            let host = u128::MAX.checked_shr(u32::from(length)).unwrap_or_default();
            if bits & host != 0 {
                return None;
            }
            IpAddr::V6(Ipv6Addr::from_bits(bits | host))
        }
    };
    Some((first, last, length))
}

// Conservative exclusions include protocol assignments and anycast services,
// even where globally reachable. Multicast and reserved space share 224/3.
const SPECIAL_V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 31, 196, 0], 24),
    ([192, 52, 193, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([192, 175, 48, 0], 24),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 3),
];
const SPECIAL_V6: &[(u128, u8)] = &[
    (0x2001 << 112, 23),
    (0x2001_0db8 << 96, 32),
    (0x2002 << 112, 16),
    (0x2620_004f_8000 << 80, 48),
    (0x3fff << 112, 20),
];

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    const HEADER: &str =
        "syte-network-context-v1\toperator-authored\tlocal-display-only\t1\t100\t200\n";
    const LABELS: &str = "EX\tExample Land\t64496\tExample Network";
    const NOW: Option<WallTime> = Some(WallTime::from_unix_nanos(100));

    // Generate synthetic boundary cases just beyond each documentation range.
    fn v4(offset: u32) -> Ipv4Addr {
        Ipv4Addr::from_bits(Ipv4Addr::new(192, 0, 2, 255).to_bits() + 1 + offset)
    }

    fn v6(offset: u128) -> Ipv6Addr {
        let docs: Ipv6Addr = "2001:db8::".parse().unwrap();
        Ipv6Addr::from_bits(docs.to_bits() + (1 << 96) + offset)
    }

    fn pin(bytes: &[u8]) -> ContextPin {
        ContextPin {
            digest: Sha256::from_bytes(sha2::Sha256::digest(bytes).into()),
            published: WallTime::from_unix_nanos(100),
            expires: WallTime::from_unix_nanos(200),
        }
    }

    fn load(ctx: &mut NetworkContext, text: &str) -> Result<(), ContextError> {
        ctx.replace(text.as_bytes(), pin(text.as_bytes()), NOW)
    }

    fn snapshot() -> String {
        format!("{HEADER}{}/32\t{LABELS}\n", v4(0))
    }

    #[test]
    fn canonical_mapped_ranges_bounds_and_provenance() {
        let mut ctx = NetworkContext::default();
        assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
        let file = format!(
            "{HEADER}{}/126\t{LABELS}\n{}/120\t{LABELS}\n",
            v6(0),
            v4(0).to_ipv6_mapped()
        );
        load(&mut ctx, &file).unwrap();
        for peer in [
            IpAddr::V4(v4(0)),
            v4(255).into(),
            v4(1).to_ipv6_mapped().into(),
        ] {
            let hit = ctx
                .lookup(peer, Some(WallTime::from_unix_nanos(150)))
                .unwrap()
                .unwrap();
            assert_eq!(hit.prefix, format!("{}/24", v4(0)));
            assert_eq!((hit.country_code, hit.country_name), ("EX", "Example Land"));
            assert_eq!((hit.asn, hit.organization), (64496, "Example Network"));
            assert_eq!(
                (hit.source, hit.terms, hit.edition),
                ("operator-authored", "local-display-only", 1)
            );
            assert_eq!((hit.pin, hit.age_ns), (pin(file.as_bytes()), 50));
            assert_eq!(hit.uncertainty, "Approximate prefix association");
        }
        let now = Some(WallTime::from_unix_nanos(199));
        for peer in [v6(0), v6(3)] {
            assert_eq!(
                ctx.lookup(peer.into(), now).unwrap().unwrap().prefix,
                format!("{}/126", v6(0))
            );
        }
        for peer in [
            v4(256).into(),
            v6(4).into(),
            v4(1).to_ipv6_compatible().into(),
            "192.0.2.255".parse().unwrap(),
        ] {
            assert_eq!(ctx.lookup(peer, now), Ok(None));
        }
    }

    #[test]
    fn replacement_removal_revocation_and_failed_loads_cannot_reuse_hits() {
        let mut ctx = NetworkContext::default();
        let old = snapshot();
        let next = old
            .replace("\t1\t100", "\t2\t100")
            .replace("Example Network", "New Network");
        load(&mut ctx, &old).unwrap();
        load(&mut ctx, &next).unwrap();
        let hit = ctx.lookup(v4(0).into(), NOW).unwrap().unwrap();
        assert_eq!((hit.organization, hit.edition), ("New Network", 2));
        load(&mut ctx, &format!("{HEADER}{}/128\t{LABELS}\n", v6(5))).unwrap();
        assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
        assert!(ctx.lookup(v6(5).into(), NOW).unwrap().is_some());
        ctx.clear();
        assert_eq!(ctx.lookup(v6(5).into(), NOW), Ok(None));
        load(&mut ctx, &old).unwrap();
        assert_eq!(
            ctx.replace(next.as_bytes(), pin(old.as_bytes()), NOW),
            Err(ContextError::Digest)
        );
        assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
        assert_eq!(
            ctx.replace(&[0xff], pin(old.as_bytes()), NOW),
            Err(ContextError::Digest)
        );
        assert_eq!(
            load(&mut ctx, &(old + "invalid\n")),
            Err(ContextError::Format)
        );
        assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
    }

    #[test]
    fn trusted_window_at_load_and_every_lookup() {
        let mut ctx = NetworkContext::default();
        let file = snapshot();
        let bytes = file.as_bytes();
        let approved = pin(bytes);
        let time = |ns| Some(WallTime::from_unix_nanos(ns));
        for (now, error) in [
            (None, ContextError::Clock),
            (time(99), ContextError::Validity),
            (time(200), ContextError::Expired),
        ] {
            assert_eq!(ctx.replace(bytes, approved, now), Err(error));
        }
        for (start, end) in [
            (0, 200),
            (99, 200),
            (100, 199),
            (100, 100),
            (100, 101 + MAX_AGE_NS),
        ] {
            let bad = ContextPin {
                published: WallTime::from_unix_nanos(start),
                expires: WallTime::from_unix_nanos(end),
                ..approved
            };
            assert_eq!(ctx.replace(bytes, bad, NOW), Err(ContextError::Validity));
        }
        for (now, error) in [
            (None, ContextError::Clock),
            (time(150), ContextError::Clock),
            (time(200), ContextError::Expired),
        ] {
            load(&mut ctx, &file).unwrap();
            assert!(ctx.lookup(v4(0).into(), time(199)).unwrap().is_some());
            assert_eq!(ctx.lookup(v4(0).into(), now), Err(error));
            assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
        }
        load(&mut ctx, &file).unwrap();
        assert_eq!(
            ctx.replace(bytes, approved, time(200)),
            Err(ContextError::Expired)
        );
        assert_eq!(ctx.lookup(v4(0).into(), NOW), Ok(None));
    }

    #[test]
    fn conflicting_labels_and_normalized_overlap_reject_the_entire_file() {
        let file = format!("{HEADER}{}/24\t{LABELS}\n", v4(0));
        for row in [
            format!("{}/24\t{LABELS}", v4(0)),
            format!("{}/120\t{LABELS}", v4(0).to_ipv6_mapped()),
            format!("{}/25\t{LABELS}", v4(128)),
            format!(
                "{}/24\t{}",
                v4(256),
                LABELS.replace("Example Land", "Elsewhere")
            ),
            format!("{}/24\t{}", v4(256), LABELS.replace("EX", "EY")),
            format!(
                "{}/24\t{}",
                v4(256),
                LABELS.replace("Example Network", "Other")
            ),
        ] {
            assert_eq!(
                load(&mut NetworkContext::default(), &format!("{file}{row}\n")),
                Err(ContextError::Conflict)
            );
        }
    }

    #[test]
    fn malformed_input_is_not_metadata() {
        let mut ctx = NetworkContext::default();
        let file = snapshot();
        for (from, to) in [
            ("v1", "v2"),
            ("operator-authored", "https://example.com"),
            ("local-display-only", ""),
            ("\t1\t100", "\t01\t100"),
            ("\n", "\r\n"),
            ("EX", "Ex"),
            ("EX", "ZZ"),
            ("EX", "XK"),
            ("Example Land", ""),
            ("Example Land", " Name"),
            ("Example Land", "\u{202e}Name"),
            ("64496", "+64496"),
            ("64496", "0"),
            ("64496", "64512"),
            ("64496", "4294967296"),
            ("Example Network", "\x1b[0m"),
            ("Example Network", "extra\tfield"),
            ("Example Network", &"a".repeat(97)),
        ] {
            assert_eq!(
                load(&mut ctx, &file.replace(from, to)),
                Err(ContextError::Format)
            );
        }
        assert_eq!(load(&mut ctx, HEADER), Err(ContextError::Format));
        assert_eq!(load(&mut ctx, file.trim_end()), Err(ContextError::Format));
        assert_eq!(
            ctx.replace(&[0xff], pin(&[0xff]), NOW),
            Err(ContextError::Format)
        );
    }

    #[test]
    fn special_space_invalid_lengths_zones_and_host_bits_are_never_labeled() {
        for cidr in [
            "0.0.0.0/0",
            "127.0.0.1/32",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "192.0.2.0/24",
            "198.0.0.0/8",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "::/0",
            "::1/128",
            "::ffff:192.0.2.0/120",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
            "64:ff9b::/96",
            "2000::/8",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
            &format!("{}/24", v4(1)),
            &format!("{}/33", v4(0)),
            &format!("{}/032", v4(0)),
            &format!("{}/95", v4(0).to_ipv6_mapped()),
            &format!("{}/129", v6(0)),
            &format!("{}/64", v6(1)),
            &format!("{}%1/128", v6(0)),
        ] {
            assert!(network(cidr).is_none(), "{cidr}");
        }
    }

    #[test]
    fn bounded_bytes_lines_and_rows() {
        let mut ctx = NetworkContext::default();
        let mut file = HEADER.to_owned();
        for n in (0..MAX_ROWS).rev() {
            writeln!(&mut file, "{}/128\t{LABELS}", v6(n as u128)).unwrap();
        }
        load(&mut ctx, &file).unwrap();
        assert!(ctx.lookup(v6(0).into(), NOW).unwrap().is_some());
        assert!(
            ctx.lookup(v6(MAX_ROWS as u128 - 1).into(), NOW)
                .unwrap()
                .is_some()
        );
        writeln!(&mut file, "{}/128\t{LABELS}", v6(MAX_ROWS as u128)).unwrap();
        assert_eq!(load(&mut ctx, &file), Err(ContextError::Limit));
        assert_eq!(
            load(&mut ctx, &format!("{HEADER}{}\n", "a".repeat(257))),
            Err(ContextError::Limit)
        );
        assert_eq!(
            ctx.replace(&vec![0; MAX_BYTES + 1], pin(b""), NOW),
            Err(ContextError::Limit)
        );
    }
}
