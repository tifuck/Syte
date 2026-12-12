//! Literals of the rule format: integers (5.3), addresses and networks
//! (5.3, 5.7), durations (7.3, 9.1) and enum names (4.1).

use std::net::IpAddr;
use std::time::Duration;

use antimalware_common::{
    AuthService, Direction, EventKind, Fileless, Outcome, Protocol, SocketFamily, StdioKind,
};

use crate::rules::fields::EnumDomain;
use crate::rules::model::{Cidr, EnumValue};

/// Parses an integer: decimal digits without a leading zero, `0x` and hex
/// digits, or `0o` and octal digits; no sign, no `_`. `None` when the form
/// is wrong or the value does not fit 64 bits.
pub(crate) fn parse_int(text: &str) -> Option<u64> {
    let (digits, radix) = if let Some(hex) = text.strip_prefix("0x") {
        (hex, 16)
    } else if let Some(octal) = text.strip_prefix("0o") {
        (octal, 8)
    } else {
        if text.len() > 1 && text.starts_with('0') {
            return None;
        }
        (text, 10)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// Parses an IP address without a scope id. An IPv4-mapped IPv6 address
/// becomes the IPv4 address, as values are compared (5.7).
pub(crate) fn parse_ip(text: &str) -> Option<IpAddr> {
    text.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Why a CIDR literal is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CidrError {
    /// Not `<address>/<prefix>` with a prefix in range.
    Form,
    /// Host bits are set (`192.0.2.1/24`).
    HostBits,
}

/// Parses `<address>/<prefix length>` with zero host bits. The address is
/// kept as written (an IPv6 network stays IPv6).
pub(crate) fn parse_cidr(text: &str) -> Result<Cidr, CidrError> {
    let (addr, prefix) = text.split_once('/').ok_or(CidrError::Form)?;
    let addr: IpAddr = addr.parse().map_err(|_| CidrError::Form)?;
    if prefix.starts_with("0x") || prefix.starts_with("0o") {
        return Err(CidrError::Form);
    }
    let prefix = parse_int(prefix).ok_or(CidrError::Form)?;
    let (bits, max) = match addr {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    };
    let prefix = u8::try_from(prefix)
        .ok()
        .filter(|&p| u32::from(p) <= max)
        .ok_or(CidrError::Form)?;
    let host_bits = max - u32::from(prefix);
    let host_mask = 1u128.checked_shl(host_bits).map_or(u128::MAX, |b| b - 1);
    if bits & host_mask != 0 {
        return Err(CidrError::HostBits);
    }
    Ok(Cidr { addr, prefix })
}

/// The units of a window (7.3).
pub(crate) const WINDOW_UNITS: &[(&str, u64)] =
    &[("ms", 1), ("s", 1000), ("m", 60_000), ("h", 3_600_000)];

/// The units of a `block_ip` expiry (9.1).
pub(crate) const EXPIRY_UNITS: &[(&str, u64)] =
    &[("m", 60_000), ("h", 3_600_000), ("d", 86_400_000)];

/// Parses `^[1-9][0-9]*<unit>$` for one of `units` (suffix, milliseconds).
/// `None` when the form is wrong or the value overflows.
pub(crate) fn parse_duration(text: &str, units: &[(&str, u64)]) -> Option<Duration> {
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(digits_end);
    if digits.is_empty() || digits.starts_with('0') {
        return None;
    }
    let ms_per_unit = units.iter().find(|(u, _)| *u == unit).map(|(_, ms)| *ms)?;
    let count: u64 = digits.parse().ok()?;
    count.checked_mul(ms_per_unit).map(Duration::from_millis)
}

/// The names of a closed enum domain, or of the known names of an open
/// one.
pub(crate) fn enum_names(domain: EnumDomain) -> Vec<&'static str> {
    match domain {
        EnumDomain::EventKind => EventKind::ALL
            .iter()
            .filter(|&&k| k != EventKind::AlertRaise)
            .map(|k| k.as_str())
            .collect(),
        EnumDomain::StdioKind => STDIO.iter().map(|(n, _)| *n).collect(),
        EnumDomain::Fileless => FILELESS.iter().map(|(n, _)| *n).collect(),
        EnumDomain::Protocol => vec!["tcp", "udp"],
        EnumDomain::Direction => DIRECTION.iter().map(|(n, _)| *n).collect(),
        EnumDomain::SocketFamily => FAMILY.iter().map(|(n, _)| *n).collect(),
        EnumDomain::AuthService => vec!["sshd", "sudo", "su", "login"],
        EnumDomain::Outcome => OUTCOME.iter().map(|(n, _)| *n).collect(),
    }
}

// The wire names of the common enums that have no name table of their own
// (they use serde's `snake_case`); a test checks them against serde.
const STDIO: &[(&str, StdioKind)] = &[
    ("closed", StdioKind::Closed),
    ("tty", StdioKind::Tty),
    ("pipe", StdioKind::Pipe),
    ("socket", StdioKind::Socket),
    ("file", StdioKind::File),
    ("other", StdioKind::Other),
];
const FILELESS: &[(&str, Fileless)] = &[("memfd", Fileless::Memfd), ("deleted", Fileless::Deleted)];
const DIRECTION: &[(&str, Direction)] = &[
    ("outbound", Direction::Outbound),
    ("inbound", Direction::Inbound),
];
const FAMILY: &[(&str, SocketFamily)] = &[
    ("inet", SocketFamily::Inet),
    ("inet6", SocketFamily::Inet6),
    ("packet", SocketFamily::Packet),
];
const OUTCOME: &[(&str, Outcome)] = &[("success", Outcome::Success), ("failure", Outcome::Failure)];

fn lookup<T: Copy>(table: &[(&str, T)], name: &str) -> Option<T> {
    table.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// Parses a name of `domain`. Open domains also take any name valid for
/// `OtherName` (5.3).
pub(crate) fn parse_enum(domain: EnumDomain, name: &str) -> Option<EnumValue> {
    match domain {
        EnumDomain::EventKind => name
            .parse::<EventKind>()
            .ok()
            .filter(|&k| k != EventKind::AlertRaise)
            .map(EnumValue::Kind),
        EnumDomain::StdioKind => lookup(STDIO, name).map(EnumValue::Stdio),
        EnumDomain::Fileless => lookup(FILELESS, name).map(EnumValue::Fileless),
        EnumDomain::Protocol => Protocol::from_name(name).ok().map(EnumValue::Protocol),
        EnumDomain::Direction => lookup(DIRECTION, name).map(EnumValue::Direction),
        EnumDomain::SocketFamily => lookup(FAMILY, name).map(EnumValue::Family),
        EnumDomain::AuthService => AuthService::from_name(name).ok().map(EnumValue::Service),
        EnumDomain::Outcome => lookup(OUTCOME, name).map(EnumValue::Outcome),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_follow_5_3() {
        for (text, value) in [
            ("0", 0),
            ("7", 7),
            ("10", 10),
            ("0x1f", 31),
            ("0xFF", 255),
            ("0o755", 0o755),
            ("0o0", 0),
            ("18446744073709551615", u64::MAX),
            ("0xffffffffffffffff", u64::MAX),
        ] {
            assert_eq!(parse_int(text), Some(value), "{text}");
        }
        for text in [
            "",
            "-1",
            "+1",
            "01",
            "00",
            "1_000",
            "0x",
            "0o",
            "0b1",
            "0o8",
            "0xg",
            "1.0",
            " 1",
            "1 ",
            "0X1f",
            "18446744073709551616",
            "0x10000000000000000",
            "\u{661}",
        ] {
            assert_eq!(parse_int(text), None, "{text:?}");
        }
    }

    #[test]
    fn addresses_follow_5_7() {
        assert_eq!(parse_ip("192.0.2.1"), "192.0.2.1".parse().ok());
        assert_eq!(
            parse_ip("2001:0db8:0:0:0:0:0:1"),
            "2001:db8::1".parse().ok()
        );
        assert_eq!(parse_ip("::ffff:192.0.2.1"), "192.0.2.1".parse().ok());
        for bad in [
            "",
            "192.0.2",
            "192.0.2.256",
            "fe80::1%eth0",
            "fe80::1%1",
            "[::1]",
            "::1/128",
            "localhost",
        ] {
            assert_eq!(parse_ip(bad), None, "{bad}");
        }
    }

    #[test]
    fn networks_reject_host_bits() {
        let ok = parse_cidr("192.0.2.0/24").unwrap();
        assert_eq!((ok.addr(), ok.prefix()), ("192.0.2.0".parse().unwrap(), 24));
        assert!(parse_cidr("0.0.0.0/0").is_ok());
        assert!(parse_cidr("192.0.2.1/32").is_ok());
        assert!(parse_cidr("2001:db8::/32").is_ok());
        assert!(parse_cidr("::/0").is_ok());
        assert!(parse_cidr("2001:db8::1/128").is_ok());
        assert_eq!(parse_cidr("192.0.2.1/24"), Err(CidrError::HostBits));
        assert_eq!(parse_cidr("2001:db8::1/64"), Err(CidrError::HostBits));
        for bad in [
            "192.0.2.0",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.0/",
            "192.0.2.0/024",
            "192.0.2.0/0x8",
            "x/8",
            "192.0.2.0/-1",
            "192.0.2.0/24/1",
        ] {
            assert_eq!(parse_cidr(bad), Err(CidrError::Form), "{bad}");
        }
    }

    #[test]
    fn durations_follow_7_3() {
        let ms = |text| parse_duration(text, WINDOW_UNITS).map(|d| d.as_millis());
        assert_eq!(ms("60s"), Some(60_000));
        assert_eq!(ms("1h"), Some(3_600_000));
        assert_eq!(ms("1500ms"), Some(1500));
        assert_eq!(ms("2m"), Some(120_000));
        for bad in [
            "",
            "s",
            "0s",
            "01s",
            "1",
            "1d",
            "1 s",
            "1S",
            "-1s",
            "1.5s",
            "1sm",
            "99999999999999999999s",
        ] {
            assert_eq!(ms(bad), None, "{bad}");
        }
        assert_eq!(
            parse_duration(&format!("{}h", u64::MAX), WINDOW_UNITS),
            None
        );
        assert_eq!(
            parse_duration("30d", EXPIRY_UNITS),
            Some(Duration::from_secs(30 * 86_400))
        );
        assert_eq!(parse_duration("30s", EXPIRY_UNITS), None);
    }

    #[test]
    fn enum_names_match_the_wire_names() {
        for (name, value) in STDIO {
            assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
        }
        for (name, value) in FILELESS {
            assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
        }
        for (name, value) in DIRECTION {
            assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
        }
        for (name, value) in FAMILY {
            assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
        }
        for (name, value) in OUTCOME {
            assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
        }
        assert_eq!(STDIO.len(), 6);
        assert_eq!(
            enum_names(EnumDomain::EventKind).len(),
            EventKind::ALL.len() - 1
        );
        assert_eq!(parse_enum(EnumDomain::EventKind, "alert.raise"), None);
        assert_eq!(
            parse_enum(EnumDomain::Protocol, "sctp"),
            Protocol::from_name("sctp").ok().map(EnumValue::Protocol)
        );
        assert_eq!(parse_enum(EnumDomain::Protocol, "SCTP"), None);
        assert_eq!(parse_enum(EnumDomain::Direction, "sideways"), None);
        for domain in [
            EnumDomain::EventKind,
            EnumDomain::StdioKind,
            EnumDomain::Fileless,
            EnumDomain::Protocol,
            EnumDomain::Direction,
            EnumDomain::SocketFamily,
            EnumDomain::AuthService,
            EnumDomain::Outcome,
        ] {
            for name in enum_names(domain) {
                assert!(parse_enum(domain, name).is_some(), "{name}");
            }
        }
    }
}
