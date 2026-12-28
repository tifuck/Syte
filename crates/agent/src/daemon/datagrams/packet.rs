use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use syte_common::{MonoTime, NameText, UdpObservation};

use super::host::Local;

pub(super) const DNS_MAX: usize = 12 + 255 + 4 + 11;
pub(super) const DNS_FORBIDDEN: u16 = !(0x0100 | 0x0020 | 0x0010); // allow RD, AD, CD
pub(super) const IPV4: u16 = 0x0800;
pub(super) const IPV6: u16 = 0x86dd;

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

// Only one uncompressed IN question and optionally an empty EDNS(0)
// OPT with just the DO flag permitted. Never chase pointers or parse options.
fn question(dns: &[u8]) -> Option<NameText> {
    if dns.len() > DNS_MAX
        || word(dns, 2)? & DNS_FORBIDDEN != 0
        || dns.get(4..10)? != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let mut rest = dns.get(12..)?;
    let mut name = Vec::new();
    loop {
        let (&len, body) = rest.split_first()?;
        if len == 0 {
            break;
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
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        rest = next;
    }
    if name.is_empty() || name.len() > 253 || word(rest, 3)? != 1 {
        return None;
    }
    let extra = rest.get(5..)?;
    match word(dns, 10)? {
        0 if extra.is_empty() => {}
        1 if extra.len() == 11
            && extra[0] == 0
            && word(extra, 1)? == 41
            && word(extra, 3)? >= 512
            && word(extra, 5)? == 0
            && word(extra, 7)? & !0x8000 == 0
            && word(extra, 9)? == 0 => {}
        _ => return None,
    }
    // Reject reserved, pseudo-record and zone transfer types.
    match word(rest, 1)? {
        0 | 41 | 249..=254 | 65535 => None,
        _ => Some(NameText::from_bytes(&name)),
    }
}

fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] != 0 && ip.octets()[0] < 224,
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn header(data: &[u8], protocol: u16) -> Option<(IpAddr, IpAddr, usize, u16)> {
    match protocol {
        IPV4 => {
            let ip = data.get(..20)?;
            if ip[0] != 0x45 || ip[8] == 0 || ip[9] != 17 || word(ip, 6)? & !0x4000 != 0 {
                return None;
            }
            let sum = ip.as_chunks::<2>().0.iter().fold(0u16, |sum, &pair| {
                let (sum, carry) = sum.overflowing_add(u16::from_be_bytes(pair));
                sum + u16::from(carry)
            });
            if sum != u16::MAX {
                return None;
            }
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(&ip[12..16]).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&ip[16..20]).ok()?);
            Some((src.into(), dst.into(), 20, word(ip, 2)?.checked_sub(20)?))
        }
        IPV6 => {
            let ip = data.get(..40)?;
            if ip[0] >> 4 != 6 || ip[6] != 17 || ip[7] == 0 || word(data, 46)? == 0 {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).ok()?);
            Some((src.into(), dst.into(), 40, word(ip, 4)?))
        }
        _ => None,
    }
}

// The filter checks original frame length before truncating the copy.
// UDP checksums cannot be recomputed from a header-only snapshot.
pub(super) fn parse(
    data: &[u8],
    link: &libc::sockaddr_ll,
    locals: &[Local],
    dns_queries: bool,
    at: MonoTime,
) -> Option<UdpObservation> {
    let outbound = match link.sll_pkttype {
        4 => true,  // PACKET_OUTGOING
        0 => false, // PACKET_HOST
        _ => return None,
    };
    let (src, dst, offset, len) = header(data, u16::from_be(link.sll_protocol))?;
    let udp = data.get(offset..)?;
    let bytes = len.checked_sub(8)?;
    if word(udp, 4)? != len || !unicast(src) || !unicast(dst) {
        return None;
    }
    let source = SocketAddr::new(src, word(udp, 0)?);
    let destination = SocketAddr::new(dst, word(udp, 2)?);
    let (local, remote) = if outbound {
        (source, destination)
    } else {
        (destination, source)
    };
    let interface = Local {
        index: link.sll_ifindex,
        ip: local.ip(),
    };
    let loopback = link.sll_hatype == 772;
    if !locals.contains(&interface)
        || !matches!(link.sll_hatype, 1 | 772)
        || loopback != local.ip().is_loopback()
        || loopback != remote.ip().is_loopback()
        || (loopback && !outbound)
        || (!loopback && locals.iter().any(|entry| entry.ip == remote.ip()))
    {
        return None;
    }
    let payload = udp.get(8..)?;
    let query = if payload.is_empty() {
        None
    } else if dns_queries
        && outbound
        && destination.port() == 53
        && payload.len() == usize::from(bytes)
    {
        question(payload)
    } else {
        return None;
    };
    let packet = UdpObservation {
        local,
        remote,
        outbound,
        at,
        bytes: bytes.into(),
        query,
    };
    packet.valid().then_some(packet)
}
