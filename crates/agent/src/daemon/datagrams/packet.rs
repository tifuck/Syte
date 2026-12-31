use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use syte_common::{MonoTime, UdpObservation};

use super::dns::{self, Scope};
use super::host::Local;

pub(super) const IPV4: u16 = 0x0800;
pub(super) const IPV6: u16 = 0x86dd;

pub(super) fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct Packet {
    pub observation: UdpObservation,
    pub dns: Option<dns::Message>,
}

pub(super) fn unicast(ip: IpAddr) -> bool {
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
    scope: Scope,
    at: MonoTime,
) -> Option<Packet> {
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
    let dns = if payload.is_empty() {
        None
    } else if scope == Scope::Off || payload.len() != usize::from(bytes) {
        return None;
    } else if outbound && destination.port() == 53 {
        dns::parse(payload, false)
    } else if scope == Scope::Answers && (!outbound || loopback) && source.port() == 53 {
        dns::parse(payload, true)
    } else {
        return None;
    };
    let packet = UdpObservation {
        local,
        remote,
        outbound,
        at,
        bytes: bytes.into(),
        query: dns.as_ref().and_then(dns::Message::query),
    };
    packet.valid().then_some(Packet {
        observation: packet,
        dns,
    })
}
