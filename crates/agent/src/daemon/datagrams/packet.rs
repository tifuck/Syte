use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use syte_common::{MonoTime, UdpObservation};

use super::dns::{self, Scope};
use super::host::{LOOPBACK, Local};

pub(super) const IPV4: u16 = 0x0800;
pub(super) const IPV6: u16 = 0x86dd;

pub(super) fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct Parsed {
    pub observation: UdpObservation,
    pub dns: Option<dns::Message>,
}

// None means even the tuple is unavailable. A readable rejection must never
// be published as an observation, but can invalidate a DNS transaction.
pub(super) type Packet = Result<Parsed, Invalid>;

#[cfg_attr(test, derive(Clone, Debug))]
pub(super) struct Invalid {
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub at: MonoTime,
    pub question: bool,
}

pub(super) fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] != 0 && ip.octets()[0] < 224,
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn endpoints(data: &[u8], protocol: u16) -> Option<(SocketAddr, SocketAddr, usize)> {
    let (src, dst, offset): (IpAddr, IpAddr, usize) = match protocol {
        IPV4 if data.first() == Some(&0x45)
            && *data.get(9)? == 17
            && word(data, 6)? & 0x3fff == 0 =>
        {
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(data.get(12..16)?).ok()?).into(),
                Ipv4Addr::from(<[u8; 4]>::try_from(data.get(16..20)?).ok()?).into(),
                20,
            )
        }
        IPV6 if data.first()? >> 4 == 6 && *data.get(6)? == 17 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?).into(),
            Ipv6Addr::from(<[u8; 16]>::try_from(data.get(24..40)?).ok()?).into(),
            40,
        ),
        _ => return None,
    };
    Some((
        SocketAddr::new(src, word(data, offset)?),
        SocketAddr::new(dst, word(data, offset + 2)?),
        offset,
    ))
}

fn length(data: &[u8], protocol: u16) -> Option<u16> {
    match protocol {
        IPV4 => {
            let ip = data.get(..20)?;
            if ip[8] == 0 || word(ip, 6)? & !0x4000 != 0 {
                return None;
            }
            let sum = ip.as_chunks::<2>().0.iter().fold(0u16, |sum, &pair| {
                let (sum, carry) = sum.overflowing_add(u16::from_be_bytes(pair));
                sum + u16::from(carry)
            });
            if sum != u16::MAX {
                return None;
            }
            word(ip, 2)?.checked_sub(20)
        }
        IPV6 => {
            let ip = data.get(..40)?;
            if ip[7] == 0 || word(data, 46)? == 0 {
                return None;
            }
            word(ip, 4)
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
    let protocol = u16::from_be(link.sll_protocol);
    let (source, destination, offset) = endpoints(data, protocol)?;
    let (src, dst) = (source.ip(), destination.ip());
    let validate = || {
        let len = length(data, protocol)?;
        let udp = data.get(offset..)?;
        let bytes = len.checked_sub(8)?;
        if word(udp, 4)? != len || !unicast(src) || !unicast(dst) {
            return None;
        }
        let (local, remote) = if outbound {
            (source, destination)
        } else {
            (destination, source)
        };
        let loopback = link.sll_hatype == LOOPBACK;
        let assigned = |ip| {
            locals.iter().any(|entry| {
                entry.excluded.is_none()
                    && entry.index == link.sll_ifindex
                    && entry.kind == link.sll_hatype
                    && entry.ip == ip
            })
        };
        let stub_reply = scope == Scope::Answers
            && outbound
            && loopback
            && src.is_ipv4()
            && source.port() == 53
            && destination.port() != 53
            && assigned(dst)
            && !locals.iter().any(|entry| entry.ip == src);
        if !(assigned(local.ip()) || stub_reply)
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
        packet.valid().then_some(Parsed {
            observation: packet,
            dns,
        })
    };
    if let Some(packet) = validate() {
        return Some(Ok(packet));
    }
    if scope != Scope::Answers {
        return None;
    }
    let question = outbound && destination.port() == 53;
    let (client, server) = if question {
        (source, destination)
    } else if source.port() == 53 && (!outbound || link.sll_hatype == LOOPBACK) {
        (destination, source)
    } else {
        return None;
    };
    Some(Err(Invalid {
        client,
        server,
        at,
        question,
    }))
}
