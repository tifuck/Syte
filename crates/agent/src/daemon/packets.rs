//! Passive fixed IP headers. No transport bytes except ICMP type/code, no
//! event emission, socket joins, durable rows, or detection inputs.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use syte_common::{Direction, EventKind, Ident, PacketPeer, Sensor, SensorContext, SensorError};

use crate::alerts::{boot_ns, health_clock};
use crate::network::Network;
use crate::runner::MAX_POLL_TIMEOUT;

use super::datagrams::host;

mod filter;
mod socket;

const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86dd;
const BATCH: usize = 128;
const MAX_BATCHES: usize = 8;
const PASS_INTERVAL: Duration = Duration::from_millis(25);

pub(super) fn sensor(network: Network) -> Box<dyn Sensor> {
    Box::new(Packets {
        name: Ident::new("network_packets").unwrap_or_else(|_| unreachable!("literal sensor name")),
        network,
    })
}

struct Packets {
    name: Ident,
    network: Network,
}

struct Session {
    generation: u64,
    checked: u64,
    source: socket::Capture,
}

impl Drop for Packets {
    fn drop(&mut self) {
        self.network.packet_failed();
    }
}

impl Sensor for Packets {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &[]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut retry = Instant::now();
        let mut delay = Duration::from_secs(1);
        let mut capture: Option<Session> = None;
        while !ctx.stop_requested() {
            let scope = self.network.packet_scope();
            // Discard queued copies across a pause or suspend, not just
            // previously published rows. Never date an old backlog as fresh.
            if let Some(session) = &capture
                && (scope.is_none_or(|(generation, _)| generation != session.generation)
                    || boot_ns()
                        .checked_sub(session.checked)
                        .is_none_or(|age| age >= 5_000_000_000))
            {
                capture = None;
                self.network.packet_failed();
            }
            if let Some((generation, udp)) = scope
                && Instant::now() >= retry
            {
                let result = self.collect(&ctx, &mut capture, generation, udp);
                match result {
                    Ok(true) => {
                        delay = Duration::from_secs(1);
                        continue;
                    }
                    Ok(false) => capture = None,
                    Err(error) => {
                        capture = None;
                        self.network.packet_failed();
                        if delay == Duration::from_secs(1) {
                            log::warn!(
                                "host packet monitoring unavailable: {}; retrying",
                                host::reason(&error)
                            );
                        }
                        retry = Instant::now() + delay;
                        delay = (delay * 2).min(Duration::from_secs(30));
                    }
                }
            }
            std::thread::sleep(MAX_POLL_TIMEOUT);
        }
        Ok(())
    }
}

impl Packets {
    fn collect(
        &self,
        ctx: &SensorContext<'_>,
        capture: &mut Option<Session>,
        generation: u64,
        udp: bool,
    ) -> io::Result<bool> {
        let started = Instant::now();
        let start = health_clock().0;
        if capture.is_none() {
            let source = socket::Capture::prepare()?;
            let Some(result) = self.network.while_packets(generation, || source.bind(udp)) else {
                return Ok(false);
            };
            result?;
            *capture = Some(Session {
                generation,
                checked: start.as_nanos(),
                source,
            });
        }
        let Some(session) = capture else {
            return Ok(false);
        };
        let source = &session.source;
        let mut busy = false;
        for _ in 0..MAX_BATCHES {
            if ctx.stop_requested() {
                return Ok(false);
            }
            // No frame may cross an opt-out or resume, even a queued frame.
            let Some(batch) = self.network.while_packets(generation, || source.drain(udp)) else {
                return Ok(false);
            };
            let batch = batch?;
            busy |= !batch.is_empty();
            let seen = batch.len() as u64;
            ctx.seen(seen);
            let dropped = source
                .revalidate()
                .and_then(|()| source.drops())
                .inspect_err(|_| ctx.filtered(seen))?;
            ctx.filtered(batch.iter().filter(|item| item.is_none()).count() as u64);
            session.checked = start.as_nanos();
            if !self
                .network
                .record_packets(generation, start, dropped, source.partial(), &batch)
            {
                return Ok(false);
            }
            if batch.len() < BATCH {
                break;
            }
        }
        if !ctx.stop_requested() && self.network.packet_scope() == Some((generation, udp)) {
            wait_for_pass(busy, started.elapsed(), std::thread::sleep, |timeout| {
                source.wait(timeout)
            })?;
        }
        Ok(true)
    }
}

// Readiness can shorten an idle wait, never the interval between busy passes.
fn wait_for_pass(
    busy: bool,
    elapsed: Duration,
    sleep: impl FnOnce(Duration),
    poll: impl FnOnce(Duration) -> io::Result<()>,
) -> io::Result<()> {
    if !busy {
        return poll(MAX_POLL_TIMEOUT);
    }
    let left = PASS_INTERVAL.saturating_sub(elapsed);
    if !left.is_zero() {
        sleep(left);
    }
    Ok(())
}

#[test]
fn always_ready_packets_cannot_shorten_busy_passes() {
    let mut elapsed = Duration::ZERO;
    for _ in 0..40 {
        let work = Duration::from_millis(3);
        elapsed += work;
        wait_for_pass(true, work, |left| elapsed += left, |_| Ok(())).unwrap();
    }
    assert_eq!(elapsed, Duration::from_secs(1));
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

// The locked filter checks original lengths before truncation. Revalidate
// the copied prefix, device, local address and direction independently.
fn parse(
    data: &[u8],
    link: &libc::sockaddr_ll,
    locals: &[host::Local],
    udp: bool,
) -> Option<PacketPeer> {
    let (src, dst, protocol, header, length) = match u16::from_be(link.sll_protocol) {
        IPV4 => {
            let ip = data.get(..20)?;
            if ip[0] != 0x45 || ip[8] == 0 || word(ip, 6)? & !0x4000 != 0 {
                return None;
            }
            let sum = ip.as_chunks::<2>().0.iter().fold(0u16, |sum, &pair| {
                let (sum, carry) = sum.overflowing_add(u16::from_be_bytes(pair));
                sum + u16::from(carry)
            });
            if sum != u16::MAX {
                return None;
            }
            let addr =
                |bytes: &[u8]| Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)));
            (
                addr(&ip[12..16])?,
                addr(&ip[16..20])?,
                ip[9],
                20,
                word(ip, 2)?.checked_sub(20)?,
            )
        }
        IPV6 => {
            let ip = data.get(..40)?;
            if ip[0] >> 4 != 6 || ip[7] == 0 {
                return None;
            }
            let addr = |bytes: &[u8]| {
                Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes).ok()?,
                )))
            };
            (
                addr(&ip[8..24])?,
                addr(&ip[24..40])?,
                ip[6],
                40,
                word(ip, 4)?,
            )
        }
        _ => return None,
    };
    let (local, peer, direction) = match link.sll_pkttype {
        libc::PACKET_OUTGOING => (src, dst, Direction::Outbound),
        libc::PACKET_HOST => (dst, src, Direction::Inbound),
        _ => return None,
    };
    let interface = host::Local {
        index: link.sll_ifindex,
        ip: local,
        kind: link.sll_hatype,
        excluded: None,
    };
    if !locals.contains(&interface)
        || local.is_loopback() != (link.sll_hatype == host::LOOPBACK)
        || local.is_loopback() != peer.is_loopback()
        || (!local.is_loopback() && locals.iter().any(|l| l.ip == peer))
        || local.to_canonical() != local
        || local.is_unspecified()
        || local.is_multicast()
        || matches!(local, IpAddr::V4(ip) if !(1..224).contains(&ip.octets()[0]))
    {
        return None;
    }
    let min = match protocol {
        1 | 17 | 58 => 8,
        6 => 20,
        _ => 1,
    };
    if length < min {
        return None;
    }
    let icmp = match (protocol, data.get(header..)?) {
        (1 | 58, &[kind, code]) => Some([kind, code]),
        (_, &[]) => None,
        _ => return None,
    };
    let row = PacketPeer {
        peer,
        ifindex: u32::try_from(link.sll_ifindex).ok()?,
        direction,
        protocol,
        icmp,
        count: 1,
    };
    row.valid(udp).then_some(row)
}

#[cfg(test)]
mod tests;
