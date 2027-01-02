use std::net::{Ipv4Addr, Ipv6Addr};

use syte_common::{
    ByteSource, Connection, Direction, MonoTime, NameText, NetActor, NetPhase, NetworkFact,
    PeerSource, ProcessKey, Protocol, SocketKey, Traffic,
};

use super::dns::{DnsEvidence, DnsSend, Tracker};

use super::host::Local;
use super::*;

const QUERY: &[u8] = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x07ExAmPle\x03COM\0\0\x01\0\x01";

fn link(protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET.try_into().unwrap(),
        sll_protocol: protocol.to_be(),
        sll_ifindex: 1,
        sll_hatype: 772,
        sll_pkttype: 4,
        sll_halen: 6,
        sll_addr: [0; 8],
    }
}

fn locals() -> [Local; 2] {
    [
        Local {
            index: 1,
            kind: host::LOOPBACK,
            excluded: None,
            ip: Ipv4Addr::LOCALHOST.into(),
        },
        Local {
            index: 2,
            kind: 1,
            excluded: None,
            ip: "2001:db8::1".parse().unwrap(),
        },
    ]
}

fn loopback(payload: &[u8]) -> Vec<u8> {
    loopback_to(payload, 2)
}

fn loopback_to(payload: &[u8], last: u8) -> Vec<u8> {
    let mut data = vec![0u8; 28];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&u16::try_from(28 + payload.len()).unwrap().to_be_bytes());
    data[8..10].copy_from_slice(&[64, 17]);
    data[12..16].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    data[16..20].copy_from_slice(&[127, 0, 0, last]);
    let sum: u32 = data[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u32::from(u16::from_be_bytes(p)))
        .sum();
    let check = !u16::try_from((sum & 65535) + (sum >> 16)).unwrap();
    data[10..12].copy_from_slice(&check.to_be_bytes());
    data[20..24].copy_from_slice(&[0x12, 0x34, 0, 53]);
    data[24..26].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    data.extend_from_slice(payload);
    data
}

fn parse(data: &[u8], link: &libc::sockaddr_ll) -> Option<Packet> {
    packet::parse(
        data,
        link,
        &locals(),
        Scope::Questions,
        MonoTime::from_nanos(1),
    )
}

// Exercise the emitted branch offsets and snapshot lengths without
// opening a socket, attaching a program or sending anything.
fn snapshot(data: &[u8], link: &libc::sockaddr_ll, dns: bool) -> usize {
    snapshot_with(data, link, if dns { Scope::Questions } else { Scope::Off })
}

fn snapshot_with(data: &[u8], link: &libc::sockaddr_ll, scope: Scope) -> usize {
    let (main, extra) = filter::queues(scope);
    let primary = filtered(data, link, main);
    let dns = extra.map_or(0, |queue| filtered(data, link, queue));
    assert!(primary == 0 || dns == 0, "duplicate UDP observation");
    primary + dns
}

fn filtered(data: &[u8], link: &libc::sockaddr_ll, queue: filter::Queue) -> usize {
    filtered_at(data, link, queue, &locals())
}

fn filtered_at(
    data: &[u8],
    link: &libc::sockaddr_ll,
    queue: filter::Queue,
    locals: &[Local],
) -> usize {
    let code = filter::program(locals, queue).unwrap();
    let (mut pc, mut a, mut x) = (0usize, 0u32, 0u32);
    while let Some(op) = code.get(pc) {
        pc += 1;
        let k = op.k;
        let offset = usize::try_from(k).unwrap();
        match op.code {
            0x20 if k == 0xffff_f000 => a = u16::from_be(link.sll_protocol).into(),
            0x20 if k == 0xffff_f004 => a = link.sll_pkttype.into(),
            0x20 if k == 0xffff_f008 => a = link.sll_ifindex.try_into().unwrap(),
            0x20 if k == 0xffff_f01c => a = link.sll_hatype.into(),
            0x20 => a = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()),
            0x28 => a = u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap()).into(),
            0x30 => a = data[offset].into(),
            0x80 => a = data.len().try_into().unwrap(),
            0x07 => x = a,
            0x04 => a += k,
            0x14 => a -= k,
            0x54 => a &= k,
            0x05 => pc += offset,
            0x06 => return offset,
            0x16 => return a.try_into().unwrap(),
            jump => {
                let yes = match jump {
                    0x15 => a == k,
                    0x25 => a > k,
                    0x35 => a >= k,
                    0x1d => a == x,
                    0x2d => a > x,
                    _ => panic!("unexpected filter instruction"),
                };
                pc += usize::from(if yes { op.jt } else { op.jf });
            }
        }
    }
    panic!("jump past end of filter")
}

#[test]
fn kernel_limits_plain_dns_to_local_outgoing_and_suppresses_loopback_duplicate() {
    let mut frame = loopback(QUERY);
    let mut addr = link(packet::IPV4);
    assert_eq!(snapshot(&frame, &addr, false), 28);
    assert_eq!(snapshot(&frame, &addr, true), frame.len());
    assert_eq!(snapshot(&frame[..frame.len() - 1], &addr, true), 0);
    let seen = parse(&frame, &addr).unwrap().unwrap().observation;
    assert!(seen.outbound);
    assert_eq!(seen.local.port(), 0x1234);
    assert_eq!(seen.bytes, u32::try_from(QUERY.len()).unwrap());
    assert_eq!(seen.query, Some(NameText::from_bytes(b"example.com")));
    assert!(
        parse(&frame[..28], &addr)
            .unwrap()
            .unwrap()
            .observation
            .query
            .is_none()
    );
    assert!(packet::parse(&frame, &addr, &locals(), Scope::Off, seen.at).is_none());
    for kind in 0..4 {
        addr.sll_pkttype = kind;
        assert_eq!(snapshot(&frame, &addr, true), 0);
        assert!(parse(&frame, &addr).is_none());
    }
    addr.sll_pkttype = 4;
    for (offset, value, limit) in [
        (23, 54, 28),
        (30, 0x81, 28),
        (6, 32, 0),
        (0, 0x46, 0),
        (25, 9, 0),
    ] {
        let old = std::mem::replace(&mut frame[offset], value);
        assert_eq!(snapshot(&frame, &addr, true), limit);
        frame[offset] = old;
    }
    for end in 0..28 {
        assert!(parse(&frame[..end], &addr).is_none());
    }
    frame[10] ^= 1;
    assert!(parse(&frame, &addr).is_none());
}

#[test]
fn only_single_complete_questions_with_optional_empty_opt() {
    let addr = link(packet::IPV4);
    let question = |payload: &[u8]| {
        parse(&loopback(payload), &addr)
            .unwrap()
            .unwrap()
            .observation
            .query
    };
    for (i, value) in [
        (2, 0x81),
        (2, 9),
        (3, 1),
        (5, 2),
        (7, 1),
        (12, 64),
        (12, 0xc0),
        (13, b'-'),
        (13, b'.'),
        (13, 0xff),
        (28, 2),
    ] {
        let mut bytes = QUERY.to_vec();
        bytes[i] = value;
        assert!(question(&bytes).is_none());
    }
    for end in 0..QUERY.len() {
        assert!(question(&QUERY[..end]).is_none());
    }
    let mut opt = QUERY.to_vec();
    opt[11] = 1;
    opt.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    assert_eq!(question(&opt), question(QUERY));
    let frame = loopback(&opt);
    assert_eq!(snapshot(&frame, &addr, true), frame.len());
    *opt.last_mut().unwrap() = 1;
    assert!(question(&opt).is_none());
    opt.push(1);
    assert!(question(&opt).is_none());
}

#[test]
fn ipv6_inbound_headers_only_no_transit_or_extension_headers() {
    let mut addr = link(packet::IPV6);
    addr.sll_pkttype = 0;
    addr.sll_hatype = 1;
    addr.sll_ifindex = 2;
    let mut data = vec![0u8; 48];
    let udp = u16::try_from(8 + QUERY.len()).unwrap().to_be_bytes();
    data[0] = 0x60;
    data[4..6].copy_from_slice(&udp);
    data[6..8].copy_from_slice(&[17, 64]);
    for (start, ip) in [(8, "2001:db8::2"), (24, "2001:db8::1")] {
        data[start..start + 16].copy_from_slice(&ip.parse::<Ipv6Addr>().unwrap().octets());
    }
    data[40..44].copy_from_slice(&[0, 80, 0, 53]);
    data[44..46].copy_from_slice(&udp);
    data[47] = 1;
    data.extend_from_slice(QUERY);
    assert_eq!(snapshot(&data, &addr, true), 48);
    let seen = parse(&data[..48], &addr).unwrap().unwrap().observation;
    assert!(!seen.outbound);
    assert_eq!(seen.local.port(), 53);
    assert!(seen.query.is_none());
    for next in [0, 6, 44, 50] {
        data[6] = next;
        assert_eq!(snapshot(&data, &addr, true), 0);
        assert!(parse(&data[..48], &addr).is_none());
    }
    data[6] = 17;
    addr.sll_pkttype = 4;
    assert_eq!(snapshot(&data, &addr, true), 0);
    assert!(parse(&data, &addr).is_none());
    data[23] = 1;
    data[39] = 2;
    assert_eq!(snapshot(&data, &addr, true), data.len());
    assert!(
        parse(&data, &addr)
            .unwrap()
            .unwrap()
            .observation
            .query
            .is_some()
    );
    data[24] = 0xff;
    assert_eq!(snapshot(&data, &addr, true), 0);
    assert!(parse(&data, &addr).is_none());
    data[24] = 0x20;
    addr.sll_ifindex = 3;
    assert_eq!(snapshot(&data, &addr, true), 0);
    assert!(parse(&data, &addr).is_none());
}

fn losses(stats: &Datagrams) -> [u64; 5] {
    let mut counters = Vec::new();
    stats.counters(&mut counters);
    [
        "network.udp.dropped",
        "network.udp.kernel_dropped",
        "network.udp.recheck_discarded",
        "network.udp.other_discarded",
        "network.udp.stats_failed",
    ]
    .map(|name| {
        let mut rows = counters.iter().filter(|c| c.name.as_str() == name);
        let value = rows.next().unwrap().value;
        assert!(rows.next().is_none(), "duplicate {name}");
        value
    })
}

#[test]
fn startup_and_revalidation_back_off_without_recounting_outages_or_stale_packets() {
    let stats = Datagrams::default();
    let mut pending = Vec::new();
    let mut delay = FIRST_RETRY;
    for secs in [1, 2, 4, 8, 16, 30, 30] {
        assert_eq!(delay, Duration::from_secs(secs));
        let (next, report) = stats.failed(&mut pending, Failure::Capture, Ok(0), delay);
        assert_eq!(report, secs == 1);
        delay = next;
    }
    assert_eq!(stats.pauses.load(Ordering::Relaxed), 1);
    assert_eq!(losses(&stats), [0; 5]);

    stats.active.store(1, Ordering::Relaxed);
    stats.enabled.store(1, Ordering::Relaxed);
    let row = parse(&loopback(QUERY), &link(packet::IPV4)).unwrap();
    stats.publish(std::iter::once(Some(row.clone())), 0, Scope::Questions, 1);
    pending.extend([Some(row.clone()), Some(row)]);
    let (delay, report) = stats.failed(&mut pending, Failure::Recheck, Ok(3), delay);
    assert!(report);
    assert!(pending.is_empty());
    assert!(stats.recent().is_empty());
    assert_eq!(stats.active.load(Ordering::Relaxed), 0);
    assert_eq!(stats.enabled.load(Ordering::Relaxed), 0);
    assert_eq!(losses(&stats), [5, 3, 2, 0, 0]);
    assert_eq!(
        stats.failed(&mut pending, Failure::Capture, Ok(0), delay),
        (MAX_RETRY, false)
    );
    assert_eq!(stats.sent.load(Ordering::Relaxed), 1);
    assert_eq!(stats.queries.load(Ordering::Relaxed), 1);
    assert_eq!(losses(&stats), [5, 3, 2, 0, 0]);
    assert_eq!(stats.pauses.load(Ordering::Relaxed), 2);
}

#[test]
fn recheck_discard_is_not_a_kernel_drop_or_a_published_packet() {
    let stats = Datagrams::default();
    let row = parse(&loopback(QUERY), &link(packet::IPV4)).unwrap();
    let mut pending = vec![Some(row), None];
    stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
    assert_eq!(losses(&stats), [2, 0, 2, 0, 0]);
    assert!(pending.is_empty());
    assert!(stats.recent().is_empty());
    assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
    assert_eq!(stats.queries.load(Ordering::Relaxed), 0);
    assert_eq!(stats.invalid.load(Ordering::Relaxed), 0);
    stats.active.store(1, Ordering::Release);
    stats.publish(pending.drain(..), 2, Scope::Questions, 1);
    assert_eq!(losses(&stats), [4, 2, 2, 0, 0]);
    assert!(stats.recent().is_empty());
}

#[test]
fn capture_and_statistics_failures_do_not_imply_a_failed_recheck() {
    let stats = Datagrams::default();
    let mut pending = vec![None];
    stats.failed(&mut pending, Failure::Capture, Ok(1), FIRST_RETRY);
    assert_eq!(losses(&stats), [2, 1, 0, 1, 0]);
    pending.push(None);
    stats.failed(&mut pending, Failure::Statistics, Ok(2), FIRST_RETRY);
    assert_eq!(losses(&stats), [5, 3, 0, 2, 1]);
    let unreadable = Err(io::ErrorKind::InvalidData.into());
    stats.failed(&mut pending, Failure::Statistics, unreadable, FIRST_RETRY);
    assert_eq!(losses(&stats), [5, 3, 0, 2, 3]);
}

#[test]
fn checked_batches_stamp_udp_and_only_admitted_questions_stamp_dns() {
    let stats = Datagrams::default();
    stats.enabled.store(1, Ordering::Relaxed);
    let query = parse(&loopback(QUERY), &link(packet::IPV4)).unwrap();
    let plain = parse(&loopback(&[]), &link(packet::IPV4)).unwrap();
    let batch = |rechecked, packets: Vec<_>| {
        let question = stats.publish(packets.into_iter(), 0, Scope::Questions, 1);
        let mut stamps = Vec::new();
        record_checks(
            rechecked,
            question,
            || {
                assert!(rechecked);
                42
            },
            |scope, now| stamps.push((scope, now)),
        );
        stamps
    };
    assert!(batch(false, vec![]).is_empty());
    let idle = batch(true, vec![]);
    assert!(matches!(idle.as_slice(), [(CheckScope::UdpMonitor, 42)]));
    assert!(matches!(
        batch(true, vec![Some(plain.clone()), None]).as_slice(),
        [(CheckScope::UdpMonitor, 42)]
    ));
    let mixed = vec![Some(query.clone()), Some(plain), Some(query.clone())];
    assert!(matches!(
        batch(true, mixed).as_slice(),
        [(CheckScope::UdpMonitor, 42), (CheckScope::DnsQueries, 42)]
    ));
    assert_eq!(stats.sent.load(Ordering::Relaxed), 4);
    assert_eq!(stats.queries.load(Ordering::Relaxed), 2);
    stats.clear();
    assert!(!stats.publish(std::iter::once(Some(query)), 0, Scope::Questions, 1));
    assert_eq!(stats.queries.load(Ordering::Relaxed), 2);
    assert!(stats.recent().is_empty());
}

#[test]
fn neither_known_drops_nor_their_total_wrap_to_zero() {
    let stats = Datagrams::default();
    stats.publish(std::iter::empty(), u64::MAX - 1, Scope::Questions, 1);
    let mut pending = vec![None, None];
    stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
    assert_eq!(losses(&stats), [u64::MAX, u64::MAX - 1, 2, 0, 0]);
    stats.publish(std::iter::empty(), 2, Scope::Questions, 1);
    assert_eq!(losses(&stats), [u64::MAX, u64::MAX, 2, 0, 0]);
}

#[test]
fn reset_on_read_losses_are_additive_and_history_rotation_is_not_loss() {
    let stats = Datagrams::default();
    let mut row = parse(&loopback(QUERY), &link(packet::IPV4)).unwrap();
    stats.publish(
        (1..=66).map(|i| {
            row.as_mut().unwrap().observation.at = MonoTime::from_nanos(i);
            Some(row.clone())
        }),
        3,
        Scope::Questions,
        66,
    );
    stats.publish(std::iter::once(None), 2, Scope::Questions, 1);
    let recent = stats.recent();
    assert_eq!(recent.len(), 64);
    assert_eq!(recent[0].at.as_nanos(), 66);
    assert_eq!(recent[63].at.as_nanos(), 3);
    let mut counters = Vec::new();
    stats.counters(&mut counters);
    let value = |name| {
        counters
            .iter()
            .find(|c| c.name.as_str() == name)
            .unwrap()
            .value
    };
    assert_eq!(value("network.udp.dropped"), 5);
    assert_eq!(losses(&stats), [5, 5, 0, 0, 0]);
    assert_eq!(value("network.udp.invalid"), 1);
    assert_eq!(value("network.udp.sent"), 66);
    assert_eq!(value("network.dns.queries"), 66);
    stats.active.store(1, Ordering::Relaxed);
    stats.pause();
    assert_eq!(stats.active.load(Ordering::Relaxed), 0);
    assert!(stats.recent().is_empty());
    stats.publish(std::iter::once(Some(row.clone())), 0, Scope::Questions, 1);
    assert_eq!(stats.recent().len(), 1);
    stats.clear();
    stats.publish(std::iter::once(Some(row)), 0, Scope::Questions, 1);
    assert!(stats.recent().is_empty());
}

const ASK: u64 = 10_000_000_000;
const REPLY: u64 = ASK + 50_000_000;
const READY: u64 = ASK + 2_000_000_000;
const NETNS: u64 = 77;

fn answer(query: &[u8], ip: &[u8], ttl: u32) -> Vec<u8> {
    let mut dns = query.to_vec();
    dns[2..4].copy_from_slice(&[0x81, 0x80]);
    dns[7] = 1;
    dns.extend_from_slice(&[0xc0, 12]);
    dns.extend_from_slice(&query[25..29]);
    dns.extend_from_slice(&ttl.to_be_bytes());
    dns.extend_from_slice(&u16::try_from(ip.len()).unwrap().to_be_bytes());
    dns.extend_from_slice(ip);
    dns
}

fn response() -> Vec<u8> {
    answer(QUERY, &[192, 0, 2, 1], 10)
}

fn v6_frame(payload: &[u8], inbound: bool) -> (Vec<u8>, libc::sockaddr_ll) {
    let mut link = link(packet::IPV6);
    link.sll_pkttype = if inbound { 0 } else { 4 };
    link.sll_hatype = 1;
    link.sll_ifindex = 2;
    let mut data = vec![0u8; 48];
    data[0] = 0x60;
    let length = u16::try_from(payload.len() + 8).unwrap().to_be_bytes();
    data[4..6].copy_from_slice(&length);
    data[6..8].copy_from_slice(&[17, 64]);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let server: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let (src, dst, ports) = if inbound {
        (server, client, [0, 53, 0x12, 0x34])
    } else {
        (client, server, [0x12, 0x34, 0, 53])
    };
    data[8..24].copy_from_slice(&src.octets());
    data[24..40].copy_from_slice(&dst.octets());
    data[40..44].copy_from_slice(&ports);
    data[44..46].copy_from_slice(&length);
    data[47] = 1;
    data.extend_from_slice(payload);
    (data, link)
}

fn message(payload: &[u8], reply: bool, at: u64) -> Packet {
    let (data, link) = v6_frame(payload, reply);
    let len = snapshot_with(&data, &link, Scope::Answers);
    packet::parse(
        &data[..len],
        &link,
        &locals(),
        Scope::Answers,
        MonoTime::from_nanos(at),
    )
    .unwrap()
}

fn send() -> DnsSend {
    let observed = message(QUERY, false, ASK).unwrap().observation;
    DnsSend {
        at: MonoTime::from_nanos(ASK - 1),
        netns: NETNS,
        lifetime: 90,
        local: observed.local,
        remote: observed.remote,
        bytes: u64::from(observed.bytes),
        requester: Some(ProcessKey::new(15, 1)),
        message_peer: true,
    }
}

fn tracker() -> Tracker {
    let mut t = Tracker::default();
    t.reset(Some(NETNS), 1);
    t
}

fn feed(t: &mut Tracker, p: Packet) {
    let p = p.unwrap();
    t.record(&p.observation, p.dns);
}

fn finish(t: &mut Tracker, now: u64) -> Vec<DnsEvidence> {
    t.checked(now);
    t.drain(now, Some(MonoTime::from_nanos(now)))
}

#[test]
fn inbound_replies_need_the_extra_scope_and_local_client_direction() {
    let (mut data, mut addr) = v6_frame(&response(), true);
    for scope in [Scope::Off, Scope::Questions] {
        assert_eq!(snapshot_with(&data, &addr, scope), 48);
        assert!(
            packet::parse(&data, &addr, &locals(), scope, MonoTime::from_nanos(REPLY)).is_none()
        );
    }
    assert_eq!(snapshot_with(&data, &addr, Scope::Answers), data.len());
    assert_eq!(
        snapshot_with(&data[..data.len() - 1], &addr, Scope::Answers),
        0
    );
    for (offset, value) in [
        (41, 54),
        (50, 0x83),
        (51, 3),
        (53, 2),
        (55, 0),
        (55, 9),
        (57, 1),
        (59, 2),
    ] {
        let old = std::mem::replace(&mut data[offset], value);
        assert_eq!(snapshot_with(&data, &addr, Scope::Answers), 48);
        data[offset] = old;
    }
    addr.sll_ifindex = 3;
    assert_eq!(snapshot_with(&data, &addr, Scope::Answers), 0);
    let (mut external, link) = v6_frame(&response(), false);
    external[40..44].copy_from_slice(&[0, 53, 0x12, 0x34]);
    assert_eq!(snapshot_with(&external, &link, Scope::Answers), 48);
    assert!(
        packet::parse(
            &external,
            &link,
            &locals(),
            Scope::Answers,
            MonoTime::from_nanos(REPLY)
        )
        .is_none()
    );
    let (oversize, link) = v6_frame(&[0; dns::REPLY_MAX + 1], true);
    assert_eq!(snapshot_with(&oversize, &link, Scope::Answers), 48);
}

#[test]
fn loopback_uses_the_outgoing_reverse_copy_and_rejects_the_duplicate() {
    let mut t = tracker();
    let mut addr = link(packet::IPV4);
    let query = loopback_to(QUERY, 1);
    let mut reply = loopback_to(&response(), 1);
    reply[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
    assert_eq!(snapshot(&reply, &addr, true), 28);
    for (data, at) in [(&query, ASK), (&reply, REPLY)] {
        assert_eq!(snapshot_with(data, &addr, Scope::Answers), data.len());
        let seen = packet::parse(
            data,
            &addr,
            &locals(),
            Scope::Answers,
            MonoTime::from_nanos(at),
        )
        .unwrap();
        assert_eq!(
            seen.as_ref().unwrap().observation.query.is_some(),
            at == ASK
        );
        feed(&mut t, seen);
    }
    addr.sll_pkttype = 0;
    assert_eq!(snapshot_with(&reply, &addr, Scope::Answers), 0);
    let rows = finish(&mut t, READY);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].answer, Some(Ipv4Addr::new(192, 0, 2, 1).into()));
    assert!(rows[1].requester.is_none());
}

#[test]
fn tunnel_packets_require_the_verified_address_device_and_exact_link_kind() {
    let at = MonoTime::from_nanos(ASK);
    for inbound in [true, false] {
        let payload = if inbound { response() } else { QUERY.to_vec() };
        let (frame, mut link) = v6_frame(&payload, inbound);
        for kind in [65534, 512, 768, 769, 776, 778, 823] {
            let mut hosts = locals();
            hosts[1].kind = kind;
            link.sll_hatype = kind;
            let accepted = |link: &libc::sockaddr_ll, hosts: &[Local]| {
                let len = filtered_at(&frame, link, filter::Queue::Dns, hosts);
                let packet = packet::parse(&frame, link, hosts, Scope::Answers, at);
                let accepted = matches!(packet, Some(Ok(_)));
                assert_eq!(len, if accepted { frame.len() } else { 0 });
                accepted
            };
            assert!(accepted(&link, &hosts));
            assert_eq!(
                filtered_at(&frame, &link, filter::Queue::Headers, &hosts),
                48
            );
            link.sll_hatype = 1;
            assert!(!accepted(&link, &hosts));
            link.sll_hatype = kind;
            link.sll_ifindex = 1;
            assert!(!accepted(&link, &hosts));
            link.sll_ifindex = 2;
            hosts[1].excluded = Some("IP forwarding enabled");
            assert!(!accepted(&link, &hosts));
            assert_eq!(
                filtered_at(&frame, &link, filter::Queue::Headers, &hosts),
                0
            );
            assert!(packet::parse(&frame[..48], &link, &hosts, Scope::Off, at).is_none());
        }
    }
}

#[test]
fn unnumbered_loopback_stub_can_reply_only_to_the_assigned_client() {
    let mut addr = link(packet::IPV4);
    let query = loopback_to(QUERY, 53);
    let mut reply = loopback_to(&response(), 53);
    reply.swap(15, 19); // Address swap leaves the IPv4 checksum unchanged.
    reply[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
    let mut t = tracker();
    let direct = DnsSend {
        local: "127.0.0.1:4660".parse().unwrap(),
        remote: "127.0.0.53:53".parse().unwrap(),
        ..send()
    };
    t.send(direct);
    t.send(DnsSend {
        requester: Some(ProcessKey::new(31, 1)),
        ..send()
    });
    for (frame, at) in [(&query, ASK), (&reply, REPLY)] {
        assert_eq!(snapshot_with(frame, &addr, Scope::Answers), frame.len());
        let p = packet::parse(
            frame,
            &addr,
            &locals(),
            Scope::Answers,
            MonoTime::from_nanos(at),
        )
        .unwrap();
        feed(&mut t, p);
    }
    let rows = finish(&mut t, READY);
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r.requester == direct.requester && r.remote == direct.remote)
    );
    assert!(rows[1].answer.is_some());
    assert_eq!(snapshot(&reply, &addr, true), 0);
    assert_eq!(snapshot(&reply, &addr, false), 0);
    assert!(parse(&reply, &addr).is_none());
    addr.sll_pkttype = 0;
    assert_eq!(snapshot_with(&reply, &addr, Scope::Answers), 0);
    addr.sll_pkttype = 4;
    for (offset, value) in [(19, 2), (12, 126), (21, 54)] {
        let mut invalid = reply.clone();
        invalid[offset] = value;
        assert_eq!(snapshot_with(&invalid, &addr, Scope::Answers), 0);
    }
}

fn alias_response(ttl: u32) -> Vec<u8> {
    let mut bytes = response()[..29].to_vec();
    bytes[7] = 2;
    bytes.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1]);
    bytes.extend_from_slice(&ttl.to_be_bytes());
    // edge.example.com, then the terminal A owner compressed to this RDATA.
    bytes.extend_from_slice(b"\0\x07\x04edge\xc0\x0c\xc0\x29");
    bytes.extend_from_slice(&response()[31..]);
    bytes
}

#[test]
fn only_a_linear_alias_chain_links_the_question_and_caps_the_address_deadline() {
    let valid = alias_response(4);
    let mut t = tracker();
    t.send(send());
    feed(&mut t, message(QUERY, false, ASK));
    feed(&mut t, message(&valid, true, REPLY));
    let rows = finish(&mut t, READY);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].question.as_bytes(), b"example.com");
    assert_eq!(rows[1].requester, send().requester);
    assert_eq!(rows[1].ttl_s, Some(10));
    assert_eq!(rows[1].expires.as_nanos(), REPLY + 4_000_000_000);
    let mut t = tracker();
    feed(&mut t, message(QUERY, false, ASK));
    feed(&mut t, message(&alias_response(1), true, REPLY));
    assert_eq!(finish(&mut t, READY).len(), 1);
    assert_eq!(t.counts.expired, 1);
    for end in 0..valid.len() {
        assert!(dns::parse(&valid[..end], true).is_none());
    }
    // TTL, length, self/forward/mid-label pointers, unrelated owner and type.
    for (offset, value) in [
        (38, 0),
        (40, 6),
        (47, 41),
        (47, 48),
        (47, 13),
        (49, 12),
        (51, 28),
    ] {
        let mut bad = valid.clone();
        bad[offset] = value;
        assert!(dns::parse(&bad, true).is_none(), "offset {offset}");
    }
    let mut dangling = valid[..48].to_vec();
    dangling[7] = 1;
    assert!(dns::parse(&dangling, true).is_none());
    let mut cycle = valid;
    cycle.splice(48..48, [0xc0, 41, 0, 5, 0, 1, 0, 0, 0, 8, 0, 2, 0xc0, 12]);
    cycle[7] = 3;
    assert!(dns::parse(&cycle, true).is_none());
}

#[test]
fn only_complete_bounded_address_records_in_the_exact_class_are_accepted() {
    let valid = response();
    assert!(dns::parse(&valid, true).is_some());
    for end in 0..valid.len() {
        assert!(dns::parse(&valid[..end], true).is_none());
    }
    for (offset, value) in [
        (2, 0x83),
        (3, 1),
        (5, 2),
        (7, 0),
        (7, 9),
        (9, 1),
        (11, 1),
        (12, 0xc0),
        (26, 28),
        (28, 3),
        (30, 29),
        (32, 5),
        (34, 3),
        (35, 128),
        (38, 0),
        (40, 3),
        (41, 224),
    ] {
        let mut bad = valid.clone();
        bad[offset] = value;
        assert!(dns::parse(&bad, true).is_none(), "offset {offset}");
    }
    let mut extra = valid.clone();
    extra.push(1);
    assert!(dns::parse(&extra, true).is_none());
    let mut dup = valid.clone();
    dup[7] = 2;
    dup.extend_from_slice(&valid[29..]);
    assert!(dns::parse(&dup, true).is_none());
    let mut plain = valid;
    plain.splice(29..31, QUERY[12..25].iter().copied());
    assert!(dns::parse(&plain, true).is_some());
    plain[30] = b'z';
    assert!(dns::parse(&plain, true).is_none());
}

#[test]
fn ordered_aaaa_evidence_waits_for_both_streams_and_matches_the_direct_sender() {
    let mut q = QUERY.to_vec();
    q[26] = 28;
    let ip: Ipv6Addr = "2001:db8::15".parse().unwrap();
    let mut a = answer(&q, &ip.octets(), 10);
    a[13] = b'e';
    let sender = send();
    for before in [true, false] {
        let mut t = tracker();
        if before {
            t.send(sender);
        }
        feed(&mut t, message(&q, false, ASK));
        feed(&mut t, message(&a, true, REPLY));
        assert!(finish(&mut t, READY - 1).is_empty());
        t.checked(READY);
        assert!(t.drain(READY, Some(sender.at)).is_empty());
        if !before {
            t.send(sender);
        }
        let rows = finish(&mut t, READY);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].answer.is_none() && rows[0].ttl_s.is_none());
        assert_eq!(rows[0].at.as_nanos(), ASK);
        assert_eq!(rows[1].at.as_nanos(), REPLY);
        assert_eq!(rows[1].answer, Some(ip.into()));
        assert_eq!(rows[1].ttl_s, Some(10));
        assert_eq!(rows[1].expires.as_nanos(), REPLY + 10_000_000_000);
        for row in rows {
            assert!(!row.ambiguous);
            assert_eq!(row.txid, 1);
            assert_eq!(row.question.as_bytes(), b"example.com");
            assert_eq!(row.qtype, 28);
            assert_eq!(row.query_at.as_nanos(), ASK);
            assert_eq!(row.netns, NETNS);
            assert_eq!((row.local, row.remote), (sender.local, sender.remote));
            assert_eq!(row.requester, sender.requester);
            assert_eq!(row.lifetime, Some(sender.lifetime));
        }
        assert!(finish(&mut t, READY).is_empty());
        assert_eq!(t.counts.matched, 1);
    }
}

#[test]
fn collisions_retries_mismatches_and_conflicts_cannot_supply_an_answer() {
    let q = message(QUERY, false, ASK);
    let a = message(&response(), true, REPLY);
    let mut other = response();
    other[1] += 1;
    let mut name = response();
    name[13] = b'z';
    let mut class = response();
    class[28] = 3;
    let mut different = a.clone();
    different.as_mut().unwrap().observation.local.set_port(80);
    let mut server = a.clone();
    server
        .as_mut()
        .unwrap()
        .observation
        .remote
        .set_ip("2001:db8::11".parse().unwrap());
    let mut q6 = QUERY.to_vec();
    q6[26] = 28;
    let a6 = answer(&q6, &Ipv6Addr::LOCALHOST.octets(), 10);
    let mut conflict = response();
    conflict[44] = 2;
    for packets in [
        vec![a.clone(), q.clone()],
        vec![q.clone(), different],
        vec![q.clone(), server],
        vec![q.clone(), message(&other, true, REPLY)],
        vec![q.clone(), message(&name, true, REPLY)],
        vec![q.clone(), message(&a6, true, REPLY)],
        vec![q.clone(), message(&class, true, REPLY), a.clone()],
        vec![q.clone(), q.clone(), a.clone()],
        vec![q.clone(), a.clone(), a.clone()],
        vec![q.clone(), a.clone(), message(&conflict, true, REPLY + 1)],
        vec![q.clone(), message(&response(), true, READY)],
    ] {
        let mut t = tracker();
        for p in packets {
            feed(&mut t, p);
        }
        let rows = finish(&mut t, READY);
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|r| r.answer.is_none()));
        assert!(t.counts.timeout + t.counts.ambiguous > 0);
    }
}

#[test]
fn incomplete_unknown_or_overlapping_sends_never_identify_a_requester() {
    let one = send();
    let mut wrong = one;
    wrong.local.set_port(8000);
    for candidates in [
        vec![],
        vec![wrong],
        vec![one, one],
        vec![
            one,
            DnsSend {
                requester: None,
                ..one
            },
        ],
        vec![
            one,
            DnsSend {
                requester: Some(ProcessKey::new(15, 2)),
                lifetime: 91,
                ..one
            },
        ],
        vec![DnsSend {
            netns: NETNS + 1,
            ..one
        }],
        vec![DnsSend { lifetime: 0, ..one }],
        vec![DnsSend {
            bytes: one.bytes + 1,
            ..one
        }],
        vec![DnsSend {
            at: MonoTime::from_nanos(1),
            ..one
        }],
        vec![DnsSend {
            at: MonoTime::from_nanos(ASK + 1),
            ..one
        }],
        vec![DnsSend {
            requester: Some(ProcessKey::new(7, ASK + 1)),
            ..one
        }],
    ] {
        let mut t = tracker();
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        let multiple = candidates.len() > 1;
        for s in candidates {
            t.send(s);
        }
        let rows = finish(&mut t, READY);
        assert!(rows.iter().all(|r| r.ambiguous == multiple));
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.requester.is_none() && r.lifetime.is_none())
        );
        assert_eq!(t.counts.unattributed, 1);
    }
    let mut t = tracker();
    t.send(one);
    let mut second = QUERY.to_vec();
    second[1] += 1;
    feed(&mut t, message(QUERY, false, ASK));
    feed(&mut t, message(&second, false, ASK + 1));
    feed(&mut t, message(&response(), true, REPLY));
    feed(
        &mut t,
        message(&answer(&second, &[192, 0, 2, 2], 8), true, REPLY + 1),
    );
    let rows = finish(&mut t, READY + 1);
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| r.requester.is_none()));
    assert!(rows.iter().all(|r| r.ambiguous));
    assert_eq!(rows[1].answer, Some(Ipv4Addr::new(192, 0, 2, 1).into()));
    assert_eq!(rows[3].answer, Some(Ipv4Addr::new(192, 0, 2, 2).into()));
}

#[test]
fn bad_checksum_reply_keeps_question_but_blocks_address_links() {
    for valid_first in [false, true] {
        let mut t = tracker();
        let client = send();
        t.send(client);
        feed(&mut t, message(QUERY, false, ASK));
        if valid_first {
            feed(&mut t, message(&response(), true, REPLY));
        }
        t.invalidate(packet::Invalid {
            client: client.local,
            server: client.remote,
            at: MonoTime::from_nanos(REPLY + 1),
            question: false,
        });
        if !valid_first {
            feed(&mut t, message(&response(), true, REPLY + 2));
        }
        let rows = finish(&mut t, READY);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].requester, client.requester);
        assert!(!rows[0].ambiguous && rows[0].answer.is_none());
    }
}

#[test]
fn refused_replies_do_not_unprove_a_question_or_allow_a_later_address_link() {
    let mut nxdomain = QUERY.to_vec();
    nxdomain[2..4].copy_from_slice(&[0x81, 0x83]);
    let mut alias = response();
    alias[32] = 5;
    let mut unsupported = response();
    unsupported[32] = 16;
    let zero = answer(QUERY, &[192, 0, 2, 1], 0);
    for refused in [nxdomain, alias, unsupported, zero] {
        for valid_first in [true, false] {
            let mut t = tracker();
            t.send(send());
            feed(&mut t, message(QUERY, false, ASK));
            let valid = response();
            let (a, b) = if valid_first {
                (&valid, &refused)
            } else {
                (&refused, &valid)
            };
            feed(&mut t, message(a, true, REPLY));
            feed(&mut t, message(b, true, REPLY + 1));
            let rows = finish(&mut t, READY);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].requester, send().requester);
            assert_eq!(rows[0].lifetime, Some(send().lifetime));
            assert!(!rows[0].ambiguous && rows[0].answer.is_none());
            assert_eq!(t.counts.unsupported, 1);
        }
    }
}

fn dual_questions() -> Tracker {
    let mut t = tracker();
    let mut q6 = QUERY.to_vec();
    q6[1] = 2;
    q6[26] = 28;
    feed(&mut t, message(QUERY, false, ASK));
    feed(&mut t, message(&q6, false, ASK + 1));
    let a6 = answer(&q6, &Ipv6Addr::LOCALHOST.octets(), 10);
    feed(&mut t, message(&a6, true, REPLY));
    feed(&mut t, message(&response(), true, REPLY + 1));
    t
}

#[test]
fn simultaneous_a_aaaa_need_two_proven_sends_from_one_socket_and_process() {
    let first = send();
    let second = DnsSend {
        at: MonoTime::from_nanos(ASK),
        ..first
    };
    let deadline = ASK + 1 + dns::SEND_SKEW;
    for reverse in [true, false] {
        let mut t = dual_questions();
        t.send(if reverse { second } else { first });
        t.send(if reverse { first } else { second });
        assert!(finish(&mut t, READY).is_empty());
        t.checked(READY + 1);
        assert!(
            t.drain(READY + 1, Some(MonoTime::from_nanos(deadline - 1)))
                .is_empty()
        );
        let rows = t.drain(READY + 1, Some(MonoTime::from_nanos(deadline)));
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|r| !r.ambiguous
            && r.requester == first.requester
            && r.lifetime == Some(first.lifetime)));
        assert_eq!(t.counts.matched, 2);
    }
    let other = Some(ProcessKey::new(19, 1));
    for sends in [
        vec![first],
        vec![first, first],
        vec![
            first,
            DnsSend {
                lifetime: 91,
                ..second
            },
        ],
        vec![
            first,
            DnsSend {
                requester: None,
                ..second
            },
        ],
        vec![
            first,
            DnsSend {
                requester: other,
                ..second
            },
        ],
        vec![
            first,
            DnsSend {
                at: MonoTime::from_nanos(ASK + 2),
                ..second
            },
        ],
        vec![
            first,
            second,
            DnsSend {
                at: MonoTime::from_nanos(deadline),
                requester: other,
                ..second
            },
        ],
    ] {
        let mut t = dual_questions();
        for s in sends {
            t.send(s);
        }
        let rows = finish(&mut t, READY + 1);
        assert_eq!(rows.len(), 4);
        assert!(
            rows.iter()
                .all(|r| r.ambiguous && r.requester.is_none() && r.lifetime.is_none())
        );
    }
    let mut t = dual_questions();
    t.send(first);
    t.send(second);
    t.checked(READY + 1);
    let rows = t.drain(READY + 1, None);
    assert_eq!(rows.len(), 4);
    assert!(
        rows.iter()
            .all(|r| r.requester.is_none() && r.lifetime.is_none())
    );
}

fn receipt(s: DnsSend) -> NetworkFact {
    NetworkFact {
        at: MonoTime::from_nanos(REPLY + 1),
        wall: crate::alerts::health_clock().1,
        phase: NetPhase::UdpReceive,
        socket: Some(SocketKey {
            netns: s.netns,
            lifetime: s.lifetime,
        }),
        connection: Connection {
            protocol: Protocol::Udp,
            direction: Some(Direction::Inbound),
            local: Some(s.local),
            remote: Some(s.remote),
        },
        peer_source: Some(PeerSource::Message),
        process: s.requester,
        actor: NetActor::Caller,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: Some(Traffic {
            source: ByteSource::Syscall,
            sent: None,
            received: Some(response().len() as u64),
            sent_packets: None,
            received_packets: None,
        }),
    }
}

#[test]
fn a_racing_dual_stack_lookup_needs_distinct_live_reads_of_both_replies() {
    let first = DnsSend {
        at: MonoTime::from_nanos(ASK + 2),
        ..send()
    };
    let second = DnsSend {
        at: MonoTime::from_nanos(ASK + 3),
        ..first
    };
    let mut read6 = receipt(first);
    read6.traffic.as_mut().unwrap().received = Some((response().len() + 12) as u64);
    for case in 0..9 {
        let mut t = dual_questions();
        t.send(second);
        t.send(first);
        let mut other = read6.clone();
        match case {
            1 => other = receipt(second),
            2 => other.socket.as_mut().unwrap().lifetime += 1,
            3 => other.process = Some(ProcessKey::new(21, 1)),
            4 => other.peer_source = Some(PeerSource::ConnectedSocket),
            5 => t.receive(&other),
            6 => other.at = MonoTime::from_nanos(ASK + 2),
            7 => {
                let mut contested = receipt(second);
                contested.peer_source = Some(PeerSource::ConnectedSocket);
                t.receive(&contested);
            }
            8 => {
                let mut unsolicited = response();
                unsolicited[1] = 9;
                feed(&mut t, message(&unsolicited, true, REPLY + 1));
            }
            _ => {}
        }
        t.receive(&other);
        t.receive(&receipt(second));
        let rows = finish(&mut t, READY + 1);
        assert_eq!(rows.len(), 4);
        assert!(
            rows.iter().all(|r| r.ambiguous == (case != 0)),
            "case {case}"
        );
        for row in rows {
            assert_eq!(
                row.requester,
                (case == 0).then_some(first.requester).flatten()
            );
        }
    }
}

#[test]
fn a_fresh_id_retry_can_share_a_proven_actor_but_never_a_reply_or_reused_id() {
    for case in 0..4 {
        let mut t = tracker();
        let first = send();
        let mut second = DnsSend {
            at: MonoTime::from_nanos(ASK + 10),
            ..first
        };
        let mut retry = QUERY.to_vec();
        retry[1] = 2;
        match case {
            1 => retry[1] = 1,
            2 => retry[13] = b'x',
            3 => second.requester = Some(ProcessKey::new(21, 1)),
            _ => {}
        }
        t.send(first);
        t.send(second);
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&retry, false, ASK + 11));
        feed(
            &mut t,
            message(&answer(&retry, &[192, 0, 2, 1], 8), true, REPLY),
        );
        let rows = finish(&mut t, READY + 11);
        assert_eq!(rows.len(), if case == 1 { 2 } else { 3 });
        assert!(rows.iter().all(|r| r.answer.is_none() || r.txid == 2));
        assert!(rows.iter().all(|r| r.ambiguous == (case != 0)));
        if case == 0 {
            assert!(rows.iter().all(|r| r.requester == first.requester));
        } else {
            assert!(rows.iter().all(|r| r.requester.is_none()));
        }
    }
}

#[test]
fn send_return_after_packet_needs_a_drained_window_and_an_independent_receive() {
    let addr = link(packet::IPV4);
    let loop_packet = |data: &[u8], at| {
        packet::parse(
            data,
            &addr,
            &locals(),
            Scope::Answers,
            MonoTime::from_nanos(at),
        )
        .unwrap()
    };
    let mut reply = loopback_to(&response(), 1);
    reply[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
    for (q, a) in [
        (
            loop_packet(&loopback_to(QUERY, 1), ASK),
            loop_packet(&reply, REPLY),
        ),
        (
            message(QUERY, false, ASK),
            message(&response(), true, REPLY),
        ),
    ] {
        let s = DnsSend {
            at: MonoTime::from_nanos(ASK + 1),
            local: q.as_ref().unwrap().observation.local,
            remote: q.as_ref().unwrap().observation.remote,
            ..send()
        };
        for before in [true, false] {
            let mut t = tracker();
            if before {
                t.send(s);
                t.receive(&receipt(s));
            }
            feed(&mut t, q.clone());
            feed(&mut t, a.clone());
            t.checked(READY);
            let deadline = ASK + dns::SEND_SKEW;
            assert!(
                t.drain(READY, Some(MonoTime::from_nanos(deadline - 1)))
                    .is_empty()
            );
            if !before {
                let mut read = receipt(s);
                read.at = MonoTime::from_nanos(REPLY - 1);
                t.receive(&read);
                t.send(s);
            }
            let rows = t.drain(READY, Some(MonoTime::from_nanos(deadline)));
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| !r.ambiguous
                && r.requester == s.requester
                && r.lifetime == Some(s.lifetime)));
            assert_eq!(rows[1].expires.as_nanos(), REPLY + 10_000_000_000);
        }
    }
}

#[test]
fn reply_corroboration_never_guesses_caller_socket_peer_or_length() {
    let s = DnsSend {
        at: MonoTime::from_nanos(ASK + 1),
        ..send()
    };
    let changes: [fn(&mut NetworkFact); 10] = [
        |f| f.socket.as_mut().unwrap().lifetime += 1,
        |f| f.socket.as_mut().unwrap().netns += 1,
        |f| f.process = Some(ProcessKey::new(15, 2)),
        |f| f.peer_source = Some(PeerSource::ConnectedSocket),
        |f| f.connection.local.as_mut().unwrap().set_port(1234),
        |f| {
            f.connection
                .remote
                .as_mut()
                .unwrap()
                .set_ip("2001:db8::9".parse().unwrap())
        },
        |f| f.traffic = None,
        |f| f.traffic.as_mut().unwrap().received = Some(1),
        |f| f.at = MonoTime::from_nanos(ASK),
        |f| f.at = MonoTime::from_nanos(ASK + dns::SEND_SKEW + 1),
    ];
    for change in changes {
        let mut t = tracker();
        let mut r = receipt(s);
        change(&mut r);
        t.send(s);
        t.receive(&r);
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        let rows = finish(&mut t, READY);
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.requester.is_none() && r.lifetime.is_none())
        );
    }
    for candidate in [
        DnsSend {
            requester: Some(ProcessKey::new(15, ASK + 1)),
            ..s
        },
        DnsSend {
            message_peer: false,
            ..s
        },
        DnsSend {
            at: MonoTime::from_nanos(REPLY + 1),
            ..s
        },
    ] {
        let mut t = tracker();
        t.send(candidate);
        t.receive(&receipt(candidate));
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        let rows = finish(&mut t, READY);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.requester.is_none()));
    }
}

#[test]
fn independent_receive_cannot_override_conflict_loss_or_epoch_change() {
    let s = DnsSend {
        at: MonoTime::from_nanos(ASK + 1),
        ..send()
    };
    for case in 0..5 {
        let mut t = tracker();
        t.receive(&receipt(s));
        if case == 0 {
            t.reset(Some(NETNS), 2);
        }
        t.send(s);
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        t.checked(READY);
        let through = MonoTime::from_nanos(ASK + dns::SEND_SKEW);
        match case {
            1 => t.receive(&receipt(s)),
            2 => t.send(DnsSend {
                at: through,
                requester: None,
                ..s
            }),
            3 => t.send(DnsSend {
                at: through,
                requester: Some(ProcessKey::new(22, 1)),
                ..s
            }),
            _ => {}
        }
        let rows = t.drain(READY, (case != 4).then_some(through));
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.requester.is_none() && r.lifetime.is_none())
        );
    }
}

#[test]
fn late_return_cannot_reuse_a_send_or_an_unrelated_or_expired_receipt() {
    let mut q2 = QUERY.to_vec();
    q2[1] += 1;
    let s = DnsSend {
        at: MonoTime::from_nanos(ASK + 5),
        ..send()
    };
    for case in 0..3 {
        let mut t = tracker();
        t.send(s);
        t.receive(&receipt(s));
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        match case {
            0 => feed(&mut t, message(&q2, false, ASK + dns::SEND_SKEW + 1)),
            1 => feed(
                &mut t,
                message(&answer(&q2, &[192, 0, 2, 1], 10), true, REPLY + 1),
            ),
            _ => {}
        }
        let rows = finish(
            &mut t,
            if case == 2 {
                REPLY + 10_000_000_000
            } else {
                READY + dns::SEND_SKEW + 1
            },
        );
        assert_eq!(rows.len(), 3 - case);
        assert!(
            rows.iter()
                .all(|r| r.requester.is_none() && r.lifetime.is_none())
        );
    }
}

#[test]
fn unsupported_and_unrelated_replies_are_not_permanent_coverage_losses() {
    let stats = Datagrams::with_dns_answers();
    stats.activate_dns(NETNS);
    let mut negative = QUERY.to_vec();
    negative[2..4].copy_from_slice(&[0x81, 0x83]);
    let mut unrelated = response();
    unrelated[1] += 1;
    for p in [
        message(QUERY, false, ASK),
        message(&negative, true, REPLY),
        message(&unrelated, true, REPLY + 1),
    ] {
        feed(&mut stats.state().dns, p);
    }
    let rows = finish(&mut stats.state().dns, READY);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].answer.is_none());
    assert_eq!(stats.state().dns.counts.unsupported, 1);
    assert_eq!(stats.state().dns.counts.unmatched, 1);
    assert_eq!(stats.dns_losses(), 0);
    feed(&mut stats.state().dns, message(&negative, false, READY + 1));
    assert_eq!(stats.dns_losses(), 1);
    stats.dns_gap();
    assert_eq!(stats.dns_losses(), 2);
}

#[test]
fn partial_send_windows_never_prove_callers_or_hide_known_conflicts() {
    let mut t = tracker();
    t.reset(Some(NETNS), ASK - 1);
    t.send(send());
    feed(&mut t, message(QUERY, false, ASK));
    let rows = finish(&mut t, READY);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].requester.is_none() && rows[0].lifetime.is_none());

    let mut t = tracker();
    t.send(send());
    t.send(DnsSend {
        requester: None,
        ..send()
    });
    feed(&mut t, message(QUERY, false, ASK));
    t.checked(READY);
    let rows = t.drain(READY, None);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].ambiguous && rows[0].requester.is_none() && rows[0].lifetime.is_none());
}

#[test]
fn a_late_competing_send_can_only_disprove_an_earlier_candidate() {
    let mut t = tracker();
    feed(&mut t, message(QUERY, false, ASK));
    t.send(send());
    t.checked(READY);
    let end = ASK + dns::SEND_SKEW;
    assert!(
        t.drain(READY, Some(MonoTime::from_nanos(end - 1)))
            .is_empty()
    );
    t.send(DnsSend {
        at: MonoTime::from_nanos(end),
        requester: Some(ProcessKey::new(19, 1)),
        ..send()
    });
    let rows = finish(&mut t, READY);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].ambiguous && rows[0].requester.is_none());
}

#[test]
fn a_refused_question_can_hide_the_same_id_but_not_on_another_port() {
    for same in [false, true] {
        let mut t = tracker();
        let mut hidden = message(&QUERY[..12], false, ASK - 1);
        if !same {
            hidden.as_mut().unwrap().observation.local.set_port(2345);
        }
        t.send(send());
        feed(&mut t, hidden);
        feed(&mut t, message(QUERY, false, ASK));
        feed(&mut t, message(&response(), true, REPLY));
        let rows = finish(&mut t, READY);
        assert_eq!(rows.len(), if same { 1 } else { 2 });
        assert_eq!(rows[0].ambiguous, same);
        assert_eq!(rows[0].requester.is_none(), same);
    }
}

#[test]
fn a_late_reply_cannot_transfer_to_a_retry_after_the_first_question_was_drained() {
    let mut t = tracker();
    feed(&mut t, message(QUERY, false, ASK));
    let first = finish(&mut t, READY);
    assert_eq!(first.len(), 1);
    assert!(first[0].answer.is_none());
    t.send(DnsSend {
        at: MonoTime::from_nanos(READY),
        ..send()
    });
    feed(&mut t, message(QUERY, false, READY + 1));
    feed(&mut t, message(&response(), true, READY + 2));
    let retry = finish(&mut t, READY + 2_000_000_001);
    assert_eq!(retry.len(), 1);
    assert!(retry[0].answer.is_none() && retry[0].requester.is_none());
    assert_eq!(t.counts.ambiguous, 1);
    assert!(retry[0].ambiguous);
}

#[test]
fn a_page_never_splits_a_question_from_its_answers_or_replays_a_row() {
    let mut t = tracker();
    for id in 1..=64 {
        let mut q = QUERY.to_vec();
        q[1] = id;
        feed(&mut t, message(&q, false, ASK));
        if id == 64 {
            feed(
                &mut t,
                message(&answer(&q, &[192, 0, 2, 1], 10), true, REPLY),
            );
        }
    }
    let first = finish(&mut t, READY);
    assert_eq!(first.len(), 63);
    let second = finish(&mut t, READY);
    assert_eq!(second.len(), 2);
    assert!(second.iter().all(|r| r.txid == 64));
    assert!(second[0].answer.is_none() && second[1].answer.is_some());
    assert!(finish(&mut t, READY).is_empty());
}

#[test]
fn ttl_is_per_address_and_expires_even_before_a_delayed_read() {
    let mut t = tracker();
    t.send(send());
    feed(&mut t, message(QUERY, false, ASK));
    let mut a = answer(QUERY, &[192, 0, 2, 1], 1);
    a[7] = 2;
    a.extend_from_slice(&answer(QUERY, &[192, 0, 2, 2], 900)[29..]);
    feed(&mut t, message(&a, true, REPLY));
    t.checked(READY);
    let rows = t.drain(READY, None);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].answer, Some(Ipv4Addr::new(192, 0, 2, 2).into()));
    assert!(rows[1].requester.is_none());
    assert_eq!(rows[1].ttl_s, Some(900));
    assert_eq!(rows[1].expires.as_nanos(), ASK + dns::RETENTION);
    assert_eq!(t.counts.expired, 1);
    feed(&mut t, message(QUERY, false, READY));
    assert!(finish(&mut t, READY + dns::RETENTION).is_empty());
    assert_eq!(t.counts.expired, 2);
}

#[test]
fn only_opted_in_dns_candidates_enter_the_transaction_queue() {
    for scope in [Scope::Off, Scope::Questions] {
        assert!(filter::queues(scope).1.is_none());
    }
    let (main, extra) = filter::queues(Scope::Answers);
    let dns = extra.unwrap();
    for inbound in [false, true] {
        let (mut frame, addr) = if inbound {
            v6_frame(&response(), true)
        } else {
            v6_frame(QUERY, false)
        };
        assert_eq!(filtered(&frame, &addr, main), 0);
        assert_eq!(filtered(&frame, &addr, dns), frame.len());
        frame[51] = 3;
        assert_eq!(filtered(&frame, &addr, main), 0);
        assert_eq!(filtered(&frame, &addr, dns), 48);
        frame[if inbound { 41 } else { 43 }] = 54;
        assert_eq!(filtered(&frame, &addr, main), 48);
        assert_eq!(filtered(&frame, &addr, dns), 0);
    }
    let mut local = loopback_to(&response(), 1);
    local[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
    assert_eq!(filtered(&local, &link(packet::IPV4), main), 0);
    assert_eq!(filtered(&local, &link(packet::IPV4), dns), local.len());
    let (mut external, addr) = v6_frame(&response(), false);
    external[40..44].copy_from_slice(&[0, 53, 0x12, 0x34]);
    assert_eq!(filtered(&external, &addr, main), 48);
    assert_eq!(filtered(&external, &addr, dns), 0);
}

#[test]
fn ordinary_backlog_and_drops_do_not_invalidate_dns_evidence() {
    let stats = Datagrams::with_dns_answers();
    stats.activate_dns(NETNS);
    let epoch = stats.dns_epoch();
    stats.observe_dns_send(send());
    let mut last_empty = ASK;
    let mut pending = Vec::new();
    let mut plain = message(QUERY, false, ASK).unwrap().observation;
    plain.remote.set_port(1234);
    plain.query = None;
    for tick in 0..=60 {
        let now = ASK + tick * 100_000_000;
        plain.at = MonoTime::from_nanos(now);
        let mut extra = match tick {
            0 => Some(message(QUERY, false, ASK)),
            1 => Some(message(&response(), true, now)),
            _ => None,
        };
        let batch = read_batch(
            &mut pending,
            Scope::Answers,
            false,
            |dns| {
                if dns {
                    return extra
                        .take()
                        .map(Some)
                        .ok_or(io::ErrorKind::WouldBlock.into());
                }
                Ok(Some(Ok(packet::Parsed {
                    observation: plain.clone(),
                    dns: None,
                })))
            },
            |_| panic!("busy queue must not wait for more packets"),
        )
        .unwrap();
        assert!(!batch.empty);
        assert_eq!(pending.len(), BATCH - 1);
        assert!(!batch.dns_gap(&mut last_empty, now, now + 1));
        let lost = stats.account((Ok(2), Ok(0))).unwrap();
        assert_eq!(
            stats.publish(pending.drain(..), lost, Scope::Answers, now),
            tick == 0
        );
    }
    assert_eq!(stats.dns_epoch(), epoch);
    assert_eq!(stats.dns_losses(), 0);
    assert_eq!(losses(&stats), [122, 122, 0, 0, 0]);
    let rows = finish(&mut stats.state().dns, ASK + 6_000_000_000);
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r.requester == send().requester && !r.ambiguous)
    );
    assert_eq!(rows[0].question.as_bytes(), b"example.com");
    assert!(rows[1].answer.is_some());
    let lost = stats.account((Ok(7), Ok(3))).unwrap();
    stats.publish(pending.drain(..), lost, Scope::Answers, ASK + 6_000_000_000);
    assert_eq!(stats.dns_losses(), 3);
    assert_ne!(stats.dns_epoch(), epoch);
    assert_eq!(losses(&stats), [132, 132, 0, 0, 0]);
}

#[test]
fn filters_reject_zero_ports_and_zero_ipv6_checksum() {
    let mut reply = loopback_to(&response(), 1);
    reply[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
    for ((frame, addr), ip) in [
        ((loopback(QUERY), link(packet::IPV4)), 20),
        ((reply, link(packet::IPV4)), 20),
        (v6_frame(QUERY, false), 40),
        (v6_frame(&response(), true), 40),
    ] {
        assert_eq!(filtered(&frame, &addr, filter::Queue::Dns), frame.len());
        for offset in [ip, ip + 2, ip + 6] {
            if ip == 20 && offset == ip + 6 {
                continue;
            }
            let mut bad = frame.clone();
            bad[offset..offset + 2].fill(0);
            for scope in [Scope::Off, Scope::Questions, Scope::Answers] {
                assert_eq!(snapshot_with(&bad, &addr, scope), 0);
            }
        }
    }
}

#[test]
fn bad_ipv4_checksum_invalidates_only_the_matching_dns_tuple() {
    for reply in [false, true] {
        let stats = Datagrams::with_dns_answers();
        stats.activate_dns(NETNS);
        stats.observe_dns_send(send());
        let epoch = stats.dns_epoch();
        let addr = link(packet::IPV4);
        let query = loopback_to(QUERY, 53);
        let mut bad = if reply {
            let mut frame = loopback_to(&response(), 53);
            frame.swap(15, 19);
            frame[20..24].copy_from_slice(&[0, 53, 0x12, 0x34]);
            frame
        } else {
            query.clone()
        };
        bad[10] ^= 1;
        assert_eq!(filtered(&bad, &addr, filter::Queue::Dns), bad.len());
        let capture = |frame: &[u8]| {
            packet::parse(
                frame,
                &addr,
                &locals(),
                Scope::Answers,
                MonoTime::from_nanos(ASK),
            )
        };
        let mut frames = [
            capture(&query),
            Some(message(QUERY, false, ASK)),
            capture(&bad),
            Some(message(&response(), true, REPLY)),
        ]
        .into_iter();
        let mut pending = Vec::new();
        let batch = read_batch(
            &mut pending,
            Scope::Answers,
            false,
            |dns| {
                if dns && let Some(frame) = frames.next() {
                    return Ok(frame);
                }
                Err(io::ErrorKind::WouldBlock.into())
            },
            |_| panic!("no wake"),
        )
        .unwrap();
        let mut last = ASK;
        assert!(!batch.dns_gap(&mut last, ASK, REPLY));
        stats.publish(pending.drain(..), 0, Scope::Answers, REPLY);
        assert_eq!(stats.invalid.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dns_epoch(), epoch);
        let rows = finish(&mut stats.state().dns, READY);
        let (loopback, rows) = rows.split_at(usize::from(reply));
        if reply {
            assert!(loopback[0].remote.ip().is_loopback());
            assert!(!loopback[0].ambiguous && loopback[0].answer.is_none());
        }
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.remote == send().remote && r.requester == send().requester)
        );
        assert!(rows[1].answer.is_some());
    }
}

#[test]
fn invalid_frames_break_only_their_own_dns_queue() {
    for bad_dns in [true, false] {
        let mut rejected = false;
        let mut pending = Vec::new();
        let mut last = ASK;
        let batch = read_batch(
            &mut pending,
            Scope::Answers,
            false,
            |dns| {
                if dns == bad_dns && !rejected {
                    rejected = true;
                    Ok(packet::parse(
                        &loopback(QUERY)[..23],
                        &link(packet::IPV4),
                        &locals(),
                        Scope::Answers,
                        MonoTime::from_nanos(ASK),
                    ))
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                }
            },
            |_| panic!("no wake"),
        )
        .unwrap();
        assert!(batch.empty && batch.dns_empty);
        assert_eq!(batch.dns_gap(&mut last, ASK, ASK + 1), bad_dns);
    }
}

#[test]
fn stale_or_backlogged_dns_fails_closed_and_both_stats_reads_are_counted() {
    let mut pending = Vec::new();
    let batch = read_batch(
        &mut pending,
        Scope::Answers,
        false,
        |_| Ok(None),
        |_| panic!("no wake"),
    )
    .unwrap();
    let mut last = ASK;
    assert_eq!(pending.len(), BATCH);
    assert!(batch.dns_gap(&mut last, ASK + 1, ASK + 2));
    assert_eq!(last, ASK);
    let mut drained = Batch {
        empty: true,
        dns_empty: true,
        dns_seen: true,
        dns_unreadable: false,
    };
    assert!(drained.dns_gap(&mut last, READY, READY + 1));
    assert_eq!(last, READY);
    drained.dns_seen = false;
    assert!(!drained.dns_gap(&mut last, READY * 2, READY * 2 + 1));
    let stats = Datagrams::with_dns_answers();
    stats.activate_dns(NETNS);
    let failed = || Err(io::ErrorKind::InvalidData.into());
    assert!(stats.account((failed(), Ok(3))).is_err());
    let final_read = stats.account((failed(), failed()));
    stats.failed(&mut pending, Failure::Statistics, final_read, FIRST_RETRY);
    assert_eq!(losses(&stats), [131, 3, 0, 128, 3]);
    assert!(stats.dns_epoch().is_none());
    let final_read = stats.account((Ok(4), failed()));
    stats.failed(&mut pending, Failure::Capture, final_read, MAX_RETRY);
    assert_eq!(losses(&stats), [135, 7, 0, 128, 4]);
}

#[test]
fn idle_burst_tail_joins_the_recheck_or_is_discarded_with_it() {
    for changed in [false, true] {
        let stats = Datagrams::default();
        let mut frame = loopback(&[]);
        frame[23] = 54;
        let plain = parse(&frame, &link(packet::IPV4)).unwrap();
        let mut burst = [Some(plain), None, Some(message(QUERY, false, ASK))].into_iter();
        let mut pending = Vec::new();
        let batch = read_batch(
            &mut pending,
            Scope::Questions,
            true,
            |dns| {
                assert!(!dns);
                burst
                    .next()
                    .flatten()
                    .map(Some)
                    .ok_or(io::ErrorKind::WouldBlock.into())
            },
            |left| {
                assert!(left < INTERVAL);
                Ok(true)
            },
        )
        .unwrap();
        assert!(batch.empty);
        assert_eq!(pending.len(), 2);
        if changed {
            stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
            assert_eq!(losses(&stats), [2, 0, 2, 0, 0]);
            assert!(stats.recent().is_empty());
            assert_eq!(stats.queries.load(Ordering::Relaxed), 0);
        } else {
            assert!(stats.publish(pending.drain(..), 0, Scope::Questions, ASK));
            assert_eq!(stats.sent.load(Ordering::Relaxed), 2);
            assert_eq!(stats.queries.load(Ordering::Relaxed), 1);
            assert_eq!(losses(&stats), [0; 5]);
        }
    }
}

#[test]
fn readiness_only_advances_an_idle_batch_and_never_bypasses_revalidation() {
    let stats = Datagrams::default();
    let woken = stats
        .wait_for_batch(Instant::now() + INTERVAL, false, |left| {
            assert!(left <= INTERVAL);
            Ok(true)
        })
        .unwrap();
    assert!(woken);
    let mut pending = vec![
        Some(message(QUERY, false, ASK)),
        Some(message(QUERY, false, ASK + 1)),
    ];
    stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
    assert_eq!(losses(&stats), [2, 0, 2, 0, 0]);
    assert!(stats.recent().is_empty());
    assert_eq!(stats.queries.load(Ordering::Relaxed), 0);
    let until = Instant::now() + Duration::from_millis(1);
    assert!(
        !stats
            .wait_for_batch(until, woken, |_| panic!("busy batch polled again"))
            .unwrap()
    );
    assert!(Instant::now() >= until);
    assert!(
        stats
            .wait_for_batch(Instant::now() + INTERVAL, false, |_| Err(
                io::ErrorKind::BrokenPipe.into()
            ))
            .is_err()
    );
}

#[test]
fn legacy_epochs_revoke_empty_samples_across_pause_recovery_and_shutdown() {
    let stats = Datagrams::default();
    assert!(stats.legacy_snapshot().is_none());
    stats.active.store(1, Ordering::Release);
    let (before, rows) = stats.legacy_snapshot().unwrap();
    assert!(rows.is_empty());
    assert_eq!(stats.legacy_epoch(), Some(before));
    let mut pending = Vec::new();
    stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
    assert_eq!(losses(&stats), [0; 5]);
    assert!(stats.legacy_epoch().is_none());
    assert!(stats.legacy_snapshot().is_none());
    stats.active.store(1, Ordering::Release);
    let after = stats.legacy_epoch().unwrap();
    assert_ne!(before, after);
    stats.restrict(true, false, false);
    assert!(stats.legacy_epoch().is_none());
    stats.active.store(1, Ordering::Release);
    assert_ne!(stats.legacy_epoch(), Some(after));
    stats.restrict(false, false, false);
    assert!(stats.legacy_epoch().is_none());
}

#[test]
fn legacy_caches_cannot_keep_rotated_or_expired_names() {
    let stats = Datagrams::default();
    stats.active.store(1, Ordering::Release);
    let now = crate::alerts::boot_ns();
    let q = message(QUERY, false, now);
    for rotate in [false, true] {
        stats.publish(std::iter::once(Some(q.clone())), 0, Scope::Questions, now);
        let (epoch, rows) = stats.legacy_snapshot().unwrap();
        assert!(rows[0].query.is_some());
        if rotate {
            let plain = parse(&loopback(&[]), &link(packet::IPV4)).unwrap();
            stats.publish(
                (0..RECENT).map(|_| Some(plain.clone())),
                0,
                Scope::Questions,
                now,
            );
        } else {
            stats.state().expire(now + dns::RETENTION);
        }
        assert_ne!(stats.legacy_epoch(), Some(epoch));
        assert!(
            stats
                .legacy_snapshot()
                .unwrap()
                .1
                .iter()
                .all(|p| p.query.is_none())
        );
        assert_eq!(losses(&stats), [0; 5]);
    }
}

#[test]
fn disabled_paused_and_replaced_scopes_cannot_serve_or_republish_names() {
    let stats = Datagrams::default();
    assert!(stats.dns_epoch().is_none());
    assert!(stats.drain_dns(None).is_none());
    stats.restrict(true, true, true);
    assert!(stats.state().scope == Scope::Questions);
    for action in 0..4 {
        let stats = Datagrams::with_dns_answers();
        stats.state().dns.reset(Some(NETNS), 1);
        let at = crate::alerts::boot_ns();
        let q = message(QUERY, false, at);
        let batch = || std::iter::once(Some(q.clone()));
        stats.observe_dns_send(send());
        assert!(stats.publish(batch(), 0, Scope::Answers, at));
        assert!(stats.recent()[0].query.is_some());
        let mut counters = Vec::new();
        stats.counters(&mut counters);
        assert!(!format!("{stats:?}{counters:?}").contains("example.com"));
        match action {
            0 => stats.pause(),
            1 => stats.restrict(true, true, false),
            2 => stats.restrict(true, false, false),
            _ => stats.restrict(false, false, false),
        }
        assert!(stats.recent().is_empty());
        assert!(stats.dns_epoch().is_none());
        assert!(stats.drain_dns(None).is_none());
        if action != 0 {
            assert!(!stats.publish(batch(), 0, Scope::Answers, at));
            assert!(stats.recent().is_empty());
        }
    }
}

#[test]
fn loss_overflow_and_namespace_change_invalidate_the_whole_match_window() {
    let mut t = tracker();
    t.send(send());
    feed(&mut t, message(QUERY, false, ASK));
    let first = t.epoch();
    t.reset(Some(NETNS + 1), ASK);
    assert_ne!(first, t.epoch());
    feed(&mut t, message(&response(), true, REPLY));
    assert!(finish(&mut t, READY).is_empty());
    assert_eq!(t.counts.unmatched, 1);
    let stats = Datagrams::with_dns_answers();
    for action in 0..4 {
        stats.state().dns.reset(Some(NETNS), 1);
        let epoch = stats.dns_epoch();
        assert!(epoch.is_some());
        let q = message(QUERY, false, ASK);
        stats.publish(std::iter::once(Some(q.clone())), 0, Scope::Answers, ASK);
        match action {
            0 => stats.dns_gap(),
            1 => {
                stats.publish(std::iter::empty(), 1, Scope::Answers, ASK);
            }
            2 => {
                stats.publish((0..128).map(|_| Some(q.clone())), 0, Scope::Answers, ASK);
            }
            _ => {
                for _ in 0..257 {
                    stats.observe_dns_send(send());
                }
            }
        }
        assert_ne!(stats.dns_epoch(), epoch);
        assert!(stats.state().dns.counts.dropped > 0);
        assert!(stats.state().dns.counts.gaps > 0);
        assert!(finish(&mut stats.state().dns, READY).is_empty());
    }
}
