use std::net::{Ipv4Addr, Ipv6Addr};

use syte_common::{MonoTime, NameText};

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
            ip: Ipv4Addr::LOCALHOST.into(),
        },
        Local {
            index: 2,
            ip: "2001:db8::1".parse().unwrap(),
        },
    ]
}

fn loopback(payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 28];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&u16::try_from(28 + payload.len()).unwrap().to_be_bytes());
    data[8..10].copy_from_slice(&[64, 17]);
    data[12..16].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    data[16..20].copy_from_slice(&[127, 0, 0, 2]);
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

fn parse(data: &[u8], link: &libc::sockaddr_ll) -> Option<UdpObservation> {
    packet::parse(data, link, &locals(), true, MonoTime::from_nanos(1))
}

// Exercise the emitted branch offsets and snapshot lengths without
// opening a socket, attaching a program or sending anything.
fn snapshot(data: &[u8], link: &libc::sockaddr_ll, dns: bool) -> usize {
    let code = filter::program(&locals(), dns).unwrap();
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
    let seen = parse(&frame, &addr).unwrap();
    assert!(seen.outbound);
    assert_eq!(seen.local.port(), 0x1234);
    assert_eq!(seen.bytes, u32::try_from(QUERY.len()).unwrap());
    assert_eq!(seen.query, Some(NameText::from_bytes(b"example.com")));
    assert!(parse(&frame[..28], &addr).unwrap().query.is_none());
    assert!(packet::parse(&frame, &addr, &locals(), false, seen.at).is_none());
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
    let question = |payload: &[u8]| parse(&loopback(payload), &addr).unwrap().query;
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
    let seen = parse(&data[..48], &addr).unwrap();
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
    assert!(parse(&data, &addr).unwrap().query.is_some());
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
    stats.record(Some(row.clone()));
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
    stats.publish(pending.drain(..), 2);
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
        let question = stats.publish(packets.into_iter(), 0);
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
    assert!(!stats.publish(std::iter::once(Some(query)), 0));
    assert_eq!(stats.queries.load(Ordering::Relaxed), 2);
    assert!(stats.recent().is_empty());
}

#[test]
fn neither_known_drops_nor_their_total_wrap_to_zero() {
    let stats = Datagrams::default();
    stats.publish(std::iter::empty(), u64::MAX - 1);
    let mut pending = vec![None, None];
    stats.failed(&mut pending, Failure::Recheck, Ok(0), FIRST_RETRY);
    assert_eq!(losses(&stats), [u64::MAX, u64::MAX - 1, 2, 0, 0]);
    stats.publish(std::iter::empty(), 2);
    assert_eq!(losses(&stats), [u64::MAX, u64::MAX, 2, 0, 0]);
}

#[test]
fn reset_on_read_losses_are_additive_and_history_rotation_is_not_loss() {
    let stats = Datagrams::default();
    let mut row = parse(&loopback(QUERY), &link(packet::IPV4)).unwrap();
    stats.publish(
        (1..=66).map(|i| {
            row.at = MonoTime::from_nanos(i);
            Some(row.clone())
        }),
        3,
    );
    stats.publish(std::iter::once(None), 2);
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
    stats.record(Some(row.clone()));
    assert_eq!(stats.recent().len(), 1);
    stats.clear();
    stats.record(Some(row));
    assert!(stats.recent().is_empty());
}
