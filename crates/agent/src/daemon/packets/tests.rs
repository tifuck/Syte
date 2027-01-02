use super::*;
use host::Local;

fn link(v4: bool) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET.try_into().unwrap(),
        sll_protocol: if v4 { IPV4 } else { IPV6 }.to_be(),
        sll_ifindex: 2,
        sll_hatype: 1,
        sll_pkttype: libc::PACKET_OUTGOING,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

// Evaluate just this filter's instructions on a synthetic IP packet. No
// packet socket or privileged operation, including in the test build.
fn snapshot(data: &[u8], link: &libc::sockaddr_ll, locals: &[Local], udp: bool) -> usize {
    let code = filter::program(locals, udp).unwrap();
    assert!(code.len() < 4096);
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
            0x28 => a = word(data, offset).unwrap().into(),
            0x30 => a = data[offset].into(),
            0x80 => a = data.len().try_into().unwrap(),
            0x07 => x = a,
            0x04 => a += k,
            0x54 => a &= k,
            0x05 => pc += offset,
            0x06 => return offset,
            jump => {
                let yes = match jump {
                    0x15 => a == k,
                    0x35 => a >= k,
                    0x2d => a > x,
                    _ => panic!("unexpected filter instruction"),
                };
                pc += usize::from(if yes { op.jt } else { op.jf });
            }
        }
    }
    panic!("jump past end of filter")
}

fn checksum(data: &mut [u8]) {
    data[10..12].fill(0);
    let sum = data[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0u16, |sum, &pair| {
            let (sum, carry) = sum.overflowing_add(u16::from_be_bytes(pair));
            sum + u16::from(carry)
        });
    data[10..12].copy_from_slice(&(!sum).to_be_bytes());
}

#[test]
fn packets_v4_icmp_only_type_code_no_payload_ports_fragments_or_transit() {
    let local = [Local {
        index: 2,
        excluded: None,
        kind: 1,
        ip: "192.0.2.1".parse().unwrap(),
    }];
    let mut link = link(true);
    let mut frame = [0u8; 44];
    frame[0] = 0x45;
    frame[3] = 44;
    frame[8] = 64;
    frame[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
    frame[20..22].copy_from_slice(&[8, 0]);
    for (protocol, udp, expected) in [
        (1, false, 22),
        (6, false, 20),
        (47, false, 20),
        (17, false, 0),
        (17, true, 20),
    ] {
        frame[9] = protocol;
        checksum(&mut frame);
        let n = snapshot(&frame, &link, &local, udp);
        assert_eq!(n, expected);
        if n != 0 {
            let row = parse(&frame[..n], &link, &local, udp).unwrap();
            assert_eq!(row.protocol, protocol);
            assert_eq!(row.icmp, (protocol == 1).then_some([8, 0]));
            assert_eq!(row.peer.to_string(), "198.51.100.2");
            assert!(parse(&frame[..n + 1], &link, &local, udp).is_none());
        }
    }
    frame[9] = 1;
    checksum(&mut frame);
    let excluded = [Local {
        excluded: Some("unverified"),
        ..local[0]
    }];
    assert_eq!(snapshot(&frame, &link, &excluded, false), 0);
    assert!(parse(&frame[..22], &link, &excluded, false).is_none());
    frame[6] = 0x20;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    frame[6] = 0;
    frame[3] = 45;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    frame[3] = 44;
    link.sll_ifindex = 3;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    link.sll_ifindex = 2;
    frame[15] = 5;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
}

#[test]
fn packets_v6_inbound_no_extensions_multicast_or_duplicate_loopback() {
    let local = [Local {
        index: 2,
        excluded: None,
        kind: 1,
        ip: "2001:db8::1".parse().unwrap(),
    }];
    let mut link = link(false);
    link.sll_pkttype = libc::PACKET_HOST;
    let mut frame = [0u8; 48];
    frame[0] = 0x60;
    frame[5..8].copy_from_slice(&[8, 58, 64]);
    frame[8..24].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    frame[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
    frame[40..42].copy_from_slice(&[1, 3]);
    assert_eq!(snapshot(&frame, &link, &local, false), 42);
    let row = parse(&frame[..42], &link, &local, false).unwrap();
    assert_eq!(row.direction, Direction::Inbound);
    assert_eq!(row.icmp, Some([1, 3]));
    assert_eq!(row.peer.to_string(), "2001:db8::2");
    frame[6] = 44;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    frame[6] = 58;
    frame[8] = 255;
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    let local = [Local {
        index: 2,
        excluded: None,
        kind: host::LOOPBACK,
        ip: Ipv6Addr::LOCALHOST.into(),
    }];
    link.sll_hatype = 772;
    frame[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    frame[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    assert_eq!(snapshot(&frame, &link, &local, false), 0);
    assert!(parse(&frame[..42], &link, &local, false).is_none());
    link.sll_pkttype = libc::PACKET_OUTGOING;
    assert_eq!(snapshot(&frame, &link, &local, false), 42);
}
