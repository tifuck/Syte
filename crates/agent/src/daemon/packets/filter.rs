//! Locked Linux classic socket filter. SOCK_DGRAM offsets begin at IP.
//! All returns are zero, the fixed IP header, or that header plus the two
//! ICMP type/code octets. No reads beyond the fixed IP header.

use std::io;
use std::net::IpAddr;

use libc::sock_filter;

use super::{IPV4, IPV6, host::Local};

const LD_W: u16 = 0x20;
const LD_H: u16 = 0x28;
const LD_B: u16 = 0x30;
const LD_LEN: u16 = 0x80;
const TAX: u16 = 0x07;
const ADD: u16 = 0x04;
const AND: u16 = 0x54;
const JA: u16 = 0x05;
const JEQ: u16 = 0x15;
const JGE: u16 = 0x35;
const JGT_X: u16 = 0x2d;
const RET: u16 = 0x06;

// SKF_AD_OFF and ancillary loads (linux/filter.h).
const PROTOCOL: u32 = 0xffff_f000;
const PKTTYPE: u32 = PROTOCOL + 4;
const IFINDEX: u32 = PROTOCOL + 8;
const HATYPE: u32 = PROTOCOL + 28;

fn op(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn require(code: u16, k: u32) -> [sock_filter; 2] {
    [
        sock_filter {
            jt: 1,
            ..op(code, k)
        },
        op(RET, 0),
    ]
}

fn reject(code: u16, k: u32) -> [sock_filter; 2] {
    [
        sock_filter {
            jf: 1,
            ..op(code, k)
        },
        op(RET, 0),
    ]
}

fn skip(code: &mut [sock_filter], i: usize) -> io::Result<()> {
    code[i].k = (code.len() - i - 1)
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(())
}

// Only the matching device/address pair in the observed direction.
// Skip the inbound loopback duplicate and every non-host packet type.
fn local(code: &mut Vec<sock_filter>, locals: &[Local], v4: bool) -> io::Result<()> {
    let mut matches = Vec::new();
    for entry in locals
        .iter()
        .filter(|l| l.excluded.is_none() && l.ip.is_ipv4() == v4)
    {
        let index = u32::try_from(entry.index).map_err(|_| io::ErrorKind::InvalidData)?;
        for outgoing in [true, false] {
            if !outgoing && entry.ip.is_loopback() {
                continue;
            }
            let start = code.len();
            code.extend([
                op(LD_W, PKTTYPE),
                op(JEQ, if outgoing { 4 } else { 0 }),
                op(LD_W, IFINDEX),
                op(JEQ, index),
                op(LD_W, HATYPE),
                op(JEQ, entry.kind.into()),
            ]);
            match entry.ip {
                IpAddr::V4(addr) => code.extend([
                    op(LD_W, if outgoing { 12 } else { 16 }),
                    op(JEQ, addr.to_bits()),
                ]),
                IpAddr::V6(addr) => {
                    let mut offset = if outgoing { 8 } else { 24 };
                    for bytes in addr.octets().as_chunks::<4>().0 {
                        code.extend([op(LD_W, offset), op(JEQ, u32::from_be_bytes(*bytes))]);
                        offset += 4;
                    }
                }
            }
            let end = code.len();
            for (i, instruction) in code.iter_mut().enumerate().skip(start + 1).step_by(2) {
                instruction.jf = (end - i)
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
            }
            matches.push(end);
            code.push(op(JA, 0));
        }
    }
    code.push(op(RET, 0));
    for jump in matches {
        skip(code, jump)?;
    }
    Ok(())
}

fn family(code: &mut Vec<sock_filter>, locals: &[Local], v4: bool, udp: bool) -> io::Result<()> {
    let header = if v4 { 20 } else { 40 };
    code.push(op(LD_B, 0));
    if v4 {
        code.extend(require(JEQ, 0x45));
        code.extend([op(LD_H, 6), op(AND, 0xbfff)]);
        code.extend(require(JEQ, 0));
    } else {
        code.push(op(AND, 0xf0));
        code.extend(require(JEQ, 0x60));
    }
    code.extend([op(LD_LEN, 0), op(TAX, 0), op(LD_H, if v4 { 2 } else { 4 })]);
    if !v4 {
        code.push(op(ADD, header));
    }
    code.extend(reject(JGT_X, 0));
    code.extend(require(JGE, header + 1));
    for offset in if v4 { [12, 16] } else { [8, 24] } {
        code.push(op(LD_B, offset));
        code.extend(reject(JGE, if v4 { 224 } else { 255 }));
        if v4 {
            code.extend(reject(JEQ, 0));
        }
    }
    local(code, locals, v4)?;
    code.push(op(LD_B, if v4 { 9 } else { 6 }));
    if !udp {
        code.extend(reject(JEQ, 17));
    }
    for protocol in [
        0,
        43,
        44,
        59,
        60,
        135,
        139,
        140,
        255,
        if v4 { 58 } else { 1 },
    ] {
        code.extend(reject(JEQ, protocol));
    }
    code.extend([
        sock_filter {
            jt: 1,
            ..op(JEQ, if v4 { 1 } else { 58 })
        },
        op(RET, header),
        op(LD_H, if v4 { 2 } else { 4 }),
    ]);
    code.extend(require(JGE, if v4 { 28 } else { 8 }));
    code.push(op(RET, header + 2));
    Ok(())
}

pub(super) fn program(locals: &[Local], udp: bool) -> io::Result<Vec<sock_filter>> {
    let mut code = vec![
        op(LD_W, PROTOCOL),
        sock_filter {
            jt: 1,
            ..op(JEQ, IPV4.into())
        },
        op(JA, 0),
    ];
    family(&mut code, locals, true, udp)?;
    skip(&mut code, 2)?;
    code.extend(require(JEQ, IPV6.into()));
    family(&mut code, locals, false, udp)?;
    Ok(code)
}
