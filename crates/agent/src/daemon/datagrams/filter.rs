//! Linux classic socket filter (linux/filter.h). SOCK_DGRAM offsets start
//! at the IP header. All exits return zero, the exact UDP header boundary,
//! or the declared length of a bounded DNS candidate within the opt-in.

use std::io;
use std::net::IpAddr;

use libc::sock_filter;

use super::dns::{QUERY_FORBIDDEN, QUERY_MAX, REPLY_MASK, REPLY_MAX, RR_MAX, Scope};
use super::host::{LOOPBACK, Local};
use super::packet::{IPV4, IPV6};

/// Only the transaction matcher needs an independent completeness check.
/// Its two filters partition the original stream, including header-only
/// unsupported candidates, so a datagram is never counted twice.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Queue {
    Headers,
    Questions,
    Ordinary,
    Dns,
}

pub(super) fn queues(scope: Scope) -> (Queue, Option<Queue>) {
    match scope {
        Scope::Off => (Queue::Headers, None),
        Scope::Questions => (Queue::Questions, None),
        Scope::Answers => (Queue::Ordinary, Some(Queue::Dns)),
    }
}

const LD_W: u16 = 0x20;
const LD_H: u16 = 0x28;
const LD_B: u16 = 0x30;
const LD_LEN: u16 = 0x80;
const TAX: u16 = 0x07;
const ADD: u16 = 0x04;
const SUB: u16 = 0x14;
const AND: u16 = 0x54;
const JA: u16 = 0x05;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JGE: u16 = 0x35;
const JEQ_X: u16 = 0x1d;
const JGT_X: u16 = 0x2d;
const RET: u16 = 0x06;
const RET_A: u16 = 0x16;

// SKF_AD_OFF and Linux ancillary loads.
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

fn require(code: u16, k: u32, otherwise: u32) -> [sock_filter; 2] {
    [
        sock_filter {
            jt: 1,
            ..op(code, k)
        },
        op(RET, otherwise),
    ]
}

fn skip_to_end(code: &mut [sock_filter], jump: usize) -> io::Result<()> {
    code[jump].k = u32::try_from(code.len() - jump - 1).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(())
}

// A successful address + device comparison jumps over the remaining
// alternatives and their default reject. Never accept the inbound lo copy.
fn locality(
    code: &mut Vec<sock_filter>,
    locals: &[Local],
    v4: bool,
    outbound: bool,
    queue: Queue,
) -> io::Result<()> {
    let mut matches = Vec::new();
    for local in locals {
        if local.excluded.is_some()
            || local.ip.is_ipv4() != v4
            || (!outbound && local.ip.is_loopback())
        {
            continue;
        }
        let index = u32::try_from(local.index).map_err(|_| io::ErrorKind::InvalidData)?;
        let device = [
            op(LD_W, IFINDEX),
            op(JEQ, index),
            op(LD_W, HATYPE),
            op(JEQ, local.kind.into()),
        ];
        // A loopback stub can reply from an unnumbered 127/8 address.
        // Pin the reverse direction to an assigned client on the same lo.
        if queue == Queue::Dns
            && local.kind == LOOPBACK
            && let IpAddr::V4(addr) = local.ip
        {
            let start = code.len();
            code.extend(device);
            code.extend([
                op(LD_B, 12),
                op(JEQ, 127),
                op(LD_W, 16),
                op(JEQ, addr.to_bits()),
                op(LD_H, 20),
                op(JEQ, 53),
                op(LD_H, 22),
                sock_filter {
                    jt: 1,
                    ..op(JEQ, 53)
                },
            ]);
            // All comparisons but the final (client port != 53) are positive.
            for i in (start + 1..code.len() - 1).step_by(2) {
                code[i].jf =
                    u8::try_from(code.len() - i).map_err(|_| io::ErrorKind::InvalidData)?;
            }
            matches.push(code.len());
            code.push(op(JA, 0));
        }
        let start = code.len();
        code.extend(device);
        match local.ip {
            IpAddr::V4(addr) => {
                code.extend([
                    op(LD_W, if outbound { 12 } else { 16 }),
                    op(JEQ, addr.to_bits()),
                ]);
                if local.kind == LOOPBACK {
                    code.extend([op(LD_B, 16), op(JEQ, 127)]);
                }
            }
            IpAddr::V6(addr) => {
                let mut offset = if outbound { 8 } else { 24 };
                for bytes in addr.octets().as_chunks::<4>().0 {
                    code.extend([op(LD_W, offset), op(JEQ, u32::from_be_bytes(*bytes))]);
                    offset += 4;
                }
                if local.kind == LOOPBACK {
                    for bytes in addr.octets().as_chunks::<4>().0 {
                        code.extend([op(LD_W, offset), op(JEQ, u32::from_be_bytes(*bytes))]);
                        offset += 4;
                    }
                }
            }
        }
        let end = code.len();
        for i in (start + 1..end).step_by(2) {
            code[i].jf = u8::try_from(end - i).map_err(|_| io::ErrorKind::InvalidData)?;
        }
        matches.push(end);
        code.push(op(JA, 0));
    }
    code.push(op(RET, 0));
    for jump in matches {
        skip_to_end(code, jump)?;
    }
    Ok(())
}

fn candidate(code: &mut Vec<sock_filter>, ip: u32, reply: bool, queue: Queue) -> io::Result<()> {
    let header = ip + 8;
    code.push(op(LD_H, if reply { ip } else { ip + 2 }));
    code.extend(require(
        JEQ,
        53,
        if queue == Queue::Dns { 0 } else { header },
    ));
    if queue == Queue::Ordinary {
        code.push(op(RET, 0));
        return Ok(());
    }
    code.push(op(LD_H, ip + 4));
    code.extend(require(JGE, 8 + if reply { 35 } else { 19 }, header));
    let max = if reply { REPLY_MAX } else { QUERY_MAX };
    let max = u32::try_from(max).map_err(|_| io::ErrorKind::InvalidData)?;
    code.extend([
        sock_filter {
            jf: 1,
            ..op(JGT, 8 + max)
        },
        op(RET, header),
    ]);
    let mask = if reply { REPLY_MASK } else { QUERY_FORBIDDEN };
    code.extend([op(LD_H, header + 2), op(AND, mask.into())]);
    code.extend(require(JEQ, if reply { 0x8000 } else { 0 }, header));
    code.push(op(LD_W, header + 4));
    if reply {
        code.extend(require(JGE, (1 << 16) + 1, header));
        code.extend([
            sock_filter {
                jf: 1,
                ..op(JGT, (1 << 16) + u32::from(RR_MAX))
            },
            op(RET, header),
        ]);
    } else {
        code.extend(require(JEQ, 1 << 16, header));
    }
    code.push(op(LD_W, header + 8));
    code.extend([
        sock_filter {
            jf: 1,
            ..op(JGT, 1)
        },
        op(RET, header),
    ]);
    code.extend([op(LD_H, ip + 4), op(ADD, ip), op(RET_A, 0)]);
    Ok(())
}

fn family(code: &mut Vec<sock_filter>, locals: &[Local], v4: bool, queue: Queue) -> io::Result<()> {
    let ip = if v4 { 20 } else { 40 };
    let header = ip + 8;
    code.push(op(LD_B, 0));
    if v4 {
        code.extend(require(JEQ, 0x45, 0));
        code.extend([op(LD_H, 6), op(AND, 0xbfff)]);
        code.extend(require(JEQ, 0, 0));
    } else {
        code.push(op(AND, 0xf0));
        code.extend(require(JEQ, 0x60, 0));
    }
    code.push(op(LD_B, if v4 { 9 } else { 6 }));
    code.extend(require(JEQ, 17, 0));
    code.extend([op(LD_LEN, 0), op(TAX, 0), op(LD_H, if v4 { 2 } else { 4 })]);
    if !v4 {
        code.push(op(ADD, 40));
    }
    code.extend([
        sock_filter {
            jf: 1,
            ..op(JGT_X, 0)
        },
        op(RET, 0),
    ]);
    code.extend(require(JGE, header, 0));
    code.extend([op(SUB, ip), op(TAX, 0), op(LD_H, ip + 4)]);
    code.extend(require(JEQ_X, 0, 0));
    for offset in [ip, ip + 2] {
        code.push(op(LD_H, offset));
        code.extend(require(JGT, 0, 0));
    }
    if !v4 {
        code.push(op(LD_H, ip + 6));
        code.extend(require(JGT, 0, 0));
    }
    // Outbound multicast can carry PACKET_OUTGOING rather than PACKET_MULTICAST.
    for offset in if v4 { [12, 16] } else { [8, 24] } {
        code.push(op(LD_B, offset));
        let first = if v4 { 224 } else { 255 };
        code.extend([
            sock_filter {
                jf: 1,
                ..op(JGE, first)
            },
            op(RET, 0),
        ]);
    }
    code.push(op(LD_W, PKTTYPE));
    code.push(sock_filter {
        jt: 1,
        ..op(JEQ, 0)
    }); // PACKET_HOST
    let outgoing = code.len();
    code.push(op(JA, 0));
    locality(code, locals, v4, false, queue)?;
    let split = matches!(queue, Queue::Ordinary | Queue::Dns);
    if split {
        candidate(code, ip, true, queue)?;
    } else {
        code.push(op(RET, header));
    }
    skip_to_end(code, outgoing)?;
    code.extend(require(JEQ, 4, 0)); // PACKET_OUTGOING
    locality(code, locals, v4, true, queue)?;
    if queue == Queue::Headers {
        code.push(op(RET, header));
        return Ok(());
    }
    if split {
        // The only local response copy we use is PACKET_OUTGOING on lo.
        // Never copy responses sent to an external client by a host server.
        code.push(op(LD_H, ip + 2));
        code.push(sock_filter {
            jf: 1,
            ..op(JEQ, 53)
        });
        let query = code.len();
        code.extend([op(JA, 0), op(LD_W, HATYPE)]);
        code.extend(require(
            JEQ,
            LOOPBACK.into(),
            if queue == Queue::Dns { 0 } else { header },
        ));
        candidate(code, ip, true, queue)?;
        skip_to_end(code, query)?;
    }
    candidate(code, ip, false, queue)
}

pub(super) fn program(locals: &[Local], queue: Queue) -> io::Result<Vec<sock_filter>> {
    let mut code = vec![
        op(LD_W, PROTOCOL),
        sock_filter {
            jt: 1,
            ..op(JEQ, IPV4.into())
        },
        op(JA, 0),
    ];
    family(&mut code, locals, true, queue)?;
    skip_to_end(&mut code, 2)?;
    code.extend(require(JEQ, IPV6.into(), 0));
    family(&mut code, locals, false, queue)?;
    Ok(code)
}
