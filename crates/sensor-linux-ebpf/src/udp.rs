//! Metadata for successful UDP socket operations, not packets. The socket
//! cookie comes from the kernel, never an address. `RELEASE` is the start
//! of final protocol release, not a successful close(2) by the current task.

use core::mem::{offset_of, size_of};

use crate::connect::{AF_INET, AF_INET6};

pub const UDP_ABI: u32 = (5 << 16) | 2;
/// UDP_POLICY bits, set only on explicit opt-in.
pub const ACTIVE: u32 = 1;
pub const ACCOUNTING: u32 = 2;
/// Length of a successful send to UDP/53 only, not permission for totals.
pub const DNS_LENGTHS: u32 = 4;
pub const UDP_RECORD_SIZE: usize = 96;
pub const OPEN: u16 = 1;
pub const BIND: u16 = 2;
pub const SEND: u16 = 3;
pub const RECEIVE: u16 = 4;
pub const RELEASE: u16 = 5;
/// The remote endpoint was supplied or returned with this message.
pub const PEER_MESSAGE: u8 = 1;
/// The message named no address; the remote endpoint is the destination of
/// the connected socket when the operation returned. Another thread can
/// connect or disconnect the socket during the call, a corked send keeps an
/// earlier destination, and a datagram queued before connect(2) can come
/// from another source. Never proof of who sent a received datagram.
pub const PEER_CONNECTED: u8 = 2;

/// Indexes of the per-CPU UDP_COUNTS map. Failed operations and non-UDP
/// sockets are not losses. Runs skipped by the kernel cannot be counted.
pub mod counts {
    pub const OUTPUT: u32 = 0;
    pub const UNREADABLE: u32 = 1;
    pub const WORKER: u32 = 2;
    pub const EXCLUDED: u32 = 3;
    pub const LEN: u32 = 4;
}

/// Host byte order except addresses. The local endpoint is a socket
/// snapshot, possibly a wildcard, not a routed source or destination.
/// A zero remote family denotes an unknown peer. Otherwise `peer` tells
/// where the remote endpoint came from.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecord {
    pub abi: u32,
    pub operation: u16,
    pub family: u16,
    pub at_ns: u64,
    pub cookie: u64,
    pub start_boottime_ns: u64,
    pub cgroup: u64,
    pub netns: u32,
    pub tgid: u32,
    pub bytes: u32,
    pub remote_scope: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub remote_family: u16,
    /// A measured zero-byte operation is different from accounting off.
    pub measured: u8,
    /// Zero, `PEER_MESSAGE` or `PEER_CONNECTED`.
    pub peer: u8,
    pub local: [u8; 16],
    pub remote: [u8; 16],
}

const _: () = assert!(size_of::<UdpRecord>() == UDP_RECORD_SIZE);

/// Count only bytes returned by a successful socket operation. Exclude
/// peek, ancillary errors, probes, OOB and truncated reads. Neither corking
/// nor segmentation permits inferring any packet count from a return.
#[inline(always)]
pub fn transfer_bytes(result: i32, size: u64, flags: u32) -> Option<u32> {
    const OMIT: u32 = 0x01 | 0x02 | 0x10 | 0x20 | 0x2000;
    let bytes = u32::try_from(result).ok()?;
    (flags & OMIT == 0 && u64::from(bytes) <= size).then_some(bytes)
}

#[inline(always)]
pub fn measure(policy: u32, operation: u16, port: u16) -> bool {
    policy & ACTIVE != 0
        && matches!(operation, SEND | RECEIVE)
        && (policy & ACCOUNTING != 0
            || (policy & DNS_LENGTHS != 0 && operation == SEND && port == 53))
}

/// A successful IPv4 udp_sendmsg also accepts a zero sin_family in a
/// sockaddr_in. Never apply this interpretation to receive or IPv6.
#[inline(always)]
pub fn message_peer(head: [u8; 4], len: i32, family: u16, operation: u16) -> Option<(u16, u16)> {
    if family == AF_INET && operation == SEND && head[..2] == [0, 0] && (16..=128).contains(&len) {
        let port = u16::from_be_bytes([head[2], head[3]]);
        return (port != 0).then_some((AF_INET, port));
    }
    peer_header(head, len)
}

/// Validate the common sockaddr prefix before reading an address. IPv6
/// requires at least the original 24-byte form; scope starts at offset 24.
#[inline(always)]
pub fn peer_header(head: [u8; 4], len: i32) -> Option<(u16, u16)> {
    let family = u16::from_ne_bytes([head[0], head[1]]);
    let port = u16::from_be_bytes([head[2], head[3]]);
    match (family, len) {
        (AF_INET, 16..=128) | (AF_INET6, 24..=128) => Some((family, port)),
        _ => None,
    }
}

impl UdpRecord {
    /// Reject inconsistent identities, padding, and evidence belonging
    /// to another operation. No references into the ring survive a read.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; UDP_RECORD_SIZE] = bytes.try_into().ok()?;
        macro_rules! get {
            ($field:ident, $t:ty) => {{
                let at = offset_of!(Self, $field);
                <$t>::from_ne_bytes(b[at..at + size_of::<$t>()].try_into().ok()?)
            }};
        }
        let r = Self {
            abi: get!(abi, u32),
            operation: get!(operation, u16),
            family: get!(family, u16),
            at_ns: get!(at_ns, u64),
            cookie: get!(cookie, u64),
            start_boottime_ns: get!(start_boottime_ns, u64),
            cgroup: get!(cgroup, u64),
            netns: get!(netns, u32),
            tgid: get!(tgid, u32),
            bytes: get!(bytes, u32),
            remote_scope: get!(remote_scope, u32),
            local_port: get!(local_port, u16),
            remote_port: get!(remote_port, u16),
            remote_family: get!(remote_family, u16),
            measured: b[offset_of!(Self, measured)],
            peer: b[offset_of!(Self, peer)],
            local: b[offset_of!(Self, local)..offset_of!(Self, remote)]
                .try_into()
                .ok()?,
            remote: b[offset_of!(Self, remote)..].try_into().ok()?,
        };
        if r.abi != UDP_ABI
            || r.at_ns == 0
            || r.cookie == 0
            || r.netns == 0
            || r.start_boottime_ns > r.at_ns
            || !matches!(r.family, AF_INET | AF_INET6)
            || (r.family == AF_INET && r.local[4..] != [0; 12])
        {
            return None;
        }
        if r.operation == RELEASE {
            if r.tgid != 0 || r.start_boottime_ns != 0 || r.cgroup != 0 {
                return None;
            }
        } else if r.tgid == 0 || r.start_boottime_ns == 0 {
            return None;
        }
        match r.operation {
            SEND | RECEIVE if r.measured == 1 && r.bytes <= i32::MAX as u32 => {}
            SEND | RECEIVE if r.measured == 0 && r.bytes == 0 => {}
            OPEN | BIND | RELEASE if r.measured == 0 && r.bytes == 0 && r.remote_family == 0 => {}
            _ => return None,
        }
        match r.remote_family {
            0 if r.remote_port == 0 && r.remote_scope == 0 && r.remote == [0; 16] => {}
            AF_INET if r.remote_scope == 0 && r.remote[4..] == [0; 12] => {}
            AF_INET6 if r.family == AF_INET6 => {}
            _ => return None,
        }
        match r.peer {
            0 if r.remote_family == 0 => {}
            PEER_MESSAGE if r.remote_family != 0 => {}
            // The socket's own family, and never a cleared destination.
            PEER_CONNECTED
                if r.remote_family == r.family && r.remote_port != 0 && r.remote != [0; 16] => {}
            _ => return None,
        }
        Some(r)
    }

    /// The inverse of the decoder for constructing ABI fixtures.
    pub fn to_bytes(&self) -> [u8; UDP_RECORD_SIZE] {
        let mut b = [0; UDP_RECORD_SIZE];
        macro_rules! put {
            ($($field:ident),+) => {$(
                let at = offset_of!(Self, $field);
                let value = self.$field.to_ne_bytes();
                b[at..at + value.len()].copy_from_slice(&value);
            )+};
        }
        put!(
            abi,
            operation,
            family,
            at_ns,
            cookie,
            start_boottime_ns,
            cgroup,
            netns,
            tgid,
            bytes,
            remote_scope,
            local_port,
            remote_port,
            remote_family,
            measured,
            peer
        );
        b[offset_of!(Self, local)..offset_of!(Self, remote)].copy_from_slice(&self.local);
        b[offset_of!(Self, remote)..].copy_from_slice(&self.remote);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send() -> UdpRecord {
        let mut remote = [0; 16];
        remote[..4].copy_from_slice(&[192, 0, 2, 4]);
        UdpRecord {
            abi: UDP_ABI,
            operation: SEND,
            family: AF_INET,
            remote_family: AF_INET,
            remote_port: 7,
            peer: PEER_MESSAGE,
            local_port: 40123,
            cookie: u64::MAX,
            netns: 2,
            tgid: 3,
            start_boottime_ns: 12_345_678,
            at_ns: 15_000_000,
            measured: 1,
            bytes: 40,
            cgroup: 81,
            remote,
            ..UdpRecord::default()
        }
    }

    #[test]
    fn only_normal_successes_count_even_for_empty_datagrams() {
        assert_eq!(transfer_bytes(0, 0, 0), Some(0));
        assert_eq!(transfer_bytes(10, 100, 0x40), Some(10));
        assert_eq!(transfer_bytes(-1, 100, 0), None);
        assert_eq!(transfer_bytes(101, 100, 0), None);
        for flag in [1, 2, 0x10, 0x20, 0x2000] {
            assert_eq!(transfer_bytes(10, 100, flag), None);
        }
    }

    #[test]
    fn sockaddr_needs_its_own_minimum_size_and_network_order_port() {
        for (family, size) in [(AF_INET, 16), (AF_INET6, 24)] {
            let [a, b] = family.to_ne_bytes();
            let head = [a, b, 0x12, 0x34];
            assert_eq!(peer_header(head, size), Some((family, 0x1234)));
            for invalid in [-1, 0, size - 1, 129, i32::MAX] {
                assert!(peer_header(head, invalid).is_none());
            }
        }
        assert!(peer_header([0; 4], 16).is_none());
    }

    #[test]
    fn zero_family_only_for_a_named_ipv4_send() {
        let head = [0, 0, 0, 53];
        assert_eq!(message_peer(head, 16, AF_INET, SEND), Some((AF_INET, 53)));
        for (len, family, op) in [
            (15, AF_INET, SEND),
            (129, AF_INET, SEND),
            (16, AF_INET6, SEND),
            (16, AF_INET, RECEIVE),
        ] {
            assert_eq!(message_peer(head, len, family, op), None);
        }
        assert_eq!(message_peer([0; 4], 16, AF_INET, SEND), None);
    }

    #[test]
    fn dns_length_is_not_permission_for_other_operations() {
        for op in [OPEN, BIND, SEND, RECEIVE, RELEASE] {
            for port in [0, 53, 5353] {
                assert!(!measure(ACTIVE, op, port));
                assert!(!measure(DNS_LENGTHS | ACCOUNTING, op, port));
                assert_eq!(
                    measure(ACTIVE | DNS_LENGTHS, op, port),
                    op == SEND && port == 53
                );
                assert_eq!(
                    measure(ACTIVE | ACCOUNTING, op, port),
                    matches!(op, SEND | RECEIVE)
                );
            }
        }
    }

    #[test]
    fn exact_native_layout_only() {
        let record = send();
        let bytes = record.to_bytes();
        assert_eq!(UdpRecord::decode(&bytes), Some(record));
        for n in 0..UDP_RECORD_SIZE {
            assert!(UdpRecord::decode(&bytes[..n]).is_none());
        }
        assert!(UdpRecord::decode(&[0; UDP_RECORD_SIZE + 1]).is_none());
        for valid in [
            UdpRecord {
                peer: PEER_CONNECTED,
                ..record
            },
            UdpRecord {
                peer: 0,
                remote_family: 0,
                remote_port: 0,
                remote: [0; 16],
                ..record
            },
        ] {
            assert_eq!(UdpRecord::decode(&valid.to_bytes()), Some(valid));
        }
        for invalid in [
            UdpRecord {
                abi: UDP_ABI + 1,
                ..record
            },
            UdpRecord {
                cookie: 0,
                ..record
            },
            UdpRecord { netns: 0, ..record },
            UdpRecord { peer: 0, ..record },
            UdpRecord { peer: 3, ..record },
            UdpRecord {
                peer: PEER_CONNECTED,
                remote_port: 0,
                ..record
            },
            UdpRecord {
                peer: PEER_CONNECTED,
                remote: [0; 16],
                ..record
            },
            UdpRecord {
                peer: PEER_CONNECTED,
                family: AF_INET6,
                ..record
            },
            UdpRecord {
                peer: PEER_CONNECTED,
                remote_family: 0,
                remote_port: 0,
                remote: [0; 16],
                ..record
            },
            UdpRecord {
                family: 1,
                ..record
            },
            UdpRecord {
                remote_family: AF_INET6,
                ..record
            },
            UdpRecord {
                remote_family: 0,
                ..record
            },
            UdpRecord {
                remote_scope: 1,
                ..record
            },
            UdpRecord {
                local: [1; 16],
                ..record
            },
            UdpRecord {
                remote: [1; 16],
                ..record
            },
            UdpRecord {
                measured: 0,
                ..record
            },
            UdpRecord {
                measured: 2,
                ..record
            },
            UdpRecord {
                bytes: u32::MAX,
                ..record
            },
            UdpRecord { tgid: 0, ..record },
            UdpRecord {
                start_boottime_ns: record.at_ns + 1,
                ..record
            },
            UdpRecord {
                operation: BIND,
                ..record
            },
            UdpRecord {
                operation: RELEASE,
                ..record
            },
            UdpRecord {
                operation: 99,
                ..record
            },
        ] {
            assert!(UdpRecord::decode(&invalid.to_bytes()).is_none());
        }
    }
}
