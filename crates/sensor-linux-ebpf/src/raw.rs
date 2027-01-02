//! Successful socket(2) calls and promiscuous-mode edges. No packet bytes.

use core::mem::{offset_of, size_of};

use crate::connect::{AF_INET, AF_INET6};

pub const RAW_ABI: u32 = (6 << 16) | 1;
pub const AF_PACKET: u16 = 17;
pub const OPEN: u32 = 1;
pub const PROMISC_ON: u32 = 2;
pub const PROMISC_OFF: u32 = 3;

pub mod counts {
    pub const OUTPUT: u32 = 0;
    pub const UNREADABLE: u32 = 1;
    pub const LEN: u32 = 2;
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct RawRecord {
    pub abi: u32,
    pub family: u16,
    /// IP protocol or packet EtherType, both in host order.
    pub protocol: u16,
    pub at_ns: u64,
    pub start_boottime_ns: u64,
    pub tgid: u32,
    pub operation: u32,
    pub interface: [u8; 16],
}

const _: () = assert!(size_of::<RawRecord>() == 48);

/// Do not confuse ordinary datagram sockets (including ping) or AF_NETLINK
/// SOCK_RAW with raw IP. SOCK_NONBLOCK and SOCK_CLOEXEC are outside the mask.
#[inline(always)]
pub fn socket(family: i32, ty: i32, protocol: i32, fd: i32) -> Option<(u16, u16)> {
    const SOCK_TYPE_MASK: i32 = 0xf;
    const DGRAM: i32 = 2;
    const RAW: i32 = 3;
    if fd < 0 {
        return None;
    }
    let family = u16::try_from(family).ok()?;
    const SOCK_PACKET: i32 = 10;
    match (family, ty & SOCK_TYPE_MASK) {
        (AF_PACKET, RAW | DGRAM | SOCK_PACKET) | (AF_INET, SOCK_PACKET) => {
            // packet_create narrows the argument to __be16 before use.
            let low = u16::try_from(protocol & 0xffff).ok()?;
            Some((AF_PACKET, u16::from_be(low)))
        }
        (AF_INET | AF_INET6, RAW) => Some((family, u16::try_from(protocol).ok()?)),
        _ => None,
    }
}

/// The successful call has applied its signed increment under the device
/// lock. Only a zero crossing changes mode; users can share a membership.
#[inline(always)]
pub fn transition(result: i32, inc: i32, after: u32, flags: u32) -> Option<u32> {
    const IFF_PROMISC: u32 = 0x100;
    if result != 0 {
        return None;
    }
    if inc > 0 && after == inc as u32 && flags & IFF_PROMISC != 0 {
        Some(PROMISC_ON)
    } else if inc < 0 && after == 0 && flags & IFF_PROMISC == 0 {
        Some(PROMISC_OFF)
    } else {
        None
    }
}

impl RawRecord {
    /// Require the exact shape of one operation. A device transition never
    /// attributes the change to the task that happened to drop a reference.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; size_of::<Self>()] = bytes.try_into().ok()?;
        macro_rules! get {
            ($field:ident, $t:ty) => {{
                let at = offset_of!(Self, $field);
                <$t>::from_ne_bytes(b[at..at + size_of::<$t>()].try_into().ok()?)
            }};
        }
        let r = Self {
            abi: get!(abi, u32),
            family: get!(family, u16),
            protocol: get!(protocol, u16),
            at_ns: get!(at_ns, u64),
            start_boottime_ns: get!(start_boottime_ns, u64),
            tgid: get!(tgid, u32),
            operation: get!(operation, u32),
            interface: b[offset_of!(Self, interface)..].try_into().ok()?,
        };
        if r.abi != RAW_ABI || r.at_ns == 0 {
            return None;
        }
        match r.operation {
            OPEN if r.tgid != 0
                && r.start_boottime_ns != 0
                && r.start_boottime_ns <= r.at_ns
                && r.interface == [0; 16]
                && matches!(r.family, AF_PACKET | AF_INET | AF_INET6) =>
            {
                Some(r)
            }
            PROMISC_ON | PROMISC_OFF
                if r.family == 0
                    && r.protocol == 0
                    && r.tgid == 0
                    && r.start_boottime_ns == 0
                    && r.interface[0] != 0
                    && r.interface[15] == 0 =>
            {
                Some(r)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_raw_and_cooked_opens_only() {
        for ty in [2, 3, 10, 0x80803] {
            assert_eq!(socket(17, ty, i32::from(3_u16.to_be()), 0), Some((17, 3)));
            assert_eq!(
                socket(17, ty, i32::from(0x86dd_u16.to_be()), 9),
                Some((17, 0x86dd))
            );
        }
        assert_eq!(socket(17, 3, 0, 5), Some((17, 0)));
        assert_eq!(socket(17, 3, -1, 1), Some((17, 0xffff)));
        assert_eq!(socket(17, 3, 65536, 1), Some((17, 0)));
        let eth = i32::from(0x800_u16.to_be());
        assert_eq!(socket(17, 3, 0x10000 | eth, 1), Some((17, 0x800)));
        assert_eq!(socket(2, 10, eth, 1), Some((17, 0x800)));
        assert_eq!(socket(2, 0x80003, 1, 4), Some((2, 1)));
        assert_eq!(socket(10, 3, 58, 4), Some((10, 58)));
        for family in [2, 10] {
            assert_eq!(
                socket(family, 3, 256, 1),
                Some((u16::try_from(family).unwrap(), 256))
            );
            assert_eq!(socket(family, 3, -1, 1), None);
            assert_eq!(socket(family, 3, 65536, 1), None);
        }
        for (family, ty, proto, fd) in [
            (17, 3, 3, -1),
            (17, 1, 3, 1),
            (2, 2, 1, 1),
            (10, 2, 58, 1),
            (16, 3, 0, 1),
            (10, 10, 3, 1),
        ] {
            assert_eq!(socket(family, ty, proto, fd), None);
        }
    }

    #[test]
    fn reference_churn_failures_and_inconsistent_flags_are_not_transitions() {
        assert_eq!(transition(0, 1, 1, 0x101), Some(PROMISC_ON));
        assert_eq!(transition(0, -1, 0, 1), Some(PROMISC_OFF));
        assert_eq!(transition(0, 1, 2, 0x100), None);
        assert_eq!(transition(0, -1, 1, 0x100), None);
        assert_eq!(transition(0, 0, 0, 0), None);
        assert_eq!(transition(-1, 1, 1, 0x100), None);
        assert_eq!(transition(0, -1, 0, 0x100), None);
        assert_eq!(transition(0, 1, 1, 0), None);
    }

    #[test]
    fn rejects_wrong_layout_mixed_actors_and_partial_names() {
        let mut b = [0u8; 48];
        b[0..4].copy_from_slice(&RAW_ABI.to_ne_bytes());
        b[8..16].copy_from_slice(&9u64.to_ne_bytes());
        b[28..32].copy_from_slice(&PROMISC_ON.to_ne_bytes());
        b[32..36].copy_from_slice(b"eth0");
        assert_eq!(RawRecord::decode(&b).unwrap().operation, PROMISC_ON);
        assert!(RawRecord::decode(&b[..47]).is_none());
        b[47] = 1;
        assert!(RawRecord::decode(&b).is_none());
        b[47] = 0;
        b[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert!(RawRecord::decode(&b).is_none());
        b[28..32].copy_from_slice(&OPEN.to_ne_bytes());
        b[32..].fill(0);
        b[4..6].copy_from_slice(&AF_PACKET.to_ne_bytes());
        for start in [0u64, 10, 1] {
            b[16..24].copy_from_slice(&start.to_ne_bytes());
            assert_eq!(RawRecord::decode(&b).is_some(), start == 1);
        }
        b[4..6].copy_from_slice(&AF_INET.to_ne_bytes());
        b[6..8].copy_from_slice(&256u16.to_ne_bytes());
        assert_eq!(RawRecord::decode(&b).unwrap().protocol, 256);
        b[0] ^= 1;
        assert!(RawRecord::decode(&b).is_none());
    }
}
