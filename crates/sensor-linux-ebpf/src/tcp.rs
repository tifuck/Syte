//! Optional TCP metadata. The two socket pointers used for association are
//! kernel-private. A record contains only a run-local serial and facts.

use core::mem::{offset_of, size_of};

use crate::connect::{AF_INET, AF_INET6, DecodeError};

pub const TCP_ABI: u32 = (4 << 16) | 1;
pub const TCP_RECORD_SIZE: usize = 120;
pub const LISTEN: u8 = 1;
pub const ACCEPT: u8 = 2;
pub const ATTEMPT: u8 = 3;
pub const ESTABLISHED: u8 = 4;
pub const FAILED: u8 = 5;
pub const CLOSED: u8 = 6;
pub const TRANSFER: u8 = 7;
/// Both cumulative socket counters, never attributed to an I/O caller.
pub const BYTES: u16 = 1;
/// Exactly one positive operation result; the other field is absent.
pub const SENT: u16 = 2;
pub const RECEIVED: u16 = 4;

/// `TCP_POLICY` bits. Set only on explicit opt-in.
pub const ACTIVE: u32 = 1;
pub const ACCOUNTING: u32 = 2;
pub const EVENTS: u32 = 4;
/// The attached legacy hook also emits attempts. Fixed until deactivation.
pub const WITH_CONNECT: u32 = 8;
/// Readers without this bit still get the original sampled TRANSFER records.
pub const DELTAS: u32 = 16;

/// `TCP_COUNTS` indexes. Admitted minus removed at detach counts unresolved
/// associations, not the number of sockets still open or closes lost.
pub mod counts {
    pub const ADMITTED: u32 = 0;
    pub const REMOVED: u32 = 1;
    pub const REFUSED: u32 = 2;
    pub const MISSED: u32 = 3;
    pub const INVALID: u32 = 4;
    pub const LOST: u32 = 5;
    pub const EVENT_LOST: u32 = 6;
    pub const READ_ERROR: u32 = 7;
    pub const FILTERED: u32 = 8;
    pub const LEN: u32 = 9;
}

/// Mirrors `am_tcp_endpoints`. Addresses in network order, ports in host
/// order after conversion. Zero local port denotes an unknown endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    pub local: [u8; 16],
    pub remote: [u8; 16],
    pub netns: u32,
    pub family: u16,
    pub protocol: u16,
    pub local_port: u16,
    pub remote_port: u16,
    pub state: u8,
    pub reserved: [u8; 3],
}

/// No implicit padding. SENT/RECEIVED identify the caller and cgroup at
/// `at_ns`. Otherwise they are those observed at `started_ns`, **not**
/// those of a task executing a later TCP transition.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpRecord {
    pub abi: u32,
    pub phase: u8,
    pub origin: u8,
    pub flags: u16,
    pub lifetime: u64,
    pub at_ns: u64,
    pub started_ns: u64,
    pub start_boottime_ns: u64,
    pub cgroup: u64,
    pub sent: u64,
    pub received: u64,
    pub tgid: u32,
    /// Positive sk_err at the terminal transition; zero means unknown.
    pub errno: i32,
    pub endpoints: Endpoints,
}

const _: () = assert!(size_of::<Endpoints>() == 48 && size_of::<TcpRecord>() == TCP_RECORD_SIZE);

impl TcpRecord {
    /// Both rings describe this exact SYN_SENT invocation. Never read a
    /// second clock or look up a previous connect by socket address.
    #[inline(always)]
    pub fn attempt(
        connect: &crate::connect::ConnectRecord,
        netns: u32,
        lifetime: u64,
        cgroup: u64,
    ) -> Self {
        Self {
            abi: TCP_ABI,
            phase: ATTEMPT,
            origin: ATTEMPT,
            at_ns: connect.ktime_boot_ns,
            started_ns: connect.ktime_boot_ns,
            start_boottime_ns: connect.start_boottime_ns,
            tgid: connect.tgid,
            lifetime,
            cgroup,
            endpoints: Endpoints {
                family: connect.family,
                protocol: 6,
                state: 2, // SYN_SENT; the local port may not be allocated yet.
                netns,
                remote: connect.remote_addr,
                remote_port: connect.remote_port,
                ..Endpoints::default()
            },
            ..Self::default()
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let b: &[u8; TCP_RECORD_SIZE] = bytes.try_into().map_err(|_| DecodeError::Size)?;
        macro_rules! get {
            ($at:expr, $ty:ty) => {{
                let mut v = [0; size_of::<$ty>()];
                v.copy_from_slice(&b[$at..$at + size_of::<$ty>()]);
                <$ty>::from_ne_bytes(v)
            }};
        }
        let mut local = [0; 16];
        let mut remote = [0; 16];
        let base = offset_of!(Self, endpoints);
        local.copy_from_slice(&b[base..base + 16]);
        remote.copy_from_slice(&b[base + 16..base + 32]);
        let r = Self {
            abi: get!(0, u32),
            phase: b[4],
            origin: b[5],
            flags: get!(6, u16),
            lifetime: get!(8, u64),
            at_ns: get!(16, u64),
            started_ns: get!(24, u64),
            start_boottime_ns: get!(32, u64),
            cgroup: get!(40, u64),
            sent: get!(48, u64),
            received: get!(56, u64),
            tgid: get!(64, u32),
            errno: get!(68, i32),
            endpoints: Endpoints {
                local,
                remote,
                netns: get!(104, u32),
                family: get!(108, u16),
                protocol: get!(110, u16),
                local_port: get!(112, u16),
                remote_port: get!(114, u16),
                state: b[116],
                reserved: [b[117], b[118], b[119]],
            },
        };
        r.validate()?;
        Ok(r)
    }

    fn validate(&self) -> Result<(), DecodeError> {
        let e = &self.endpoints;
        if self.abi != TCP_ABI {
            return Err(DecodeError::Abi);
        }
        if !matches!(e.family, AF_INET | AF_INET6) {
            return Err(DecodeError::Family);
        }
        let valid_phase = match self.phase {
            LISTEN | ACCEPT | ATTEMPT => self.phase == self.origin && self.at_ns == self.started_ns,
            FAILED => self.origin == ATTEMPT,
            ESTABLISHED | TRANSFER => matches!(self.origin, ACCEPT | ATTEMPT),
            CLOSED => matches!(self.origin, LISTEN | ACCEPT | ATTEMPT),
            _ => false,
        };
        let valid_state = match self.phase {
            LISTEN => e.state == 10,
            ACCEPT => matches!(e.state, 1 | 3 | 7 | 8),
            ATTEMPT => e.state == 2,
            ESTABLISHED => e.state == 1,
            FAILED => e.state == 7,
            CLOSED => e.state == 7 || (e.state == 6 && self.origin != LISTEN),
            TRANSFER => matches!(e.state, 1 | 4 | 5 | 8) && self.flags != 0,
            _ => false,
        };
        let delta = matches!(self.flags, SENT | RECEIVED);
        let valid_bytes = match self.flags {
            0 => self.sent == 0 && self.received == 0,
            BYTES => {
                self.origin != LISTEN
                    && matches!(self.phase, ESTABLISHED | TRANSFER | CLOSED | FAILED)
            }
            SENT => {
                self.phase == TRANSFER
                    && self.received == 0
                    && (1..=i32::MAX as u64).contains(&self.sent)
            }
            RECEIVED => {
                self.phase == TRANSFER
                    && self.sent == 0
                    && (1..=i32::MAX as u64).contains(&self.received)
            }
            _ => false,
        };
        if !valid_phase
            || !valid_state
            || !valid_bytes
            || self.lifetime == 0
            || self.lifetime >> 63 != 0
            || self.tgid == 0
            || self.start_boottime_ns == 0
            || self.started_ns == 0
            || self.start_boottime_ns > if delta { self.at_ns } else { self.started_ns }
            || self.at_ns < self.started_ns
            || !(0..=4095).contains(&self.errno)
            || (self.errno != 0 && !matches!(self.phase, CLOSED | FAILED))
            || e.reserved != [0; 3]
            || e.protocol != 6
            || e.netns == 0
            || (e.family == AF_INET && (e.local[4..] != [0; 12] || e.remote[4..] != [0; 12]))
            || (self.origin == LISTEN && (e.remote_port != 0 || e.remote != [0; 16]))
            || (self.origin != LISTEN && (e.remote_port == 0 || e.remote == [0; 16]))
            || (self.phase == ATTEMPT && e.local_port != 0)
            || (e.local_port == 0
                && (e.local != [0; 16]
                    || self.origin != ATTEMPT
                    || !matches!(self.phase, ATTEMPT | FAILED | CLOSED)))
        {
            return Err(DecodeError::Inconsistent);
        }
        Ok(())
    }

    /// Native offsets used independently of the decoder in host fixtures.
    #[cfg(not(target_arch = "bpf"))]
    pub fn to_bytes(&self) -> [u8; TCP_RECORD_SIZE] {
        let mut b = [0; TCP_RECORD_SIZE];
        let mut write = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        macro_rules! put {
            ($r:expr, $ty:ty, $base:expr, $($f:ident),+) => {
                $(write($base + offset_of!($ty, $f), &$r.$f.to_ne_bytes());)+
            };
        }
        put!(
            self,
            Self,
            0,
            abi,
            phase,
            origin,
            flags,
            lifetime,
            at_ns,
            started_ns,
            start_boottime_ns,
            cgroup,
            sent,
            received,
            tgid,
            errno
        );
        let base = offset_of!(Self, endpoints);
        let e = &self.endpoints;
        put!(
            e,
            Endpoints,
            base,
            netns,
            family,
            protocol,
            local_port,
            remote_port,
            state
        );
        write(base + offset_of!(Endpoints, local), &e.local);
        write(base + offset_of!(Endpoints, remote), &e.remote);
        write(base + offset_of!(Endpoints, reserved), &e.reserved);
        b
    }
}

#[cfg(any(test, target_arch = "bpf"))]
pub mod tracking {
    use super::{Endpoints, LISTEN, TcpRecord};
    use crate::connect::tracking::{CLOSE, Step, step};

    pub const LISTEN_STATE: i32 = 10;

    #[inline(always)]
    pub fn next_serial(cpu: u32, last: u64) -> Option<u64> {
        if cpu > 0xffff || last >= (1 << 47) - 1 {
            return None;
        }
        Some(((last + 1) << 16) | u64::from(cpu))
    }

    #[inline(always)]
    pub fn start_arity(phase: u8, arity: i64) -> bool {
        matches!((phase, arity), (LISTEN, 2) | (super::ACCEPT, 3 | 4))
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TransferArgs {
        Send,
        Receive { flags: u32 },
    }

    /// tcp_recvmsg lost nonblock before flags, then addr_len after flags.
    /// The flags index is not a fixed distance from the return slot.
    #[inline(always)]
    pub fn transfer_args(operation: u16, arity: i64) -> Option<TransferArgs> {
        match (operation, arity) {
            (super::SENT, 3) => Some(TransferArgs::Send),
            (super::RECEIVED, 4 | 5) => Some(TransferArgs::Receive { flags: 3 }),
            (super::RECEIVED, 6) => Some(TransferArgs::Receive { flags: 4 }),
            _ => None,
        }
    }

    /// After a half-close either side can still read buffered data. A
    /// send can also have completed just before shutdown on another CPU.
    #[inline(always)]
    pub fn data_state(state: u8) -> bool {
        matches!(state, 1 | 4 | 5 | 8)
    }

    /// A read of error metadata, a peek or a discarded/truncated read
    /// does not establish bytes copied to the application.
    #[inline(always)]
    pub fn operation_bytes(result: i32, requested: u64, recv_flags: u32) -> Option<u64> {
        const MSG_PEEK: u32 = 0x02;
        const MSG_TRUNC: u32 = 0x20;
        const MSG_ERRQUEUE: u32 = 0x2000;
        if result <= 0 || recv_flags & (MSG_PEEK | MSG_TRUNC | MSG_ERRQUEUE) != 0 {
            return None;
        }
        let n = result as u64;
        (n <= requested).then_some(n)
    }

    /// Virtual finish time for this CPU: a 256-operation burst, then
    /// 4,000 operations/s. Idle time cannot build an unbounded allowance.
    #[inline(always)]
    pub fn admit_delta(next: &mut u64, now: u64) -> bool {
        const COST: u64 = 250_000;
        if *next >= now.saturating_add(256 * COST) {
            return false;
        }
        *next = (*next).max(now).saturating_add(COST);
        true
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Tracked {
        pub record: TcpRecord,
        pub socket: u64,
    }

    impl Tracked {
        #[inline(always)]
        pub fn same_lifetime(&self, other: &Self) -> bool {
            self.socket != 0
                && self.socket == other.socket
                && self.record.lifetime == other.record.lifetime
                && self.record.started_ns == other.record.started_ns
        }

        #[inline(always)]
        pub fn matches(&self, ep: &Endpoints, socket: u64, now: u64) -> bool {
            let last = &self.record.endpoints;
            now >= self.record.at_ns
                && (socket == 0 || socket == self.socket)
                && ep.netns == last.netns
                && ep.family == last.family
                && ep.protocol == 6
                && ep.remote_port == last.remote_port
                && ep.remote == last.remote
                && (last.local_port == 0
                    || ep.local_port == 0
                    || (ep.local_port == last.local_port && ep.local == last.local))
        }

        #[inline(always)]
        pub fn advance(
            &mut self,
            old: i32,
            new: i32,
            ep: Endpoints,
            socket: u64,
            now: u64,
        ) -> Step {
            if i32::from(self.record.endpoints.state) != old || !self.matches(&ep, socket, now) {
                return Step::Invalid;
            }
            let next = if self.record.origin == LISTEN && old == LISTEN_STATE && new == CLOSE {
                Step::Closed
            } else {
                step(old, new, socket)
            };
            if ep.local_port != 0 {
                self.record.endpoints.local = ep.local;
                self.record.endpoints.local_port = ep.local_port;
            }
            let Ok(state) = u8::try_from(new) else {
                return Step::Invalid;
            };
            self.record.endpoints.state = state;
            self.record.at_ns = now;
            self.socket = socket;
            next
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::tracking::Step;
    use tracking::Tracked;

    fn attempt() -> TcpRecord {
        let mut r = TcpRecord {
            abi: TCP_ABI,
            phase: ATTEMPT,
            origin: ATTEMPT,
            lifetime: 102,
            at_ns: 20,
            started_ns: 20,
            start_boottime_ns: 12,
            tgid: 42,
            cgroup: 8,
            endpoints: Endpoints {
                family: AF_INET,
                netns: 1,
                protocol: 6,
                remote_port: 443,
                state: 2,
                ..Endpoints::default()
            },
            ..TcpRecord::default()
        };
        r.endpoints.remote[..4].copy_from_slice(&[192, 0, 2, 1]);
        r
    }

    #[test]
    fn fixed_layout_rejects_partial_future_and_inconsistent_records() {
        let r = attempt();
        let b = r.to_bytes();
        assert_eq!(TcpRecord::decode(&b), Ok(r));
        for len in 0..b.len() {
            assert_eq!(TcpRecord::decode(&b[..len]), Err(DecodeError::Size));
        }
        assert_eq!(
            TcpRecord::decode(&[0; TCP_RECORD_SIZE + 1]),
            Err(DecodeError::Size)
        );
        for index in [
            0, 4, 5, 6, 8, 16, 24, 32, 48, 56, 64, 68, 72, 103, 104, 108, 110, 112, 116, 119,
        ] {
            let mut bad = b;
            bad[index] = if matches!(index, 8 | 64 | 104) {
                0
            } else {
                255
            };
            assert!(TcpRecord::decode(&bad).is_err(), "offset {index}");
        }
    }

    #[test]
    fn transfer_result_is_one_measured_direction_and_a_current_caller() {
        let mut r = attempt();
        r.endpoints.state = 1;
        r.endpoints.local_port = 50000;
        r.endpoints.local[..4].copy_from_slice(&[192, 0, 2, 2]);
        r.phase = TRANSFER;
        r.start_boottime_ns = r.started_ns + 1; // born after the connector
        r.at_ns = r.started_ns + 3;
        for (flags, sent, received) in [(SENT, 17, 0), (RECEIVED, 0, 18)] {
            let good = TcpRecord {
                flags,
                sent,
                received,
                ..r
            };
            assert_eq!(TcpRecord::decode(&good.to_bytes()), Ok(good));
            for bad in [
                TcpRecord {
                    phase: ESTABLISHED,
                    ..good
                },
                TcpRecord {
                    sent: 0,
                    received: 0,
                    ..good
                },
                TcpRecord {
                    sent: 1,
                    received: 2,
                    ..good
                },
                TcpRecord {
                    flags: BYTES,
                    ..good
                },
                TcpRecord {
                    flags: flags | BYTES,
                    ..good
                },
                TcpRecord {
                    flags: SENT | RECEIVED,
                    ..good
                },
                TcpRecord {
                    sent: received,
                    received: sent,
                    ..good
                },
                TcpRecord {
                    sent: sent << 32,
                    received: received << 32,
                    ..good
                },
                TcpRecord {
                    start_boottime_ns: good.at_ns + 1,
                    ..good
                },
                TcpRecord {
                    started_ns: 0,
                    ..good
                },
            ] {
                assert_eq!(
                    TcpRecord::decode(&bad.to_bytes()),
                    Err(DecodeError::Inconsistent)
                );
            }
        }
    }

    #[test]
    fn serial_reserves_the_high_bit_and_never_recycles() {
        use tracking::next_serial;
        assert_eq!(next_serial(0, 0), Some(1 << 16));
        assert_eq!(next_serial(1, 0), Some((1 << 16) | 1));
        assert_eq!(next_serial(0xffff, (1 << 47) - 2), Some(i64::MAX as u64));
        for (cpu, last) in [(0x10000, 0), (0, (1 << 47) - 1), (0, u64::MAX)] {
            assert_eq!(next_serial(cpu, last), None);
        }
    }

    #[test]
    fn transfers_require_a_known_arity_and_live_read_side() {
        use tracking::{TransferArgs, data_state, start_arity, transfer_args};
        for arity in -1..=7 {
            assert_eq!(start_arity(LISTEN, arity), arity == 2);
            assert_eq!(start_arity(ACCEPT, arity), matches!(arity, 3 | 4));
            assert_eq!(
                transfer_args(SENT, arity),
                (arity == 3).then_some(TransferArgs::Send)
            );
            assert_eq!(
                transfer_args(RECEIVED, arity).is_some(),
                matches!(arity, 4..=6)
            );
        }
        for (arity, flags) in [(6, 4), (5, 3), (4, 3)] {
            assert_eq!(
                transfer_args(RECEIVED, arity),
                Some(TransferArgs::Receive { flags })
            );
        }
        let mut r = attempt();
        r.endpoints.local_port = 30000;
        r.phase = TRANSFER;
        r.flags = RECEIVED;
        r.received = 5;
        for state in 1..=12 {
            r.endpoints.state = state;
            assert_eq!(TcpRecord::decode(&r.to_bytes()).is_ok(), data_state(state));
        }
        r.phase = ACCEPT;
        r.origin = ACCEPT;
        r.endpoints.state = 7;
        r.flags = 0;
        r.received = 0;
        assert_eq!(TcpRecord::decode(&r.to_bytes()), Ok(r));
        r.endpoints.remote_port = 0;
        assert!(TcpRecord::decode(&r.to_bytes()).is_err());
    }

    #[test]
    fn a_reused_address_or_changed_socket_is_not_the_same_lifetime() {
        let first = Tracked {
            record: attempt(),
            socket: 42,
        };
        let mut next = first;
        next.record.at_ns += 3;
        next.record.endpoints.state = 4;
        assert!(first.same_lifetime(&next));
        next.record.lifetime += 1;
        assert!(!first.same_lifetime(&next));
        next = first;
        next.record.started_ns += 1;
        assert!(!first.same_lifetime(&next));
        next = first;
        for socket in [0, 41] {
            next.socket = socket;
            assert!(!first.same_lifetime(&next));
        }
    }

    #[test]
    fn positive_partial_io_only_and_bounded_bursts() {
        use tracking::{admit_delta, operation_bytes};
        assert_eq!(operation_bytes(17, 8000, 0x40), Some(17));
        assert_eq!(operation_bytes(19, 19, 0), Some(19));
        for (result, size, flags) in [
            (-11, 1, 0),
            (0, 1, 0),
            (2, 1, 0),
            (1, 0, 0),
            (1, 1, 0x42),
            (1, 1, 0x20),
            (1, 1, 0x2000),
        ] {
            assert_eq!(operation_bytes(result, size, flags), None);
        }
        let mut next = 0;
        let now = 5_000_000_000;
        for _ in 0..256 {
            assert!(admit_delta(&mut next, now));
        }
        assert!(!admit_delta(&mut next, now));
        assert!(admit_delta(&mut next, now + 250_000));
        assert!(!admit_delta(&mut next, now + 250_000));
        assert!(admit_delta(&mut next, now * 2));
    }

    #[test]
    fn listener_and_accepted_close_are_not_failed_outgoing_attempts() {
        let mut t = Tracked {
            record: attempt(),
            socket: 11,
        };
        t.record.phase = LISTEN;
        t.record.origin = LISTEN;
        t.record.endpoints.state = 10;
        t.record.endpoints.local_port = 8080;
        t.record.endpoints.remote = [0; 16];
        t.record.endpoints.remote_port = 0;
        let ep = t.record.endpoints;
        assert_eq!(t.advance(10, 7, ep, 0, 21), Step::Closed);
        t.record.phase = CLOSED;
        assert_eq!(TcpRecord::decode(&t.record.to_bytes()), Ok(t.record));
        let mut child = Tracked {
            record: attempt(),
            socket: 12,
        };
        child.record.phase = ACCEPT;
        child.record.origin = ACCEPT;
        child.record.endpoints.state = 8;
        child.record.endpoints.local_port = 8080;
        child.record.endpoints.local[..4].copy_from_slice(&[192, 0, 2, 2]);
        let ep = child.record.endpoints;
        assert_eq!(child.advance(8, 9, ep, 12, 30), Step::Keep);
        assert_eq!(child.advance(9, 7, ep, 0, 40), Step::Closed);
        child.record.phase = FAILED;
        assert_eq!(
            TcpRecord::decode(&child.record.to_bytes()),
            Err(DecodeError::Inconsistent)
        );
        child.record.phase = CLOSED;
        assert_eq!(
            TcpRecord::decode(&child.record.to_bytes()),
            Ok(child.record)
        );
    }

    #[test]
    fn only_verified_socket_lifetimes_advance_and_missing_bytes_differ_from_zero() {
        let mut t = Tracked {
            record: attempt(),
            socket: 11,
        };
        let mut e = t.record.endpoints;
        e.local_port = 50000;
        e.local[..4].copy_from_slice(&[192, 0, 2, 2]);
        for (old, ep, socket, at) in [
            (3, e, 11, 30),
            (2, e, 12, 30),
            (2, e, 11, 19),
            (2, Endpoints { netns: 2, ..e }, 11, 30),
            (
                2,
                Endpoints {
                    remote_port: 80,
                    ..e
                },
                11,
                30,
            ),
        ] {
            assert_eq!(t.advance(old, 1, ep, socket, at), Step::Invalid);
        }
        assert_eq!(t.advance(2, 1, e, 11, 30), Step::Established);
        let r = TcpRecord {
            phase: ESTABLISHED,
            ..t.record
        };
        assert_eq!(TcpRecord::decode(&r.to_bytes()), Ok(r));
        assert_eq!(
            t.advance(1, 7, Endpoints { local_port: 0, ..e }, 0, 40),
            Step::Closed
        );
        for flags in [0, BYTES] {
            let r = TcpRecord {
                phase: CLOSED,
                flags,
                ..t.record
            };
            assert_eq!(r.endpoints.local_port, 50000);
            assert_eq!(TcpRecord::decode(&r.to_bytes()), Ok(r));
        }
        assert!(!t.matches(&e, 11, 41));
    }
}
