//! The TCP connect record (P2.2.1): what the `inet_sock_set_state` program
//! writes when a TCP socket enters `SYN_SENT`, and its decoder for the
//! host.
//!
//! The kernel makes that transition inside `connect(2)` (or a Fast Open
//! `sendmsg`), after the peer address is set on the socket and before a
//! source port is chosen or a SYN is sent. The record therefore says that
//! the current process started a connection, never that it succeeded or
//! that a packet left the host. It holds no local address and no payload.
//!
//! Records share the exec program's ring buffer, so a process's exec
//! precedes its connections. The first word is [`CONNECT_ABI`], another
//! family than the exec and lifecycle layouts. A record is sent only when
//! every value was read; the rest is counted ([`counts`]). Host byte order,
//! except the address. Follow-up observations use a separate `FLOW_EVENTS`
//! ring, always carrying the original admitted attempt.

use core::mem::{offset_of, size_of};

/// Version and family of this layout: family 2 (connect) in the high 16
/// bits, version 1 in the low 16 bits.
pub const CONNECT_ABI: u32 = (2 << 16) | 1;

const _: () = assert!(CONNECT_ABI >> 16 != crate::lifecycle::LIFECYCLE_ABI >> 16);

/// Size of one record.
pub const CONNECT_RECORD_SIZE: usize = 48;

const _: () = assert!(size_of::<ConnectRecord>() == CONNECT_RECORD_SIZE);

/// `AF_INET` (include/linux/socket.h).
pub const AF_INET: u16 = 2;
/// `AF_INET6` (include/linux/socket.h).
pub const AF_INET6: u16 = 10;

/// Indexes of the program's `CONNECT_COUNTS` per-CPU array: connects that
/// gave no record.
pub mod counts {
    /// The ring refused the record, or was over the share connects may use.
    pub const OUTPUT: u32 = 0;
    /// The socket or the process could not be read.
    pub const UNREADABLE: u32 = 1;
    /// A kernel thread connected: it acts for a process the program cannot
    /// name (network filesystems, extra MPTCP subflows).
    pub const KERNEL_THREAD: u32 = 2;
    /// Number of indexes.
    pub const LEN: u32 = 3;
}

/// One connect record, as the program writes it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectRecord {
    /// [`CONNECT_ABI`].
    pub abi: u32,
    /// The socket's family, [`AF_INET`] or [`AF_INET6`].
    pub family: u16,
    /// The peer's port.
    pub remote_port: u16,
    /// When it happened: `bpf_ktime_get_boot_ns`, nanoseconds on
    /// `CLOCK_BOOTTIME`.
    pub ktime_boot_ns: u64,
    /// `current->group_leader->start_boottime`.
    pub start_boottime_ns: u64,
    /// The connecting process, in the initial pid namespace; never 0.
    pub tgid: u32,
    /// The connecting thread.
    pub pid: u32,
    /// The peer's address in network byte order; an IPv4 address is in the
    /// first 4 bytes and the rest is 0. An IPv6 socket's IPv4 peer is an
    /// IPv4-mapped address.
    pub remote_addr: [u8; 16],
}

/// Why a record was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not exactly one record of the requested layout.
    Size,
    /// Another [`CONNECT_ABI`] value.
    Abi,
    /// A family other than [`AF_INET`] and [`AF_INET6`].
    Family,
    /// Invalid identity, address padding, flow flags or timestamps.
    Inconsistent,
}

impl ConnectRecord {
    /// Decodes one ring buffer record. Never panics; any input that is not
    /// exactly one well-formed record gives an error.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let b: &[u8; CONNECT_RECORD_SIZE] = bytes.try_into().map_err(|_| DecodeError::Size)?;
        macro_rules! get {
            ($field:ident, $t:ty) => {{
                let mut v = [0; size_of::<$t>()];
                let at = offset_of!(ConnectRecord, $field);
                v.copy_from_slice(&b[at..at + size_of::<$t>()]);
                <$t>::from_ne_bytes(v)
            }};
        }
        let mut remote_addr = [0; 16];
        let at = offset_of!(ConnectRecord, remote_addr);
        remote_addr.copy_from_slice(&b[at..at + 16]);
        let r = Self {
            abi: get!(abi, u32),
            family: get!(family, u16),
            remote_port: get!(remote_port, u16),
            ktime_boot_ns: get!(ktime_boot_ns, u64),
            start_boottime_ns: get!(start_boottime_ns, u64),
            tgid: get!(tgid, u32),
            pid: get!(pid, u32),
            remote_addr,
        };
        if r.abi != CONNECT_ABI {
            return Err(DecodeError::Abi);
        }
        if r.family != AF_INET && r.family != AF_INET6 {
            return Err(DecodeError::Family);
        }
        if r.tgid == 0 || (r.family == AF_INET && r.remote_addr[4..] != [0; 12]) {
            return Err(DecodeError::Inconsistent);
        }
        Ok(r)
    }

    /// The bytes of this record as the program writes them: the inverse of
    /// the decoder, for tests.
    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; CONNECT_RECORD_SIZE] {
        let r = self;
        let mut b = [0u8; CONNECT_RECORD_SIZE];
        let mut write = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        macro_rules! put {
            ($($field:ident),+) => {
                $(write(offset_of!(ConnectRecord, $field), &r.$field.to_ne_bytes());)+
            };
        }
        put!(
            abi,
            family,
            remote_port,
            ktime_boot_ns,
            start_boottime_ns,
            tgid,
            pid
        );
        write(offset_of!(ConnectRecord, remote_addr), &r.remote_addr);
        b
    }
}

/// Native-endian connect record, four u64s, flags and a zero reserved word.
pub const FLOW_RECORD_SIZE: usize = 88;
/// Terminal observation, not necessarily a successful connection.
pub const FLOW_CLOSED: u32 = 1;
/// Explicit `SYN_SENT` to `CLOSE` only.
pub const FLOW_FAILED: u32 = 2;
/// Both `tcp_sock` byte counters were readable at close.
pub const FLOW_BYTES: u32 = 4;

/// Indexes of the per-CPU `FLOW_COUNTS` array.
pub mod flow_counts {
    /// Observable tracking misses, not unique lost sockets: map operation
    /// failures, stale attempts displaced by a new SYN_SENT, and outbound
    /// transitions leaving SYN_SENT without state. The LRU reports no
    /// eviction count. After establishment an evicted socket's close is
    /// indistinguishable from an untracked inbound close and is not counted.
    pub const MISSED: u32 = 0;
    pub const LOST: u32 = 1;
    pub const INVALID: u32 = 2;
    pub const LEN: u32 = 3;
}

/// One establishment or close, attributed to the original connecting
/// process, not the task that happened to observe the state change.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowRecord {
    pub attempt: ConnectRecord,
    /// `CLOCK_BOOTTIME`, nanoseconds.
    pub at_ns: u64,
    /// `CLOCK_BOOTTIME`, nanoseconds, or zero if not observed.
    pub established_ns: u64,
    /// Socket counters, not wire traffic. Valid only with [`FLOW_BYTES`].
    pub sent: u64,
    pub received: u64,
    pub flags: u32,
}

impl FlowRecord {
    /// Write only defined fields, never Rust padding or kernel-private state.
    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; FLOW_RECORD_SIZE] {
        let mut b = [0; FLOW_RECORD_SIZE];
        b[..CONNECT_RECORD_SIZE].copy_from_slice(&self.attempt.to_bytes());
        b[48..56].copy_from_slice(&self.at_ns.to_ne_bytes());
        b[56..64].copy_from_slice(&self.established_ns.to_ne_bytes());
        b[64..72].copy_from_slice(&self.sent.to_ne_bytes());
        b[72..80].copy_from_slice(&self.received.to_ne_bytes());
        b[80..84].copy_from_slice(&self.flags.to_ne_bytes());
        b
    }

    /// Decode exactly one follow-up, including the entire connect ABI.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let b: &[u8; FLOW_RECORD_SIZE] = bytes.try_into().map_err(|_| DecodeError::Size)?;
        let word = |at: usize| {
            let mut v = [0; 8];
            v.copy_from_slice(&b[at..at + 8]);
            u64::from_ne_bytes(v)
        };
        let r = Self {
            attempt: ConnectRecord::decode(&b[..CONNECT_RECORD_SIZE])?,
            at_ns: word(48),
            established_ns: word(56),
            sent: word(64),
            received: word(72),
            flags: u32::from_ne_bytes([b[80], b[81], b[82], b[83]]),
        };
        let start = r.attempt.ktime_boot_ns;
        let est = r.established_ns;
        if b[84..] != [0; 4]
            || start == 0
            || r.attempt.start_boottime_ns > start
            || r.at_ns < start
            || (est != 0 && (est < start || est > r.at_ns))
            || r.flags & !(FLOW_CLOSED | FLOW_FAILED | FLOW_BYTES) != 0
            || (r.flags & FLOW_CLOSED == 0 && (r.flags != 0 || est != r.at_ns))
            || (r.flags & FLOW_FAILED != 0 && est != 0)
            || (r.flags & FLOW_BYTES == 0 && (r.sent != 0 || r.received != 0))
        {
            return Err(DecodeError::Inconsistent);
        }
        Ok(r)
    }
}

/// Kernel-private state. Only the connect record and observations are copied
/// to userspace. The socket association can disappear on orphaning, but must
/// never change to another socket, even at the same `struct sock` address.
#[cfg(any(test, target_arch = "bpf"))]
pub mod tracking {
    use super::ConnectRecord;

    // include/net/tcp_states.h
    const ESTABLISHED: i32 = 1;
    pub const SYN_SENT: i32 = 2;
    const SYN_RECV: i32 = 3;
    const FIN_WAIT1: i32 = 4;
    const FIN_WAIT2: i32 = 5;
    const TIME_WAIT: i32 = 6;
    pub const CLOSE: i32 = 7;
    const CLOSE_WAIT: i32 = 8;
    const LAST_ACK: i32 = 9;
    const CLOSING: i32 = 11;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Step {
        Invalid,
        Keep,
        Established,
        Closed,
        Failed,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Tracked {
        pub attempt: ConnectRecord,
        pub established_ns: u64,
        socket: u64,
        state: i32,
        reserved: u32,
    }

    impl Tracked {
        #[inline(always)]
        pub fn new(attempt: ConnectRecord, socket: u64) -> Self {
            Self {
                attempt,
                established_ns: 0,
                socket,
                state: SYN_SENT,
                reserved: 0,
            }
        }

        #[inline(always)]
        pub fn same_peer(&self, family: u16, port: u16, addr: [u8; 16]) -> bool {
            self.attempt.family == family
                && self.attempt.remote_port == port
                && self.attempt.remote_addr == addr
        }

        #[inline(always)]
        pub fn advance(&mut self, old: i32, new: i32, socket: u64, now: u64) -> Step {
            if self.state != old
                || (socket != 0 && socket != self.socket)
                || now < self.attempt.ktime_boot_ns
                || now < self.established_ns
            {
                return Step::Invalid;
            }
            self.socket = socket;
            self.state = new;
            let next = step(old, new, socket);
            if next == Step::Established {
                self.established_ns = now;
            }
            next
        }
    }

    #[inline(always)]
    pub fn step(old: i32, new: i32, socket: u64) -> Step {
        match (old, new) {
            (SYN_SENT, CLOSE) => Step::Failed,
            (SYN_SENT | SYN_RECV, ESTABLISHED) if socket != 0 => Step::Established,
            (SYN_SENT, SYN_RECV)
            | (SYN_RECV, FIN_WAIT1)
            | (ESTABLISHED, FIN_WAIT1 | CLOSE_WAIT)
            | (FIN_WAIT1, FIN_WAIT2 | CLOSING)
            | (CLOSE_WAIT, LAST_ACK) => Step::Keep,
            // Linux normally switches the original sock to CLOSE when
            // handing off to a separate timewait socket. Never follow it.
            (FIN_WAIT1 | FIN_WAIT2 | CLOSING, TIME_WAIT)
            | (SYN_RECV | ESTABLISHED | FIN_WAIT1 | FIN_WAIT2, CLOSE)
            | (CLOSE_WAIT | LAST_ACK | CLOSING, CLOSE) => Step::Closed,
            _ => Step::Invalid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4() -> ConnectRecord {
        let mut remote_addr = [0; 16];
        remote_addr[..4].copy_from_slice(&[192, 0, 2, 7]);
        ConnectRecord {
            abi: CONNECT_ABI,
            family: AF_INET,
            remote_port: 443,
            ktime_boot_ns: 0x0102_0304_0506_0708,
            start_boottime_ns: 0x1112_1314_1516_1718,
            tgid: 4242,
            pid: 4243,
            remote_addr,
        }
    }

    fn attempt() -> ConnectRecord {
        ConnectRecord {
            start_boottime_ns: 10,
            ktime_boot_ns: 20,
            ..v4()
        }
    }

    #[test]
    fn flow_layout_keeps_the_attempt_and_distinguishes_zero_from_unknown() {
        let open = FlowRecord {
            attempt: attempt(),
            at_ns: 30,
            established_ns: 30,
            ..FlowRecord::default()
        };
        let close = FlowRecord {
            flags: FLOW_CLOSED,
            at_ns: 40,
            established_ns: 0,
            ..open
        };
        let measured = FlowRecord {
            flags: FLOW_CLOSED | FLOW_BYTES,
            established_ns: 30,
            received: u64::MAX,
            ..close
        };
        let failed = FlowRecord {
            flags: FLOW_CLOSED | FLOW_FAILED,
            ..close
        };
        for r in [open, close, measured, failed] {
            assert_eq!(FlowRecord::decode(&r.to_bytes()), Ok(r));
        }
        let b = measured.to_bytes();
        assert_eq!(b[..48], attempt().to_bytes());
        assert_eq!(b[48..56], 40u64.to_ne_bytes());
        assert_eq!(b[56..64], 30u64.to_ne_bytes());
        assert_eq!(b[64..72], [0; 8]);
        assert_eq!(b[72..80], [255; 8]);
        assert_eq!(b[80..84], 5u32.to_ne_bytes());
        assert_eq!(b[84..], [0; 4]);
    }

    #[test]
    fn rejects_partial_or_contradictory_flows() {
        let mut close = FlowRecord {
            attempt: attempt(),
            at_ns: 40,
            flags: FLOW_CLOSED,
            ..FlowRecord::default()
        };
        let mut b = close.to_bytes();
        for n in 0..b.len() {
            assert_eq!(FlowRecord::decode(&b[..n]), Err(DecodeError::Size));
        }
        assert_eq!(FlowRecord::decode(&[0; 89]), Err(DecodeError::Size));
        b[87] = 1;
        assert_eq!(FlowRecord::decode(&b), Err(DecodeError::Inconsistent));
        b[87] = 0;
        b[0] ^= 1;
        assert_eq!(FlowRecord::decode(&b), Err(DecodeError::Abi));
        for (flags, established_ns, sent) in [
            (0, 0, 0),
            (0, 30, 0),
            (FLOW_FAILED, 0, 0),
            (FLOW_BYTES, 40, 0),
            (FLOW_CLOSED | 8, 0, 0),
            (FLOW_CLOSED | FLOW_FAILED, 30, 0),
            (FLOW_CLOSED, 19, 0),
            (FLOW_CLOSED, 41, 0),
            (FLOW_CLOSED, 30, 1),
        ] {
            close.flags = flags;
            close.established_ns = established_ns;
            close.sent = sent;
            let decoded = FlowRecord::decode(&close.to_bytes());
            assert_eq!(decoded, Err(DecodeError::Inconsistent));
        }
    }

    #[test]
    fn outbound_tracker_checks_identity_state_and_terminal_paths() {
        use tracking::{Step, Tracked};

        let a = attempt();
        let t = Tracked::new(a, 1);
        assert!(t.same_peer(AF_INET, 443, a.remote_addr));
        assert!(!t.same_peer(AF_INET6, 443, a.remote_addr));
        assert!(!t.same_peer(AF_INET, 80, a.remote_addr));
        assert!(!t.same_peer(AF_INET, 443, [0; 16]));
        let invalid = [(3, 1, 1, 30), (2, 1, 2, 30), (2, 1, 1, 19), (2, 6, 1, 30)];
        for (old, new, socket, now) in invalid {
            let mut flow = t;
            assert_eq!(flow.advance(old, new, socket, now), Step::Invalid);
        }
        let mut refused = t;
        assert_eq!(refused.advance(2, 7, 1, 30), Step::Failed);
        let mut simultaneous = t;
        assert_eq!(simultaneous.advance(2, 3, 1, 30), Step::Keep);
        assert_eq!(simultaneous.advance(3, 7, 1, 40), Step::Closed);
        assert_eq!(simultaneous.established_ns, 0);
        for (first, second, last) in [(4, 5, 7), (4, 5, 6), (4, 11, 6), (8, 9, 7)] {
            let mut flow = t;
            assert_eq!(flow.advance(2, 1, 1, 30), Step::Established);
            assert_eq!(flow.advance(1, first, 1, 40), Step::Keep);
            assert_eq!(flow.advance(first, second, 0, 50), Step::Keep);
            assert_eq!(flow.advance(second, last, 0, 60), Step::Closed);
            assert_eq!(flow.established_ns, 30);
            assert_eq!(flow.attempt, a);
        }
    }

    #[test]
    fn decodes_what_the_program_writes() {
        let v6 = ConnectRecord {
            family: AF_INET6,
            remote_addr: *b"0123456789abcdef",
            ..v4()
        };
        for r in [v4(), v6] {
            assert_eq!(ConnectRecord::decode(&r.to_bytes()), Ok(r));
        }
        // The layout itself, not only the round trip.
        let b = v4().to_bytes();
        assert_eq!(b[..4], CONNECT_ABI.to_ne_bytes());
        assert_eq!(b[4..6], AF_INET.to_ne_bytes());
        assert_eq!(b[6..8], 443u16.to_ne_bytes());
        assert_eq!(b[24..28], 4242u32.to_ne_bytes());
        assert_eq!(b[32..36], [192, 0, 2, 7]);
    }

    #[test]
    fn refuses_every_other_input() {
        let good = v4().to_bytes();
        for len in 0..good.len() {
            assert_eq!(ConnectRecord::decode(&good[..len]), Err(DecodeError::Size));
        }
        assert_eq!(ConnectRecord::decode(&[0; 49]), Err(DecodeError::Size));
        let refused = |r: ConnectRecord| ConnectRecord::decode(&r.to_bytes()).unwrap_err();
        let abi = CONNECT_ABI + 1;
        assert_eq!(refused(ConnectRecord { abi, ..v4() }), DecodeError::Abi);
        for family in [0, 1, 17] {
            let r = ConnectRecord { family, ..v4() };
            assert_eq!(refused(r), DecodeError::Family);
        }
        let no_process = ConnectRecord { tgid: 0, ..v4() };
        assert_eq!(refused(no_process), DecodeError::Inconsistent);
        let mut tail = v4();
        tail.remote_addr[15] = 1;
        assert_eq!(refused(tail), DecodeError::Inconsistent);
    }
}
