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
//! except the address.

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
    /// Not exactly [`CONNECT_RECORD_SIZE`] bytes.
    Size,
    /// Another [`CONNECT_ABI`] value.
    Abi,
    /// A family other than [`AF_INET`] and [`AF_INET6`].
    Family,
    /// Process id 0, or bytes after an IPv4 address.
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
