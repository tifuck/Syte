//! Live outbound TCP connects (P2.2.1): turns one connect record
//! ([`ConnectRecord`]) into a `net.connect` event. Pure: no `/proc`, no
//! clock.
//!
//! The record is made when the connecting process moves the socket to
//! `SYN_SENT`, so the event means that the process started a connection to
//! `remote`. Whether it succeeded is not known, and the event does not say
//! so. No source port exists at that point: `local` stays absent.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use syte_common::{
    Connection, Direction, EventPayload, MonoTime, ProcessKey, ProcessRef, Protocol, SensorEvent,
    WallTime,
};
use syte_sensor_linux_ebpf::connect::{AF_INET, ConnectRecord, DecodeError};

use crate::procfs::start_ns_from_boottime;

/// A process that started a TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectFacts {
    /// When it happened, nanoseconds on `CLOCK_BOOTTIME`.
    pub boot_ns: u64,
    /// The connecting process.
    pub key: ProcessKey,
    /// The peer, in the connecting process's network namespace. An
    /// IPv4-mapped address is given as IPv4; an IPv6 scope id is not known
    /// and left 0.
    pub remote: SocketAddr,
}

/// Decodes one ring buffer record and converts it.
pub fn convert(bytes: &[u8]) -> Result<ConnectFacts, DecodeError> {
    let r = ConnectRecord::decode(bytes)?;
    Ok(ConnectFacts {
        boot_ns: r.ktime_boot_ns,
        key: ProcessKey::new(r.tgid, start_ns_from_boottime(r.start_boottime_ns)),
        remote: endpoint(r.family, r.remote_addr, r.remote_port),
    })
}

pub(crate) fn endpoint(family: u16, a: [u8; 16], port: u16) -> SocketAddr {
    let ip = if family == AF_INET {
        IpAddr::from([a[0], a[1], a[2], a[3]])
    } else {
        IpAddr::V6(Ipv6Addr::from(a)).to_canonical()
    };
    SocketAddr::new(ip, port)
}

impl ConnectFacts {
    /// The `net.connect` event, stamped with [`boot_ns`](Self::boot_ns) and
    /// the given wall time.
    pub fn into_event(self, wall: WallTime) -> SensorEvent {
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(self.boot_ns),
            ts_wall: wall,
            proc: Some(ProcessRef::new(self.key)),
            payload: EventPayload::NetConnect(Connection {
                protocol: Protocol::Tcp,
                direction: Some(Direction::Outbound),
                local: None,
                remote: Some(self.remote),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use syte_sensor_linux_ebpf::connect::{AF_INET6, CONNECT_ABI};

    use super::*;

    fn record(family: u16, addr: &[u8]) -> ConnectRecord {
        let mut remote_addr = [0; 16];
        remote_addr[..addr.len()].copy_from_slice(addr);
        ConnectRecord {
            abi: CONNECT_ABI,
            family,
            remote_port: 443,
            ktime_boot_ns: 12_345_678_999,
            start_boottime_ns: 12_345_678_901,
            tgid: 4242,
            pid: 4243,
            remote_addr,
        }
    }

    #[test]
    fn the_event_names_the_process_and_the_peer_and_nothing_else() {
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mapped: Ipv6Addr = "::ffff:192.0.2.7".parse().unwrap();
        for (family, addr, remote) in [
            (AF_INET, [192, 0, 2, 7].as_slice(), "192.0.2.7:443"),
            (AF_INET6, &v6.octets(), "[2001:db8::1]:443"),
            (AF_INET6, &mapped.octets(), "192.0.2.7:443"),
        ] {
            let facts = convert(&record(family, addr).to_bytes()).unwrap();
            let event = facts.into_event(WallTime::from_unix_nanos(7));
            assert_eq!(event.ts_mono_ns, MonoTime::from_nanos(12_345_678_999));
            assert_eq!(event.ts_wall, WallTime::from_unix_nanos(7));
            // The process, not the thread, at the key's 10 ms resolution.
            let key = ProcessKey::new(4242, 12_340_000_000);
            assert_eq!(event.proc, Some(ProcessRef::new(key)));
            assert_eq!(
                event.payload,
                EventPayload::NetConnect(Connection {
                    protocol: Protocol::Tcp,
                    direction: Some(Direction::Outbound),
                    local: None,
                    remote: Some(remote.parse().unwrap()),
                })
            );
        }
    }

    #[test]
    fn a_malformed_record_gives_no_event() {
        assert_eq!(convert(&[]), Err(DecodeError::Size));
        let unix = record(1, &[]).to_bytes();
        assert_eq!(convert(&unix), Err(DecodeError::Family));
    }
}
