//! Open sockets: socket inodes from `/proc/<pid>/fd` joined with the
//! `/proc/net/{tcp,tcp6,udp,udp6}` tables, and the unix sockets of
//! `/proc/net/unix` for the family of standard streams.
//!
//! First version without netlink `sock_diag`: the tables list the sockets
//! of the reader's network namespace (the host's) with their inode, and the
//! fd links (`socket:[<inode>]`) say which process holds which inode.
//! Sockets of other network namespaces, raw and packet sockets are not
//! listed; unix sockets are listed only in `/proc/net/unix`.

use std::collections::{HashMap, HashSet};
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use syte_common::{Connection, ObservedTcpState, ProcessKey, Protocol};

use super::limits::{NET_MAX_LINE, NET_MAX_LINES, UNIX_MAX_LINE};
use super::parse::{Line, Lines, Malformed, parse_hex_u64, parse_u64};

/// One open TCP or UDP socket and the process that holds it.
///
/// A socket shared by several processes (inherited across fork) gives one
/// record per holder, with the same `inode`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocketRecord {
    /// The process holding the socket.
    pub owner: ProcessKey,
    /// The socket's inode number on sockfs: the same socket in every record
    /// that has it.
    pub inode: u64,
    /// Protocol and addresses. `local` is always set; `remote` is absent
    /// when the socket has no peer (all-zero address and port 0);
    /// `direction` is never set (the tables do not say who connected).
    pub connection: Connection,
    /// A TCP socket in `LISTEN`, or a UDP socket without a peer (it
    /// receives from anyone): the sockets a new-listening-port check looks
    /// at.
    pub listening: bool,
    /// TCP state at the table read, absent for UDP or an unknown kernel state.
    pub tcp_state: Option<ObservedTcpState>,
}

/// The `/proc/net` tables, in the order they are read.
pub(crate) const TABLES: [(&str, Protocol, bool); 4] = [
    ("tcp", Protocol::Tcp, false),
    ("tcp6", Protocol::Tcp, true),
    ("udp", Protocol::Udp, false),
    ("udp6", Protocol::Udp, true),
];

/// Linux TCP states from include/net/tcp_states.h.
fn tcp_state(state: u8) -> Option<ObservedTcpState> {
    Some(match state {
        1 => ObservedTcpState::Established,
        2 => ObservedTcpState::SynSent,
        3 => ObservedTcpState::SynRecv,
        4 => ObservedTcpState::FinWait1,
        5 => ObservedTcpState::FinWait2,
        6 => ObservedTcpState::TimeWait,
        7 => ObservedTcpState::Close,
        8 => ObservedTcpState::CloseWait,
        9 => ObservedTcpState::LastAck,
        10 => ObservedTcpState::Listen,
        11 => ObservedTcpState::Closing,
        12 => ObservedTcpState::NewSynRecv,
        13 => ObservedTcpState::BoundInactive,
        _ => return None,
    })
}

/// One row of a `/proc/net/{tcp,udp}{,6}` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetEntry {
    /// Local address and port.
    pub local: SocketAddr,
    /// Remote address and port (all zero when there is no peer).
    pub remote: SocketAddr,
    /// The kernel's socket state number (`st` column).
    pub state: u8,
    /// The socket inode (0 for sockets without one, such as `TIME_WAIT`).
    pub inode: u64,
}

impl NetEntry {
    /// The record for the process `owner` holding this socket.
    pub(crate) fn record(&self, owner: ProcessKey, protocol: Protocol) -> SocketRecord {
        let no_peer = self.remote.ip().is_unspecified() && self.remote.port() == 0;
        let (tcp_state, listening) = match protocol {
            Protocol::Tcp => {
                let state = tcp_state(self.state);
                (state, state == Some(ObservedTcpState::Listen))
            }
            _ => (None, no_peer),
        };
        SocketRecord {
            owner,
            inode: self.inode,
            connection: Connection {
                protocol,
                direction: None,
                local: Some(self.local),
                remote: (!no_peer).then_some(self.remote),
            },
            listening,
            tcp_state,
        }
    }
}

/// The socket inode of an fd link target such as `socket:[12345]`, or
/// `None` for anything else (files, pipes, anonymous inodes).
pub fn parse_socket_link(target: &[u8]) -> Option<u64> {
    let digits = target.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    parse_u64(digits).ok()
}

/// Parses one data row of a `/proc/net/{tcp,udp}{,6}` table (`v6` for the
/// IPv6 tables): `sl local_address rem_address st ... uid timeout inode`.
/// Addresses are hex words in the kernel's byte order, ports hex in host
/// order (Documentation/networking/proc_net_tcp.rst).
pub fn parse_net_line(line: &[u8], v6: bool) -> Result<NetEntry, Malformed> {
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty());
    let mut next = || fields.next().ok_or(Malformed::MissingField);
    let slot = next()?;
    if slot
        .strip_suffix(b":")
        .is_none_or(|n| parse_u64(n).is_err())
    {
        return Err(Malformed::InvalidFormat);
    }
    let local = parse_addr(next()?, v6)?;
    let remote = parse_addr(next()?, v6)?;
    let state = u8::try_from(parse_hex_u64(next()?)?).map_err(|_| Malformed::InvalidNumber)?;
    for _ in 0..5 {
        next()?; // tx:rx queue, timer, retransmits, uid, timeout
    }
    let inode = parse_u64(next()?)?;
    Ok(NetEntry {
        local,
        remote,
        state,
        inode,
    })
}

/// `<hex address>:<hex port>`.
fn parse_addr(field: &[u8], v6: bool) -> Result<SocketAddr, Malformed> {
    let (addr, port) = super::parse::split_once(field, b':').ok_or(Malformed::MissingField)?;
    let port = u16::try_from(parse_hex_u64(port)?).map_err(|_| Malformed::InvalidNumber)?;
    let word = |chunk: &[u8; 8]| -> Result<[u8; 4], Malformed> {
        let value = u32::try_from(parse_hex_u64(chunk)?).map_err(|_| Malformed::InvalidNumber)?;
        Ok(value.to_ne_bytes())
    };
    let (words, rest) = addr.as_chunks::<8>();
    if !rest.is_empty() || words.len() != if v6 { 4 } else { 1 } {
        return Err(Malformed::InvalidFormat);
    }
    let ip = if v6 {
        let mut bytes = [0u8; 16];
        for (out, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *out = word(chunk)?;
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        let [chunk] = words else {
            return Err(Malformed::InvalidFormat);
        };
        IpAddr::V4(Ipv4Addr::from(word(chunk)?))
    };
    Ok(SocketAddr::new(ip, port))
}

/// Parses one data row of `/proc/net/unix` and returns the socket inode:
/// `Num: RefCount Protocol Flags Type St Inode [Path]`
/// ([proc_net(5)](https://man7.org/linux/man-pages/man5/proc_net.5.html)).
/// `Num` is hex digits and `:` (a slot number, or a kernel address shown
/// as zeros), the next five columns are hex, `Inode` is decimal. The path
/// of a bound socket follows and is not read: the kernel writes its bytes
/// raw (`unix_seq_show` in net/unix/af_unix.c), abstract names start with
/// `@`, and a path may contain spaces, so it is never split into columns.
///
/// A path may also contain a newline, so a process can write text that
/// looks like a row of its own. The walk therefore never lets this table
/// override the TCP and UDP tables, whose rows hold no text a process
/// chooses ([`socket_kind`](super::socket_kind)).
pub fn parse_unix_line(line: &[u8]) -> Result<u64, Malformed> {
    let mut fields = line.split(|&b| b == b' ').filter(|f| !f.is_empty());
    let mut next = || fields.next().ok_or(Malformed::MissingField);
    let num = next()?.strip_suffix(b":").ok_or(Malformed::InvalidFormat)?;
    parse_hex_u64(num)?;
    for _ in 0..5 {
        parse_hex_u64(next()?)?; // RefCount, Protocol, Flags, Type, St
    }
    parse_u64(next()?)
}

/// What reading one table found besides its rows.
#[derive(Debug, Default)]
struct Scan {
    skipped_lines: u64,
    truncated: bool,
}

/// Reads a table stream: the header line, then at most [`NET_MAX_LINES`]
/// rows of at most `max_line` bytes, each handed to `row`. Over-long rows
/// and rows `row` rejects are skipped and counted.
fn scan_table(
    input: impl BufRead,
    max_line: usize,
    mut row: impl FnMut(&[u8]) -> Result<(), Malformed>,
) -> Scan {
    let mut lines = Lines::new(input, max_line);
    let mut scan = Scan::default();
    if lines.next_line().is_err() {
        scan.truncated = true;
        return scan;
    }
    for _ in 0..NET_MAX_LINES {
        match lines.next_line() {
            Ok(Some(Line::Text(line))) => {
                if row(line).is_err() {
                    scan.skipped_lines += 1;
                }
            }
            Ok(Some(Line::TooLong)) => scan.skipped_lines += 1,
            Ok(None) => return scan,
            Err(_) => {
                scan.truncated = true;
                return scan;
            }
        }
    }
    scan.truncated = lines.next_line().is_ok_and(|line| line.is_some());
    scan
}

/// The rows of one table whose inode is in `wanted`.
#[derive(Debug, Default)]
pub(crate) struct NetTable {
    /// Rows by inode.
    pub(crate) entries: HashMap<u64, NetEntry>,
    /// Rows skipped as malformed or over-long.
    pub(crate) skipped_lines: u64,
    /// Whether reading stopped early (line cap or read error).
    pub(crate) truncated: bool,
}

/// Reads a table stream, keeping only rows whose inode is in `wanted`, so
/// memory stays bounded by the sockets the walk found, not by the table.
/// The first line is the header.
pub(crate) fn parse_net_table(input: impl BufRead, v6: bool, wanted: &HashSet<u64>) -> NetTable {
    let mut entries = HashMap::new();
    let scan = scan_table(input, NET_MAX_LINE, |line| {
        let entry = parse_net_line(line, v6)?;
        if entry.inode != 0 && wanted.contains(&entry.inode) {
            entries.insert(entry.inode, entry);
        }
        Ok(())
    });
    NetTable {
        entries,
        skipped_lines: scan.skipped_lines,
        truncated: scan.truncated,
    }
}

/// The inodes of `/proc/net/unix` that are in `wanted`.
#[derive(Debug, Default)]
pub(crate) struct UnixTable {
    /// Unix socket inodes found.
    pub(crate) inodes: HashSet<u64>,
    /// Rows skipped as malformed or over-long.
    pub(crate) skipped_lines: u64,
    /// Whether reading stopped early (line cap or read error).
    pub(crate) truncated: bool,
}

/// Reads a `/proc/net/unix` stream, keeping only inodes in `wanted`, so
/// memory stays bounded by the descriptors asked about, not by the table.
/// The first line is the header.
pub(crate) fn parse_unix_table(input: impl BufRead, wanted: &HashSet<u64>) -> UnixTable {
    let mut inodes = HashSet::new();
    let scan = scan_table(input, UNIX_MAX_LINE, |line| {
        let inode = parse_unix_line(line)?;
        if wanted.contains(&inode) {
            inodes.insert(inode);
        }
        Ok(())
    });
    UnixTable {
        inodes,
        skipped_lines: scan.skipped_lines,
        truncated: scan.truncated,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A table address field for `addr`, written as the kernel does on this
    /// host's byte order.
    pub(crate) fn addr_field(addr: SocketAddr) -> String {
        let ip = match addr.ip() {
            IpAddr::V4(ip) => format!("{:08X}", u32::from_ne_bytes(ip.octets())),
            IpAddr::V6(ip) => ip
                .octets()
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| format!("{:08X}", u32::from_ne_bytes(*w)))
                .collect(),
        };
        format!("{ip}:{:04X}", addr.port())
    }

    fn row(local: &str, remote: &str, state: u8, inode: u64) -> String {
        let local = addr_field(local.parse().unwrap());
        let remote = addr_field(remote.parse().unwrap());
        format!(
            "   0: {local} {remote} {state:02X} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0"
        )
    }

    #[test]
    fn rows_parse_in_host_byte_order() {
        let entry = parse_net_line(
            row("127.0.0.1:8080", "0.0.0.0:0", 0x0a, 42).as_bytes(),
            false,
        )
        .unwrap();
        assert_eq!(entry.local, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(entry.state, 0x0a);
        assert_eq!(entry.inode, 42);
        let record = entry.record(ProcessKey::new(1, 2), Protocol::Tcp);
        assert!(record.listening);
        assert_eq!(record.connection.remote, None);

        let entry = parse_net_line(
            row("[2001:db8::1]:40000", "[2001:db8::2]:443", 1, 7).as_bytes(),
            true,
        )
        .unwrap();
        assert_eq!(entry.remote, "[2001:db8::2]:443".parse().unwrap());
        let record = entry.record(ProcessKey::new(1, 2), Protocol::Tcp);
        assert!(!record.listening);
        assert_eq!(record.tcp_state, Some(ObservedTcpState::Established));
        assert_eq!(record.connection.remote, Some(entry.remote));

        let udp = parse_net_line(row("192.0.2.1:53", "0.0.0.0:0", 7, 9).as_bytes(), false)
            .unwrap()
            .record(ProcessKey::new(1, 2), Protocol::Udp);
        assert!(udp.listening);
    }

    #[test]
    fn only_tcp_records_report_known_linux_states() {
        let owner = ProcessKey::new(1, 2);
        for (code, expected) in [
            (0, None),
            (1, Some("established")),
            (2, Some("syn_sent")),
            (3, Some("syn_recv")),
            (4, Some("fin_wait1")),
            (5, Some("fin_wait2")),
            (6, Some("time_wait")),
            (7, Some("close")),
            (8, Some("close_wait")),
            (9, Some("last_ack")),
            (10, Some("listen")),
            (11, Some("closing")),
            (12, Some("new_syn_recv")),
            (13, Some("bound_inactive")),
            (14, None),
            (255, None),
        ] {
            let line = row("192.0.2.1:8080", "0.0.0.0:0", code, 42);
            let entry = parse_net_line(line.as_bytes(), false).unwrap();
            let tcp = entry.record(owner, Protocol::Tcp);
            assert_eq!(tcp.tcp_state.map(|s| s.as_str()), expected, "{code}");
            assert_eq!(tcp.listening, code == 10);
            assert_eq!(tcp.connection.direction, None);
            let udp = entry.record(owner, Protocol::Udp);
            assert_eq!(udp.tcp_state, None);
            assert!(udp.listening);
        }
    }

    #[test]
    fn a_peer_needs_only_an_address_or_a_port() {
        let record = |remote: &str, protocol| {
            parse_net_line(row("192.0.2.1:53", remote, 7, 9).as_bytes(), false)
                .unwrap()
                .record(ProcessKey::new(1, 2), protocol)
        };
        for remote in ["198.51.100.7:0", "0.0.0.0:53"] {
            let udp = record(remote, Protocol::Udp);
            assert_eq!(udp.connection.remote, Some(remote.parse().unwrap()));
            assert!(!udp.listening, "{remote}");
        }
        // A TCP socket in another state than LISTEN never listens, peer or
        // not (7 is TCP_CLOSE: bound, not connected).
        let tcp = record("0.0.0.0:0", Protocol::Tcp);
        assert_eq!(tcp.connection.remote, None);
        assert!(!tcp.listening);
    }

    #[test]
    fn little_endian_kernel_text_decodes() {
        if cfg!(target_endian = "little") {
            let line = b"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 100 0 0 10 0";
            let entry = parse_net_line(line, false).unwrap();
            assert_eq!(entry.local, "127.0.0.1:8080".parse().unwrap());
        }
    }

    #[test]
    fn malformed_rows_are_errors() {
        let good = row("127.0.0.1:1", "0.0.0.0:0", 1, 5);
        assert!(parse_net_line(good.as_bytes(), false).is_ok());
        for bad in [
            String::new(),
            good.replace("   0:", "   x:"),
            good.replace("   0:", "   0"),
            good.replacen(":0001", ":10000", 1),
            good.replacen(" 01 ", " 100 ", 1),
            good.replacen(" 5 1 ", " -5 1 ", 1),
            good.get(..60).unwrap().to_owned(),
            format!("   0: 7F:0001 {}", good.get(20..).unwrap()),
        ] {
            assert!(parse_net_line(bad.as_bytes(), false).is_err(), "{bad:?}");
        }
        // An IPv4 row in an IPv6 table.
        assert!(parse_net_line(good.as_bytes(), true).is_err());
    }

    #[test]
    fn socket_links_give_inodes() {
        assert_eq!(parse_socket_link(b"socket:[12345]"), Some(12345));
        for other in [
            &b"pipe:[12345]"[..],
            b"socket:[]",
            b"socket:[1",
            b"socket:[-1]",
            b"/tmp/socket:[1]",
            b"anon_inode:[eventpoll]",
            b"socket:[18446744073709551616]",
        ] {
            assert_eq!(parse_socket_link(other), None);
        }
    }

    /// A `/proc/net/unix` row as the kernel writes it, with `path` (empty
    /// for an unbound socket).
    fn unix_row(num: &str, inode: u64, path: &str) -> String {
        let path = if path.is_empty() {
            String::new()
        } else {
            format!(" {path}")
        };
        format!("{num}: 00000002 00000000 00010000 0001 01 {inode:>5}{path}")
    }

    #[test]
    fn unix_rows_give_their_inode() {
        for (num, inode, path) in [
            ("0000000000000000", 42, ""),
            ("00000000", 7, "/run/example/control.sock"),
            (
                "ffff8880a1b2c3d4",
                18_446_744_073_709_551_615,
                "@/tmp/.X11-unix/X0",
            ),
            ("0000000000000000", 99, "@abstract@with@nuls"),
            ("0000000000000000", 100, "/tmp/a path with  spaces 1 2 3"),
            ("0000000000000000", 101, "/tmp/x 0000: 1 2 3 4 5 777"),
        ] {
            let row = unix_row(num, inode, path);
            assert_eq!(parse_unix_line(row.as_bytes()), Ok(inode), "{row}");
        }
        // The kernel pads the inode to five columns.
        assert_eq!(
            parse_unix_line(b"0000000000000000: 00000002 00000000 00000000 0002 01    12"),
            Ok(12)
        );
    }

    #[test]
    fn malformed_unix_rows_are_errors() {
        let good = unix_row("0000000000000000", 42, "/run/x");
        assert!(parse_unix_line(good.as_bytes()).is_ok());
        for bad in [
            String::new(),
            "Num       RefCount Protocol Flags    Type St Inode Path".to_owned(),
            good.replacen(": ", " ", 1),
            good.replacen("0000000000000000:", "zz:", 1),
            good.replacen("0000000000000000:", ":", 1),
            good.replacen("0000000000000000:", "00000000000000000:", 1),
            good.replacen("00000002", "0000000g", 1),
            good.replacen(" 42 ", " 4x2 ", 1),
            good.replacen(" 42 ", " -42 ", 1),
            good.replacen(" 42 ", " 0x2a ", 1),
            good.replacen(" 42 ", " 18446744073709551616 ", 1),
            "0000000000000000: 00000002 00000000 00010000 0001 01".to_owned(),
            "0000000000000000: 00000002".to_owned(),
            "0000000000000000:".to_owned(),
        ] {
            assert!(parse_unix_line(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unix_tables_keep_only_wanted_inodes() {
        let mut text = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
        for inode in 1..=50 {
            text.push_str(&unix_row("0000000000000000", inode, "/run/s"));
            text.push('\n');
        }
        // An abstract name, a path with spaces and an unbound socket.
        text.push_str(&unix_row("0000000000000000", 60, "@name"));
        text.push('\n');
        text.push_str(&unix_row("0000000000000000", 61, "/tmp/a b"));
        text.push('\n');
        text.push_str(&unix_row("0000000000000000", 62, ""));
        text.push('\n');
        text.push_str("garbage\n");
        text.push_str(&unix_row(
            "0000000000000000",
            63,
            &"p".repeat(UNIX_MAX_LINE),
        ));
        text.push('\n');
        let wanted = HashSet::from([3, 49, 60, 61, 62, 63, 999]);
        let table = parse_unix_table(text.as_bytes(), &wanted);
        let mut found: Vec<_> = table.inodes.iter().copied().collect();
        found.sort_unstable();
        assert_eq!(found, [3, 49, 60, 61, 62]);
        assert_eq!((table.skipped_lines, table.truncated), (2, false));
        // A path with a newline writes a second line, which reads as a row.
        let forged = format!(
            "Num\n{}\n",
            unix_row(
                "0000000000000000",
                5,
                "/tmp/x\n0000000000000000: 0 0 0 0 0 777"
            )
        );
        let table = parse_unix_table(forged.as_bytes(), &HashSet::from([5, 777]));
        assert_eq!(table.inodes, HashSet::from([5, 777]));
        // Nothing after the header, or not even a header.
        assert!(parse_unix_table(&b"Num\n"[..], &wanted).inodes.is_empty());
        let empty = parse_unix_table(&b""[..], &wanted);
        assert!(empty.inodes.is_empty() && !empty.truncated);
    }

    #[test]
    fn tables_keep_only_wanted_rows() {
        let mut text = String::from("  sl  local_address rem_address   st ...\n");
        for inode in 1..=50 {
            text.push_str(&row("127.0.0.1:1", "0.0.0.0:0", 0x0a, inode));
            text.push('\n');
        }
        text.push_str("garbage\n");
        text.push_str(&"x".repeat(100_000));
        text.push('\n');
        let wanted = HashSet::from([3, 49, 999]);
        let table = parse_net_table(text.as_bytes(), false, &wanted);
        let mut found: Vec<_> = table.entries.keys().copied().collect();
        found.sort_unstable();
        assert_eq!(found, [3, 49]);
        assert_eq!((table.skipped_lines, table.truncated), (2, false));
    }
}
