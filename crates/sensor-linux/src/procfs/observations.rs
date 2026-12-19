//! Read-only samples of known process lifetimes, independent of the startup walks.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{CWD, readlinkat_raw};
use syte_common::limits::PATH_MAX_BYTES;
use syte_common::{FileId, PathText, ProcessKey, Protocol};

use super::limits::{
    NET_MAX_LINE, OBSERVE_CGROUP_BYTES, OBSERVE_MAX_FD_LINKS, OBSERVE_MAX_KEYS,
    OBSERVE_MAX_SOCKETS, OBSERVE_TABLE_BYTES, STAT_MAX_BYTES,
};
use super::net::{NetEntry, SocketRecord, TABLES, parse_net_line, parse_socket_link};
use super::parse::{parse_cgroup, parse_stat, parse_u32, parse_u64};
use super::read_bounded;
use super::walk::{Failure, failure, file_id};

/// A sample, not a complete inventory or a history of activity.
#[derive(Debug, Default)]
pub struct Observations {
    pub processes: Vec<ProcessObservation>,
    pub sockets: Vec<SocketRecord>,
    /// Process and optional field gaps. A dropped process loses its sockets too.
    pub gaps: ObservationGaps,
    /// Additional gaps specific to descriptor and network table reads.
    pub socket_gaps: ObservationGaps,
}

/// Counts of gaps by cause, not counts of distinct processes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ObservationGaps {
    pub missing: u32,
    pub denied: u32,
    pub failed: u32,
    pub malformed: u32,
    /// Identity changed, the process was exiting or a socket match was ambiguous.
    pub stale: u32,
    /// Number of limits reached, not an estimate of the unseen tail.
    pub limited: u32,
    pub other_namespace: u32,
    /// Sockets in no TCP or UDP table: raw, packet and other network
    /// sockets the sample does not list, and closed or unlisted ones. Unix
    /// and netlink sockets are local IPC and not counted.
    pub unmatched: u32,
}

impl ObservationGaps {
    pub fn is_partial(&self) -> bool {
        *self != Self::default()
    }

    fn read<T>(&mut self, result: io::Result<T>) -> Option<T> {
        result
            .map_err(|error| match failure(&error) {
                Failure::Gone => self.missing += 1,
                Failure::Denied => self.denied += 1,
                Failure::Other => self.failed += 1,
            })
            .ok()
    }

    fn bounded(&mut self, path: &Path, max: usize) -> Option<Vec<u8>> {
        let (bytes, cut) = self.read(read_bounded(path, max))?;
        if cut {
            self.limited += 1;
            return None;
        }
        Some(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessObservation {
    pub key: ProcessKey,
    /// Kernel state letter from stat field 3.
    pub state: u8,
    /// Cumulative user plus system time in [`super::USER_HZ`] ticks, excluding children.
    pub cpu_ticks: u64,
    pub rss_bytes: u64,
    /// Innermost cgroup v2 `.service` component; a display label, not authority.
    pub service: Option<String>,
    /// `None` for a kernel thread, which has none, or when not read (a gap).
    pub executable: Option<ExecutableMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableMetadata {
    pub id: FileId,
    pub path: PathText,
    pub size_bytes: u64,
    pub mode: u32,
    pub mtime_secs: i64,
}

/// Sample at most [`OBSERVE_MAX_KEYS`] keys from the agent's process tree.
/// Use the agent's own `/proc`, after pid and time namespace checks. Call on
/// a single-flight worker at most once per five seconds, never on the event path.
///
/// `Some` can have process or socket gaps. `None` discards the entire sample
/// on cancellation. Check shutdown and a monotonic deadline in `cancelled`,
/// and recheck before publishing. A check between reads cannot interrupt a
/// blocked syscall. Scheduling and caching belong to the caller.
pub fn observe(
    proc_root: &Path,
    keys: &[ProcessKey],
    cancelled: impl FnMut() -> bool,
) -> Option<Observations> {
    observe_with(
        proc_root,
        keys,
        rustix::param::page_size() as u64,
        cancelled,
        || {},
    )
}

fn observe_with(
    root: &Path,
    keys: &[ProcessKey],
    page_size: u64,
    mut cancelled: impl FnMut() -> bool,
    between: impl FnOnce(),
) -> Option<Observations> {
    let mut check = || (!cancelled()).then_some(());
    check()?;
    let mut out = Observations::default();
    if keys.is_empty() {
        return Some(out);
    }
    let gaps = &mut out.gaps;
    let net = &mut out.socket_gaps;
    let namespace = namespace_id(&root.join("self"), net);
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    let mut rows = HashMap::new();
    let mut links = OBSERVE_MAX_FD_LINKS;
    let mut remaining = OBSERVE_MAX_SOCKETS;
    gaps.limited += u32::from(keys.len() > OBSERVE_MAX_KEYS);
    for &key in keys.iter().take(OBSERVE_MAX_KEYS) {
        if !seen.insert(key) {
            continue;
        }
        let dir = root.join(key.pid().to_string());
        check()?;
        let Some((_, _, _, kernel_thread)) = activity(&dir, key, page_size, gaps) else {
            continue;
        };
        check()?;
        let holders = if local_namespace(&dir, namespace, net) {
            descriptors(&dir, &mut links, &mut remaining, net, &mut check)?
        } else {
            Vec::new()
        };
        for &(_, inode) in &holders {
            rows.insert(inode, Row::Missing);
        }
        pending.push((key, holders, kernel_thread));
    }
    if !rows.is_empty() {
        tables(root, &mut rows, net, &mut check)?;
    }
    between();
    for (key, holders, kernel_thread) in pending {
        let dir = root.join(key.pid().to_string());
        check()?;
        let service = service(&dir, gaps);
        // A kernel thread has no executable: nothing to read, no gap.
        let executable = if kernel_thread {
            None
        } else {
            executable(&dir, gaps, &mut check)?
        };
        let before = out.sockets.len();
        for (fd, inode) in holders {
            match rows.get(&inode) {
                Some(Row::Found(protocol, entry)) => {
                    let path = dir.join("fd").join(fd.to_string());
                    check()?;
                    if socket_inode(&path, net) == Some(inode) {
                        out.sockets.push(entry.record(key, protocol.clone()));
                    } else {
                        net.stale += 1;
                    }
                }
                Some(Row::Ambiguous) => net.stale += 1,
                _ => {
                    let path = dir.join("fd").join(fd.to_string());
                    check()?;
                    if local_ipc(&path, inode, net) == Some(false) {
                        net.unmatched += 1;
                    }
                }
            }
        }
        if out.sockets.len() != before {
            check()?;
            if !local_namespace(&dir, namespace, net) {
                out.sockets.truncate(before);
            }
        }
        check()?;
        let Some((state, cpu_ticks, rss_bytes, _)) = activity(&dir, key, page_size, gaps) else {
            out.sockets.truncate(before);
            continue;
        };
        out.processes.push(ProcessObservation {
            key,
            state,
            cpu_ticks,
            rss_bytes,
            service,
            executable,
        });
    }
    check()?;
    Some(out)
}

/// State, CPU ticks, RSS and whether it is a kernel thread (`PF_KTHREAD`).
fn activity(
    dir: &Path,
    key: ProcessKey,
    page_size: u64,
    gaps: &mut ObservationGaps,
) -> Option<(u8, u64, u64, bool)> {
    let bytes = gaps.bounded(&dir.join("stat"), STAT_MAX_BYTES)?;
    let Ok(stat) = parse_stat(&bytes) else {
        gaps.malformed += 1;
        return None;
    };
    if stat.pid != key.pid()
        || stat.start_ns() != Some(key.start_ns())
        || stat.exiting
        || matches!(stat.state, b'Z' | b'X' | b'x')
    {
        gaps.stale += 1;
        return None;
    }
    let Some((ticks, rss)) = usage(&bytes, page_size) else {
        gaps.malformed += 1;
        return None;
    };
    Some((stat.state, ticks, rss, stat.kernel_thread))
}

fn usage(stat: &[u8], page_size: u64) -> Option<(u64, u64)> {
    // As in parse_stat, the last ')' ends comm. The first token is field 3.
    let mut fields = stat
        .rsplit(|&b| b == b')')
        .next()?
        .split(u8::is_ascii_whitespace)
        .filter(|s| !s.is_empty());
    let user = parse_u64(fields.nth(11)?).ok()?;
    let system = parse_u64(fields.next()?).ok()?;
    let pages = parse_u64(fields.nth(8)?).ok()?; // field 24
    Some((user.checked_add(system)?, pages.checked_mul(page_size)?))
}

fn service(dir: &Path, gaps: &mut ObservationGaps) -> Option<String> {
    let bytes = gaps.bounded(&dir.join("cgroup"), OBSERVE_CGROUP_BYTES)?;
    let path = parse_cgroup(&bytes)
        .map_err(|_| gaps.malformed += 1)
        .ok()??;
    let name = path
        .rsplit(|&b| b == b'/')
        .find(|n| n.ends_with(b".service"))?;
    if name.len() > 255 || name == b".service" || !name.iter().all(u8::is_ascii_graphic) {
        gaps.malformed += 1;
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_owned)
}

// Only cancellation stops the sample. A field gap returns Some(None).
fn executable(
    dir: &Path,
    gaps: &mut ObservationGaps,
    check: &mut dyn FnMut() -> Option<()>,
) -> Option<Option<ExecutableMetadata>> {
    let path = dir.join("exe");
    check()?;
    let Some(before) = gaps.read(fs::metadata(&path)) else {
        return Some(None);
    };
    let id = file_id(&before);
    let mut buf = [0; PATH_MAX_BYTES + 1];
    check()?;
    let link = readlinkat_raw(CWD, path.as_path(), &mut buf[..]);
    let Some(len) = gaps.read(link.map_err(Into::into)) else {
        return Some(None);
    };
    if len > PATH_MAX_BYTES {
        gaps.limited += 1;
        return Some(None);
    }
    check()?;
    let Some(meta) = gaps.read(fs::metadata(&path)) else {
        return Some(None);
    };
    if !meta.is_file() || file_id(&meta) != id {
        gaps.stale += 1;
        return Some(None);
    }
    Some(Some(ExecutableMetadata {
        id,
        path: PathText::from_bytes(&buf[..len]),
        size_bytes: meta.len(),
        mode: meta.mode(),
        mtime_secs: meta.mtime(),
    }))
}

fn namespace_id(dir: &Path, gaps: &mut ObservationGaps) -> Option<FileId> {
    Some(file_id(&gaps.read(fs::metadata(dir.join("ns/net")))?))
}

fn local_namespace(dir: &Path, expected: Option<FileId>, gaps: &mut ObservationGaps) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let Some(actual) = namespace_id(dir, gaps) else {
        return false;
    };
    if actual != expected {
        gaps.other_namespace += 1;
        return false;
    }
    true
}

/// The extended attribute in which sockfs names a socket's protocol
/// (`UNIX`, `UNIX-STREAM`, `NETLINK`, `TCP`, `UDPv6`, ...): the kernel's
/// `struct proto` name, which no process chooses.
const SOCKET_PROTOCOL: &str = "system.sockprotoname";

/// Whether the socket behind the fd link `path`, still `inode`, is a unix
/// or netlink socket: local IPC that the sample does not list, so not a
/// gap. `None` when a read failed or the descriptor changed (counted).
fn local_ipc(path: &Path, inode: u64, gaps: &mut ObservationGaps) -> Option<bool> {
    let mut name = [0; 64];
    let len =
        gaps.read(rustix::fs::getxattr(path, SOCKET_PROTOCOL, &mut name[..]).map_err(Into::into))?;
    let mut link = [0; 32];
    let target = gaps.read(readlinkat_raw(CWD, path, &mut link[..]).map_err(Into::into))?;
    if link.get(..target).and_then(parse_socket_link) != Some(inode) {
        gaps.stale += 1;
        return None;
    }
    let name = name.get(..len)?;
    Some(name.starts_with(b"UNIX") || name.starts_with(b"NETLINK"))
}

fn socket_inode(path: &Path, gaps: &mut ObservationGaps) -> Option<u64> {
    // Even a 20-digit inode fits. No need to allocate or keep ordinary file paths.
    let mut buf = [0; 32];
    let len = gaps.read(readlinkat_raw(CWD, path, &mut buf[..]).map_err(Into::into))?;
    let target = buf.get(..len)?;
    if !target.starts_with(b"socket:[") {
        return None;
    }
    let inode = parse_socket_link(target).filter(|&n| n != 0);
    gaps.malformed += u32::from(inode.is_none());
    inode
}

/// The socket holders among a process's descriptors, each inode once.
/// Every entry looked at spends one of the sample's `links`; socket
/// inodes spend `remaining`. Running out of either is one `limited` gap.
fn descriptors(
    dir: &Path,
    links: &mut usize,
    remaining: &mut usize,
    gaps: &mut ObservationGaps,
    check: &mut dyn FnMut() -> Option<()>,
) -> Option<Vec<(u32, u64)>> {
    let mut found = Vec::new();
    let mut inodes = HashSet::new();
    check()?;
    let Some(mut entries) = gaps.read(fs::read_dir(dir.join("fd"))) else {
        return Some(found);
    };
    loop {
        check()?;
        let Some(entry) = entries.next() else {
            break;
        };
        if *links == 0 || *remaining == 0 {
            gaps.limited += 1;
            break;
        }
        *links -= 1;
        let Some(entry) = gaps.read(entry) else {
            continue;
        };
        let Ok(fd) = parse_u32(entry.file_name().as_encoded_bytes()) else {
            gaps.malformed += 1;
            continue;
        };
        check()?;
        if let Some(inode) = socket_inode(&entry.path(), gaps)
            && inodes.insert(inode)
        {
            found.push((fd, inode));
            *remaining -= 1;
        }
    }
    Some(found)
}

enum Row {
    Missing,
    Found(Protocol, NetEntry),
    Ambiguous,
}

fn tables(
    root: &Path,
    rows: &mut HashMap<u64, Row>,
    gaps: &mut ObservationGaps,
    check: &mut dyn FnMut() -> Option<()>,
) -> Option<()> {
    for (name, protocol, v6) in TABLES {
        check()?;
        let path = root.join("net").join(name);
        let Some((bytes, cut)) = gaps.read(read_bounded(&path, OBSERVE_TABLE_BYTES)) else {
            continue;
        };
        gaps.limited += u32::from(cut);
        let mut lines = bytes.split_inclusive(|&b| b == b'\n');
        if !lines.next().is_some_and(|line| {
            line.ends_with(b"\n")
                && line.len() <= NET_MAX_LINE
                && line.trim_ascii_start().starts_with(b"sl ")
        }) {
            gaps.malformed += 1;
            continue;
        }
        for line in lines {
            if !line.ends_with(b"\n") {
                gaps.malformed += u32::from(!cut);
                break;
            }
            if line.len() > NET_MAX_LINE {
                gaps.malformed += 1;
                continue;
            }
            let Ok(entry) = parse_net_line(line, v6) else {
                gaps.malformed += 1;
                continue;
            };
            if let Some(row) = rows.get_mut(&entry.inode) {
                *row = match row {
                    Row::Missing => Row::Found(protocol.clone(), entry),
                    _ => Row::Ambiguous,
                };
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::procfs::NS_PER_TICK;
    use crate::procfs::fixture::{ProcTree, stat_line};
    use crate::procfs::net::tests::addr_field;

    const KEY: ProcessKey = ProcessKey::new(70, 5 * NS_PER_TICK);
    const HEADER: &str = "  sl  local_address rem_address st ...\n";

    fn row(local: &str, remote: &str, inode: u64) -> String {
        let local = addr_field(local.parse().unwrap());
        let remote = addr_field(remote.parse().unwrap());
        format!("0: {local} {remote} 01 0:0 00:0 0 1000 0 {inode}\n")
    }

    fn fixture() -> (ProcTree, PathBuf) {
        let tree = ProcTree::new();
        let dir = tree.process(KEY.pid(), 1, 5);
        let ns = tree.root.join("self/ns/net");
        fs::create_dir(tree.root.join("self/ns")).unwrap();
        fs::write(&ns, []).unwrap();
        fs::create_dir(dir.join("ns")).unwrap();
        fs::hard_link(ns, dir.join("ns/net")).unwrap();
        fs::create_dir(dir.join("fd")).unwrap();
        tree.link(&dir, "fd/3", Path::new("socket:[41]"));
        tree.link(&dir, "exe", &tree.root.join("bin/tool"));
        fs::create_dir(tree.root.join("net")).unwrap();
        for (name, _, _) in TABLES {
            fs::write(tree.root.join("net").join(name), HEADER).unwrap();
        }
        let tcp = row("192.0.2.1:3210", "198.51.100.1:443", 41);
        fs::write(tree.root.join("net/tcp"), format!("{HEADER}{tcp}")).unwrap();
        (tree, dir)
    }

    fn sample(
        root: &Path,
        keys: &[ProcessKey],
        page_size: u64,
        between: impl FnOnce(),
    ) -> Observations {
        observe_with(root, keys, page_size, || false, between).unwrap()
    }

    #[test]
    fn cancellation_discards_even_a_finished_partial_sample() {
        let (tree, dir) = fixture();
        fs::remove_file(dir.join("cgroup")).unwrap();
        let mut checks = 0;
        let partial = observe(&tree.root, &[KEY], || {
            checks += 1;
            false
        })
        .unwrap();
        assert!(checks > 1);
        assert_eq!(partial.gaps.missing, 1);
        assert_eq!((partial.processes.len(), partial.sockets.len()), (1, 1));
        for stop in 1..=checks {
            let mut calls = 0;
            let result = observe(&tree.root, &[KEY], || {
                calls += 1;
                calls == stop
            });
            assert!(result.is_none());
            assert_eq!(calls, stop);
        }
    }

    #[test]
    fn cancellation_after_the_last_read_discards_the_sample() {
        let (tree, dir) = fixture();
        fs::remove_file(dir.join("stat")).unwrap();
        // No process survives the first pass. Only the final check can
        // observe cancellation after the last read, regardless of poll count.
        let cancelled = std::cell::Cell::new(false);
        let result = observe_with(
            &tree.root,
            &[KEY],
            4096,
            || cancelled.get(),
            || cancelled.set(true),
        );
        assert!(result.is_none());
    }

    #[test]
    fn cancellation_stops_between_network_tables() {
        let (tree, _) = fixture();
        fs::remove_file(tree.root.join("net/tcp6")).unwrap();
        let mut rows = HashMap::from([(41, Row::Missing)]);
        let mut gaps = ObservationGaps::default();
        let mut first = Some(());
        assert!(tables(&tree.root, &mut rows, &mut gaps, &mut || first.take()).is_none());
        assert!(matches!(rows.get(&41), Some(Row::Found(Protocol::Tcp, _))));
        assert!(!gaps.is_partial());
    }

    #[test]
    fn samples_ticks_rss_unit_and_executable_for_exact_key() {
        let (tree, dir) = fixture();
        fs::write(dir.join("stat"), stat_line(70, b") S (\n", 1, 5)).unwrap();
        fs::write(dir.join("cgroup"), b"0::/a.service/b.service/child\n").unwrap();
        let out = sample(&tree.root, &[KEY, KEY], 65536, || {});
        assert!(!out.gaps.is_partial());
        assert_eq!(out.processes.len(), 1);
        let p = &out.processes[0];
        assert_eq!((p.key, p.state, p.cpu_ticks), (KEY, b'S', 8));
        assert_eq!(p.rss_bytes, 1937 * 65536);
        assert_eq!(p.service.as_deref(), Some("b.service"));
        let exe = p.executable.as_ref().unwrap();
        let tool = tree.root.join("bin/tool");
        assert_eq!(exe.path.as_bytes(), tool.as_os_str().as_encoded_bytes());
        assert_eq!(exe.id, file_id(&fs::metadata(tool).unwrap()));
        assert_eq!(exe.size_bytes, 17);
    }

    #[test]
    fn a_kernel_thread_has_no_executable_and_no_gap() {
        let (tree, dir) = fixture();
        let stat = String::from_utf8(stat_line(70, b"kworker/0:1", 2, 5)).unwrap();
        // flags 0x208040 has PF_KTHREAD (0x200000).
        fs::write(dir.join("stat"), stat.replace(" 4194560 ", " 2129984 ")).unwrap();
        fs::remove_file(dir.join("exe")).unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert!(!out.gaps.is_partial(), "{:?}", out.gaps);
        assert_eq!(out.processes.len(), 1);
        assert!(out.processes[0].executable.is_none());
    }

    #[test]
    fn unix_sockets_are_local_ipc_and_internet_sockets_are_not() {
        use std::net::{TcpListener, UdpSocket};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::net::{UnixDatagram, UnixStream};

        let link = |fd: &dyn AsRawFd| PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        let inode = |path: &Path| fs::metadata(path).unwrap().ino();
        let (stream, _peer) = UnixStream::pair().unwrap();
        let (dgram, _other) = UnixDatagram::pair().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut gaps = ObservationGaps::default();
        for (fd, want) in [
            (&stream as &dyn AsRawFd, true),
            (&dgram, true),
            (&udp, false),
            (&tcp, false),
        ] {
            let path = link(fd);
            assert_eq!(local_ipc(&path, inode(&path), &mut gaps), Some(want));
        }
        assert!(!gaps.is_partial(), "{gaps:?}");
        let path = link(&stream);
        assert_eq!(
            local_ipc(&path, inode(&path) + 1, &mut gaps),
            None,
            "changed"
        );
        assert_eq!(gaps.stale, 1);
    }

    #[test]
    fn rejects_reused_pid_before_and_after_socket_join() {
        let (tree, dir) = fixture();
        let stale = ProcessKey::new(KEY.pid(), KEY.start_ns() + NS_PER_TICK);
        let out = sample(&tree.root, &[stale, KEY], 4096, || {
            fs::write(dir.join("stat"), stat_line(70, b"next", 1, 6)).unwrap();
        });
        assert_eq!(out.gaps.stale, 2);
        assert!(out.processes.is_empty() && out.sockets.is_empty());
    }

    #[test]
    fn joins_unique_local_tcp_and_udp_holders() {
        let (tree, dir) = fixture();
        tree.link(&dir, "fd/4", Path::new("socket:[41]"));
        tree.link(&dir, "fd/5", Path::new("socket:[42]"));
        let udp = row("[2001:db8::1]:53", "[::]:0", 42);
        fs::write(tree.root.join("net/udp6"), format!("{HEADER}{udp}")).unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert!(!out.socket_gaps.is_partial());
        assert_eq!(out.sockets.len(), 2);
        assert!(out.sockets.iter().all(|s| s.owner == KEY));
        let tcp = out.sockets.iter().find(|s| s.inode == 41).unwrap();
        assert_eq!(tcp.connection.protocol, Protocol::Tcp);
        assert_eq!(tcp.connection.remote.unwrap().port(), 443);
        let udp = out.sockets.iter().find(|s| s.inode == 42).unwrap();
        assert_eq!(udp.connection.protocol, Protocol::Udp);
        assert!(udp.listening && udp.connection.remote.is_none());
    }

    #[test]
    fn drops_changed_fd_foreign_namespace_and_ambiguous_inode() {
        let (tree, dir) = fixture();
        let out = sample(&tree.root, &[KEY], 4096, || {
            fs::remove_file(dir.join("fd/3")).unwrap();
            tree.link(&dir, "fd/3", Path::new("socket:[42]"));
        });
        assert!(out.sockets.is_empty());
        assert_eq!(out.socket_gaps.stale, 1);
        tree.link(&dir, "fd/4", Path::new("socket:[41]"));
        fs::copy(tree.root.join("net/tcp"), tree.root.join("net/udp")).unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert!(out.sockets.is_empty());
        // Ambiguous 41 is stale; 42 is in no table, and its fake link has no
        // protocol name to read, so it is missing rather than unmatched.
        let gaps = out.socket_gaps;
        assert_eq!((gaps.stale, gaps.missing, gaps.unmatched), (1, 1, 0));
        fs::remove_file(dir.join("ns/net")).unwrap();
        fs::write(dir.join("ns/net"), []).unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert!(out.sockets.is_empty());
        assert_eq!(out.socket_gaps.other_namespace, 1);
        assert_eq!(out.processes.len(), 1);
    }

    #[test]
    fn bounds_keys_fds_holders_and_truncated_tables() {
        let (tree, dir) = fixture();
        // 65 descriptors, past the former 64 per process.
        for fd in 4..68 {
            let link = format!("socket:[{}]", fd + 100);
            tree.link(&dir, &format!("fd/{fd}"), Path::new(&link));
        }
        let mut gaps = ObservationGaps::default();
        let (mut links, mut remaining) = (OBSERVE_MAX_FD_LINKS, 1);
        let found = descriptors(
            &dir,
            &mut links,
            &mut remaining,
            &mut gaps,
            &mut || Some(()),
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((remaining, gaps.limited), (0, 1), "socket holders");
        let mut gaps = ObservationGaps::default();
        let (mut links, mut remaining) = (10, OBSERVE_MAX_SOCKETS);
        let found = descriptors(
            &dir,
            &mut links,
            &mut remaining,
            &mut gaps,
            &mut || Some(()),
        )
        .unwrap();
        assert_eq!(found.len(), 10);
        assert_eq!((links, gaps.limited), (0, 1), "the sample's link budget");
        let mut gaps = ObservationGaps::default();
        let (mut links, mut remaining) = (OBSERVE_MAX_FD_LINKS, OBSERVE_MAX_SOCKETS);
        let found = descriptors(
            &dir,
            &mut links,
            &mut remaining,
            &mut gaps,
            &mut || Some(()),
        )
        .unwrap();
        assert_eq!(found.len(), 65, "one process may hold many");
        assert_eq!(links, OBSERVE_MAX_FD_LINKS - 65);
        assert!(!gaps.is_partial(), "{gaps:?}");
        let mut table = HEADER.to_owned();
        table.push_str(&"x".repeat(OBSERVE_TABLE_BYTES));
        table.push('\n');
        table.push_str(&row("192.0.2.1:3210", "198.51.100.1:443", 41));
        fs::write(tree.root.join("net/tcp"), table).unwrap();
        let keys = [KEY; OBSERVE_MAX_KEYS + 1];
        let out = sample(&tree.root, &keys, 4096, || {});
        assert_eq!(out.gaps.limited, 1);
        // Only the cut table: 65 descriptors fit the shared link budget.
        assert_eq!(out.socket_gaps.limited, 1);
        assert!(out.sockets.is_empty());
    }

    #[test]
    fn counts_missing_denied_and_invalid_without_zero_filling() {
        let (tree, dir) = fixture();
        fs::remove_file(dir.join("exe")).unwrap();
        fs::write(dir.join("cgroup"), b"0::/x.service\n0::/y.service\n").unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert_eq!((out.gaps.missing, out.gaps.malformed), (1, 1));
        assert!(out.processes[0].service.is_none());
        assert!(out.processes[0].executable.is_none());
        let mut gaps = ObservationGaps::default();
        assert_eq!(
            gaps.read::<()>(Err(io::ErrorKind::PermissionDenied.into())),
            None
        );
        assert_eq!(gaps.denied, 1);
        let text = String::from_utf8(stat_line(70, b"tool", 1, 5)).unwrap();
        let bad = text.replace(" 1937 ", " 18446744073709551615 ");
        fs::write(dir.join("stat"), bad).unwrap();
        let out = sample(&tree.root, &[KEY], 4096, || {});
        assert!(out.processes.is_empty() && out.sockets.is_empty());
        assert_eq!(out.gaps.malformed, 1);
    }
}
