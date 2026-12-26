//! Walks the real `/proc` of the build host, unprivileged. Needs only `/proc`
//! mounted; makes no assumption about the distribution.
#![cfg(test)]

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use syte_common::{ObservedTcpState, Protocol, StdioKind};
use syte_sensor_linux::procfs::{self, MappingKind, NS_PER_TICK, USER_HZ};

/// `AT_CLKTCK` from include/uapi/linux/auxvec.h.
const AT_CLKTCK: usize = 17;

#[test]
fn user_hz_matches_the_kernel() {
    let auxv = fs::read("/proc/self/auxv").unwrap();
    let words: Vec<usize> = auxv
        .as_chunks::<{ size_of::<usize>() }>()
        .0
        .iter()
        .map(|w| usize::from_ne_bytes(*w))
        .collect();
    let clk_tck = words
        .as_chunks::<2>()
        .0
        .iter()
        .find(|[key, _]| *key == AT_CLKTCK)
        .map(|[_, value]| *value)
        .unwrap();
    assert_eq!(u64::try_from(clk_tck).unwrap(), USER_HZ);
}

#[test]
fn walk_finds_this_process() {
    let started = Instant::now();
    let snapshot = procfs::walk(Path::new("/proc")).unwrap();
    let took = started.elapsed();
    let c = snapshot.counters;
    println!(
        "live walk: {} processes, {} sockets in {took:?}\n{c:#?}",
        snapshot.processes.len(),
        snapshot.sockets.len()
    );
    assert!(c.read > 0 && c.seen >= c.read, "{c:?}");
    assert_eq!(usize::try_from(c.read).unwrap(), snapshot.processes.len());

    let pid = std::process::id();
    let me = snapshot
        .processes
        .iter()
        .find(|r| r.key.pid() == pid)
        .unwrap();

    // Start time: a whole number of ticks, before now (`/proc/uptime` is
    // `CLOCK_BOOTTIME` as `<seconds>.<hundredths>`), and this test process
    // is younger than ten minutes.
    let uptime = fs::read_to_string("/proc/uptime").unwrap();
    let (secs, hundredths) = uptime
        .split_whitespace()
        .next()
        .unwrap()
        .split_once('.')
        .unwrap();
    let now = secs.parse::<u64>().unwrap() * 1_000_000_000
        + hundredths.parse::<u64>().unwrap() * NS_PER_TICK;
    let start = me.key.start_ns();
    assert_eq!(start % NS_PER_TICK, 0);
    assert!(start <= now + NS_PER_TICK, "start {start} now {now}");
    assert!(now - start < 600 * 1_000_000_000, "start {start} now {now}");

    let exe = std::env::current_exe().unwrap();
    let exe_meta = fs::metadata(&exe).unwrap();
    let snap = &me.snapshot;
    assert_eq!(
        snap.exe.as_ref().unwrap().as_bytes(),
        exe.as_os_str().as_bytes()
    );
    let exe_id = snap.exe_id.unwrap();
    assert_eq!(exe_id.volume(), exe_meta.dev());
    assert_eq!(exe_id.object(), u128::from(exe_meta.ino()));
    assert_eq!(me.exec.fileless, None);
    assert!(!me.kernel_thread && !me.zombie);

    let args: Vec<Vec<u8>> = std::env::args_os().map(|a| a.as_bytes().to_vec()).collect();
    let argv: Vec<Vec<u8>> = me
        .exec
        .argv
        .args()
        .iter()
        .map(|a| a.as_bytes().to_vec())
        .collect();
    assert_eq!(argv, args);
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        me.exec.cwd.as_ref().unwrap().as_bytes(),
        cwd.as_os_str().as_bytes()
    );
    let owner = fs::metadata("/proc/self").unwrap().uid();
    assert_eq!(snap.creds.unwrap().euid.uid(), Some(owner));
    assert!(me.exec.caps.is_some());
    // Its own descriptors are always readable.
    assert!(me.exec.stdio.is_some(), "{c:?}");

    let ppid = std::os::unix::process::parent_id();
    let parent = snap.parent.unwrap();
    assert_eq!(parent.pid(), ppid);
    let parent_record = snapshot
        .processes
        .iter()
        .find(|r| r.key.pid() == ppid)
        .unwrap();
    assert_eq!(parent_record.key, parent);
    assert!(parent.start_ns() <= start);

    // The test binary is mapped executable, with its own inode.
    assert!(
        me.mappings.iter().any(|m| m.kind == MappingKind::File
            && m.path.as_bytes() == exe.as_os_str().as_bytes()
            && m.id
                .is_some_and(|id| id.object() == u128::from(exe_meta.ino()))),
        "{:?}",
        me.mappings
    );

    // Kernel threads are included and look like kernel threads.
    for record in snapshot.processes.iter().filter(|r| r.kernel_thread) {
        assert_eq!(record.snapshot.exe, None, "{record:?}");
        assert!(record.exec.argv.args().is_empty(), "{record:?}");
    }
}

/// A child process that is killed and reaped on drop, also when a test
/// assertion fails.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The standard streams of a `sleep` child with stdin from a pipe, stdout
/// to `stdout` and stderr to /dev/null, from a live walk.
fn child_stdio(stdout: OwnedFd) -> syte_common::Stdio {
    let child = Reaped(
        Command::new("sleep")
            .arg("600")
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    let snapshot = procfs::walk(Path::new("/proc")).unwrap();
    let record = snapshot
        .processes
        .iter()
        .find(|r| r.key.pid() == pid)
        .unwrap_or_else(|| panic!("child {pid} not found: {:?}", snapshot.counters));
    record
        .exec
        .stdio
        .unwrap_or_else(|| panic!("no stdio: {:?}", snapshot.counters))
}

#[test]
fn walk_classifies_the_standard_streams_of_a_child() {
    // Stdout to one end of a unix socket pair: local IPC.
    let (ours, theirs) = UnixStream::pair().unwrap();
    let stdio = child_stdio(OwnedFd::from(theirs));
    assert_eq!(stdio.stdin, StdioKind::Pipe);
    assert_eq!(stdio.stdout, StdioKind::UnixSocket);
    assert_eq!(stdio.stderr, StdioKind::Other);
    drop(ours);
}

#[test]
fn walk_sees_a_network_socket_as_the_stdout_of_a_child() {
    // Stdout to a connected TCP socket: the shape of a reverse shell.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let stdio = child_stdio(OwnedFd::from(client));
    assert_eq!(stdio.stdin, StdioKind::Pipe);
    assert_eq!(stdio.stdout, StdioKind::NetSocket);
    assert_eq!(stdio.stderr, StdioKind::Other);
    drop(server);
}

#[test]
fn walk_finds_a_listening_socket_of_this_process() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = listener.local_addr().unwrap();
    let snapshot = procfs::walk(Path::new("/proc")).unwrap();
    let pid = std::process::id();
    let socket = snapshot
        .sockets
        .iter()
        .find(|s| s.owner.pid() == pid && s.connection.local == Some(local))
        .unwrap_or_else(|| panic!("{local} not found: {:?}", snapshot.counters));
    assert_eq!(socket.connection.protocol, Protocol::Tcp);
    assert_eq!(socket.connection.remote, None);
    assert!(socket.listening);
    assert_eq!(socket.tcp_state, Some(ObservedTcpState::Listen));
    let me = snapshot
        .processes
        .iter()
        .find(|r| r.key.pid() == pid)
        .unwrap();
    assert_eq!(socket.owner, me.key);
    drop(listener);
}
