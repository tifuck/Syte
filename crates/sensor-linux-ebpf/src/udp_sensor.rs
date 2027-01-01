//! Optional UDP hooks. Fexit supplies the actual arguments and return of
//! one call, including calls on shared sockets; no per-thread pairing map.
//! Protocol wrappers avoid counting a mapped send twice when udpv6_sendmsg
//! delegates to udp_sendmsg. A missing wrapper costs only its own coverage.

use core::ffi::c_void;

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid, bpf_probe_read_kernel,
        generated::{
            bpf_get_current_cgroup_id, bpf_get_current_task, bpf_get_func_arg_cnt,
            bpf_get_socket_cookie, bpf_ktime_get_boot_ns,
        },
    },
    macros::{fentry, fexit, map},
    maps::{Array, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext},
};
use syte_sensor_linux_ebpf::{
    connect::{AF_INET, AF_INET6},
    udp::{
        ACTIVE, BIND, OPEN, PEER_CONNECTED, PEER_MESSAGE, RECEIVE, RELEASE, SEND, UDP_ABI,
        UdpRecord, counts, measure, message_peer, transfer_bytes,
    },
};

#[map]
static UDP_POLICY: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static UDP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[map]
static UDP_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(counts::LEN, 0);

#[repr(C)]
#[derive(Default)]
struct Peer {
    daddr: u32,
    ifindex: i32,
    port: u16,
    state: u8,
    reserved: u8,
}

#[repr(C)]
#[derive(Default)]
struct Socket {
    protocol: u16,
    kind: u16,
    family: u16,
    port: u16,
}

#[repr(C)]
#[derive(Default)]
struct Message {
    name: u64,
    len: i32,
    flags: u32,
}

unsafe extern "C" {
    fn am_udp_sk(socket: *const c_void) -> *mut c_void;
    fn am_udp_file(socket: *const c_void) -> *const c_void;
    fn am_udp_socket(sk: *const c_void, out: *mut Socket);
    fn am_udp_netns(sk: *const c_void) -> u32;
    fn am_udp_local4(sk: *const c_void) -> u32;
    fn am_udp_local6(sk: *const c_void) -> *const [u8; 16];
    fn am_udp_peer(sk: *const c_void, out: *mut Peer);
    fn am_udp_peer6(sk: *const c_void) -> *const [u8; 16];
    fn am_udp_message(msg: *const c_void, out: *mut Message);
    fn am_task_flags(task: *const c_void, out: *mut u32) -> i32;
    fn am_exec_start(task: *const c_void, out: *mut u64) -> i32;
}

// Linux sockaddr_in and sockaddr_in6 use the same four-byte prefix. Read
// only the declared address fields; never follow msg_iter or control data.
#[inline(always)]
fn peer(msg: &Message, r: &mut UdpRecord) -> Result<(), u32> {
    if msg.len == 0 {
        return Ok(());
    }
    if msg.len < 4 {
        return Err(counts::UNREADABLE);
    }
    let addr = msg.name as *const u8;
    // SAFETY: a kernel sockaddr supplied with this message; probe reads
    // check the address, and each fixed-size field fits in msg_namelen.
    unsafe {
        let head = bpf_probe_read_kernel(addr.cast::<[u8; 4]>()).map_err(|_| counts::UNREADABLE)?;
        let (family, port) =
            message_peer(head, msg.len, r.family, r.operation).ok_or(counts::UNREADABLE)?;
        if port == 0 {
            // A UDP sender need not supply a reply port. No usable peer.
            return Ok(());
        }
        r.remote_family = family;
        r.remote_port = port;
        match r.remote_family {
            AF_INET => {
                let ip = bpf_probe_read_kernel(addr.wrapping_add(4).cast::<[u8; 4]>())
                    .map_err(|_| counts::UNREADABLE)?;
                if ip == [0; 4] {
                    r.remote_family = 0;
                    r.remote_port = 0;
                    return Ok(());
                }
                r.remote[..4].copy_from_slice(&ip);
            }
            AF_INET6 => {
                r.remote = bpf_probe_read_kernel(addr.wrapping_add(8).cast::<[u8; 16]>())
                    .map_err(|_| counts::UNREADABLE)?;
                if msg.len >= 28 {
                    r.remote_scope = bpf_probe_read_kernel(addr.wrapping_add(24).cast::<u32>())
                        .map_err(|_| counts::UNREADABLE)?;
                }
            }
            _ => return Err(counts::UNREADABLE),
        }
    }
    r.peer = PEER_MESSAGE;
    Ok(())
}

// The destination a nameless operation used, or was filtered by. UDP marks
// a connected socket TCP_ESTABLISHED; anything else has no peer to report.
#[inline(always)]
fn connected(sk: *const c_void, r: &mut UdpRecord) -> Result<(), u32> {
    const TCP_ESTABLISHED: u8 = 1;
    let mut p = Peer::default();
    // SAFETY: the caller's typed live socket and writable scalar storage.
    unsafe { am_udp_peer(sk, &mut p) };
    if p.state != TCP_ESTABLISHED || p.port == 0 {
        return Ok(());
    }
    let mut remote = [0; 16];
    if r.family == AF_INET {
        remote[..4].copy_from_slice(&p.daddr.to_ne_bytes());
    } else {
        // SAFETY: a field address in the same live socket, probe-read.
        remote =
            unsafe { bpf_probe_read_kernel(am_udp_peer6(sk)) }.map_err(|_| counts::UNREADABLE)?;
    }
    if u128::from_ne_bytes(remote) == 0 {
        return Ok(());
    }
    // Only a link-local destination is scoped, by the bound interface.
    if r.family == AF_INET6 && remote[0] == 0xfe && remote[1] & 0xc0 == 0x80 {
        r.remote_scope = p.ifindex as u32;
    }
    r.remote = remote;
    r.remote_family = r.family;
    r.remote_port = u16::from_be(p.port);
    r.peer = PEER_CONNECTED;
    Ok(())
}

#[inline(always)]
fn caller(r: &mut UdpRecord) -> Result<(), u32> {
    let mut flags = 0;
    // SAFETY: the helper supplies the current task. Both shims probe-read
    // it into writable scalar storage and their errors discard the record.
    unsafe {
        let task = bpf_get_current_task() as *const c_void;
        if am_task_flags(task, &mut flags) != 0 {
            return Err(counts::UNREADABLE);
        }
        if syte_sensor_linux_ebpf::network_worker(flags) {
            return Err(counts::WORKER);
        }
        if am_exec_start(task, &mut r.start_boottime_ns) != 0 {
            return Err(counts::UNREADABLE);
        }
        r.cgroup = bpf_get_current_cgroup_id();
    }
    r.tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    Ok(())
}

#[derive(Clone, Copy)]
struct Transfer {
    msg: *const c_void,
    size: u64,
    flags: u32,
    result: i32,
}

#[inline(always)]
fn observe(
    socket: *const c_void,
    family: u16,
    operation: u16,
    transfer: Option<Transfer>,
) -> Result<(), u32> {
    const SOCK_DGRAM: u16 = 2;
    const IPPROTO_UDP: u16 = 17;
    const SOCKADDR_IN: i32 = 16;
    let policy = UDP_POLICY.get(0).copied().unwrap_or_default();
    if policy & ACTIVE == 0 {
        return Ok(());
    }
    if socket.is_null() {
        return Err(counts::UNREADABLE);
    }
    let mut meta = Socket::default();
    let sk;
    let mut r = UdpRecord {
        abi: UDP_ABI,
        operation,
        family,
        ..UdpRecord::default()
    };
    // SAFETY: socket is the hook's typed argument, still live on return
    // (on entry for release). The shims read only CO-RE socket fields.
    unsafe {
        sk = am_udp_sk(socket);
        if sk.is_null() || (operation != OPEN && am_udp_file(socket).is_null()) {
            return Ok(());
        }
        am_udp_socket(sk, &mut meta);
        if meta.protocol != IPPROTO_UDP || meta.kind != SOCK_DGRAM || meta.family != family {
            return Ok(());
        }
        r.at_ns = bpf_ktime_get_boot_ns();
        r.netns = am_udp_netns(sk);
        r.cookie = bpf_get_socket_cookie(sk);
        if r.netns == 0 || r.cookie == 0 {
            return Err(counts::UNREADABLE);
        }
        r.local_port = meta.port;
        if family == AF_INET {
            r.local[..4].copy_from_slice(&am_udp_local4(sk).to_ne_bytes());
        } else {
            r.local = bpf_probe_read_kernel(am_udp_local6(sk)).map_err(|_| counts::UNREADABLE)?;
        }
    }
    if let Some(t) = transfer {
        if t.msg.is_null() {
            return Err(counts::UNREADABLE);
        }
        let mut msg = Message::default();
        // SAFETY: the wrapper's kernel msghdr is live until it returns.
        unsafe { am_udp_message(t.msg, &mut msg) };
        let n = transfer_bytes(t.result, t.size, t.flags | msg.flags).ok_or(counts::EXCLUDED)?;
        if msg.name == 0 {
            connected(sk, &mut r)?;
        } else if family == AF_INET6 && operation == SEND && msg.len == SOCKADDR_IN {
            // Kernels before 6.3 without the stable fix return from an
            // IPv4-mapped send with msg_name in udpv6_sendmsg's dead frame.
            // It looks like a caller's sockaddr_in, so the peer is unknown.
        } else {
            peer(&msg, &mut r)?;
        }
        if measure(policy, operation, r.remote_port) {
            r.measured = 1;
            r.bytes = n;
        }
    }
    if operation != RELEASE {
        caller(&mut r)?;
    }
    UDP_EVENTS.output(&r, 0).map_err(|_| counts::OUTPUT)
}

#[inline(always)]
fn report(result: Result<(), u32>) -> i32 {
    if let Err(index) = result
        && let Some(counter) = UDP_COUNTS.get_ptr_mut(index)
    {
        // SAFETY: one initialized slot on the current CPU.
        unsafe { crate::atomic::count(counter) };
    }
    0
}

// In an fexit frame the result follows the arguments. Never report an
// argument as a result after a prototype change. Kernels lacking this
// tracing helper cannot enable the optional fexit programs.
#[inline(always)]
fn arity(ctx: &FExitContext) -> i64 {
    // SAFETY: the current fexit frame is the helper's required context.
    unsafe { bpf_get_func_arg_cnt(ctx.as_ptr()) }
}

macro_rules! hooks {
    (
        $family:ident,
        $open:ident, $open_target:literal,
        $bind:ident, $bind_target:literal,
        $send:ident, $send_target:literal,
        $receive:ident, $receive_target:literal,
        $release:ident, $release_target:literal
    ) => {
        #[fexit(function = $open_target)]
        pub fn $open(ctx: FExitContext) -> i32 {
            // inet{,6}_create(net, socket, protocol, kern). Exclude kernel sockets.
            if arity(&ctx) != 4 {
                return report(Err(counts::UNREADABLE));
            }
            if ctx.arg::<i32>(4) != 0 || ctx.arg::<i32>(3) != 0 {
                return 0;
            }
            report(observe(ctx.arg(1), $family, OPEN, None))
        }

        #[fexit(function = $bind_target)]
        pub fn $bind(ctx: FExitContext) -> i32 {
            // inet{,6}_bind(socket, address, length).
            if arity(&ctx) != 3 {
                return report(Err(counts::UNREADABLE));
            }
            if ctx.arg::<i32>(3) != 0 {
                return 0;
            }
            report(observe(ctx.arg(0), $family, BIND, None))
        }

        #[fexit(function = $send_target)]
        pub fn $send(ctx: FExitContext) -> i32 {
            // inet{,6}_sendmsg(socket, message, size).
            if arity(&ctx) != 3 {
                return report(Err(counts::UNREADABLE));
            }
            let result = ctx.arg::<i32>(3);
            if result < 0 {
                return 0;
            }
            let t = Transfer {
                msg: ctx.arg(1),
                size: ctx.arg(2),
                flags: 0,
                result,
            };
            report(observe(ctx.arg(0), $family, SEND, Some(t)))
        }

        #[fexit(function = $receive_target)]
        pub fn $receive(ctx: FExitContext) -> i32 {
            // inet{,6}_recvmsg(socket, message, size, flags).
            if arity(&ctx) != 4 {
                return report(Err(counts::UNREADABLE));
            }
            let result = ctx.arg::<i32>(4);
            if result < 0 {
                return 0;
            }
            let t = Transfer {
                msg: ctx.arg(1),
                size: ctx.arg(2),
                flags: ctx.arg(3),
                result,
            };
            report(observe(ctx.arg(0), $family, RECEIVE, Some(t)))
        }

        #[fentry(function = $release_target)]
        pub fn $release(ctx: FEntryContext) -> i32 {
            report(observe(ctx.arg(0), $family, RELEASE, None))
        }
    };
}

hooks!(
    AF_INET,
    udp4_open,
    "inet_create",
    udp4_bind,
    "inet_bind",
    udp4_send,
    "inet_sendmsg",
    udp4_recv,
    "inet_recvmsg",
    udp4_release,
    "inet_release"
);
hooks!(
    AF_INET6,
    udp6_open,
    "inet6_create",
    udp6_bind,
    "inet6_bind",
    udp6_send,
    "inet6_sendmsg",
    udp6_recv,
    "inet6_recvmsg",
    udp6_release,
    "inet6_release"
);
