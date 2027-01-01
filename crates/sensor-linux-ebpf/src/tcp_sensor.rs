// Optional, with independent admission from net.connect and FLOW_EVENTS.
use super::*;
use aya_ebpf::{
    helpers::generated::{
        bpf_get_func_arg, bpf_get_func_arg_cnt, bpf_get_func_ret, bpf_get_smp_processor_id,
    },
    macros::fexit,
    maps::{Array, HashMap},
    programs::FExitContext,
};
use syte_sensor_linux_ebpf::tcp::{
    ACCEPT, ACCOUNTING, ACTIVE, ATTEMPT, BYTES, CLOSED, DELTAS, ESTABLISHED, EVENTS, Endpoints,
    FAILED, LISTEN, RECEIVED, SENT, TCP_ABI, TRANSFER, TcpRecord, WITH_CONNECT, counts,
    tracking::{
        LISTEN_STATE, Tracked, TransferArgs, admit_delta, data_state, next_serial, operation_bytes,
        transfer_args,
    },
};

unsafe extern "C" {
    fn am_tcp_sock(socket: *const c_void, sk: *mut u64) -> i32;
    fn am_tcp_file(socket: *const c_void, file: *mut u64) -> i32;
    fn am_tcp_endpoints(sk: *const c_void, out: *mut Endpoints) -> i32;
    fn am_tcp_v4(sk: *const c_void, out: *mut Endpoints) -> i32;
    fn am_tcp_v6(sk: *const c_void, out: *mut Endpoints) -> i32;
    fn am_tcp_error(sk: *const c_void, out: *mut i32) -> i32;
}

#[map]
static TCP_POLICY: Array<u32> = Array::with_max_entries(1, 0);
#[map]
static TCP_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);
#[map]
static TCP_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(counts::LEN, 0);
#[map]
static TCP_SERIAL: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
// Preallocated, non-evicting. The value can be recycled immediately after
// a delete. Serialize access by key, including reads, not by value pointer.
#[map]
static TCP_STATE: HashMap<u64, Tracked> = HashMap::with_max_entries(16_384, BPF_F_WRONLY);
#[map]
static TCP_BUSY: HashMap<u64, u64> = HashMap::with_max_entries(4096, BPF_F_WRONLY);
// One live counter sample per second per CPU and serial bucket at most.
// Collisions defer samples, never associate two different sockets.
#[map]
static TCP_SAMPLE: PerCpuArray<u64> = PerCpuArray::with_max_entries(256, 0);
#[map]
static TCP_BUDGET: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn count(index: u32) {
    if let Some(n) = TCP_COUNTS.get_ptr_mut(index) {
        // SAFETY: the program owns this CPU's initialized counter slot.
        unsafe { crate::atomic::count(n) };
    }
}

#[inline(always)]
fn serial() -> Option<u64> {
    // SAFETY: the helper takes no arguments; BPF execution cannot migrate.
    let cpu = unsafe { bpf_get_smp_processor_id() };
    let _claim = Claim::cpu(cpu)?;
    let slot = TCP_SERIAL.get_ptr_mut(0)?;
    // SAFETY: only the holder of this CPU's claim accesses its aligned
    // serial slot. A nested allocation fails before reading it.
    unsafe {
        let serial = next_serial(cpu, slot.read_volatile())?;
        slot.write_volatile(serial >> 16);
        Some(serial)
    }
}

struct Claim(u64);

impl Claim {
    #[inline(always)]
    fn try_claim(key: u64) -> Option<Self> {
        // BPF_NOEXIST is a nonblocking claim. Neither map evicts, and no
        // userspace code mutates them. Never wait on an interrupted hook.
        TCP_BUSY.insert(&key, &key, 1).ok()?;
        Some(Self(key))
    }

    #[inline(always)]
    fn acquire(key: u64) -> Option<Self> {
        let claim = Self::try_claim(key);
        if claim.is_none() {
            count(counts::MISSED);
        }
        claim
    }

    #[inline(always)]
    fn cpu(cpu: u32) -> Option<Self> {
        // Odd keys cannot be aligned struct sock pointers. Claiming the
        // per-CPU slots avoids CMPXCHG even in the legacy connect hook.
        Self::try_claim((u64::from(cpu) << 1) | 1)
    }

    #[inline(always)]
    fn snapshot(&self) -> Option<Tracked> {
        let ptr = TCP_STATE.get_ptr(&self.0)?;
        // SAFETY: the claim excludes replacement/removal during the copy.
        // This non-LRU hash cannot recycle a live slot for another key.
        Some(unsafe { ptr.read() })
    }
}

impl Drop for Claim {
    #[inline(always)]
    fn drop(&mut self) {
        if TCP_BUSY.remove(&self.0).is_err() {
            count(counts::INVALID);
        }
    }
}

#[inline(always)]
fn publish(record: &TcpRecord, policy: u32) {
    if TCP_EVENTS.output(record, 0).is_err() {
        count(counts::LOST);
    }
    // Reserve caller events alongside exec/fork/exit in their original
    // order. No second net.connect; no per-transfer events on this ring.
    if policy & EVENTS != 0
        && matches!(record.phase, LISTEN | ACCEPT | CLOSED | FAILED)
        && (EXEC_RECORDS.query(BPF_RB_AVAIL_DATA) > CONNECT_RING_SHARE / 2
            || EXEC_RECORDS.output(record, 0).is_err())
    {
        count(counts::EVENT_LOST);
    }
}

#[inline(always)]
fn endpoints(sk: *const c_void) -> Result<(Endpoints, u64), u32> {
    let mut ep = Endpoints::default();
    let mut socket = 0;
    // SAFETY: the shims probe-read the supplied kernel address into writable
    // storage of the indicated layout. Discard output on any read failure.
    unsafe {
        if am_tcp_endpoints(sk, &mut ep) != 0 || ep.netns == 0 {
            return Err(counts::INVALID);
        }
        if ep.protocol != IPPROTO_TCP {
            return Err(counts::FILTERED);
        }
        let rc = match ep.family {
            AF_INET => am_tcp_v4(sk, &mut ep),
            AF_INET6 => am_tcp_v6(sk, &mut ep),
            _ => return Err(counts::INVALID),
        };
        if rc != 0 || am_flow_socket(sk, &mut socket) != 0 {
            return Err(counts::INVALID);
        }
    }
    ep.remote_port = u16::from_be(ep.remote_port);
    Ok((ep, socket))
}

#[inline(always)]
fn forget(key: u64) {
    if TCP_STATE.remove(&key).is_ok() {
        count(counts::REMOVED);
        count(counts::MISSED);
    }
}

// The raw tracepoint callbacks have no ordering contract. When both are
// attached, only the legacy callback owns SYN_SENT, including invalidation.
#[inline(always)]
pub(super) fn attempt(key: u64, old: i32, observed: Result<Option<(ConnectRecord, u32)>, u32>) {
    let policy = TCP_POLICY.get(0).copied().unwrap_or_default();
    if policy & (ACTIVE | WITH_CONNECT) != ACTIVE | WITH_CONNECT {
        return;
    }
    let Some(_claim) = Claim::acquire(key) else {
        return;
    };
    forget(key);
    if old != CLOSE {
        return;
    }
    let connect = match observed {
        Ok(Some((r, flags))) if !syte_sensor_linux_ebpf::network_worker(flags) => r,
        Err(connect::counts::UNREADABLE) => return count(counts::INVALID),
        _ => return count(counts::FILTERED),
    };
    if connect.remote_port == 0 {
        return count(counts::FILTERED);
    }
    let Ok((ep, socket)) = endpoints(key as *const c_void) else {
        return count(counts::INVALID);
    };
    if socket == 0
        || ep.family != connect.family
        || ep.remote_port != connect.remote_port
        || ep.remote != connect.remote_addr
    {
        return count(counts::INVALID);
    }
    let Some(lifetime) = serial() else {
        return count(counts::REFUSED);
    };
    // SAFETY: no-argument helper in the original caller's context.
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    let mut record = TcpRecord::attempt(&connect, ep.netns, lifetime, cgroup);
    if ep.local_port != 0 {
        record.endpoints.local = ep.local;
        record.endpoints.local_port = ep.local_port;
    }
    admit(key, socket, record, policy);
}

#[inline(always)]
fn begin(claim: &Claim, expected: u64, phase: u8, policy: u32) -> Result<(), u32> {
    let key = claim.0;
    let (mut ep, socket) = endpoints(key as *const c_void)?;
    if socket == 0 || (expected != 0 && socket != expected) {
        return Err(counts::INVALID);
    }
    if phase == ACCEPT {
        forget(key);
    }
    if (phase != LISTEN && ep.remote_port == 0) || (phase != ATTEMPT && ep.local_port == 0) {
        return Err(counts::FILTERED);
    }
    match phase {
        ATTEMPT => {
            // Source port selection can follow SYN_SENT.
            if ep.local_port == 0 {
                ep.local = [0; 16];
            }
            ep.state = SYN_SENT as u8;
        }
        LISTEN if i32::from(ep.state) == LISTEN_STATE => {
            // A backlog change is not a new listener. An unrelated stale
            // entry at the same address must not hide a new association.
            if let Some(prior) = claim.snapshot() {
                if prior.record.origin == LISTEN
                    && prior.socket == socket
                    && prior.record.endpoints == ep
                {
                    return Ok(());
                }
                forget(key);
            }
        }
        ACCEPT if matches!(ep.state, 1 | 3 | 7 | 8) => {}
        _ => return Err(counts::INVALID),
    }
    let mut record = TcpRecord {
        abi: TCP_ABI,
        phase,
        origin: phase,
        endpoints: ep,
        ..TcpRecord::default()
    };
    caller(&mut record)?;
    record.started_ns = record.at_ns;
    record.lifetime = serial().ok_or(counts::REFUSED)?;
    if phase == ACCEPT && i32::from(ep.state) == CLOSE {
        // Successful accept of a socket already reset. Its terminal
        // transition predates the observation; never track or invent it.
        publish(&record, policy);
        return Ok(());
    }
    admit(key, socket, record, policy);
    Ok(())
}

#[inline(always)]
fn caller(record: &mut TcpRecord) -> Result<(), u32> {
    let mut start = 0;
    let mut flags = 0;
    // SAFETY: no-argument helpers; task reads are via the CO-RE shim into
    // initialized writable slots. An io worker is not a proven submitter.
    let (now, cgroup) = unsafe {
        let task = bpf_get_current_task() as *const c_void;
        if am_task_flags(task, &mut flags) != 0 || am_exec_start(task, &mut start) != 0 {
            return Err(counts::INVALID);
        }
        (bpf_ktime_get_boot_ns(), bpf_get_current_cgroup_id())
    };
    if syte_sensor_linux_ebpf::network_worker(flags) {
        return Err(counts::FILTERED);
    }
    record.at_ns = now;
    record.start_boottime_ns = start;
    record.cgroup = cgroup;
    record.tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    Ok(())
}

#[inline(always)]
fn admit(key: u64, socket: u64, mut record: TcpRecord, policy: u32) {
    // BPF_NOEXIST. A full map costs follow-ups, never the observed start.
    if TCP_STATE
        .insert(&key, &Tracked { record, socket }, 1)
        .is_err()
    {
        count(counts::REFUSED);
    } else {
        count(counts::ADMITTED);
    }
    // The legacy attempt has no local endpoint. Preserve its exact event
    // key, but retain the pre-bound endpoint for later transitions.
    if record.phase == ATTEMPT {
        record.endpoints.local = [0; 16];
        record.endpoints.local_port = 0;
    }
    publish(&record, policy);
}

#[inline(always)]
fn returned(ctx: &FExitContext) -> Option<i32> {
    let mut ret = 0;
    // SAFETY: the FEXIT helper obtains the return slot from the traced
    // function's BTF. In particular inet_accept does not have a fixed arity.
    if unsafe { bpf_get_func_ret(ctx.as_ptr(), &mut ret) } != 0 {
        count(counts::READ_ERROR);
        return None;
    }
    Some(ret as i32)
}

#[inline(always)]
fn operation(ctx: &FExitContext, phase: u8) {
    let policy = TCP_POLICY.get(0).copied().unwrap_or_default();
    if policy & ACTIVE == 0 || returned(ctx) != Some(0) {
        return;
    }
    // SAFETY: the helper takes the current FEXIT frame. inet_accept took
    // flags and kern separately before proto_accept_arg.
    let arity = unsafe { bpf_get_func_arg_cnt(ctx.as_ptr()) };
    if !syte_sensor_linux_ebpf::tcp::tracking::start_arity(phase, arity) {
        return count(counts::READ_ERROR);
    }
    let mut sk = 0;
    // SAFETY: inet_listen's first argument is the listener, inet_accept's
    // second the new socket. Only read a socket after a successful return.
    let socket = ctx.arg::<u64>(if phase == LISTEN { 0 } else { 1 });
    // SAFETY: the socket is only probe-read by the shim into `sk`.
    if socket == 0 || unsafe { am_tcp_sock(socket as *const c_void, &mut sk) } != 0 || sk == 0 {
        count(counts::INVALID);
    } else if let Some(claim) = Claim::acquire(sk) {
        if let Err(index) = begin(&claim, socket, phase, policy) {
            count(index);
        }
    }
}

#[fexit(function = "inet_listen")]
pub fn tcp_listen_ok(ctx: FExitContext) -> u32 {
    operation(&ctx, LISTEN);
    0
}

#[fexit(function = "inet_accept")]
pub fn tcp_accept_ok(ctx: FExitContext) -> u32 {
    operation(&ctx, ACCEPT);
    0
}

#[inline(always)]
fn bytes(sk: *const c_void, record: &mut TcpRecord) -> bool {
    let (mut sent, mut received) = (0, 0);
    // SAFETY: CO-RE probe reads of a verified TCP socket, both or neither.
    if unsafe { am_tcp_bytes(sk, &mut sent, &mut received) } != 0 {
        count(counts::READ_ERROR);
        return false;
    }
    record.sent = sent;
    record.received = received;
    record.flags |= BYTES;
    true
}

#[inline(always)]
fn transition(claim: &Claim, old: i32, new: i32, policy: u32) {
    let key = claim.0;
    let sk = key as *const c_void;
    let Some(mut tracked) = claim.snapshot() else {
        // A missing start can be deliberate (kernel/IO worker, port zero)
        // or pre-attachment. Admission failures were counted at the start.
        return;
    };
    // SAFETY: helper without arguments.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let next = match endpoints(sk) {
        Ok((ep, socket)) => tracked.advance(old, new, ep, socket, now),
        Err(_) => Step::Invalid,
    };
    match next {
        Step::Invalid => {
            forget(key);
            count(counts::INVALID);
            return;
        }
        Step::Keep | Step::Established => {
            // BPF_EXIST: never resurrect a missing entry.
            if TCP_STATE.insert(&key, &tracked, 2).is_err() {
                forget(key);
                count(counts::REFUSED);
            }
            if next == Step::Keep {
                return;
            }
            tracked.record.phase = ESTABLISHED;
            if policy & ACCOUNTING != 0 {
                bytes(sk, &mut tracked.record);
            }
        }
        Step::Closed | Step::Failed => {
            if TCP_STATE.remove(&key).is_err() {
                count(counts::MISSED);
                return;
            }
            count(counts::REMOVED);
            tracked.record.phase = if next == Step::Failed { FAILED } else { CLOSED };
            let mut err = 0;
            // SAFETY: the shim probe-reads sk_err into writable storage.
            if unsafe { am_tcp_error(sk, &mut err) } == 0 && (0..=4095).contains(&err) {
                tracked.record.errno = err;
            } else {
                count(counts::READ_ERROR);
            }
            if tracked.record.origin != LISTEN && policy & ACCOUNTING != 0 {
                bytes(sk, &mut tracked.record);
            }
        }
    }
    publish(&tracked.record, policy);
}

// Same tracepoint as the legacy hook, separately loadable and attachable.
#[raw_tracepoint]
pub fn tcp_state(ctx: RawTracePointContext) -> u32 {
    let policy = TCP_POLICY.get(0).copied().unwrap_or_default();
    if policy & ACTIVE == 0 {
        return 0;
    }
    let key = ctx.arg::<u64>(0);
    let old = ctx.arg::<i32>(1);
    let new = ctx.arg::<i32>(2);
    if new == SYN_SENT && policy & WITH_CONNECT != 0 {
        return 0;
    }
    let Some(claim) = Claim::acquire(key) else {
        return 0;
    };
    if new == SYN_SENT || new == LISTEN_STATE {
        forget(key);
        if new == SYN_SENT
            && old == CLOSE
            && let Err(index) = begin(&claim, 0, ATTEMPT, policy)
        {
            count(index);
        }
    } else {
        transition(&claim, old, new, policy);
    }
    0
}

#[inline(always)]
fn transfer(ctx: &FExitContext, kind: u16) {
    let policy = TCP_POLICY.get(0).copied().unwrap_or_default();
    if policy & (ACTIVE | ACCOUNTING) != ACTIVE | ACCOUNTING {
        return;
    }
    let Some(result) = returned(ctx).filter(|v| *v > 0) else {
        return;
    };
    // Both functions take (sock, msg, size, ...). Observe only this layer,
    // never also inet{,6}_* or the inner *_locked call.
    let key = ctx.arg::<u64>(0);
    let Some(claim) = Claim::acquire(key) else {
        return;
    };
    let Some(mut t) = claim.snapshot() else {
        // Pre-attachment and otherwise untracked sockets have no lifetime.
        return count(counts::FILTERED);
    };
    drop(claim);
    // SAFETY: no-argument helper.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let delta = policy & DELTAS != 0;
    if delta {
        // SAFETY: the helper takes the current FEXIT frame.
        let arity = unsafe { bpf_get_func_arg_cnt(ctx.as_ptr()) };
        let Some(args) = transfer_args(kind, arity) else {
            return count(counts::READ_ERROR);
        };
        let mut flags = 0;
        // SAFETY: the checked prototype gives the integer flags argument.
        // Don't directly load a slot that can be a pointer on other kernels.
        if let TransferArgs::Receive { flags: index } = args
            && unsafe { bpf_get_func_arg(ctx.as_ptr(), index, &mut flags) } != 0
        {
            return count(counts::READ_ERROR);
        }
        let Some(n) = operation_bytes(result, ctx.arg(2), flags as u32) else {
            return count(counts::FILTERED);
        };
        let Some(slot) = TCP_BUDGET.get_ptr_mut(0) else {
            return count(counts::READ_ERROR);
        };
        // SAFETY: no-argument helper, then exclusive access to this CPU's
        // budget slot. A nested call drops its delta rather than racing it.
        unsafe {
            let Some(_claim) = Claim::cpu(bpf_get_smp_processor_id()) else {
                return count(counts::LOST);
            };
            let mut next = slot.read_volatile();
            if !admit_delta(&mut next, now) {
                return count(counts::LOST);
            }
            slot.write_volatile(next);
        }
        if TCP_EVENTS.query(BPF_RB_AVAIL_DATA) > 1 << 19 {
            return count(counts::LOST);
        }
        t.record.flags = kind;
        t.record.sent = if kind == SENT { n } else { 0 };
        t.record.received = if kind == RECEIVED { n } else { 0 };
    } else {
        // Older readers request counter samples, never both measurements.
        let Some(slot) = TCP_SAMPLE.get_ptr_mut(((t.record.lifetime >> 16) & 255) as u32) else {
            return;
        };
        // SAFETY: no-argument helper, then exclusive access to this CPU's
        // sample slot. Contention defers a sample just like a bucket collision.
        unsafe {
            let Some(_claim) = Claim::cpu(bpf_get_smp_processor_id()) else {
                return;
            };
            if now < slot.read_volatile() {
                return;
            }
            slot.write_volatile(now.saturating_add(1_000_000_000));
        }
    }
    let sk = key as *const c_void;
    let Ok((ep, socket)) = endpoints(sk) else {
        count(counts::INVALID);
        return;
    };
    if socket == 0
        || ep.local_port == 0
        || !data_state(ep.state)
        || !data_state(t.record.endpoints.state)
        || !t.matches(&ep, socket, now)
    {
        count(counts::MISSED);
        return;
    }
    if delta {
        let mut file = 0;
        // SAFETY: probe-read the associated socket, never the file itself.
        if unsafe { am_tcp_file(socket as *const c_void, &mut file) } != 0 {
            return count(counts::READ_ERROR);
        }
        if file == 0 {
            return count(counts::FILTERED);
        }
        if let Err(index) = caller(&mut t.record) {
            return count(index);
        }
    } else {
        if !bytes(sk, &mut t.record) {
            return;
        }
        t.record.at_ns = now;
    }
    // A disconnect or reassociation during the reads invalidates the
    // observation, even if the socket address and endpoints match again.
    let Some(claim) = Claim::acquire(key) else {
        return;
    };
    if !claim
        .snapshot()
        .is_some_and(|current| current.same_lifetime(&t))
    {
        return count(counts::MISSED);
    }
    t.record.phase = TRANSFER;
    publish(&t.record, policy);
}

#[fexit(function = "tcp_sendmsg")]
pub fn tcp_sent(ctx: FExitContext) -> u32 {
    transfer(&ctx, SENT);
    0
}

#[fexit(function = "tcp_recvmsg")]
pub fn tcp_received(ctx: FExitContext) -> u32 {
    transfer(&ctx, RECEIVED);
    0
}
