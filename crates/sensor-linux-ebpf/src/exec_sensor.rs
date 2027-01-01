//! Production exec program (P1.3.1): one exec record per
//! `sched/sched_process_exec`, in the layout of `src/exec.rs`, to the
//! `EXEC_RECORDS` ring buffer. Read-only and audit-only: it never changes
//! what the task does.
//!
//! Every value is read in the context of the task that exec'd, at the
//! exec, so a process that exits at once still has its record, and nothing
//! is read through a pid. Kernel-struct fields go through the CO-RE C shim
//! `shim/exec_record.c` (ADR-0010); the rest comes from BPF helpers and the
//! tracepoint record. A value whose read fails keeps its flag clear and
//! stays 0. The environment is never read.
//!
//! The record is assembled in a per-CPU scratch buffer and only its used
//! bytes are copied to the ring (`bpf_ringbuf_output`), so every byte sent
//! was written by this call. A record that is not sent is counted in
//! `EXEC_RECORD_DROPS`: index [`DROP_OUTPUT`] when the ring refused it
//! (full, or any other output error), [`DROP_INTERNAL`] when the program
//! could not assemble it (no scratch slot, a length over the maximum).
//! Values a record lacks are not drops; their flags say so.
//!
//! The same object holds the fork and exit programs (P1.3.2):
//! `sched_process_fork` (raw tracepoint, for the child's `task_struct`)
//! and `sched/sched_process_exit`, each writing one `LifecycleRecord`
//! (`src/lifecycle.rs`) to the same `EXEC_RECORDS` ring, so fork, exec and
//! exit keep the order in which the kernel reserved them. A new thread and
//! the exit of a thread that is not the last are counted in
//! `LIFECYCLE_COUNTS` and never sent; so is a record the ring refused,
//! under the index of the program that lost it. Each program touches only
//! its own indexes and needs nothing from the others, so the loader can
//! attach any subset.
//!
//! So does the connect program (P2.2.1), a raw tracepoint on
//! `inet_sock_set_state`: one `ConnectRecord` (`src/connect.rs`) when the
//! current process moves a TCP socket to `SYN_SENT`. Connects may fill only
//! half the ring, so a connect flood never costs process records. What is
//! not sent is counted in `CONNECT_COUNTS`. Only admitted attempts may
//! produce establishment and close observations on the separate `FLOW_EVENTS`
//! ring. Its losses never consume process or connect capacity.
//!
//! Built for `bpfel-unknown-none` by `scripts/ebpf-build.sh`. On the host
//! this binary is an empty stub so `cargo build --workspace` still works.
#![cfg_attr(target_arch = "bpf", no_std, no_main, feature(asm_experimental_arch))]
// The eBPF boundary (AGENTS.md section 9): helper calls, the shim calls,
// raw scratch-buffer access and the generated program entry are `unsafe`.
#![cfg_attr(target_arch = "bpf", allow(unsafe_code))]

#[cfg(not(target_arch = "bpf"))]
fn main() {}

#[cfg(target_arch = "bpf")]
mod udp_sensor;

// Rust's BPF target does not expose AtomicU64 read-modify-write. Use BPF's
// aligned 64-bit instructions; tracing hooks can nest on the same CPU.
#[cfg(target_arch = "bpf")]
mod atomic {
    use core::arch::asm;

    #[inline(always)]
    pub unsafe fn load(slot: *mut u64) -> u64 {
        let value;
        // SAFETY: callers supply a live, naturally aligned u64 map slot.
        unsafe {
            asm!("{value} = *(u64 *)({slot} + 0)", value = out(reg) value, slot = in(reg) slot, options(nostack))
        };
        value
    }

    #[inline(always)]
    pub unsafe fn replace(slot: *mut u64, old: u64, new: u64) -> bool {
        let found: u64;
        // SAFETY: same slot contract. BPF CMPXCHG uses r0 for expected and observed.
        unsafe {
            asm!("r0 = cmpxchg_64({slot} + 0, r0, {new})", slot = in(reg) slot,
                new = in(reg) new, inout("r0") old => found, options(nostack));
        }
        old == found
    }

    #[inline(always)]
    pub unsafe fn count(slot: *mut u64) {
        // SAFETY: a stable per-CPU array slot. XADD cannot lose a nested
        // increment. Reserve the whole high half for overflow (more than
        // all in-flight increments); the reader rejects such samples.
        unsafe {
            if load(slot) < 1 << 63 {
                asm!("lock *(u64 *)({slot} + 0) += {one}", slot = in(reg) slot,
                    one = in(reg) 1u64, options(nostack));
            }
        }
    }
}

#[cfg(target_arch = "bpf")]
mod program {
    use aya_ebpf::{
        EbpfContext,
        bindings::BPF_F_WRONLY,
        helpers::{
            bpf_get_current_comm, bpf_get_current_pid_tgid,
            generated::{
                bpf_get_current_cgroup_id, bpf_get_current_task, bpf_ktime_get_boot_ns,
                bpf_probe_read_kernel, bpf_probe_read_user,
            },
        },
        macros::{map, raw_tracepoint, tracepoint},
        maps::{LruHashMap, PerCpuArray, RingBuf},
        programs::{RawTracePointContext, TracePointContext},
    };
    use core::ffi::c_void;
    use core::mem::size_of;
    use syte_sensor_linux_ebpf::connect::{
        self, AF_INET, AF_INET6, CONNECT_ABI, ConnectRecord, FLOW_BYTES, FLOW_CLOSED, FLOW_FAILED,
        FlowRecord, flow_counts,
        tracking::{CLOSE, SYN_SENT, Step, Tracked},
    };
    use syte_sensor_linux_ebpf::exec::{
        EXEC_ABI, EXEC_ARGS_MAX, EXEC_FILENAME_MAX, EXEC_RECORD_MAX_SIZE, ExecHeader, flags,
        record_size,
    };
    use syte_sensor_linux_ebpf::lifecycle::{
        self, KIND_EXIT, KIND_FORK, LIFECYCLE_ABI, LifecycleRecord, counts,
    };

    /// Mirrors `struct am_parent` in `shim/exec_record.c`.
    #[repr(C)]
    #[derive(Default)]
    struct Parent {
        start_boottime: u64,
        tgid: u32,
    }

    /// Mirrors `struct am_creds`.
    #[repr(C)]
    #[derive(Default)]
    struct Creds {
        uid: u32,
        euid: u32,
        suid: u32,
        fsuid: u32,
        gid: u32,
        egid: u32,
        sgid: u32,
        fsgid: u32,
        cap_inheritable: u64,
        cap_permitted: u64,
        cap_effective: u64,
        cap_ambient: u64,
    }

    /// Mirrors `struct am_exe`.
    #[repr(C)]
    #[derive(Default)]
    struct Exe {
        ino: u64,
        magic: u64,
        dev: u32,
        nlink: u32,
    }

    /// Mirrors `struct am_args`.
    #[repr(C)]
    #[derive(Default)]
    struct Args {
        start: u64,
        end: u64,
    }

    /// Mirrors `struct am_tty_dev`.
    #[repr(C)]
    #[derive(Default)]
    struct TtyDev {
        major: i32,
        minor_start: i32,
        index: i32,
    }

    /// Mirrors `struct am_fdtable`.
    #[repr(C)]
    #[derive(Default)]
    struct FdTable {
        fd: u64,
        max_fds: u32,
    }

    /// Mirrors `struct am_file`.
    #[repr(C)]
    #[derive(Default)]
    struct File {
        private_data: u64,
        rdev: u32,
        mode: u16,
    }

    /// Mirrors `struct am_ids`.
    #[repr(C)]
    #[derive(Default)]
    struct Ids {
        pid: u32,
        tgid: u32,
    }

    /// Mirrors `struct am_exit_status`.
    #[repr(C)]
    #[derive(Default)]
    struct ExitStatus {
        exit_code: i32,
        group_exit_code: i32,
        signal_flags: u32,
    }

    /// Mirrors `struct am_leader`.
    #[repr(C)]
    #[derive(Default)]
    struct Leader {
        exit_state: i32,
        exit_code: i32,
    }

    /// Mirrors `struct am_peer`.
    #[repr(C)]
    #[derive(Default)]
    struct Peer {
        addr4: [u8; 4],
        family: u16,
        protocol: u16,
        port: u16,
    }

    unsafe extern "C" {
        fn am_exec_filename_loc(ctx: *const c_void, out: *mut u32) -> i32;
        fn am_exec_start(task: *const c_void, out: *mut u64) -> i32;
        fn am_exec_parent(task: *const c_void, out: *mut Parent) -> i32;
        fn am_exec_creds(task: *const c_void, out: *mut Creds) -> i32;
        fn am_exec_exe(task: *const c_void, out: *mut Exe) -> i32;
        fn am_exec_exe_btrfs_dev(task: *const c_void, out: *mut u32) -> i32;
        fn am_exec_args(task: *const c_void, out: *mut Args) -> i32;
        fn am_exec_sid(task: *const c_void, out: *mut u32) -> i32;
        fn am_exec_tty(task: *const c_void, out: *mut u64) -> i32;
        fn am_exec_tty_dev(tty: *const c_void, out: *mut TtyDev) -> i32;
        fn am_exec_fdtable(task: *const c_void, out: *mut FdTable) -> i32;
        fn am_exec_file(file: *const c_void, out: *mut File) -> i32;
        fn am_exec_sock_family(socket: *const c_void, out: *mut u16) -> i32;
        fn am_fork_ids(task: *const c_void, out: *mut Ids) -> i32;
        fn am_exit_live(task: *const c_void, out: *mut i32) -> i32;
        fn am_exit_status(task: *const c_void, out: *mut ExitStatus) -> i32;
        fn am_exit_leader(task: *const c_void, out: *mut Leader) -> i32;
        fn am_task_flags(task: *const c_void, out: *mut u32) -> i32;
        fn am_sock_peer(sock: *const c_void, out: *mut Peer) -> i32;
        fn am_sock_peer6(sock: *const c_void, out: *mut [u8; 16]) -> i32;
        fn am_flow_socket(sock: *const c_void, out: *mut u64) -> i32;
        fn am_tcp_bytes(sock: *const c_void, sent: *mut u64, received: *mut u64) -> i32;
    }

    /// One record under assembly: the header, then the file name and the
    /// argument area back to back.
    #[repr(C)]
    struct Scratch {
        header: ExecHeader,
        data: [u8; EXEC_FILENAME_MAX + EXEC_ARGS_MAX],
    }

    const _: () = assert!(size_of::<Scratch>() == EXEC_RECORD_MAX_SIZE);

    /// `BTRFS_SUPER_MAGIC` (include/uapi/linux/magic.h).
    const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;

    /// `EXIT_ZOMBIE` in `task_struct.exit_state` (include/linux/sched.h).
    const EXIT_ZOMBIE: i32 = 0x20;

    /// `IPPROTO_TCP` (include/uapi/linux/in.h).
    const IPPROTO_TCP: u16 = 6;
    /// `PF_KTHREAD` in `task_struct.flags` (include/linux/sched.h).
    const PF_KTHREAD: u32 = 0x0020_0000;
    /// `BPF_RB_AVAIL_DATA` (include/uapi/linux/bpf.h).
    const BPF_RB_AVAIL_DATA: u64 = 0;

    // `S_IFMT` and `S_IFSOCK` (include/uapi/linux/stat.h).
    const S_IFMT: u16 = 0o170_000;
    const S_IFSOCK: u16 = 0o140_000;

    #[unsafe(link_section = "license")]
    #[unsafe(no_mangle)]
    static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

    /// 4 MiB: room for about 13000 records of a typical size (a short file
    /// name and command line), about 300 of the largest. Measured sizing
    /// is P1.5.1.
    #[map]
    static EXEC_RECORDS: RingBuf = RingBuf::with_byte_size(RING_SIZE, 0);

    const RING_SIZE: u32 = 4 << 20;

    /// Unread bytes in the ring above which connects are not sent: the other
    /// half stays free for process records.
    const CONNECT_RING_SHARE: u64 = RING_SIZE as u64 / 2;

    /// Records not sent, per CPU: [`DROP_OUTPUT`] and [`DROP_INTERNAL`].
    #[map]
    static EXEC_RECORD_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

    /// `EXEC_RECORD_DROPS` index: the ring refused the record.
    const DROP_OUTPUT: u32 = 0;
    /// `EXEC_RECORD_DROPS` index: the record could not be assembled.
    const DROP_INTERNAL: u32 = 1;

    /// Lifecycle records lost or filtered, per CPU, at the indexes of
    /// `lifecycle::counts`.
    #[map]
    static LIFECYCLE_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(counts::LEN, 0);

    /// Connects not sent, per CPU, at the indexes of `connect::counts`.
    #[map]
    static CONNECT_COUNTS: PerCpuArray<u64> =
        PerCpuArray::with_max_entries(connect::counts::LEN, 0);

    #[map]
    static FLOW_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

    #[map]
    static FLOW_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(flow_counts::LEN, 0);

    // Unpinned shared LRU. BPF_F_WRONLY denies reads on the loader's fd,
    // not in the program. Socket addresses never enter either ring.
    #[map]
    static FLOW_STATE: LruHashMap<u64, Tracked> =
        LruHashMap::with_max_entries(16_384, BPF_F_WRONLY);

    #[map]
    static EXEC_SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

    #[tracepoint]
    pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
        if let Err(index) = record(&ctx) {
            if let Some(drops) = EXEC_RECORD_DROPS.get_ptr_mut(index) {
                // SAFETY: both indexes exist and the per-CPU slot is only
                // touched by this program on this CPU.
                unsafe { crate::atomic::count(drops) };
            }
        }
        0
    }

    /// Adds `bit` to the header's flags. Written through a volatile store
    /// into the per-CPU map value: the 5.15 verifier (Ubuntu 22.04, P1.3.7)
    /// counts a register or stack slot that carries a different value along
    /// each optional branch, so its state budget ran out; a header in the
    /// map value is not part of the verifier state.
    #[inline(always)]
    fn add_flag(h: &mut ExecHeader, bit: u32) {
        // SAFETY: `h` points into the EXEC_SCRATCH map value, valid for the
        // whole program run.
        unsafe { core::ptr::write_volatile(&mut h.flags, h.flags | bit) };
    }

    /// Builds and sends one record; on a drop, the drop counter's index.
    fn record(ctx: &TracePointContext) -> Result<(), u32> {
        let Some(scratch) = EXEC_SCRATCH.get_ptr_mut(0) else {
            return Err(DROP_INTERNAL);
        };
        // SAFETY: the per-CPU slot is valid for the whole program run and
        // only this program on this CPU uses it; a tracepoint program is
        // not re-entered on one CPU while it runs.
        let (h, data) = unsafe { (&mut (*scratch).header, (*scratch).data.as_mut_ptr()) };
        // Every header byte is written for this record: zero, then fill.
        *h = ExecHeader {
            abi: EXEC_ABI,
            ..ExecHeader::default()
        };
        // SAFETY: helpers without arguments.
        h.ktime_boot_ns = unsafe { bpf_ktime_get_boot_ns() };
        let pid_tgid = bpf_get_current_pid_tgid();
        h.tgid = (pid_tgid >> 32) as u32;
        h.pid = pid_tgid as u32;
        // SAFETY: as above.
        let task = unsafe { bpf_get_current_task() } as usize as *const c_void;
        task_fields(task, h);
        if let Ok(comm) = bpf_get_current_comm() {
            h.comm = comm;
            add_flag(h, flags::COMM);
        }
        // SAFETY: as above. The helper cannot fail.
        h.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        add_flag(h, flags::CGROUP);
        stdio(task, h);

        let filename_len = filename(ctx, data, h);
        h.filename_len = filename_len as u16;
        let args_len = args(task, h, data);
        h.args_len = args_len as u16;

        // The size sent comes from the two length fields as stored in the
        // record, read back with volatile loads so the compiler cannot drop
        // the bounds check in `record_size` as already known. The verifier
        // then sees that check on every path. The 5.15 verifier (Ubuntu
        // 22.04) also walks branches that cannot run, with contradictory
        // bounds on the computed lengths, and refused the output size
        // without it (P1.3.7).
        // SAFETY: plain reads of two fields of the header written above.
        let (filename_len, args_len) = unsafe {
            (
                core::ptr::read_volatile(&h.filename_len),
                core::ptr::read_volatile(&h.args_len),
            )
        };
        let Some(len) = record_size(filename_len, args_len) else {
            return Err(DROP_INTERNAL);
        };
        // SAFETY: `scratch` points at EXEC_RECORD_MAX_SIZE bytes, of which
        // the first `len` were written by this call.
        let bytes = unsafe { core::slice::from_raw_parts(scratch as *const u8, len) };
        EXEC_RECORDS.output(bytes, 0).map_err(|_| DROP_OUTPUT)
    }

    /// Start time, parent, credentials, exe identity, session and terminal.
    fn task_fields(task: *const c_void, h: &mut ExecHeader) {
        // SAFETY (every shim call in this function): `task` is the current
        // task's address, which the shim only reads through
        // `bpf_probe_read_kernel`; each output is valid writable storage of
        // the layout the shim expects, and is used only when the call
        // returned 0.
        let mut start = 0;
        if unsafe { am_exec_start(task, &mut start) } == 0 {
            h.start_boottime_ns = start;
            add_flag(h, flags::START);
        }
        let mut parent = Parent::default();
        if unsafe { am_exec_parent(task, &mut parent) } == 0 {
            h.ppid = parent.tgid;
            h.parent_start_boottime_ns = parent.start_boottime;
            add_flag(h, flags::PARENT);
        }
        let mut c = Creds::default();
        if unsafe { am_exec_creds(task, &mut c) } == 0 {
            (h.uid, h.euid, h.suid, h.fsuid) = (c.uid, c.euid, c.suid, c.fsuid);
            (h.gid, h.egid, h.sgid, h.fsgid) = (c.gid, c.egid, c.sgid, c.fsgid);
            h.cap_inheritable = c.cap_inheritable;
            h.cap_permitted = c.cap_permitted;
            h.cap_effective = c.cap_effective;
            h.cap_ambient = c.cap_ambient;
            add_flag(h, flags::CREDS | flags::CAPS);
        }
        let mut exe = Exe::default();
        if unsafe { am_exec_exe(task, &mut exe) } == 0 {
            (h.exe_ino, h.exe_dev, h.exe_nlink) = (exe.ino, exe.dev, exe.nlink);
            // Magic numbers are 32-bit values in an unsigned long.
            h.exe_magic = exe.magic as u32;
            add_flag(h, flags::EXE);
            let mut stat_dev = 0;
            if h.exe_magic == BTRFS_SUPER_MAGIC
                && unsafe { am_exec_exe_btrfs_dev(task, &mut stat_dev) } == 0
                && stat_dev != 0
            {
                h.exe_stat_dev = stat_dev;
                add_flag(h, flags::EXE_STAT_DEV);
            }
        }
        let mut sid = 0;
        if unsafe { am_exec_sid(task, &mut sid) } == 0 {
            h.sid = sid;
            add_flag(h, flags::SID);
        }
        let mut tty = 0;
        if unsafe { am_exec_tty(task, &mut tty) } != 0 {
            return;
        }
        add_flag(h, flags::TTY_KNOWN);
        if tty == 0 {
            return;
        }
        add_flag(h, flags::HAS_TTY);
        let mut dev = TtyDev::default();
        // SAFETY: as above; `tty` is a nonzero kernel address read from
        // `signal->tty`, only read through `bpf_probe_read_kernel`.
        if unsafe { am_exec_tty_dev(tty as usize as *const c_void, &mut dev) } != 0 {
            return;
        }
        // MKDEV(driver->major, driver->minor_start + index); kept only when
        // it fits the kernel's 12-bit major and 20-bit minor and is not 0:0.
        let minor = dev.minor_start.checked_add(dev.index).unwrap_or(-1);
        if (0..1 << 12).contains(&dev.major) && (0..1 << 20).contains(&minor) {
            let tty_dev = ((dev.major as u32) << 20) | minor as u32;
            if tty_dev != 0 {
                h.tty_dev = tty_dev;
                add_flag(h, flags::TTY_DEV);
            }
        }
    }

    /// Descriptors 0, 1 and 2: open (with mode, device and, for a socket,
    /// family), closed, or not readable.
    fn stdio(task: *const c_void, h: &mut ExecHeader) {
        let mut table = FdTable::default();
        // SAFETY: as in `task_fields`.
        if unsafe { am_exec_fdtable(task, &mut table) } != 0 {
            return;
        }
        add_flag(h, flags::STDIO_READ);
        for fd in 0..3 {
            if fd >= table.max_fds {
                continue; // Beyond the table: closed.
            }
            let mut file: u64 = 0;
            let slot = table.fd + 8 * u64::from(fd);
            // SAFETY: reads one pointer-sized slot of the descriptor array
            // through `bpf_probe_read_kernel`, which fails safely on a bad
            // address; `file` is 8 writable bytes.
            let read = unsafe {
                bpf_probe_read_kernel(
                    (&mut file as *mut u64).cast(),
                    8,
                    slot as usize as *const c_void,
                )
            };
            if read != 0 {
                add_flag(h, flags::STDIO_FAILED << fd);
                continue;
            }
            if file == 0 {
                continue; // Closed.
            }
            let mut open = File::default();
            // SAFETY: as in `task_fields`; `file` is a nonzero kernel
            // address from the descriptor array.
            if unsafe { am_exec_file(file as usize as *const c_void, &mut open) } != 0 {
                add_flag(h, flags::STDIO_FAILED << fd);
                continue;
            }
            let i = fd as usize;
            h.stdio_mode[i] = open.mode;
            h.stdio_rdev[i] = open.rdev;
            add_flag(h, flags::STDIO_OPEN << fd);
            if open.mode & S_IFMT == S_IFSOCK && open.private_data != 0 {
                let mut family = 0;
                // SAFETY: as in `task_fields`; `private_data` of a socket
                // file is its `struct socket`. A failed read leaves the
                // family 0 (not known).
                let socket = open.private_data as usize as *const c_void;
                if unsafe { am_exec_sock_family(socket, &mut family) } == 0 {
                    h.stdio_family[i] = family;
                }
            }
        }
    }

    /// Copies the file name passed to exec from the tracepoint record into
    /// `data` and sets [`flags::FILENAME`]; returns its length. 0 without
    /// the flag when it could not be read.
    fn filename(ctx: &TracePointContext, data: *mut u8, h: &mut ExecHeader) -> usize {
        let mut loc = 0;
        // SAFETY: the shim reads the record's `__data_loc_filename` through
        // `bpf_probe_read_kernel` at its CO-RE-relocated offset; `loc` is 4
        // writable bytes.
        if unsafe { am_exec_filename_loc(ctx.as_ptr(), &mut loc) } != 0 {
            return 0;
        }
        // `__data_loc`: offset in the low 16 bits, length with the
        // terminating NUL in the high 16 bits.
        let offset = (loc & 0xffff) as usize;
        let full = ((loc >> 16) as usize).saturating_sub(1);
        let len = if full > EXEC_FILENAME_MAX {
            EXEC_FILENAME_MAX
        } else {
            full
        };
        if len > EXEC_FILENAME_MAX {
            return 0;
        }
        if len == 0 {
            add_flag(h, flags::FILENAME);
            return 0;
        }
        // SAFETY: `data` has room for EXEC_FILENAME_MAX bytes at its start;
        // the source is inside the tracepoint record and read through
        // `bpf_probe_read_kernel`.
        let read = unsafe {
            bpf_probe_read_kernel(
                data.cast(),
                len as u32,
                (ctx.as_ptr() as *const u8).add(offset).cast(),
            )
        };
        if read != 0 {
            return 0;
        }
        add_flag(h, flags::FILENAME);
        if full > EXEC_FILENAME_MAX {
            add_flag(h, flags::FILENAME_CUT);
        }
        len
    }

    /// Copies the argument area (`mm->arg_start..arg_end`) into `data`
    /// after the file name; sets `args_size` and returns the bytes copied.
    /// On any failure nothing is kept: `args_size` and the length stay 0.
    fn args(task: *const c_void, h: &mut ExecHeader, data: *mut u8) -> usize {
        // The offset is the file name length as stored in the header,
        // checked against its maximum here: the 5.15 verifier (Ubuntu
        // 22.04, P1.3.7) needs the bound on the pointer arithmetic to be
        // one it can see, and the compiler cannot drop a volatile read.
        // SAFETY: plain read of a header field written above.
        let after = unsafe { core::ptr::read_volatile(&h.filename_len) } as usize;
        let mut a = Args::default();
        // SAFETY: as in `task_fields`.
        if unsafe { am_exec_args(task, &mut a) } != 0 || a.end < a.start {
            return 0;
        }
        let size = a.end - a.start;
        let len = if size > EXEC_ARGS_MAX as u64 {
            EXEC_ARGS_MAX
        } else {
            size as usize
        };
        if after > EXEC_FILENAME_MAX {
            return 0;
        }
        if len > 0 {
            // SAFETY: `data` has room for EXEC_FILENAME_MAX +
            // EXEC_ARGS_MAX bytes and `after` and `len` are within those
            // bounds; the source is this task's own argument area, read
            // through `bpf_probe_read_user`, which fails safely (for
            // example on a page not present) instead of faulting.
            let read = unsafe {
                bpf_probe_read_user(
                    data.add(after).cast(),
                    len as u32,
                    a.start as usize as *const c_void,
                )
            };
            if read != 0 {
                return 0;
            }
        }
        h.args_size = if size > u64::from(u32::MAX) {
            u32::MAX
        } else {
            size as u32
        };
        add_flag(h, flags::ARGS);
        if size > EXEC_ARGS_MAX as u64 {
            add_flag(h, flags::ARGS_CUT);
        }
        len
    }

    /// Adds one to `LIFECYCLE_COUNTS[index]` on this CPU.
    fn count(index: u32) {
        if let Some(n) = LIFECYCLE_COUNTS.get_ptr_mut(index) {
            // SAFETY: every `counts` index exists and the per-CPU slot is
            // only touched on this CPU; each program writes only its own
            // indexes.
            unsafe { crate::atomic::count(n) };
        }
    }

    /// A lifecycle record of `kind` for the current task: everything but
    /// the kind's own fields.
    fn lifecycle_record(kind: u32) -> LifecycleRecord {
        let pid_tgid = bpf_get_current_pid_tgid();
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind,
            // SAFETY: helper without arguments.
            ktime_boot_ns: unsafe { bpf_ktime_get_boot_ns() },
            tgid: (pid_tgid >> 32) as u32,
            pid: pid_tgid as u32,
            ..LifecycleRecord::default()
        }
    }

    /// Sends one lifecycle record, or counts it under `lost`.
    fn send(r: &LifecycleRecord, lost: u32) {
        if EXEC_RECORDS.output(r, 0).is_err() {
            count(lost);
        }
    }

    #[raw_tracepoint(tracepoint = "sched_process_fork")]
    pub fn sched_process_fork(ctx: RawTracePointContext) -> u32 {
        // TP_PROTO(struct task_struct *parent, struct task_struct *child)
        // (include/trace/events/sched.h); the parent is `current`.
        let child = ctx.arg::<u64>(1) as usize as *const c_void;
        // SAFETY: helper without arguments.
        let task = unsafe { bpf_get_current_task() } as usize as *const c_void;
        let mut r = lifecycle_record(KIND_FORK);
        let mut f = 0;
        // SAFETY (every shim call in this function): `task` and `child`
        // are task addresses the shim only reads through
        // `bpf_probe_read_kernel`; each output is valid writable storage
        // of the layout the shim expects, used only when the call
        // returned 0.
        let mut ids = Ids::default();
        if unsafe { am_fork_ids(child, &mut ids) } == 0 {
            if ids.pid != ids.tgid {
                count(counts::FORK_THREAD);
                return 0;
            }
            let mut start = 0;
            if unsafe { am_exec_start(child, &mut start) } == 0 {
                (r.child_tgid, r.child_pid) = (ids.tgid, ids.pid);
                r.child_start_boottime_ns = start;
                f |= lifecycle::flags::CHILD;
            }
        }
        let mut start = 0;
        if unsafe { am_exec_start(task, &mut start) } == 0 {
            r.start_boottime_ns = start;
            f |= lifecycle::flags::START;
        }
        let mut parent = Parent::default();
        if unsafe { am_exec_parent(child, &mut parent) } == 0 {
            r.child_parent_tgid = parent.tgid;
            r.child_parent_start_boottime_ns = parent.start_boottime;
            f |= lifecycle::flags::CHILD_PARENT;
        }
        r.flags = f;
        send(&r, counts::FORK_OUTPUT);
        0
    }

    #[tracepoint(category = "sched", name = "sched_process_exit")]
    pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
        // The exiting task is `current`; the tracepoint's arguments are
        // not read (they gained `group_dead` in recent mainline).
        // SAFETY: helper without arguments.
        let task = unsafe { bpf_get_current_task() } as usize as *const c_void;
        let mut r = lifecycle_record(KIND_EXIT);
        let mut f = 0;
        // SAFETY (every shim call in this function): as in
        // `sched_process_fork`.
        let mut live = 0;
        if unsafe { am_exit_live(task, &mut live) } == 0 {
            if live > 0 {
                count(counts::EXIT_THREAD);
                return 0;
            }
            // A negative count is impossible; it stays unread.
            if live == 0 {
                f |= lifecycle::flags::LIVE;
            }
        }
        let mut start = 0;
        if unsafe { am_exec_start(task, &mut start) } == 0 {
            r.start_boottime_ns = start;
            f |= lifecycle::flags::START;
        }
        let mut s = ExitStatus::default();
        if unsafe { am_exit_status(task, &mut s) } == 0 {
            r.exit_code = s.exit_code as u32;
            r.group_exit_code = s.group_exit_code as u32;
            r.signal_flags = s.signal_flags;
            f |= lifecycle::flags::STATUS;
        }
        // The last thread is not the leader: the leader exited earlier, and
        // its code is final only once it is a zombie.
        let mut leader = Leader::default();
        if f & lifecycle::flags::LIVE != 0
            && r.pid != r.tgid
            && unsafe { am_exit_leader(task, &mut leader) } == 0
            && leader.exit_state == EXIT_ZOMBIE
        {
            r.leader_exit_code = leader.exit_code as u32;
            f |= lifecycle::flags::LEADER_STATUS;
        }
        r.flags = f;
        send(&r, counts::EXIT_OUTPUT);
        0
    }

    #[raw_tracepoint(tracepoint = "inet_sock_set_state")]
    pub fn inet_sock_set_state(ctx: RawTracePointContext) -> u32 {
        // TP_PROTO(const struct sock *sk, const int oldstate, const int
        // newstate) (include/trace/events/sock.h).
        let key = ctx.arg::<u64>(0);
        let old = ctx.arg::<i32>(1);
        let new = ctx.arg::<i32>(2);
        if new != SYN_SENT {
            flow_transition(key, old, new);
            return 0;
        }
        // Even a filtered, unreadable or dropped attempt supersedes any
        // stale entry at this address.
        if FLOW_STATE.remove(&key).is_ok() {
            flow_count(flow_counts::MISSED);
        }
        let observed = read_connect(key);
        let sent = match observed {
            Ok(Some((record, _))) => send_connect(key, old, record),
            Ok(None) => Ok(()),
            Err(index) => Err(index),
        };
        if let Err(index) = sent {
            if let Some(n) = CONNECT_COUNTS.get_ptr_mut(index) {
                // SAFETY: every `connect::counts` index exists and the
                // per-CPU slot is only touched by this program on this CPU.
                unsafe { crate::atomic::count(n) };
            }
        }
        // Independent admission, after the legacy ring and FLOW_STATE. Only
        // this invocation can supply the optional record's timestamp.
        tcp::attempt(key, old, observed);
        0
    }

    /// Other protocols are ignored. Keep the caller flags for the optional
    /// stream's stricter worker filter without changing the connect ABI.
    #[inline(always)]
    fn read_connect(key: u64) -> Result<Option<(ConnectRecord, u32)>, u32> {
        use connect::counts;
        let sock = key as usize as *const c_void;
        // SAFETY (every shim call in this function): `sock` and `task` are
        // kernel addresses the shim only reads through
        // `bpf_probe_read_kernel`; each output is valid writable storage
        // of the layout the shim expects, used only when the call
        // returned 0.
        let mut peer = Peer::default();
        if unsafe { am_sock_peer(sock, &mut peer) } != 0 {
            return Err(counts::UNREADABLE);
        }
        if peer.protocol != IPPROTO_TCP {
            return Ok(None);
        }
        // TCP enters SYN_SENT only in the context of the task that
        // connects, which is a process unless it is a kernel thread.
        // SAFETY: helper without arguments.
        let task = unsafe { bpf_get_current_task() } as usize as *const c_void;
        let mut task_flags = 0;
        let mut start = 0;
        if unsafe { am_task_flags(task, &mut task_flags) } != 0 {
            return Err(counts::UNREADABLE);
        }
        if task_flags & PF_KTHREAD != 0 {
            return Err(counts::KERNEL_THREAD);
        }
        if unsafe { am_exec_start(task, &mut start) } != 0 {
            return Err(counts::UNREADABLE);
        }
        let remote_addr = peer_addr(sock, &peer).ok_or(counts::UNREADABLE)?;
        let pid_tgid = bpf_get_current_pid_tgid();
        let r = ConnectRecord {
            abi: CONNECT_ABI,
            family: peer.family,
            remote_port: u16::from_be(peer.port),
            // SAFETY: helper without arguments.
            ktime_boot_ns: unsafe { bpf_ktime_get_boot_ns() },
            start_boottime_ns: start,
            tgid: (pid_tgid >> 32) as u32,
            pid: pid_tgid as u32,
            remote_addr,
        };
        Ok(Some((r, task_flags)))
    }

    #[inline(always)]
    fn send_connect(key: u64, old: i32, r: ConnectRecord) -> Result<(), u32> {
        use connect::counts;
        let sock = key as usize as *const c_void;
        if EXEC_RECORDS.query(BPF_RB_AVAIL_DATA) > CONNECT_RING_SHARE {
            return Err(counts::OUTPUT);
        }
        EXEC_RECORDS.output(&r, 0).map_err(|_| counts::OUTPUT)?;
        let mut socket = 0;
        // SAFETY: the shim only probe-reads the socket into writable storage.
        if old != CLOSE || unsafe { am_flow_socket(sock, &mut socket) } != 0 || socket == 0 {
            flow_count(flow_counts::INVALID);
        } else if FLOW_STATE
            .insert(&key, &Tracked::new(r, socket), 0)
            .is_err()
        {
            flow_count(flow_counts::MISSED);
        }
        Ok(())
    }

    #[inline(always)]
    fn peer_addr(sock: *const c_void, peer: &Peer) -> Option<[u8; 16]> {
        let mut addr = [0; 16];
        match peer.family {
            AF_INET => addr[..4].copy_from_slice(&peer.addr4),
            AF_INET6 => {
                // SAFETY: the shim only probe-reads the address into `addr`.
                if unsafe { am_sock_peer6(sock, &mut addr) } != 0 {
                    return None;
                }
            }
            _ => return None,
        }
        Some(addr)
    }

    #[inline(always)]
    fn flow_count(index: u32) {
        if let Some(n) = FLOW_COUNTS.get_ptr_mut(index) {
            // SAFETY: this program's per-CPU slot at a flow_counts index.
            unsafe { crate::atomic::count(n) };
        }
    }

    #[inline(always)]
    fn flow_transition(key: u64, old: i32, new: i32) {
        let sock = key as usize as *const c_void;
        let mut peer = Peer::default();
        // SAFETY (every shim call here): the tracepoint's sock is only
        // probe-read into writable storage, discarded on read error.
        let Some(ptr) = FLOW_STATE.get_ptr(&key) else {
            // Only SYN_SENT identifies an untracked outgoing attempt.
            if old == SYN_SENT
                && unsafe { am_sock_peer(sock, &mut peer) } == 0
                && peer.protocol == IPPROTO_TCP
            {
                flow_count(flow_counts::MISSED);
            }
            return;
        };
        // Unlike TCP_STATE an LRU can recycle the slot for an unrelated
        // key during the read. Never dereference it directly. Only this
        // sock's serialized SYN_SENT can insert its key; a second lookup
        // after the copy detects eviction. The mutation must succeed too.
        // SAFETY: probe-read the fixed-size integer record into the stack.
        let Ok(mut tracked) = (unsafe { aya_ebpf::helpers::bpf_probe_read_kernel(ptr) }) else {
            return flow_count(flow_counts::INVALID);
        };
        if FLOW_STATE.get_ptr(&key).is_none() {
            return flow_count(flow_counts::MISSED);
        }
        let mut socket = 0;
        // SAFETY: helper without arguments.
        let now = unsafe { bpf_ktime_get_boot_ns() };
        let step = if unsafe { am_sock_peer(sock, &mut peer) } == 0
            && peer.protocol == IPPROTO_TCP
            && peer_addr(sock, &peer)
                .is_some_and(|addr| tracked.same_peer(peer.family, u16::from_be(peer.port), addr))
            && unsafe { am_flow_socket(sock, &mut socket) } == 0
        {
            tracked.advance(old, new, socket, now)
        } else {
            Step::Invalid
        };
        let mut flags = 0;
        match step {
            Step::Invalid => {
                let _ = FLOW_STATE.remove(&key);
                flow_count(flow_counts::INVALID);
                return;
            }
            Step::Keep | Step::Established => {
                // BPF_EXIST: do not recreate an evicted attempt.
                if FLOW_STATE.insert(&key, &tracked, 2).is_err() {
                    let _ = FLOW_STATE.remove(&key);
                    flow_count(flow_counts::MISSED);
                    return;
                }
                if step == Step::Keep {
                    return;
                }
            }
            Step::Closed | Step::Failed => {
                if FLOW_STATE.remove(&key).is_err() {
                    flow_count(flow_counts::MISSED);
                    return;
                }
                flags = FLOW_CLOSED;
                if step == Step::Failed {
                    flags |= FLOW_FAILED;
                }
            }
        }
        let mut event = FlowRecord {
            attempt: tracked.attempt,
            at_ns: now,
            established_ns: tracked.established_ns,
            flags,
            ..FlowRecord::default()
        };
        if flags & FLOW_CLOSED != 0 {
            let (mut sent, mut received) = (0, 0);
            if unsafe { am_tcp_bytes(sock, &mut sent, &mut received) } == 0 {
                event.sent = sent;
                event.received = received;
                event.flags |= FLOW_BYTES;
            } else {
                flow_count(flow_counts::INVALID);
            }
        }
        if FLOW_EVENTS.output(&event.to_bytes(), 0).is_err() {
            flow_count(flow_counts::LOST);
        }
    }

    mod tcp {
        include!("tcp_sensor.rs");
    }

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        loop {}
    }
}
