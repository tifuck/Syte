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
//! Built for `bpfel-unknown-none` by `scripts/ebpf-build.sh`. On the host
//! this binary is an empty stub so `cargo build --workspace` still works.
#![cfg_attr(target_arch = "bpf", no_std, no_main)]
// The eBPF boundary (AGENTS.md section 9): helper calls, the shim calls,
// raw scratch-buffer access and the generated program entry are `unsafe`.
#![cfg_attr(target_arch = "bpf", allow(unsafe_code))]

#[cfg(not(target_arch = "bpf"))]
fn main() {}

#[cfg(target_arch = "bpf")]
mod program {
    use antimalware_sensor_linux_ebpf::exec::{
        EXEC_ABI, EXEC_ARGS_MAX, EXEC_FILENAME_MAX, EXEC_HEADER_SIZE, EXEC_RECORD_MAX_SIZE,
        ExecHeader, flags,
    };
    use aya_ebpf::{
        EbpfContext,
        helpers::{
            bpf_get_current_comm, bpf_get_current_pid_tgid,
            generated::{
                bpf_get_current_cgroup_id, bpf_get_current_task, bpf_ktime_get_boot_ns,
                bpf_probe_read_kernel, bpf_probe_read_user,
            },
        },
        macros::{map, tracepoint},
        maps::{PerCpuArray, RingBuf},
        programs::TracePointContext,
    };
    use core::ffi::c_void;
    use core::mem::size_of;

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
    static EXEC_RECORDS: RingBuf = RingBuf::with_byte_size(4 << 20, 0);

    /// Records not sent, per CPU: [`DROP_OUTPUT`] and [`DROP_INTERNAL`].
    #[map]
    static EXEC_RECORD_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

    /// `EXEC_RECORD_DROPS` index: the ring refused the record.
    const DROP_OUTPUT: u32 = 0;
    /// `EXEC_RECORD_DROPS` index: the record could not be assembled.
    const DROP_INTERNAL: u32 = 1;

    #[map]
    static EXEC_SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

    #[tracepoint]
    pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
        if let Err(index) = record(&ctx) {
            if let Some(drops) = EXEC_RECORD_DROPS.get_ptr_mut(index) {
                // SAFETY: both indexes exist and the per-CPU slot is only
                // touched by this program on this CPU.
                unsafe { *drops += 1 };
            }
        }
        0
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
        let mut f = 0;

        task_fields(task, h, &mut f);
        if let Ok(comm) = bpf_get_current_comm() {
            h.comm = comm;
            f |= flags::COMM;
        }
        // SAFETY: as above. The helper cannot fail.
        h.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        f |= flags::CGROUP;
        stdio(task, h, &mut f);

        let filename_len = filename(ctx, data, &mut f);
        h.filename_len = filename_len as u16;
        let args_len = args(task, h, data, filename_len, &mut f);
        h.args_len = args_len as u16;
        h.flags = f;

        let len = EXEC_HEADER_SIZE + filename_len + args_len;
        if len > EXEC_RECORD_MAX_SIZE {
            return Err(DROP_INTERNAL);
        }
        // SAFETY: `scratch` points at EXEC_RECORD_MAX_SIZE bytes, of which
        // the first `len` were written by this call.
        let bytes = unsafe { core::slice::from_raw_parts(scratch as *const u8, len) };
        EXEC_RECORDS.output(bytes, 0).map_err(|_| DROP_OUTPUT)
    }

    /// Start time, parent, credentials, exe identity, session and terminal.
    fn task_fields(task: *const c_void, h: &mut ExecHeader, f: &mut u32) {
        // SAFETY (every shim call in this function): `task` is the current
        // task's address, which the shim only reads through
        // `bpf_probe_read_kernel`; each output is valid writable storage of
        // the layout the shim expects, and is used only when the call
        // returned 0.
        let mut start = 0;
        if unsafe { am_exec_start(task, &mut start) } == 0 {
            h.start_boottime_ns = start;
            *f |= flags::START;
        }
        let mut parent = Parent::default();
        if unsafe { am_exec_parent(task, &mut parent) } == 0 {
            h.ppid = parent.tgid;
            h.parent_start_boottime_ns = parent.start_boottime;
            *f |= flags::PARENT;
        }
        let mut c = Creds::default();
        if unsafe { am_exec_creds(task, &mut c) } == 0 {
            (h.uid, h.euid, h.suid, h.fsuid) = (c.uid, c.euid, c.suid, c.fsuid);
            (h.gid, h.egid, h.sgid, h.fsgid) = (c.gid, c.egid, c.sgid, c.fsgid);
            h.cap_inheritable = c.cap_inheritable;
            h.cap_permitted = c.cap_permitted;
            h.cap_effective = c.cap_effective;
            h.cap_ambient = c.cap_ambient;
            *f |= flags::CREDS | flags::CAPS;
        }
        let mut exe = Exe::default();
        if unsafe { am_exec_exe(task, &mut exe) } == 0 {
            (h.exe_ino, h.exe_dev, h.exe_nlink) = (exe.ino, exe.dev, exe.nlink);
            // Magic numbers are 32-bit values in an unsigned long.
            h.exe_magic = exe.magic as u32;
            *f |= flags::EXE;
            let mut stat_dev = 0;
            if h.exe_magic == BTRFS_SUPER_MAGIC
                && unsafe { am_exec_exe_btrfs_dev(task, &mut stat_dev) } == 0
                && stat_dev != 0
            {
                h.exe_stat_dev = stat_dev;
                *f |= flags::EXE_STAT_DEV;
            }
        }
        let mut sid = 0;
        if unsafe { am_exec_sid(task, &mut sid) } == 0 {
            h.sid = sid;
            *f |= flags::SID;
        }
        let mut tty = 0;
        if unsafe { am_exec_tty(task, &mut tty) } != 0 {
            return;
        }
        *f |= flags::TTY_KNOWN;
        if tty == 0 {
            return;
        }
        *f |= flags::HAS_TTY;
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
                *f |= flags::TTY_DEV;
            }
        }
    }

    /// Descriptors 0, 1 and 2: open (with mode, device and, for a socket,
    /// family), closed, or not readable.
    fn stdio(task: *const c_void, h: &mut ExecHeader, f: &mut u32) {
        let mut table = FdTable::default();
        // SAFETY: as in `task_fields`.
        if unsafe { am_exec_fdtable(task, &mut table) } != 0 {
            return;
        }
        *f |= flags::STDIO_READ;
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
                *f |= flags::STDIO_FAILED << fd;
                continue;
            }
            if file == 0 {
                continue; // Closed.
            }
            let mut open = File::default();
            // SAFETY: as in `task_fields`; `file` is a nonzero kernel
            // address from the descriptor array.
            if unsafe { am_exec_file(file as usize as *const c_void, &mut open) } != 0 {
                *f |= flags::STDIO_FAILED << fd;
                continue;
            }
            let i = fd as usize;
            h.stdio_mode[i] = open.mode;
            h.stdio_rdev[i] = open.rdev;
            *f |= flags::STDIO_OPEN << fd;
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
    fn filename(ctx: &TracePointContext, data: *mut u8, f: &mut u32) -> usize {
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
            *f |= flags::FILENAME;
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
        *f |= flags::FILENAME;
        if full > EXEC_FILENAME_MAX {
            *f |= flags::FILENAME_CUT;
        }
        len
    }

    /// Copies the argument area (`mm->arg_start..arg_end`) into `data`
    /// after the file name; sets `args_size` and returns the bytes copied.
    /// On any failure nothing is kept: `args_size` and the length stay 0.
    fn args(
        task: *const c_void,
        h: &mut ExecHeader,
        data: *mut u8,
        after: usize,
        f: &mut u32,
    ) -> usize {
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
        if after > EXEC_FILENAME_MAX || len > EXEC_ARGS_MAX {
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
        *f |= flags::ARGS;
        if size > EXEC_ARGS_MAX as u64 {
            *f |= flags::ARGS_CUT;
        }
        len
    }

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        loop {}
    }
}
