//! P1.1.1 spike: read-only exec telemetry on the `sched/sched_process_exec`
//! tracepoint. Task fields whose offsets differ between kernels are read by
//! the CO-RE C shim in `shim/exec_task.c` (ADR-0010); the rest comes from
//! BPF helpers. Records go to the `EXEC_EVENTS` ring buffer; a full ring
//! drops the record and counts it in `EXEC_DROPS`. Audit only: the program
//! never changes what the task does.
//!
//! Built for `bpfel-unknown-none` by `scripts/ebpf-build.sh`. Field meanings,
//! namespaces and the raw start time: `ExecEvent` in `src/lib.rs`. On the host
//! this binary is an empty stub so `cargo build --workspace` still works.
#![cfg_attr(target_arch = "bpf", no_std, no_main)]
// The eBPF boundary (AGENTS.md section 9): helper calls, the shim call and
// the generated program entry are `unsafe`.
#![cfg_attr(target_arch = "bpf", allow(unsafe_code))]

#[cfg(not(target_arch = "bpf"))]
fn main() {}

#[cfg(target_arch = "bpf")]
mod program {
    use antimalware_sensor_linux_ebpf::ExecEvent;
    use aya_ebpf::{
        helpers::{
            bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
            generated::bpf_get_current_task,
        },
        macros::{map, tracepoint},
        maps::{PerCpuArray, RingBuf},
        programs::TracePointContext,
    };
    use core::ffi::c_void;

    /// Mirrors `struct am_exec_task` in `shim/exec_task.c`.
    #[repr(C)]
    struct ExecTask {
        start_boottime: u64,
        ppid: u32,
    }

    unsafe extern "C" {
        /// CO-RE reads of `task->group_leader->start_boottime` and
        /// `task->real_parent->tgid`; 0 or a negative error.
        fn am_read_exec_task(task: *const c_void, out: *mut ExecTask) -> i32;
    }

    #[unsafe(link_section = "license")]
    #[unsafe(no_mangle)]
    static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

    #[map]
    static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

    #[map]
    static EXEC_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

    #[tracepoint]
    pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
        let Some(mut entry) = EXEC_EVENTS.reserve::<ExecEvent>(0) else {
            if let Some(drops) = EXEC_DROPS.get_ptr_mut(0) {
                // SAFETY: index 0 exists and the per-CPU slot is only
                // touched by this program on this CPU.
                unsafe { *drops += 1 };
            }
            return 0;
        };
        let mut task = ExecTask {
            start_boottime: 0,
            ppid: 0,
        };
        // SAFETY: at `sched_process_exec` the current task is the one that
        // exec'd; `bpf_get_current_task` returns its kernel address, which
        // the shim only reads through `bpf_probe_read_kernel`. `task` is
        // valid writable storage of the layout the shim expects.
        let read_status = unsafe {
            let current = bpf_get_current_task() as usize as *const c_void;
            am_read_exec_task(current, &mut task)
        };
        if read_status != 0 {
            task = ExecTask {
                start_boottime: 0,
                ppid: 0,
            };
        }
        let pid_tgid = bpf_get_current_pid_tgid();
        let uid_gid = bpf_get_current_uid_gid();
        entry.write(ExecEvent {
            start_boottime_ns: task.start_boottime,
            tgid: (pid_tgid >> 32) as u32,
            pid: pid_tgid as u32,
            ppid: task.ppid,
            uid: uid_gid as u32,
            read_status,
            pad: 0,
            comm: bpf_get_current_comm().unwrap_or([0; 16]),
        });
        entry.submit(0);
        0
    }

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        loop {}
    }
}
