//! Fexit keeps arguments and return value together. No task-pairing table,
//! socket inventory, packet data, or request to enter promiscuous mode.

use core::ffi::c_void;

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid,
        generated::{bpf_get_current_task, bpf_get_func_arg_cnt, bpf_ktime_get_boot_ns},
    },
    macros::{fexit, map},
    maps::{Array, PerCpuArray, RingBuf},
    programs::FExitContext,
};
use syte_sensor_linux_ebpf::raw::{OPEN, RAW_ABI, RawRecord, counts, socket, transition};

/// Slot 0: host netns (zero disables both hooks). Slot 1: agent tgid.
#[map]
static RAW_POLICY: Array<u32> = Array::with_max_entries(2, 0);
#[map]
static RAW_EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);
#[map]
static RAW_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(counts::LEN, 0);

#[repr(C)]
#[derive(Default)]
struct Promisc {
    netns: u32,
    references: u32,
    flags: u32,
}

unsafe extern "C" {
    fn am_task_flags(task: *const c_void, out: *mut u32) -> i32;
    fn am_exec_start(task: *const c_void, out: *mut u64) -> i32;
    fn am_raw_netns(task: *const c_void, out: *mut u32) -> i32;
    fn am_promisc_state(dev: *const c_void, out: *mut Promisc) -> i32;
    fn am_promisc_name(dev: *const c_void, out: *mut [u8; 16]) -> i32;
}

#[inline(always)]
fn lost(index: u32) -> i32 {
    if let Some(slot) = RAW_COUNTS.get_ptr_mut(index) {
        // SAFETY: initialized and aligned per-CPU counter slot.
        unsafe { crate::atomic::count(slot) };
    }
    0
}

#[inline(always)]
fn publish(mut record: RawRecord) -> i32 {
    record.abi = RAW_ABI;
    // SAFETY: the boot clock helper takes no arguments.
    record.at_ns = unsafe { bpf_ktime_get_boot_ns() };
    if RAW_EVENTS.output(&record, 0).is_err() {
        return lost(counts::OUTPUT);
    }
    0
}

#[fexit(function = "__sys_socket")]
pub fn raw_open(ctx: FExitContext) -> i32 {
    let host = RAW_POLICY.get(0).copied().unwrap_or(0);
    if host == 0 {
        return 0;
    }
    // SAFETY: current fexit frame; do not interpret another argument as fd.
    if unsafe { bpf_get_func_arg_cnt(ctx.as_ptr()) } != 3 {
        return lost(counts::UNREADABLE);
    }
    let Some((family, protocol)) = socket(ctx.arg(0), ctx.arg(1), ctx.arg(2), ctx.arg(3)) else {
        return 0;
    };
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if RAW_POLICY
        .get(1)
        .is_none_or(|&agent| agent == 0 || agent == tgid)
    {
        return 0;
    }
    let mut flags = 0;
    let mut netns = 0;
    let mut start_boottime_ns = 0;
    // SAFETY: current task from the tracing helper. CO-RE reads only into
    // writable scalars, never following a pointer supplied by userspace.
    unsafe {
        let task = bpf_get_current_task() as *const c_void;
        if am_raw_netns(task, &mut netns) != 0 || netns == 0 {
            return lost(counts::UNREADABLE);
        }
        if netns != host {
            return 0;
        }
        if am_task_flags(task, &mut flags) != 0 {
            return lost(counts::UNREADABLE);
        }
        if syte_sensor_linux_ebpf::network_worker(flags) {
            return 0;
        }
        if tgid == 0 || am_exec_start(task, &mut start_boottime_ns) != 0 || start_boottime_ns == 0 {
            return lost(counts::UNREADABLE);
        }
    }
    publish(RawRecord {
        operation: OPEN,
        family,
        protocol,
        tgid,
        start_boottime_ns,
        ..RawRecord::default()
    })
}

#[fexit(function = "__dev_set_promiscuity")]
pub fn raw_promisc(ctx: FExitContext) -> i32 {
    let host = RAW_POLICY.get(0).copied().unwrap_or(0);
    if host == 0 {
        return 0;
    }
    // SAFETY: current fexit frame: device, increment, notify, then result.
    if unsafe { bpf_get_func_arg_cnt(ctx.as_ptr()) } != 3 {
        return lost(counts::UNREADABLE);
    }
    let result = ctx.arg::<i32>(3);
    if result != 0 {
        return 0;
    }
    let dev = ctx.arg::<*const c_void>(0);
    let mut state = Promisc::default();
    // SAFETY: device argument of the completed call, still under the
    // caller's device lock. CO-RE probe reads into the matching C layout.
    if unsafe { am_promisc_state(dev, &mut state) } != 0 || state.netns == 0 {
        return lost(counts::UNREADABLE);
    }
    if state.netns != host {
        return 0;
    }
    let Some(operation) = transition(result, ctx.arg(1), state.references, state.flags) else {
        return 0;
    };
    let mut record = RawRecord {
        operation,
        ..RawRecord::default()
    };
    // SAFETY: same device, bounded NUL-terminated IFNAMSIZ probe read.
    if unsafe { am_promisc_name(dev, &mut record.interface) } <= 1 {
        return lost(counts::UNREADABLE);
    }
    publish(record)
}
