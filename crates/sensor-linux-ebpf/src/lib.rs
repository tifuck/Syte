//! Kernel-side eBPF programs (`aya-ebpf`, no_std) with small C shims for
//! CO-RE kernel-struct reads (ADR-0010).
//!
//! This library holds the record layouts shared by the eBPF programs (built
//! for `bpfel-unknown-none`) and the userspace reader (built for the host).
//! It has no dependencies, so the host build never compiles `aya-ebpf`.
//!
//! - [`ExecEvent`]: the P1.1.1 spike record, kept for its VM check.
//! - [`exec`]: the production exec record (P1.3.1).
//! - [`lifecycle`]: the fork and exit record (P1.3.2).
//! - [`connect`]: the TCP connect record (P2.2.1).
//! - [`raw`]: opt-in raw socket creation and promiscuous mode transitions.
//! - [`tcp`]: optional TCP lifetime observations.
//! - [`udp`]: opt-in UDP socket operations, separate from packet samples.
#![cfg_attr(not(test), no_std)]

pub mod connect;
pub mod exec;
pub mod lifecycle;
pub mod raw;
pub mod tcp;
pub mod udp;

use core::mem::{offset_of, size_of};

/// Linux task flags (include/linux/sched.h). Never substitute an executing
/// kernel or io_uring worker for an unobserved submitting task.
#[cfg(any(test, target_arch = "bpf"))]
#[inline(always)]
pub fn network_worker(flags: u32) -> bool {
    const PF_KTHREAD: u32 = 0x0020_0000;
    const PF_IO_WORKER: u32 = 0x10;
    flags & (PF_KTHREAD | PF_IO_WORKER) != 0
}

#[test]
fn operation_caller_is_checked_independently_of_an_earlier_worker() {
    let callers = [0, 0x10, 0x0020_0000, 0x0020_0010, 0].map(network_worker);
    assert_eq!(callers, [false, true, true, true, false]);
}

/// One `sched_process_exec` record of the P1.1.1 spike, as written to the
/// ring buffer by the `exec-spike` program.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecEvent {
    /// `task->group_leader->start_boottime`, raw nanoseconds since boot
    /// (`CLOCK_BOOTTIME`), read through the CO-RE shim. Not the process-key
    /// start time: userspace truncates it to 10 ms ticks (LINUX-SENSORS.md,
    /// "Process-key start time").
    pub start_boottime_ns: u64,
    /// Thread group id (process id) from `bpf_get_current_pid_tgid`, as seen
    /// from the initial pid namespace.
    pub tgid: u32,
    /// Thread id from `bpf_get_current_pid_tgid`, initial pid namespace.
    pub pid: u32,
    /// `task->real_parent->tgid`, read through the CO-RE shim: the parent's
    /// process id in the initial pid namespace.
    pub ppid: u32,
    /// Real uid (`cred->uid`) from `bpf_get_current_uid_gid`, mapped into
    /// the initial user namespace, after the exec's credential changes. A
    /// set-user-id exec changes the effective uid, which is not recorded.
    pub uid: u32,
    /// 0, or the negative error of the first shim read that failed; the
    /// shim fields are 0 then.
    pub read_status: i32,
    /// Always 0; keeps the layout explicit.
    pub pad: u32,
    /// `comm` after the exec, NUL-padded.
    pub comm: [u8; 16],
}

const _: () = assert!(size_of::<ExecEvent>() == ExecEvent::SIZE);

impl ExecEvent {
    /// Size of one record in the ring buffer.
    pub const SIZE: usize = 48;

    /// Decodes one ring buffer record. `None` unless `bytes` is exactly one
    /// record. Host byte order: the record never leaves the host.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; Self::SIZE] = bytes.try_into().ok()?;
        let u32_at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let s = offset_of!(Self, start_boottime_ns);
        let mut start = [0; 8];
        start.copy_from_slice(&b[s..s + 8]);
        let c = offset_of!(Self, comm);
        let mut comm = [0; 16];
        comm.copy_from_slice(&b[c..c + 16]);
        Some(Self {
            start_boottime_ns: u64::from_ne_bytes(start),
            tgid: u32_at(offset_of!(Self, tgid)),
            pid: u32_at(offset_of!(Self, pid)),
            ppid: u32_at(offset_of!(Self, ppid)),
            uid: u32_at(offset_of!(Self, uid)),
            read_status: i32::from_ne_bytes(u32_at(offset_of!(Self, read_status)).to_ne_bytes()),
            pad: u32_at(offset_of!(Self, pad)),
            comm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buf: &mut [u8], at: usize, v: &[u8]) {
        buf[at..at + v.len()].copy_from_slice(v);
    }

    #[test]
    fn decodes_every_field_at_its_offset() {
        let mut b = [0u8; ExecEvent::SIZE];
        put(
            &mut b,
            offset_of!(ExecEvent, start_boottime_ns),
            &0x0102_0304_0506_0708u64.to_ne_bytes(),
        );
        put(&mut b, offset_of!(ExecEvent, tgid), &11u32.to_ne_bytes());
        put(&mut b, offset_of!(ExecEvent, pid), &12u32.to_ne_bytes());
        put(&mut b, offset_of!(ExecEvent, ppid), &13u32.to_ne_bytes());
        put(&mut b, offset_of!(ExecEvent, uid), &14u32.to_ne_bytes());
        put(
            &mut b,
            offset_of!(ExecEvent, read_status),
            &(-14i32).to_ne_bytes(),
        );
        put(&mut b, offset_of!(ExecEvent, pad), &15u32.to_ne_bytes());
        put(
            &mut b,
            offset_of!(ExecEvent, comm),
            b"true\0\0\0\0\0\0\0\0\0\0\0x",
        );
        let e = ExecEvent::from_bytes(&b);
        assert_eq!(
            e,
            Some(ExecEvent {
                start_boottime_ns: 0x0102_0304_0506_0708,
                tgid: 11,
                pid: 12,
                ppid: 13,
                uid: 14,
                read_status: -14,
                pad: 15,
                comm: *b"true\0\0\0\0\0\0\0\0\0\0\0x",
            })
        );
    }

    #[test]
    fn refuses_a_record_of_another_size() {
        assert_eq!(ExecEvent::from_bytes(&[0; ExecEvent::SIZE - 1]), None);
        assert_eq!(ExecEvent::from_bytes(&[0; ExecEvent::SIZE + 1]), None);
        assert_eq!(ExecEvent::from_bytes(&[]), None);
    }
}
