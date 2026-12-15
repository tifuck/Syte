//! The process lifecycle record (P1.3.2): what the fork and exit programs
//! write for one process creation or one process death, and its decoder for
//! the host.
//!
//! Both programs share the exec program's ring buffer, so the reader sees
//! fork, exec and exit records in the order the kernel reserved them: the
//! fork record is reserved before the child is first woken
//! (`kernel_clone`), so it always precedes the child's own exec and exit
//! records. A record is one fixed-size [`LifecycleRecord`]; its first word
//! is [`LIFECYCLE_ABI`], a value no exec layout version uses (exec versions
//! stay below `1 << 16`), so the reader tells the two apart by that word.
//!
//! A fork that creates a thread and the exit of a thread that is not the
//! last of its process are filtered by the programs before the ring and
//! counted ([`counts`]); only records whose thread status could not be read
//! reach the reader as such.
//!
//! Every value the program could not read is marked missing by a clear bit
//! in [`LifecycleRecord::flags`] and is 0 in the record; 0 is never a
//! sentinel for missing. Fields of the other kind are always 0. Host byte
//! order; the record never leaves the host. [`LifecycleRecord::decode`]
//! checks only that the record is self-consistent; what the values mean
//! (thread or process, which exit status) is the host's business.

use core::mem::{offset_of, size_of};

/// Version and family of this layout: family 1 (lifecycle) in the high 16
/// bits, version 1 in the low 16 bits. The program writes it as the first
/// word of every record; the decoder refuses any other value.
pub const LIFECYCLE_ABI: u32 = (1 << 16) | 1;

const _: () = assert!(LIFECYCLE_ABI >= 1 << 16 && crate::exec::EXEC_ABI < 1 << 16);

/// Size of one record.
pub const LIFECYCLE_RECORD_SIZE: usize = 88;

const _: () = assert!(size_of::<LifecycleRecord>() == LIFECYCLE_RECORD_SIZE);

/// [`LifecycleRecord::kind`] of a record written at `sched_process_fork`.
pub const KIND_FORK: u32 = 1;
/// [`LifecycleRecord::kind`] of a record written at `sched_process_exit`.
pub const KIND_EXIT: u32 = 2;

/// Indexes of the programs' `LIFECYCLE_COUNTS` per-CPU array: records the
/// ring refused and thread records filtered before the ring, per program.
/// Neither program writes another's index, so a reader can tell which
/// program lost what even when only one of them is attached.
pub mod counts {
    /// The ring refused a fork record.
    pub const FORK_OUTPUT: u32 = 0;
    /// The ring refused an exit record.
    pub const EXIT_OUTPUT: u32 = 1;
    /// A fork created a thread, not a process: not sent.
    pub const FORK_THREAD: u32 = 2;
    /// A thread exited while others of its process were left: not sent.
    pub const EXIT_THREAD: u32 = 3;
    /// Number of indexes.
    pub const LEN: u32 = 4;
}

/// Bits of [`LifecycleRecord::flags`]. A value whose bit is clear was not
/// read and is 0 in the record.
pub mod flags {
    /// `start_boottime_ns` was read: the current task's group leader.
    pub const START: u32 = 1 << 0;
    /// Fork only: `child_tgid`, `child_pid` and `child_start_boottime_ns`
    /// were read.
    pub const CHILD: u32 = 1 << 1;
    /// Fork only: `child_parent_tgid` and `child_parent_start_boottime_ns`
    /// were read (the child's `real_parent`).
    pub const CHILD_PARENT: u32 = 1 << 2;
    /// Exit only: `live` was read.
    pub const LIVE: u32 = 1 << 3;
    /// Exit only: `exit_code`, `group_exit_code` and `signal_flags` were
    /// read.
    pub const STATUS: u32 = 1 << 4;
    /// Exit only: the group leader is another task than the current one,
    /// was already a zombie (`exit_state` `EXIT_ZOMBIE`) and
    /// `leader_exit_code` is its exit code, which is final from then on.
    /// Set only with [`LIVE`] and `live` 0.
    pub const LEADER_STATUS: u32 = 1 << 5;
    /// Every defined bit.
    pub const ALL: u32 = (1 << 6) - 1;
    /// The bits a fork record may carry.
    pub const FORK: u32 = START | CHILD | CHILD_PARENT;
    /// The bits an exit record may carry.
    pub const EXIT: u32 = START | LIVE | STATUS | LEADER_STATUS;
}

/// One lifecycle record, as the program writes it.
///
/// Process ids are as seen from the initial pid namespace. The current task
/// is the one that called fork (a thread of the creating process) or the
/// one that is exiting.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LifecycleRecord {
    /// [`LIFECYCLE_ABI`].
    pub abi: u32,
    /// [`KIND_FORK`] or [`KIND_EXIT`].
    pub kind: u32,
    /// Which values were read ([`flags`]).
    pub flags: u32,
    /// Always 0.
    pub pad: u32,
    /// When it happened: `bpf_ktime_get_boot_ns`, nanoseconds on
    /// `CLOCK_BOOTTIME`.
    pub ktime_boot_ns: u64,
    /// `current->group_leader->start_boottime`: the raw start of the
    /// creating or exiting process.
    pub start_boottime_ns: u64,
    /// Fork: `child->group_leader->start_boottime`. Exit: 0.
    pub child_start_boottime_ns: u64,
    /// Fork: `child->real_parent->group_leader->start_boottime`. Exit: 0.
    pub child_parent_start_boottime_ns: u64,
    /// `bpf_get_current_pid_tgid` high half: the creating or exiting
    /// process.
    pub tgid: u32,
    /// `bpf_get_current_pid_tgid` low half: the current thread.
    pub pid: u32,
    /// Fork: `child->tgid`; equal to `child_pid` for a new process, the
    /// creator's tgid for a new thread. Exit: 0.
    pub child_tgid: u32,
    /// Fork: `child->pid`. Exit: 0.
    pub child_pid: u32,
    /// Fork: `child->real_parent->tgid`; differs from `tgid` after
    /// `CLONE_PARENT`. Exit: 0.
    pub child_parent_tgid: u32,
    /// Exit: `current->signal->live` after this thread's decrement; 0 for
    /// the last thread of the process (and for a thread racing it). Never
    /// negative. Fork: 0.
    pub live: i32,
    /// Exit: `current->exit_code`, a wait status. Fork: 0.
    pub exit_code: u32,
    /// Exit: `current->signal->group_exit_code`, a wait status. Fork: 0.
    pub group_exit_code: u32,
    /// Exit: `current->signal->flags`. Fork: 0.
    pub signal_flags: u32,
    /// Exit: `current->group_leader->exit_code`, a wait status, read only
    /// when the leader is another task and already a zombie
    /// ([`flags::LEADER_STATUS`]). Fork: 0.
    pub leader_exit_code: u32,
}

/// Why a record was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not exactly [`LIFECYCLE_RECORD_SIZE`] bytes.
    Size,
    /// Another [`LIFECYCLE_ABI`] value.
    Abi,
    /// A kind other than [`KIND_FORK`] and [`KIND_EXIT`].
    Kind,
    /// An undefined flag bit, or a bit of the other kind.
    Flags,
    /// Nonzero padding.
    Padding,
    /// A value that contradicts its flag or kind: an unread value or a
    /// field of the other kind that is not 0, a negative `live`, or a
    /// leader status on a record of the leader or of a thread not last.
    Inconsistent,
}

impl LifecycleRecord {
    /// Decodes one ring buffer record. Never panics; any input that is not
    /// exactly one well-formed record gives an error.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let b: &[u8; LIFECYCLE_RECORD_SIZE] = bytes.try_into().map_err(|_| DecodeError::Size)?;
        let r = read(b);
        if r.abi != LIFECYCLE_ABI {
            return Err(DecodeError::Abi);
        }
        let allowed = match r.kind {
            KIND_FORK => flags::FORK,
            KIND_EXIT => flags::EXIT,
            _ => return Err(DecodeError::Kind),
        };
        if r.flags & !allowed != 0
            || (r.flags & flags::LEADER_STATUS != 0 && r.flags & flags::LIVE == 0)
        {
            return Err(DecodeError::Flags);
        }
        if r.pad != 0 {
            return Err(DecodeError::Padding);
        }
        check_values(&r)?;
        Ok(r)
    }

    /// The bytes of this record as the program writes them: the inverse of
    /// the decoder, for tests and fuzz targets.
    pub fn to_bytes(&self) -> [u8; LIFECYCLE_RECORD_SIZE] {
        let r = self;
        let mut b = [0u8; LIFECYCLE_RECORD_SIZE];
        let mut write = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        macro_rules! put {
            ($($field:ident),+) => {
                $(write(offset_of!(LifecycleRecord, $field), &r.$field.to_ne_bytes());)+
            };
        }
        put!(
            abi,
            kind,
            flags,
            pad,
            ktime_boot_ns,
            start_boottime_ns,
            child_start_boottime_ns,
            child_parent_start_boottime_ns,
            tgid,
            pid,
            child_tgid,
            child_pid,
            child_parent_tgid,
            live,
            exit_code,
            group_exit_code,
            signal_flags,
            leader_exit_code
        );
        b
    }
}

/// The first word of a ring record, for the reader's dispatch between exec
/// and lifecycle layouts; `None` when shorter than a word.
pub fn first_word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn check_values(r: &LifecycleRecord) -> Result<(), DecodeError> {
    // Anything when read, only 0 when not.
    // The other kind's fields are covered too: its bits are refused as
    // `Flags`, so its values must be 0 here.
    let unread_zero = |bit: u32, zero: bool| r.flags & bit != 0 || zero;
    let groups = [
        unread_zero(flags::START, r.start_boottime_ns == 0),
        unread_zero(
            flags::CHILD,
            r.child_tgid == 0 && r.child_pid == 0 && r.child_start_boottime_ns == 0,
        ),
        unread_zero(
            flags::CHILD_PARENT,
            r.child_parent_tgid == 0 && r.child_parent_start_boottime_ns == 0,
        ),
        unread_zero(flags::LIVE, r.live == 0),
        unread_zero(
            flags::STATUS,
            r.exit_code == 0 && r.group_exit_code == 0 && r.signal_flags == 0,
        ),
        unread_zero(flags::LEADER_STATUS, r.leader_exit_code == 0),
        r.flags & flags::LEADER_STATUS == 0 || (r.pid != r.tgid && r.live == 0),
        r.live >= 0,
    ];
    if groups.contains(&false) {
        return Err(DecodeError::Inconsistent);
    }
    Ok(())
}

fn read(b: &[u8; LIFECYCLE_RECORD_SIZE]) -> LifecycleRecord {
    let u32_at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let u64_at = |i: usize| {
        let mut v = [0; 8];
        v.copy_from_slice(&b[i..i + 8]);
        u64::from_ne_bytes(v)
    };
    macro_rules! at {
        ($read:ident, $field:ident) => {
            $read(offset_of!(LifecycleRecord, $field))
        };
    }
    LifecycleRecord {
        abi: at!(u32_at, abi),
        kind: at!(u32_at, kind),
        flags: at!(u32_at, flags),
        pad: at!(u32_at, pad),
        ktime_boot_ns: at!(u64_at, ktime_boot_ns),
        start_boottime_ns: at!(u64_at, start_boottime_ns),
        child_start_boottime_ns: at!(u64_at, child_start_boottime_ns),
        child_parent_start_boottime_ns: at!(u64_at, child_parent_start_boottime_ns),
        tgid: at!(u32_at, tgid),
        pid: at!(u32_at, pid),
        child_tgid: at!(u32_at, child_tgid),
        child_pid: at!(u32_at, child_pid),
        child_parent_tgid: at!(u32_at, child_parent_tgid),
        live: i32::from_ne_bytes(at!(u32_at, live).to_ne_bytes()),
        exit_code: at!(u32_at, exit_code),
        group_exit_code: at!(u32_at, group_exit_code),
        signal_flags: at!(u32_at, signal_flags),
        leader_exit_code: at!(u32_at, leader_exit_code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{EXEC_ABI, earlier_version};

    /// A fork record whose every field holds a distinct value.
    fn fork() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_FORK,
            flags: flags::FORK,
            ktime_boot_ns: 0x0102_0304_0506_0708,
            start_boottime_ns: 0x1112_1314_1516_1718,
            child_start_boottime_ns: 0x2122_2324_2526_2728,
            child_parent_start_boottime_ns: 0x3132_3334_3536_3738,
            tgid: 41,
            pid: 42,
            child_tgid: 43,
            child_pid: 43,
            child_parent_tgid: 41,
            ..LifecycleRecord::default()
        }
    }

    /// An exit record of a last thread, everything read.
    fn exit() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_EXIT,
            flags: flags::EXIT,
            ktime_boot_ns: 0x0102_0304_0506_0708,
            start_boottime_ns: 0x1112_1314_1516_1718,
            tgid: 51,
            pid: 52,
            live: 0,
            exit_code: 0x0300,
            group_exit_code: 0x0900,
            signal_flags: 0x4,
            leader_exit_code: 0x0500,
            ..LifecycleRecord::default()
        }
    }

    fn decode(r: &LifecycleRecord) -> Result<LifecycleRecord, DecodeError> {
        LifecycleRecord::decode(&r.to_bytes())
    }

    #[test]
    fn decodes_every_field_at_its_offset() {
        assert_eq!(decode(&fork()), Ok(fork()));
        assert_eq!(decode(&exit()), Ok(exit()));
        // Byte positions, not only the round trip.
        let b = exit().to_bytes();
        assert_eq!(&b[..4], &LIFECYCLE_ABI.to_ne_bytes());
        assert_eq!(&b[4..8], &KIND_EXIT.to_ne_bytes());
        let at = offset_of!(LifecycleRecord, signal_flags);
        assert_eq!(&b[at..at + 4], &4u32.to_ne_bytes());
        let live = LifecycleRecord { live: 7, ..exit() };
        let at = offset_of!(LifecycleRecord, live);
        assert_eq!(&live.to_bytes()[at..at + 4], &7i32.to_ne_bytes());
    }

    #[test]
    fn refuses_wrong_sizes() {
        let b = fork().to_bytes();
        for len in [0, 3, 4, LIFECYCLE_RECORD_SIZE - 1] {
            assert_eq!(
                LifecycleRecord::decode(&b[..len]),
                Err(DecodeError::Size),
                "{len}"
            );
        }
        let mut longer = b.to_vec();
        longer.push(0);
        assert_eq!(LifecycleRecord::decode(&longer), Err(DecodeError::Size));
    }

    #[test]
    fn the_tag_never_names_an_exec_layout() {
        let b = fork().to_bytes();
        assert_eq!(first_word(&b), Some(LIFECYCLE_ABI));
        assert_eq!(first_word(&b[..3]), None);
        // The exec reader's check for its own earlier layout does not
        // claim a lifecycle record.
        assert_eq!(earlier_version(&b), None);
    }

    #[test]
    fn refuses_another_abi_kind_and_padding() {
        for abi in [0, 1, EXEC_ABI, LIFECYCLE_ABI + 1, 1 << 16] {
            let r = LifecycleRecord { abi, ..fork() };
            assert_eq!(decode(&r), Err(DecodeError::Abi), "{abi:#x}");
        }
        for kind in [0, 3, u32::MAX] {
            let r = LifecycleRecord { kind, ..fork() };
            assert_eq!(decode(&r), Err(DecodeError::Kind), "{kind}");
        }
        let r = LifecycleRecord { pad: 1, ..fork() };
        assert_eq!(decode(&r), Err(DecodeError::Padding));
        let r = LifecycleRecord { pad: 1, ..exit() };
        assert_eq!(decode(&r), Err(DecodeError::Padding));
    }

    #[test]
    fn refuses_undefined_and_other_kind_flags() {
        for (base, bad) in [
            (fork(), 1 << 6),
            (fork(), flags::LEADER_STATUS),
            (fork(), 1 << 31),
            (fork(), flags::LIVE),
            (fork(), flags::STATUS),
            (exit(), flags::CHILD),
            (exit(), flags::CHILD_PARENT),
            (exit(), 1 << 6),
        ] {
            let r = LifecycleRecord {
                flags: base.flags | bad,
                ..base
            };
            assert_eq!(decode(&r), Err(DecodeError::Flags), "{bad:#x}");
        }
    }

    #[test]
    fn unread_and_other_kind_values_must_be_zero() {
        let changed = |base: LifecycleRecord, change: fn(&mut LifecycleRecord)| {
            let mut r = base;
            change(&mut r);
            decode(&r)
        };
        let bad = Err(DecodeError::Inconsistent);
        // Unread values.
        let bare_fork = LifecycleRecord {
            flags: 0,
            start_boottime_ns: 0,
            child_start_boottime_ns: 0,
            child_parent_start_boottime_ns: 0,
            child_tgid: 0,
            child_pid: 0,
            child_parent_tgid: 0,
            ..fork()
        };
        assert!(decode(&bare_fork).is_ok());
        for change in [
            (|r: &mut LifecycleRecord| r.start_boottime_ns = 1) as fn(&mut LifecycleRecord),
            |r| r.child_tgid = 1,
            |r| r.child_pid = 1,
            |r| r.child_start_boottime_ns = 1,
            |r| r.child_parent_tgid = 1,
            |r| r.child_parent_start_boottime_ns = 1,
            // Exit fields in a fork record.
            |r| r.live = 1,
            |r| r.exit_code = 1,
            |r| r.group_exit_code = 1,
            |r| r.signal_flags = 1,
            |r| r.leader_exit_code = 1,
        ] {
            assert_eq!(changed(bare_fork, change), bad);
        }
        let bare_exit = LifecycleRecord {
            flags: 0,
            start_boottime_ns: 0,
            exit_code: 0,
            group_exit_code: 0,
            signal_flags: 0,
            leader_exit_code: 0,
            ..exit()
        };
        assert!(decode(&bare_exit).is_ok());
        for change in [
            (|r: &mut LifecycleRecord| r.live = 1) as fn(&mut LifecycleRecord),
            |r| r.exit_code = 1,
            |r| r.signal_flags = 1,
            |r| r.leader_exit_code = 1,
            // Fork fields in an exit record.
            |r| r.child_tgid = 1,
            |r| r.child_start_boottime_ns = 1,
            |r| r.child_parent_tgid = 1,
        ] {
            assert_eq!(changed(bare_exit, change), bad);
        }
        // A negative live count is impossible.
        assert_eq!(decode(&LifecycleRecord { live: -1, ..exit() }), bad);
        // Read zeros are values: live 0 (last thread), status 0.
        let zeros = LifecycleRecord {
            exit_code: 0,
            group_exit_code: 0,
            signal_flags: 0,
            ..exit()
        };
        assert_eq!(decode(&zeros), Ok(zeros));
    }

    #[test]
    fn a_leader_status_belongs_to_a_last_thread_that_is_not_the_leader() {
        let leader = LifecycleRecord {
            signal_flags: 0,
            ..exit()
        };
        assert_eq!(decode(&leader), Ok(leader));
        // Without the live count read: a contradicting flag.
        let r = LifecycleRecord {
            flags: flags::START | flags::STATUS | flags::LEADER_STATUS,
            ..leader
        };
        assert_eq!(decode(&r), Err(DecodeError::Flags));
        // On the leader's own record, or with threads left.
        for r in [
            LifecycleRecord { pid: 51, ..leader },
            LifecycleRecord { live: 1, ..leader },
        ] {
            assert_eq!(decode(&r), Err(DecodeError::Inconsistent), "{r:?}");
        }
        // Not read: the code must be 0.
        let r = LifecycleRecord {
            flags: flags::START | flags::LIVE | flags::STATUS,
            ..leader
        };
        assert_eq!(decode(&r), Err(DecodeError::Inconsistent));
    }
}
