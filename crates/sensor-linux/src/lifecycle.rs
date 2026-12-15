//! Live fork and exit records (P1.3.2): turns one lifecycle record
//! ([`LifecycleRecord`]) into a `process.fork` or `process.exit` event.
//! Pure: no `/proc`, no clock.
//!
//! Everything comes from the kernel at the fork or exit, in the context of
//! the task that forked or exited, so a child that exits at once still has
//! its creation and its death, and nothing is read through a pid that may
//! already name another process. A value the program could not read stays
//! absent; nothing is guessed.
//!
//! Threads are not processes. A fork that created a thread and an exit of a
//! thread that is not the last one of its process give no event
//! ([`Rejected::ThreadCreated`], [`Rejected::ThreadExited`]); the program
//! already filters them and counts them, so these only guard the boundary.
//! An exit is a process death only when the record says no thread of the
//! process is left (`signal->live` read and 0). Two threads that exit at
//! the same moment can both see 0, so one death can give two records:
//! [`RecentExits`] lets the reader emit the first and count the other.

use std::collections::{HashSet, VecDeque};

use antimalware_common::{
    EventPayload, Exit, Fork, MonoTime, ProcessKey, ProcessRef, SensorEvent, WallTime,
};
use antimalware_sensor_linux_ebpf::lifecycle::{
    DecodeError, KIND_EXIT, KIND_FORK, LifecycleRecord, flags,
};

use crate::procfs::start_ns_from_boottime;

/// `SIGNAL_GROUP_EXIT` in `signal_struct.flags`
/// (include/linux/sched/signal.h; 0x4 from v5.14 to current mainline).
const SIGNAL_GROUP_EXIT: u32 = 0x4;

/// What one lifecycle record says, ready for an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleFacts {
    /// A new process.
    Fork(ForkFacts),
    /// The death of a whole process.
    Exit(ExitFacts),
}

/// A process creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkFacts {
    /// When the fork happened, nanoseconds on `CLOCK_BOOTTIME`.
    pub boot_ns: u64,
    /// The process that called fork: its tgid and its group leader's start,
    /// cut to ticks. `None` when the start was not read or is later than
    /// the child's (it cannot be the creator then).
    pub creator: Option<ProcessKey>,
    /// The new process.
    pub child: ProcessKey,
    /// The child's `real_parent` at creation, the parent `/proc` and the
    /// startup snapshot show. It is the creator unless the fork used
    /// `CLONE_PARENT`; then it is the creator's own parent. Not the event's
    /// parent (that is the creator). `None` when not read or later than
    /// the child.
    pub child_parent: Option<ProcessKey>,
}

/// The death of a process: its last thread exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitFacts {
    /// When the last thread exited, nanoseconds on `CLOCK_BOOTTIME`.
    pub boot_ns: u64,
    /// The process key.
    pub key: ProcessKey,
    /// The process at full start resolution, for [`RecentExits`]: two
    /// records of one death share it, two processes never do.
    pub id: ExitId,
    /// How it ended; both fields absent when not known ([`status`](Self::status)).
    pub exit: Exit,
    /// Where `exit` came from.
    pub status: StatusSource,
}

/// The tgid and the raw (not tick-cut) group leader start of an exited
/// process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExitId {
    /// Thread group id.
    pub tgid: u32,
    /// `group_leader->start_boottime`, nanoseconds.
    pub start_boottime_ns: u64,
}

/// Where an exit status came from, as the kernel's `wait` would choose it
/// (`wait_task_zombie`: the group exit code after a group exit, else the
/// leader's exit code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusSource {
    /// A group exit (`exit_group`, a fatal signal, or on newer kernels the
    /// last of several plain thread exits): `signal->group_exit_code`.
    Group,
    /// No group exit: the group leader's exit code, read from the last
    /// thread when it is the leader, else from the leader once it was
    /// already a zombie (its code final).
    Leader,
    /// Not known: the values were not read, the status word is not a
    /// termination status, or there was no group exit and the last thread
    /// is not the leader while the leader was not yet seen a zombie (its
    /// exit code may not be written yet when the record is made).
    Unknown,
}

/// Why a record gave no event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// The record is not one well-formed record of this layout.
    Malformed(DecodeError),
    /// No trustworthy key: the child's (fork) or the process's (exit) tgid
    /// or start was not read.
    NoKey,
    /// The fork created a thread, not a process.
    ThreadCreated,
    /// A thread exited while others of its process are left.
    ThreadExited,
    /// The exit's live-thread count was not read: whether the process died
    /// is not known, so no death is reported.
    LastThreadUnknown,
}

/// Decodes one ring buffer record and converts it.
pub fn convert(bytes: &[u8]) -> Result<LifecycleFacts, Rejected> {
    let record = LifecycleRecord::decode(bytes).map_err(Rejected::Malformed)?;
    facts(&record)
}

/// Converts one decoded record.
pub fn facts(r: &LifecycleRecord) -> Result<LifecycleFacts, Rejected> {
    match r.kind {
        KIND_FORK => fork(r).map(LifecycleFacts::Fork),
        KIND_EXIT => exit(r).map(LifecycleFacts::Exit),
        _ => Err(Rejected::Malformed(DecodeError::Kind)),
    }
}

fn fork(r: &LifecycleRecord) -> Result<ForkFacts, Rejected> {
    let has = |bit: u32| r.flags & bit != 0;
    if !has(flags::CHILD) || r.child_tgid == 0 {
        return Err(Rejected::NoKey);
    }
    if r.child_pid != r.child_tgid {
        return Err(Rejected::ThreadCreated);
    }
    let child_start = r.child_start_boottime_ns;
    // An older process only: a key that started after the child is not its
    // creator or parent (same rule as the exec parent).
    let older = |tgid: u32, start: u64| {
        (tgid != 0 && start <= child_start)
            .then(|| ProcessKey::new(tgid, start_ns_from_boottime(start)))
    };
    let creator = if has(flags::START) {
        older(r.tgid, r.start_boottime_ns)
    } else {
        None
    };
    let child_parent = if has(flags::CHILD_PARENT) {
        older(r.child_parent_tgid, r.child_parent_start_boottime_ns)
    } else {
        None
    };
    Ok(ForkFacts {
        boot_ns: r.ktime_boot_ns,
        creator,
        child: ProcessKey::new(r.child_tgid, start_ns_from_boottime(child_start)),
        child_parent,
    })
}

fn exit(r: &LifecycleRecord) -> Result<ExitFacts, Rejected> {
    let has = |bit: u32| r.flags & bit != 0;
    if !has(flags::START) || r.tgid == 0 {
        return Err(Rejected::NoKey);
    }
    if !has(flags::LIVE) {
        return Err(Rejected::LastThreadUnknown);
    }
    if r.live != 0 {
        return Err(Rejected::ThreadExited);
    }
    let word = if !has(flags::STATUS) {
        None
    } else if r.signal_flags & SIGNAL_GROUP_EXIT != 0 {
        Some((r.group_exit_code, StatusSource::Group))
    } else if r.pid == r.tgid {
        Some((r.exit_code, StatusSource::Leader))
    } else if has(flags::LEADER_STATUS) {
        Some((r.leader_exit_code, StatusSource::Leader))
    } else {
        None
    };
    let (exit, status) = word
        .and_then(|(w, source)| exit_status(w).map(|e| (e, source)))
        .unwrap_or((Exit::default(), StatusSource::Unknown));
    Ok(ExitFacts {
        boot_ns: r.ktime_boot_ns,
        key: ProcessKey::new(r.tgid, start_ns_from_boottime(r.start_boottime_ns)),
        id: ExitId {
            tgid: r.tgid,
            start_boottime_ns: r.start_boottime_ns,
        },
        exit,
        status,
    })
}

/// A termination wait status (`WIFEXITED` or `WIFSIGNALED`) as an
/// [`Exit`]; `None` for any other word. The core-dump bit is dropped:
/// `Exit` has no field for it.
pub fn exit_status(word: u32) -> Option<Exit> {
    let signal = word & 0x7f;
    if word > 0xffff {
        return None;
    }
    if signal == 0 {
        // WIFEXITED: no core bit without a signal.
        return (word & 0x80 == 0).then_some(Exit {
            code: Some(word >> 8),
            signal: None,
        });
    }
    // WIFSIGNALED; 0x7f is a stopped child, never a termination.
    (signal != 0x7f && word >> 8 == 0).then_some(Exit {
        code: None,
        signal: Some(signal),
    })
}

impl ForkFacts {
    /// Whether the child's parent is known to be another process than its
    /// creator (`CLONE_PARENT`). The `process.fork` event names the creator
    /// as `proc` (RULES.md 6.2: parent means creator) and carries no
    /// `real_parent`, so the `/proc` parent of such a child differs from
    /// its creator from the start, not only after re-parenting.
    pub fn parent_differs(&self) -> bool {
        self.child_parent.is_some() && self.child_parent != self.creator
    }

    /// The `process.fork` event: about the creator (no process when its
    /// key is not known), naming the child, stamped with
    /// [`boot_ns`](Self::boot_ns) and the given wall time
    /// ([`wall_ns`](crate::exec::wall_ns)).
    pub fn into_event(self, wall: WallTime) -> SensorEvent {
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(self.boot_ns),
            ts_wall: wall,
            proc: self.creator.map(ProcessRef::new),
            payload: EventPayload::ProcessFork(Fork { child: self.child }),
        }
    }
}

impl ExitFacts {
    /// The `process.exit` event, stamped with [`boot_ns`](Self::boot_ns)
    /// and the given wall time.
    pub fn into_event(self, wall: WallTime) -> SensorEvent {
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(self.boot_ns),
            ts_wall: wall,
            proc: Some(ProcessRef::new(self.key)),
            payload: EventPayload::ProcessExit(self.exit),
        }
    }
}

/// Most exited processes [`RecentExits`] remembers.
pub const RECENT_EXITS: usize = 4096;

/// The most recent exited processes, to emit one death once when racing
/// last threads gave two records. Bounded: past [`RECENT_EXITS`] the oldest
/// is forgotten, so a duplicate that far behind its first record would be
/// emitted again (threads of one process exit microseconds apart).
#[derive(Debug, Default)]
pub struct RecentExits {
    seen: HashSet<ExitId>,
    order: VecDeque<ExitId>,
}

impl RecentExits {
    /// `true` for the first record of a death, `false` for a repeat.
    pub fn first(&mut self, id: ExitId) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        if self.order.len() == RECENT_EXITS
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        self.order.push_back(id);
        true
    }
}

#[cfg(test)]
mod tests {
    use antimalware_sensor_linux_ebpf::lifecycle::{LIFECYCLE_ABI, LIFECYCLE_RECORD_SIZE};

    use super::*;

    // Starts on CLOCK_BOOTTIME: the shell at 2.000000001 s, its child at
    // 12.345678901 s.
    const SHELL_START: u64 = 2_000_000_001;
    const CHILD_START: u64 = 12_345_678_901;

    /// The shell 4000 (thread 4001) forks process 4242.
    fn fork_record() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_FORK,
            flags: flags::FORK,
            ktime_boot_ns: CHILD_START + 5,
            start_boottime_ns: SHELL_START,
            child_start_boottime_ns: CHILD_START,
            child_parent_start_boottime_ns: SHELL_START,
            tgid: 4000,
            pid: 4001,
            child_tgid: 4242,
            child_pid: 4242,
            child_parent_tgid: 4000,
            ..LifecycleRecord::default()
        }
    }

    /// The last thread of process 4242 (its leader) exits with status 3.
    fn exit_record() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_EXIT,
            flags: flags::START | flags::LIVE | flags::STATUS,
            ktime_boot_ns: CHILD_START + 1_000,
            start_boottime_ns: CHILD_START,
            tgid: 4242,
            pid: 4242,
            exit_code: 3 << 8,
            ..LifecycleRecord::default()
        }
    }

    fn conv(r: LifecycleRecord) -> Result<LifecycleFacts, Rejected> {
        convert(&r.to_bytes())
    }

    fn fork_of(r: LifecycleRecord) -> ForkFacts {
        match conv(r) {
            Ok(LifecycleFacts::Fork(f)) => f,
            other => panic!("not a fork: {other:?}"),
        }
    }

    fn exit_of(r: LifecycleRecord) -> ExitFacts {
        match conv(r) {
            Ok(LifecycleFacts::Exit(e)) => e,
            other => panic!("not an exit: {other:?}"),
        }
    }

    const CHILD_KEY: ProcessKey = ProcessKey::new(4242, 12_340_000_000);
    const SHELL_KEY: ProcessKey = ProcessKey::new(4000, 2_000_000_000);

    #[test]
    fn a_short_lived_child_has_its_creation_and_death_under_one_key() {
        let fork = fork_of(fork_record());
        assert_eq!(fork.child, CHILD_KEY);
        assert_eq!(fork.creator, Some(SHELL_KEY));
        assert_eq!(fork.child_parent, Some(SHELL_KEY));
        assert!(!fork.parent_differs());
        // The child never exec'd: its death carries the same key, from its
        // own task, not from /proc.
        let exit = exit_of(exit_record());
        assert_eq!(exit.key, fork.child);
        assert_eq!(
            exit.exit,
            Exit {
                code: Some(3),
                signal: None
            }
        );
        assert_eq!(exit.status, StatusSource::Leader);
        // Events: the fork is about the creator and names the child; the
        // exit is about the child; both on the boot clock.
        let wall = WallTime::from_unix_nanos(99);
        let e = fork.into_event(wall);
        assert_eq!(e.proc, Some(ProcessRef::new(SHELL_KEY)));
        assert_eq!(
            e.payload,
            EventPayload::ProcessFork(Fork { child: CHILD_KEY })
        );
        assert_eq!(e.ts_mono_ns, MonoTime::from_nanos(CHILD_START + 5));
        let e = exit.into_event(wall);
        assert_eq!(e.proc, Some(ProcessRef::new(CHILD_KEY)));
        assert_eq!(e.ts_mono_ns, MonoTime::from_nanos(CHILD_START + 1_000));
        assert!(e.ts_mono_ns > MonoTime::from_nanos(CHILD_START + 5));
    }

    #[test]
    fn a_new_thread_is_not_a_new_process() {
        let thread = LifecycleRecord {
            child_tgid: 4000,
            child_pid: 4003,
            child_start_boottime_ns: SHELL_START,
            ..fork_record()
        };
        assert_eq!(conv(thread), Err(Rejected::ThreadCreated));
    }

    #[test]
    fn only_the_last_thread_ends_the_process() {
        // The leader exits first (pthread_exit in main): others are left.
        let leader_first = LifecycleRecord {
            live: 2,
            ..exit_record()
        };
        assert_eq!(conv(leader_first), Err(Rejected::ThreadExited));
        // Another thread, not the last.
        let thread = LifecycleRecord {
            pid: 4243,
            live: 1,
            ..exit_record()
        };
        assert_eq!(conv(thread), Err(Rejected::ThreadExited));
        // The live count not read: no death claimed.
        let unknown = LifecycleRecord {
            flags: flags::START | flags::STATUS,
            ..exit_record()
        };
        assert_eq!(conv(unknown), Err(Rejected::LastThreadUnknown));
    }

    #[test]
    fn the_exit_status_follows_wait() {
        // exit_group(9) from a non-leader thread: the group code.
        let group = LifecycleRecord {
            pid: 4243,
            exit_code: 9 << 8,
            group_exit_code: 9 << 8,
            signal_flags: SIGNAL_GROUP_EXIT,
            ..exit_record()
        };
        let e = exit_of(group);
        assert_eq!((e.exit.code, e.status), (Some(9), StatusSource::Group));
        // The leader exited 0 earlier, then exit_group(3): 3, not 0.
        let after_leader = LifecycleRecord {
            exit_code: 0,
            group_exit_code: 3 << 8,
            ..group
        };
        assert_eq!(exit_of(after_leader).exit.code, Some(3));
        // Killed by SIGKILL, and by SIGSEGV with a core dump.
        for (word, signal) in [(9, 9), (0x80 | 11, 11)] {
            let killed = LifecycleRecord {
                group_exit_code: word,
                ..group
            };
            let e = exit_of(killed);
            assert_eq!(
                e.exit,
                Exit {
                    code: None,
                    signal: Some(signal)
                }
            );
        }
        // Plain exits, last thread not the leader, no group exit, leader
        // not yet a zombie: its code may not be written yet.
        let not_leader = LifecycleRecord {
            pid: 4243,
            ..exit_record()
        };
        let e = exit_of(not_leader);
        assert_eq!((e.exit, e.status), (Exit::default(), StatusSource::Unknown));
        // The leader already a zombie: its final code, not the last
        // thread's.
        let zombie_leader = LifecycleRecord {
            flags: flags::EXIT | flags::LEADER_STATUS,
            exit_code: 4 << 8,
            leader_exit_code: 7 << 8,
            ..not_leader
        };
        let e = exit_of(zombie_leader);
        assert_eq!((e.exit.code, e.status), (Some(7), StatusSource::Leader));
        // A group exit still wins over the leader's code.
        let group_after = LifecycleRecord {
            group_exit_code: 9,
            signal_flags: SIGNAL_GROUP_EXIT,
            ..zombie_leader
        };
        let e = exit_of(group_after);
        assert_eq!((e.exit.signal, e.status), (Some(9), StatusSource::Group));
        // The leader's code without the status read: absent.
        let unread_flags = LifecycleRecord {
            flags: flags::START | flags::LIVE | flags::LEADER_STATUS,
            exit_code: 0,
            ..zombie_leader
        };
        assert_eq!(exit_of(unread_flags).status, StatusSource::Unknown);
        // Status not read: the death is still reported, its status absent.
        let unread = LifecycleRecord {
            flags: flags::START | flags::LIVE,
            exit_code: 0,
            ..exit_record()
        };
        let e = exit_of(unread);
        assert_eq!((e.key, e.exit), (CHILD_KEY, Exit::default()));
        assert_eq!(e.status, StatusSource::Unknown);
        // Exit code 0 read is a value.
        let zero = LifecycleRecord {
            exit_code: 0,
            ..exit_record()
        };
        assert_eq!(exit_of(zero).exit.code, Some(0));
    }

    #[test]
    fn only_termination_words_are_statuses() {
        assert_eq!(exit_status(0).unwrap().code, Some(0));
        assert_eq!(exit_status(255 << 8).unwrap().code, Some(255));
        assert_eq!(exit_status(15).unwrap().signal, Some(15));
        assert_eq!(exit_status(0x80 | 6).unwrap().signal, Some(6));
        // Stopped, continued, core bit without a signal, signal with a
        // code, out of range.
        for word in [0x137f, 0x7f, 0xffff, 0x80, (1 << 8) | 9, 1 << 16, u32::MAX] {
            assert_eq!(exit_status(word), None, "{word:#x}");
        }
    }

    #[test]
    fn missing_values_stay_absent() {
        // Creator start not read: the fork is kept, about no process.
        let r = LifecycleRecord {
            flags: flags::CHILD | flags::CHILD_PARENT,
            start_boottime_ns: 0,
            ..fork_record()
        };
        let f = fork_of(r);
        assert_eq!((f.creator, f.child), (None, CHILD_KEY));
        assert_eq!(f.into_event(WallTime::from_unix_nanos(1)).proc, None);
        // Parent not read.
        let r = LifecycleRecord {
            flags: flags::START | flags::CHILD,
            child_parent_tgid: 0,
            child_parent_start_boottime_ns: 0,
            ..fork_record()
        };
        let f = fork_of(r);
        assert_eq!(f.child_parent, None);
        assert!(!f.parent_differs());
        // No child or no process: no key, no event.
        let r = LifecycleRecord {
            flags: flags::START | flags::CHILD_PARENT,
            child_tgid: 0,
            child_pid: 0,
            child_start_boottime_ns: 0,
            ..fork_record()
        };
        assert_eq!(conv(r), Err(Rejected::NoKey));
        let r = LifecycleRecord {
            child_tgid: 0,
            child_pid: 0,
            ..fork_record()
        };
        assert_eq!(conv(r), Err(Rejected::NoKey));
        let r = LifecycleRecord {
            flags: flags::LIVE | flags::STATUS,
            start_boottime_ns: 0,
            ..exit_record()
        };
        assert_eq!(conv(r), Err(Rejected::NoKey));
        let r = LifecycleRecord {
            tgid: 0,
            ..exit_record()
        };
        assert_eq!(conv(r), Err(Rejected::NoKey));
    }

    #[test]
    fn a_younger_creator_or_parent_is_not_one() {
        let r = LifecycleRecord {
            start_boottime_ns: CHILD_START + 1,
            child_parent_start_boottime_ns: CHILD_START + 1,
            ..fork_record()
        };
        let f = fork_of(r);
        assert_eq!((f.creator, f.child_parent), (None, None));
        // Same nanosecond: still possible.
        let r = LifecycleRecord {
            start_boottime_ns: CHILD_START,
            ..fork_record()
        };
        assert_eq!(
            fork_of(r).creator,
            Some(ProcessKey::new(4000, 12_340_000_000))
        );
    }

    #[test]
    fn clone_parent_is_reported_apart() {
        // The shell's own parent, 1000, becomes the child's parent.
        let r = LifecycleRecord {
            child_parent_tgid: 1000,
            child_parent_start_boottime_ns: 1_000_000_000,
            ..fork_record()
        };
        let f = fork_of(r);
        assert_eq!(f.creator, Some(SHELL_KEY));
        assert_eq!(f.child_parent, Some(ProcessKey::new(1000, 1_000_000_000)));
        assert!(f.parent_differs());
    }

    #[test]
    fn malformed_and_cut_records_are_refused() {
        let b = exit_record().to_bytes();
        assert_eq!(
            convert(&b[..LIFECYCLE_RECORD_SIZE - 1]),
            Err(Rejected::Malformed(DecodeError::Size))
        );
        assert_eq!(convert(&[]), Err(Rejected::Malformed(DecodeError::Size)));
        let r = LifecycleRecord {
            kind: 7,
            ..exit_record()
        };
        assert_eq!(conv(r), Err(Rejected::Malformed(DecodeError::Kind)));
        let r = LifecycleRecord {
            flags: flags::EXIT | flags::CHILD,
            ..exit_record()
        };
        assert_eq!(conv(r), Err(Rejected::Malformed(DecodeError::Flags)));
        let r = LifecycleRecord {
            live: -1,
            ..exit_record()
        };
        assert_eq!(conv(r), Err(Rejected::Malformed(DecodeError::Inconsistent)));
        // An exec record is not a lifecycle record.
        let mut exec = vec![0u8; LIFECYCLE_RECORD_SIZE];
        exec[..4].copy_from_slice(&2u32.to_ne_bytes());
        assert_eq!(convert(&exec), Err(Rejected::Malformed(DecodeError::Abi)));
    }

    #[test]
    fn racing_last_threads_give_one_death() {
        let mut recent = RecentExits::default();
        let first = exit_of(exit_record());
        let racer = exit_of(LifecycleRecord {
            pid: 4243,
            ..exit_record()
        });
        assert_eq!(first.id, racer.id);
        assert!(recent.first(first.id));
        assert!(!recent.first(racer.id));
    }

    #[test]
    fn a_reused_pid_is_another_process() {
        let mut recent = RecentExits::default();
        let old = exit_of(exit_record());
        // Pid 4242 again, 20 ms later: another key, another death.
        let later = CHILD_START + 20_000_000;
        let reuse = fork_of(LifecycleRecord {
            child_start_boottime_ns: later,
            ktime_boot_ns: later + 5,
            ..fork_record()
        });
        assert_eq!(reuse.child.pid(), 4242);
        assert_ne!(reuse.child, old.key);
        let new = exit_of(LifecycleRecord {
            start_boottime_ns: later,
            ..exit_record()
        });
        assert!(recent.first(old.id));
        assert!(recent.first(new.id));
        // Steered into the same 10 ms tick (root only): one key, as the
        // process-key rule says, yet still two deaths here.
        let same_tick = exit_of(LifecycleRecord {
            start_boottime_ns: CHILD_START + 1,
            ..exit_record()
        });
        assert_eq!(same_tick.key, old.key);
        assert!(recent.first(same_tick.id));
    }

    #[test]
    fn recent_exits_is_bounded() {
        let mut recent = RecentExits::default();
        let id = |n: u64| ExitId {
            tgid: 7,
            start_boottime_ns: n,
        };
        for n in 0..=u64::try_from(RECENT_EXITS).unwrap() {
            assert!(recent.first(id(n)));
        }
        assert_eq!(recent.order.len(), RECENT_EXITS);
        assert_eq!(recent.seen.len(), RECENT_EXITS);
        // The oldest is forgotten, the newest kept.
        assert!(recent.first(id(0)));
        assert!(!recent.first(id(u64::try_from(RECENT_EXITS).unwrap())));
    }
}
