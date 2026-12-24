//! Lifecycle and connect accounting for the shared process ring. Exec counters keep
//! their original meaning, including on older exec-only objects.

use std::sync::atomic::{AtomicU64, Ordering};

use syte_common::SensorContext;
use syte_sensor_linux_ebpf::connect::counts as connect_counts;
use syte_sensor_linux_ebpf::lifecycle::{KIND_EXIT, KIND_FORK, counts, first_word};

use super::ExecCounters;
use crate::connect::{self, ConnectFacts};
use crate::lifecycle::{self, LifecycleFacts, RecentExits, Rejected, StatusSource};

#[derive(Debug, Default)]
pub(super) struct HookCounters {
    pub(super) attached: AtomicU64,
    pub(super) attach_failed: AtomicU64,
    pub(super) detach_failed: AtomicU64,
    ring_lost: AtomicU64,
    kernel_threads: AtomicU64,
    reader_threads: AtomicU64,
    malformed: AtomicU64,
    no_key: AtomicU64,
    accepted: AtomicU64,
}

/// One lifecycle hook's coverage and losses. Kernel counts exclude runs
/// skipped by the kernel before the program could execute.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HookSnapshot {
    /// 1 only while this hook is attached and the reader is running.
    pub attached: u64,
    /// Runs without this hook (missing map or program, verifier or attach error).
    pub attach_failed: u64,
    /// Failed detach attempts for this hook.
    pub detach_failed: u64,
    /// Records refused by the ring.
    pub ring_lost: u64,
    /// Thread-only records filtered in the program or by the reader.
    pub threads: u64,
    /// Malformed records carrying this kind tag.
    pub malformed: u64,
    /// Records without a trustworthy child or exiting process key.
    pub no_key: u64,
    /// Events accepted by the reader, before pipeline drops.
    pub accepted: u64,
}

impl HookCounters {
    fn snapshot(&self) -> HookSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        HookSnapshot {
            attached: get(&self.attached),
            attach_failed: get(&self.attach_failed),
            detach_failed: get(&self.detach_failed),
            ring_lost: get(&self.ring_lost),
            threads: get(&self.kernel_threads).saturating_add(get(&self.reader_threads)),
            malformed: get(&self.malformed),
            no_key: get(&self.no_key),
            accepted: get(&self.accepted),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct LifecycleCounters {
    pub(super) fork: HookCounters,
    pub(super) exit: HookCounters,
    unknown_kind: AtomicU64,
    missing_creator: AtomicU64,
    parent_differs: AtomicU64,
    last_thread_unknown: AtomicU64,
    duplicate: AtomicU64,
    status_unknown: AtomicU64,
    pub(super) count_read_failed: AtomicU64,
}

/// Additional process counters, apart from [`super::ExecCountersSnapshot`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    /// Process creations.
    pub fork: HookSnapshot,
    /// Process deaths.
    pub exit: HookSnapshot,
    /// Lifecycle records without a recognizable kind tag.
    pub unknown_kind: u64,
    /// Forks kept without a creator key.
    pub missing_creator: u64,
    /// Forks where the real parent and creator were known and different.
    pub parent_differs: u64,
    /// Exits withheld because the live thread count was unknown.
    pub last_thread_unknown: u64,
    /// Repeated death records filtered out.
    pub duplicate: u64,
    /// Deaths reported with no termination status.
    pub status_unknown: u64,
    /// Failed kernel counter reads (exec, lifecycle or connect); last values retained.
    pub count_read_failed: u64,
}

#[derive(Debug, Default)]
pub(super) struct ConnectCounters {
    /// Its thread and key counters stay 0: a connect has neither.
    pub(super) hook: HookCounters,
    unreadable: AtomicU64,
    kernel_threads: AtomicU64,
}

/// Coverage and losses of the TCP connect hook.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnectSnapshot {
    /// 1 only while the hook is attached and the reader is running.
    pub attached: u64,
    /// Runs without the hook (missing map or program, verifier or attach error).
    pub attach_failed: u64,
    /// Failed detach attempts.
    pub detach_failed: u64,
    /// Connects not sent: the ring refused them or was over the share they
    /// may use.
    pub ring_lost: u64,
    /// Connects not sent: the socket or the process could not be read.
    pub unreadable: u64,
    /// Connects not sent: a kernel thread made them, for an owner that is
    /// not known.
    pub kernel_threads: u64,
    /// Malformed records of the connect family.
    pub malformed: u64,
    /// Events accepted by the reader, before pipeline drops.
    pub accepted: u64,
}

impl ConnectCounters {
    pub(super) fn decode(&self, bytes: &[u8]) -> Option<ConnectFacts> {
        let facts = connect::convert(bytes).ok();
        let counter = match facts {
            Some(_) => &self.hook.accepted,
            None => &self.hook.malformed,
        };
        ExecCounters::add(counter, 1);
        facts
    }
}

impl ExecCounters {
    /// Coverage and losses of the TCP connect hook.
    pub fn connect(&self) -> ConnectSnapshot {
        let hook = self.connect.hook.snapshot();
        ConnectSnapshot {
            attached: hook.attached,
            attach_failed: hook.attach_failed,
            detach_failed: hook.detach_failed,
            ring_lost: hook.ring_lost,
            unreadable: self.connect.unreadable.load(Ordering::Relaxed),
            kernel_threads: self.connect.kernel_threads.load(Ordering::Relaxed),
            malformed: hook.malformed,
            accepted: hook.accepted,
        }
    }

    pub(super) fn store_connect_counts(&self, read: impl Fn(u32) -> Option<u64>) {
        for (index, counter) in [
            (connect_counts::OUTPUT, &self.connect.hook.ring_lost),
            (connect_counts::UNREADABLE, &self.connect.unreadable),
            (connect_counts::KERNEL_THREAD, &self.connect.kernel_threads),
        ] {
            match read(index) {
                Some(value) => counter.store(value, Ordering::Relaxed),
                None => Self::add(&self.lifecycle.count_read_failed, 1),
            }
        }
    }

    /// Per-hook coverage and lifecycle counters. `snapshot().attached`
    /// remains the readiness of exec, not a promise about the other hooks.
    pub fn lifecycle(&self) -> LifecycleSnapshot {
        let c = &self.lifecycle;
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        LifecycleSnapshot {
            fork: c.fork.snapshot(),
            exit: c.exit.snapshot(),
            unknown_kind: get(&c.unknown_kind),
            missing_creator: get(&c.missing_creator),
            parent_differs: get(&c.parent_differs),
            last_thread_unknown: get(&c.last_thread_unknown),
            duplicate: get(&c.duplicate),
            status_unknown: get(&c.status_unknown),
            count_read_failed: get(&c.count_read_failed),
        }
    }
}

impl LifecycleCounters {
    pub(super) fn store_counts(&self, read: impl Fn(u32) -> Option<u64>) {
        for (index, counter) in [
            (counts::FORK_OUTPUT, &self.fork.ring_lost),
            (counts::EXIT_OUTPUT, &self.exit.ring_lost),
            (counts::FORK_THREAD, &self.fork.kernel_threads),
            (counts::EXIT_THREAD, &self.exit.kernel_threads),
        ] {
            match read(index) {
                Some(value) => counter.store(value, Ordering::Relaxed),
                None => ExecCounters::add(&self.count_read_failed, 1),
            }
        }
    }

    pub(super) fn decode(
        &self,
        ctx: &SensorContext<'_>,
        recent: &mut RecentExits,
        bytes: &[u8],
    ) -> Option<LifecycleFacts> {
        // Even a cut record may have a kind. Use it for accounting only;
        // conversion validates the whole record before any event is kept.
        let hook = match bytes.get(4..).and_then(first_word) {
            Some(KIND_FORK) => &self.fork,
            Some(KIND_EXIT) => &self.exit,
            _ => {
                ExecCounters::add(&self.unknown_kind, 1);
                return None;
            }
        };
        match lifecycle::convert(bytes) {
            Ok(facts) => {
                match facts {
                    LifecycleFacts::Fork(f) => {
                        if f.creator.is_none() {
                            ExecCounters::add(&self.missing_creator, 1);
                        } else if f.parent_differs() {
                            ExecCounters::add(&self.parent_differs, 1);
                        }
                    }
                    LifecycleFacts::Exit(e) => {
                        if !recent.first(e.id) {
                            ExecCounters::add(&self.duplicate, 1);
                            ctx.filtered(1);
                            return None;
                        }
                        if e.status == StatusSource::Unknown {
                            ExecCounters::add(&self.status_unknown, 1);
                        }
                    }
                }
                ExecCounters::add(&hook.accepted, 1);
                return Some(facts);
            }
            Err(Rejected::Malformed(_)) => ExecCounters::add(&hook.malformed, 1),
            Err(Rejected::NoKey) => ExecCounters::add(&hook.no_key, 1),
            Err(Rejected::LastThreadUnknown) => ExecCounters::add(&self.last_thread_unknown, 1),
            Err(Rejected::ThreadCreated | Rejected::ThreadExited) => {
                ExecCounters::add(&hook.reader_threads, 1);
                ctx.filtered(1);
            }
        }
        None
    }
}
