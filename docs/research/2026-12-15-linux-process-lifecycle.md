# Linux fork and exit tracepoints: process identity and status

- Date: 2026-12-15
- Task: P1.3.2
- Status: complete (upstream source review only; no distribution or VM verification)

## Question

When do scheduler events describe a new process or the end of one, and
which parent and exit status can the Linux sensor report?

## Summary

- Fork runs before child wakeup. The creator is not always the real parent.
- A non-leader exec keeps the process identity. A leader exit alone does
  not end it.
- A zero live count establishes group exit, not which thread decremented
  it to zero. Several records can describe one death.
- The status a parent reaps can differ from the exiting thread's status.
  Report an unknown status rather than guess.
- One BPF ring orders reservations, not timestamps or concurrent hook entry.

## Findings

**Fork.** After `copy_process` succeeds, `kernel_clone` calls
`trace_sched_process_fork(current, p)` before `wake_up_new_task(p)`.
Raw arguments 0 and 1 are the creating task and the child. The formatted
`parent_pid` is the creator's task ID, not necessarily its TGID.
`CLONE_PARENT` gives the child the creator's `real_parent` instead of the
creator. `CLONE_THREAD` shares the creator's TGID; a child with `pid != tgid`
is a thread, not a new process. See v5.14 [fork.c][fork] and [sched.h][sched].

**Exec.** When a non-leader execs, `de_thread` copies the old leader's
`start_time` and `start_boottime`, exchanges thread IDs and transfers the
TGID. The process key (TGID and leader boot start) survives the change of
leader. See v5.14 [fs/exec.c][exec].

**Exit.** `do_exit` decrements `signal->live` with `atomic_dec_and_test`
and writes the task's `exit_code` before the tracepoint. The v5.14
[prototype][sched] takes only the task. [v6.16][modern] also passes
`bool group_dead`, the result of that specific decrement. Compare
[v5.14][exit] and [v6.16][newexit] `kernel/exit.c`.

The sensor reads `live` from the current task's shared signal structure,
not the extra argument. If A decrements 2 to 1 and B decrements 1 to 0
before A reaches the hook, both can read zero. A positive count means
another thread has not yet decremented, even if the leader is exiting.
An unreadable count cannot establish process death.

**Status.** For ordinary parent reaping, `wait_task_zombie` selects
`group_exit_code` if `SIGNAL_GROUP_EXIT` is set, otherwise the waited-for
leader's `exit_code`. This is not every wait path: [v5.14][exit] uses
`p->exit_code` directly for `WNOWAIT`. In [v6.16][newexit],
`synchronize_group_exit` sets the group flag and code when `quick_threads`
reaches zero without an existing group exit. That happens before the
`live` decrement; the two counters need not reach zero on the same thread.

Without a group status, a non-leader observing zero cannot substitute its
own code. The leader may have decremented but not yet written its code.
In [v5.14][exit], `exit_notify` sets `EXIT_ZOMBIE` after the write and
an untraced leader with other threads is not immediately reaped. The
sensor accepts the leader's own record or a separate leader code read
after observing `EXIT_ZOMBIE`. Separate reads are not an atomic snapshot;
this review does not establish memory ordering across architectures.
Missing status reads, an unconfirmed leader in the fallback path or an
invalid termination word leave both code and signal absent.

**Delivery.** [BPF ring buffer design][ring] specifies serialized
reservations and independent commits. A later committed record waits for
earlier reservations. The [programs][programs] assemble records before
output to one ring. A successful fork output therefore precedes that
child's own exec or exit output, but concurrent producers can reserve in
a different order from their timestamps. A full ring can refuse a record.

## Implications

Keep the creator on `process.fork` and the observed real parent separate.
The [reader][reader] and [conversion][conversion] use a bounded history of
4096 deaths keyed by TGID and unrounded boot start. The first record wins:
a duplicate with better status cannot repair an unknown one, and eviction
limits duplicate suppression. See [Linux sensors](../architecture/LINUX-SENSORS.md).

## Follow-up

In disposable guests, compare events with parent wait results for a leader
exiting first and concurrent exits. Check non-leader exec and short-lived
children. Upstream signatures do not establish vendor backports, successful
attachment or delivery on either target kernel.

[fork]: https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/fork.c
[sched]: https://raw.githubusercontent.com/torvalds/linux/v5.14/include/trace/events/sched.h
[exec]: https://raw.githubusercontent.com/torvalds/linux/v5.14/fs/exec.c
[exit]: https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/exit.c
[modern]: https://raw.githubusercontent.com/torvalds/linux/v6.16/include/trace/events/sched.h
[newexit]: https://raw.githubusercontent.com/torvalds/linux/v6.16/kernel/exit.c
[ring]: https://raw.githubusercontent.com/torvalds/linux/v5.14/Documentation/bpf/ringbuf.rst
[programs]: ../../crates/sensor-linux-ebpf/src/exec_sensor.rs
[reader]: ../../crates/sensor-linux/src/exec/sensor/records.rs
[conversion]: ../../crates/sensor-linux/src/lifecycle.rs
