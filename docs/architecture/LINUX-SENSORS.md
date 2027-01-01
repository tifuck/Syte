# Linux sensors

The event path carries process exec, fork and exit, outbound TCP attempts,
fixed system file notifications and opt-in home file notifications. The
[opt-in socket monitor](#socket-monitor) adds TCP listen, accept and close
events. Its records, sampled holders and packet observations are distinct
sources. See [coverage](../status/README.md) for implementation status.
Research basis:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md).
Decision: [../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md](../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md).

## Backends

| Backend | Gives us | Needs |
|---|---|---|
| eBPF (aya; CO-RE via C shims, ADR-0010) | process lifecycle, TCP attempts and transitions; optional TCP and UDP socket operations | BTF and ring buffer; floor 5.14 (ADR-0011) does not guarantee optional hooks |
| fanotify | system file notifications; separate lab-only exec permission group | directory handles for notifications; `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` for permission events |
| inotify | opt-in home write-close and move-in hints | verified local homes, root in host namespaces |
| filtered packet socket | opt-in UDP metadata; additional DNS questions and selected replies | unambiguous host addresses, forwarding disabled |
| local system journal | opt-in [PAM outcome reports](#auth-sensor) for network audit | structured audit entries and a verified live reporter |
| procfs | startup lineage, exec enrichment, on-demand process and socket samples | readable entries and matching process keys |

Other backend options (design only):

| Backend | Intended use | Context |
|---|---|---|
| netlink proc connector | exec/fork/exit (pid only) | fallback for kernels without usable eBPF (v1, P6.7.7) |
| netlink sock_diag | socket snapshot with owner inode | startup snapshot, cross-view checks |
| netlink uevent / udev | USB device attach and mount events | v1 USB monitoring |
| procfs / sysfs / efivars | process, module, mount, cmdline and Secure Boot snapshots | startup snapshot, enrichment, boot checks, cross-view |
| journald / utmp / wtmp | login and session inventory | login context beyond the reporter |
| audit (optional) | syscall records | fallback only; conflicts with auditd as sole owner |
| inotify | file changes without attribution | last-resort fallback (v1, P6.7.7) |
| nftables (netlink) | packet filtering | response, not a sensor |

The **capability probe** (P1.4.3) checks BTF, BPF ring buffers, the BPF LSM,
cgroup v2, fanotify and systemd at startup. The process sensor is not
attempted when BTF or ring buffers are known missing. `ctl status` lists
each capability and marks required ones. The health summary also checks
process and TCP hooks, flow tracking, system watches and losses. Attachment
alone cannot date a [successful check](OVERVIEW.md#last-successful-checks).

Optional checks do not gate the sensors. `kernel.version_floor` compares
`/proc/sys/kernel/osrelease` with 5.14 (ADR-0011), independently of BTF
and backported APIs. As root, `fanotify.permission`, `fanotify.mark_ignore`
and `fanotify.mark_evictable` test permission masks and mark flags with
remove-only requests on empty groups. `fanotify.report_target_fid` tests
group creation with `FAN_REPORT_TARGET_FID` and its prerequisites. No
probe installs a mark or intercepts an open. API acceptance does not prove
event delivery on a filesystem. The file sensor still checks `FAN_RENAME`
itself. Probe failures do not activate a fallback backend.

## Process sensor

- eBPF on stable tracepoints first (`sched_process_exec`, `sched_process_fork`,
  `sched_process_exit`); kprobes or fentry only where no tracepoint exists.
- Per `process.exec`, where known: process and parent keys, name,
  credentials, capabilities, bounded argv with truncation flag, tty,
  session and cgroup ids, executable identity (device and inode) and
  standard stream kinds. Live enrichment can add an executable path and
  `memfd` or `deleted` evidence. No cwd or environment.
- Startup (P1.3.4): seed the tree from a bounded `/proc` walk of existing
  processes. Loaded mappings and open socket inventory belong to the
  separate full snapshot below.
- Design only: credential changes (`commit_creds`), capability changes,
  `setuid` family.
- Design only: `ptrace`, `process_vm_writev`, `memfd_create`, `execveat`
  on a memfd, `init_module` / `finit_module`, other processes' BPF loads,
  `mount`, `kexec_load`, `prctl(PR_SET_NAME)` and `/proc/<pid>/comm` renames
  (P2.3.5).
- Kernel-struct reads (for example the parent task, the argument range in
  `mm`, credentials) use CO-RE to relocate field offsets against kernel BTF.
  With aya these reads live in C shims until Rust emits CO-RE relocations
  (ADR-0010).

### Process-key start time

The process key is `(pid, start_ns)` (OVERVIEW.md, event model). The startup
snapshot reads the start time from `/proc` and the live sensors from the
kernel's `task_struct`; both must give the same number for the same process,
or lineage breaks. Compare published keys within one agent run (`boot_id`).
A key is not an executable identity, a login or proof of current liveness.

**Rule.** `start_ns` is the process's start on `CLOCK_BOOTTIME`, cut down to
whole clock ticks of 10 ms (`USER_HZ` = 100) and expressed in nanoseconds:

- `/proc` side: `start_ns = starttime * 10_000_000`, with `starttime` the
  22nd field of `/proc/<pid>/stat`.
- eBPF side: `start_ns = (b / 10_000_000) * 10_000_000`, with
  `b = task->group_leader->start_boottime` (integer division, so it
  truncates as the kernel does).
- `pid` is the thread group id (the process id, not a thread id) as seen
  from the host's pid namespace.

**Why this rule.**

- `/proc/<pid>/stat` field 22 is `nsec_to_clock_t(timens_add_boottime_ns(
  task->start_boottime))`
  ([fs/proc/array.c](https://github.com/torvalds/linux/blob/master/fs/proc/array.c),
  `do_task_stat`). `start_boottime` is `ktime_get_boottime_ns()` taken in
  `copy_process`
  ([kernel/fork.c](https://github.com/torvalds/linux/blob/master/kernel/fork.c)).
  The field is in clock ticks; divide by `sysconf(_SC_CLK_TCK)`
  ([proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)).
- `nsec_to_clock_t` is a plain integer division by `NSEC_PER_SEC / USER_HZ`
  when `USER_HZ` divides 10^9
  ([kernel/time/time.c](https://github.com/torvalds/linux/blob/master/kernel/time/time.c)).
  `USER_HZ` is a fixed ABI value, 100 on every architecture except Alpha
  (1024)
  ([uapi asm-generic/param.h](https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/param.h),
  [arch/alpha param.h](https://github.com/torvalds/linux/blob/master/arch/alpha/include/uapi/asm/param.h)),
  and it is what `sysconf(_SC_CLK_TCK)` returns: the kernel passes
  `CLOCKS_PER_SEC` (= `USER_HZ`) as `AT_CLKTCK` in the aux vector
  ([fs/binfmt_elf.c](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c),
  [time(7)](https://man7.org/linux/man-pages/man7/time.7.html)). The
  sensor therefore uses the constant 100 instead of a syscall; a test
  checks it against `AT_CLKTCK` in `/proc/self/auxv` on every test host.
- Nothing in `/proc` gives the start time finer than a tick, so the live
  side must drop the same precision. `start_time` (`CLOCK_MONOTONIC`) is the
  wrong field: it stops during suspend, so it drifts from `/proc` after the
  first suspend.
- Exec keeps the key: when a non-leader thread execs, `de_thread` copies
  the old leader's `start_time` and `start_boottime`
  ([fs/exec.c](https://github.com/torvalds/linux/blob/master/fs/exec.c)).
  Reading `group_leader->start_boottime` gives the same value for every
  thread of a process.

**Resolution loss.** Reuse of a pid within the same 10 ms tick can give
two lifetimes the same key. When the tree observes the exit, a subsequent
fork or exec can start a new lifetime. A missed exit can hide the boundary.
`start_ns` is an identifier, not a precise timestamp. See
[kernel/pid.c](https://github.com/torvalds/linux/blob/master/kernel/pid.c)
and [clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html).

**Time namespaces.** The offset added by `timens_add_boottime_ns` is that
of the *reading* task's time namespace (`current->nsproxy->time_ns`,
[time_namespace.h](https://github.com/torvalds/linux/blob/master/include/linux/time_namespace.h)),
not that of the process read. When the agent runs in the initial time
namespace (offset 0), `/proc` gives host `CLOCK_BOOTTIME` values for every
process, including processes in containers with a boot-time offset
([time_namespaces(7)](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)).
eBPF reads `start_boottime` raw, also without an offset. Joining process
keys needs both the host pid and the unshifted start time. The same
namespace checks gate both live collection and startup seeding.

**Namespace checks (P1.4.10).** Before registering sensors, `probe` checks
`/proc/self/ns/{pid,time}` on nsfs against the initial namespace inodes.
A missing entry counts as a kernel without that namespace type only when
`mnt` in the same directory is readable on nsfs. `status` reports
`namespace.pid.initial` and `namespace.time.initial` independently: only
an initial namespace or a kernel without that type counts as available.
See the [kernel contracts](../research/2026-12-15-initial-pid-time-namespaces.md).
The control socket checks `SO_PEERCRED` before assigning a role. It closes
the connection on error, a wrong reply length or a nonpositive pid,
including pid 0 for a peer invisible in the agent's pid namespace.

**Timestamps (decided in P1.3.1).** On Linux `ts_mono_ns` is
`CLOCK_BOOTTIME` in nanoseconds, for every sensor and for every event the
agent raises itself (health alerts included). Startup seeds are tree
state, not timestamped events.

- `CLOCK_BOOTTIME` keeps counting during suspend, so dedupe and incident
  windows measure real elapsed time across suspend and resume, and one
  clock serves kernel records and agent-made events alike. `CLOCK_MONOTONIC`
  stops during suspend: mixing the two would reorder events after the
  first suspend.
- It is the clock of the process-key start time, at full resolution:
  `start_ns` is cut to 10 ms ticks, `ts_mono_ns` is not. Compare the two
  only at tick resolution (`start_ns <= ts_mono_ns` holds).
- eBPF reads it with `bpf_ktime_get_boot_ns` (kernel 5.8, below the
  ADR-0011 floor), userspace with `clock_gettime(CLOCK_BOOTTIME)`.
  `CLOCK_MONOTONIC` stays only where an outside protocol asks for it
  (systemd `MONOTONIC_USEC=`), never in an event.
- The wall time of a kernel record is a wall-clock reading minus the
  record's age on `CLOCK_BOOTTIME`, using one clock pair per emitted
  batch (`exec::wall_ns`). Fanotify and inotify events use the time the
  batch is read, not the time of the underlying changes.
- `exec::sensor::EVENT_CLOCK` selects `ClockId::Boottime`. A userspace
  deadline for a worker is separate from the event timestamp.

### Live exec records (P1.3.1)

`crates/sensor-linux-ebpf/src/exec.rs` defines the record layout and decoder.
`src/exec_sensor.rs` writes it using the CO-RE shim `shim/exec_record.c`
(built by `scripts/ebpf-build.sh`). `crates/sensor-linux/src/exec.rs`
converts it into a `process.exec` event. See the
[guest results and limits](../../tests/integration/README.md#exec-sensorsh-results-2026-12-15).

- **Producer.** The hook attempts one record per exec in a per-CPU scratch
  buffer; only the bytes written for this record are copied to the 4 MiB
  ring (`bpf_ringbuf_output`); a full ring is counted, never waited on.
  The record's flags are set in the header in that map value, and the
  sent size is `exec::record_size` over the header's two stored lengths
  (each checked against its maximum); the 5.15 verifier (Ubuntu 22.04)
  needs both forms to keep its state count and the output bounds (P1.3.7).
  The file name comes from the tracepoint's `__data_loc` field, the
  arguments from `mm->arg_start..arg_end` through `bpf_probe_read_user`
  (a page not present fails the read, and the record says so). Every
  pointer that may be NULL (terminal, descriptor file, socket) is checked
  in Rust before the shim follows it.
- **Same key, several execs.** A process can exec again without a new
  start time, so several exec records share one key. Userspace enrichment
  must not attach `/proc` data read after a later exec of the same key to
  an earlier record: it compares the exe identity from the record with the
  one it reads, and discards its result when a newer exec record for the
  key has arrived meanwhile.
- **Reader (`ExecSensor`, `crates/sensor-linux/src/exec/sensor.rs`).**
  Loads the object from bytes the caller supplies (never a path it is
  given) and attaches the tracepoint. It waits on the ring buffer's
  descriptor (`poll`, timeout at most 100 ms). This does not bound time
  spent in `/proc` reads. A live pass drains up to 256 main records,
  32 separate TCP flow records and 32 records per optional socket ring.
  Counters distinguish malformed and no-key records (read, never sent),
  ring and assembly losses (per-CPU counters
  sampled about once a second and at stop), enrichment attempts and
  shutdowns with a backlog that could not be counted. Wall time is the
  wall clock minus the record's age on `CLOCK_BOOTTIME`.
- **Object and reader must match.** Before attaching, the reader checks
  that the program's scratch buffer has the size of one largest record of
  its own layout version; a record of an earlier version that still
  arrives (recognised by that version's own size rule) stops the sensor.
  Both are sensor failures naming the two versions or sizes (no record
  content), so `sensor.process.attached` returns to 0 and
  `agent:sensor-failed` is raised; garbage records stay counted as
  malformed and do not stop it.
- **Shutdown.** Clear the live gauges, attempt every detach, flush pending
  events, then drain at most 65536 main records, rejects included. An
  earlier exec layout stops decoding immediately, even during shutdown:
  keep the valid prefix, never read the tail. That mismatch, a failed
  detach or reaching the drain bound increments `shutdown.backlog_unknown`.
  Drain up to 65536 flow records separately and sample kernel losses
  even on these paths.
- **Enrichment (`exec/enrich.rs`).** `/proc/<pid>/exe` can add the exe
  path and fileless evidence. Both `stat` reads must match the pid and
  start tick. Before and after reading the link, the pinned regular file
  must match the record's device and inode. A full batch or shutdown drain
  skips enrichment (`exe.busy`). Otherwise the reader checks for a later
  exec of the same key in the batch and drains again before emission.
  A later exec (`exe.superseded`) or full second drain discards both fields,
  not the kernel facts. `exe.enriched` counts successful lookups before
  that second check, not paths or fileless labels delivered.
- **Residual limits.** The working directory is not reported: `/proc`
  shows only the current one, which a process can change right after its
  exec. Overlayfs layers, network and FUSE filesystems, and btrfs where
  the kernel's BTF lacks the btrfs types (btrfs a module) give no
  `exe_id` and so no path (`exe.id_unverified`), never one matched by
  inode alone or by a mountinfo device.
  A same-file re-exec whose record is not yet in the ring when
  the reader checks (the window between the exe switch and the
  tracepoint) is not caught. Same-tick pid reuse passes the start-time
  check. The path describes the observed link, not necessarily its spelling
  at exec.
- **File name.** Its `__data_loc` word is read through the tracepoint
  record's BTF type (`trace_event_raw_sched_process_exec`), so the loader
  relocates its offset. A `FILENAME` bit tells a name read (possibly
  empty) from one not read; an unread name keeps the event. Only when the
  resolved exe path is absent, for example after a rapid exit, does the
  sensor pass a captured name through as `Exec.requested_path`. The
  unverified name may be relative, truncated or name a script rather than
  its interpreter. Never open it or treat it as file identity.
- **Drops.** `EXEC_RECORD_DROPS` counts records not sent, per CPU: index
  0 the ring refused them (full or another output error), index 1 the
  program could not assemble them. Missing values are not drops.
- **Kernel-skipped runs (unmeasured).** Runs of the program that the
  kernel skips before it starts are in neither drop counter. Two causes in
  the upstream sources: perf recursion (`perf_trace_buf_alloc` gives NULL;
  never counted on any checked version) and another BPF program active on
  the CPU (`trace_call_bpf`; counted in the program's `recursion_misses`
  only from upstream v6.7, not in v5.14 to v6.6). The agent does not read
  `recursion_misses` yet. If it does, a nonzero value is a lower bound;
  the field present, 0, missing or malformed proves nothing, vendor
  kernels included. No total exec loss is ever reported as verified 0.
  Research: ../research/2026-12-15-bpf-tracepoint-recursion-misses.md.
- **Exe identity.** `exe_id` means what `stat(2)` gives for the exe
  (`st_dev`, `st_ino`), as in the startup snapshot. The program reads the
  superblock device, inode and filesystem magic; on btrfs it also reads
  the subvolume's anonymous device, which `btrfs_getattr` reports as
  `st_dev`, through local `___am` types guarded by
  `bpf_core_type_exists` (relocated against vmlinux BTF; unavailable
  where btrfs is a module). Userspace takes the superblock device only for
  ext2/3/4, xfs and tmpfs, the subvolume device on btrfs, and nothing
  otherwise. Research: ../research/2026-12-15-btrfs-exec-identity.md.
- **Registration (`crates/agent/src/sensors.rs`).** The agent embeds the
  `exec-sensor` object at build time (`SYTE_EXEC_SENSOR_OBJECT` and
  `SYTE_EXEC_SENSOR_SHA256`; `build.rs` refuses a wrong digest or
  a non-eBPF file) and never reads one from a path at runtime. A build
  without it registers no process sensor, logs that `process.exec` is not
  covered and reports `sensor.process.built_in` 0. If either namespace
  is non-initial or unknown, the agent does not register the embedded
  sensor. It still starts, raises `agent:sensor-failed` and
  reports `sensor.process.built_in` 1 and `sensor.process.attached` 0.
  When the namespace and capability gates pass, the sensor runs on its
  own thread. Missing BTF, insufficient privileges, object-wide load failure
  or failure of the required exec hook leaves process and connect events
  uncovered. Fork, exit and connect failures after exec attaches are
  handled separately (below).
  A ring buffer that can no longer be waited on (a `poll` error, hang-up or invalid
  descriptor) ends the run as a failure after the usual shutdown. Its
  counters follow the pipeline's in `status` (`sensor.process.*`).
- **Record.** `crates/sensor-linux-ebpf/src/exec.rs` (layout version 2): a 200-byte header
  (ABI version, a bit per value read, ids, times, credentials,
  capabilities, exe identity, tty, the three standard descriptors), then
  the file name passed to exec (at most 4096 bytes) and the argument area
  `mm->arg_start..arg_end` (at most 8448 bytes, the userspace argv budget
  with its NULs), each only as long as used. The decoder accepts exactly
  one self-consistent record and never panics: size, ABI version, defined
  and non-contradicting flag bits, padding, every unread value 0, the
  argument length equal to `min(args_size, 8448)` with the cut flag set
  exactly when `args_size` is larger (both 0 when the read failed), a
  cut file name exactly 4096 bytes, and a read terminal device never 0.
- **Tracepoint facts.** The hook reads in the context of the task that
  exec'd. A rapid exit need not lose the kernel record but can prevent
  userspace enrichment. The process key is the tgid plus
  `group_leader->start_boottime` cut to ticks; the parent key is
  `real_parent->tgid` plus `real_parent->group_leader->start_boottime`,
  dropped when the parent started later than the child.
- **Missing is explicit.** A value the program could not read has its bit
  clear and stays absent; 0 is never a sentinel (uid 0, session 0). A
  record without a start time or tgid has no trustworthy key and gives no
  event (counted). An unread argument area gives an empty argv flagged
  truncated; a cut one is flagged truncated; an empty one that was read
  is complete. Bytes that are not UTF-8 are
  kept as bytes.
- **Credentials.** All eight ids (real, effective, saved, file system)
  and the four capability sets after the exec, from `task->real_cred`, so a
  set-user-id exec shows real and effective ids apart.
- **Terminal.** A has-terminal value (`signal->tty` present) separate from
  the name, which is set only where the kernel fixes it (`pts/<n>`,
  `tty<n>`, `ttyS<n>`) as in the snapshot. The flag is
  `ProcessSnapshot.has_tty`, absent when not read, so unknown stays apart
  from false (RULES.md B.2, item 8).
- **Standard streams.** From the open file of descriptors 0 to 2: the
  inode mode and device, and for a socket `sk->sk_family`, so the family
  holds in any network namespace (`net_socket` for IPv4 and IPv6,
  `unix_socket`, otherwise `socket`). A `STDIO_READ` bit says the
  descriptor table was inspected, so three outcomes stay apart: not
  inspected (no `stdio`), partly (a descriptor unreadable, no `stdio`)
  and fully (each open with its kind, or `closed`). The conversion
  reports which (`StdioState`) for counters. An open descriptor whose
  mode has no known file type is `other`, never `closed` or a socket, and
  the event is kept; the family counts only for a socket mode. Without a path, a
  character device is a terminal by its major number or as the
  controlling terminal, not by its name.
- **Not in the record.** The resolved exe path, working directory,
  environment, fileless classification, login origin and container. The
  tracepoint filename supplies none of these.

- **Live fileless evidence.** The kernel must report zero links at exec
  (`exe_nlink`), and the reader must confirm zero links before and after
  enrichment. An executable unlinked only after exec cannot set `fileless`.
  The pinned regular file must match the recorded device and inode, with
  consistent, complete absolute link text ending in ` (deleted)`. `memfd`
  requires the `/memfd:` prefix and private shmem device. `deleted` requires
  ext2/3/4, XFS or verified Btrfs and excludes ambiguous anonymous names.
  Missing evidence leaves the flag unknown.

### Fork and exit records (P1.3.2)

See [guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15)
and [kernel semantics](../research/2026-12-15-linux-process-lifecycle.md).

- **Hooks.** `sched_process_fork` as a raw tracepoint (its
  [arguments](https://github.com/torvalds/linux/blob/master/include/trace/events/sched.h)
  are the parent and child `task_struct`; the classic
  tracepoint record holds only pids and names, so the child's tgid and
  start would be unreadable) and `sched/sched_process_exit` as a classic
  tracepoint, read through `bpf_get_current_task` (the exiting task is
  current), so the program does not depend on the tracepoint's
  arguments, which gained `group_dead` in recent mainline. Both in the
  `exec-sensor` object (sections `raw_tp/sched_process_fork` and
  `tracepoint/sched/sched_process_exit`), CO-RE reads in its shim
  (`am_fork_*`, `am_exit_*`, and the exec shim's start and parent
  reads), read-only, audit-only. `scripts/ebpf-build.sh` checks each
  program's CO-RE records apart from the exec program's.
  The fork tracepoint fires in `kernel_clone` before the child is first
  woken ("Do this prior waking up the new thread",
  [kernel/fork.c](https://github.com/torvalds/linux/blob/master/kernel/fork.c)),
  so a successful fork record precedes the child's first exec or exit.
- **One ring, one order.** Fork and exit records go to the exec
  program's ring (`EXEC_RECORDS`), so the reader gets fork, exec and exit
  in the order the kernel reserved them: a fork before the child's exec,
  an exec before its exit. This is not timestamp order across CPUs.
  Mixed batches retain that order through exec enrichment. Trade-off:
  the process kinds share one 4 MiB ring (connects may fill half of it,
  P2.2.1), so a fork flood can make the ring
  refuse exec records; each kind gets its own drop counter
  (`LIFECYCLE_COUNTS`, beside the unchanged `EXEC_RECORD_DROPS`; indexes in
  `lifecycle::counts`: fork and exit records the ring refused, thread
  creations and non-final thread exits filtered). Each program writes only
  its own indexes and shares no state with the others beyond the ring, so
  a fork or exit program that fails to verify or attach need not stop
  exec. Lifecycle records are built on the stack
  (88 bytes) and copied with `bpf_ringbuf_output`, so the ring slot is
  reserved only once the record is complete.
- **Record.** One fixed 88-byte record for both kinds, first word
  `LIFECYCLE_ABI` (family 1 in the high 16 bits, version 1), a value no
  exec layout version uses, so the reader tells the layouts apart by that
  word; the exec layout and `EXEC_ABI` 2 stay unchanged. A bit per value
  read, unread values and the other kind's fields 0, padding 0, `live`
  never negative; anything else is refused as malformed.
- **Keys.** Fork: the child's key is `child->tgid` plus
  `child->group_leader->start_boottime` cut to ticks; the creator's is
  the current tgid plus its group leader's start; the child's
  `real_parent` key is kept apart, since after `CLONE_PARENT` it is the
  creator's own parent. A creator or parent that started after the child
  is dropped, as for exec. Exit: the current tgid plus its group leader's
  start. No pid is ever looked up in `/proc`.
- **Threads.** A fork whose child has `pid != tgid` created a thread; an
  exit is a process death only when `signal->live`, read after this
  thread's decrement (`atomic_dec_and_test` before the tracepoint,
  [kernel/exit.c](https://github.com/torvalds/linux/blob/master/kernel/exit.c)),
  is 0. The programs filter the others before the ring and count them
  (`FORK_THREAD`, `EXIT_THREAD`); a record whose thread status could not
  be read is sent and left to the reader. The conversion refuses thread
  records too (`ThreadCreated`, `ThreadExited`). A leader
  that exits first (`pthread_exit` in `main`) is not a death. An unread
  `live` gives no death (`LastThreadUnknown`, counted), never an assumed
  one.
- **Racing last threads.** Two threads that exit together can both read
  `live` 0, so one death can give two records (common after
  `exit_group`). `RecentExits` keeps the last 4096 distinct deaths by
  tgid and raw (nanosecond) start across batches and shutdown. A new raw
  start is distinct even within the same 10 ms tick. The reader accepts
  the first death before queue admission: a duplicate cannot repair a
  missing status or a dropped event. A duplicate after eviction can pass.
- **Exit status.** For ordinary parent reaping (`wait_task_zombie`): the
  group exit code when `signal->flags` has `SIGNAL_GROUP_EXIT` (0x4 in
  v5.14 and mainline,
  [sched/signal.h](https://github.com/torvalds/linux/blob/master/include/linux/sched/signal.h)),
  else the leader's exit code when the last thread is the leader. When the
  last thread is not the leader and there was no group exit (plain
  thread exits on kernels before `synchronize_group_exit`), the leader
  may not have written its code yet. The exit program reads the leader's
  `exit_state` and then its `exit_code`. It records the latter only for
  `EXIT_ZOMBIE` (0x20,
  [sched.h](https://github.com/torvalds/linux/blob/master/include/linux/sched.h))
  as `leader_exit_code` with `LEADER_STATUS`. `do_exit` writes
  the code before `exit_notify` makes the task a zombie, and a leader with
  threads left stays a zombie until they are gone
  ([v5.14 kernel/exit.c](https://github.com/torvalds/linux/blob/v5.14/kernel/exit.c)),
  so that code is the one `wait` reports. Otherwise the status is left
  absent (`StatusSource::Unknown`). The two reads are not an atomic
  snapshot; ordering on arm64 remains unverified. A non-termination word
  gives no status. The core-dump bit is dropped (`Exit` has no field).
- **Events.** `process.fork`: `proc` the creator (absent when its key is
  not known; the event is kept), payload the child's key. `process.exit`:
  `proc` the process, payload `code` or `signal`, each absent when not
  known. Both stamped on `CLOCK_BOOTTIME` like exec. Neither carries a
  snapshot. The child's `real_parent` is used to count differences from
  the creator, not sent as a second parent or substituted for the creator
  (RULES.md 6.2).
- **Coverage.** Registration lists possible kinds, not live hooks. After
  exec attaches, `ExecSensor` tries fork, exit and connect (P2.2.1)
  independently. A missing
  program, verifier rejection or attach failure costs that hook. A missing
  `LIFECYCLE_COUNTS` map costs fork and exit; the compatible exec-only v2
  object still delivers exec. `on_attach` reports the results once. The agent
  retains them in `HealthRelay::process_startup`, logs each failure and
  raises `agent:sensor-failed` on partial coverage. Live gauges under
  `sensor.process.` are `attached` (exec only), `fork.attached`,
  `exit.attached` and `connect.attached`; `attach_failed` under each
  optional hook counts failed attempts. The VM check covered the missing map;
  unit tests simulate single-hook failures.
- **Accounting.** The reader dispatches on the first word's family, not
  record size. `seen` includes rejects. Fork and exit each count malformed
  records, missing keys, filtered threads, ring losses and events accepted
  before queue drops. Separate counters cover unknown kinds, missing
  creators, differing parents, unknown last-thread state, duplicate deaths
  and unknown status. Failed kernel counter reads keep the last values
  and increment `sensor.process.count_read_failed`.
- **Limits.** Kernel threads are reported like other processes. aya
  0.16 applies the CO-RE relocations of every program in the object at
  `Ebpf::load`, before any program is chosen
  ([aya/src/bpf.rs](https://github.com/aya-rs/aya/blob/aya-v0.16.0/aya/src/bpf.rs)).
  A field missing from the kernel's BTF only poisons the instruction
  ([relocation.rs](https://github.com/aya-rs/aya/blob/aya-v0.16.0/aya-obj/src/btf/relocation.rs)),
  so that program alone fails its verifier, but a relocation aya cannot
  apply at all fails the whole object, exec included. Every field the
  lifecycle programs read exists in v5.14 and mainline.
  Processes created by `create_io_thread` (io_uring workers) are threads
  and never hit the fork tracepoint. Kernel-skipped program runs are
  unmeasured, as for exec.

### Startup lineage (P1.3.4)

The `process-seed` worker calls `procfs::walk_seed(proc_root, cancelled)`
at most once, after the attachment callback confirms exec. The callback
follows all optional hook attempts; none has to succeed. The sensor does
not wait for the walk. Registration, `READY=1` and the first event are
not attachment signals.

- **Scope.** The seed shares the process reader below but skips `maps`,
  descriptor enumeration and `/proc/net`. It checks only `fd/0` to `fd/2`.
  A classified socket stays `StdioKind::Socket` (unknown family), even in
  the agent's network namespace. There is no socket or mapping inventory.
- **Bounds.** Stop at the first excess root entry (32768, including
  non-process entries), process (4096 records) or byte charge (8 MiB
  estimated). That estimate includes the record and parent-join arrays,
  retained heap and 1 MiB of scratch for a candidate and read buffers,
  not allocator overhead or an RSS guarantee. The cgroup mount lookup
  also has a 1 MiB input limit. Join parent keys only within the retained
  set, then return records in pid order. A cut keeps the prefix examined
  in directory order, not necessarily the lowest pids. `SeedSnapshot.limit`
  identifies the cut; file and stdio outcomes count only admitted records.
- **Liveness.** Check pid and start ticks before and after the read. If
  either `stat` shows `Z`, the consumer rejects the record rather than
  assuming the process is live or inventing an exit. A zombie leader can
  still have running threads, so this can miss a live group. `PF_EXITING`
  can suppress stdio without rejecting the whole seed. Same-key exec races,
  denied reads and lost lifecycle events can leave mixed or stale facts.
- **Handoff.** Only the records and whether a limit was hit go to the
  [consumer](OVERVIEW.md#event-model), not the walk's detailed counters.
  The consumer timestamps the handoff once and applies up to 16 records
  per event or idle wake. Earlier events cannot use later seed facts. Live
  lifecycle or snapshot evidence takes precedence even after eviction. A
  key-only non-lifecycle event bars a seed at or before its time, not a
  later snapshot of the same key.
  The worker logs the counters once on denied, malformed or failed reads
  or unknown stdio. Normal process exits and pid reuse alone do not warn.
  Cancellation before opening the root, between entries or during the
  parent join discards the walk (`Ok(None)`). It cannot interrupt a
  blocked filesystem call. A root open error fails the walk, not intake.

### Startup snapshot (P1.3.3)

The full inventory is a separate library API, not the daemon's seed.
`procfs::walk(proc_root)` in `crates/sensor-linux` reads `/proc` once and
returns a `Snapshot`: a `ProcessRecord` per process read, `SocketRecord`s
for matched holder/inode pairs and counters. It starts no threads, emits
no events and caches nothing. The individual read limits in
`procfs/limits.rs` apply, not the seed's 8 MiB estimate.

- **Per process.** `stat` (key, name, parent pid, session, tty, kernel
  thread flag, zombie), `status` (the eight POSIX ids, capability sets),
  `cmdline` (bounded `Argv`, truncation flagged), `exe` and `cwd`
  (readlink), the exe `FileId` (stat through `/proc/<pid>/exe`, works for
  deleted files), `cgroup` (v2 id), `maps`, `fd` (sockets and standard
  streams). Threads (`task/`) are not walked: `/proc` lists one entry per
  process.
- **Consistency.** `stat` is read first and last, with every other read of
  the process (the standard-stream stats included) between them; if the
  second read fails or shows another start time, the record is dropped
  and counted by cause. An exec during the read can still mix old and new
  fields under the same key.
- **Parent.** The parent key is the parent pid plus the parent's start time
  from the same walk, only if the parent started no later than the child.
  Otherwise none (counted). `stat` gives `real_parent`, so an orphan shows
  its reaper, not its creator.
- **Fileless (both walks).** The full inventory and startup seed share a
  weaker hint. A ` (deleted)` suffix suggests `deleted`, or `memfd` for
  a `/memfd:` prefix, unless the literal path resolves to the same file
  as `exe`. Even an unavailable identity can leave a hint. Neither walk
  knows the link count at exec or verifies a private shmem device. Neither
  produces a `process.exec` event.
- **File ids.** `exe` uses the device and inode from `stat(2)`. The walk
  converts `maps` device numbers to the same encoding, but they need not
  identify the same volume on Btrfs or overlayfs. Do not join on inode alone.
- **Cgroup id.** The inode number of the cgroup v2 directory, which is the
  kernel's cgroup id on 64-bit (`cgroup_id()` returns `kn->id`,
  [cgroup.h](https://github.com/torvalds/linux/blob/master/include/linux/cgroup.h);
  `kernfs_id_ino`,
  [kernfs.h](https://github.com/torvalds/linux/blob/master/include/linux/kernfs.h)),
  the value `bpf_get_current_cgroup_id` returns. The cgroup path is written
  raw by the kernel, so lines are checked strictly (exactly one `0::` line,
  no `..`); a newline in a delegated cgroup's name can still cut the path
  to a prefix inside that delegated subtree. Container resolution is P2.5.2.
- **Tty.** Named only where the kernel fixes the name: `pts/<n>` (136:n),
  `tty<n>` and `ttyS<n>` (major 4). Other terminals are left empty.
  `has_tty` is set from `tty_nr` (nonzero means a controlling terminal),
  and left absent for a process already exiting.
- **Not in `/proc`.** Login origin (P2.4.2), container (P2.5.2), argv as
  executed (a process can rewrite its `cmdline`). The environment is in
  `/proc` but not read: `Exec.env` stays empty.
- **Standard streams (P1.3.5).** `Exec.stdio` from descriptors 0, 1 and
  2, taken in the same pass over `fd` that finds sockets. The kernel writes
  the link text with `d_path`
  ([fs/d_path.c](https://github.com/torvalds/linux/blob/master/fs/d_path.c)):
  objects of the unmounted pseudo filesystems get a generated name
  (`socket:[<inode>]`, `pipe:[<inode>]`, `anon_inode:<type>`,
  `net:[<n>]`;
  [proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)),
  at most `NAME_MAX` bytes; every other file gets its path from the root,
  which always starts with `/` (plus ` (deleted)` when unlinked). A file
  named `socket:[1]` therefore shows as `/<dir>/socket:[1]` and cannot
  pass for a socket. Sockets (family below) and pipes are classified from
  the text, `anon_inode` and other names are `other`, and text of any
  other form is malformed. A path does not say whether the file is
  regular, a FIFO or a device, so the walk stats it through the `fd`
  link (at most three stats per process): a FIFO is `pipe`, a regular
  file `file`, a character
  device `tty` when its major is a terminal's (3, 4, 136 to 143, 5:0,
  5:1), when it is the controlling terminal from `stat` (any name, as in
  containers), or when its name is `/dev/pts/<n>`, `/dev/tty*` or
  `/dev/console`; anything else (`/dev/null`, directories) is `other`.
- **Socket families (P1.2.5).** A standard descriptor that is a socket is
  `net_socket` when its inode is in `/proc/net/{tcp,tcp6,udp,udp6}` (read
  anyway for the socket records), `unix_socket` when it is in
  `/proc/net/unix`
  ([proc_net(5)](https://man7.org/linux/man-pages/man5/proc_net.5.html)),
  and `socket` (family unknown) otherwise, counted in
  `stdio_sockets_unknown`. The family is never guessed. The unix table is
  read once per walk, only when a standard socket is in no TCP or UDP
  table, and keeps only the inodes asked about; lines are bounded
  (`UNIX_MAX_LINE`) and the path column is never split. A stat of the
  descriptor does not give the family, and `getsockopt(SO_DOMAIN)` needs
  the socket itself (`pidfd_getfd`, ptrace-level access): not used.
- **Family limits.** The full walk reads tables in the reader’s network
  namespace only. A socket missing from those tables can remain `socket`.
  The table reads follow the descriptor walk; intervening closes, inode
  collisions and ambiguous table entries can affect classification. The
  startup seed does not make these joins. Live exec gets the family from
  the socket itself when readable.
- **Stdio gaps.** `Stdio` has no unknown kind, so it is filled only when
  all three descriptors are known. A descriptor missing from a complete
  listing, or gone when read, is `closed` (`stdio_closed`). An unreadable
  `fd` or descriptor (`stdio_denied`), malformed text, a failed stat or a
  cut listing (`stdio_unknown`) leave the field empty. Kernel threads and
  processes exiting at either `stat` read (`PF_EXITING`, zombies
  included, whose files may already be released) get none. A descriptor
  replaced between its `readlink` and its stat can be misread. The stat
  reaches the open file, so on a hung network filesystem it can block, as
  the exe stat can.
- **Mappings.** Distinct executable mappings per process: files (path,
  `FileId`, ` (deleted)` marker), memfd, anonymous executable memory, and
  named regions (`[vdso]`, `[anon:<name>]`). Non-executable mappings are
  ignored. Paths unescape `\012` to a newline; since the kernel does not
  escape backslashes, a path is a hint
  ([proc_pid_maps(5)](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html)).
  The walk does not scan file contents. A caller opening a mapped file
  must verify its identity.
- **Sockets (full walk, not console observations).** Socket inodes from `/proc/<pid>/fd`
  (`socket:[<inode>]`) joined with `/proc/net/{tcp,tcp6,udp,udp6}`, giving
  the common `Connection` (protocol, local, remote), holder key, listening
  flag and optional TCP state. Covered: TCP and UDP in the agent's
  network namespace.
  Not covered: other network namespaces, raw, packet, unix and netlink
  sockets (counted as unmatched; `/proc/net/unix` serves only the
  standard-stream family). These are holder records, not `net.listen`
  events or evidence that every peer is connected.
- **Unprivileged.** Other users' `exe`, `cwd`, `maps` and `fd` may be
  inaccessible; the record keeps what was readable and the
  `files_denied` and `stdio_denied` counters show the gap.

### On-demand console observations (P10.1.5)

`processes.list` projects up to 512 live tree records, not a host census.
It can shorten names and paths and does not include exec-only fields.
The same publication carries a private tail of live keys for `observations`.
Above 512, the worker sorts by PID and start time and rotates successive
fresh samples, resuming at the next key or its successor if it exited.
A wire cut resumes at the first omitted process. Cached reads do not advance.
`eligible` counts published keys, `offered` the window passed to the sampler,
not the rows returned. Both `/proc/<pid>/stat` reads must match the key and show a
non-exiting process. Executable metadata must match device and inode across
readlink. These checks are not atomic and cannot detect every re-exec.

Authorized readers share one refresh at a time, with starts at least 5 s
apart and a 2 s deadline from the initiating request. Late results are
discarded, not published as fresh. A missed refresh leaves the previous
sample stale or returns `unavailable`; a blocked worker prevents overlap.
`gaps` and `socket_gaps` count causes, not distinct processes. Input limits,
read gaps and trimming for the wire can set `incomplete` even on a fresh
sample. Holder rows take priority over [recent activity](#recent-network-activity).

The sampler reads metadata, not executable contents, argv, environment or
traffic. During the same refresh the agent can separately read host dpkg
records and compare eligible executable bytes with `md5sums`. Ownership
and checksum agreement are hints, not trust decisions. No reader is needed
for independent network capture. Treat paths, labels, endpoints and DNS
names as private, untrusted data. See the
[sensor contract](../../crates/sensor-linux/README.md) for limits.

Unlike the full walk, the sampler groups holders by the device and inode
of `/proc/<pid>/ns/net`. The agent’s namespace gets first use of the
descriptor and table budgets. Its tables come from `/proc/net`, independent
of any sampled holder. For other namespaces the sampler checks a holder’s
process key and namespace immediately before and after reading its
`/proc/<pid>/net` tables. If either check fails, it discards those rows
and tries the next holder in that namespace without refunding bytes.
The sampler rechecks the holder's key, namespace and descriptor inode and
requires an unambiguous table match. Shared sockets can have multiple
holders. Sockets passed between namespaces can be missed. This is not a
stream of network events.

The full walk and the sampler read the table's state column. For TCP,
Linux codes 1 through 13 map to `established`, `syn_sent`, `syn_recv`,
`fin_wait1`, `fin_wait2`, `time_wait`, `close`, `close_wait`, `last_ack`, `listen`,
`closing`, `new_syn_recv` and `bound_inactive`. Omit `tcp_state` for UDP
and unknown codes. The state describes the socket at the read, not its
history, direction or bytes transferred. Neither a SYN state nor
`established` is joined to a `net.connect` attempt or used to infer its
outcome. Rows without an inode (for example, `TIME_WAIT`) are not holder
observations; an empty **Pending (SYN)** filter cannot rule out pending
handshakes. The sample triggers no alert or action.

The 512-key window bounds stat, cgroup and table reads to 13 MiB plus up
to 2564 overflow bytes, including two extra stat reads per foreign table
provider. Each table name shares one 256 KiB budget across all namespaces.
This excludes link reads (512 executable, 32768 descriptor reads shared
by all keys and 4096 descriptor rechecks), metadata, directory buffers
and allocations. These are work limits, not measured overhead or a wall
clock bound. A blocked syscall can outlast cancellation.

These limits apply to the standalone sampler, not to the cost of a full
agent refresh including package checks. See the [plan](../PLAN.md) for
performance goals.

## File sensor

**System paths (P2.1.1):** a fanotify `FAN_CLASS_NOTIF` group with directory
inode marks on `/etc/cron.d`, `/etc/profile.d` and `/etc/systemd/system`,
and on `/etc` and `/etc/systemd` to follow root creation and replacement.
It reports direct children and the exact names `ld.so.preload`, `profile`,
`bash.bashrc` and `crontab` under `/etc`. The agent requests target handles
and, in the initial PID and time namespaces, pidfds. It can fall back to
name notifications without either. A process key requires a live event
pidfd bracketing the `/proc` start-time lookup. A PID alone never suffices;
the key does not prove who wrote bytes. For non-deletes, `id` and `meta`
require a pinned regular child matching the kernel's target handle. Missing
evidence need not lose the name event. A single `DFID_NAME` with the
padded name `.` and exactly `FAN_ONDIR | FAN_ATTRIB` identifies the
marked directory itself. The sensor filters it without a child lookup or
loss; an unknown handle still counts as unmatched. The name `.` in a child or
rename record remains malformed. Overflow triggers a directory recheck,
not a replay. Limits and counters:
[FIM-WATCHLISTS.md 8.6](FIM-WATCHLISTS.md#86-first-slice-p211).

**Optional home watches.** A separate inotify sensor treats close-write
and moved-to names as hints. It pins and rechecks the current regular file,
its directories and account before reporting `file.write_close` or
`file.create` with identity and metadata, without a process or source name.
Inotify overflow signals loss without an immediate refresh. Neither a late
watch nor a refresh recovers missed changes. This is not a history of
prior contents or proof of download origin. See
[home scope and gaps](FIM-WATCHLISTS.md#home-notifications).

**Experimental permission group (P2.1.7):** only the separately opted-in
[preexec-lab responder](RESPONSE.md#experimental-pre-exec-denial) can
create a nonblocking `FAN_CLASS_CONTENT` group with `FAN_REPORT_PIDFD`.
The sole directory inode mark requests `FAN_OPEN_EXEC_PERM` with
`FAN_EVENT_ON_CHILD`. It covers direct children of root-owned `01777`
`/var/tmp`, never a mount or subtree. Require ext-family, XFS or Btrfs
on the root mount, root-owned `/` and `/var` without group/other write,
no symlink or mount crossing (including bind mounts). The mark follows
the directory inode, so the analyst rechecks the current entry using
metadata-only pins. There is no general open permission or ignore mark.

**Linux delivery failure:** `fanotify_read` can deny an exec before returning
if event descriptor creation or copying to userspace fails (Linux v6.12,
`fs/notify/fanotify/fanotify_user.c`). Syte then has no event to decide
or audit. Before marking and before each actual read, Syte probes for
six free descriptor slots. It releases the probes before proceeding.
This reduces `EMFILE` risk but cannot rule out an allocation race,
system-wide file exhaustion (`ENFILE`) or memory failure (`ENOMEM`).

For a delivered event the responder retains the original file for the
kernel reply and gives the analyst duplicate descriptors. Malformed
records, missing pidfds, read or reply errors and shutdown close the
group. This releases outstanding execs, not one already denied by Linux.
The kernel has no permission timeout. The mark does not cover scripts
read as data, objects read by a loader or memory-backed execution
outside the directory.

The rest of this section is design. Neither `rules/fim/` nor local FIM
lists and overrides drive the watches above.

- Two fanotify groups, because the kernel rejects permission classes on a
  group that reports file identifiers:
  - **Notification group (P2.1.1):** `FAN_CLASS_NOTIF` with
    `FAN_REPORT_DFID_NAME` and FID reporting, for create, write-close,
    move, delete and attribute change on watched trees. Directory inode
    marks where a root covers direct children; filesystem marks are an
    option for whole trees, mount marks are not usable
    (FIM-WATCHLISTS.md 8.3). Filesystems without usable handles (some FUSE
    mounts) produce counted, reported errors.
  - **Permission group:** separate from notifications as above. Broader
    open checks and clean-file ignore marks are not part of the experiment.
- Attribution: fanotify gives the pid; eBPF is to add the full process key
  (P2.1.2).
- **Clean-file cache (P2.1.6):** a file with a clean verdict gets a fanotify
  inode ignore mark without `FAN_MARK_IGNORED_SURV_MODIFY`, so the kernel
  clears it on the next modification and the file is re-evaluated without
  polling. Marks use `FAN_MARK_EVICTABLE` when the probe finds it, so they
  never pin inodes; otherwise the agent keeps a bounded set and removes the
  oldest. A rule update flushes them.
- Watch list from `rules/fim/` plus config. Sensitive paths are to be
  watched always.
- Broader execution coverage, including memory-backed files, needs a
  different hook such as BPF LSM (P7.3.5).
- Exclude by filesystem type (proc, sysfs, network filesystems by default).
- **Sensitive reads (P2.1.4):** reads of `/etc/shadow`, SSH private keys,
  cloud and Kubernetes credentials, browser profiles, crypto wallets,
  password managers, GPG keys, `.git-credentials`, `.netrc` and shell history
  through eBPF on the file-open path. Matching uses the opened file's dentry
  and parent-directory inode, not the path string the caller passed, so
  relative paths and symlinks do not evade it; watched inodes are refreshed
  when files are replaced by rename (editors, browsers, shell history).
  Cross-process `/proc/<pid>/mem` opens are reported too.

## Network sensor

### Outbound TCP connects (P2.2.1)

`net.connect` is the TCP attempt event for IPv4 and IPv6. It is separate
from the holder sample and transition history.

- **Hook.** A raw tracepoint on `inet_sock_set_state` in the
  `exec-sensor` object
  ([arguments](https://github.com/torvalds/linux/blob/master/include/trace/events/sock.h):
  the socket, old and new state). Only a TCP socket entering `SYN_SENT`
  gives a `net.connect` record. `connect(2)` makes that transition in the caller's
  context, after the peer is set and before the source port is chosen or
  the SYN is sent
  ([tcp_v4_connect](https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_ipv4.c),
  [tcp_v6_connect](https://github.com/torvalds/linux/blob/master/net/ipv6/tcp_ipv6.c)).
- **Meaning.** The socket entered `SYN_SENT`. This does not establish
  success or even that a packet left. An attempt that fails before that
  transition gives no event. No probe is sent and no payload is read.
- **Event.** `proc` is the current tgid with its group leader's start (the
  process key, no snapshot); `protocol` `tcp`, `direction` `outbound` and
  `remote`. `local` is absent. An IPv4-mapped peer is given as IPv4. The
  IPv6 scope id is not read, so a link-local peer has none. The address is
  the peer read from the socket after any cgroup BPF rewrite. The record
  does not identify the socket's network namespace.
- **Owner.** The key is read from the connecting task, never looked up. A
  connect by a kernel thread (network filesystems, extra MPTCP subflows)
  acts for a process the program cannot name: it is counted
  (`records.kernel_threads`) and gives no event. A connect the kernel makes
  inside a process's system call, such as a mount, names that process.
- **Ring and losses.** Records (48 bytes, `CONNECT_ABI`) share the process
  ring in reservation order. The program skips connect output when it sees
  more than 2 MiB unread, half the ring. This is a pressure check, not a
  reserved partition. The event queue behind the reader is still shared,
  but `net.connect`, `net.listen`, `net.accept`, `net.close` and
  `process.fork` have low priority. Under pressure they can evict each
  other, oldest first, but not exec, exit or file events.
  Queue losses set the `agent:queue-loss` health flag; kernel losses have
  separate counters. Under `sensor.process.connect.`:
  `attached`, `attach_failed`, `shutdown.detach_failed`, `lost.ring`
  (refused by the ring or its share), `lost.unreadable`,
  `records.kernel_threads`, `records.malformed` and `records.accepted`.
- **Failure.** The hook is optional: a missing program or `CONNECT_COUNTS`
  map, a verifier rejection or a failed attach leaves exec, fork and exit
  running, is logged and raises `agent:sensor-failed`.
- **Not in this event.** UDP, accept, listen, close, the outcome, or
  connections already open before attachment.

`tests/integration/tcp-connect.sh` checks this in a disposable guest over
loopback.

### Recent network activity

`observations` can include up to 64 recent entries per protocol, newest
first, independent of the holder sample. The worker copies histories from
sources reporting available at refresh time. They can include activity
outside the sampled lifetimes or after the sample started. An absent list
does not imply no activity. Times use `CLOCK_BOOTTIME`. These histories
never feed detection or response. The IP rule reads live events instead.
No startup reconstruction or replay.

- **TCP.** After writing an attempt to the main ring, the hook can track
  `CLOSE` to `SYN_SENT` with a socket association in `FLOW_STATE` (private
  16,384-entry LRU). It does not wait for event queue acceptance. Peer, socket
  association, state and time checks guard transitions. `FLOW_EVENTS`
  (1 MiB) carries establishment and close observations with the original
  attempt, never a kernel pointer. The original process key is not ownership
  of subsequent traffic. Only `SYN_SENT` to `CLOSE` sets `failed`. An
  unknown establishment is not a failure; missing close does not mean open.
  Optional `tcp_sock.bytes_sent` and `bytes_received` are socket counters
  sampled at close, not packet or wire totals. `sensor.process.tcp.available`
  requires the hook and maps; older objects may support attempts only.
  `established` and `closed` count accepted transition records, not unique
  connections. `missed` counts known tracking gaps, `lost` flow ring losses
  and `invalid` includes unreadable data and failed flow counter reads.
  They cannot account for every LRU eviction.
- **UDP.** With `agent.udp_monitor`, a separate worker samples local
  unicast packets on Ethernet and loopback in the host namespace. Loopback
  counts only the outgoing copy. Forwarding, bridges, enslaved interfaces,
  ambiguous addresses or **any** non-Ethernet, non-loopback link (including
  TUN or WireGuard) suspend capture for the whole host. The worker also
  rejects more than 32 interfaces or 32 local addresses. No tunnel decoding.
  The socket filter copies only IP and UDP headers except for bounded DNS
  candidates when enabled. The worker timestamps packets at read time and
  rechecks the address snapshot before publishing a batch and when idle.
  Capture, recheck or statistics failure pauses monitoring, clears recent
  packets and retries with backoff. Cached samples omit UDP activity from
  a revoked packet window. IPv4 options, fragments and IPv6 extension
  headers are not covered. Endpoints, direction and length describe a
  packet, not a process or delivery. With `agent.dns_queries`, a lowercase
  question name can appear here for up to 60 seconds, never an answer.

### UDP gaps

Under `network.udp.`, `dropped` is the saturating sum of three counts
since agent startup:

- `kernel_dropped`: losses reported by the packet socket.
- `recheck_discarded`: pending packets discarded when the local address
  check failed, not necessarily because an address changed.
- `other_discarded`: pending packets discarded after a receive or
  statistics error.

`stats_failed` counts failed reads, not packets. Both a batch statistics
read and the final read before closing the socket can fail. Even after
capture resumes, known drops or failed reads degrade active UDP and enabled
DNS coverage (`loss_since_start` or `drop_stats_failed`). A pending opt-out
shows `restart_required` instead of `degraded` but keeps the loss reason.
With zero drops, partial or conflicting detail cannot establish live coverage.
Older agents can report just the total; its causes cannot be reconstructed.
Filtered packets, history rotation and unseen traffic during pauses do not
count as drops.

### Socket monitor

`agent.network_monitor` enables separate IPv4/IPv6 records from the
process sensor. No startup reconstruction. The [kernel hooks](../../crates/sensor-linux-ebpf/README.md)
need matching BTF and programs. Function entry/exit probes also depend on
trampolines and helper support, including typed socket cookies for UDP.
Check each source in `network.list`; a working default connect hook does
not establish this coverage. Ring, map and queue losses can differ between
events and records. Kernel-skipped runs need not increment any counter.

- **TCP.** Track an outbound `CLOSE` to `SYN_SENT` with the existing
  attempt, never a second `net.connect`. Successful `inet_listen` and
  `inet_accept` returns supply the actual caller and socket, not proof of
  descriptor delivery. A passive handshake is not an accept. Follow
  observed establishment and terminal transitions; only `SYN_SENT` to
  `CLOSE` means explicit failure. A positive `errno` is sampled `sk_err`,
  not the syscall result or a diagnosis. Elapsed time runs from the
  observed start, not necessarily from the handshake. An absent close is
  unknown, not evidence of liveness. An already reset socket can have an
  accept without a recorded close. The private 16,384-entry association
  map refuses new entries when full. A 4,096-entry map guards concurrent
  access by socket; contention can cost a sample. The 1 MiB record ring is
  independent of `FLOW_EVENTS`. `net.listen`, `net.accept` and `net.close`
  also use the ordered process ring while at most a quarter is unread.
  Close names no process. The richer phase and counters stay on the record.
- **UDP** also needs `agent.udp_monitor` and host root in the initial
  user, PID and time namespaces and PID 1's mount namespace. The packet
  worker additionally needs the host network namespace. Independently
  attached IPv4/IPv6 wrappers report successful creation,
  bind, send and receive, and the start of final release (unknown closer)
  through a 256 KiB ring. A bind is not a listener. The message can name a
  peer. The connected socket's destination at return is weaker: reconnect,
  queued data or a corked send can make it wrong. It does not identify the
  sender of a received datagram. A connected send can supply a labelled
  destination; a connected-only receive cannot supply a peer for detection.
  Otherwise the peer stays absent, including ambiguous mapped sends. Unknown
  peers can contribute caller bytes but never a peer match. Unsupported
  endpoints such as multicast and broadcast are excluded from records.
  These are socket operations, not forwarded traffic. They can survive a
  packet worker pause. A wildcard address or namespace does not establish
  an interface, route, bridge, VPN, tunnel contents or delivery.
- **Identity.** Use agent boot, socket namespace inode and opaque socket
  lifetime, not a tuple alone. Caller PID and start time identify the
  observed operation; `originator` on a later transition refers to the
  earlier start. Neither proves current ownership of a shared or passed
  socket. A cgroup ID is not a container name. The feed waits up to 250 ms
  for evidence. TCP event links require matching operation, boot time,
  endpoints and actor. A caller image needs a prior file ID and a matching
  lifetime and file check afterwards; a first `/proc` read never backfills
  earlier calls. Rapid exits, re-exec, tick collisions and lost events can
  leave gaps. No inference from a holder or PID alone.
- **Accounting** (`agent.network_accounting`) records successful UDP
  operation lengths and positive `tcp_sendmsg`/`tcp_recvmsg` results for
  tracked sockets, with the caller at return. TCP transfers recheck the
  socket lifetime. Reads can continue after half-close. `tcp_recvmsg` flags
  are at zero-based argument 3 for four or five arguments, 4 for six.
  Other arities count as read errors. TCP direction is the opener's,
  not the byte direction. Peeks, truncated reads, worker
  calls and paths bypassing the probes are not measured. TCP deltas yield
  above half the ring unread and are limited to 4,000/s per CPU with a
  burst of 256. A measured UDP zero is not missing data. TCP establishment
  and terminal counters are cumulative socket readings; accept alone gives
  no baseline. Only linked differences can supply unattributed intervals.
  Sampled call bytes are lower bounds, not wire totals. Do not add or
  subtract socket counters and calls: retransmissions and unread data
  can differ. If a close shows activity beyond one possible FIN byte in
  a direction with no measured call, `gaps.traffic` can increase. Without
  a baseline this signals activity, not a delta. Never infer who performed
  missing calls or assume a sampled direction is complete.

### DNS evidence

The [packet scope](#recent-network-activity) and both `udp_monitor` and
`dns_queries` are required. The filter can copy up to 282 bytes of a local
outgoing UDP/53 question and, with `network_monitor`, 512 bytes of a reply
candidate for parsing. No raw payload is retained. Require one uncompressed
IN question. Match by namespace, client and resolver endpoints, transaction
ID, question and type within two seconds of the packet read. Accept only
positive replies with 1–8 distinct unicast A or AAAA answers for that
name and type, positive TTL, no aliases or authority records and at most
one empty OPT. No TCP DNS, encrypted DNS or resolver-chain inference.

Settle the packet window before publishing. Reused IDs within five seconds,
conflicts, malformed candidates, loss or overflow can suppress a match.
Keep at most 128 pending questions, 256 sends and 256 receive records.
A requester needs a drained window, matching namespace, explicit local
endpoint, resolver and length, and verified socket and process lifetimes.

- Normally the successful send returns within 250 ms **before** the
  question is read. Competing sends rule out attribution except for an
  isolated A/AAAA pair with two distinct compatible sends from the same
  process and socket. Without accounting only UDP/53 send lengths are
  requested for DNS. An answer need not have a known requester.
- A send returning **after** the question needs accounting and independent
  corroboration. Require an isolated question, a single eligible send,
  an unexpired matched answer and exactly one matching measured receive
  of that reply length by the same process on the same socket. Both calls
  must name the resolver in the message. The reply observation and receive
  must both be at or after the send return and within 250 ms of the
  question. Proximity alone never identifies the caller.

The send watermark is provisional. An empty drain and successful counter
sample allow 500 ms for in-flight hooks. Backlog can make `dns_requester`
unknown. A record arriving behind the watermark invalidates proof without
implying that the operation was lost. With replies enabled, the packet filters
partition ordinary UDP and DNS into separate queues. Ordinary packet
loss alone cannot invalidate a match; DNS gaps reset the matching window.
A stub resolver may itself be the caller. No visit, ownership of an answer
address or link to a later connection follows.

`network.list` holds at most 64 question/answer rows, questions for up to
five minutes and answers no longer than TTL or 60 seconds from the question.
Packet pause or scope loss revokes that window, not unrelated TCP evidence.
`network.dns.matched` counts matched addresses. `network.dns.lost` counts
refused questions, ambiguity, expiry, drops and gaps. An unsupported or
unsolicited reply alone is not a loss. A refused reply can preclude an
address link without invalidating an independently verified question.
See [network audit](DETECTION.md#network-audit) for live inputs, not replay.

### Planned coverage

- Raw and packet sockets, promiscuous mode changes: always reported
  (sniffing indicator).
- Later (P7.1): traffic-control or socket-filter programs for TLS SNI, JA4
  and HTTP host metadata; opt-in local pcap ring for flagged flows. TLS
  plaintext inspection is out of scope (decided 2026-12-12).

## Auth sensor

`agent.network_auth` separately opts into **live PAM outcome reports**.
It requires `network_monitor` and `network_detection`, the alert path,
real and effective root in the initial user, PID and time namespaces, and
PID 1's mount namespace. The [reader](../../crates/agent/src/daemon/network_auth.rs)
waits up to ten seconds for exec and at least one connect, listen, accept
or UDP hook before opening the local system journal via `libsystemd.so.0`.
No historical import, remote journal or text fallback. A source error or
loss of the required hooks stops the sensor. Restart to try again.

- Accept only structured kernel audit `USER_AUTH` (1100) entries with
  `_UID=0`, `PAM:authentication` and a success or failure result. Inspect
  at most 64 fields; require the nine selected fields once each, under
  128 bytes each including the key. Reject ambiguous or truncated input.
  Pause 50 ms after each 16 iterations, including rejected entries.
- Match the live reporter to an allowed system image for sshd, sshd-session,
  login, su or sudo. Require a root-owned regular file with no group or
  other write permissions. Check `/proc` lifetime on both sides of the
  device/inode comparison.
  The full start tick must precede the earliest plausible source time.
  Short-lived processes, alternative paths or missing audit fields can
  leave no evidence even when the reader is running.
- Require a current-boot receipt and source age at most one second.
  Compare journal monotonic receipt and realtime stamps against BOOTTIME
  and wall clock. Require elapsed times to agree within one millisecond.
  A discontinuity or journal invalidation restarts the window without
  replay. Date events from receipt, not a guessed order within the
  source millisecond.
- Emit `auth.login`, `auth.su` or `auth.sudo` with service, outcome and
  reporter key. Recheck consent before delivery to the consumer. No
  message, account, credentials, remote address, terminal or session is
  extracted. This is a report from a process, **not** proof of a login,
  a particular user or an authenticated connection. Only [same-caller
  citations](DETECTION.md#network-audit) can add this network context.

The remaining sections describe design goals, not additional event sources.
Session inventory and attribution to descendants are separate goals.

## Devices, desktop spyware and boot state (v1)

- **USB (P6.5.3):** kernel uevent / udev notifications for USB storage and
  HID devices; optional quick scan when a removable filesystem is mounted.
- **Desktop spyware signals (P6.6.4):** file-open hooks on input devices
  (`/dev/input/event*` for keyloggers), cameras (`/dev/video*`) and sound
  devices (`/dev/snd/*`), filtered against known desktop services. On Wayland
  and PipeWire desktops, screen and audio capture go through PipeWire and the
  XDG desktop portal over sockets and D-Bus, not device opens: v1 reports
  capture clients where those services expose them and documents the gap
  otherwise.
- **Boot integrity (P6.6.6):** read Secure Boot state from efivars, record
  `/proc/cmdline` against the baseline, watch `/boot/` and bootloader configs
  through FIM.

## Kernel and system state

- Module loads and unloads; kernel taint changes.
- eBPF programs loaded by others (rootkits use eBPF too).
- New SUID files, new file capabilities, new listening ports, new users.

## Containers

- Resolve cgroup id to container id and runtime (docker, podman,
  containerd) where metadata is available. Rules can match on it, including
  later container-escape rules (P7.3.4).

## Degraded mode (v1, P6.7.7)

Proposed fallback, not activated by the capability probe: without usable
eBPF, process events from the netlink proc connector plus
`/proc` reads (racy for short-lived processes), file events from fanotify,
network from periodic sock_diag snapshots, auth from journald. A fallback
could still miss argv for very short processes, syscall-level detections
and byte accounting. The probe reports capabilities, not coverage per rule.

## Overhead rules

- Prefer tracepoints (stable, cheap) over kprobes.
- Keep filtering in eBPF maps and clean-file skips in fanotify ignore marks;
  send only what rules need.
- Batch ring buffer reads; size buffers per CPU count.
- Each sensor exposes counters: events seen, filtered, sent, dropped.
