# Linux sensors

Status: design draft (P0). Research basis:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md).
Decision: [../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md](../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md).

## Backends

| Backend | Gives us | Needs |
|---|---|---|
| eBPF (aya; CO-RE field reads via C shims, ADR-0010) | process, syscall, file attribution, network, kernel events | BTF and ring buffer; supported floor 5.14 (ADR-0011) |
| fanotify | file create/modify/move/delete, open/exec permission decisions (block), clean-file ignore marks | `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`; exec perm since 5.0; `FAN_MARK_IGNORE` and evictable marks probed at startup (upstream 6.0 and 5.19, backported to 5.10.220 and 5.15.154) |
| netlink proc connector | exec/fork/exit (pid only) | fallback for kernels without usable eBPF (v1, P6.7.7) |
| netlink sock_diag | socket snapshot with owner inode | startup snapshot, cross-view checks |
| netlink uevent / udev | USB device attach and mount events | v1 USB monitoring |
| procfs / sysfs / efivars | process, module, mount, cmdline and Secure Boot snapshots | startup snapshot, enrichment, boot checks, cross-view |
| journald / utmp / wtmp | logins, sudo, su, SSH auth results | auth events |
| audit (optional) | syscall records | fallback only; conflicts with auditd as sole owner |
| inotify | file changes without attribution | last-resort fallback (v1, P6.7.7) |
| nftables (netlink) | packet filtering | response, not a sensor |

At startup a **capability probe** (P1.4.3) checks kernel version, BTF, ring
buffer, BPF LSM presence, fanotify permission support, `FAN_MARK_IGNORE`,
`FAN_MARK_EVICTABLE`, `FAN_REPORT_TARGET_FID`, cgroup v2 and systemd, and
picks backends. `ctl status` shows the chosen backends and any coverage gaps.
Kernels below the support floor (ADR-0011) run with the sensors they support until
the degraded backends land in v1 (P6.7.7).

## Process sensor

- eBPF on stable tracepoints first (`sched_process_exec`, `sched_process_fork`,
  `sched_process_exit`); kprobes or fentry only where no tracepoint exists.
- Per exec: pid, tgid, ppid, process start time, uid/gid set, exe path,
  argv (bounded, truncated flag), cwd, tty, session id, cgroup id, file
  identity of the exe (dev, inode), whether stdin/stdout/stderr are sockets
  or pipes (reverse-shell signal), whether the exe is a memfd or deleted file,
  relevant environment flags (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH`
  anomalies when available).
- Startup: walk `/proc` to seed the tree with processes, loaded shared
  libraries (`/proc/<pid>/maps`) and open sockets started before us
  (startup snapshot below).
- Credential changes (`commit_creds`), capability changes, `setuid` family.
- `ptrace`, `process_vm_writev`, `memfd_create`, `execveat` on a memfd,
  `init_module` / `finit_module`, `bpf()` program loads by other processes,
  `mount`, `kexec_load`, `prctl(PR_SET_NAME)` and `/proc/<pid>/comm` renames
  (P2.3.5).
- Kernel-struct reads (for example the parent task, the argument range in
  `mm`, credentials) use CO-RE so one object runs on every supported kernel.
  With aya these reads live in C shims until Rust emits CO-RE relocations
  (ADR-0010).

### Process-key start time

The process key is `(pid, start_ns)` (OVERVIEW.md, event model). The startup
snapshot reads the start time from `/proc` and the live sensors from the
kernel's `task_struct`; both must give the same number for the same process,
or lineage breaks. Decided in P1.3.3 for P1.3.1 to implement.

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

**Resolution loss.** Two processes get the same key only if they have the
same pid and start in the same 10 ms tick. Pids are allocated cyclically up
to `pid_max` (`idr_alloc_cyclic` in
[kernel/pid.c](https://github.com/torvalds/linux/blob/master/kernel/pid.c);
`pid_max` is 4194304 on current 64-bit distributions and at least 32768), so
reusing a pid by normal forking needs a wrap through the whole pid space:
more than 3 million forks per second even at `pid_max` 32768. The residual
risk is pid steering: `clone3` with `set_tid` (or `ns_last_pid`) chooses the
pid directly, which for the host pid namespace needs `CAP_SYS_ADMIN` or
`CAP_CHECKPOINT_RESTORE` in the initial user namespace
([clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)), so root.
A root attacker can thus make two processes with one key; the live sensor
still sees the exit before the second fork, so the process tree (P1.3.4)
must start a new lifetime when a fork or exec arrives for a key that already
exited. `start_ns` is an identifier, not a precise timestamp.

**Time namespaces.** The offset added by `timens_add_boottime_ns` is that
of the *reading* task's time namespace (`current->nsproxy->time_ns`,
[time_namespace.h](https://github.com/torvalds/linux/blob/master/include/linux/time_namespace.h)),
not that of the process read. The agent runs in the initial time namespace
(offset 0), so `/proc` gives host `CLOCK_BOOTTIME` values for every
process, including processes in containers with a boot-time offset
([time_namespaces(7)](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)).
eBPF reads `start_boottime` raw, also without an offset. An agent started
inside a non-initial time namespace would produce keys that do not match;
the capability probe (P1.4.3) should refuse or report that.

**Timestamps (decided in P1.3.1).** On Linux `ts_mono_ns` is
`CLOCK_BOOTTIME` in nanoseconds, for every sensor and for every event the
agent raises itself (health alerts included). The snapshot emits no
timestamps of its own; the caller stamps snapshot-derived events.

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
  record's age on `CLOCK_BOOTTIME`, both clocks read once when the record
  is read (`exec::wall_ns`).

### Live exec records (P1.3.1)

The record layout and its decoder (`crates/sensor-linux-ebpf/src/exec.rs`),
the program that writes it (`src/exec_sensor.rs` with the CO-RE shim
`shim/exec_record.c`, built by `scripts/ebpf-build.sh`) and the conversion
into a `process.exec` event (`crates/sensor-linux/src/exec.rs`). The
program is not yet built, verified or loaded; the userspace loader and the
daemon wiring follow in the same task. The P1.1.1 spike program and its VM
check stay as they are.

- **Producer.** One record per exec, assembled in a per-CPU scratch
  buffer; only the bytes written for this record are copied to the 4 MiB
  ring (`bpf_ringbuf_output`); a full ring is counted, never waited on.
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
  descriptor (`poll`), at most 100 ms and never past the next drop-counter
  read, so stop is seen within about 100 ms plus one pass; while records
  flow it does not sleep. A pass drains at most 256 records. Counters,
  each apart: malformed and no-key records (read, never sent), ring and
  assembly losses (the program's per-CPU counter, read about once a
  second and at stop), enrichment kept or skipped by reason, and
  shutdowns with a backlog that could not be counted. Wall time is the
  wall clock minus the record's age on `CLOCK_BOOTTIME`.
- **Shutdown.** The program is detached first, then the ring is drained
  (at most 32768 records) and every record emitted. A failed detach or a
  drain that hits the bound leaves a backlog that cannot be counted, and
  `backlog_unknown` says so.
- **Enrichment (`exec/enrich.rs`).** Only the exe path, from
  `/proc/<pid>/exe`, kept only when `stat` read first and last shows the
  key's start time and the file behind `exe` has the record's device and
  inode before and after the link is read. Records are enriched only when
  their drain emptied the ring, and the ring is drained once more before
  they are emitted: a later record for the same key, or a full drain
  (more may follow), removes the path; a full batch and the shutdown drain
  spend no `/proc` reads (`busy`). The event keeps its kernel facts in
  every case.
- **Residual limits.** The working directory is not reported: `/proc`
  shows only the current one, which a process can change right after its
  exec. Depending on the filesystem layout (btrfs subvolumes, overlayfs
  layers), `stat(2)` can report another device than the superblock's
  `s_dev` in the record, and inode numbers repeat across subvolumes and
  layers; such exes get no path (`volume_unverified`), never one matched
  by inode alone or by a mountinfo device. How often that happens on real
  hosts is not measured yet (VM plan below). A same-file re-exec whose record is not yet in the ring when
  the reader checks (the window between the exe switch and the
  tracepoint) is not caught. A pid reused within the same 10 ms tick
  (only root can steer pids) passes the start-time check.
- **File name.** Its `__data_loc` word is read through the tracepoint
  record's BTF type (`trace_event_raw_sched_process_exec`), so the loader
  relocates its offset. A `FILENAME` bit tells a name read (possibly
  empty) from one not read; an unread name keeps the event.
- **Drops.** `EXEC_RECORD_DROPS` counts records not sent, per CPU: index
  0 the ring refused them (full or another output error), index 1 the
  program could not assemble them. Missing values are not drops.
- **Registration (`crates/agent/src/sensors.rs`).** The agent embeds the
  exec program at build time (`ANTIMALWARE_EXEC_SENSOR_OBJECT` and
  `ANTIMALWARE_EXEC_SENSOR_SHA256`; `build.rs` refuses a wrong digest or
  a non-eBPF file) and never reads one from a path at runtime. A build
  without it registers no process sensor, logs that `process.exec` is not
  covered and reports `sensor.process.built_in` 0. With it the sensor
  runs on its own thread; a missing BTF, an unprivileged agent or a failed
  load or attach makes it fail with the reason logged and its kinds
  uncovered, and `sensor.process.attached` stays 0. Its counters follow
  the pipeline's in `status` (`sensor.process.*`). Initial pid and time
  namespaces are not checked yet (P1.4.3).
- **VM evidence still required (Rocky 9 and current Fedora).** The same
  object, not rebuilt, with its SHA-256 and the tested git revision and
  working diff recorded: the verifier accepts `sched_process_exec` (log
  kept); the loader resolves every CO-RE record, `__data_loc_filename`
  included; for benign execs (an unprivileged `sleep`, a shell with stdio
  on a pipe, a unix socket and a TCP socket, a process that exits at
  once, a re-exec of the same pid, a command line over 8448 bytes) every
  decoded field matches `/proc` or the known setup, the cut flags are
  right, malformed and no-key counts are 0, and both drop counters are
  read and reported. For the exe path: a long-lived benign executable
  started for the test, with its backing filesystem (`findmnt`) and
  `stat` identity recorded next to the matching record, the startup
  snapshot's file id and the trusted path; path absent and wrong path
  reported apart. A short-lived command is no proof of enrichment. A
  same-inode, different-volume negative case, and support on btrfs or
  overlayfs claimed only with evidence from a guest-provided test
  filesystem (existing disks and mounts unchanged).

