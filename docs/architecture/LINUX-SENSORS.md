# Linux sensors

This design includes planned sensors. Live events today are process exec,
fork and exit, outbound TCP attempts, and changes at selected persistence
paths; see [coverage](../status/README.md). Research basis:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md).
Decision: [../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md](../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md).

## Backends

| Backend | Gives us | Needs |
|---|---|---|
| eBPF (aya; CO-RE field reads via C shims, ADR-0010) | process, syscall, file attribution, network, kernel events | BTF and ring buffer; supported floor 5.14 (ADR-0011) |
| fanotify | file create/modify/move/delete, lab-only exec permission decisions, planned clean-file ignore marks | `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`; exec perm since 5.0; `FAN_MARK_IGNORE` and evictable marks probed at startup (upstream 6.0 and 5.19, backported to 5.10.220 and 5.15.154) |
| netlink proc connector | exec/fork/exit (pid only) | fallback for kernels without usable eBPF (v1, P6.7.7) |
| netlink sock_diag | socket snapshot with owner inode | startup snapshot, cross-view checks |
| netlink uevent / udev | USB device attach and mount events | v1 USB monitoring |
| procfs / sysfs / efivars | process, module, mount, cmdline and Secure Boot snapshots | startup snapshot, enrichment, boot checks, cross-view |
| journald / utmp / wtmp | logins, sudo, su, SSH auth results | auth events |
| audit (optional) | syscall records | fallback only; conflicts with auditd as sole owner |
| inotify | file changes without attribution | last-resort fallback (v1, P6.7.7) |
| nftables (netlink) | packet filtering | response, not a sensor |

The **capability probe** (P1.4.3) checks BTF, BPF ring buffers, the BPF LSM,
cgroup v2, fanotify and systemd at startup. The process sensor is not
attempted when BTF or ring buffers are known missing. `ctl status` lists
each capability, marks those a built-in sensor needs and reports the agent
as degraded while a required capability is unavailable or a hook is not attached.

Optional checks do not gate the sensors. `kernel.version_floor` compares
`/proc/sys/kernel/osrelease` with 5.14 (ADR-0011), independently of BTF
and backported APIs. As root, `fanotify.permission`, `fanotify.mark_ignore`
and `fanotify.mark_evictable` test permission masks and mark flags with
remove-only requests on empty groups. `fanotify.report_target_fid` tests
group creation with `FAN_REPORT_TARGET_FID` and its prerequisites. No
probe installs a mark or intercepts an open. API acceptance does not prove
event delivery on a filesystem. The file sensor still checks `FAN_RENAME`
itself. Fallback backends remain planned for v1 (P6.7.7).

## Process sensor

- eBPF on stable tracepoints first (`sched_process_exec`, `sched_process_fork`,
  `sched_process_exit`); kprobes or fentry only where no tracepoint exists.
- Per exec, where known: pid, tgid, ppid, process start time, uid/gid set, exe path,
  argv (bounded, truncated flag), cwd, tty, session id, cgroup id, file
  identity of the exe (dev, inode), whether stdin/stdout/stderr are sockets
  or pipes (reverse-shell signal). Not reported yet: whether the exe is a
  memfd or deleted file (P2.3.2) and relevant environment flags
  (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH` anomalies).
- Startup (P1.3.4): seed the tree from a bounded `/proc` walk of existing
  processes. Loaded mappings and open socket inventory belong to the
  separate full snapshot below.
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
A root attacker can thus make two processes with one key. When the tree
observes the exit, a fork or exec at or after it starts a new lifetime
(P1.3.4). A missed exit can hide this boundary. `start_ns` is an
identifier, not a precise timestamp.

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
  record's age on `CLOCK_BOOTTIME`, both clocks read once when the record
  is read (`exec::wall_ns`).
- Test (no real clock touched): `crates/agent/src/alerts/tests.rs`
  converts exec records with the production code and polls health alerts
  across an injected 700 s suspend gap; both order on one timeline (boot
  and wall clock), the dedupe window counts the gap, and the process key's
  start tick stays apart from both. The clock id the exec sensor reads is
  the typed constant `exec::sensor::EVENT_CLOCK`; unit tests in
  `sensor-linux` and the agent assert it is `ClockId::Boottime` (not
  `Monotonic`), and a live reading lies between two boot clock readings.
  No machine was suspended in any test: on a host never suspended the two
  clocks read about the same, so the live reading alone does not tell
  them apart; the constant does. The kernel side
  (`bpf_ktime_get_boot_ns`) is not checked by a test here.

### Live exec records (P1.3.1)

The record layout and its decoder (`crates/sensor-linux-ebpf/src/exec.rs`),
the program that writes it (`src/exec_sensor.rs` with the CO-RE shim
`shim/exec_record.c`, built by `scripts/ebpf-build.sh`) and the conversion
into a `process.exec` event (`crates/sensor-linux/src/exec.rs`). The
reader (`ExecSensor`) and the agent's registration are below; record
layout version 2 was loaded and checked through `ctl` in disposable Rocky
9 and Fedora 45 VMs (results and limits:
../../tests/integration/README.md, "exec-sensor.sh results"). The P1.1.1 spike program and its VM
check stay as they are.

- **Producer.** One record per exec, assembled in a per-CPU scratch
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
  descriptor (`poll`), at most 100 ms and never past the next drop-counter
  read, so stop is seen within about 100 ms plus one pass; while records
  flow it does not sleep. A pass drains at most 256 records. Counters,
  each apart: malformed and no-key records (read, never sent), ring and
  assembly losses (the program's per-CPU counter, read about once a
  second and at stop), enrichment kept or skipped by reason, and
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
  events, then drain at most 65536 ring records, rejects included. An
  earlier exec layout stops decoding immediately, even during shutdown:
  keep the valid prefix, never read the tail. That mismatch, a failed
  detach or reaching the drain bound increments `shutdown.backlog_unknown`.
  Sample kernel losses even on these paths.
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
  exec. Overlayfs layers, network and FUSE filesystems, and btrfs where
  the kernel's BTF lacks the btrfs types (btrfs a module) give no
  `exe_id` and so no path (`exe.id_unverified`), never one matched by
  inode alone or by a mountinfo device.
  A same-file re-exec whose record is not yet in the ring when
  the reader checks (the window between the exe switch and the
  tracepoint) is not caught. A pid reused within the same 10 ms tick
  (only root can steer pids) passes the start-time check.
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
  otherwise. Research: ../research/2026-12-15-btrfs-exec-identity.md. Fedora
  45 (btrfs root subvolume, 2026-12-15): layout version 1 gave the
  superblock device (record 33:3573, `stat` 35:3573) and so no exe path;
  layout version 2 gave 35:3573, equal to `stat`, with the exe path.
  Rocky 9 (xfs): equal to `stat` with both versions.
- **Registration (`crates/agent/src/sensors.rs`).** The agent embeds the
  `exec-sensor` object at build time (`SYTE_EXEC_SENSOR_OBJECT` and
  `SYTE_EXEC_SENSOR_SHA256`; `build.rs` refuses a wrong digest or
  a non-eBPF file) and never reads one from a path at runtime. A build
  without it registers no process sensor, logs that `process.exec` is not
  covered and reports `sensor.process.built_in` 0. If either namespace
  is non-initial or unknown, the agent does not register the embedded
  sensor. It still starts, raises `agent:sensor-failed` and
  reports `sensor.process.built_in` 1 and `sensor.process.attached` 0.
  When both checks pass, the sensor runs on its own thread. Missing BTF,
  insufficient privileges, object-wide load failure or failure of the
  required exec hook leaves process and connect events uncovered. Fork, exit and connect
  failures after exec attaches are handled separately (below).
  A ring buffer that can no longer be waited on (a `poll` error, hang-up or invalid
  descriptor) ends the run as a failure after the usual shutdown. Its
  counters follow the pipeline's in `status` (`sensor.process.*`).
- **VM evidence (Rocky 9 and current Fedora).** Done 2026-12-15 with
  layout version 2, one run each (tests/integration/README.md): object
  digest checked, loaded and attached; key, parent, uids, name, session,
  `has_tty`, stdio (file, pipe), argv and its cut flag, a fast exit and a
  re-exec match `/proc`; the exe path and `exe_id` match the long-lived
  `sleep` on xfs and btrfs (default subvolume); malformed, no-key, ring
  and assembly losses read and 0; a version 1 object is refused (Rocky
  9). A second run each (`exec-sensor-idle.sh`, `exec-sensor-context.sh`)
  measured one 30 s idle window (CPU about 0.03 % of one core, `VmRSS`
  about 21 to 22 MB) and matched a non-root (65534) exec and a unix socket
  on stdin against `/proc`. `exec-sensor-context.sh` also has an exec
  of the installed `/usr/bin/sleep` through a file descriptor
  (`/dev/fd/<n>`, the path form of `fexecve`, not `execveat`), run once
  each at 8995562: exit 0, exe path and `exe_id` equal the file's, name
  the descriptor number, descriptor closed, no observed losses.
  P1.3.7 (2026-12-17) added the stock Ubuntu 22.04.5 kernel
  5.15.0-208: the production object
  `fce3f6846a883694619b7c5d0350e234a61616bf58bb1ad8b88fab02e89c9fc1` loaded,
  attached and matched `/proc` in `exec-sensor.sh` (30 checks, 0 gaps,
  0 drops), and the guarded CLI bundle installed, raised a stored live
  alert, restarted, reinstalled and removed in one guest. CentOS Stream 9
  (5.14.0-775) and Ubuntu 24.04.5 (6.8.0-155) passed the same bundle. The
  earlier 10c8230 object was refused by 5.15.0-208 (results in
  tests/integration/README.md). Still open from the list
  below: a TCP socket on stdio, the kept verifier log, the startup
  snapshot's file id (no `ctl` view of the snapshot), the
  same-inode different-volume case, overlayfs and modular btrfs, and cost
  and drops under exec load (P1.5.1). The full requirement: the same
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
- **Everything from the kernel at the exec.** Values are read in the
  context of the task that exec'd, so a process that exits at once still
  gets a full event and nothing is read through a pid that may already be
  reused. The process key is the tgid plus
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
  and the four capability sets after the exec, from `task->cred`, so a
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
- **Not in the record.** The resolved exe path and the working directory
  (no `d_path` in tracepoints), the environment (never read: it holds
  secrets; `LD_PRELOAD` and `PATH` checks need a bounded in-kernel scan
  later), the fileless flag (a memory file and a deleted file both have no
  links; P2.3.2), login origin and container. They are never inferred
  from the exec file name or from `/proc` without a key check: the name is
  unresolved, and a fast-exiting process's pid may already be reused.
  Enrichment from `/proc` reads `stat` before and after and
  keeps a value only when both show this key's start time, else leaves it
  absent and counted. The exe file id is `st_dev:st_ino` (exe identity above), or absent
  where the volume is not proven (overlayfs, modular btrfs; P2.1.1).

### Fork and exit records (P1.3.2)

The `exec-sensor` object of that change (`c5a94fde…a23b`) loaded and
attached its three programs on Rocky 9.9 and Fedora 45. Both delivered ordered events
through `ctl`, including a short-lived child and no spurious death on a
worker exit. See [guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15)
and [kernel semantics](../research/2026-12-15-linux-process-lifecycle.md).
The linked listing shows 69 CO-RE records in exec, 10 in fork and 11 in
exit; the only BPF-to-BPF call target is `memset` (global BTF linkage).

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

The daemon calls `procfs::walk_seed(proc_root, cancelled)` at most once on a
confirms exec. The callback follows every optional hook attempt; none
has to succeed. The sensor does not wait for the walk. Registration,
`READY=1` and the first event are not attachment signals.
`READY=1` and the first event are not attachment signals.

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
  alone suppresses stdio, not the whole seed. Same-key exec races, denied
  reads and lost lifecycle events can still leave mixed or stale facts.
- **Handoff.** Only the records and whether a limit was hit go to the
  [consumer](OVERVIEW.md#event-model), not the walk's detailed counters.
  The worker logs those counters once on denied, malformed or failed reads
  or unknown stdio. Normal process exits and pid reuse alone do not warn.
  Cancellation before opening the root, between entries or during the
  parent join discards the walk (`Ok(None)`). It cannot interrupt a
  blocked filesystem call. A root open error fails the walk, not intake.

### Startup snapshot (P1.3.3)

The full inventory is a separate library API, not the daemon's seed.
`procfs::walk(proc_root)` in `crates/sensor-linux` reads `/proc` once and
returns a `Snapshot`: one `ProcessRecord` per process read, one `SocketRecord`
per process and socket, and counters. It starts no threads, emits no events
and caches nothing. Parsers are pure functions over bytes, reusable by the
degraded mode (P6.7.7) and the fuzz targets (P6.3.1). Every read has a
limit (`procfs/limits.rs`); the seed's 8 MiB budget does not apply here.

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
  and counted (`exited`, `reused`). An exec during the read can still mix
  old and new fields under the same key. A live exec observed by the
  consumer takes precedence over the seed.
- **Parent.** The parent key is the parent pid plus the parent's start time
  from the same walk, only if the parent started no later than the child.
  Otherwise none (counted). `stat` gives `real_parent`, so an orphan shows
  its reaper, not its creator.
- **Fileless.** The exe link text ends in ` (deleted)` for unlinked files,
  but a file can really have that name. The walk stats the link text as
  written: if it finds the same file as `exe`, the file is live; otherwise
  the process is fileless, `memfd` when the text starts with `/memfd:`.
  The exe text is kept as the kernel shows it.
- **File ids.** The volume is `st_dev` as `stat(2)` reports it; `maps`
  device numbers are converted to the same encoding. On btrfs and
  overlayfs `st_dev` differs from the superblock device that `maps` and
  eBPF (`i_sb->s_dev`) see; the shared volume encoding is still open
  (P2.1.1).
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
  On a development host the unprivileged live walk of 590 processes took
  about 180 ms with these stats, against about 175 ms before.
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
  `getxattr(system.sockprotoname)` on the `fd` link names the protocol
  of a socket in any namespace, but needs `getxattr`, which std lacks.
  The live walk of 587 processes took about 182 ms, against about 172 ms
  before (release build, unprivileged, same host).
- **Family limits.** The tables list the agent's network namespace only:
  a reverse shell inside a container with its own network namespace shows
  `socket`, not `net_socket`, until the socket snapshot through
  `sock_diag` (P2.2.5) or the live exec sensor (P1.3.1) covers it. Rules
  that want coverage over precision list both values (RULES.md 4.5). The
  tables are read after the descriptors, so a socket closed in between is
  in no table and stays `socket`. Sockfs inode numbers come from a 32-bit
  counter (`get_next_ino`); after it wraps, two open sockets can share a
  number, and a unix descriptor whose number a TCP or UDP socket also has
  shows `net_socket`: rare, a residual risk of a snapshot. A unix socket
  path can hold a newline and so forge a `/proc/net/unix` row
  (`unix_seq_show` writes the path raw). TCP and UDP rows hold no text a
  process chooses and win over the unix table, so a forged row cannot
  turn a listed network socket into `unix_socket`; a process in the
  agent's network namespace can still make an unlisted socket (another
  namespace's) show `unix_socket`.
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
  The boot scan (P3.3.5) scans each distinct `FileId` once and must check
  the id of what it opens.
- **Sockets (full walk, not console observations).** Socket inodes from `/proc/<pid>/fd`
  (`socket:[<inode>]`) joined with `/proc/net/{tcp,tcp6,udp,udp6}`, giving
  the common `Connection` (protocol, local, remote), holder key, listening
  flag and optional TCP state. Covered: TCP and UDP in the agent's
  network namespace.
  Not covered: other network namespaces, raw, packet, unix and netlink
  sockets (counted as unmatched; `/proc/net/unix` serves only the
  standard-stream family). Netlink `sock_diag` would add namespaces
  and socket owners' uids; it is left for a later task. These are holder
  records, not `net.listen` events or evidence that every peer is connected.
- **Unprivileged.** Without root, other users' `exe`, `cwd`, `maps` and
  `fd` give `EACCES`; the record keeps what was readable and the
  `files_denied` and `stdio_denied` counters show the gap.

### On-demand console observations (P10.1.5)

`procfs::observe` samples supplied process keys, not the whole host. The
agent must authorize readers and report how many keys were offered out of
the eligible population; it offers its whole live process list. A clean
result covers only that list. Preserve `gaps` for processes and executable metadata; socket
coverage also depends on `socket_gaps`. These count causes, not distinct
processes. Never turn missing fields, cancellation or a stale cache into
zero activity. Kernel threads have no executable, and unix and netlink
sockets are local IPC: neither is a gap. Executable paths, service labels
and endpoints are untrusted and private. No file contents, arguments, environment or traffic are read.
See the [sensor contract](../../crates/sensor-linux/README.md) for identity
checks, deadlines and the single-flight refresh policy.

Unlike the full walk, the sampler groups holders by the device and inode
of `/proc/<pid>/ns/net`. The agent’s namespace gets first use of the
descriptor and table budgets. Its tables come from `/proc/net`, independent
of any sampled holder. For other namespaces the sampler checks a holder’s
process key and namespace immediately before and after reading its
`/proc/<pid>/net` tables. If either check fails, it discards those rows
and tries the next holder in that namespace without refunding bytes.
Joins stay within a namespace; sockets passed between namespaces can be
missed. This is not a stream of network events.

Both walks read the table's state column. For TCP, Linux codes 1 through
13 map in order to `established`, `syn_sent`, `syn_recv`, `fin_wait1`,
`fin_wait2`, `time_wait`, `close`, `close_wait`, `last_ack`, `listen`,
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

**Standalone sampler cost (2026-12-16).** One idle Fedora 45 Cloud KVM
guest (7.2.11-300.fc45.x86_64, 2 vCPUs, 2 GiB) ran a single-threaded
harness linked to the unoptimized Rust 1.100.0 dev library. Before each
window it selected live userspace keys from guest `stat` files in PID
order. The timed five seconds covered zero or one `observe` call and a
sleep for the balance. Calls were at least five seconds apart with a
five-second deadline. Key selection, reading RSS, logging and dropping the
result were outside the timing. Only aggregate measurements were emitted.

| Cap | Offered / eligible | Call wall (ms) | Call CPU (ms) | Window CPU (ms) | RSS before / after (KiB) |
| --- | --- | --- | --- | --- | --- |
| No call | 0 / 29 | — | — | 0.020 | 2712 / 2716 |
| 8 | 8 / 28 | 2.334 | 2.314 | 2.328 | 2724 / 2756 |
| 8 | 8 / 28 | 1.531 | 1.529 | 1.547 | 2756 / 2768 |
| 128 | 28 / 28 | 5.016 | 4.985 | 5.000 | 2768 / 2804 |
| 128 | 28 / 28 | 3.784 | 3.763 | 3.781 | 2804 / 2812 |

Relative to the no-call window, process CPU time (`CLOCK_PROCESS_CPUTIME_ID`)
added 0.031–0.046% of one core for eight keys and 0.075–0.100% for 28.
RSS (`smaps_rollup`) includes the harness and retained result, not peak
memory. The same process ran all windows in order, so page faults, cache
warming and allocator reuse can affect both CPU and RSS.

All four calls finished before deadline and returned executable metadata
for every offered key. Process gaps were zero. Each eight-key call returned
eight socket records with one limit hit and 75 unmatched holders. Each
28-key call returned 15 socket records with one limit hit, two namespace
mismatches and 170 unmatched holders. All other socket counters were
zero. Two calls per size do not establish percentiles, worst-case cost
for 128 keys or production agent overhead.

**Integrated agent comparison (pending).** In a disposable Linux guest compare the
same release agent with no reader and with authorized refreshes every five
seconds. Run idle and fixed-build workloads with both a small window and a
full window reaching the descriptor, holder and table limits. Record sample
wall time (median and p99), misses, gap counters, CPU, RSS, build duration
and p99 alert latency. Compare the whole agent against [PLAN section 8](../PLAN.md)
and report the incremental cost separately. Check that additional readers
share the worker and a missed deadline never publishes a fresh result.

## File sensor

**Live today (P2.1.1, first slice):** a notification group with directory
inode marks on `/etc/cron.d` and `/etc/systemd/system`, and on `/etc` and
`/etc/systemd` to follow a root that is created or replaced. It reports
changes to the roots' direct children and to the exact name `ld.so.preload`
under `/etc`. The agent attaches a process key only in the initial PID and
time namespaces, with a live event pidfd bracketing the `/proc` start-time
lookup. A PID alone never suffices.
For non-deletes, `id` and `meta` require a pinned regular child matching
the kernel's target handle. Missing evidence is unknown. Limits and counters:
[FIM-WATCHLISTS.md 8.6](FIM-WATCHLISTS.md#86-first-slice-p211).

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

The rest of this section is design.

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

The only live network events so far: `net.connect` for TCP over IPv4 and
IPv6. The bullets under "Planned coverage" are design.

- **Hook.** A raw tracepoint on `inet_sock_set_state` in the
  `exec-sensor` object
  ([arguments](https://github.com/torvalds/linux/blob/master/include/trace/events/sock.h):
  the socket, old and new state). Only a TCP socket entering `SYN_SENT`
  gives a record. `connect(2)` makes that transition in the caller's
  context, after the peer is set and before the source port is chosen or
  the SYN is sent
  ([tcp_v4_connect](https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_ipv4.c),
  [tcp_v6_connect](https://github.com/torvalds/linux/blob/master/net/ipv6/tcp_ipv6.c)).
- **Meaning.** The process started a connection. The event never says that
  it succeeded or that a packet left: refused, filtered and timed-out
  connects look the same. No probe is sent and no payload is read.
- **Event.** `proc` is the current tgid with its group leader's start (the
  process key, no snapshot); `protocol` `tcp`, `direction` `outbound` and
  `remote`. `local` is absent. An IPv4-mapped peer is given as IPv4. The
  IPv6 scope id is not read, so a link-local peer has none. The address is
  the one the kernel connects to, in the process's own network namespace,
  after any cgroup BPF rewrite.
- **Owner.** The key is read from the connecting task, never looked up. A
  connect by a kernel thread (network filesystems, extra MPTCP subflows)
  acts for a process the program cannot name: it is counted
  (`records.kernel_threads`) and gives no event. A connect the kernel makes
  inside a process's system call, such as a mount, names that process.
- **Ring and losses.** Records (48 bytes, `CONNECT_ABI`) share the process
  ring, so an exec precedes its process's connects. Connects are refused
  once the ring holds more than 2 MiB unread, half its size, so a connect
  flood cannot make it refuse process records. The event queue behind the
  reader is still shared, so `net.connect` has low drop priority: under
  congestion a connect never evicts exec, exit or file events. The cost:
  they evict connects first, a connect is refused while nothing low is
  queued, and connects and `process.fork` (also low) evict each other,
  oldest first. A fork or connect flood can thus lose forks and connects,
  including one an IOC would match; each loss is counted and raises
  `agent:queue-loss`. Counters under `sensor.process.connect.`:
  `attached`, `attach_failed`, `shutdown.detach_failed`, `lost.ring`
  (refused by the ring or its share), `lost.unreadable`,
  `records.kernel_threads`, `records.malformed` and `records.accepted`.
- **Failure.** The hook is optional: a missing program or `CONNECT_COUNTS`
  map, a verifier rejection or a failed attach leaves exec, fork and exit
  running, is logged and raises `agent:sensor-failed`.
- **Not covered.** UDP, accept, listen, close, the outcome, and
  connections open before the agent started (startup snapshot, P1.3.3).

`tests/integration/tcp-connect.sh` checks this in a disposable guest over
loopback.

### Planned coverage

- Connection lifecycle per process: connect, accept, listen, close for TCP
  and UDP, IPv4 and IPv6, from socket tracepoints and kprobes
  (`inet_sock_set_state`, connect and accept paths).
- Per-remote-IP accounting (v1, P6.7.1): bytes and packets in and out per
  process, via cgroup socket-buffer hooks or socket send/receive probes,
  aggregated in eBPF maps and flushed periodically.
- DNS (v1, P6.7.2): DNS queries and answers per process; keep an IP to
  domain cache so alerts show names and support DGA checks. Hosts using
  `systemd-resolved` (nss-resolve) send DNS from that service, not the app,
  so attribute on the app's side: its connection to the local resolver, or
  resolver uprobes. DNS over HTTPS inside an app is not visible as DNS.
- Raw and packet sockets, promiscuous mode changes: always reported
  (sniffing indicator).
- Later (P7.1): traffic-control or socket-filter programs for TLS SNI, JA4
  and HTTP host metadata; opt-in local pcap ring for flagged flows. TLS
  plaintext inspection is out of scope (decided 2026-12-12).

## Auth sensor

- journald entries from sshd, sudo, su, login; utmp and wtmp for sessions
  (systemd required, ADR-0011).
- Correlate a login session (source IP, user) with the processes it starts,
  so every alert can say who did it and from where.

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

Without usable eBPF: process events from the netlink proc connector plus
`/proc` reads (racy for short-lived processes), file events from fanotify,
network from periodic sock_diag snapshots, auth from journald. Missing: argv
for very short processes, syscall-level detections, byte accounting. The
capability probe reports exactly which detections are unavailable.

## Overhead rules

- Prefer tracepoints (stable, cheap) over kprobes.
- Keep filtering in eBPF maps and clean-file skips in fanotify ignore marks;
  send only what rules need.
- Batch ring buffer reads; size buffers per CPU count.
- Each sensor exposes counters: events seen, filtered, sent, dropped.
