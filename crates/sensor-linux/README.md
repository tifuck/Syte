# crates/sensor-linux

Userspace side of the Linux sensors: loads and attaches eBPF programs, manages clean-file fanotify ignore marks and the permission responder, reads ring buffers, runs fanotify, netlink, udev, procfs and journald readers, enriches raw records into events. Includes the kernel capability probe and degraded-mode backends.

What exists:

- `procfs`: two walks. The full inventory, `procfs::walk(Path::new("/proc"))`,
  returns one record per process read (key, `ProcessSnapshot` fields, `Exec`
  fields including what standard streams 0 to 2 are connected to,
  kernel-thread and zombie flags, executable mappings), the TCP and UDP
  sockets each process holds, and counters of what was skipped or cut.
  - `procfs/parse.rs`: pure parsers for `stat`, `status`, `cmdline`,
    `cgroup`, `mountinfo`, tty numbers and the fileless rule.
  - `procfs/maps.rs`, `procfs/net.rs`: `maps` lines; fd socket links,
    `/proc/net/{tcp,udp}{,6}` rows and `/proc/net/unix` inodes.
  - `procfs/stdio.rs`: the standard-stream rule (fd link text, then the
    file type for paths, and the socket family from the `/proc/net`
    tables: `net_socket`, `unix_socket` or `socket` when unknown).
  - `procfs/walk.rs`: the walk, records and counters.
  - `procfs::walk_seed(proc_root, cancelled)` (`procfs/walk/seed.rs`): for
    daemon lineage only, after the initial pid and time namespace checks
    and confirmed exec attachment. Returns keys, snapshots, exec facts
    and zombie flags in pid order. The consumer skips leaders seen in `Z`
    at either `stat` read, even if other threads are alive. Reads only
    standard descriptors (`StdioKind::Socket` for any socket), no network
    tables or mappings. The 8 MiB estimate pays for 4096 slots, parent
    indexes, retained heap and 1 MiB of read scratch, excluding allocator
    overhead. At the first excess process, byte charge or root entry
    (32768 entries), `SeedSnapshot.limit` identifies the cut; counters cover
    only the prefix examined. Cancellation between entries or in the join
    discards the result (`Ok(None)`); it cannot interrupt a blocked syscall.
  - `procfs/limits.rs`: every read limit.
  - `procfs/mod.rs`: the process-key start-time conversion shared with the
    live sensors (`start_ns_from_ticks`, `start_ns_from_boottime`).

- `exec` (P1.3.1): converts one production exec record into the process
  key, snapshot and `Exec` payload of a `process.exec` event, with
  `ts_mono_ns` on `CLOCK_BOOTTIME` (LINUX-SENSORS.md, live exec records).
  - `exec/enrich.rs`: the exe path from `/proc`, kept only when `stat`
    (before and after) shows the key's start time and the exe file is the
    record's (device and inode). No cwd: `/proc` shows only the current
    one.
  - `exec/sensor.rs`: `ExecSensor`, the `Sensor` that loads the
    `exec-sensor` object from bytes the caller trusts, waits on its ring
    buffer (`poll`, at most 100 ms) and reads at most 256 records per pass,
    including rejects. Fork, exec and exit stay in reservation order through
    exec enrichment and the shutdown drain (attempt every detach first;
    at most 65536 records, stopping at an exec layout mismatch). A fork
    flood can cost exec records on this shared 4 MiB ring. Registration
    requires an embedded object and passing both namespace checks.
  - Exec is required. The reader tries fork and exit independently; a
    missing lifecycle map or program, verifier rejection or attach failure
    does not stop exec. Object-wide load or relocation failure and a known
    incompatible exec layout are fatal. `kinds()` lists possible events,
    not coverage. `ExecSensor::on_attach` reports both attempts once exec
    is ready. `ExecCounters::snapshot().attached` is for exec alone;
    `ExecCounters::lifecycle()` gives the fork and exit gauges, losses and
    filters (`exec/sensor/records.rs`). Kernel counters are sampled once a
    second and at shutdown; failed reads retain the last values. Runs
    skipped by the kernel before a program executes are not measured.

- `lifecycle` (P1.3.2): converts one fork or exit record
  into a `process.fork` or `process.exit` event: thread records refused,
  exit status for ordinary parent reaping (group code, the leader's own
  code or a confirmed zombie leader's code) or absent.
  `RecentExits` tracks the last 4096 deaths by tgid and raw start time
  across batches and shutdown. The first record wins even if the queue
  drops it; a duplicate with a better status cannot repair it.

- `exec_spike` (feature `exec-spike`, P1.1.1 spike): checks one live exec
  record of the `exec-spike` eBPF program against `/proc`;
  `examples/exec_spike.rs` loads the object with aya and reads its ring
  buffer, in a disposable VM only (`tests/integration/exec-spike.sh`).
- `examples/exec_context.rs` (P1.3.1, std only): a test helper that
  execs a program in place as another uid and gid, or with stdin on one
  end of a local socketpair, for `tests/integration/exec-sensor-context.sh`.
- `examples/exec_lifecycle.rs` (P1.3.2, std only): joins a worker, runs
  and reaps `/bin/true`, then waits for release by the disposable guest
  harness `tests/integration/exec-sensor-lifecycle.sh`.

Dependencies: `antimalware-common`, the record layouts of
`antimalware-sensor-linux-ebpf`, `aya` (the userspace loader) and `rustix`
(`poll` and `CLOCK_BOOTTIME`). `/proc` is parsed with std.

Tests: unit tests on hand-written fixture text and a fake proc tree in a
temp dir; `tests/live_proc.rs` walks the real `/proc` unprivileged.

Status: live exec, fork and exit checked on Rocky 9.9 and Fedora 45.
[Guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15).
The snapshot library (P1.3.3) includes standard streams (P1.3.5) and
socket families (P1.2.5). The daemon runs only the bounded
[startup seed](../../docs/architecture/LINUX-SENSORS.md#startup-lineage-p134),
not the full inventory.
Design: docs/architecture/LINUX-SENSORS.md
