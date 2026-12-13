# crates/sensor-linux

Userspace side of the Linux sensors: loads and attaches eBPF programs, manages clean-file fanotify ignore marks and the permission responder, reads ring buffers, runs fanotify, netlink, udev, procfs and journald readers, enriches raw records into events. Includes the kernel capability probe and degraded-mode backends.

What exists (P1.3.3, P1.3.5):

- `procfs`: the startup snapshot. `procfs::walk(Path::new("/proc"))` returns
  one record per running process (key, `ProcessSnapshot` fields, `Exec`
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
  - `procfs/limits.rs`: every read limit.
  - `procfs/mod.rs`: the process-key start-time conversion shared with the
    live sensors (`start_ns_from_ticks`, `start_ns_from_boottime`).

Dependencies: `antimalware-common` only; `/proc` is parsed with std.

Tests: unit tests on hand-written fixture text and a fake proc tree in a
temp dir; `tests/live_proc.rs` walks the real `/proc` unprivileged.

Status: startup snapshot (P1.3.3) with standard streams (P1.3.5) and
their socket families (P1.2.5). See docs/progress/TRACKER.md (P1.3, P1.4.3, P2, P6.5.3, P6.6, P6.7).
Design: docs/architecture/LINUX-SENSORS.md
