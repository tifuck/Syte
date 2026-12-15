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
[... 17164 characters of output omitted ...]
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
- **Sockets.** First version: socket inodes from `/proc/<pid>/fd`
  (`socket:[<inode>]`) joined with `/proc/net/{tcp,tcp6,udp,udp6}`, giving
  the common `Connection` (protocol, local, remote) plus the owner key and a
  listening flag. Covered: TCP and UDP of the agent's network namespace.
  Not covered: other network namespaces, raw, packet, unix and netlink
  sockets (counted as unmatched; `/proc/net/unix` serves only the
  standard-stream family). Netlink `sock_diag` would add namespaces
  and socket owners' uids; it is left for a later task. Consumers treat
  listening sockets like `net.listen` and the others like open
  connections of unknown direction; no new event kind is defined.
- **Unprivileged.** Without root, other users' `exe`, `cwd`, `maps` and
  `fd` give `EACCES`; the record keeps what was readable and the
  `files_denied` and `stdio_denied` counters show the gap.
- **Use.** Start the live sensors before the walk, then apply each record
  only for keys no live event has described yet: live data wins.

## File sensor

- Two fanotify groups, because the kernel rejects permission classes on a
  group that reports file identifiers:
  - **Notification group (P2.1.1):** `FAN_CLASS_NOTIF` with
    `FAN_REPORT_DFID_NAME` and FID reporting, filesystem or mount marks, for
    create, write-close, move, delete and attribute change on watched trees.
    File handles resolve with `open_by_handle_at`; filesystems without usable
    handles (some FUSE mounts) produce counted, reported errors.
  - **Permission group (P2.1.7):** `FAN_CLASS_CONTENT`, narrow marks,
    `FAN_OPEN_EXEC_PERM` (optionally `FAN_OPEN_PERM`), answered by a dedicated
    responder thread. The clean-file ignore marks live on this group.
- Attribution: fanotify gives the pid; eBPF adds the full process key.
- **Clean-file cache (P2.1.6):** a file with a clean verdict gets a fanotify
  inode ignore mark without `FAN_MARK_IGNORED_SURV_MODIFY`, so the kernel
  clears it on the next modification and the file is re-evaluated without
  polling. Marks use `FAN_MARK_EVICTABLE` when the probe finds it, so they
  never pin inodes; otherwise the agent keeps a bounded set and removes the
  oldest. A rule update flushes them.
- Watch list from `rules/fim/` plus config. Sensitive paths are always watched.
- Permission events (`FAN_OPEN_EXEC_PERM`, optionally `FAN_OPEN_PERM`) only
  for enforcement and scan-on-exec, on narrow marks. The kernel holds each
  event until the agent answers or closes the fanotify descriptor; it has no
  timeout of its own. A dedicated responder thread (P2.1.7) answers every
  event within the deadline (allow on timeout) and never waits on analysis;
  the systemd watchdog kills a hung agent, which releases pending events.
  fanotify has no pid exclusion, so the responder allows the agent's own pid
  and the helper processes it spawned (package verification, `nft`, the
  scanner child) without analysis. On a cache miss in `protect` mode it
  waits up to a short budget for a hash and IOC lookup, then fails open
  (ADR-0013).
- `FAN_OPEN_EXEC_PERM` fires only for `execve`, `execveat` and `uselib`.
  Scripts passed to an interpreter, binaries loaded by `ld.so <file>` and
  memfd exec avoid it. The process sensor detects these; blocking them needs
  BPF LSM (P7.3.5).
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
- Each sensor exposes counters: events seen, filtered, sent, dropped.- **Registration (`crates/agent/src/sensors.rs`).** The agent embeds the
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
Depending on the filesystem layout (btrfs subvolumes, overlayfs
  layers), `stat(2)` can report another device than the superblock's
  `s_dev` in the record, and inode numbers repeat across subvolumes and
  layers; such exes get no path (`volume_unverified`), never one matched
  by inode alone or by a mountinfo device. How often that happens on real
  hosts is not measured yet (VM plan below). 
