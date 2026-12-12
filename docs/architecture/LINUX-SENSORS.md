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
  libraries (`/proc/<pid>/maps`) and open sockets started before us.
- Credential changes (`commit_creds`), capability changes, `setuid` family.
- `ptrace`, `process_vm_writev`, `memfd_create`, `execveat` on a memfd,
  `init_module` / `finit_module`, `bpf()` program loads by other processes,
  `mount`, `kexec_load`, `prctl(PR_SET_NAME)` and `/proc/<pid>/comm` renames
  (P2.3.5).
- Kernel-struct reads (for example the parent task, the argument range in
  `mm`, credentials) use CO-RE so one object runs on every supported kernel.
  With aya these reads live in C shims until Rust emits CO-RE relocations
  (ADR-0010).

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
- Each sensor exposes counters: events seen, filtered, sent, dropped.
