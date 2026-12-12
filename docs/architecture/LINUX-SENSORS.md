# Linux sensors

Status: design draft (P0). Research basis:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md).
Decision: [../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md](../decisions/0002-linux-telemetry-ebpf-aya-fanotify.md).

## Backends

| Backend | Gives us | Needs |
|---|---|---|
| eBPF (aya, CO-RE) | process, syscall, file attribution, network, kernel events with full context | BTF, ring buffer (5.8+); full target 5.10+ |
| fanotify | file create/modify/move/delete, open/exec permission decisions (block) | `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`; exec perm since 5.0 |
| netlink proc connector | exec/fork/exit (pid only) | fallback for kernels without usable eBPF |
| netlink sock_diag | socket snapshot with owner inode | startup snapshot, cross-view checks |
| procfs / sysfs | process, module, mount snapshot | startup snapshot, enrichment, cross-view |
| journald / utmp / wtmp | logins, sudo, su, SSH auth results | auth events |
| audit (optional) | syscall records | fallback only; conflicts with auditd as sole owner |
| inotify | file changes without attribution | last-resort fallback |
| nftables (netlink) | packet filtering | response, not a sensor |

At startup a **capability probe** (P1.4.3) checks kernel version, BTF, ring
buffer, BPF LSM presence, fanotify permission support, cgroup v2, and picks
backends. `ctl status` shows the chosen backends and any coverage gaps.

## Process sensor

- eBPF on stable tracepoints first (`sched_process_exec`, `sched_process_fork`,
  `sched_process_exit`); kprobes or fentry only where no tracepoint exists.
- Per exec: pid, tgid, ppid, process start time, uid/gid set, exe path,
  argv (bounded, truncated flag), cwd, tty, session id, cgroup id, file
  identity of the exe (dev, inode), whether stdin/stdout/stderr are sockets
  or pipes (reverse-shell signal), whether the exe is a memfd or deleted file.
- Startup: walk `/proc` to seed the tree with processes started before us.
- Credential changes (`commit_creds`), capability changes, `setuid` family.
- `ptrace`, `process_vm_writev`, `memfd_create`, `execveat` on a memfd,
  `init_module` / `finit_module`, `bpf()` program loads by other processes,
  `mount`, `kexec_load`, `prctl(PR_SET_NAME)` renames.

## File sensor

- fanotify with filesystem or mount marks and FID reporting for create,
  modify (write-close), move, delete, attribute change on watched trees.
- Attribution: fanotify gives the pid; eBPF adds the full process key.
- Watch list from `rules/fim/` plus config. Sensitive paths are always watched.
- Permission events (`FAN_OPEN_EXEC_PERM`, optionally `FAN_OPEN_PERM`) only
  for enforcement and scan-on-exec. Strict timeout, fail open, the agent's
  own pid is never subject to its own permission marks.
- Exclude by filesystem type (proc, sysfs, network filesystems by default).
- Sensitive reads (for example `/etc/shadow`, SSH private keys, cloud
  credential files) through eBPF on the file-open path, filtered in kernel.

## Network sensor

- Connection lifecycle per process: connect, accept, listen, close for TCP
  and UDP, IPv4 and IPv6, from socket tracepoints and kprobes
  (`inet_sock_set_state`, connect and accept paths).
- Per-remote-IP accounting: bytes and packets in and out per process, via
  cgroup socket-buffer hooks or socket send/receive probes, aggregated in
  eBPF maps and flushed periodically.
- DNS (v1): parse DNS packets for the requesting process; keep an IP to
  domain cache so alerts show names.
- Raw and packet sockets, promiscuous mode changes: always reported
  (sniffing indicator).
- Later (P7.1): traffic-control or socket-filter programs for TLS SNI, JA4 and
  HTTP host metadata; opt-in pcap ring for flagged flows; opt-in TLS
  plaintext through uprobes on TLS libraries.

## Auth sensor

- journald entries from sshd, sudo, su, login; utmp and wtmp for sessions.
- Correlate a login session (source IP, user) with the processes it starts,
  so every alert can say who did it and from where.

## Kernel and system state

- Module loads and unloads; kernel taint changes.
- eBPF programs loaded by others (rootkits use eBPF too).
- New SUID files, new file capabilities, new listening ports, new users.

## Containers

- Resolve cgroup id to container id and runtime (docker, podman,
  containerd) where metadata is available. Rules can match on it.

## Degraded mode

Without usable eBPF: process events from the netlink proc connector plus
`/proc` reads (racy for short-lived processes), file events from fanotify,
network from periodic sock_diag snapshots, auth from journald. Missing: argv
for very short processes, syscall-level detections, byte accounting. The
capability probe reports exactly which detections are unavailable.

## Overhead rules

- Prefer tracepoints (stable, cheap) over kprobes.
- Keep filtering in eBPF maps; send only what rules need.
- Batch ring buffer reads; size buffers per CPU count.
- Each sensor exposes counters: events seen, filtered, sent, dropped.
