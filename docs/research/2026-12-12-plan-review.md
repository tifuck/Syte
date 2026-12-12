# Plan review: fanotify semantics, DNS attribution, VM test runners

- Date: 2026-12-12
- Task: P0.1.7
- Status: complete for planning; verify details in the tasks named below.

## Question

A review of the plan (Draft 3) raised design points that depend on kernel and
tooling facts. Which of them hold, and what do they change?

## Summary

- fanotify already has a clean-file cache: an ignore mask set without
  `FAN_MARK_IGNORED_SURV_MODIFY` is cleared by the kernel when the file is
  modified, and `FAN_MARK_EVICTABLE` keeps such marks from pinning inodes. An
  eBPF skip cache is not needed.
- The kernel keeps a read permission event until the listener answers or
  closes the fanotify descriptor. There is no kernel-side timeout, so "fail
  open on timeout" must be enforced by the agent.
- `FAN_OPEN_EXEC_PERM` fires only for `execve`, `execveat` and `uselib`. A file
  passed to an interpreter is not an exec-open, so pre-exec blocking has gaps.
- On hosts using `systemd-resolved` through nss-resolve, name lookups go to a
  local service, so a packet-level DNS view sees that service, not the app.
- Several maintained tools run tests in VMs on chosen kernels: vmtest,
  virtme-ng, little-vm-helper (used by Cilium and Tetragon).

## Findings

### fanotify ignore marks as a clean-file cache

- `FAN_MARK_IGNORED_SURV_MODIFY`: "If this flag is not set, the ignore mask is
  cleared when a modify event occurs on the marked object." The man page names
  this use: suppress events for a specific file until its content is modified.
- `FAN_MARK_IGNORE` (since 6.0, backported to 5.15.154 and 5.10.220) adds to
  the ignore mask with clearer semantics.
- `FAN_MARK_EVICTABLE` (since 5.19, backported to 5.15.154 and 5.10.220): an
  inode mark that does not pin the inode in the inode cache; the mark is lost
  when the inode is evicted.
- Source: https://man7.org/linux/man-pages/man2/fanotify_mark.2.html

### Permission events have no kernel timeout

- "Permission events that have been read are kept in an internal list of the
  fanotify group until either a permission decision has been taken by writing
  to the fanotify file descriptor or the fanotify file descriptor is closed."
- Consequence (our reasoning): a hung or stopped agent stalls access to every
  file under a permission mark. Killing the agent closes the descriptor and
  releases the pending events.
- Source: https://man7.org/linux/man-pages/man7/fanotify.7.html

### Exec permission events and interpreters

- `FAN_OPEN_EXEC` and `FAN_OPEN_EXEC_PERM` "will be returned only when the
  direct execution of a program occurs", meaning files opened with `execve`,
  `execveat` or `uselib`. "Events of these types will not be raised in the
  situation where an interpreter is passed (or reads) a file for
  interpretation."
- Consequence (our reasoning, verify in P4.2.3): `bash script.sh`,
  `python3 x.py` and `ld.so <binary>` (the dynamic loader reads the target as
  a file) avoid the exec check; memfd exec has no filesystem mark to hit.
  Blocking these needs BPF LSM hooks such as `bprm_check_security` and
  `mmap_file` (P7.3.5).
- Source: https://man7.org/linux/man-pages/man2/fanotify_mark.2.html (NOTES)

### DNS attribution

- nss-resolve is a glibc NSS module that resolves host names through the
  `systemd-resolved` service instead of sending DNS itself.
- Consequence (our reasoning, unverified, check in P6.7.2): on such hosts the
  DNS packets come from `systemd-resolved`, so per-process DNS must attribute
  on the requesting app's side (its connection to the local resolver, or
  resolver uprobes). DNS over HTTPS inside an app is not visible as DNS.
- Source: https://man7.org/linux/man-pages/man8/nss-resolve.8.html

### VM test runners

- vmtest: "Helps run tests in virtual machines", Apache-2.0.
  https://github.com/danobi/vmtest
- virtme-ng: build and run kernels inside a virtualized snapshot of the live
  system. https://github.com/arighi/virtme-ng
- little-vm-helper: VM management for testing kernel-dependent features such
  as BPF; used in Cilium, Tetragon and pwru.
  https://github.com/cilium/little-vm-helper

## Implications

- Drop the eBPF skip cache (P2.1.5); use fanotify ignore marks (P2.1.6).
- Explicit permission responder with its own deadline and a systemd watchdog
  (P2.1.7); keep permission marks narrow.
- Document pre-exec gaps; add a BPF LSM enforcement task (P7.3.5).
- Per-process DNS moves to v1 with app-side attribution (P6.7.2).
- Automated kernel-matrix VM runner in P0 (P0.2.7), choice recorded in an ADR.

## Follow-up

- Measure ignore-mark hit rate and memory with `FAN_MARK_EVICTABLE` (P2.1.6).
- Confirm resolver behavior on Ubuntu, Fedora and Debian defaults (P6.7.2).
