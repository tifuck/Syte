# crates/sensor-linux

Userspace side of the Linux sensors: loads and attaches eBPF programs, reads ring buffers, runs fanotify, netlink, procfs and journald readers, enriches raw records into events. Includes the kernel capability probe and degraded-mode backends.

Status: not started. See docs/progress/TRACKER.md (P1.3, P1.4.3, P2).
Design: docs/architecture/LINUX-SENSORS.md
