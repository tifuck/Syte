# crates/sensor-linux

Userspace side of the Linux sensors: loads and attaches eBPF programs, manages clean-file fanotify ignore marks and the permission responder, reads ring buffers, runs fanotify, netlink, udev, procfs and journald readers, enriches raw records into events. Includes the kernel capability probe and degraded-mode backends.

Status: empty crate (P0.2.1). See docs/progress/TRACKER.md (P1.3, P1.4.3, P2, P6.5.3, P6.6, P6.7).
Design: docs/architecture/LINUX-SENSORS.md
