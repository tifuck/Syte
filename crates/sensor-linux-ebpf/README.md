# crates/sensor-linux-ebpf

Kernel-side eBPF programs written with `aya-ebpf` (no_std). CO-RE field reads may need C shims until Rust emits CO-RE relocations (owner question Q11). Tracepoints first, kprobes or fentry only where needed. Programs declare a GPL-compatible license; this crate's license is set in P0.1.4.

Status: not started. See docs/progress/TRACKER.md (P1.1 spike first).
Design: docs/architecture/LINUX-SENSORS.md, docs/decisions/0002-linux-telemetry-ebpf-aya-fanotify.md
