# crates/sensor-linux-ebpf

Kernel-side eBPF programs written with `aya-ebpf` (no_std), with small C shims for CO-RE kernel-struct reads (ADR-0010). Tracepoints first, kprobes or fentry only where needed. License `MIT OR GPL-2.0-only` (LICENSE-MIT and LICENSE-GPL-2.0 in this directory); programs declare `Dual MIT/GPL` (ADR-0009).

Status: empty crate (P0.2.1). See docs/progress/TRACKER.md (P1.1 spike first).
Design: docs/architecture/LINUX-SENSORS.md, docs/decisions/0002-linux-telemetry-ebpf-aya-fanotify.md
