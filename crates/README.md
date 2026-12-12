# crates

Rust workspace members. The workspace itself is created in P0.2.1; until then each directory holds only its README.

- `common`: event schema, IPC messages, config types, ids, errors
- `sensor-linux`: userspace Linux sensors
- `sensor-linux-ebpf`: kernel-side eBPF programs
- `engine`: detection
- `response`: enforcement actions
- `store`: local SQLite storage
- `agent`: daemon binary
- `ctl`: admin CLI

Planned later: `sensor-windows` (P8), `sensor-macos` (P9).

Status: not started. See docs/progress/TRACKER.md (P0.2.1).
Design: docs/architecture/OVERVIEW.md
