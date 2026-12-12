# crates

Rust workspace members, listed in the root `Cargo.toml`. Each crate is still an empty skeleton (P0.2.1).
Build, test and lint commands: AGENTS.md section 10.

- `common`: event schema, IPC messages, config types, ids, errors
- `sensor-linux`: userspace Linux sensors
- `sensor-linux-ebpf`: kernel-side eBPF programs
- `engine`: detection
- `response`: enforcement actions
- `store`: local SQLite storage
- `agent`: daemon binary
- `ctl`: admin CLI

Planned later: `sensor-windows` (P8), `sensor-macos` (P9).

Status: workspace skeleton done (P0.2.1); crates are empty.
Design: docs/architecture/OVERVIEW.md
