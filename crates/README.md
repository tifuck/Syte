# crates

Rust workspace members, listed in the root `Cargo.toml`. `common` holds the event schema (P1.2.1, P1.2.2), `store` the SQLite schema and alert API (P1.4.5) and `sensor-linux` the `/proc` startup snapshot (P1.3.3, P1.3.5); the other crates are still empty skeletons (P0.2.1).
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

Status: workspace skeleton done (P0.2.1); event schema in `common` (P1.2.1, P1.2.2); store schema and alert API in `store` (P1.4.5); startup snapshot in `sensor-linux` (P1.3.3, P1.3.5); the other crates are empty.
Design: docs/architecture/OVERVIEW.md
