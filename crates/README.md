# crates

Rust workspace members. The workspace itself is created in P0-04; until then each directory holds only this kind of README.

- `common`: shared event schema, config, ids, errors
- `sensor-linux`: userspace Linux sensors
- `sensor-linux-ebpf`: kernel-side eBPF programs
- `engine`: detection
- `response`: enforcement actions
- `store`: local SQLite storage
- `agent`: daemon binary
- `ctl`: admin CLI
- `server`: fleet server binary

Planned later: `sensor-macos` (P9), `sensor-windows` (P10).

Status: not started. See docs/progress/TRACKER.md (P0-04).
Design: docs/architecture/OVERVIEW.md
