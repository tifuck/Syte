# crates

Rust workspace members, listed in the root `Cargo.toml`. `common` holds the event schema and control protocol (P1.2.1 to P1.2.3), `trusted-files` the `agent.toml` reader shared by `agent` and `ctl` (P1.4.9), `store` the SQLite schema and alert API (P1.4.5), `sensor-linux` the `/proc` startup snapshot (P1.3.3, P1.3.5) and the exec spike reader (P1.1.1), `sensor-linux-ebpf` the exec spike eBPF program (P1.1.1), `agent` the daemon with its pipeline and control socket (P1.4.2, P1.4.4) and `ctl` the `status` and `events tail` commands (P1.4.4); `engine` and `response` are still empty skeletons (P0.2.1).
Build, test and lint commands: AGENTS.md section 10.

- `common`: event schema, IPC messages, config types, ids, errors
- `trusted-files`: Unix files the agent trusts (the `agent.toml` reader);
  not in `common`, which does no I/O and stays platform-neutral
- `sensor-linux`: userspace Linux sensors
- `sensor-linux-ebpf`: kernel-side eBPF programs
- `engine`: detection
- `response`: enforcement actions
- `store`: local SQLite storage
- `agent`: daemon binary
- `ctl`: admin CLI
- `alert-ack`: desktop-only root helper for one polkit-authorized alert
  acknowledgement (P10.1.7, ADR-0022 proposed); not installed or activated

Planned later: `sensor-windows` (P8), `sensor-macos` (P9).

Status: workspace skeleton done (P0.2.1); event schema and protocol in `common` (P1.2.1 to P1.2.3); configuration reader in `trusted-files` (P1.4.9); store schema and alert API in `store` (P1.4.5); startup snapshot in `sensor-linux` (P1.3.3, P1.3.5); daemon, pipeline and control socket in `agent` (P1.4.2, P1.4.4); first commands in `ctl` (P1.4.4); `engine` and `response` are empty.
Design: docs/architecture/OVERVIEW.md
