# crates

Rust workspace members are listed in the root `Cargo.toml`. See
[build and test](../AGENTS.md#build-and-test) and [coverage](../docs/status/README.md).

- `common`: event schema, IPC messages, config types, ids, errors
- `trusted-files`: Unix files the agent trusts (the `agent.toml` reader);
  not in `common`, which does no I/O and stays platform-neutral
- `sensor-linux`: userspace Linux sensors
- `sensor-linux-ebpf`: kernel-side eBPF programs
- `engine`: process tree, behavior rules, alert building, IOC and YARA-X matching
- `response`: experimental root-only [manual response](ctl/README.md#manual-response)
  and receipt-based recovery; no automatic rule actions
- `store`: local SQLite storage
- `agent`: daemon binary
- `ctl`: admin CLI and login notifications
- `desktop`: unprivileged GTK 3 / WebKitGTK 4.1 client
- `alert-ack`: desktop-only root helper for one polkit-authorized alert
  acknowledgement (P10.1.7, ADR-0022 proposed); not installed or activated

See the [architecture](../docs/architecture/OVERVIEW.md) and
[remaining work](../docs/status/REMAINING.md).
