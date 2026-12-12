# antimalware (working name)

Real-time, behavior-based malware detection and response for Linux desktops
and servers.

> **Status: planning.** No code yet. Plan: [docs/PLAN.md](docs/PLAN.md).
> Progress: [docs/progress/TRACKER.md](docs/progress/TRACKER.md).

## Goals

- Watch processes, files, network activity, logins and kernel changes in real time.
- Detect malicious behavior while it happens, not only known-bad files.
- Stop confirmed threats: kill, quarantine, block, isolate.
- Run on desktops and headless servers: a daemon with a full CLI.
- Keep everything on the host; send alerts to logs, webhooks, email or the desktop.
- Stay light: kernel-side filtering, bounded memory, measured overhead.

## Platforms

Linux first (desktop and headless CLI; kernel 5.14+ with BTF, systemd). Windows next (P8), then macOS (P9).
See [docs/PLAN.md](docs/PLAN.md#4-platforms).

## Repository layout

See the map in [AGENTS.md](AGENTS.md#3-repository-map).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). AI agents start at [AGENTS.md](AGENTS.md).

## License

Licensed under `MIT OR Apache-2.0`, at your option: [LICENSE-MIT](LICENSE-MIT)
and [LICENSE-APACHE](LICENSE-APACHE). The kernel-side eBPF crate
`crates/sensor-linux-ebpf` is `MIT OR GPL-2.0-only`:
[LICENSE-MIT](crates/sensor-linux-ebpf/LICENSE-MIT) and
[LICENSE-GPL-2.0](crates/sensor-linux-ebpf/LICENSE-GPL-2.0).
Contributions are accepted under the same licenses, with no contributor
license agreement ([ADR-0009](docs/decisions/0009-licensing.md)).
