# antimalware (working name)

Linux daemon and local CLI for **audit-only** process monitoring. With the
production eBPF hooks attached, the daemon observes exec, fork and exit,
tracks lineage and stores alerts with the events that triggered them.

The default pack has one experimental behavior rule:
[**LNX-EXEC-0004**](rules/behavior/execution/LNX-EXEC-0004.yaml) flags a
Bash invocation with a single script path like `/dev/shm/job/input.sh`.
This low-confidence alert does not prove that Bash opened the script,
ran commands or encountered malware. This is not broad endpoint protection.
There is no enforcement, desktop UI or installer.

## Verify a first alert

1. Build the [production eBPF object](crates/sensor-linux-ebpf/README.md#building-the-bpf-object)
   with `sh scripts/ebpf-build.sh exec-sensor`. Record its SHA-256. Use the
   [release build](crates/agent/README.md#process-sensor) to embed it with
   `require-exec-sensor` and build the matching CLI. An ordinary build
   without the object has no process sensor.
2. Follow the [pinned disposable VM run](tests/integration/README.md#live-alertsh).
   It checks the full pack, a benign empty FIFO, stored evidence and
   reconnects on restart. Run privileged checks **only in a disposable VM**,
   never on a workstation.
3. For a separate running guest agent, check [audit coverage](crates/agent/README.md#check-audit-coverage)
   with `antimalware-ctl --socket "$sock" status`, not just readiness. Use the
   [read-only CLI examples](crates/ctl/README.md#inspect-alerts) to list,
   inspect and follow alerts on its socket.

## Goals

The [plan](docs/PLAN.md) describes the intended product, not current
coverage. See the [tracker](docs/progress/TRACKER.md) for progress.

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
