<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/design/logo/watcher-mark-light.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/design/logo/watcher-mark-dark.svg">
  <img alt="Syte Watcher mark" src="docs/design/logo/watcher-mark-dark.svg" width="88" height="88">
</picture>

# Syte

**Real-time, local-only endpoint protection for Linux, built on eBPF.**

[![CI](https://github.com/tifuck/Syte/actions/workflows/ci.yml/badge.svg)](https://github.com/tifuck/Syte/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Linux 5.14+ BTF](https://img.shields.io/badge/linux-5.14%2B%20BTF-informational?logo=linux&logoColor=white)](#supported-linux-distributions)
[![Rust](https://img.shields.io/badge/rust-stable-orange?logo=rust)](rust-toolchain.toml)

<img alt="Syte desktop app on Ubuntu 24.04 GNOME: overview with live process map, open alert and sensor counters" src="docs/design/screenshots/syte-overview.png" width="860">

</div>

Syte watches what runs on a Linux host, links every process to its
lineage and raises an alert the moment a rule matches. Everything stays on
the machine: no cloud, no account, no central server. Binaries and paths
still use the working name `antimalware-*`.

## Screenshots

Real captures of the installed desktop app on Ubuntu 24.04 GNOME (X11),
reading a live agent in audit mode. Not mockups.

<table>
  <tr>
    <td width="50%"><img alt="Alerts screen: attack chain from timeout and sh to the alerting bash process" src="docs/design/screenshots/syte-alerts.png"></td>
    <td width="50%"><img alt="Processes screen: live hex map of observed processes grouped by binary" src="docs/design/screenshots/syte-processes.png"></td>
  </tr>
  <tr>
    <td align="center"><b>Alerts</b>: attack chain, timeline and why it alerted</td>
    <td align="center"><b>Processes</b>: live process map grouped by parent or binary</td>
  </tr>
  <tr>
    <td width="50%"><img alt="Rules screen: loaded rule LNX-EXEC-0004 in audit mode with its description and local override" src="docs/design/screenshots/syte-rules.png"></td>
    <td width="50%" valign="middle">
      <b>Rules</b>: published rules, their effective mode and local
      overrides. The app has 10 screens: Overview, Alerts, Processes,
      Network, Files, Quarantine, Allowlist, Response log, Rules and
      Settings.
    </td>
  </tr>
</table>

## Highlights

- **Local only.** No cloud telemetry and no central server. Alerts,
  evidence and settings live in a SQLite store on the host.
- **eBPF kernel telemetry.** CO-RE programs on `sched_process_exec`,
  `sched_process_fork` and `sched_process_exit` feed a live process tree
  with full lineage.
- **Native desktop app.** An unprivileged GTK 3 / WebKitGTK 4.1 app with
  10 screens, a Watcher status indicator in the top bar and login
  notifications, including a catch-up for alerts raised while you were
  logged out.
- **Full CLI.** `antimalware-ctl` covers status, processes, alerts,
  incidents, rules, allowlists, mode and updates over a local Unix socket.
- **Audit by default.** Syte reports matches; it does not kill, block or
  quarantine unless you opt in, and no rule auto-kills by default.
- **Signed releases, opt-in updates.** Releases are built by CI and signed
  offline with minisign (Ed25519); the installer and updater verify the
  signed manifest before trusting any archive. Automatic updates are off
  unless you turn them on.

## Status

Syte is early software. This is what exists today, and what does not.

**Works today**

- Real-time Linux process monitoring: exec, fork and exit with lineage,
  and audit-mode alerts with the events that triggered them.
- One experimental behavior rule,
  [LNX-EXEC-0004](rules/behavior/execution/LNX-EXEC-0004.yaml) (Bash run
  with a script under `/dev/shm`). It is a low-confidence signal, not broad
  malware coverage.
- The 10-screen desktop app, top-bar indicator and login notifications.
- The full `antimalware-ctl` CLI.
- A portable CLI bundle and installer (`packaging/bundle.sh`,
  `install.sh`), verified in fresh VMs on Ubuntu 24.04 and 22.04, Arch
  Linux and CentOS Stream 9.
- `antimalware-ctl update check|status|apply` and a daily
  `antimalware-update.timer`. Both `updates.enabled` and
  `updates.auto_apply` default to off, and with no trusted public key
  configured every check fails closed.

**Roadmap**

- File, network and login kernel sensors.
- Active enforcement (kill, suspend, block, isolate) and a quarantine vault.
- The first signed release and its embedded public key, which turn on the
  one-line install and working updates.
- Windows, then macOS.

The [plan](docs/PLAN.md) describes the intended product, not current
coverage.

## Quick install (Linux)

> [!NOTE]
> No signed release is published yet, and no release signing key exists.
> Until the first release, build the bundle from source with
> `packaging/bundle.sh` and install it with its `install.sh`, as described
> in [packaging/README.md](packaging/README.md#portable-linux-test-bundle).

Once the first signed release is out, headless server, CLI only:

```sh
curl -fsSL https://github.com/tifuck/Syte/releases/latest/download/get-syte.sh | sudo sh -s -- --cli
```

Desktop, with the app, indicator and notifications for your login:

```sh
curl -fsSL https://github.com/tifuck/Syte/releases/latest/download/get-syte.sh | sudo sh -s -- --desktop --user "$USER"
```

`get-syte.sh` needs `minisign` on the machine. It verifies the minisign
(Ed25519) signature of `release-manifest.txt` (`release-manifest.txt.minisig`)
before reading it, then the exact size and SHA-256 of the archive before
unpacking it. Options: `--version vX.Y.Z`, `--pubkey KEY` (or
`SYTE_PUBKEY`), `--repo`, `--base-url` for mirrors and offline hosts, and
`--dry-run`. For air-gapped installs, configuration and removal, see
[packaging/README.md](packaging/README.md).

## CLI and updates

```sh
antimalware-ctl status                  # agent health and sensor coverage
antimalware-ctl processes               # live process tree
antimalware-ctl observations            # one sample of the live process list
antimalware-ctl alerts list --unacked
antimalware-ctl alerts show <alert-id>
antimalware-ctl alerts ack <alert-id>
antimalware-ctl incidents list
antimalware-ctl rules list
antimalware-ctl rules set ...           # local override of a rule
antimalware-ctl allowlist add ...
antimalware-ctl allowlist list
antimalware-ctl mode audit              # off | audit | protect
antimalware-ctl update check           # verify the latest signed release (root)
antimalware-ctl update status          # last recorded check, any user
antimalware-ctl update apply           # install a verified newer release (root)
```

Read commands take `--json`. Details:
[crates/ctl/README.md](crates/ctl/README.md).

Updates are opt-in. The agent itself never connects out; `antimalware-ctl`
fetches with the system `curl`. Set `[updates]` in
`/etc/antimalware/agent.toml`: `public_keys` (no key means every release is
refused), `enabled = true` to let the daily timer check, and
`auto_apply = true` to let it install. How it works:
[docs/architecture/UPDATES.md](docs/architecture/UPDATES.md).

## Supported Linux distributions

| Distribution | Mode | Notes |
| --- | --- | --- |
| Ubuntu 24.04 | Desktop (X11 and Wayland), Server CLI | kernel 6.8; desktop shown above |
| Ubuntu 22.04 | Server CLI | stock 5.15 kernel |
| Arch Linux | Server CLI | rolling kernel |
| CentOS Stream 9 | Server CLI | kernel 5.14, glibc 2.34 |

Requirements: Linux 5.14+ with BTF (`/sys/kernel/btf/vmlinux`), systemd as
PID 1 and glibc 2.34+. The desktop app also needs WebKitGTK 4.1 2.40+.
The CLI bundle passes the automated install checks in fresh VMs on all four;
the desktop install was checked by hand on Ubuntu 24.04 GNOME only.

## Build from source

See [AGENTS.md](AGENTS.md) for the toolchain, build and test commands, and
[packaging/README.md](packaging/README.md) for building the portable bundle.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under `MIT OR Apache-2.0`, at your option:
[LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). The
kernel-side eBPF crate `crates/sensor-linux-ebpf` is `MIT OR GPL-2.0-only`:
[LICENSE-MIT](crates/sensor-linux-ebpf/LICENSE-MIT) and
[LICENSE-GPL-2.0](crates/sensor-linux-ebpf/LICENSE-GPL-2.0).
