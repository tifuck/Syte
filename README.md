<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/design/logo/watcher-mark-light.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/design/logo/watcher-mark-dark.svg">
  <img alt="Syte Watcher mark" src="docs/design/logo/watcher-mark-dark.svg" width="88" height="88">
</picture>

# Syte

**Local endpoint monitoring for Linux, built on eBPF.**

[![CI](https://github.com/tifuck/Syte/actions/workflows/ci.yml/badge.svg)](https://github.com/tifuck/Syte/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Linux 5.14+ BTF](https://img.shields.io/badge/linux-5.14%2B%20BTF-informational?logo=linux&logoColor=white)](#supported-linux-distributions)
[![Rust](https://img.shields.io/badge/rust-stable-orange?logo=rust)](rust-toolchain.toml)

<img alt="Syte desktop app on Ubuntu 24.04 GNOME: overview with live process map, open alert and sensor counters" src="docs/design/screenshots/syte-overview.png" width="860">

</div>

Syte records observed process activity, links it to available ancestry
and reports local rule matches. Detection needs no cloud, account or
central server.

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

- **Local only.** No cloud telemetry. SQLite stores alerts and evidence;
  `agent.toml` holds settings. Authorized readers see host-wide activity,
  not just their own.
- **Kernel telemetry.** eBPF CO-RE programs on `sched_process_exec`,
  `sched_process_fork` and `sched_process_exit` feed a bounded process
  tree. `inet_sock_set_state` reports outbound TCP attempts. fanotify
  watches selected system paths, including `/etc/ld.so.preload` and the
  direct children of `/etc/cron.d` and `/etc/systemd/system`.
- **Local network evidence.** Compare sampled connections and listeners
  with [opt-in socket history](docs/status/README.md#inspect-network-activity)
  in Desktop Network or `syte-ctl network`. Traffic accounting, UDP, DNS,
  audit detection and disk history have separate controls. See the
  [source settings](docs/architecture/OVERVIEW.md#configuration) before
  enabling host-wide visibility. A release may not include these options.
- **Native desktop app.** An unprivileged GTK 3 / WebKitGTK 4.1 app with
  10 read-only screens, a Watcher status indicator in the top bar and
  best-effort notifications for open high and critical alerts, including
  login catch-up.
- **Local CLI.** `syte-ctl` covers status, processes, alerts,
  incidents and allowlists over a local Unix socket. It also manages
  local policy and signed updates.
- **Audit by default.** Rules never act automatically. Stock builds include
  experimental [manual response](crates/ctl/README.md#manual-response)
  for local root only. Preview an eligible alert first. Forward actions
  require configured `protect` and a one-use confirmation within 60 seconds,
  including system suspend. Recovery requires a matching receipt and fresh
  confirmation. Kills cannot be undone.
- **Signed releases, opt-in updates.** Releases are built by CI and signed
  offline with minisign (Ed25519); the installer and updater verify the
  signed manifest before trusting any archive. Automatic updates are off
  unless you turn them on.

## Status

Syte is a **Linux preview**. Quick install uses a signed release, which
can differ from the sensors and [behavior rules](rules/README.md) in
this source tree. Check the running agent with `syte-ctl status` and
`syte-ctl rules list`.

Monitoring is best effort. A fast exit, missing hook or dropped event can
leave gaps even when the service is running. Neither **Watching** nor
`health ok` confirms complete coverage. SHA-256 and YARA-X checks run
on eligible files on demand, after exec and at selected watched paths.
These checks do not gate execution. A match is not proof of malware;
a clean scan is not proof of safety.

Stock builds never install exec permission marks. The separate
[preexec-lab experiment](docs/architecture/RESPONSE.md#experimental-pre-exec-denial)
is for isolated disposable guests only, not general endpoint protection.

See [current coverage](docs/status/README.md),
[remaining work](docs/status/REMAINING.md) and the [design](docs/PLAN.md).

## Quick install (Linux)

**Trust the bootstrap separately.** The signed manifest authenticates the
bundle archives, not `get-syte.sh`, its embedded public key or `SHA256SUMS`.
Piping the download to `sudo sh` would run it as root before verification.
Download the script first:

```sh
curl -fsSL https://github.com/tifuck/Syte/releases/latest/download/get-syte.sh -o get-syte.sh
```

Before running it, compare the script with `packaging/get-syte.sh` from
an independently trusted copy of the matching release source. Check its
full embedded public key against a trusted source independent of the
download. Proceed only if both match.

Headless server, CLI only:

```sh
sudo sh ./get-syte.sh --cli
```

Desktop, with the app, indicator and notifications for your login:

```sh
sudo sh ./get-syte.sh --desktop --user "$USER"
```

`get-syte.sh` verifies the minisign (Ed25519) signature of
`release-manifest.txt` (`release-manifest.txt.minisig`) with the embedded
release key (see [Security](#security)) before reading it, then the exact
size and SHA-256 of the archive before unpacking it. It uses `minisign` if
installed, otherwise the `openssl` command (OpenSSL 3.0 or later), and
stops if neither is present. Options:
`--version vX.Y.Z`, `--pubkey KEY` (or `SYTE_PUBKEY`, replaces the
embedded key), `--repo`, `--base-url` for mirrors and offline hosts, and
`--dry-run`. For air-gapped installs, configuration and removal, see
[packaging/README.md](packaging/README.md). To build the bundle from source
instead, see
[packaging/README.md](packaging/README.md#portable-linux-test-bundle).

## CLI and updates

```sh
syte-ctl status                  # agent health and reported counters
syte-ctl processes               # bounded view of observed live processes
syte-ctl observations            # shared sample, possibly cached
syte-ctl alerts list --unacked
syte-ctl alerts show <alert-id>
syte-ctl alerts ack <alert-id>
syte-ctl incidents list
syte-ctl rules list
syte-ctl rules set ...           # local override of a rule
syte-ctl allowlist add ...
syte-ctl allowlist list
syte-ctl actions list            # redacted history, not live state
syte-ctl mode audit              # off | audit | protect; off still collects data
syte-ctl update check           # verify the latest signed release (root)
syte-ctl update status          # last recorded check, any user
syte-ctl update apply           # install a verified newer release (root)
```

Read commands take `--json`. Details:
[crates/ctl/README.md](crates/ctl/README.md).

Updates are opt-in. The agent itself never connects out; `syte-ctl`
fetches with the system `curl`. Set `[updates]` in
`/etc/syte/agent.toml`: `public_keys` (empty means the built-in release
key; keys set here replace it), `enabled = true` to let the daily timer check, and
`auto_apply = true` to let it install. How it works:
[docs/architecture/UPDATES.md](docs/architecture/UPDATES.md).

## Supported Linux distributions

| Distribution | Mode | Notes |
| --- | --- | --- |
| Ubuntu 24.04 | Desktop (X11 and Wayland), Server CLI | kernel 6.8; desktop shown above |
| Ubuntu 22.04 | Server CLI | stock 5.15 kernel |
| Arch Linux | Server CLI | rolling kernel |
| CentOS Stream 9 | Server CLI | kernel 5.14, glibc 2.34 |

Published CLI and desktop bundles target **Linux x86_64 only**. The source
bundle builder also accepts `aarch64`. The portable installer requires
Linux 5.14+ with BTF (`/sys/kernel/btf/vmlinux`), systemd as PID 1 and
glibc 2.34+. The desktop app also needs WebKitGTK 4.1 2.40+.
The CLI bundle passed install checks in fresh VMs on all four;
the desktop install was checked by hand on Ubuntu 24.04 GNOME only.

Even a manual response preview requires `SO_PEERPIDFD` (Linux 6.5+ or a
working backport) on x86_64 or aarch64. Install checks do not establish
[manual response coverage](docs/status/README.md#experimental-manual-response).

## Build from source

See [AGENTS.md](AGENTS.md) for the toolchain, build and test commands, and
[packaging/README.md](packaging/README.md) for building the portable bundle.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Release manifests are signed offline with minisign (Ed25519), key id
`5BA7CA55BA4FDB96`:

```text
RWSW20+6VcqnW7CGuMiszYpKlpTtf1zNFXHzc7OozJr2eNJzb4krSDeY
```

To verify a bundle without running the bootstrap, download the archive,
`release-manifest.txt` and `release-manifest.txt.minisig`. Set `KEY` to the
full public key confirmed independently of those downloads. Run
`minisign -V -P "$KEY" -m release-manifest.txt`, then check the release tag,
archive name, byte size and `sha256sum` against the verified manifest.

Without minisign, use only an independently trusted copy of `get-syte.sh`:
`sh ./get-syte.sh --cli --pubkey "$KEY" --base-url "$PWD" --dry-run`
checks the local CLI bundle with OpenSSL 3 or later without root. It does
not verify the bootstrap itself.

## License

Licensed under `MIT OR Apache-2.0`, at your option:
[LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). The
kernel-side eBPF crate `crates/sensor-linux-ebpf` is `MIT OR GPL-2.0-only`:
[LICENSE-MIT](crates/sensor-linux-ebpf/LICENSE-MIT) and
[LICENSE-GPL-2.0](crates/sensor-linux-ebpf/LICENSE-GPL-2.0).
