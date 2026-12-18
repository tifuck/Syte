# 0023. Rename the project from `antimalware` to Syte

- Status: Accepted
- Date: 2026-12-18
- Task: P0.1.3

## Context

[ADR-0015](0015-brand-and-desktop-app-design.md) chose the product name Syte
and left binaries, packages and paths on the working name `antimalware` until
a rename. The owner confirmed the name. Nothing has been released, so no
installed system uses the old names.

## Decision

Rename every product identifier to Syte in one change, case-preserving:
`antimalware` becomes `syte`, `Antimalware` becomes `Syte` and `ANTIMALWARE`
becomes `SYTE`.

- Crates: `syte-common`, `syte-trusted-files`, `syte-sensor-linux`,
  `syte-sensor-linux-ebpf`, `syte-engine`, `syte-response`, `syte-store`,
  `syte-agent`, `syte-ctl`, `syte-desktop`, `syte-alert-ack`; Rust library
  names `syte_*`.
- Binaries: `syte-agent`, `syte-ctl`, `syte-session`, `syte-desktop`,
  `syte-alert-ack`.
- Paths: `/etc/syte`, `/var/lib/syte`, `/var/lib/syte-update`,
  `/usr/lib/syte`, `/usr/share/syte`, `/run/syte`.
- systemd units `syte-agent.service`, `syte-update.service`,
  `syte-update.timer`, `syte-alert-ack.service` and the user unit
  `syte-session.service`; the system group `syte`; desktop, autostart and
  icon files `syte.desktop`, `syte-session.desktop`, `syte.svg`; the GTK
  program name and `StartupWMClass` `syte`; notification app name and tray
  item title Syte.
- D-Bus name and polkit actions: prefix `org.syte`, suffixes unchanged
  (`org.syte.AlertAck1`, `org.syte.alerts.ack`).
- Environment variables `SYTE_*`.
- Release archives `syte-<version>-linux-<arch>-<mode>.tar.gz`; the release
  manifest names and header are unchanged.
- The user-visible name in the desktop app, the units and the documentation
  is Syte.

No eBPF map, section or ABI version name contained the working name, so the
kernel and userspace record layouts are unchanged.

## Alternatives considered

- Keeping the working name in paths and binaries would leave two names for
  one product.
- Migrating old paths, units and the old group on install: nothing was
  released, so there is nothing to migrate; the code would only add risk.
- Bus prefix `io.github.tifuck.Syte` (reverse DNS of a domain the project
  controls): longer and tied to the hosting account. `org.syte` is short and
  matches the name, but see the open point below.

## Consequences

- Earlier ADRs and `docs/progress/` keep the working name `antimalware`; they
  are history and are not edited. Dated research notes record commands as
  they were run.
- The installer and updater read and write only the new paths; an old
  development install under `antimalware` names is not detected or removed.
- Open point: the project owns no domain matching `org.syte`. Before a
  release that installs the alert acknowledgement helper, either acquire
  a matching domain or supersede the bus and polkit prefix in a new ADR.
