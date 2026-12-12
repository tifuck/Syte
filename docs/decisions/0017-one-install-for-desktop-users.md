# 0017. One install for desktop users

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.14

## Context

ADR-0016 makes the agent an always-on system service and every user-facing
program a client. On 2026-12-12 the owner added how desktop users get it: a
Linux desktop user downloads one application, installs it once, and opens it.
The user must not install the service separately, and does not need to know
it exists.

## Decision

- **One download, one install.** The desktop download installs everything a
  desktop needs: the agent service, `ctl`, the session helper and the desktop
  app.
- **The service starts during install.** Installing enables and starts the
  agent service (P5.3.6) and registers the session helper for graphical logins
  (P6.7.8). When the user first opens the app, the service is already
  running and the app only connects to it.
- **The app stays a client.** Closing, reopening or crashing the app never
  starts, stops or restarts the service (ADR-0016, P10.3.3).
- **Works without setup.** The user who installed it can open the app and see
  status and alerts right away. Changes (mode, allowlist, quarantine, block)
  ask for administrator authentication through polkit, matching the
  control socket's rule that changes need root.
- **Headless servers** keep the service-only install (`ctl` without GUI
  parts); a server never needs the desktop pieces.
- **Packaging format.** Native packages (deb, rpm) that run install scripts
  as root. The exact layout (one combined package or a desktop package that
  pulls in the agent package) is chosen in P10.3.2, under the constraint that
  the user handles one download.

## Alternatives considered

- **Separate installs for app and service**: the owner rejected it; users
  would install the app and have no protection.
- **Flatpak, Snap or AppImage alone**: sandboxed or unprivileged formats
  cannot install and enable a root system service or load eBPF. They could
  only ship the app as a client next to a natively installed service, which
  breaks "one install". Not used for the desktop download.
- **The app starts the service on first launch**: protection would depend on
  the app being opened once, and it would need root from the GUI. Rejected.

## Consequences

- New task P10.3.4 (one desktop install) with a clean-VM acceptance test.
- P10.3.2 must pick a package layout that satisfies one download per
  distribution family.
- Uninstalling the desktop app is a product choice to settle in P10.3.2: it
  either removes the service too or leaves protection running; the
  uninstaller must say which.

## Notes

- 2026-12-12: the owner settled the uninstall choice (Q16). Uninstalling the
  desktop app asks whether to also remove the agent service or keep
  protection running. A removal that cannot ask (non-interactive package
  manager run) keeps the service and prints how to remove it. Task P10.3.5.
