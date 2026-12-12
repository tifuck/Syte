# 0016. Always-on service; CLI, desktop app and session helper are clients

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.13

## Context

On 2026-12-12 the owner stated that protection must not depend on what the
user has open. The desktop app (P10, ADR-0015) may be closed, the CLI may
never be run, and a server may have no one logged in, yet the host must still
be watched and alerts must fire the moment something happens. The plan
already had one root daemon and a unix control socket (ADR-0007), but did not
say that every user-facing program is optional or how each behaves when the
agent or a client is missing.

## Decision

- **The agent is the product.** It is one root daemon per host, installed as
  a systemd system service, enabled and started on install, started at boot
  before any user logs in (`WantedBy=multi-user.target`), and restarted by
  systemd if it exits (`Restart=always`, watchdog). It is never started on
  demand: no socket activation, no start from a client.
- **Everything the user runs is a client.** `ctl`, the desktop app and the
  per-user session helper connect to the control socket. None of them hosts
  sensors, detection, response, storage or outputs. Starting, closing,
  crashing or never installing a client changes nothing in protection.
- **No work waits on a client.** Alerts are stored and sent to configured
  outputs (journald, JSON lines file, webhooks, email) whether or not a client
  is connected. Each client connection has a bounded buffer; a slow client is
  dropped and counted, never allowed to stall the pipeline.
- **Clients catch up.** Alerts stay in the store until acknowledged, so a
  client that connects later shows what happened while it was closed.
- **Desktop delivery.** The root daemon has no session bus, so desktop
  notifications go through the per-user session helper (P6.7.6). It starts on
  every graphical login on its own, independent of the desktop app (P6.7.8),
  so notifications arrive while the app is closed. Closing the app window ends
  only the UI process (P10.3.3).
- **Agent down is visible.** Clients report a stopped or unreachable agent
  clearly and reconnect when it is back. Stopping or disabling the service
  needs root and raises an alert (P5.3.6, P6.1.2).

## Alternatives considered

- **Protection inside the desktop app or a user-session process**: stops when
  the user logs out or closes it, cannot see other users or the boot phase,
  and has no root access. Rejected.
- **Socket or on-demand activation of the agent**: the agent would not run
  until a client connected, so nothing would be watched in between. Rejected.
- **App keeps running in the tray to deliver alerts**: ties notifications to
  one app process; the session helper already exists for this and is smaller.

## Consequences

- New tasks: P1.4.7 (client independence in the agent and `ctl`), P5.3.6
  (always-on unit and install behavior), P6.7.8 (session helper autostart and
  catch-up), P10.3.3 (desktop app lifecycle).
- The control socket API must serve "what happened since" queries and
  reconnecting streams, not only live views.
- Headless servers need nothing beyond the service; desktops add the session
  helper and, after v1, the app.
