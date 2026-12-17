# 0022. Independent desktop acknowledgement helper

- Status: Proposed
- Date: 2026-12-16
- Task: P10.1.7

## Context

[ADR-0016](0016-always-on-service-and-clients.md) makes the agent the sole
protection service. [ADR-0021](0021-linux-desktop-runtime.md) requires a
separate mechanism for administrator-authorized desktop changes. A reader
cannot submit `alerts.ack` directly, and a [polkit result](../research/2026-12-16-desktop-ack-polkit.md)
is neither a socket credential nor proof of a committed change.

## Decision

Propose one non-setuid root helper for desktop installs only. It is a client
of the running agent, not a second protection service or the per-user
notification helper. It has no sensors, database, notification delivery or
session bus connection. Its entire system bus interface prepares and commits
[one conditional acknowledgement](../architecture/DESKTOP-ACK.md) after
per-action administrator authorization. Keep the existing socket roles.
The window and renderer remain unprivileged; neither handles passwords.

If approved and validated, provision the helper in the [desktop install](0017-one-install-for-desktop-users.md)
under its own systemd system unit. Start and supervise it independently at
boot, never through D-Bus, socket or client activation. No start, stop,
restart, ordering or failure dependency in either direction with the agent.
No client starts the helper, authority or agent. Restart discards pending
work; never replay a request. Removing the desktop removes this helper even
when the operator keeps the agent. CLI-only installs need none of it.

## Alternatives considered

- Putting polkit in the agent would couple protection to desktop dependencies
  and interactive checks.
- Elevating the window, renderer or general CLI would expose more than one
  reviewed change. A user-session helper cannot supply the required root peer.

## Consequences

This adds a privileged process and policy to review, package and maintain.
A missing helper disables the action, not reads, notifications or protection.
A missing agent cannot be started by the helper. This proposal enables
nothing: require P5.1.8, independent review and installed guest validation
(P10.3.6) before release.
