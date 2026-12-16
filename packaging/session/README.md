# Graphical login notifications

Desktop payload only (ADR-0016, ADR-0017, ADR-0021). The Linux CLI-only
install needs none of these files or dependencies. The helper is a separate
binary in `antimalware-ctl`, not part of the daemon or the app window.

- Stage `antimalware-session` at `/usr/bin/antimalware-session` (0755) and
  `antimalware-session.desktop` in `/etc/xdg/autostart/` (0644). These are
  the two session files in the portable desktop bundle. The XDG entry works
  independently of the app menu entry.
- For desktop packages supporting graphical systemd user sessions, the
  optional `antimalware-session.service` belongs in `/usr/lib/systemd/user/`
  (0644), enabled for `graphical-session.target`, never as a system service.
  This unit is not an extra input to the portable bundle's fixed file list.
  Keep XDG autostart as a fallback. Both launchers take the same lock under
  the user's private `XDG_RUNTIME_DIR`; the second exits successfully. One
  process per user runtime directory, not per display. No PID cleanup.
- Desktop prerequisites: `/usr/bin/notify-send`, a session notification
  service and **read** access to the default agent socket for the intended
  user. Check access from the actual session; existing sessions may not
  pick up changed group membership until a new login. Do not make the
  socket public, elevate the helper or have it start the agent.

For lifecycle validation in an isolated desktop guest, check single launch
with both mechanisms, XDG alone, login with unacknowledged alerts, delivery
with the app closed, agent restart and denial. Confirm logout ends the
helper without stopping protection. See the [client contract](../../crates/ctl/README.md#desktop-notifications).
