# Graphical login notifications and status indicator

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
  user. The top bar Watcher also needs a StatusNotifierItem host on the
  session bus (on Ubuntu the preinstalled AppIndicator extension; GNOME
  without it shows no indicator, notifications still work). It needs no
  extra file: icons are drawn by the helper. **Open Antimalware** appears
  only if `/usr/bin/antimalware-desktop` exists. Check access from the actual session; existing sessions may not
  pick up changed group membership until a new login. Do not make the
  socket public, elevate the helper or have it start the agent.

For lifecycle validation in an isolated desktop guest, check single launch
with both mechanisms, XDG alone, login with unacknowledged alerts, delivery
with the app closed, agent restart and denial. For the indicator, check
each state against the agent (watching, an open alert, mode `off`, agent
stopped, a user without read access), disabling and enabling the
AppIndicator extension (host loss and return), the menu label with a
screen reader and **Open Antimalware**, on X11 and Wayland. Confirm logout ends the
helper without stopping protection.

Lifecycle in short: the user unit (`PartOf=graphical-session.target`) and
the XDG entry start the same binary; on systemd sessions
`systemd-xdg-autostart-generator` may start both, and the second exits 0
at the runtime-directory lock without output. Login lists unacknowledged
alerts (repeats while away count once, by key), then follows live changes.
An agent restart or shutdown reconnects from the last delivered checkpoint
(1 s doubling to 30 s). Denial, `unavailable` or an invalid stream show
in the indicator and are retried every five minutes; the helper does not
exit. Logout stops the unit or signals the XDG process: SIGTERM ends it,
its bus name and its lock; the agent is untouched. GNOME 46 runs the XDG
entry in an app scope of the user's systemd manager, which logout itself
does not stop: the helper ends when that manager stops, that is when the
user has no other session (SSH, TTY) and no lingering. Otherwise it keeps
running without its bus and the next login's helper exits at the lock.

Installed check (Ubuntu 24.04.5, GNOME 46, `tests/desktop/installation.sh`):
one helper from XDG autostart on Xorg and on native Wayland, a second
launch exits 0, `status indicator shown`, catch-up of an alert stored while
logged out, a live notification with the app closed, reconnect after an
agent restart, denial for a user without socket access, and logout ending
the helper (about 10 s) with the agent PID unchanged.

Offline checks: `cargo test --locked -p antimalware-ctl --bin
antimalware-session --test session -- --include-ignored` (the ignored
cases start a private `/usr/bin/dbus-daemon`; they refuse to run if the
default agent socket exists) and `desktop-file-validate` on the entry. See the [client contract](../../crates/ctl/README.md#desktop-notifications).
