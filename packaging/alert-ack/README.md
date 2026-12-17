# Desktop acknowledgement helper assets (proposed)

Templates for the helper of [ADR-0022](../../docs/decisions/0022-desktop-ack-helper.md)
(proposed) and [DESKTOP-ACK.md](../../docs/architecture/DESKTOP-ACK.md).
**Not installed, enabled or started.** `bundle.sh` and `install.sh` do not
copy them, and the CLI-only install needs none of them. The binary is
`crates/alert-ack` (`antimalware-alert-ack`).

| File | Destination when approved |
|------|---------------------------|
| `antimalware-alert-ack.service` | `/usr/lib/systemd/system/` (0644) |
| `org.antimalware.AlertAck1.conf` | `/usr/share/dbus-1/system.d/` (0644) |
| `org.antimalware.alerts.policy` | `/usr/share/polkit-1/actions/` (0644) |
| binary | `/usr/lib/antimalware/antimalware-alert-ack` (0755) |

All files and their ancestors must be root-owned and not writable by
others. There is deliberately no D-Bus activation file, no polkit rule and
no user-configurable launcher: the window, the bus and clients never start
the helper, polkit or the agent.

- Unit: started at boot by itself, `Type=dbus` for readiness only, no
  ordering or dependency on the agent in either direction, restart on
  failure discards pending work. Root without capabilities, AF_UNIX only.
- Bus policy: only root owns `org.antimalware.AlertAck1`; only the
  `antimalware` group may call `Prepare` and `Commit`. A site that sets
  another `control.admin_group` gets no desktop acknowledgement.
- Action: `org.antimalware.alerts.ack`, `allow_any=no`,
  `allow_inactive=no`, `allow_active=auth_admin`. No `_keep`, implied or
  executable grant.

Checks without installing: `cargo test -p antimalware-alert-ack --test
assets` and, from this directory,

```sh
xmllint --noout --nonet org.antimalware.AlertAck1.conf
xmllint --noout --nonet --dtdvalid /usr/share/polkit-1/policyconfig-1.dtd org.antimalware.alerts.policy
```

The bus policy is checked for well-formedness only: the `busconfig.dtd`
that distributions ship predates `send_destination`, so even polkit's own
system bus policy fails it. Check the unit with
`systemd-analyze verify` on a copy whose `ExecStart` names an existing
binary (it refuses a missing one).

Before any release: independent review of the helper and these files,
measured idle cost, and P10.3.6 in an installed disposable guest (exact
prompt twice, different requester and administrator, audit attribution,
dismissal, absent authority and authentication agent, Wayland and X11).
