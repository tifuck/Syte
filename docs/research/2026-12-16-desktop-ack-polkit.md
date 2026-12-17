# Per-action polkit authorization for desktop acknowledgement

- Date: 2026-12-16
- Task: P10.1.7
- Status: complete

## Question

How can the privileged side authorize one local caller and target without
trusting the desktop to report a grant or an identity?

## Summary

- Bind the check to the unique sender on the system bus, not a supplied PID.
- Ask for administrator authentication without retention, with a trusted
  message identifying the exact action and alert.
- A polkit result is not an administrator identity or proof of a store write.

## Findings

[Writing polkit applications](https://polkit.pages.freedesktop.org/polkit/polkit-apps.html)
places authorization in the mechanism, recommends a specific prompt and
asynchronous checks, and covers a missing authority. The
[polkit manual](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html)
defines the action directory, active local versus inactive and other clients,
`auth_admin` versus `auth_admin_keep`, implied actions and site rules. XML
defaults alone cannot constrain an administrator's overriding rules.

[CheckAuthorization](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)
accepts a `system-bus-name` subject, action, details, interaction flags and a
cancellation ID. `CancelCheckAuthorization` targets a pending check. A
challenge can mean no suitable authentication agent. The reply has two
booleans and details, not a verified administrator UID.
[PolkitAuthority](https://polkit.pages.freedesktop.org/polkit/PolkitAuthority.html)
restricts nonempty details such as `polkit.message` to sufficiently privileged
callers. [PolkitAuthorizationResult](https://polkit.pages.freedesktop.org/polkit/PolkitAuthorizationResult.html)
documents `polkit.dismissed`, `polkit.temporary_authorization_id` and
`polkit.retains_authorization_after_challenge`.

The [D-Bus specification](https://dbus.freedesktop.org/doc/dbus-specification.html)
assigns the `SENDER` header to the bus, never reuses a unique name within
that bus, and defines `GetNameOwner`, `NameOwnerChanged`,
`GetConnectionUnixUser` and `NO_AUTO_START`. The
[bus policy manual](https://dbus.freedesktop.org/doc/dbus-daemon.1.html)
describes the system policy directory and ownership and send restrictions.
GIO supports [explicit address connections](https://docs.gtk.org/gio/type_func.DBusConnection.new_for_address.html),
[asynchronous calls with timeouts](https://docs.gtk.org/gio/method.DBusConnection.call.html)
and [no auto-start](https://docs.gtk.org/gio/flags.DBusCallFlags.html).

[pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) defaults
to a generic execution action unless an annotation selects another action.
Exit 127 combines refusal and errors. Neither property fits this contract.

## Implications

The [proposed mechanism](../architecture/DESKTOP-ACK.md) keeps a single
pending authorization bound to one bus connection and one immutable request.
Cancellation of a check is not cancellation of a submitted acknowledgement.

## Follow-up

Documentation only. Review privileged helper lifetime and atomic stale-state
refusal before implementation. Check actual policy, prompt, cancellation and
missing-session behavior in P10.3.6; no distribution was exercised here.
