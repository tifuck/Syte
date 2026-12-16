# Acknowledge one local alert from the desktop

Design for review, not an installed feature. [ADR-0021](../decisions/0021-linux-desktop-runtime.md)
keeps the window unprivileged. [Control socket roles](OVERVIEW.md#local-ipc-ctl-to-agent)
stay unchanged. Acknowledgement records review, not remediation. It neither
stops a process nor suppresses future alerts. A repeat can reopen the alert.

## Freeze the selection before asking

Use the existing unprivileged `alerts.show` read. Native Rust retains the
validated `AlertItem` key, opaque change cursor, state and view generation.
Offer **Acknowledge** only for a current, complete, open or reopened detail.
The renderer can request confirmation for that selection, not supply an
operation to run. Reject stale generations, duplicate requests, extra fields
and invalid IDs under the [bridge limits](../../crates/desktop/README.md#read-channel).
Never turn a failed read into a privileged read.

Present a native, keyboard-operable modal with the full canonical alert ID,
state, count and effect. Use plain text, visible focus, Cancel by default,
Escape, explicit **Acknowledge and authenticate**, then return focus. Announce
pending and terminal states in text, not by color alone. No password field.
On selection change, replacement, teardown or cancellation, invalidate the
pending generation; never apply a late result to the next detail. Disable
repeat submission while pending. Keep Cancel available until dispatch.

## One action, two calls

Use a separate, non-setuid root helper on the **local system bus**, not the
session bus, a privileged CLI or `pkexec`. The [upstream contracts](../research/2026-12-16-desktop-ack-polkit.md)
explain why. Use the existing GIO runtime asynchronously, with a fixed Unix
bus address, not environment discovery. No shell, subprocess, arbitrary bus
proxy, remote transport, file access API or service-management method.

For each confirmed action Rust opens a fresh private connection. Pin the
unique owner of `org.antimalware.AlertAck1` and verify its bus UID is 0.
The helper pins the system authority `org.freedesktop.PolicyKit1` by unique
owner. Use `NO_AUTO_START` throughout. A missing owner, bus restart, owner
change or disconnected requester invalidates pending authorization.

1. `Prepare(key, cursor)` takes exactly two strings. Require the canonical
   lowercase hyphenated boot UUID, `/` and unpadded decimal `u64` event ID
   (round-trip `EventKey`, at most 57 bytes), plus a valid `Cursor` (128 bytes
   maximum). Reject other signatures, descriptors and bodies over 256 bytes
   before copying. No caller-provided identity, command, path, flags, environment,
   action ID, prompt or authorization result. Freeze the tuple in the helper.
2. Take the unique sender from the bus, never the payload. Resolve its UID
   with `GetConnectionUnixUser`; require a non-root local reader under the
   installed admin group policy. Restrict bus access to that group and check
   current local membership by UID as in `control::access`. Do not infer
   identity from a PID, display name or a client claim. Any eligible process
   can call the helper; the native confirmation is not an authorization check.
3. After the check below, reply **ready**, not success. Native Rust sends
   `Commit()` only for the same live selection and connection. It carries
   no replacement inputs. The helper accepts it once
   from that unique sender while ready. Recheck the binding, membership and
   deadline, consume the grant **before** sending and issue one conditional
   `alerts.ack` directly on `SOCKET_PATH`. Require the trusted system socket,
   protected parent directories and a root server peer. Cap the agent reply
   at two 1 MiB lines. Return one outcome byte, never privileged alert data
   or diagnostic strings.

Allow one pending action globally, no queue; reject competitors as busy.
Use absolute monotonic deadlines: 60 s from Prepare including authorization,
2 s to commit after ready and 10 s total for agent I/O, never reset per line.
Expire the native action after 75 s including delivery. Closing the private
connection before Commit cancels: discard the grant, request
`CancelCheckAuthorization` with the outstanding check's unique ID and ignore
late replies. Commit cannot be queued before ready. After dispatch, closing
is not rollback. Never block GTK or wait for user input on the agent reactor.

## Authenticate every time

Install one action `org.antimalware.alerts.ack` with `allow_any=no`,
`allow_inactive=no`, `allow_active=auth_admin`. No retained, implied, self,
blanket or executable grants. The helper calls `CheckAuthorization` for
`system-bus-name` with the original unique sender, not itself. Construct
`polkit.message` from fixed text and the validated key: “Authenticate as an
administrator to acknowledge local alert `<ID>`.” No evidence or renderer text.

Require a noninteractive challenge first; reject existing authorization or
retention. Then check the identical tuple once with `AllowUserInteraction`.
Only an authorized, non-challenge result without dismissal, temporary grant
or retention can advance. Never cache it. Local administrator policy and the
session authentication agent are trusted: a result alone cannot prove which
person authenticated or distinguish a site override to self-authentication.
Do not support policy overrides that weaken this contract.

## Commit against the reviewed revision

**Implementation prerequisite:** today's `AlertsAckParams` takes only a key.
A second read cannot prevent a repeat or an acknowledge/reopen between read
and write. Add an optional `if_cursor` to `alerts.ack`, mandatory from this
helper. Compare it with the exact alert's current change position and require
an unacknowledged row **inside the store's acknowledgement transaction**.
Mismatch means stale: no write, change position or audit record. Preserve
ordinary key-only CLI idempotence. Current agents reject unknown fields;
require a matching agent and never fall back to an unconditional request.

The agent records the socket peer (helper UID **0**) and its own clock in
`alert.acknowledge`. Keep requester UID, key, decision and outcome
in a separate bounded helper journal entry. These describe a request, not
proof of a store commit or the authenticating administrator's identity. Log
no credentials, evidence, raw errors or grants. Do not label UID 0 as the
human who clicked. Refresh state and history via ordinary reads.

- **Cancelled:** local cancel before Commit or explicit polkit dismissal.
- **Denied:** policy refusal or failed authentication. Never infer dismissal
  from a generic error.
- **Unavailable:** missing mechanism, authority, action or authentication
  agent, or timeout known to be before submission. No change on these paths.
- **Refused:** definitive agent rejection, including stale, missing or
  incompatible target. Require fresh review before another action.
- **Acknowledged:** only a complete matching agent reply (request ID, key,
  acknowledged state, normal `end`), not a successful prompt or delivery.
- **Outcome unknown:** once Commit may have reached the helper, loss, timeout,
  malformed output or ambiguous agent failure follows the [CLI rule](../../crates/ctl/README.md).
  Show the original ID and ask for state and history review. No automatic
  retry on any path, including refresh, reconnect, restart or late delivery.

## Installation gates

Package a fixed root-owned helper, bus policy under `/usr/share/dbus-1/system.d`
(root-only name ownership, only the two methods for readers) and action under
`/usr/share/polkit-1/actions/org.antimalware.alerts.policy`. Protect files and
ancestors against substitution and non-root writes. Reject missing, mismatched
or mutable assets. Ship no local rules, activation file or user-configurable
launcher. Use only an already running, explicitly provisioned helper. Review
its supervision against [ADR-0016](../decisions/0016-always-on-service-and-clients.md)
before packaging; the window must not start it, polkit or the agent.

Keep this action disabled until both prerequisites above are reviewed. Check
Ubuntu Desktop and Server, Arch and CentOS Stream by release and architecture;
[toolkit availability](../research/2026-12-16-linux-desktop-toolkit.md) does
not imply a usable local authentication agent. Explain unmet prerequisites;
CLI-only installs need none of these pieces. Use isolated fixtures for sender
and target swaps, stale revisions, limits, denial, cancellation and lost
replies. P10.3.6 requires an installed disposable guest: verify the exact
prompt twice, different requester and administrator, audit attribution,
dismissal, absent authority, keyboard and screen reader on Wayland and X11.
