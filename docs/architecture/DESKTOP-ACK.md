# Acknowledge one local alert from the desktop

Design for review, not an installed feature. [ADR-0021](../decisions/0021-linux-desktop-runtime.md)
keeps the window unprivileged. [Control socket roles](OVERVIEW.md#local-ipc-ctl-to-agent)
stay unchanged. Acknowledgement records review, not remediation. It neither
stops a process nor suppresses future alerts. A repeat can reopen the alert.

## Freeze the selection before asking

Native Rust brackets a fresh unprivileged `alerts.show` with two `status`
reads. Run all three serially, each starting after the previous one finishes,
on the same installed endpoint, within one view generation and read deadline.
Require complete replies, the requested key and identical `Status.boot_id`
values before and after. This relies on one running agent with a fresh,
non-reused boot ID on every start. Never attach a later status to cached
or in-flight detail from another run. On failure, mismatch, reconnect or
selection change discard the selection for acknowledgement; require fresh
review, not a replacement boot ID or cursor.

Freeze the validated `AlertItem` key, its opaque cursor and state, the
**serving agent's** boot ID and the view generation together. The key's boot
UUID identifies the run that raised the alert, which may be older. Offer
**Acknowledge** only for this current, complete, open or reopened detail.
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
repeat submission while pending. Keep Cancel available until native Rust
hands `Commit` to the bus. Serialize cancellation and that handoff; once
handed off, show pending, not a promise that closing will cancel the write.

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

1. `Prepare(key, if_cursor, if_agent_boot_id)` takes exactly three strings:
   the canonical lowercase hyphenated alert boot UUID, `/` and unpadded
   decimal `u64` event ID (round-trip `EventKey`, at most 57 bytes); the
   exact `Cursor` (1–128 printable non-space ASCII bytes); and the serving
   agent UUID (36 canonical bytes). For both methods reject other signatures,
   descriptors and bodies over 256 bytes before copying. No caller-provided
   identity, command, path, flags, environment, action ID, prompt or grant.
   Freeze the tuple in the helper; never update it during authorization.
2. Take the unique sender from the bus, never the payload. Resolve its UID
   with `GetConnectionUnixUser`; require a non-root local reader under the
   installed admin group policy. Restrict bus access to that group and check
   current local membership by UID as in `control::access`. Do not infer
   identity from a PID, display name or a client claim. Any eligible process
   can call the helper; the native confirmation is not an authorization check.
3. Only after successful authorization, generate a fresh opaque 32-byte
   token with the system cryptographic random source. Fail closed if this
   fails. Bind it in memory to the original unique sender and UID, pinned
   owners, frozen key, cursor, serving boot ID and absolute commit deadline.
   Return `Ready(token)` only to that caller as the `Prepare` reply, or a
   terminal outcome without a token on failure. Ready is not success.
   Never persist the token, log it or expose it to WebKit.
4. Only on that reply for the same live selection and private connection
   may native Rust send `Commit(token)` to the pinned helper. Accept exactly
   one 32-byte array, no replacement inputs. Reject early, wrong-sender,
   mismatched, expired and replayed calls without dispatch. Never queue a
   call for later readiness. A delayed call cannot match a future grant,
   even for the same sender and target.
5. Recheck the binding, membership and deadline. Atomically consume the
   matching single-use token and leave ready state **before** agent I/O;
   concurrent commits cannot both succeed. Issue at most one conditional
   `alerts.ack` directly on `SOCKET_PATH`. Require the trusted system socket,
   protected parent directories and a root server peer. Cap the agent reply
   at two 1 MiB lines. Return one outcome byte, never privileged alert data
   or diagnostic strings.

Allow one pending action globally through completion, no queue; reject
competing preparations as busy. Use absolute monotonic deadlines: 60 s from
Prepare through authorization, 2 s from readiness to token consumption and
10 s total for agent I/O, never reset per line. Expire the native action
after 75 s including delivery. Before Commit, cancel by closing the private
connection and suppressing dispatch. On disconnect, expiry, owner loss or
cancellation invalidate pending state and tokens, request
`CancelCheckAuthorization` for any outstanding check by its unique ID and
ignore late callbacks by preparation generation. Closing after dispatch is
not rollback. Never block GTK or wait for user input on the agent reactor.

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

**P5.1.8 owns the conditional write.** Require `alerts.ack` with `alert`
(the frozen key) and both frozen preconditions: `if_cursor` and
`if_agent_boot_id`. Never use a page cursor or the alert's origin UUID as
these conditions. Reject a partial, null or malformed pair. Only the legacy
key-only CLI path omits both and keeps its idempotent behavior. Require a
compatible agent; older strict decoders reject unknown fields. Never strip
conditions, retry unconditionally or enable the action against an agent
that might ignore them.

The receiving agent must match `if_agent_boot_id` to its **own immutable
running boot ID**. Its store identity and non-reusing change sequence must
remain stable for that run. Replacement, restore or counter reset requires
a fresh agent boot. If in-process replacement is ever supported, require an
explicit, non-reused reset generation bound from read through authorization
and compared atomically at write; until then disable the action in that case.

Within that run, compare the exact key, current row change position and
unacknowledged state **inside the store's acknowledgement transaction**.
A repeat, intervening acknowledgement or reopen invalidates review even if
the row is open again. A stale or missing target produces no store write,
audit row, change position advance or publication. A helper re-read is no
substitute for this check.

## Audit and outcomes

On commit the agent records the socket peer (helper UID **0**) and its own
clock in `alert.acknowledge`. Never forward a claimed operator. Separately
journal the bus-resolved requester UID, canonical key, authorization decision
and observed outcome (including unknown) in bounded helper records. These
are not proof of a commit. Neither UID identifies the authenticating
administrator. Label UID 0 as the socket peer, not the human who clicked.
Log no credentials, evidence, raw errors or grants.

- **Cancelled:** local cancellation before Commit (discard even a ready
  token) or explicit polkit dismissal. Never infer dismissal from an error.
- **Denied:** policy refusal or failed authentication. Neither cancellation
  nor denial permits a write.
- **Unavailable:** missing mechanism, authority, action or authentication
  agent, busy preparation or timeout known to precede dispatch. No change.
- **Refused:** definitive no-write response only, such as a matching stale,
  not-found, invalid-request or permission refusal. Require fresh review.
- **Acknowledged:** only a complete matching agent reply (request ID, exact
  key, acknowledged state with helper UID, normal `end`), never a successful
  prompt, readiness or delivery.
- **Outcome unknown:** once Commit may have reached the helper, treat lost,
  timed-out, malformed or incomplete replies and post-dispatch `busy`,
  `unavailable` or `internal` as uncertain, not refusal or cancellation.
  The alert may already have reopened. Show the original ID and ask for
  state and history review via ordinary reads, as in the [CLI](../../crates/ctl/README.md).
  No automatic retry on any path, including refresh, reconnect, restart or
  late delivery.

## Installation gates

Package a fixed root-owned helper, bus policy under `/usr/share/dbus-1/system.d`
(root-only name ownership, only the two methods for readers) and action under
`/usr/share/polkit-1/actions/org.antimalware.alerts.policy`. Protect files and
ancestors against substitution and non-root writes. Reject missing, mismatched
or mutable assets. Ship no local rules, activation file or user-configurable
launcher. Use only the independently supervised desktop helper proposed in
[ADR-0022](../decisions/0022-desktop-ack-helper.md). The window must not
start it, polkit or the agent.

Keep this action disabled pending review and conditional agent support. Check
Ubuntu Desktop and Server, Arch and CentOS Stream by release and architecture;
[toolkit availability](../research/2026-12-16-linux-desktop-toolkit.md) does
not imply a usable local authentication agent. Explain unmet prerequisites;
CLI-only installs need none of these pieces. Use isolated fixtures for sender
and target swaps, prequeued and replayed commits, token expiry, restart
between reads or before commit, old alerts served by a new run, reused
cursors after restore, stale revisions, limits, denial, cancellation and
ambiguous replies. P10.3.6 requires an installed disposable guest: verify the
exact prompt twice, different requester and administrator, audit attribution,
dismissal, absent authority, keyboard and screen reader on Wayland and X11.

## Implementation status

The helper side (P10.1.7 step 2) is [`crates/alert-ack`](../../crates/alert-ack/README.md)
with templates in [`packaging/alert-ack`](../../packaging/alert-ack/README.md).
It implements `Prepare` and `Commit` above with one outcome byte each, and
splits **Refused** into `refused` and `stale` and adds `rejected` for
calls the helper refuses itself (bad input, ineligible caller, early,
foreign, mismatched or replayed `Commit`). It is tested against fakes only
and stays uninstalled and disabled until review and P10.3.6. The desktop
client side (step 3) is `crates/desktop/src/ack.rs` and the Alerts screen;
see the [acknowledgement channel](../../crates/desktop/README.md#acknowledgement-channel).
Its state machine is unit tested; the dialog, bus and polkit paths are not yet
exercised on a real desktop (P10.3.6).
