# crates/alert-ack

`syte-alert-ack`: the desktop-only root helper for one
administrator-authorized alert acknowledgement (P10.1.7). Design:
[DESKTOP-ACK.md](../../docs/architecture/DESKTOP-ACK.md); decision:
[ADR-0022](../../docs/decisions/0022-desktop-ack-helper.md), **proposed**.

**Not a stock desktop action.** Neither portable bundle installs the
root helper, and the desktop does not activate it. The desktop uses the
crate's protocol types; this does not grant the read role permission to
acknowledge alerts. See [desktop coverage](../../docs/status/README.md#install-and-use-the-desktop).
The helper links GIO and is not a default workspace member; build it with
`-p syte-alert-ack`. Assets:
[`packaging/alert-ack/`](../../packaging/alert-ack/README.md).

## Interface

System bus only (fixed `unix:path=/run/dbus/system_bus_socket`, never the
environment). Name `org.syte.AlertAck1`, object
`/org/syte/AlertAck1`, interface `org.syte.AlertAck1`:

- `Prepare(s key, s if_cursor, s if_agent_boot_id) -> (y outcome, ay token)`:
  the canonical `<lowercase boot uuid>/<unpadded event id>` (at most 57
  bytes), the reviewed `alert` line's own `cursor` (never a page or `end`
  cursor) and the serving agent's `Status.boot_id` (not the key's). The
  token is 32 bytes with `ready` only, empty otherwise.
- `Commit(ay token) -> (y outcome)`: exactly the 32-byte token, from the
  same unique bus name that prepared it.

Calls with another signature, a body over 256 bytes or any file
descriptor are rejected before arguments are copied. No other method,
property or signal. No caller-supplied identity, command, path, flag,
action id, prompt or grant.

| Byte | Outcome | Meaning |
|------|---------|---------|
| 1 | `ready` | `Prepare` only: authorized, commit once within 2 s. Not success |
| 2 | `acknowledged` | The agent answered with this alert acknowledged by the helper's uid, then a complete `end` |
| 3 | `cancelled` | Requester disconnected before `Commit`, or the administrator dismissed the dialog |
| 4 | `denied` | Policy refused, authentication failed, or policy weaker than the contract |
| 5 | `unavailable` | No authority, authentication agent, agent socket or worker; busy; a deadline before dispatch; authority owner changed |
| 6 | `refused` | The agent refused without writing (`not_found`, `invalid_request`, `permission_denied`, incompatible) |
| 7 | `stale` | The agent's conditions failed (other revision, already acknowledged, other running agent) |
| 8 | `rejected` | The helper refused the call: bad input, ineligible caller, no grant, other sender, early, mismatched or replayed `Commit` |
| 9 | `unknown` | The request may have reached the agent; the answer was lost, late, malformed or `busy`/`unavailable`/`internal` |

A client treats any other byte as `unknown`. Only `acknowledged` is success.
`refused` and `stale` need a fresh review; `unknown` needs a state and
history review. Nothing retries.

## Flow

1. `Prepare` validates and freezes the target, then takes the sender's
   unique name from the bus. One action at a time globally; another
   `Prepare` gets `unavailable` (busy), nothing queues.
2. `GetConnectionUnixUser(sender)`: the requester must not be root and must
   be in the `syte` group by `/etc/passwd` and `/etc/group`. This check
   uses a fixed group, not the agent's configurable `control.admin_group`
   or the connecting process's effective gid.
3. `GetNameOwner(org.freedesktop.PolicyKit1)` pins the authority's unique
   name; later calls go to it. Its owner changing ends the action.
4. `CheckAuthorization` for subject `system-bus-name` = the requester's
   unique name (never the helper), action `org.syte.alerts.ack`,
   `polkit.message` "Authenticate as an administrator to acknowledge local
   alert `<key>`.": first without interaction, which must answer with a
   challenge, then once with `AllowUserInteraction`, which must authorize
   without a challenge, dismissal, temporary or retained grant.
5. A 32-byte token from `getrandom(2)` (fails closed), bound in memory to
   the sender, its uid, the pinned authority, the target and a 2 s
   deadline. Never logged or persisted.
6. `Commit` from that sender with that token: membership is checked again,
   the grant is consumed and the state left **before** agent I/O. Then one
   `alerts.ack` with `alert`, `if_cursor` and `if_agent_boot_id` on
   `/run/syte/ctl.sock`. Every ancestor directory must be root-owned and
   not group or world writable. The helper checks the socket's type and
   root ownership, not its mode (`0660` with the admin group). It connects
   non-blocking (full backlog: `unavailable`), requires `SO_PEERCRED` uid 0
   and reads at most two 1 MiB lines within 10 s total.

Deadlines are absolute and monotonic: 60 s from `Prepare` through both
checks, 2 s from `ready` to `Commit`, 10 s for the agent. A requester that
disconnects, an expired deadline or a lost authority invalidates the action
and sends `CancelCheckAuthorization` for an outstanding check; answers that
arrive later carry an old generation and are ignored.

## Audit

The agent records the socket peer (uid 0, the helper) in
`alert.acknowledge`. The helper writes one bounded stderr (journal) line per
decision: `requester_uid=<bus uid> alert=<key> outcome=<name>
reason=<name>`. No token, sender name, evidence, raw error or message.
Neither uid identifies the administrator who authenticated.

## Layout and tests

- `protocol.rs`: names, `Target` parsing, outcome bytes, journal records.
- `machine.rs`: the state machine; `machine/tests.rs` covers the happy path,
  busy, ineligible and root requesters, every authorization result,
  missing randomness, requester loss, authority loss, both deadlines,
  early, foreign, mismatched and replayed commits, membership loss at
  commit and late callbacks.
- `authority.rs`: reading `CheckAuthorization` answers.
- `members.rs`: admin group eligibility.
- `agent.rs`: the trusted connection and the request; `tests/agent.rs`
  runs it against fake agents on socket pairs (exact request line,
  success, stale, refusals, post-dispatch errors, connection errors,
  mismatched key or user, incomplete, overlong, silent and slow answers,
  untrusted and missing sockets).
- `bus.rs` (binary): GIO glue. Its tests build and read the real GVariant
  bodies (check parameters, replies, tokens, authority answers) without a
  bus. `tests/assets.rs` checks `packaging/alert-ack/`.

```sh
cargo test -p syte-alert-ack
cargo clippy -p syte-alert-ack --all-targets -- -D warnings
```

These checks use fixtures, not an installed system bus, polkit,
authentication agent or live agent socket.

## For the desktop client (P10.1.7 step 3)

The window's native Rust, not the renderer: freeze key, the alert line's
cursor and the serving `boot_id` from the status-bracketed read; open a
fresh private connection to the fixed system bus address; pin the unique
owner of `org.syte.AlertAck1` and check its uid is 0
(`GetConnectionUnixUser`); call `Prepare` and `Commit` on that owner with
`NO_AUTO_START`; cancel before `Commit` by closing the connection; map the
outcome byte with `Outcome::from_byte` (unknown bytes are `unknown`); never
retry.
