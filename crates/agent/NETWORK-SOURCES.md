# Local network source contract

`network_sources` has no default data. It takes effective permissions from
its caller, not from data files. There is no download, directory scan,
provider, or new `agent.toml` key in this module. The ordinary rule loader
is separate. Display context never supplies indicator evidence.

## Operator approval

The two optional approvals are independent. A missing approval disables that
source. Review authorship, permission, exact bytes, publication time, removal
and expiry **before** approving. Do not generate approvals by trusting files
or sidecars in `network.d`. No third-party data is supported.

- `/etc/syte/network-context.approved`: exactly one `context` row for
  `/etc/syte/network.d/context.tsv`.
- `/etc/syte/network-indicators.approved`: 1–16 `ip` or `domain` rows, one
  per `/etc/syte/network.d/ID.list`. IDs must be unique. Only named files
  are considered. Domain data is not opened without DNS permission.

Each approval is at most 4096 bytes. ASCII, one literal TAB between fields,
LF after every line, no blanks or comments. Templates (replace uppercase
placeholders; the licence expression is literal):

```text
syte-network-approval-v1
context	operator-authored	local-display-only	EDITION	SHA256	PUBLISHED_NS	EXPIRES_NS
```

```text
syte-network-approval-v1
ip	in-house	MIT OR Apache-2.0	ID	SHA256	PUBLISHED_NS	EXPIRES_NS
domain	in-house	MIT OR Apache-2.0	ID	SHA256	PUBLISHED_NS	EXPIRES_NS
```

`SHA256` is 64 hex digits for the entire approved file including the header.
Times are positive decimal UTC Unix nanoseconds without leading zeros.
Publication is inclusive, expiry exclusive, with at most 30 days between.
Neither mtime nor a reload extends this window.

- [Context format](../engine/src/network_context.rs): edition is a positive
  decimal `u32`. Edition, source, terms and both times must agree with the
  approval. Up to 512 KiB and 4096 disjoint rows. Estimates are for current
  display only; never persist, cache, score or alert on them.
- [Indicator format](../engine/src/ioc/network.rs): first three lines must
  be `#ioc-list 1`, `#type: ip` (or `#type: domain`), `#id: ID`, each
  terminated by LF. Use a `local-` ID of at most 48 lowercase ASCII letters,
  digits or hyphens, not ending in a hyphen. Require `#source: in-house`,
  `#license: MIT OR Apache-2.0` and `#date: YYYY-MM-DD` matching the approved
  UTC publication day. Up to 2 MiB and 32,768 lines combined. The whole
  applicable set is refused on any error; at lookup the engine excludes
  individually expired lists and reports gaps, not definitive negatives.

All components from `/` must be root-owned and not group/other writable.
Only singly linked regular files on the same local root mount (ext family,
XFS, Btrfs) are accepted. No symlink or bind mount traversal. The loader
uses `openat2`, reopens pinned regular files through procfs and rechecks
identity, timestamps, size and access before publication. Each source has
its own one-second cooperative deadline; a stalled filesystem syscall cannot
be interrupted by this check. Load away from event handling and locks.

The agent loads `context` while `agent.network_monitor` is on, at start and
after each accepted reload, and joins it to pages as they are read. Its
approval is the opt-in. A replaced, revoked or expired snapshot also revokes
pages that still wait for a slow client.

## Worker lifecycle

Keep one `NetworkSources::default()` per worker. `Scope::default()` disables
all reads. Permit `context` only for enabled network display, `indicators`
only with live audit detection, and `dns` only with active, explicitly enabled
DNS collection. Pass `Some(WallTime)` from a trusted current UTC clock on
reload and **every lookup**, never from an event, or `None` if uncertain.

- `reload(scope, now)` drops previous snapshots first. `Report.context` is
  `Ok(true)` for a loaded snapshot; `Report.indicators` is the loaded count.
  Failure leaves the affected source empty. An invalid or regressed clock
  revokes both; the worker retains its UTC high-water mark across reloads.
- `context(peer_ip, now)` performs a checked `NetworkContext` lookup.
  `indicators(now)` lends the `NetworkIndicators`; pass that **same** `now`
  to engine matching. Never substitute ordinary lists on absence or error.
  Do not cache hits or suppress independent matches when evidence is unknown.
- Replace files atomically and reload to apply changes. Remove the approval
  and reload to withdraw a source. Files are not watched. Call `revoke()`
  immediately on pause, access loss or disable, including if an outer reload
  fails. Invalidate affected queued work, detector state and published details
  on every transition. Resume only with a fresh authorized reload.
