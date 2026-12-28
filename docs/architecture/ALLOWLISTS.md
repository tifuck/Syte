# Allowlists

`crates/engine/src/allowlist/` defines the model and matching;
`crates/store/src/allowlists.rs` handles storage, expiry and audit.
`crates/agent/src/alerts.rs` coordinates alert suppression and the separate
[manual response checks](RESPONSE.md#forward-eligibility).

## 1. Overview

An allowlist entry asks the agent to suppress eligible alerts for a known
benign match. It does not stop collection. It names one scope (path,
hash, lineage, user or rule) with one value, may narrow itself to one rule,
has an optional expiry, a required reason and the operator who added it.
Every addition, removal and expiry is written to the action audit.

Broad exemptions can hide unrelated matches. Values are bounded and
validated; invalid values never suppress alerts. Health and `critical`
alerts are never suppressed. This does not authorize a manual action.

## 2. Entry model

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | integer | yes | assigned by the store, never reused |
| `scope` | enum | yes | `path`, `hash`, `lineage`, `user`, `rule` |
| `value` | bytes | yes | what is allowed, encoded per scope (3) |
| `rule` | rule id | no | only alerts of this rule; not with scope `rule` |
| `expires` | wall time | no | the entry stops matching at this instant (6) |
| `reason` | text | yes | why, as the operator wrote it, 1 to 512 bytes |
| `added_by` | `User` | yes | who added it |
| `added` | wall time | yes | when |

The engine needs only `id`, `scope`, `value`, `rule` and `expires`
(`allowlist::Entry`); the rest is for people and the audit.

## 3. Scopes and value encoding

The value has one byte form, used in the store's `value` column and by the
engine; for every scope but `lineage` it is also the text an operator
types.

| Scope | Value | Valid when |
|---|---|---|
| `path` | an absolute path, exact bytes | starts with `/`; no NUL; no empty, `.` or `..` component; at most 4096 bytes; not `/` |
| `path` (directory) | the same, ending with `/` | as above, and at least two components (`/opt/tool/`, not `/opt/`) |
| `hash` | SHA-256 as 64 lowercase hex digits | exactly that; uppercase is refused, so one digest has one form |
| `lineage` | 2 to 4 executable paths, oldest first, joined by one NUL byte | each element a valid exact `path` value (no directory form) |
| `user` | a user id in its wire form (`1000`) | canonical decimal `UserId`; not the superuser (uid 0) |
| `rule` | a rule id (`LNX-PERSIST-0004`, `LOCAL-X`, `ioc:<list>`, `fim:<entry>`) | 1 to 256 bytes of printable ASCII without space; not `agent:` |

The `rule` field of an entry follows the `rule` scope's rules. Why one
byte form: the store looks entries up and finds duplicates by exact bytes,
so a value must have exactly one valid encoding.

## 4. Matching

The engine asks, for an alert candidate (the `alert.raise` payload the
alerter built, RULES.md 8.1 and 8.2) and an instant `now`, whether a live
entry suppresses it, and returns the first such entry by id
(`Allowlist::check`). An entry matches when its value matches (table) and,
if it names a `rule`, the alert's rule id is exactly that rule.

| Scope | Matches when |
|---|---|
| `path` | the alert process's executable (`processes`' last entry, its snapshot's `exe`) matches; or the evidence has files, the file list is not truncated and every file's path matches |
| `hash` | the evidence has files, the file list is not truncated and every file has a digest equal to the value |
| `lineage` | the last n processes of `processes` (n the number of paths, the last one the alert's process) have exactly these executables, in this order |
| `user` | `evidence.user.id` equals the value (the name is never compared) |
| `rule` | the alert's rule id equals the value |

Path rules: an exact value matches the same bytes; a directory value
matches every longer path that starts with it. A path from the alert that
is truncated, not absolute, or has an empty, `.` or `..` component never
matches. A missing snapshot or executable never matches.

How scopes combine: within an entry, the value and the optional `rule` must
both match (AND). Across entries, any one live entry suppresses (OR).
There is no entry that combines two value scopes; narrow a broad scope with
`rule`, for example scope `path` `/opt/backup/run.sh` with rule
`LNX-EXEC-0007`.

"Every file" for `path` and `hash` is deliberate: an alert that cites an
allowlisted file and another one is still about the other file.

### 4.1 Never exempt

- Health alerts: a rule id starting with `agent:` (RULES.md 8.5) is never
  suppressed, whatever the entries, and an entry naming one (scope `rule`
  or `rule` field) is refused. The agent's reports about itself (lost
  events, skipped files) must not be silenced by data an attacker could
  write.
- Severity `critical`: never suppressed, even by a matching rule entry.
- An entry the engine cannot validate (a damaged or tampered row) is left
  out of the set and counted; it never matches.

## 5. Where the check runs

Before dedupe. The alerter builds the alert, checks it and only then
admits it to the dedupe table:

- A suppressed match creates no dedupe entry, takes no table slot and
  updates no stored alert. Once the consumer adopts a new set, it can
  suppress subsequent repeats without removing the existing alert.
- The cost is one alert build per match, also for repeats that dedupe
  would merge, plus a scan of at most 4096 entries. Matches are rule hits,
  not raw events.
- `AlertOutcome::Suppressed` carries the entry id. Suppression affects the
  alert, not the original event stream or a requested scan's results.

Manual forward actions use `Entry::blocks_manual`, **not** `Allowlist::check`.
The store owner checks current wall time and stored evidence at review and
again before recording a successful preview or a pending intent, even for
critical alerts. For an applicable entry, a matching path or hash on
**one** file suffices to block action. Missing or inconsistent
identity, lineage or digest evidence can also prevent approval.

Any live entry, even for another rule, blocks `kill-tree` and `suspend-tree`
and prevents a new [lab denial permit](RESPONSE.md#deadline-and-audit).
Receipt-based recovery uses its own guards, not the forward exemption check.

## 6. Expiry

- For suppression, `now` is the wall time of the candidate (the event's
  `ts_wall`, or the scan time of a scan without an event): the check reads
  no clock.
- An entry with `expires = E` matches when `now < E`. At `now = E` it is
  expired. An entry without `expires` never expires.
- The store refuses an entry whose `expires` is not after its `added`.
- The agent removes expired rows with `expire_allowlist_entries(now)`,
  which deletes every row with `expires <= now` and writes one
  `allowlist.expire` record each. Until then an expired row stays in the
  store and the engine ignores it.

## 7. Limits

| Limit | Value | Reason |
|---|---|---|
| Entries | 4096 | the check scans them per match; far above any honest use |
| Path value | 4096 bytes | `PATH_MAX_BYTES` |
| Lineage | 2 to 4 paths | one path is the `path` scope; longer chains are fragile |
| Value | 16387 bytes | 4 paths and 3 separators |
| Rule id | 256 bytes | `NAME_MAX_BYTES` |
| Reason | 1 to 512 bytes, no control character | prose, as RULES.md override `comment` |

The store enforces the count, the byte bounds, the scope names, the
reason and the expiry; the engine validates each value fully when it
builds the set. Over the count, adding fails; a set built from more
entries than the limit is refused whole.

## 8. Storage and audit trail

Table `allowlists` (`crates/store/SCHEMA.md`); migration 3 adds the
nullable `rule_id` column. API: `add_allowlist_entry`,
`list_allowlist_entries`, `remove_allowlist_entry`,
`expire_allowlist_entries`. Every change writes one `action_audit` row in
the same transaction:

| `action` | `actor_kind` | When |
|---|---|---|
| `allowlist.add` | `operator` (`actor_user` set) | an entry is added |
| `allowlist.remove` | `operator` (`actor_user` set) | an entry is removed |
| `allowlist.expire` | `agent` | an expired entry is removed |

`target` holds the whole entry as JSON (`id`, `scope`, `value`, `rule`,
`expires`, `reason`, `added_by`, `added`), so the record survives the
row. A duplicate (same scope, value and rule) is refused, naming the
existing id. Removing an unknown id changes nothing and writes nothing.

## 9. Relation to `rules.d` and packs

- The store is the only source of allowlist entries in v1. `rules.d` holds
  no allowlist documents: an entry needs a known author, a time and an
  audit record, which a hand-edited file has not. `ctl allowlist` (P5.1.9)
  asks the agent, which validates with the engine and writes the store.
- Packs never carry allowlist entries: an exemption is operator data, as
  a mode is (RULES.md 9.3). A pack cannot silence its own or another
  pack's detections.
- After each change the agent attempts to rebuild the set from the store.
  The consumer adopts the latest offered set with `Alerter::set_allowlist`;
  a successful store change does not confirm that swap.

### 9.1 In the agent (P1.6.5)

- The `alerts` thread, the store's only owner, builds the set: at start
  before the consumer runs, after expiry, and (P5.1.9) after every add
  or remove. Each row goes through `Entry::parse`; a refused row is left
  out, counted (`alerts.allowlist_invalid`) and logged by id and reason,
  never by value, at most 8 lines per build. The row stays in the store.
- Expiry: at start and at the earliest stored `expires` (at most one
  hour ahead, so a wall clock set forward is noticed) the thread calls
  `expire_allowlist_entries(now)` and rebuilds. No expiring row, no
  periodic expiry timer.
- Only a complete, valid refresh supplies the store owner's manual snapshot.
  A failed expiry or load, an oversized set or even one invalid row blocks
  forward previews, forward apply and new lab permits until a valid refresh.
- The new set goes into one slot the consumer checks before every match
  with a flag and `try_lock`: no I/O, no wait on the event path, at most
  three sets alive at once.
- A failed read or removal is counted (`alerts.allowlist_load_failed`,
  `alerts.allowlist_expire_failed`) and logged, and the refresh runs
  again after 60 seconds. A failed read keeps the previous suppression set
  (empty at start); after a failed removal the suppression set is
  built from the rows read, expired ones included. A retry mends a
  passing failure (a lock, an I/O error); a database SQLite opened
  read-only refuses every write until the agent restarts.
- An expired entry never suppresses, however late its row is removed:
  the engine compares the expiry with the alert's wall time (section 6).
  Only the removal, its `allowlist.expire` audit record and the counters
  can lag: behind a failure until a retry succeeds, and behind a
  suspend, since the thread's wake-ups are monotonic deadlines that stop
  while suspended. After a resume it finishes the wait it had left, at
  most one hour (or 60 seconds after a failure).
- `alerts.suppressed` counts suppressed matches across entries.
  `syte-ctl allowlist list` shows stored entries, not the active set.

## 10. Points left by earlier tasks

- Value encoding per scope (P1.4.5): section 3.
- Store table and `rules.d` (P1.4.5): section 9.
- Check before or after dedupe (P3.2.1): before, section 5.

## 11. Operator defaults

- Without `--expires`, `syte-ctl allowlist add` sets no expiry.
- A critical alert is never suppressed. A user entry cannot name uid 0.
- Store entries only; `rules.d` contains no allowlist files (section 9).
