# Store schema

The tables of `store.db`, as migrations 1 (`migrations/0001_initial.sql`),
2 (`migrations/0002_alert_changes.sql`, P3.2.1), 3
(`migrations/0003_allowlist_rule.sql`, P3.2.3), 4
(`migrations/0004_incidents.sql`, P3.2.2), 5
(`migrations/0005_alert_ack_change.sql`, P5.1.7) and 6
(`migrations/0006_network.sql`) create them. Every table is `STRICT`.
A test (`tests/schema_doc.rs`)
compares this file with the database: every table, column (name, order,
type) and explicit index listed here must exist, and nothing else. A new
migration updates this file in the same commit.

Column forms (`src/sql.rs`):

- `u64`: a `u64` from the common crate (event ids, nanosecond timestamps,
  process start times, file sizes) stored as `INTEGER` with its top bit
  flipped. The order is kept, so range queries and `ORDER BY` work if every
  bound value is encoded the same way. Columns named `*_ns`, `event_id`,
  `alert_event_id` and `size` use it.
- `bytes`: text from the monitored system (paths, names, rule ids, titles)
  as a `BLOB` of its exact bytes, valid UTF-8 or not. Lookups compare the
  exact bytes. The truncation flag lives in the JSON form, not in the
  column.
- `json`: a `TEXT` holding a value's JSON wire form from the common crate.
- Timestamps are wall clock nanoseconds since the Unix epoch unless named
  `*_mono_ns`.
- Store-assigned ids and counts are plain non-negative `INTEGER`s;
  booleans are `INTEGER` 0 or 1.
- Open vocabularies (actions, outcomes, states, kinds, scopes) are `TEXT`
  without a `CHECK`, so a later task can add values without rebuilding the
  table. The store API is the only writer.

## `alerts`

One row per committed alert, identified by its `alert.raise` event key.
The agent removes only acknowledged alerts. Age pruning skips members of
open incidents; size pruning and transactional admission do not. The limit
measures SQLite pages in use, not total disk space. This is agent policy,
not a schema constraint: the legacy `Store::prune` can also remove
unacknowledged alerts. See [retention](README.md#retention).

- `seq` INTEGER, primary key, `AUTOINCREMENT`: store order, never reused,
  also after deletes, so clients can page and catch up by it.
- `boot_id` BLOB: alert key, boot id (16 bytes).
- `event_id` INTEGER: alert key, event id (u64). Unique with `boot_id`.
- `rule_id` BLOB: rule id (bytes).
- `title` BLOB: rule title (bytes).
- `category` TEXT: category wire name (`behavior`, ...).
- `severity` INTEGER: rank, `info` 0 to `critical` 4.
- `confidence` INTEGER: rank, `low` 0 to `high` 2.
- `count` INTEGER: matches this alert stands for, at least 1.
- `pid` INTEGER: pid of the alert's process; NULL when the event has none.
- `proc_start_ns` INTEGER: start time of that process (u64); NULL with
  `pid`. With `pid` the process key, for dedupe lookups (P3.2.1).
- `first_seen_ns` INTEGER: first match (u64, wall clock): the alert
  evidence's `first_seen`, else the event's `ts_wall`.
- `last_seen_ns` INTEGER: last match (u64, wall clock): the evidence's
  `last_seen`, else the event's `ts_wall`; a dedupe update moves it.
- `acked_at_ns` INTEGER: when acknowledged (u64); NULL while open.
- `acked_by` TEXT: who acknowledged (json, `User`); NULL with
  `acked_at_ns`.
- `event` TEXT: the full `alert.raise` event (json): payload, envelope and
  process reference. The source of truth; the other columns are copies for
  queries. A dedupe update rewrites its count and last seen in the same
  statement as the columns.
- `changed_seq` INTEGER: position of the alert's latest change (insert,
  dedupe update, acknowledgement), from `alert_change_counter`; unique,
  never reused. Migration 2 set it to `seq` for existing rows.
- Index `alerts_by_change` on `(changed_seq)`, unique: catching up by
  change (`changed_seq > ?`, oldest first).
- Index `alerts_by_ack_change` on `((acked_at_ns IS NOT NULL),
  changed_seq)` (migration 5): catching up by change in one
  acknowledgement state, so a filtered page stops after its limit instead
  of passing the alerts of the other state. Not unique: `alerts_by_change`
  already is.

Queries: list newest first (`seq` range, `ORDER BY seq DESC`) uses the
primary key; list changes uses `alerts_by_change`, and with an
acknowledgement filter `alerts_by_ack_change` (the filter is written
exactly as the index expression, applied before `LIMIT`); the reopened
state is an `EXISTS` on `action_audit_by_alert` per listed row. A test
(`src/alerts.rs`) checks these plans with `EXPLAIN QUERY PLAN`; get, update and acknowledge by key use the unique index on
`(boot_id, event_id)`.

New databases use `auto_vacuum=INCREMENTAL` (P5.3.3), set before the first
table; older ones keep `NONE`. Retention needs no schema change.

## `alert_change_counter`

One row: the last change position handed out. A row of its own, not
`max(alerts.changed_seq)`, so deleting the most recently changed alert
cannot make a position repeat. Migration 2 started it at the highest
`alerts.seq` ever assigned. Incident writes (migration 4) take their
positions from it too. Page each list separately from a common starting
position. Queries return the latest retained rows, not a change log;
pruning takes no position and sends no deletion notice. A bounded alert
write refused for capacity rolls back the counter with the insert or repeat,
any reopen audit record and any attempted removals.

- `id` INTEGER, primary key: always 1.
- `last_seq` INTEGER: the last position taken; each alert or incident
  write adds 1 in its own transaction.

## `incidents`

Groups of alerts of one activity (docs/architecture/INCIDENTS.md). API in
`src/incidents.rs` (P3.2.2). The engine reports the whole state with each
change; the store merges it so values only move one way.

- `seq` INTEGER, primary key, `AUTOINCREMENT`: store order, never
  reused.
- `boot_id` BLOB: incident id, the boot id of the alert that opened it
  (16 bytes).
- `event_id` INTEGER: incident id, that alert's event id (u64). Unique
  with `boot_id`. No foreign key: the incident can outlive its opening
  alert. Pruning deletes the incident with its last alert only if already
  closed. An incident emptied while open can stay empty even after closure.
- `severity` INTEGER: rank, `info` 0 to `critical` 4; only rises.
- `first_seen_ns` INTEGER: earliest first seen of its alerts (u64, wall
  clock); only falls.
- `last_seen_ns` INTEGER: latest last seen of its alerts and their
  repeats (u64, wall clock); only rises.
- `root_pid` INTEGER: pid of the opening alert's process; NULL when it
  had none.
- `root_start_ns` INTEGER: that process's start time (u64); NULL with
  `root_pid`.
- `session_pid` INTEGER: pid of the login session leader; NULL when
  there is no login session.
- `session_start_ns` INTEGER: the leader's start time (u64); NULL with
  `session_pid`.
- `closed_ns` INTEGER: when closed (u64); NULL while open. Final once
  set.
- `close_reason` TEXT: `idle`, `span`, `full`, `overflow`, `restart`
  or `recovered`; NULL with `closed_ns`.
- `changed_seq` INTEGER: position of the latest change (insert, state
  change, a new alert link, close), from `alert_change_counter`.
- Index `incidents_by_change` on `(changed_seq)`, unique: catching up
  by change.

## `incident_alerts`

At most one incident per alert. The agent writes the link after the alert
commits; a missing link does not imply a missing alert. The displayed
alert count reflects surviving links, not all historical members.

- `alert_seq` INTEGER, primary key: the alert (`alerts.seq`); deleting
  the alert deletes its link.
- `incident_seq` INTEGER: the incident (`incidents.seq`); deleting the
  incident deletes its links.
- Index `incident_alerts_by_incident` on `(incident_seq)`: the alerts of
  one incident.

## `events`

Cited events supplied when storing an alert, stored once each by event
key. A reference in the alert does not guarantee a corresponding row.

- `boot_id` BLOB: event key, boot id (16 bytes).
- `event_id` INTEGER: event key, event id (u64). Primary key with
  `boot_id`.
- `kind` TEXT: event kind name (`process.exec`, ...).
- `ts_mono_ns` INTEGER: monotonic timestamp (u64).
- `ts_wall_ns` INTEGER: wall clock timestamp (u64).
- `pid` INTEGER: pid of the event's process; NULL when it has none.
- `proc_start_ns` INTEGER: that process's start time (u64); NULL with `pid`.
- `event` TEXT: the full event (json).

## `alert_events`

Which alert cites which stored event.

- `alert_seq` INTEGER: the alert (`alerts.seq`); deleting the alert
  deletes its links.
- `boot_id` BLOB: the event's boot id; with `event_id` a foreign key to
  `events`, so a cited event cannot be deleted before its alerts.
- `event_id` INTEGER: the event's id (u64).
- `position` INTEGER: index of the event in the alert's
  `evidence.events`; events are returned in this order.
- Index `alert_events_by_event` on `(boot_id, event_id)`: alerts citing an
  event, needed by the foreign key check and by retention (P5.3.3) to find
  events no alert cites any more.

## `action_audit`

Acknowledgements, reopens, allowlist changes and recorded response
requests and outcomes. Rows reference alerts by key without a foreign
key, so the audit can outlive alert retention. It is not a log of every
operator change or a view of current host state.

- `seq` INTEGER, primary key, `AUTOINCREMENT`: record order.
- `at_ns` INTEGER: when (u64, wall clock).
- `action` TEXT: what, a dotted name. Used today: `alert.acknowledge`
  (by an operator), `alert.reopen` (by the agent, when a dedupe update
  reaches an acknowledged alert), `allowlist.add` and `allowlist.remove`
  (by an operator), `allowlist.expire` (by the agent), `manual.` plus
  a `ManualAction` name (operator, always with an alert key), and
  `block_exec` (pre-exec rule, no alert key).
- `alert_boot_id` BLOB: why: the alert's boot id; NULL for an action no
  alert caused.
- `alert_event_id` INTEGER: the alert's event id (u64); NULL with
  `alert_boot_id`.
- `actor_kind` TEXT: who: `rule` (automatic response), `operator` or
  `agent`.
- `actor_rule` BLOB: for `rule`: the rule id (bytes).
- `actor_user` TEXT: for `operator`: the user (json, `User`).
- `target` TEXT: what the action acted on (json, shape per action): a
  process key, path, address or allowlist entry (the whole entry, see
  `allowlists`). NULL for acknowledgement and reopen. For manual actions,
  the private `ManualTarget`, or NULL on an early refusal or failure.
- `outcome` TEXT: `ok` for administrative changes. Manual previews use
  `simulated`, `refused` or `failed`; real requests use `pending`, `done`,
  `refused` or `failed`.
- `dry_run` INTEGER: 1 if only simulated.
- `detail` TEXT: extra facts per action (json); NULL if none.
- Index `action_audit_by_alert` on `(alert_boot_id, alert_event_id)`:
  actions taken for one alert, for `ctl alerts show` (P5.1.1): the
  history newest first by `seq` and the reopened state (P5.1.7).

`list_action_audit` (P10.1.6) seeks the `seq` primary key at or below the
last eligible position (`before - 1` for a positive cursor), descending,
with `LIMIT` capped at 64. It needs no offset, join or new index. Labels
are restricted to known names. Only allowlist targets are read, capped at
128 KiB before JSON decoding, to recover the entry id and scope without
looking up a possibly deleted entry. Duplicate top-level target keys are
rejected, including escaped spellings. For manual actions the reader
validates a bounded `actor_user` (UID 0) and requires a NULL `actor_rule`.
The public projection omits operator identities, targets, `detail` and
receipt links. Finalization changes the outcome in place, not the `seq`.
`pending` records intent, not a verified effect. Manual rows never enter
the alert's acknowledgement/reopen history or advance its change cursor.

A pre-exec intent has `actor_kind` `rule`, `actor_rule` `ioc:<local-id>`,
`dry_run` 0 and NULL alert key, `actor_user` and `detail`. Its private
`target` is a JSON object with `process`, `file_id`, `path`, `digest` and
`list` in common-crate wire form. Only the finalizer reads that target,
bounded at 32 KiB, checking canonical encoding and agreement with the rule.
An unresolved `pending` intent survives pruning. A confirmed denial becomes
`done`, a confirmed non-denial `failed`; neither is a manual receipt.

Manual `detail` is private JSON `[receipt, outcome, claim]`. Receipt and
claim are positive audit sequences or null; outcome is `ActionOutcome` or
null for a pending intent. A recovery names its original receipt; that
original's claim names the pending recovery. The store checks the alert,
action pair and exact target and reserves the receipt in the same immediate
transaction as the intent. A successful recovery replaces the original's
`detail` with the JSON string `"retired"`; refusal or failure clears the
claim instead. An interrupted recovery stays claimed, never auto-retried.
The public outcome of a recovered pending original remains `pending`: the
original result was never confirmed.

Private lookup reads one primary key, bounds `actor_user`, `target` and
`detail` at 2, 32 and 4 KiB respectively, and checks canonical encoding,
target shape and outcome consistency. Only a completed suspension permits
resume. Pending quarantine or block intents require independent vault or
active nft proof, as do completed ones. Only a real IP block finalized with
failure reason `nft transaction unsuccessful or result unknown` qualifies
for the same proof check. A retired failed block implies that exact reason.

Age pruning preserves unresolved pending intents and unretired reversible
originals even after alert removal. Unclaimed IP blocks, including pending
and indeterminate commits, require both more than 1,200 seconds of wall
age since intent (600-second nft timeout plus margin) and at least 1,200
seconds of monotonic time since observation before losing this protection.
A recovery claim pins the original until resolved. Normal audit age and
stored-alert rules always apply.

Each connection tracks two audit sequences in memory: the largest observed
at a prune and the last observation that has aged a full monotonic window.
At most once per window, under the immediate write lock, pruning promotes
the previous observation and samples the newest sequence by primary key.
Later inserts cannot inherit the earlier age because sequences are never
reused. Reopening starts with no mature sequence. Infrequent pruning and
restarts may therefore extend retention.

## `fim_baseline`

Reserved for accepted file integrity baselines. The live scanner keeps
its last observed digests in memory, not in this table.

- `path` BLOB, primary key: the path (bytes); lookups are exact.
- `class` TEXT: `sensitive`, `system` or `custom`.
- `sha256` BLOB: content hash (32 bytes); NULL when not hashed (not a
  regular file, or absent).
- `size` INTEGER: size (u64).
- `mode` INTEGER: `st_mode`, type and permission bits.
- `owner_id` TEXT: owner (`UserId` wire form).
- `group_id` TEXT: group (`GroupId` wire form).
- `xattrs` TEXT: extended attributes, including security labels and
  capabilities (json, shape set by P3.4.1).
- `mtime_ns` INTEGER: content change time (u64).
- `ctime_ns` INTEGER: status change time (u64).
- `file_id` TEXT: file identity (`FileId` wire form).
- `package` BLOB: owning package name (bytes); NULL if none or unknown.
- `recorded_ns` INTEGER: when this baseline was recorded or accepted (u64).

The metadata columns are NULL when the file did not exist when recorded:
an absent sensitive file (for example `/etc/ld.so.preload`) is a baseline
too.

## `first_seen`

Tuples seen on this host (DETECTION.md, first-seen tracking). APIs in
`src/first_seen.rs` for `exe_path` (P3.6.1) and `src/baselines.rs` for
`process_dest` (opt-in network baselines).

- `kind` TEXT: `exe_path` (executable path; a hash will be a kind of its
  own), `process_dest` (caller image to observed peers); reserved:
  `parent_child`, `ssh_login` (user and source IP) and `sudo` (user).
- `subject` BLOB: first element of the tuple (bytes). For `exe_path` the
  absolute path, 1 to 4095 bytes, no NUL, never truncated.
- `object` BLOB: second element (bytes); empty for one-element kinds.
  Primary key with `kind` and `subject`.
- `first_seen_ns` INTEGER: first seen (u64).
- `last_seen_ns` INTEGER: last seen (u64).
- `count` INTEGER: times recorded, at least 1; a caller may skip known
  tuples.
- `learned` INTEGER: 1 if first recorded during the learning period, kept
  for review (THREAT-MODEL.md); never changed later.

Queries: a repeat, the count and bytes of a kind, and the load in `subject`
order all search the primary key (tested with `EXPLAIN QUERY PLAN`). At
most 16384 `exe_path` rows with 1 MiB of paths together.

`process_dest` uses separate, bounded canonical JSON byte tuples. The
subject (at most 192 bytes) is `[file_id, lane, UTC_minute]`, where the
lane is `[socket_netns, is_udp, direction, peer_source]`. One object
(at most 2048 bytes) per subject: `[peer_IPs, service_ports, sent_bytes,
received_bytes, partial, rotated, open]`. Five-field rows omit the last
two flags when both are false, including legacy rows. Partial minutes are
excluded from maturity and byte peaks. Rotation or truncated peer/service
sets suppress novelty. Open minutes left unsealed on restart become partial.
IP and port sets are independent, at most 32 each. Absent measurements
are `null`. First and last are observation wall
times in that minute; `count` counts operations, `learned` is 1. Updates
replace the aggregate, not the image path or any other `kind`. See
[retention and scope](README.md#network-baselines).

## `network_history`

Opt-in socket measurements only. Independent of alerts, the alert change
counter, stored events and sampled holders. An event key in a record does
not guarantee a stored event. No DNS names, display enrichment or payloads.

- `cursor` INTEGER, primary key, `AUTOINCREMENT`: positive admission order,
  never reused after pruning, opt-out or restart.
- `boot_id` BLOB: agent run (16 bytes).
- `record_seq` INTEGER: sequence within that run (u64), unique with
  `boot_id`. Not the database cursor.
- `wall_ns` INTEGER: wall time of observation (u64), for cross-run expiry.
- `features` INTEGER: required opt-ins in addition to history. Bit 0 is
  UDP; bit 1 is accounting. Used to exclude revoked rows before paging.
- `record` TEXT: canonical `NetworkRecord` JSON, 1 to 2048 bytes. The
  reader checks the boot, sequence, time and required features against it.

`list_network` reads the primary key descending. Its exclusive `before`
is one above the first unseen eligible cursor. If that exact row is no
longer eligible, the read reports a gap. Current opt-ins and wall age
apply even between [pruning calls](README.md#network-history).

## `scan_history`

Reserved for scan runs. An on-demand scan returns results to its caller;
it does not populate this table or `scan_findings`.

- `run_id` INTEGER, primary key, `AUTOINCREMENT`: the run.
- `profile` TEXT: `quick`, `full`, `custom` or another profile name.
- `started_ns` INTEGER: start (u64).
- `ended_ns` INTEGER: end (u64); NULL while running or if interrupted.
- `outcome` TEXT: how it ended (`completed`, `cancelled`, `failed`); NULL
  while running.
- `files_scanned` INTEGER: files scanned.
- `bytes_scanned` INTEGER: bytes scanned.
- `files_skipped` INTEGER: files skipped (size, type or time limits).
- `errors` INTEGER: files that could not be scanned.
- `findings` INTEGER: alerts raised.
- `detail` TEXT: targets, limits and per-reason counts (json); NULL if
  none.

## `scan_findings`

Reserved for links from scan runs to alerts. References alerts by key
without a foreign key.

- `run_id` INTEGER: the run; deleting the run deletes its findings.
- `alert_boot_id` BLOB: the alert's boot id.
- `alert_event_id` INTEGER: the alert's event id (u64). Primary key with
  `run_id` and `alert_boot_id`.

## `quarantine`

Reserved for a vault index. Manual quarantine uses private vault metadata
and the audit receipt, not this table.

- `entry_id` INTEGER, primary key, `AUTOINCREMENT`: the vault entry, never
  reused.
- `original_path` BLOB: where the file was (bytes).
- `file_id` TEXT: its identity then (`FileId` wire form).
- `size` INTEGER: size (u64).
- `mode` INTEGER: `st_mode`.
- `owner_id` TEXT: owner (`UserId` wire form).
- `group_id` TEXT: group (`GroupId` wire form).
- `xattrs` TEXT: extended attributes (json, shape set by P4.2.2).
- `mtime_ns` INTEGER: content change time (u64).
- `ctime_ns` INTEGER: status change time (u64).
- `sha256` BLOB: content hash (32 bytes).
- `link_count` INTEGER: hard links when quarantined.
- `alert_boot_id` BLOB: the detection: the alert's boot id; NULL for a
  manual quarantine.
- `alert_event_id` INTEGER: the alert's event id (u64); NULL with
  `alert_boot_id`.
- `quarantined_ns` INTEGER: when (u64).
- `state` TEXT: `quarantined`, `restored` or `deleted`.
- `state_changed_ns` INTEGER: when the state last changed (u64).
- `detail` TEXT: anything else P4.2.2 records (json); NULL if none.
- Index `quarantine_by_path` on `(original_path)`: entries for one path,
  for restore by path and "already quarantined" checks (P4.2.2).

The metadata columns are nullable so platforms without POSIX metadata fit.

## `allowlists`

Allowlist entries added through the agent
(docs/architecture/ALLOWLISTS.md). API in `src/allowlists.rs` (P3.2.3).
Additions, removals and expiries are audited in `action_audit` with the
whole entry as `target`: `{"id":"<id>","scope":..,"value":<Text>,
"rule":<Text>,"expires":"<ns>","reason":..,"added_by":<User>,"added":"<ns>"}`,
fields not set omitted.

- `id` INTEGER, primary key, `AUTOINCREMENT`: the entry.
- `scope` TEXT: `path`, `hash`, `lineage`, `user` or `rule`.
- `value` BLOB: what is allowed (bytes, encoded per scope as
  ALLOWLISTS.md section 3 says).
- `expires_ns` INTEGER: expiry (u64); NULL for none.
- `added_ns` INTEGER: when added (u64).
- `added_by` TEXT: who (json, `User`).
- `reason` TEXT: why, as the operator wrote it.
- `rule_id` BLOB: the one rule the entry applies to (bytes, 1 to 256);
  NULL for every rule. Added by migration 3; older rows are NULL.
- Index `allowlists_by_value` on `(scope, value)`: duplicate detection
  (same scope, value and rule) when an entry is added.
