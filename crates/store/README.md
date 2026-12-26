# crates/store

Local SQLite storage: alerts with the events they cite, the action audit,
and the schema for the FIM baseline, first-seen records, scan history,
quarantine index and allowlists. The rolling event window stays in memory
and is never stored.

Status: schema (migrations 1 to 5) and the alert API (P1.4.5), with
dedupe updates and catch-up by change (P3.2.1), filtered change pages
and alert history (P5.1.7); the allowlist API with
its audit trail (P3.2.3); incidents and their alert links (P3.2.2);
first-seen executable paths (P3.6.1), which the agent uses for
`process.first_seen.exe`. The typed APIs for the other tables come with
their tasks: FIM baseline P3.4.1, the other
first-seen kinds P3.6.1, scan history P3.3.2 and P5.1.4, quarantine index
P4.2.2. The action audit supports manual requests, recovery receipts and
pre-exec intents; retention and the size cap (P5.3.3, below).
Design: docs/architecture/OVERVIEW.md (local storage). Schema:
[SCHEMA.md](SCHEMA.md).

## Layout

- `src/lib.rs`: `Store`, `Store::open`, the crate rules.
- `src/open.rs`: state directory and file checks, connection settings.
- `src/migrate.rs`: the migration list and runner.
- `src/alerts.rs`: the alert API.
- `src/allowlists.rs`: the allowlist API.
- `src/audit.rs`: bounded read-only action history (P10.1.6).
- `src/manual.rs`: private operator intents, results and recovery receipts.
- `src/preexec.rs`: private audit of proposed known-bad exec denials.
- `src/incidents.rs`: the incident API.
- `src/first_seen.rs`: first-seen executable paths (P3.6.1).
- `src/retention.rs`: retention and the size cap (P5.3.3).
- `src/sql.rs`: column forms of common-crate values.
- `src/error.rs`: `Error`.
- `migrations/`: the SQL of each migration, embedded at build time.
- `tests/`: integration tests on temporary directories (no root, no real
  state paths).

## Opening

`Store::open(dir)` uses `<dir>/store.db`; the agent passes its state
directory (`/var/lib/<name>/`). It creates `dir` (mode `0700`, only the
last path component) and `store.db` (mode `0600`) if missing. The file is
created with `O_EXCL` and its mode is set through the open descriptor, so
no umask can widen it. SQLite gives the `-wal` and `-shm` files the mode of
the database file, so they are `0600` too (tested).

The open is refused, with nothing repaired, when the directory, the
database file or an existing `-wal`, `-shm` or `-journal` file is not owned
by the effective uid or has any permission bit for group or others, or when
a database file is not a regular file (a symlink). A wider mode or a
foreign owner on root-only state means misconfiguration or tampering; an
administrator has to look at it. The parent directories are not checked.

The file must be a store database (`application_id`) at a schema version
this build knows, and pass `PRAGMA quick_check`. A newer version is refused
without writing to the file; damage is `Error::Corrupt`, never a panic.

## Connection settings

- WAL journal, `synchronous=FULL`: every commit syncs the WAL, so a stored
  alert survives a power loss or kernel crash right after the call. With
  `NORMAL` an agent crash loses nothing but a power loss can lose the last
  commits. Alerts are rare, so one `fsync` per commit is cheap.
- `foreign_keys=ON`; busy timeout 5 s for locks other connections hold.
- `secure_delete=ON`: deleted rows are zeroed, because alert data holds
  command lines that may carry secrets. Content can remain in the WAL until
  a checkpoint and in blocks the file system or flash keeps: this reduces
  leftovers, it does not guarantee erasure.
- Defensive configuration: `SQLITE_DBCONFIG_DEFENSIVE` (SQL cannot corrupt
  the file on purpose), trusted schema off (functions with side effects
  cannot run from the schema of a swapped or crafted file), triggers and
  views off (the schema uses neither), double-quoted string literals off,
  `cell_size_check=ON`. These guard against a damaged or swapped file and
  against mistakes, not against root, who can change the file at will.

## Blocking

The API is synchronous and owns one connection; it is `Send`, not `Sync`.
Every call blocks its thread until SQLite returns; the agent decides which
thread that is. A writer holds the database lock for one transaction: the
largest today is `store_alert`, one alert plus at most 32 cited events and
their links, then one `fsync`, a few milliseconds on local storage; a full
`record_exe_paths` batch (256 paths) is of the same order.
`Store::open` runs `quick_check`, which reads the whole file: its time
grows with the database size, which the size cap bounds (P5.3.3; about
half a second for 128 MiB in a debug build).

## Rules

- All SQL is string literals; values are always bound parameters, never
  formatted into SQL. Errors therefore carry no stored or monitored data.
- Every operation of more than one statement runs in one transaction.
- No `unsafe`; no ORM, query builder, async wrapper, pool or threads.
- Column forms: a common-crate `u64` is an `INTEGER` with its top bit
  flipped (order kept, `0..=u64::MAX` fits); text from the monitored
  system is a `BLOB` of its exact bytes; whole values are JSON `TEXT`
  (SCHEMA.md).
- Migrations are append-only once merged: never edit, reorder or remove
  one; change the schema with a new migration, update SCHEMA.md in the
  same commit (a test compares them). The version is
  `PRAGMA user_version`, written in the migration's transaction.

## Alerts

- An alert is identified by its `alert.raise` event key. `store_alert`
  takes that event and the cited events the caller still holds; each must
  be in the alert's `evidence.events`. Events are stored once each and
  linked; the first stored copy of an event is kept.
- Storing a key twice is `Error::DuplicateAlert` and changes nothing.
  First and last seen are the evidence's `first_seen` and `last_seen`,
  else the event's `ts_wall`.
- `update_alert(key, count, last_seen)` records dedupe repeats: count and
  last seen in the stored event JSON and in the columns, in one
  transaction. Applied only if `count` is above the stored count (a
  retried or late update is a no-op, `Ok(None)`); `Error::NotFound` for
  an unknown key. An acknowledged alert becomes unacknowledged again and
  an `alert.reopen` record (actor `agent`) goes to `action_audit`.
- Every alert write (store, update, acknowledge) takes the next
  `ChangeSeq` from `alert_change_counter`: strictly increasing, never
  reused, also after deletes and reopening. `list_alert_changes(after,
  limit)` lists alerts whose latest change is after `after`, oldest
  first: an updated alert appears once, at its new position, with its
  current state. `last_change()` reads the counter itself (one row, no
  scan): the last position handed out, 0 before any; `alerts.tail`
  (P1.6.3) takes it as the live boundary on the store's only writer.
- Catch-up contract for P1.6.1: the `alerts.list` cursor is the
  `ChangeSeq` of the last item sent; `alerts.list` after a cursor is
  `list_alert_changes(after)`; `alerts.tail` sends every alert write as an
  `alert` item with its new cursor, so a client replaces its copy by alert
  key and never misses a count update. A client that got `lost` lists
  again from its last cursor.
- "Process tree" today is the alert's `evidence.processes`, the bounded
  chain from the session leader down, kept inside the alert's JSON.
- `list_alerts` returns newest first by `AlertSeq`, the store order (never
  reused), with `after` and `before` cursors, an acknowledged filter, a
  minimum severity and a page of at most `ALERT_PAGE_MAX` (500). It finds
  new alerts, not updates of older ones.
- `acknowledge_alert` is idempotent: the first call sets who and when and
  writes one `alert.acknowledge` record to `action_audit`; later calls
  change nothing.
- `acknowledge_alert_if(key, expected, by, at)` checks the exact alert key,
  its own `ChangeSeq` (not the global counter) and its unacknowledged state
  in the same immediate transaction as the write. Only
  `ConditionalAck::Acknowledged` takes a position, writes the audit record
  and warrants publication.
  A changed or already acknowledged alert returns `ConditionalAck::Stale`;
  a missing key returns `Error::NotFound`. Neither writes anything. The
  caller must check the running agent's boot separately, not against the
  alert's boot.
- `list_alert_change_page(&AlertChangeQuery)` (P5.1.7) is
  `list_alert_changes` with an acknowledgement filter, applied in SQL
  before the page limit (`Some(false)` includes reopened alerts). Each
  `ListedAlert` carries `reopened`. `next` is the cursor to continue
  from: the last listed position when the page is full, else the last
  position handed out, never below `after`, so filtered paging skips
  the alerts left out and misses none that match. `list_alert_changes`
  is this call without a filter. A filtered page reads index
  `alerts_by_ack_change` (migration 5) in change order, so it stops after
  `limit` matches and never passes the alerts of the other state.
- An alert is reopened when it is unacknowledged and has an
  `alert.reopen` record: a reopen happens only to an acknowledged alert,
  and only an acknowledgement ends it. It is read from the whole audit by
  key, never from a truncated history.
- `alert_history(key, limit)`: `None` for an unknown alert; else the
  reopened state and the latest `alert.acknowledge` and `alert.reopen`
  records of exactly that key, at most `ALERT_AUDIT_MAX` (64), oldest
  first in audit order (`action_audit.seq`, not wall time), with
  `truncated` when older ones exist. Other actions on the alert are
  left out until their tasks add them.

## Action history

`list_action_audit(before, limit)` returns up to `ACTION_AUDIT_PAGE_MAX`
(64) `ActionAuditRecord`s, newest first by audit `seq`, not time. Start
with `None`, then use the last record's `seq` as the exclusive `before`.
Stop on an empty page. New writes do not shift older pages. Zero limit
returns no rows. This cursor is independent of `ChangeSeq`.

Each record has a time, actor kind, outcome, dry-run flag and `AuditedAction`:
an alert key for an acknowledgement or reopen, or an entry id and scope for
an allowlist addition, removal or expiry. Manual actions report their
`ManualAction` and alert key. The reader also recognizes common `ActionKind`
names and an optional triggering alert. No actor names, rule ids, paths,
reasons, raw targets or extra details are returned. Malformed projected
metadata fails the page.
The agent owns the store; desktop and CLI clients do not open the database.

## Pre-execution audit

`begin_preexec(&ExecIntent)` commits one real `pending` intent and returns
its audit sequence. History shows a `block_exec` response by a `rule`
without an alert: the permission request precedes any exec event. The
store checks complete identities, path and local IOC id syntax, not live
file identity, list membership or policy. The caller must check those.
These synchronous calls belong on the store owner, never the permission
responder. Recording an intent neither enables nor performs a denial.

`finish_preexec(seq, true)` records `done` only for a confirmed denial;
`false` records `failed` for confirmed non-denial. Identical retries are
safe. Conflicting results and unrelated sequences are rejected. Leave an
unknown result pending for investigation, never replay it. Neither method
changes alerts or grants recovery authority.

## Manual response

`record_manual` commits an operator's preview, early refusal or failure, or
real pending intent. The worker must wait for that commit before execution.
`finish_manual` finalizes that sequence once; repeating the same result is
safe. These writes do not acknowledge, reopen or otherwise change alerts.

Only UID 0 can be the operator, checked on write and read. An unclaimed,
unretired receipt is evidence, not approval. Resume requires a completed
suspension; a pending suspension stays available for investigation only.
Restore and unblock require independent proof of the original sequence
in vault metadata or the active nft entry. Those receipts may come from
pending or completed intents, or a real block with the exact indeterminate
nft result documented in [SCHEMA.md](SCHEMA.md).
A pending resume, restore or unblock reserves the matching receipt across
restarts. Success retires it, refusal or failure releases it, and an
interrupted recovery requires reconciliation rather than automatic replay.

## Allowlists

Design: docs/architecture/ALLOWLISTS.md (section 8).

- `add_allowlist_entry(&NewAllowlistEntry, by, at)`: refuses, writing
  nothing, an unknown scope, a value of 0 or over 16387 bytes, a rule of
  0 or over 256 bytes or on scope `rule`, a reason of 0 or over 512
  bytes or with a control character, an `expires` not after `at`
  (`Error::InvalidAllowlistEntry` naming the field), the same scope,
  value and rule as a stored entry (`DuplicateAllowlistEntry` with its
  id) and a 4097th entry (`AllowlistFull`). The full value validation
  is the engine's `allowlist::Entry::parse`, which the agent runs first.
- `list_allowlist_entries()`: every entry by id, expired ones too, at
  most 4096.
- `list_allowlist_page(before, limit)`: newest id first, strictly below
  `before` (`None` to start). At most `ALLOWLIST_PAGE_MAX` (64) rows,
  including entries pending expiry. Bounds variable-width fields in SQL
  and checks stored fields before returning the page.
- `remove_allowlist_entry(id, by, at)`: the removed entry (P5.1.9:
  `ctl allowlist remove` shows it); `None` and nothing written for an
  unknown id.
- `expire_allowlist_entries(now)`: removes entries with `expires <=
  now`.
- Each change writes `allowlist.add`, `allowlist.remove` (operator) or
  `allowlist.expire` (agent) to `action_audit` in its transaction, with
  the whole entry as `target`.

## Incidents

Design: docs/architecture/INCIDENTS.md (section 6).

- `record_incident(&IncidentRecord, alert)`: inserts the incident or
  merges the engine's state into it (severity and last seen only rise,
  first seen only falls, root and session stay, a close is final) and
  links `alert` (an alert keeps its first incident), in one transaction.
  A change takes the next `ChangeSeq` from `alert_change_counter`; a
  call that changes nothing returns `None` and takes none.
  `Error::NotFound` for an alert that is not stored.
- `recover_unlinked_alerts(at, max)`: gives up to `max` stored
  non-health alerts without an incident one, oldest first, in one
  transaction: a link to the incident the alert opened (same id) if it
  is stored, else an incident of its own closed at `at` with reason
  `recovered`. Returns how many were linked, split and left; the agent
  calls it on start.
- `close_open_incidents(at)`: closes every open incident with reason
  `restart`; the agent calls it on start, after the recovery.
- `get_incident(id)`, `list_incident_changes(after, limit)` (oldest
  change first, at most `INCIDENT_PAGE_MAX`, 100): the incident with its
  alert keys in store order. The cursor is the alert cursor: a client
  lists alert changes and incident changes after the same `ChangeSeq`.
- Deleting an alert deletes its link; the incident stays, unless
  retention removes it with its last alert (below).

## First-seen executables

Which executable paths have run on this host (P3.6.1), kind `exe_path`.
Content hashes will be another kind with bounds of their own.

- `ExePath::new(&PathText)` accepts a complete, absolute path without a
  NUL, at most `EXE_PATH_MAX_BYTES` (4095). That the path names the file
  that ran (not a `memfd` or a deleted file) is the caller's to check.
- `record_exe_paths(&[ExeObservation])`: at most `EXE_BATCH_MAX` (256)
  observations (path, time, learned), one transaction, one `fsync`. The
  outcomes are in input order: `New`, `Existing` (also for a repeat in
  the same batch) or `Full`. A repeat adds one to the count; first seen
  only falls, last seen only rises, `learned` stays as first written. A
  larger batch is `Error::ExeBatchTooLarge`; an error stores nothing.
- Bounds for the host: `EXE_PATHS_MAX` (16384) paths and
  `EXE_PATHS_MAX_BYTES` (1 MiB) of path bytes. Beyond either a new path is
  `Full`, with nothing written for it, and stays `Full` on every later
  run: a caller must not take it for a first run. Stored paths still count.
- `load_exe_paths()`: every path in byte order, within the same bounds,
  and `started`, the earliest first seen, for a cache at startup. A caller
  that skips known paths leaves their count and last seen behind.
- Rows are never evicted or pruned, and their pages count towards the size
  cap. Each path is stored twice (row and primary key index): about 3 MiB
  for 16384 paths of 64 bytes, 6.3 MB for the costliest length tested
  (1010 bytes, which uses overflow pages worst; `tests/first_seen.rs`
  asserts 8 MiB), under the smallest cap of 16 MiB.
- A batch with an unknown path reads the path index once to check the
  bounds: a few milliseconds when full, in a debug build.

## Retention

`prune(&Retention, now, batch)` (P5.3.3) removes, in one immediate
transaction, at most `batch` (1 to `PRUNE_BATCH_MAX`, 1024) alerts by age
and as many again by the size cap, then gives back at most 4 MiB of free
pages. `Pruned` counts what went, the bytes of pages in use and `more`:
call again while set. The agent calls it from its `alerts` thread.

- By age: acknowledged alerts whose acknowledgement is older than
  `max_age`, read in acknowledgement order from `alerts_by_ack_change`
  (an acknowledgement takes a change position, only a reopen another).
  An alert an open incident holds stays; the walk stops at the first one
  too young. Unacknowledged alerts never age out.
- Audit records older than `audit_max_age` whose alert is not stored,
  or that name none. The records of a stored alert stay, so its reopened
  state and history do not change. Pending pre-exec intents stay until
  finalized. Pending manual intents and outstanding reversible effects
  stay even after their alerts are gone; their private
  receipts are needed for recovery. Unclaimed IP block receipts lose this
  extra protection only after both 1,200 seconds of wall age (600-second
  timeout plus margin) and 1,200 seconds of monotonic observation on this
  connection. A restart resets that observation; a clock jump alone cannot
  expire a receipt. The normal audit age and stored-alert protections still
  apply, and a pending recovery keeps its claim.
- By the cap: while the pages in use (`page_count - freelist_count`)
  exceed `max_bytes`, the least recently changed alerts, acknowledged
  first, whatever their age or incident. Checked after each removal, so
  it stops once under the cap.
- An alert goes with its event and incident links, the cited events no
  other alert cites, and its incident when that is closed and has no
  alert left. An open incident stays, also without alerts. Removals take
  no change position: clients catching up do not see them.
- A database made by this store uses `auto_vacuum=INCREMENTAL` (set
  before its first table); each call runs `incremental_vacuum` for at
  most 1024 pages. A database made before keeps `NONE`: free pages are
  reused, the file does not shrink (converting needs a whole-file
  `VACUUM`, not run). No schema migration is involved.
- Bounds: `tests/retention.rs` builds stores of 100k alerts (and 1M,
  `#[ignore]`) at runtime and times open, the agent's start-up calls,
  every page and one prune batch; pages and batches take milliseconds at
  both sizes. `src/retention.rs` checks the plans of the prune
  statements. The start-up recovery (`recover_unlinked_alerts`) reads
  every alert, like `quick_check`.

## Dependencies

- `rusqlite` 0.44 (MIT) with only the `bundled` and `cache` features: SQLite
  3.55.0, which is public domain, compiled into the binary, so hosts need
  no system libsqlite3. It adds about 2.2 MB to a stripped release binary
  and about 30 s to a clean release build (`sqlite3.c`).
- `rustix` (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT), feature
  `process`: `geteuid()` for the owner check without `unsafe`.
- `serde_json`, `syte-common`.

Not here, by design: encryption, export, background work (the agent
decides when to prune).
