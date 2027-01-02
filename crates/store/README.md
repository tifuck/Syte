# crates/store

Local SQLite storage for alerts and their supplied evidence, incidents,
first-seen executable paths, allowlists, action audit records and opt-in
socket history. This is not an event archive. The FIM baseline, scan history
and quarantine index tables are reserved schema, not records of live activity.

Design: [local storage](../../docs/architecture/OVERVIEW.md#local-storage).
Schema: [SCHEMA.md](SCHEMA.md). Coverage: [status](../../docs/status/README.md).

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
- `src/network.rs`: bounded opt-in socket history, separate from alerts.
- `src/baselines.rs`: opt-in caller-image network aggregates.
- `src/retention.rs`: alert admission and pruning by age and size.
- `src/sql.rs`: column forms of common-crate values.
- `src/error.rs`: `Error`.
- `migrations/`: the SQL of each migration, embedded at build time.
- `tests/`: integration tests on temporary directories (no root, no real
  state paths).

## Opening

`Store::open(dir)` uses `<dir>/store.db`; the agent passes its state directory.
The store creates `dir` if missing (mode `0700`, only the last component).
The store checks that `<dir>/.portable-transition` is absent before creating
`store.db` and again before opening the SQLite connection. Any entry, even
a dangling symlink, gives `store unavailable: portable transition`. Lookup errors
other than absence give `portable transition marker check failed`. Both block
opening the store even after restart. The store never clears the marker.
The separate [portable backup](../../docs/architecture/UPDATES.md#transactional-upgrade)
blocks manual response, not opening the completed copies.

A missing `store.db` is created with `O_EXCL` and its mode set to `0600`
through the open descriptor, so no umask can widen it. SQLite gives the
`-wal` and `-shm` files the database file's mode, `0600` (tested).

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

- WAL journal, `synchronous=FULL`: SQLite syncs the WAL on commit.
  Durability depends on the storage honoring syncs. It does not extend
  to alerts still queued in the agent.
- `foreign_keys=ON`; the normal busy timeout is 5 s. Acquiring the write
  lock for an alert insert or update waits at most 200 ms, leaving time
  for the agent's bounded retries. A network history write does not wait
  for another writer. Both restore the normal timeout immediately after
  the lock attempt, including on failure. These are not I/O deadlines.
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
The agent opens the store and runs startup recovery before handing the
connection to the `alerts` thread. `quick_check` and the search for
unlinked alerts can scan the database. Retention bounds neither startup
time nor the duration of a transaction.

`alerts.store_available` records whether the alert service started, not
whether writes are succeeding. Queue refusals (`alerts.store_refused`,
`alerts.update_refused`) are final. The agent counts failed attempts
(`alerts.store_failed`, `alerts.update_failed`) even if a bounded retry
succeeds. Check `alerts.failed` for worker failure and
[delivery status](../agent/README.md#check-audit-coverage) for known losses
and the last successful alert write.

## Rules

- All SQL is string literals; values are always bound parameters, never
  formatted into SQL. Errors therefore carry no stored or monitored data.
- Keep related writes in one transaction. Incremental vacuum runs after
  the pruning transaction commits.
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

- The agent uses `store_alert_bounded` and `update_alert_bounded` with
  `store.max_bytes` (see [retention](#retention)). The original `store_alert`
  and `update_alert` APIs below apply no size limit.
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
- `alerts.tail` follows committed changes. After `lost`, list again from
  the last cursor before the gap and replace rows by alert key. Catch-up
  returns the latest state of retained rows, not intermediate changes,
  deletions or writes that never committed.
- `evidence.processes` is a bounded chain of known processes inside the
  alert's JSON, not a saved process tree.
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
  the alerts left out. `list_alert_changes`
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
  `truncated` when older ones exist. Manual actions appear in action
  history instead.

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
metadata fails the page. This projection does not establish current host
state or receipt eligibility. Finalization updates a row in place; read
it again to check a `pending` outcome. A pending intent is not proof of
execution or permission to retry.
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
  `recovered`. Returns how many were linked, split and left. The agent
  tries up to 4096 per start; excess rows wait for another start.
- `close_open_incidents(at)`: closes every open incident with reason
  `restart`; the agent calls it after the recovery attempt. Failure of
  either step is logged and counted, not fatal to alert storage.
- `get_incident(id)`, `list_incident_changes(after, limit)` (oldest
  change first, at most `INCIDENT_PAGE_MAX`, 100): the incident with its
  alert keys in store order. The cursor is the alert cursor: a client
  lists alert changes and incident changes after the same `ChangeSeq`.
- The agent commits the alert before recording its incident. Links can
  lag or be lost. The alert count reflects remaining links, not the
  number of alerts ever grouped. An incident can have zero links.

## First-seen executables

Verified executable paths recorded on this host (P3.6.1), kind `exe_path`.
This is not a complete execution history.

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
- Rows are never evicted or pruned, and their pages count toward the
  size-based pruning target. Each path is stored twice (row and primary
  key index). `tests/first_seen.rs` measures that cost on generated paths.
- A batch with an unknown path reads the path index once to check the
  bounds: a few milliseconds when full, in a debug build.

## Network history

The history API accepts only [common `NetworkRecord`s](../common/README.md), not
packets, DNS evidence, display enrichment, inferred holders or detections.
The records are for display, never detector input or authority for a
response. Persistence requires effective `agent.network_monitor` and a
positive `store.network_history_ms` (default 0, at most seven days).

Use the existing single store worker, at lower priority than alert work.
Pass effective `NetworkCoverage` (including restrictions and pause), current
`WallTime` and, for writes, the store's whole `max_bytes`. The worker must
invalidate queued work and cached replies on access, generation or boot
changes. Reject stale work before calling the store and recheck access
before publishing a page.

- `append_network(records, scope, now, max_bytes)` accepts 1–64 records in
  one immediate transaction. Each `seq` must advance past all retained
  records for that agent boot. Invalid, expired, future or out-of-scope
  records fail the entire batch. `NetworkAppend::Stored { removed }`
  reports retention removals. `NetworkAppend::Full` rolls back the whole
  batch, including any removals and cursors. Count refused records as
  store gaps, not as successful writes or alert failures.
- `list_network(params, scope, now)` returns `NetworkHistory` with `records`,
  `next_before` and `cursor_lost` for the common page. Start with `None`;
  pass the returned exclusive cursor unchanged, not `NetworkRecord.seq`.
  New admissions cannot shift older pages. A missing promised row gives
  `cursor_lost`, no rows and no continuation; restart at the newest. A
  malformed row fails the page. Validate the assembled page with
  `NetworkPage::valid_for`, including current-boot monotonic times.
- `prune_network(scope, now, max_bytes)` returns the number removed.
  `maintain_network` takes the same arguments and returns `(removed,
  sacrificed)`, distinguishing rows lost to alert pressure from ordinary
  expiry and revocation. Call at startup, periodically and on scope changes,
  **including opt-out**. An empty opt-out needs no write lock. Both
  maintenance and successful appends remove rows whose age reaches the
  limit, future rows and rows requiring revoked UDP or accounting access.
  Reads exclude them before applying the page limit even before maintenance.
  Pause hides retained evidence and refuses appends; disabling monitoring
  or persistence clears the table on prune. If a purge fails, keep access
  restricted and retry; do not assume erasure. SQLite's [secure delete
  limits](#connection-settings) apply.

The agent polls for an append at most once per 200 ms, even with a backlog.
Each turn takes at most 256 tickets and writes at most 64 rows. Alert work
has priority between batches and reads. Shutdown drains at most four final
batches without pacing, only after alerts and within the remaining time.

**Persistent history is a sample, not a packet log.** Before queueing, the
journal samples up to four uncited UDP sends or receives per stream in a
one-second window starting at the first admission. It tracks at most 256
streams. The key includes the boot, socket lifetime and namespace, endpoints,
direction, peer source, process lifetime, image and measurement fields.
Operations without socket identity or explicit peer provenance, cited rows
and observations delayed a second or more are not grouped. An absent peer
stays absent. Scope changes reset sampling. Kept rows contain only original
measurements, never sums. The agent logs repeat omission counts locally,
at most once per minute plus a final count per scope, without endpoints.

Only after sampling does the journal apply a global budget of 64 UDP
operations per boot-clock second. UDP operations can occupy only 192 of
256 queued tickets, leaving a page for transitions even if the writer stalls.
Lifecycle records bypass both sampling and the operations budget.
Budget and queue refusals, queued expiry, failed writes and rows sacrificed
for alerts count in `gaps.store`; coalesced repeats do not. Maintenance
failure alone degrades `network_history` until a successful retry without
inventing a record loss. Use live totals and gap counters rather than
summing history: accounting and detection have independent inputs.

History keeps at most 1024 rows and 512 KiB of JSON, newest admissions
first. Each JSON value is capped at 2048 bytes. On overflow, the oldest
rows go first, protecting up to one page of transitions against rotation
by UDP operations and transfer samples. Expiry, revocation and alert priority
still apply to every row. Even a complete purge is one bounded batch. Admission checks
all live pages after the batch and leaves 2 MiB for alerts plus
`ACK_HEADROOM_BYTES` for acknowledgements. If other writes consume this
headroom, pruning clears socket history. On an alert capacity refusal,
reclaiming history permits one immediate retry in the same queue position.
Network operations never remove alerts or advance their change counter.

## Network baselines

`agent.network_baselines` also requires detection and a positive history
period. It does not turn on UDP, DNS, accounting or packet collection.
`NetworkObservation::from_live` projects a verified caller image (`FileId`,
not a path or a content hash), socket namespace, known peer and service
from an eligible live operation. A file replacement may have another ID;
reusing a file ID can reuse its profile. The history journal is never
replayed. The profile holds no process IDs, names or payloads.

The consumer compares against a committed snapshot **before** submitting
the observation to a separate bounded batch. Repeated observations of
the same image, lane and UTC minute coalesce in memory. The existing store
worker swaps out up to 256 such aggregates every 200 ms when idle, with
one final batch if time allows.
It uses the reserved `process_dest` kind of [`first_seen`](SCHEMA.md#first_seen),
not a new schema or an executable-path learning signal. With `None` instead
of the effective scope it clears those rows, also on disabled startup.
A pause, scope reduction or lost verification invalidates the snapshot;
failed erasure stays visible and is retried. SQLite secure-delete limits
apply. Older builds do not manage these rows: opt out and check erasure
on a supporting build before downgrading.

Each UTC minute tracks observed frequency, first and last time, canonical
peer IPs, service ports (outbound remote, inbound local) and optional sums
of successful operation bytes. Compare like protocol, direction, namespace
and UDP provenance. UDP requires a message-named peer in either direction.
Loopback peers are excluded. Only complete previous minutes count toward
maturity and measured peaks; missing is not zero. Loss marks affected
minutes partial, including previously flushed chunks. If shutdown cannot
seal the last live minutes, recovery treats them as partial. A row expires at
`store.network_history_ms` from its **first** observation, even in a cached
snapshot. Future rows are rejected. Keep at most 64 active lane-minute rows
per image (not 64 elapsed minutes), 512 per host. Rotate oldest rows of the
largest contributor first. Normal image rotation is not a collection loss;
rotation or truncation prevents inferring novelty from missing peers or ports.
Alert headroom and priority apply as for history. Profile losses and store
failures are reported under `network_baselines`, not as missing history
records. These comparisons are local context, not independent live evidence.

## Retention

**Agent policy in 0.1.6:** only acknowledged alerts can
be removed, even under size pressure. `max_bytes` measures live SQLite pages
across all tables and indices: `(page_count - freelist_count) * page_size`.
It excludes free pages and the WAL. It is not a disk quota.

**Admission.** The bounded calls check the complete insert or applied repeat
under the write lock, including evidence links, indices and any reopen audit
record. They leave 64 KiB (`ACK_HEADROOM_BYTES`) inside `max_bytes` for
acknowledgements and their audit records. This is not a reservation on disk.
Other writes, including acknowledgements, incident links and recovery, are
not subject to this check and can take the store over budget.

If needed, the same transaction tries to remove the least recently changed
acknowledged alerts, regardless of age or incident. One pass allows up to
8 alerts, 32 cited-event links and 1 MiB of alert and cited-event JSON,
with a cooperative 25 ms budget that cannot interrupt SQLite I/O. A repeat
cannot evict its own target. If the write still cannot fit within these
limits, `Error::Capacity` rolls back the write, any removals, sequence
advances and any reopen, leaving the prior acknowledgement intact. The
store keeps no pending write or request to reclaim space for it.

**Maintenance.** `prune_acknowledged(&Retention, now, batch)` runs one
immediate transaction. Each call removes at most `batch` alerts by age,
`batch` audit records and `batch` alerts by size (1 to `PRUNE_BATCH_MAX`,
1024; the agent uses 256). Both age walks resume past young or protected
rows on this connection.

- By age: alerts acknowledged more than `max_age` ago, in change order
  from `alerts_by_ack_change`, unless an open incident holds the alert.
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
- By size: only while live pages exceed `max_bytes`, remove the least
  recently changed acknowledged alerts, even in open incidents. A failed
  admission below the cap does not lower this threshold. Unacknowledged
  alerts or other data alone can leave the store over budget.
- An alert goes with its event and incident links, the cited events no
  other alert cites, and its incident when that is closed and has no
  alert left. If the last alert goes while the incident is open, the
  empty incident stays. Closing it later does not remove it. Removals
  take no change position: clients catching up do not see them.
- A database made by this store uses `auto_vacuum=INCREMENTAL` (set
  before its first table); each call runs `incremental_vacuum` for at
  most 1024 pages. A database made before keeps `NONE`: free pages are
  reused, the file does not shrink (converting needs a whole-file
  `VACUUM`, not run). No schema migration is involved.

`Pruned` reports removals, live bytes before vacuum and whether to schedule
another batch (`more`). Being over budget alone does not set `more`. The
next successful `prune_acknowledged` also reports this connection's committed
admission removals once in `capped`, `events` and `incidents`, outside the
batch limits. These counts are not persisted across restarts.

The legacy `prune` API is **not used by the agent**. Its size pass removes
acknowledged alerts first, then unacknowledged alerts if still over budget.
Its alert age walk stops at the first young acknowledgement.

`tests/retention.rs` checks admission, rollback and catch-up and times open,
startup recovery, paging and pruning on generated stores. `src/retention.rs`
checks the query plans. These fixture timings are not service deadlines.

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
