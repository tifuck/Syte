# crates/store

Local SQLite storage: alerts with the events they cite, the action audit,
and the schema for the FIM baseline, first-seen records, scan history,
quarantine index and allowlists. The rolling event window stays in memory
and is never stored.

Status: schema (migration 1) and the alert API (P1.4.5). The typed APIs
for the other tables come with their tasks: FIM baseline P3.4.1,
first-seen P3.6.1, scan history P3.3.2 and P5.1.4, quarantine P4.2.2,
allowlists P3.2.3, response actions in the audit P4.1.3. Retention and
size caps: P5.3.3.
Design: docs/architecture/OVERVIEW.md (local storage). Schema:
[SCHEMA.md](SCHEMA.md).

## Layout

- `src/lib.rs`: `Store`, `Store::open`, the crate rules.
- `src/open.rs`: state directory and file checks, connection settings.
- `src/migrate.rs`: the migration list and runner.
- `src/alerts.rs`: the alert API.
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
their links, then one `fsync`, a few milliseconds on local storage.
`Store::open` runs `quick_check`, which reads the whole file: its time
grows with the database size (retention keeps that bounded, P5.3.3).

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
  Dedupe (P3.2.1) updates the existing alert through an API it adds.
- "Process tree" today is the alert's `evidence.processes`, the bounded
  chain from the session leader down, kept inside the alert's JSON.
- `list_alerts` returns newest first by `AlertSeq`, the store order (never
  reused), with `after` and `before` cursors, an acknowledged filter, a
  minimum severity and a page of at most `ALERT_PAGE_MAX` (500).
- `acknowledge_alert` is idempotent: the first call sets who and when and
  writes one `alert.acknowledge` record to `action_audit`; later calls
  change nothing.

## Dependencies

- `rusqlite` 0.44 (MIT) with only the `bundled` and `cache` features: SQLite
  3.55.0, which is public domain, compiled into the binary, so hosts need
  no system libsqlite3. It adds about 2.2 MB to a stripped release binary
  and about 30 s to a clean release build (`sqlite3.c`).
- `rustix` (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT), feature
  `process`: `geteuid()` for the owner check without `unsafe`.
- `serde_json`, `antimalware-common`.

Not here, by design: retention and size caps (P5.3.3), encryption, export,
background work.
