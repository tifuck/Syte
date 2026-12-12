-- Migration 1: the initial schema. SCHEMA.md documents every table, column
-- and index; a test keeps the two in sync. Append-only once merged: change
-- the schema with a new migration, never by editing this file.
--
-- Column forms (src/sql.rs): u64 values from the common crate are INTEGER
-- with the top bit flipped; text from the monitored system is a BLOB of its
-- exact bytes; whole values are TEXT holding their JSON wire form.

CREATE TABLE alerts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_id BLOB NOT NULL CHECK (length(boot_id) = 16),
    event_id INTEGER NOT NULL,
    rule_id BLOB NOT NULL,
    title BLOB NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL,
    confidence INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count >= 1),
    pid INTEGER,
    proc_start_ns INTEGER,
    first_seen_ns INTEGER NOT NULL,
    last_seen_ns INTEGER NOT NULL,
    acked_at_ns INTEGER,
    acked_by TEXT,
    event TEXT NOT NULL,
    UNIQUE (boot_id, event_id),
    CHECK ((pid IS NULL) = (proc_start_ns IS NULL)),
    CHECK ((acked_at_ns IS NULL) = (acked_by IS NULL))
) STRICT;

CREATE TABLE events (
    boot_id BLOB NOT NULL CHECK (length(boot_id) = 16),
    event_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    ts_mono_ns INTEGER NOT NULL,
    ts_wall_ns INTEGER NOT NULL,
    pid INTEGER,
    proc_start_ns INTEGER,
    event TEXT NOT NULL,
    PRIMARY KEY (boot_id, event_id),
    CHECK ((pid IS NULL) = (proc_start_ns IS NULL))
) STRICT;

CREATE TABLE alert_events (
    alert_seq INTEGER NOT NULL REFERENCES alerts (seq) ON DELETE CASCADE,
    boot_id BLOB NOT NULL,
    event_id INTEGER NOT NULL,
    position INTEGER NOT NULL CHECK (position >= 0),
    PRIMARY KEY (alert_seq, boot_id, event_id),
    FOREIGN KEY (boot_id, event_id) REFERENCES events (boot_id, event_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX alert_events_by_event ON alert_events (boot_id, event_id);

CREATE TABLE action_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ns INTEGER NOT NULL,
    action TEXT NOT NULL,
    alert_boot_id BLOB CHECK (alert_boot_id IS NULL OR length(alert_boot_id) = 16),
    alert_event_id INTEGER,
    actor_kind TEXT NOT NULL,
    actor_rule BLOB,
    actor_user TEXT,
    target TEXT,
    outcome TEXT NOT NULL,
    dry_run INTEGER NOT NULL CHECK (dry_run IN (0, 1)),
    detail TEXT,
    CHECK ((alert_boot_id IS NULL) = (alert_event_id IS NULL))
) STRICT;

CREATE INDEX action_audit_by_alert ON action_audit (alert_boot_id, alert_event_id);
