-- Migration 4: incidents and the alert-to-incident link (P3.2.2,
-- docs/architecture/INCIDENTS.md). SCHEMA.md documents every table, column
-- and index; a test keeps the two in sync. Append-only once merged: change
-- the schema with a new migration, never by editing this file.
--
-- Incident writes take their change position from alert_change_counter,
-- like alert writes, so one cursor catches up on both.

CREATE TABLE incidents (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_id BLOB NOT NULL CHECK (length(boot_id) = 16),
    event_id INTEGER NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
    first_seen_ns INTEGER NOT NULL,
    last_seen_ns INTEGER NOT NULL,
    root_pid INTEGER,
    root_start_ns INTEGER,
    session_pid INTEGER,
    session_start_ns INTEGER,
    closed_ns INTEGER,
    close_reason TEXT,
    changed_seq INTEGER NOT NULL,
    UNIQUE (boot_id, event_id),
    CHECK ((root_pid IS NULL) = (root_start_ns IS NULL)),
    CHECK ((session_pid IS NULL) = (session_start_ns IS NULL)),
    CHECK ((closed_ns IS NULL) = (close_reason IS NULL))
) STRICT;

CREATE UNIQUE INDEX incidents_by_change ON incidents (changed_seq);

CREATE TABLE incident_alerts (
    alert_seq INTEGER PRIMARY KEY REFERENCES alerts (seq) ON DELETE CASCADE,
    incident_seq INTEGER NOT NULL REFERENCES incidents (seq) ON DELETE CASCADE
) STRICT;

CREATE INDEX incident_alerts_by_incident ON incident_alerts (incident_seq);
