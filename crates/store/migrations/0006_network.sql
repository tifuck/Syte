-- Migration 6: opt-in socket history, independent of alert change positions.
-- SCHEMA.md documents every table, column and index; a test keeps the two
-- in sync. Append-only once merged: change the schema with a new migration,
-- never by editing this file.

CREATE TABLE network_history (
    cursor INTEGER PRIMARY KEY AUTOINCREMENT CHECK (cursor > 0),
    boot_id BLOB NOT NULL CHECK (length(boot_id) = 16),
    record_seq INTEGER NOT NULL,
    wall_ns INTEGER NOT NULL,
    features INTEGER NOT NULL CHECK (features BETWEEN 0 AND 3),
    record TEXT NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 2048),
    UNIQUE (boot_id, record_seq)
) STRICT;
