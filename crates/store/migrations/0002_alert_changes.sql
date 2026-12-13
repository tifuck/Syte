-- Migration 2: dedupe updates and catch-up by change (P3.2.1). SCHEMA.md
-- documents every table, column and index; a test keeps the two in sync.
-- Append-only once merged: change the schema with a new migration, never by
-- editing this file.
--
-- Every write to an alert row (insert, dedupe update, acknowledgement) takes
-- the next value of one counter and stores it in alerts.changed_seq, so a
-- client that lists alerts changed after a position sees an updated alert
-- again. The counter is a row of its own, not max(changed_seq): when the
-- most recently changed alert is deleted, its value must not be handed out
-- again.

CREATE TABLE alert_change_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq INTEGER NOT NULL CHECK (last_seq >= 0)
) STRICT;

-- Existing alerts keep their store order as their change position, and the
-- counter starts above every seq ever assigned (sqlite_sequence remembers
-- deleted ones), so no position repeats one a client could hold.
INSERT INTO alert_change_counter (id, last_seq)
    VALUES (1, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'alerts'), 0));

ALTER TABLE alerts ADD COLUMN changed_seq INTEGER NOT NULL DEFAULT 0;

UPDATE alerts SET changed_seq = seq;

CREATE UNIQUE INDEX alerts_by_change ON alerts (changed_seq);
