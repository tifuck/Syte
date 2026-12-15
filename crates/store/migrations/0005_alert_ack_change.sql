-- Migration 5: catching up by change with an acknowledgement filter (P5.1.7).
-- SCHEMA.md documents every table, column and index; a test keeps the two
-- in sync. Append-only once merged: change the schema with a new migration,
-- never by editing this file.
--
-- A filtered change page reads the alerts of one acknowledgement state in
-- change order from the cursor on, so it stops after its page instead of
-- passing every alert of the other state. The expression must be written
-- in queries exactly as here for SQLite to use the index. Not unique:
-- alerts_by_change already makes changed_seq unique.

CREATE INDEX alerts_by_ack_change ON alerts ((acked_at_ns IS NOT NULL), changed_seq);
