-- Migration 3: allowlist entries narrowed to one rule (P3.2.3,
-- docs/architecture/ALLOWLISTS.md). SCHEMA.md documents every table,
-- column and index; a test keeps the two in sync. Append-only once merged:
-- change the schema with a new migration, never by editing this file.
--
-- An entry of any scope but `rule` may name the one rule it applies to;
-- NULL applies it to every rule. Existing rows apply to every rule.

ALTER TABLE allowlists ADD COLUMN rule_id BLOB
    CHECK (rule_id IS NULL OR length(rule_id) BETWEEN 1 AND 256);
