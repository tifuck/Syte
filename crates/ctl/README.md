# crates/ctl

Admin CLI. Talks to the local agent over its unix control socket (JSON lines): status, alerts, scan profiles, reports, quarantine, rules, updates, allowlist, mode, resume, unblock, config check, event tail, process tree. Read-only commands for an admin group; changes need root.

Status: empty crate (P0.2.1). See docs/progress/TRACKER.md (P1.4.4, P1.4.6, P5.1).
Design: docs/architecture/OVERVIEW.md
