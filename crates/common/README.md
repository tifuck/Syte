# crates/common

Shared library: event envelope and payload types, process key, control-socket message types (JSON lines, versioned), configuration structs, ids, error types. No I/O. Core types are platform-neutral (opaque file and user ids) so later Windows and macOS sensors share the engine (P1.2.4).

Status: empty crate (P0.2.1). See docs/progress/TRACKER.md (P1.2).
Design: docs/architecture/OVERVIEW.md
