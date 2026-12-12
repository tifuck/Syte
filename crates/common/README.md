# crates/common

Shared library: event envelope and payload types, process key, control-socket message types (JSON lines, versioned), configuration structs, ids, error types. No I/O. Core types are platform-neutral (opaque file and user ids) so later Windows and macOS sensors share the engine (P1.2.4).

What exists (P1.2.1):

- `ids.rs`: `EventId`, `BootId`, `HostId`, `EventKey` (boot id plus event
  id, unique across restarts) and `ProcessKey` (pid plus start time in ns).
- `time.rs`: `MonoTime` (ordering) and `WallTime` (display, RFC 3339 text).
- `kind.rs`: `EventKind`, the list of event kinds and their dotted names
  (`process.exec`, `file.write_close`, ...). One table defines both.
- `event.rs`: `Envelope<P>`, `ProcessRef` and the `Payload` trait. The kind
  comes from the payload, so the two cannot disagree.
- `error.rs`: `ParseError`.
- `wire.rs`: serde helpers. Every `u64` is a decimal string on the wire.

The crate docs (`cargo doc -p antimalware-common --no-deps`) give the exact
wire form of each type.

Dependencies: `serde` (derive); `serde_json` for tests only.

Status: envelope, ids, timestamps and kinds done (P1.2.1). Next: payload types
and the process snapshot (P1.2.2), JSON lines framing and control-socket
messages (P1.2.3), platform-neutral boundaries (P1.2.4).
Design: docs/architecture/OVERVIEW.md
