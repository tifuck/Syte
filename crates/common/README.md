# crates/common

Shared library: event envelope and payload types, process key, control-socket message types (JSON lines, versioned), configuration structs, ids, error types. No I/O. Core types are platform-neutral (opaque file and user ids) so later Windows and macOS sensors share the engine (P1.2.4).

What exists (P1.2.1, P1.2.2):

- `ids.rs`: `EventId`, `BootId`, `HostId`, `EventKey` (boot id plus event
  id, unique across restarts) and `ProcessKey` (pid plus start time in ns).
- `time.rs`: `MonoTime` (ordering) and `WallTime` (display, RFC 3339 text).
- `kind.rs`: `EventKind`, the list of event kinds and their dotted names
  (`process.exec`, `file.write_close`, ...). One table defines both.
- `event.rs`: `Envelope<P>`, `ProcessRef` (key plus shared
  `ProcessSnapshot`) and the `Payload` trait. The kind comes from the
  payload, so the two cannot disagree.
- `payload/`: `EventPayload` (one variant per kind, one table defines the
  pairing) and `Event`; one module per domain: `process.rs` (snapshot,
  exec, fork, exit, credential change, rename, ptrace, memfd), `file.rs`,
  `net.rs`, `auth.rs`, `kernel.rs`, `alert.rs` (severity, confidence,
  category, ATT&CK ids, evidence).
- `bounded.rs`: `Text` (paths, names, arguments: bounded, truncation flag,
  exact bytes with non-UTF-8 as hex), `Argv` and `List`.
- `limits.rs`: every size limit, in one place.
- `identity.rs`: opaque `FileId`, `UserId`, `GroupId` and `User`.
- `error.rs`: `ParseError`.
- `wire.rs`: serde helpers. Every `u64` is a decimal string on the wire.

The crate docs (`cargo doc -p antimalware-common --no-deps`) give the exact
wire form of each type.

Dependencies: `serde` (derive); `serde_json` for tests only.

Status: envelope, ids, timestamps and kinds (P1.2.1); payload types and the
process snapshot (P1.2.2). Next: JSON lines framing and control-socket
messages (P1.2.3), platform-neutral boundaries (P1.2.4).
Design: docs/architecture/OVERVIEW.md
