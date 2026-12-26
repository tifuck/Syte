# crates/common

Shared library: event envelope and payload types, process key, control-socket message types (JSON lines, versioned), configuration structs, ids, error types. No I/O. Core types are platform-neutral (opaque file and user ids) so later Windows and macOS sensors share the engine (P1.2.4).

What exists (P1.2.1 to P1.2.4):

- `ids.rs`: `EventId`, `BootId`, `HostId`, `EventKey` (boot id plus event
  id, unique across restarts), `ProcessKey` (pid plus start time in ns)
  and `RequestId` (ties the agent's lines to a control request).
- `time.rs`: `MonoTime` (ordering) and `WallTime` (display, RFC 3339 text).
- `kind.rs`: `EventKind`, the list of event kinds, their dotted names
  (`process.exec`, `file.write_close`, ...) and their drop `Priority`.
  One table defines all three.
- `event.rs`: `Envelope<P>`, `ProcessRef` (key plus shared
  `ProcessSnapshot`) and the `Payload` trait. The kind comes from the
  payload, so the two cannot disagree.
- `payload/`: `EventPayload` (one variant per kind, one table defines the
  pairing) and `Event` (`Event::alert` reads an alert); one module per
  domain: `process.rs` (snapshot, exec, fork, exit, credential change,
  rename, ptrace, memfd; `StdioKind`, `Fileless`), `file.rs`, `net.rs`
  (`Direction`, `SocketFamily`), `auth.rs` (`Outcome`), `kernel.rs`,
  `alert.rs` (severity, confidence, category; ATT&CK ids, evidence with
  the second process, first and last seen and the `DedupeKey` of
  `KeyPart`s, P3.2.1). Every
  closed enum comes from one `closed_enum!` table: `as_str`, `ALL`,
  `from_name` and the wire form, so the rule parser and other readers use
  the same names. When the Linux sensor cannot verify the executable
  path, `process.exec` may carry `requested_path`: the bounded filename
  captured at exec, including any truncation flag. This unverified hint
  is separate from the snapshot's `exe` and is omitted when absent.
- `bounded.rs`: `Text` (paths, names, arguments: bounded, truncation flag,
  exact bytes with non-UTF-8 as hex), `Argv` and `List`.
- `limits.rs`: every size limit, in one place.
- `identity.rs`: opaque `FileId`, `UserId` (with `is_superuser`),
  `GroupId` and `User`.
- `provenance.rs`: `Provenance` (the four labels) and
  `BinaryProvenance` (label plus owning package), carried in alert
  evidence.
- `sensor.rs`: the sensor boundary. `Sensor` (object safe), `EventSink`
  (non-blocking `try_send`), `SensorEvent` and `EventStamper` (the
  pipeline adds the ids), `SensorCounters`, `StopSignal`,
  `SensorContext`, `SensorError`. Drop priorities are in `kind.rs`.
  `SensorEvent::size_estimate` gives the bytes an event keeps alive.
- `heap.rs`: the size estimate behind it (P1.4.8): inline size plus owned
  heap, summed per field by a crate-private trait with exhaustive patterns,
  so a new payload field must be accounted for; shared snapshots counted
  per event; allocator overhead not included.
- `response.rs`: the response boundary. `Mode`, `ActionKind`, `Action`
  and its targets, `Actor`, `ActionRequest`, `Guard`, `ActionOutcome`,
  and `ActionExecutor`, which takes only the policy crate's `Approval`
  type. `ManualAction` is separate from rule actions. `ManualTarget`,
  `ManualProcess` and `ManualReceipt` are private to the backend and
  store, never accepted from a client.
- `control.rs` manual requests: `RespondParams` carries `alert`, `action`
  (wire names use underscores), optional `apply` (agent boot and preview
  sequence as an event key), `receipt` (positive decimal sequence required
  only for recovery) and `force` (true only for quarantine). Missing
  `apply` means preview. `RespondResult` gives `boot_id`, `alert`, `action`,
  `seq`, `dry_run`, `outcome` and a bounded operator `summary`. This is
  not the redacted `actions.list` projection. See the
  [manual protocol](../../docs/architecture/RESPONSE.md).
- `error.rs`: `ParseError` and `LineError`.
- `wire.rs`: serde helpers. Every `u64` is a decimal string on the wire.
- `line.rs`: JSON lines. `SCHEMA_VERSION` (written as `v` on every
  line) and the rule for other versions; bounded encoding of one message
  per line; `Decoded` (a message, or a line to skip and count: unknown
  type or event kind); event lines for JSON lines files; `LineSplitter`,
  which cuts a byte stream into bounded lines without I/O.
- `update.rs`: release manifests of the portable bundles: the minisign
  (Ed25519, `minisign-verify`) signature over the exact bytes is verified
  with one of at most two trusted keys before any field is parsed; strict
  `#syte-release-manifest 1` parser (archive names, digests, sizes);
  `Manifest::assess` refuses downgrades, other architectures and channels
  and too old installations (docs/architecture/UPDATES.md).
- `config.rs`: the agent configuration (`agent.toml`). `Config` with
  one section per component, `Config::from_toml_str` (size limit, TOML,
  unknown keys and sections refused, every value validated, checks across
  keys) and `ConfigError` (key path, line, bounded message; never the
  value of a secret key). Value types: `AbsPath`, `SocketPath`,
  `GroupName`, `QueueCapacity`, `QueueBytes`, `ClientBufferBytes`,
  `LogLevel`, and for `[updates]` `RepoName`, `BaseUrl`, `PublicKeys`. `RELOAD` says per key whether a change applies on reload
  or needs a restart; `Config::reloaded` and `Config::changes` compute a
  reload's result and its differences (secret values hidden). `NAME`
  is the product name in one place; `CONFIG_PATH` the file and
  `SOCKET_PATH` the default control socket, both derived from it. The module
  docs give the conventions for new keys and what a reader of the file
  must check. `ResponseConfig` adds three reloadable fields: `pre_exec_list`
  (`String`), `pre_exec_timeout_ms` (`u16`) and `pre_exec_max_bytes` (`u64`).
  [Validation](../../docs/architecture/OVERVIEW.md#configuration) checks syntax and limits,
  not whether an agent can arm the selected list.
- `control.rs`: control-socket messages. `RequestLine` and `Request`
  (`status`, `processes.list`, `rules.list` (`offset` pages of
  `RULE_PAGE_SIZE`), `config.show` (`PublicConfig` only),
  `allowlist.list` and `actions.list` (one bounded page each, exclusive
  decimal `before`), `incidents.list` and `incidents.show` (one
  `IncidentsPage` of at most `INCIDENTS_PAGE_SIZE` by the alert change
  cursor, or one `IncidentDetail` with at most `INCIDENT_ALERTS_MAX`
  alert keys; P5.1.6), the change-role `allowlist.add` and
  `allowlist.remove` (`AllowlistChanged`), `rules.set`, `rules.reset`
  and `config.reload` (`PolicyChanged`) with no caller-supplied
  operator, time or path (P5.1.9), `observations` (one `ObservationSample`: the live list of
  at most 512 processes and 4096 sockets with `ObservationGaps` for
  processes and sockets kept apart; every gap field required, `u64` and
  `i64` as decimal strings; the agent trims an answer too long for one line), the
  change-role `scan` (`ScanParams` with one path; `scan_file` lines of
  `ScanFile`, one `scan` line of `ScanSummary`, then `end`; P3.3.8),
  `respond` (change role, local root only, one `RespondResult`),
  `events.tail`, `alerts.list`, `alerts.get`,
  `alerts.tail`, `alerts.ack` (change role), with an
  optional `AckCondition` sent as both `if_cursor` and `if_agent_boot_id`
  or neither), each with its `Role` and `Reply` from one table; the
  error code `stale` for a conditional change that found another revision;
  `ResponseLine` and `Response` (results, `error` with an `ErrorCode`,
  `subscribed` first on every subscription, stream items, `lost`,
  `end`); `RequestError`, which turns a request line that does not
  decode into the error to answer; `ConnectionError`, the only lines
  without an id (`malformed`, `busy`); `LineHead` and `SharedBody`,
  which encode one event, process list or alert once for the lines of many requests;
  `AlertState` on `alert` lines (acknowledgement, reopened, and an
  `AlertHistory`: the store's window of the latest audit records of
  `AuditAction` and `ActorKind`, in audit order, with a flag for earlier
  ones left out; more records than its limit do not decode) and the `acknowledged`
  filter of `alerts.list`, both optional and additive (P5.1.1).
  `ObservedProcess` can carry `session_leader` (`ProcessKey` of a sampled
  kernel session leader, not a login) and `net_namespace` (`FileId`).
  `ObservedExecutable.package` is a host dpkg path hint, not proof of
  identity or integrity. `package_checksum` is `true` for a match with
  that package's recorded checksum and `false` for a mismatch. It is
  discarded without `package`. Unknown fields of the sample are omitted.
  `ObservedSocket.tcp_state` is an optional `ObservedTcpState` with the
  same spelling on the wire and in `as_str()`. `valid_tcp_state()` accepts
  absence even on older listeners. A reported state requires TCP and must
  be `listen` exactly when `listening` is true. It belongs to the sample,
  not to `Connection` or a `net.connect` event.
  `Status::health_problems` derives the CLI and desktop agent health reasons
  from pipeline counters and required probes without changing the wire form.
  `Status.rule_health` (P1.6.7) is an optional `RuleHealth` object
  alongside `pipeline`, leaving all counter slots intact. Its four
  `u64` counts are decimal strings. Older readers ignore it; a missing
  object means the agent does not report these counts, not four zeros.
  An optional `content` list carries up to five `Counter` values for
  the active IOC lists and entries, skipped local lists and YARA rules.
  The separate optional `rule_health.ip_quality` list (`List<Counter, 4>`)
  reports `ioc.ip.local.{lists,stale,future,undated}` for loaded local IP
  lists. Current agents include all four counts, even zeros. Absence means
  unreported. These dates are advisory, not an expiry policy.

The crate docs (`cargo doc -p syte-common --no-deps`) give the exact
wire form of each type.

Dependencies: `serde` (derive), `serde_json` (line encoding and
decoding), `toml` (configuration; parsing only, no writer).

Status: envelope, ids, timestamps and kinds (P1.2.1); payload types and the
process snapshot (P1.2.2); JSON lines with a schema version and the
control-socket messages (P1.2.3); platform-neutral boundaries: sensor and
response traits, provenance, neutral identity helpers (P1.2.4); the TOML
configuration with defaults and validation (P1.4.1); the reload
classification (P1.4.6); alert evidence for dedupe (P3.2.1); protocol
additions from the first server: `unavailable` and `busy`, `subscribed`,
connection errors, the socket path constant, shared encoding (P1.2.6);
alert state on `alert` lines and the list state filter (P5.1.1; the
`alerts.ack` request comes with the agent handlers).
Design: docs/architecture/OVERVIEW.md
