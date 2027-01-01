# crates/common

Shared library: event envelope and payload types, process key, control-socket message types (JSON lines, versioned), configuration structs, ids, error types. No I/O. Core types are platform-neutral (opaque file and user ids) so later Windows and macOS sensors share the engine (P1.2.4).

The types describe the wire format, not which events a sensor produces:

- `ids.rs`: `EventId`, `BootId`, `HostId`, `EventKey` (boot id plus event
  id, unique across restarts), `ProcessKey` (pid plus start time in ns)
  and `RequestId` (ties the agent's lines to a control request). Compare
  keys within one agent run (`boot_id`). Linux rounds start time down to
  10 ms ticks. Re-exec keeps the key; same-tick PID reuse can collide.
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
  Live `Exec.fileless` requires zero links at exec and verified `/proc`
  evidence. Startup tree hints are not exec events. `net.connect` records
  a TCP attempt, not delivery or success.
- `network.rs`: separate opt-in evidence, not events or sampled holders.
  The read-only v1 `network.list` request (`NetworkParams`) accepts an
  optional exclusive positive decimal `before` and numeric `limit` (1–64,
  default 64). One `network` reply (`NetworkPage`) gives `boot_id`, `at`,
  `wall`, `generation`, optional `next_before`, `records`, `traffic`, optional
  `totals`, `dns`, optional `context` and `activity`, `coverage` and `gaps`.
  Each evidence list holds at most 64 entries, never truncated. All `u64`
  fields are decimal strings;
  `at` and other monotonic times use BOOTTIME nanoseconds, `wall` uses
  Unix nanoseconds. Optional fields are omitted, not zero-filled.
  - `NetworkRecord` is `boot_id`, `seq`, `fact`, optional `event` and
    `executable`. `seq` descends within each run. In memory `next_before`
    is the last `seq`; in persistent history it is a separate store cursor.
    Check `valid_for(&params)` and, when paging, `continues(&previous,
    &params)`. Discard cached results on access loss, pause, boot or policy
    generation change. A lost cursor is a gap, not an end-of-history claim.
    TCP `transfer` samples feed memory and detection, not new disk records.
    Durable history keeps TCP transitions and their original counters. At
    most 64 UDP operations (`udp_send`, `udp_receive`, `transfer`) are
    admitted to it per BOOTTIME second; excess counts in `gaps.store`.
    Open, bind and close do not use that allowance.
  - `NetworkFact` carries `at`, `wall`, `phase`, `connection`, `actor` and
    optional `socket` (`netns`, opaque `lifetime`), `process`, `cgroup`,
    `ifindex`, `started`, positive `errno`, `traffic`. Phases: `listen`,
    `accept`, `attempt`, `established`, `failed`, `closed`, `udp_open`,
    `udp_bind`, `udp_send`, `udp_receive`, `udp_close`, `transfer`. Actors:
    `caller`, `originator` (not a sender claim) or `unknown`. Call `valid()`
    before admission. No history or holder record is a live detector input.
    `udp_bind` needs a local endpoint and caller, with no `remote` or
    `direction`: neither a listener nor inbound traffic. A `udp_send` or
    `udp_receive` with an unknown peer omits `remote`, never a placeholder
    address, and then needs `socket`. Its `direction` is still present.
    `peer_source` is `message` if the message named the peer, or
    `connected_socket` for the socket's destination when the operation
    returned; absent means not reported. The second is weaker: another thread
    can reconnect or disconnect the socket during the call, a corked send
    keeps an earlier destination, and a datagram queued before the connect
    can come from another source. Use `peer_evidence()` for indicator, novelty,
    timing and volume input. It omits the peer of a receive unless the
    message named it.
  - `Traffic` has `source` (`socket_counter` or `syscall`), optional `sent`,
    `received`, `sent_packets`, `received_packets`. `TrafficBucket` gives
    `start`, `end`, `connection`, `traffic` deltas and optional `socket`,
    `process`, `executable`. Never combine sources or attribute socket
    deltas to an application from its earlier connection alone. Only a UDP
    `syscall` bucket with `socket` and `direction` can omit
    `connection.remote`. Count its bytes for the caller and socket as an
    unknown peer, never for a known one. Buckets with a different
    `peer_source` stay separate; label them, never merge them silently.
  - `totals` is an optional list of `TrafficTotal`, only with active
    `coverage.accounting`. Missing means unavailable; empty means no byte
    measurements yet. `since` is the start of the current scope; `last`
    is the latest included observation, even in an unfinished second.
    Each row groups measured `sent` and/or `received` bytes across peers
    by `netns`, `protocol`, `source`, optional caller `process` and optional
    verified `executable`. Unknown images stay separate. A missing caller
    means unassigned. Only `syscall` has callers. Linked TCP `socket_counter`
    deltas are unassigned and exclude closes already covered by operations.
    Never sum sources, pages, or add `traffic` to `totals`. These are not
    wire totals. Rows are most recently updated first, independent of history
    and bucket expiry. Saturation or eviction counts in `gaps.traffic`;
    `incomplete: true` marks a saturated row or one possibly restarted after
    eviction. Always check coverage and gaps. Scope changes clear all totals.
  - `DnsEvidence` has `at`, `local`, `remote` in question direction,
    `question`, `qtype`, optional `netns`, `requester` and, for matched
    answers, `answer`, `ttl_s`, `expires`. Current run only. `valid_at(now)`
    expires evidence at five minutes or answer expiry, whichever is first.
    Neither names nor optional `PeerContext` rows belong in stored records.
    Context is display-only by peer address; omit without approved local data.
  - `activity`, a list of `NetworkActivity`, is present only with
    `coverage.detection`. Absent means not available, empty means nothing seen.
    Current run only, newest first, kept up to 30 minutes
    (`NETWORK_ACTIVITY_NS`), never stored, scored or an alert. Each row has
    `kind`, `at`, `wall`, `process`, `netns`, `protocol`, `peer` and optional
    `executable` and `peer_source`. `first_peer` is the first outbound contact
    by this process and namespace while the detector remembered it, not ever on
    this host. `periodic` adds `started`, `interval_ns` and `samples`: similar
    intervals, as polling and keepalives also produce. `omitted` counts more
    entries of that process and kind and repeats on each of its rows, so never
    sum it; with `incomplete` it is a minimum. Neither kind is a verdict.
  - `NetworkCoverage` gives `enabled`, `udp`, `dns`, `accounting`,
    `detection`, `history_ms`, `paused`, and up to 16 `checks`
    (`CoverageCheck`). Opt-ins are not proof of live coverage. `NetworkGaps`
    reports `cursor_lost` and optional counts `tracking`, `ring`, `invalid`,
    `queue`, `history`, `traffic`, `dns`, `store`, `activity`; missing means
    unknown.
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
  `SensorContext::try_emit` distinguishes admission from a full or closed
  queue. `emit` reports only whether the sink remains open.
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
  and too old installations. `update::public_error` returns only exact
  [public reasons](../../docs/architecture/UPDATES.md#public-update-status) or a
  fixed fallback. Validate the record before mapping its error.
- `config.rs`: the agent configuration (`agent.toml`). `Config` with
  one section per component, `Config::from_toml_str` (size limit, TOML,
  unknown keys and sections refused, every value validated, checks across
  keys) and `ConfigError` (key path, line, bounded message; never the
  value of a secret key). Value types: `AbsPath`, `SocketPath`,
  `GroupName`, `QueueCapacity`, `QueueBytes`, `ClientBufferBytes`,
  `LogLevel`, and for `[updates]` `RepoName`, `BaseUrl`, `PublicKeys`. `RELOAD` says per key whether a change applies on reload
  or needs a restart; `Config::reloaded` and `Config::changes` compute a
  reload's result and its differences. Diagnostics and reload changes
  hide the values of `updates.base_url` and `updates.repo`. `NAME`
  is the product name in one place; `CONFIG_PATH` the file and
  `SOCKET_PATH` the default control socket, both derived from it. The module
  docs give the conventions for new keys and what a reader of the file
  must check. `Config::agent()` exposes default-off, restart-only
  booleans: `udp_monitor`, `dns_queries` (requires `udp_monitor`),
  `network_monitor`, `network_accounting`, `network_detection`,
  `scan_downloads` and `watch_user_persistence`. Accounting, live audit
  detection and nonzero `Config::store().network_history_ms.get()` require
  `network_monitor`. `NetworkHistoryMs` ranges from 0 (default, no disk
  history) to 604800000 (seven days). For the new stream initialize
  `NetworkCoverage::from(&config)` at startup; on each accepted reload call
  `coverage.restrict(&file)` with the requested config, not the merged one.
  Invalidate affected queues, caches and cursors on narrowing. Expanding
  access or retention requires restart. Legacy UDP settings remain independent.
  `ResponseConfig` adds three reloadable fields: `pre_exec_list`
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
  operator, time or path (P5.1.9), `observations` (one `ObservationSample`
  with at most 512 processes and 4096 socket-holder rows; `u64` and `i64`
  as decimal strings), the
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
  `processes.list` returns a bounded tree projection, not a `/proc` walk.
  `ObservationSample.eligible` and `.offered` count published keys and keys
  offered to the sampler, not all host processes or returned rows. `gaps`
  and `socket_gaps` count causes separately; every gap field is required.
  `incomplete` includes a partial input list, read gaps and trimming to fit
  one line. `stale` concerns refresh and age, not completeness.
  `ObservedProcess` can carry `session_leader` (`ProcessKey` of a sampled
  kernel session leader, not a login) and `net_namespace` (`FileId`).
  `ObservedExecutable.package` is a host dpkg ownership hint, not proof of
  integrity. A reader-triggered refresh can compare eligible executable
  bytes with dpkg's `md5sums`. `package_checksum` is `true` for agreement,
  `false` for disagreement and absent for unknown or pending comparisons.
  It is discarded without `package`.
  `ObservedSocket.tcp_state` is an optional `ObservedTcpState` with the
  same spelling on the wire and in `as_str()`. `valid_tcp_state()` accepts
  absence even on older listeners. A reported state requires TCP and must
  be `listen` exactly when `listening` is true. It belongs to the sample,
  not to `Connection` or a `net.connect` event.
  `ObservationSample.tcp_flows` and `.udp_activity` are optional `List`s
  independent of holders, newest first, at most 64 each. `valid_activity()`
  rejects cut or misordered histories and checks `TcpFlow::valid()` and
  `UdpObservation::valid()`. BOOTTIME nanoseconds and TCP byte counters
  are decimal strings. Absent options are omitted; UDP `bytes` is a number.
  TCP records identify the original connecting lifetime and observed
  transitions, not current ownership. Only a direct `SYN_SENT` to `CLOSE`
  sets `failed`; absent establishment or close is unknown. Optional byte
  counters are socket values at close. Opt-in UDP records describe local
  packets, not processes or delivery. `query` requires the additional DNS
  opt-in and carries only a lowercase ASCII question name. Cached samples
  can outlive a capture pause. An omitted history is not an empty history.
  Neither type changes the event schema.
  `ScanFile.ioc_check` and `.yara_check` report `checked`, `unavailable`,
  `not_target`, `timed_out`, `skipped` or `failed`. A digest alone is not
  a check. `ScanSummary.complete` covers checks and enqueue, not absence
  of matches or storage. `findings_queued` and `findings_dropped` are
  counts of findings, not files (`u32` numbers). These additions are
  optional: absent means unknown, even on an older `clean` reply.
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
- `coverage.rs`: `Status.coverage` is additive on wire version 1. It
  reports the running `generation` at `boot_id` and `uptime_ns`, the four
  monitor settings `requested` in the last accepted configuration and
  `running` since startup, and up to 64 observed `checks`. Each gives a
  `name`, `required` flag, `reason` and `state` (`live`, `off`,
  `restart_required`, `paused`, `degraded`, `stale`, `unavailable` or
  `unknown`). Optional `last_success_age_s` is a number of whole seconds
  at the snapshot, not the age of an event. Absence means unknown.
  `CheckHistory` records nonzero `CLOCK_BOOTTIME` stamps by `CheckScope`.
  `CheckTimes` takes the latest per scope for one snapshot, omitting
  future stamps. Only [ages](../../docs/architecture/OVERVIEW.md#last-successful-checks)
  cross the wire, not these timestamps. Ages never set check states.
  `Status::health_problems` checks required observations against the
  counters and probes for the CLI, tray and desktop. Missing
  coverage, truncated evidence or an unconfirmed required check cannot
  give a healthy summary. Optional monitors need not be enabled.
  `coverage.delivery` reports `degraded`, `over_budget`, `episodes`,
  `losses`, `retries` (counts as decimal strings) and `last_write_age_s`
  (number or null). These describe this agent run, not client receipt.
  If the agent detects a race while sampling, `delivery` itself is null.
  The required delivery check is then `unknown` with a live store, but
  `unavailable` if the store did not open or the alert service failed.
  `coverage.last_scan` is the latest manual `ScanSummary`, without paths
  or file rows. Compare its boot and generation before use. Either object
  can be absent; neither omission means success.

The crate docs (`cargo doc -p syte-common --no-deps`) give the exact
wire form of each type.

Dependencies: `serde` (derive), `serde_json` (line encoding and
decoding), `toml` (configuration; parsing only, no writer).

Design: [overview](../../docs/architecture/OVERVIEW.md).
See [coverage](../../docs/status/README.md) for implementation limits.
