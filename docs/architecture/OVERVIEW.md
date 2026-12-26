# Architecture overview

This document combines implemented paths with target designs. For the
current Linux preview, see [what works](../status/README.md).

## Components

| Component | Crate / dir | Runs as | Role |
|---|---|---|---|
| Agent daemon | `crates/agent` | root, systemd service | Wires everything below; one per host |
| Linux sensors | `crates/sensor-linux`, `crates/sensor-linux-ebpf` | inside agent | Collect raw telemetry, enrich, emit events |
| Detection engine | `crates/engine` | inside agent | Process tree state, rules, first-seen, provenance, IOC, YARA-X, FIM, risk scoring |
| Response | `crates/response` | manual worker in agent | Check and execute confirmed local root requests only |
| Local store | `crates/store` | inside agent | SQLite: alerts with event context, first-seen; planned FIM baseline, scan history, quarantine index |
| Shared types | `crates/common` | library | Event schema, IPC messages, config, ids, errors; the platform boundary: sensor and response traits and types, provenance (P1.2.4) |
| Trusted files | `crates/trusted-files` | library, in agent and ctl | Unix files the agent trusts, read with owner, mode and type checks: the `agent.toml` reader (P1.4.9) |
| CLI | `crates/ctl` | admin group (read-only) or root (changes) | Local control over the unix control socket |
| Session helper | `crates/ctl` (`syte-session`) | graphical user, user unit or XDG autostart | Desktop notifications from committed alerts; top bar Watcher status indicator (StatusNotifierItem, P10.3.1) |
| Desktop app | P10 | the user, unprivileged | GUI client of the control socket; optional; its one install also installs and starts the agent (ADR-0017) |
| Detection content | `rules/` | data | Behavior rules, YARA rules, IOC lists, FIM watchlists |

## Data flow on one host

Target design. Live process, outbound TCP and file events update the tree
and tap, run through single-event and bounded sequence rules and send alerts
to the local store. This event path never takes action, even in `protect`
mode. Only a separate [manual request](RESPONSE.md) can reach an executor.

```text
 kernel                                  agent daemon (root)
+-----------------------------+         +-----------------------------------------------+
| eBPF programs               |  ring   | sensors: decode, enrich                       |
|  tracepoints, kprobes/fentry| buffer  |  (users, provenance, containers,              |
|  cgroup_skb, LSM (optional) +-------->|   DNS cache, clean-file verdict cache)        |
| fanotify (notifications)    +-------->|                    |                          |
| netlink, procfs, journald   +-------->|                    v  bounded queue           |
| udev (USB), efivars (boot)  +-------->| consumer: stamp, update process tree, tap     |
+-----------------------------+         | engine: indexed rules, first-seen, IOC,       |
                                        |         YARA-X, FIM, process-tree risk score  |
                                        |                    |  alerts                  |
                                        |                    v                          |
                                        | store (SQLite) <---+---> outputs: journald,   |
                                        |                         JSONL, webhooks,      |
                                        |                         email, desktop        |
                                        | control socket (JSON lines) <----> ctl        |
                                        |   respond (root) -> manual worker + audit     |
                                        +-----------------------------------------------+
```

## Process and thread model

- One daemon process. Dedicated OS threads poll the eBPF ring buffer and the
  fanotify notification group. Only the [preexec-lab experiment](RESPONSE.md#experimental-pre-exec-denial)
  adds a separate permission responder and analysis worker.
- No async runtime (ADR-0020). One `control` thread serves the control
  socket with a `poll(2)` loop over the listening socket, the client
  sockets (non-blocking) and an `eventfd` for wake-ups; it sleeps until
  the nearest client deadline or a wake-up. The pipeline (P1.4.2) uses
  threads, a mutex and condition variables; the `events.tail` tap feeds
  the control thread from the consumer thread without blocking. Later
  outputs and update checks start as blocking clients on their own
  threads with bounded queues; a runtime needs a new ADR.
- Pipeline threads (P1.4.2, `crates/agent`): one per sensor
  (`sensor-<name>`), which waits on its source at most
  `MAX_POLL_TIMEOUT` (100 ms) before it checks the stop signal; one
  `consumer` thread, which blocks on the queue's condition variable while
  the queue is empty; one `signals` thread, blocked reading signal-hook's
  pipe; the `control` thread (P1.4.4), blocked in `poll`; the `alerts`
  thread (P1.6.2), blocked on its request channel; the `observe` thread
  (P10.1.2), blocked on its condition variable until a reader asks for
  an `observations` sample (only in the initial pid and time
  namespaces); the `scan` thread (P3.3.8), blocked on its condition
  variable until `ctl scan` or a best-effort single-file rescan after a
  restore wakes it; a `manual` worker when available, waiting for
  a root `respond` request; the main thread,
  waiting for shutdown or reload, with a one-second reporting deadline
  only when the store could not start. A one-shot
  `process-seed` worker waits for exec attachment before reading `/proc`.
  The consumer does not poll for it. While exits need reclamation the
  consumer wakes after at most 1 s of idle time to expire records on
  `CLOCK_BOOTTIME`. An earlier health gate wins (section "Local storage").
  With no pending work or deadline the consumer waits indefinitely.
- Signals: SIGTERM and SIGINT shut down; SIGHUP reloads the
  configuration (P1.4.6): the `signals` thread only forwards the request,
  the main thread performs the reload (section "Configuration") and goes
  back to waiting. Shutdown cancels seeding, stops the sensors, closes the
  queue and lets the consumer drain it and flush outstanding health flags.
  The pipeline joins the seed worker last, with no extra time for blocked
  I/O. The daemon then removes the control socket, sends subscribers `end`
  (`shutdown`) and closes every connection. It drains pending alert writes
  and closes the store, all within `SHUTDOWN_DEADLINE` (5 s), of which the
  `alerts` thread keeps the last 1 s (`SHUTDOWN_RESERVE`); a thread still
  running then is logged and the process exits anyway with code 1 (a hung
  agent protects nothing; systemd restarts it). Exit codes: 0 clean, 1
  unclean, 2 usage, 3 configuration refused, 4 startup error (including
  another agent on the control socket).
- A sensor that returns an error or panics (caught at its thread) is
  recorded with the kinds it no longer covers; the others keep running.
  There is no in-process restart: systemd restarts the whole agent, which
  repeats the initial namespace checks and the capability probe (P1.4.3).
- After exec, `exec-ioc` at nice 10 hashes a verified executable. A separate
  bounded `live-scan` worker handles YARA-X on pinned descriptors and
  [watched-file checks](DETECTION.md#content-scanning-and-updates).
  Neither delays the sensor or consumer. Archive unpacking and optional
  `clamd` requests are planned.
- Background and scheduled scans run at idle CPU and I/O priority
  (`nice`/`ionice`) and throttle or pause on battery or high host load
  (P3.3.6).
- The experimental responder owns the [permission group](LINUX-SENSORS.md#file-sensor).
  It answers the kernel independently of the detection queue. Only its
  analysis worker checks the actor, hashes the file and requests an audit
  permit from the store owner. Late results cannot authorize a denial.
- P6.3.2 proposes moving untrusted content scans into a separate, sandboxed
  child process (seccomp that still allows YARA-X's Wasmtime JIT, no network,
  resource limits). The proposed responder exemption for a tracked scanner
  child is not part of the lab experiment.

## Event model

Every event shares an envelope:

- `event_id`: u64, monotonic per agent boot, plus `boot_id` for uniqueness.
- `host_id`: UUID generated at install.
- `ts_mono_ns` (ordering) and `ts_wall` (display).
- `kind`: `process.exec`, `process.exit`, `file.write_close`, `net.connect`,
  `alert.raise`, ...
- `proc`: a process key plus a cached snapshot (see below).
- `payload`: kind-specific fields.

**Process key** = (pid, process start time in ns). Never resolve by pid
alone. Even a full key can recur within one start-time tick. A fork or
exec at or after a recorded exit starts a new lifetime; existing children
still refer to the old one. A newer snapshot from another sensor cannot
mask the exit: keep it on a separate live record without the old creator
or exec. Discard it if it predates the next fork. For a late key-only
exit keep the newest retained snapshot no later than the exit. Each
record can save the image's initial snapshot and the observation just
before the latest, charged in full to the same byte budget. Saved parent
links refer only to their original lifetime and hold no extra forward
slots. The tree ignores facts predating a known lifetime and does not
roll back newer images on delayed observations. The queue preserves
within-sensor lifecycle order. A delayed fork can still prove an earlier
creator identity without exposing a later exec. An exit predating the
latest exec is stale: the tree does not reconstruct reordered lifecycles.

**Process tree** (`engine::process_tree`, P1.3.6; `stage::lineage`, P1.3.4).
The daemon's consumer owns one tree. It observes each stamped event in
queue order, shows the event to `events.tail`, then passes the event and
a borrow of the updated tree to `LiveRules` (P1.6.4). Neither tap loss
nor the absence of a subscriber or store prevents evaluation. The consumer
takes one `ConfigState::rules()` snapshot per event and reuses bounded
scratch. A concurrent reload cannot split one event across generations.
The consumer advances sequences once per original input, never on a
first-seen retry. A new publication clears all partials and replay history.

With a store, each complete match goes through `Alerter::rule_match` and
`AlertPath`. New alerts take ids from the sensor event stamper and carry
the original triggering events in step order. They bypass the sensor queue and tap;
`alerts.tail` follows committed changes, not attempts. A slow subscriber
cannot block evaluation or writes. See [DETECTION.md](DETECTION.md).

**Startup handoff.** The daemon arms seeding before intake only when
both namespace checks pass and it registers the embedded process
sensor. Its exec attachment callback releases the
[bounded walk](LINUX-SENSORS.md#startup-lineage-p134). There is no
separate timeout for attachment or collection.
The worker moves one vector of process images through a single slot and
latches a queue wake, even before the consumer's first wait. Seeds never
enter the event queue, take ids or reach the tap. After each event or
idle wake the consumer tries up to 16 seeds, then checks health. It
retries immediately only while records remain; queued events go first.

The consumer reads `CLOCK_BOOTTIME` once when taking the completed walk.
All batches share this upper bound on read time. Seed images and their
parent links are absent for earlier queued events. A live fork can still
prove identity, and earlier live execs and exits take precedence.

The tree guards both fork keys before checking either for staleness.
Its single guard remembers up to 16384 live keys outside the byte budget,
blocking late seeds even after expiry, eviction or refusal. Overflow
cancels seeding to prevent stale records from returning. Sensor return
(even before attachment), worker failure or shutdown also cancels pending
work. Cancellation discards the
remaining batches, not previously applied records. Completion or
cancellation releases the guard and closes seeding for this run.

`get(key)` returns the latest lifetime. Rule field reads instead look up
the actor and target at `ts_mono_ns` in an ordered index of retained
lifetimes, charged to the tree's byte budget. A delayed event can resolve
an earlier lifetime of the same full key. A gap or an exit timestamp
shared with a restart gives no record (RULES.md 6.1).

Lineage follows the fork creator across exec and re-parenting, using the
snapshot parent only if the creator is unknown (RULES.md 6.2–6.4). The
fork binds the actor's lifetime directly, even if a fallback already
names the same key. Losing that actor does not reopen fallback. Walk
at most 16 ancestors, latest image only, through pid 1 inclusive. Stop
before cycles or missing records; unknown fields are absent.

Keep exits through the maximum legal rule window (one hour inclusive),
even across reloads. Event and idle expiry use the greatest monotonic
time supplied, reclaiming up to 64 exits per pass. Expired records are
invisible even with a backlog. The daemon allows 16384 live and exited
records combined and 16 MiB estimated for records, heap and indexes.
This excludes allocator and collection overhead, the startup walk and
the guard; it is not an RSS cap. Seeds never evict. Live updates evict
earliest exits first, then oldest live records. An oversized update drops
the old image rather than leaving stale facts. Count evictions, refusals,
expiry, seed rejections and guard overflow separately (see the
[agent counters](../../crates/agent/README.md#process-lineage-p134)).

When present, the `proc` snapshot carries only part of that state:
parent key, process name, exe path and file id, uids and gids,
kernel session id, tty, login origin IP, cgroup id and container. A sensor
shares one snapshot per process state between events, so attaching it costs
no copy. Argv, cwd, selected environment variables (`LD_PRELOAD`,
`LD_LIBRARY_PATH`, `PATH`), what stdin, stdout and stderr are, the fileless
flag and capabilities come once, in the `process.exec` payload, and the tree
keeps them along with the exit time. The optional `requested_path` in that
payload is an unverified filename, not the snapshot’s `exe`. Rules can read
it only on the exec event. Planned enrichment includes the lazy exe hash,
binary provenance in alert evidence and risk score.
A typical exec event with its snapshot is about 840 bytes of JSON.

**File id** is opaque: `(dev, inode)` on Linux, the volume and file id on
Windows later. Rules and the store use `file.id`, never a raw inode, and users
are an opaque user id plus a display name, so the engine and store
stay platform-neutral (next section).

The schema lives in `crates/common` (P1.2.1, P1.2.2) and is serialized as
JSON lines (P1.2.3): one compact JSON object per line,
`{"v":1,"type":"event","body":<event>}` in files, at most 1 MiB, never
more than one event per line, with no raw line break inside (`\n`, `\r`,
U+0085, U+2028 and U+2029 are escaped).

- `v` is the schema version (`SCHEMA_VERSION`), on every line of every
  channel, so a JSON lines file written across agent upgrades stays
  readable line by line. The line header (`v`, `id`, `type`, `body`)
  never changes.
- A reader decodes only the versions it was built for (today only 1); a
  line with a lower or higher version is an "unsupported version" error
  that names the version found. A file reader skips and counts such lines;
  a client reports the mismatch.
- Additive changes keep the version: new optional fields, kinds, line
  types, request types, open-enum values, error codes and closed-enum
  values (older readers skip and count those events), higher limits for
  truncated values. Breaking changes bump it: removed or renamed fields,
  types, kinds or values; changed types, units or meaning; new required
  fields; other limit changes.
- A well-formed line a reader cannot interpret (unknown `type`, unknown
  kind, a closed-enum value it does not know) is skipped and counted
  without failing the stream; a malformed line is a protocol error. The
  decoder's result type keeps the two apart.

Precise forms, fixed by P1.2.1 and P1.2.2 (crate docs have the details):

- Every u64 (`event_id`, `ts_mono_ns`, the key's start time) is a decimal
  JSON string, because JSON numbers above 2^53 lose precision in many
  consumers. A pid is a JSON number.
- `ts_wall` is nanoseconds since the Unix epoch as a decimal string;
  its text form for display is RFC 3339 UTC.
- `boot_id` changes whenever the agent starts, since the `event_id`
  counter restarts then. `boot_id` and `host_id` are lowercase UUID
  strings. `(boot_id, event_id)` identifies an event.
- `ts_mono_ns` values compare only within one `boot_id`.
- `kind` is derived from the payload, not set on its own. The list of kinds
  and their names is `EventKind` in `crates/common/src/kind.rs`. A reader
  that meets an unknown kind skips and counts that event.
- `proc` is `null` for events without a process (for example
  `net.promisc`).
- Kinds by domain: `process` (`exec`, `fork`, `exit`, `cred_change`,
  `rename`, `ptrace`, `vm_write`, `memfd_create`), `file` (`create`,
  `write_close`, `rename_to`, `delete`, `attr_change`, `sensitive_read`),
  `net` (`connect`, `accept`, `listen`, `close`, `raw_socket`, `promisc`),
  `auth` (`login`, `sudo`, `su`), `kernel` (`module_load`,
  `module_unload`, `bpf_load`, `kexec_load`, `mount`) and `alert.raise`.
  Every kind has a payload; `usb.attach` returns with its payload in
  P6.5.3.
- `file.rename_to` is one event: the destination in `path` and `id`, as
  for the other file kinds, and the source in `from`. Fileless execution is
  a `fileless` flag (`memfd` or `deleted`) on `process.exec`, not a kind;
  the live exec sensor does not set it yet (P2.3.2).
- `file.id` is the string `<volume>:<object>` in decimal (device and inode
  on Linux). User and group ids are strings (the decimal uid or gid today).
- Paths, names and command lines are bounded (limits in
  `crates/common/src/limits.rs`, for example 4096 bytes per path and 8192
  bytes per command line); longer values are truncated and flagged. Bytes
  that are not UTF-8 are kept exactly, as hex. A complete UTF-8 value is a
  plain JSON string; a truncated or non-UTF-8 one is an object that says so.
- An optional payload field that is not known is omitted; a missing field
  and `null` mean the same.
- Enums with a fixed set (severity, confidence, category) reject unknown
  names, as kinds do; open ones (protocol, auth service) keep an unknown
  name as written.
- An alert carries references to the events and processes it cites plus a
  bounded copy of the facts outputs need (process chain, user, login IP,
  files, connections, the second process of the event); the store keeps
  the full cited events and tree. It also carries its first and last seen
  times and its dedupe key: repeats inside the dedupe window raise the
  stored alert's count and move its last seen instead of raising a new
  alert (DETECTION.md, alert model). An alert is an `alert.raise` event,
  so the pipeline's stamp gives it its identity; the engine's dedupe table
  learns that key right after stamping (P3.2.1).

## Platform boundary (P1.2.4)

`crates/common` defines the boundary for the engine, store and future
Windows (P8) and macOS (P9) sensors. The manual response backend uses
Linux-specific interfaces behind shared types.

- **Identity:** a process is its key (pid, start time), a file its
  `FileId` (volume and object; equal when both are), a user a `UserId`
  plus a display name. The volume encoding is a contract of each
  platform's sensors (Linux: P2.1.1 in LINUX-SENSORS.md). The engine asks
  `effective_user()` for the user a process acts as and `is_superuser()`
  instead of comparing uids (uid 0; LocalSystem on Windows later).
- **Platform-scoped facts** are optional fields that other platforms leave
  empty: POSIX credentials, Linux capabilities, cgroup id, kernel session
  id, tty, loader variables, the fileless flag values. File metadata always
  has size, `mtime` and `ctime`; mode, owner and group when the platform
  has them. Linux-only kinds (`process.memfd_create`, `kernel.bpf_load`,
  `kernel.kexec_load`) are never emitted elsewhere.
- **Binary provenance:** `packaged_unmodified`, `packaged_modified`,
  `local_known` or `unknown`, with the owning package when there is one.
  The resolver (P3.6.2) sets it; the tree keeps it per process and alert
  evidence carries it per process; events do not.
- **Sensors:** a `Sensor` has a stable name, the kinds it can emit and a
  `run` that polls its source on a dedicated OS thread until stop is
  requested. It hands each event to an `EventSink` that never blocks: a
  full queue makes the sensor drop and count the event, a closed one makes
  it return. Counters: seen, filtered, sent, dropped. A sensor that cannot
  start or loses its source returns an error naming the missing
  capability or the reason, and its kinds count as not covered. A sensor
  emits an event without ids (timestamps, process, payload); the pipeline
  adds `event_id` from one counter and the boot and host ids. Each kind
  has a drop priority (low, normal, high, alert) in the kind table. No
  async runtime, thread or channel is chosen here: the pipeline (P1.4.2)
  implements the sink and runs the sensors.
- **Response:** modes `off`, `audit` (default), `protect`. The generic
  `ActionRequest` and `ActionExecutor` types are not the manual protocol.
  `ManualAction` selects the operation; only the agent resolves the exact
  `ManualTarget`. The result is `done`, `simulated`, `refused` (with the
  guard) or `failed` (with a bounded reason). `pending` is a store state,
  not an executor result.

## Service and clients (ADR-0016)

- The agent is a systemd system service, enabled on install, started at
  boot before any login, restarted on exit (P5.3.6). It is never started on
  demand by a client.
- The [portable test installer](../../packaging/README.md#portable-linux-test-bundle)
  stages before stopping the old service and retains backups through the
  replacement's health checks. It owns one boot link, not all links to
  the unit. Recovery restores files and prior running state, not database
  contents: unknown schema transitions and unresolved configuration paths
  block an update before the service is stopped.
- `ctl`, the session helper and the desktop app are clients. They hold no
  sensors, rules or state; starting or closing them changes nothing in
  protection. The [desktop list pager](../../crates/desktop/ui/README.md#list-pages)
  partitions the already loaded records in the window. Resize and page turns
  never request another agent batch or widen the read bounds.
- [Desktop acknowledgement](DESKTOP-ACK.md) proposes a separately supervised
  [desktop-only helper](../decisions/0022-desktop-ack-helper.md) for one
  polkit-authorized change. Neither service activates or depends on the
  other. Socket roles are unchanged; the window remains read-only.
- Alerts go to the store even with no client connected. Clients can
  read unacknowledged alerts on connect, so nothing raised
  while they were closed is lost.
- Each client connection has a bounded buffer; a slow client is dropped and
  counted, never allowed to stall the pipeline. P1.4.4 implements it for
  `events.tail`: `control.client_buffer_bytes` of encoded lines per
  subscriber (32 MiB for all together); a full buffer drops the newest
  event for that subscriber and counts it, one `lost` line follows when
  there is room, and a buffer full for 30 s ends the stream with
  `too_slow`. P1.4.7 keeps this policy for `events.tail` and
  `alerts.tail` (`control.events.lost`, `control.alerts.lost`,
  `control.subscribers.too_slow`); `ctl` does not reconnect after an
  `end` with `too_slow`. A frozen client may get only a closed
  connection (the agent could not write that `end` before its write
  deadline), which it cannot tell from an agent that went away, so
  `--reconnect` retries it with the same backoff.
- Clients report a stopped agent clearly and reconnect when it returns.
  `ctl` exits 3 with the socket path when the agent is not running
  (P1.4.4). `ctl events tail --reconnect` and `ctl alerts tail
  --reconnect` (P1.4.7) subscribe again after a shutdown, a lost
  connection or `busy`, with a backoff of 0.1 s doubling to 5 s; the
  first contact, a denied socket, protocol errors and `too_slow` exit
  as without the option, and no request that changes something is
  retried. `alerts tail` resumes from its checkpoint (`--since`): the
  agent replays the changes after it, then streams live ones, so a
  restart leaves no silent gap. `events tail` compares the boot id and
  `next_event_id` of the new acknowledgement with the last event and
  names the ids not received; within one agent run and without a kind
  filter it bounds their number from above, never exactly, since behavior
  and health alerts share the counter but never reach `events.tail`
  (crates/ctl/README.md).
- Absent, disconnected and frozen clients cost the agent nothing beyond
  their limits (P1.4.7). An alert raised while no client is connected is
  stored and sent to the next `alerts tail --since`. A client that
  disconnects, or is dropped as too slow, gives back its connection
  slot (at most 16 connections, 4 of them kept for root and the agent's
  user) and its buffer at once; a frozen one holds at most its buffer
  until `too_slow`. Loss bounds: a subscriber loses only what does not
  fit its buffer, and learns of every loss from a `lost` line or, after
  a reconnect, from `ctl`'s gap notice. Events are never replayed; alert
  changes are, so `alerts tail --reconnect` misses no alert, only
  intermediate states superseded by a later change of the same alert.

## Local IPC (ctl to agent)

- Unix socket `/run/syte/ctl.sock` (`control.socket_path`), owned by
  root and the admin group (`control.admin_group`), mode `0660`; `0600`
  with a warning while the group does not exist (the package creates it,
  P5.3.2). Its directory is created `0711` if missing and must be owned
  by root and not writable by group or others. A stale socket (nothing
  listening) is replaced; any other file at the path is left alone and
  the agent runs without the socket; a live socket means another agent,
  and this one refuses to start. The mode is set before `listen(2)`, so
  no connection is possible under a wider mode. The socket is removed on
  a clean stop. The default path is one constant (`SOCKET_PATH` in
  `crates/common`), used by the agent's configuration and by `ctl`.
  (P1.4.4, `crates/agent/src/control/`.)
- Roles: the kernel records the peer's uid, gid and pid at `connect(2)`
  (`SO_PEERCRED`); the agent computes the role once per connection and
  checks it on every request against the request type's role, since the
  credentials cannot change on a connection. uid 0 has full access. The
  agent's own uid also has full access for unprivileged tests **except**
  `respond`, which always requires uid 0, a nonzero peer PID and a live
  `SO_PEERPIDFD` matching the socket peer (Linux x86_64 or aarch64).
  The admin group (the peer's gid, or the user's membership
  in `/etc/group` and `/etc/passwd`, read again for each connection;
  NSS sources such as LDAP are not consulted yet) gets read-only commands
  (status, alerts, reports, event tail); changes (acknowledging an
  alert, mode, allowlist, rules, manual response) need
  uid 0. The role is checked before any lookup. A denied request
  gets `permission_denied`, is logged at warn with uid and pid, and the
  connection stays usable.
- JSON lines (types in `crates/common`, versioned with the event schema,
  ADR-0007): every line is `{"v":1,"id":"<request id>","type":"<name>",
  "body":{...}}`. The client picks the id; every line the agent sends for
  a request carries it. Only connection errors have no id (below).
  Request lines are at most 64 KiB, agent lines at most 1 MiB.
- Requests (MVP): `status` (agent version, schema version, host and boot
  id, uptime, per-sensor seen, filtered, sent and dropped counters,
  pipeline counters, namespace checks), `events.tail` (live
  events, optional kind filter, no replay), `alerts.list` (stored alerts
  changed after an opaque cursor, in increasing change position, not event
  time, pages of at most 1000, optionally only acknowledged or only
  unacknowledged ones, including those raised while no client was
  connected; an alert changed again is sent again at its later position,
  also within one page, and clients keep the latest line per alert;
  `end` carries the cursor to continue from, which never moves back),
  `alerts.get` (one alert with its state, its latest 16 audit records in
  audit order and whether older ones exist, and the events it cites),
  `alerts.ack` (acknowledge one alert; change role; the operator is the
  peer's uid from its credentials and the time the agent's clock, never
  from the request; acknowledging again keeps the first acknowledgement;
  the answer is the alert with its new state; with both `if_cursor` (the
  reviewed `alert` line's cursor) and `if_agent_boot_id` (the boot id of
  the agent that served the review) it is conditional (P5.1.8): one
  without the other, `null` or an invalid value is `invalid_request`,
  another running boot id is `stale` without a store request, and the
  store acknowledges only an alert still open at exactly that change
  position, inside its write transaction; otherwise `stale` with no
  write, audit record, change position or publication. An agent without
  this support rejects the unknown fields with `invalid_request`; a
  client never drops the conditions or retries without them) and `alerts.tail` (live
  alert changes, optionally after a cursor first, with no gap; answers
  `unavailable` until P1.6.3 connects it). Other commands come with their tasks
  (P5.1.x) as new request types.
- `processes.list`, `rules.list`, `config.show` and `observations` (read
  role) each answer one line from state the agent already holds: the live
  process view, the running rule generation (64 rules per `offset` page,
  `next_offset` or `null`), public running settings (no paths, group
  names or secrets) and a sample of the whole live process list. The
  `observe` thread takes that sample on demand, one at a time for every
  client, starting at most once per 5 s with a 2 s deadline; the control
  thread never reads `/proc` and waits for a sample in flight, without
  reading further requests, at most until that deadline; a sample past
  it is not waited for. A sample carries `boot_id`,
  `observed_ns` (BOOTTIME), `age_ns`, `stale` (a refresh failed or
  older than 10 s), `eligible` and `offered` counts and the process and
  socket gap counts as two separate groups. `incomplete` flags gaps or
  cuts. Optional `session_leader`, `net_namespace`, `executable.package`,
  `executable.package_checksum` and socket `tcp_state` describe the sample
  only. The agent does not join socket holders to events. Missing
  values are unknown and need not imply a coverage gap. Without a
  sample the answer is `unavailable`, never an empty sample. See the
  [CLI contract](../../crates/ctl/README.md#process-observations).
- `scan` (change role, P3.3.8): the `scan` thread scans one file or
  directory with the published IOC and YARA content, one scan at a time,
  at nice 10, without following symlinks below the requested path's parent
  or crossing file systems, within
  bounds on file size, time, entries, depth and bytes. The control thread
  waits for it without reading further requests, then writes one
  `scan_file` line per entry, a `scan` summary and `end`. Matches become
  alerts through the consumer. See the
  [CLI contract](../../crates/ctl/README.md#scan).
- `incidents.list` and `incidents.show` (read role, P5.1.6) each
  return one line through the same store queue: `incidents`, a page of
  at most 100 incidents changed after an optional `since` cursor (the
  cursor of `alerts.list`: both share one change counter), oldest change
  first, with `cursor` to continue from and `more` when the page is
  full; `incident`, one incident by id (the key of the alert that opened
  it) with the keys of its alerts, at most 64, or `not_found`. Rows carry
  state, severity, times, root and session process keys and the alert
  count; no new status counters.
- Local policy changes (change role, uid 0 only, P5.1.9):
  `allowlist.add` and `allowlist.remove` run on the `alerts` thread:
  the entry is checked with the engine's `Entry::parse` (no uid 0, no
  `/`, no `agent:` rule, a reason of 1 to 512 bytes) before the store
  writes it with its `allowlist.add` or `allowlist.remove` audit
  record, the operator being the peer's uid from its credentials and the
  time the agent's clock, never the request; the engine's set is rebuilt
  and swapped in before the answer, one `allowlist_changed` line.
  `rules.set` and `rules.reset` (the managed `ctl-<id>.rules.yaml` of
  RULES.md 9.5) and `config.reload` (what SIGHUP does) go to the main
  thread, one at a time (`busy` otherwise): the control thread waits at
  most 30 s without reading further requests, then answers `busy` with
  the outcome unknown. A rule change is checked first (directory and
  file owner, mode and type, no symlink, no hand-written override of the
  same rule, the rule loader run on the files as they would be), written
  through a hidden temporary file and a rename, then reloaded; the
  `policy` answer says whether the reload applied it or was refused (the
  file then stays and applies at the next accepted reload). `ctl mode`
  edits `response.mode` in `agent.toml` itself (the agent never takes a
  configuration path from a client), then sends `config.reload`. For
  `protect`, `config.show` reports `effective_mode` `audit` and
  `enforcement_supported: false` for rule automation.
- `respond` (local root only, one reply) uses a separate worker. Preview
  audits a selection without acting. Forward apply needs configured
  `protect` and a one-use confirmation of the same action, configuration
  generation, alert revision and targets. The 60-second window includes
  system suspend. Recovery requires the original effect receipt and its
  own preview and confirmation, even
  after a mode change. The store owner commits intent before execution.
  A missing final outcome is unknown, never a reason to replay. See
  [Response](RESPONSE.md) and the [CLI](../../crates/ctl/README.md#manual-response).
- `allowlist.list` and `actions.list` (read role) each return one line,
  `allowlist` or `actions`, via the same serialized store queue as alerts.
  Each request optionally takes `before`, a decimal string. The store
  seeks strictly older ids or sequences in descending order, reading one
  extra row beyond the 8 entries or 32 actions to decide if `next_before`
  is the last visible key or `null`. The serving boot id does not replace
  any originating alert key. Read-only peers get no allowlist operator name
  or free-form note. Action pages expose actor kind and subject identifiers,
  never raw targets, operator identities or arbitrary details. See the
  [CLI examples](../../crates/ctl/README.md#stored-allowlist-and-action-history).
- Alert requests (P5.1.1) are served by the `alerts` thread, the
  store's only owner: the control thread submits them without waiting
  and reads no further request on that connection until the answer is
  written. Lists are read in chunks of a few alerts (a 4 MiB budget over
  the 1 MiB line limit), the next chunk only once the last one is
  written and the connection's buffer is below its soft limit; a full
  chunk that does not advance the change position ends the answer with
  `internal`. Errors: `unavailable` when the store did not open or has
  stopped, `busy` when the `alerts` queue is full (a later chunk of a
  list already under way waits instead, asking again every 25 ms and
  writing nothing meanwhile, within the same `store_timeout`; an
  acknowledgement is never asked again), `not_found` for an
  unknown alert, `invalid_request` for a cursor this agent did not make,
  `internal` for a store failure. Each answer of the `alerts` thread is
  awaited at most `store_timeout` (5 s; time spent writing to a slow
  client does not count); then the request gets `busy` after the lines
  already sent, for an acknowledgement saying its outcome is unknown,
  and the connection is closed. A connection whose peer is gone
  (`POLLHUP`) while it waits is closed at once and its answer place
  given back; a peer that only shut down its sending side still gets
  the answer.
- Answers: one result line, or item lines then `end` (lists), or a
  stream (subscriptions); any request can instead get one `error` line
  with a stable code (`unknown_request`, `invalid_request`,
  `unsupported_version`, `permission_denied`, `not_found`, `stale`,
  `unavailable`, `busy`, `internal`, `malformed`). `stale`: a
  conditional change found its target changed and wrote nothing (review
  again). `unavailable`: the
  agent knows the request but cannot serve it in this build or state (a
  client does not retry it on this agent); `busy`: a transient limit (a
  client retries later); `internal`: an unexpected failure inside the
  agent. Requests on a connection are answered in order, never
  interleaved; clients may pipeline. An unknown request type gets
  `unknown_request` and the connection stays usable.
- Connection errors are the only lines without an id: `malformed` for a
  line without a readable header or id, or over the limit, and `busy` for
  a connection over the client limit (sent at accept, before any
  request). The agent closes the connection after one. A client that
  pipelined requests knows from the ids which were answered; none after
  them was served. Timeouts and a shutdown of a connection that is not
  subscribed close it without a line (P1.2.6).
- A subscription takes its connection over (the last request on it). Its
  first line is `subscribed`, sent once the stream is live, before any
  item: the agent's boot id and, for `events.tail`, `next_event_id`:
  every sensor event from that id on that the filter selects is sent in id
  order or counted in `lost`, and no earlier one is sent, so a client
  knows exactly which events it may have missed around the subscription
  (`alerts.tail` carries the live boundary as `cursor`: the store's
  last change when the `alerts` thread attached the subscriber; with
  `since`, the changes up to it are replayed first, and until then a
  client resumes from `since` or its last received cursor; a `since`
  past the boundary is refused with `invalid_request`, which a numeric
  cursor from a replaced store not past it escapes). A
  refused subscription gets an `error` line instead. The agent sends
  `lost` with a count when it dropped items for a slow client, and `end`
  with a reason (`complete`, `too_slow`, `shutdown`). After lost alerts,
  a client lists again from its last cursor before the first loss (the
  alerts' latest states). Clients older than
  `subscribed` skip it as an unknown line type; `ctl` also works with
  agents that do not send it (P1.2.6).
- Every request type declares its role in one table: read-only (admin
  group or root) or change (root). Requests are untrusted input: every
  field is bounded, request bodies reject unknown fields, agent lines
  ignore them. Text in responses comes from the monitored system; `ctl`
  and other clients escape control characters before printing it.
- Limits (P1.4.4): at most 16 connections, 4 of them reserved for root,
  so the admin group cannot lock root out; a connection over the limit
  gets one `busy` error line without an id ("too many clients") and
  is closed. A request line unfinished after 10 s, a connection idle for
  60 s and answers unread for 10 s close the connection; at most 200
  requests per second per connection; answers beyond 64 KiB pause reading
  of further requests. The alert requests answer `unavailable` ("not
  available yet") until their handlers exist (P5.1.1), which will reach
  the store through the `alerts` thread (section "Local storage") and map
  the store's change position to the opaque cursor.

## Pipeline and efficiency rules

- **Bounded queues:** on overflow, drop the oldest low-priority events first
  (never alerts), count drops per sensor, raise a health alert. The
  pipeline (P1.4.2) has one queue for all sensors, at most
  `pipeline.queue_capacity` events and `pipeline.queue_bytes` bytes of
  their size estimates (P1.4.8), a FIFO ring per priority class under one
  lock, so send, evict and take are O(1) (O(1) per evicted event). A
  sensor's send never waits for space. While an event of priority `p`
  does not fit either bound, it evicts the oldest event of the lowest
  class `q` present if `q < p`, or if `q == p` and `p` is not alert
  (tie rule: a flood of one class keeps its newest); otherwise it is
  refused and the sensor counts it as dropped. The queue first checks that
  evicting all it may would make room, so it never evicts for an event it
  then refuses (an event larger than the budget is refused at once).
  Alerts are never evicted.
- **Order and stamping:** the consumer takes events in arrival order, not
  by priority, so causal order within a sensor (fork, exec, exit) holds for
  the process tree; priority decides what is lost, not what is late. The
  consumer thread stamps each event as it leaves the queue, so event ids
  follow arrival order and lost events never get one. Alerts come out of
  the consumer and never wait in this queue; the consumer stamps them with
  the same stamper. The consumer must not block (ADR-0016); slow work
  goes behind its own bounded buffer (store writes: section "Local
  storage").
- **Counters:** per sensor, seen, filtered, sent (accepted by the queue)
  and dropped (refused) from the sensor, plus evicted, kept by the queue
  per emitting sensor. `ctl status` shows `dropped` as refused plus
  evicted. Pipeline counters: `queue.capacity`, `queue.length`,
  `queue.high_water`, `queue.accepted`, `queue.refused`,
  `queue.evicted`, `queue.consumed`, `queue.losing`,
  `queue.bytes_budget`, `queue.bytes`, `queue.bytes_high_water`,
  `queue.bytes_accepted`, `queue.bytes_evicted`, `queue.bytes_consumed`,
  `queue.bytes_full` (sends that found the byte budget exceeded),
  `consumer.unstamped`, `consumer.failed`. A loss marks the queue as
  losing for 10 s, writes a warning at most every 10 s and raises the
  `agent:queue-loss` health flag, which the consumer turns into a
  health alert (section "Local storage").
- **Memory:** each event is charged its size estimate (inline size plus
  owned heap, a shared process snapshot counted per event, allocator
  overhead not included; `SensorEvent::size_estimate`). Typical events are
  estimated at 0.7 to 1.2 KiB, so with the defaults (16384 events, 24 MiB)
  the count bound binds first and the byte bound only under floods of
  large events (about 650 maximal exec events of 38 KiB). Ring slots are
  pointers, at most 64 bytes per event of capacity. Guaranteed: estimated
  bytes at most `queue_bytes`, plus 24 bytes of header per queued event,
  plus the slots; measured allocator overhead 1.25 times for maximal exec
  events and 2.1 times for the worst shape (many one-byte arguments). At
  the defaults the worst case is about 52 MiB, a third of the 150 MB
  budget (before the byte bound a maximal-event flood took 602 MiB); at
  the maximum of both keys about 560 MiB, the operator's choice. Details
  in the queue module docs.
- **Planned kernel filtering:** eBPF maps would hold watched paths, ignored
  processes and sampled kinds; clean files carry fanotify ignore marks that
  the kernel clears on modification (P2.1.6).
- **Verdict cache:** cache content-scan results by file identity (device,
  inode, mtime, ctime, size) until the file changes or rules update.
- **Package checks:** sampled dpkg checksum agreement does not bypass
  scans or confer trust. Full package verification is planned (P3.4.3, P3.6.2).
- **Indexed dispatch:** rules are indexed by event kind and matched via
  compiled multi-pattern matchers (P3.1.3).
- **Risk-gated escalation (v1):** expensive checks (deep scan, later memory
  scan and packet capture) run only on process trees whose risk score crosses
  a threshold (P6.6.1).

## First-run onboarding and updates

- **First run (P5.3.4):** scan every running binary and loaded library
  (P3.3.5), run a quick scan (P3.3.4), build the initial FIM baseline
  (P3.4.1), and start in `audit` mode with a learning window to seed
  first-seen tables (P3.6.1).
- **Updates:** [signed whole-bundle updates](UPDATES.md) include the pack.
  Scheduled independent pack downloads with rollback are planned for v1
  (P6.7.3, ADR-0012).

## Loading detection content (P3.1.6)

The agent's rule loader (`crates/agent`, module `rules`) reads the
packaged pack (`rules.packaged_dir`) and the local directory
(`rules.local_dir`), verifies the pack with the engine (`verify_pack`,
`decide`) and publishes the configuration, compiled behavior rules, IOC
lists and optional YARA rules as one generation. The loader reads the bytes;
the formats and the failure policy are [PACKS.md](PACKS.md) (section 8,
the loading sequence) and [RULES.md](RULES.md) (2.3, 11.3).

Reading. Both directories are hostile input: a local attacker may have
written them. The loader opens the root with `O_DIRECTORY | O_NOFOLLOW`
and every entry relative to its open parent (`openat`), never by a path
it built, so no component is followed and a check cannot race into
another file. Each entry is classified with `fstatat(AT_SYMLINK_NOFOLLOW)`
first, so a device or FIFO is never opened; a file is then opened with
`O_NOFOLLOW | O_NONBLOCK` and its type, owner and mode are checked on the
open descriptor. Directories and files must be owned by root or by the
agent's effective uid and not writable by group or others (the rule of
`agent.toml`). Every read is capped:

| Bound | Pack | `rules.d` |
|---|---|---|
| Levels read below the root | 3 (`behavior/<tactic>/<ID>.yaml`) | 1 (no subdirectories) |
| Directory entries, all levels | 16384 (twice the inventory limit) | 8192 |
| One file | manifest 1 MiB, content file 64 MiB (plus one byte) | behavior 1 MiB, IOC 64 MiB (plus one byte) |
| All bytes read | 256 MiB (the pack size limit) | behavior 64 MiB, IOC 128 MiB |

The loader drops pack bytes before the local IOC walk, which hands each
list to the parser before it reads the next (P3.3.10). Concurrent raw read
caps sum to 320 MiB at most. This is not an RSS limit: compiled content,
parsed lists and any still-referenced previous generation occupy memory too.

A bound that is hit stops the walk with a finding. The manifest is read
once and the same bytes go to the verifier. Documentation files (`*.md`)
of a pack are listed, never read.

What is reported. Symbolic links, directories below the read depth,
other entries that are not regular files, names that are not UTF-8,
unsafe owners or modes, read errors and hit bounds are findings. In the
pack, any finding refuses the pack (PACKS.md 2.3); symlinks and other
irregular entries also reach the verifier as entries that are not
regular files (P015). In `rules.d` an entry with a finding is skipped and
the rest loads (RULES.md 2.3, 11.3); hidden names and regular files
without a `.rules.yaml` or `.ioc.txt` suffix are skipped. Finding and rule
diagnostic lines include escaped paths. The agent logs up to 100 per load
and counts omitted lines, separate from the 100 findings per rule file.

Sequence (PACKS.md 8): take one bounded, canonical home snapshot for `~`
(RULES.md 5.6); walk both directories; verify the pack; `decide` against
the running pack with `Request::Install`. Compile the verified behavior
files (`VerifiedPack::rule_files`) and local files from the captured bytes
with the candidate `response.mode` and homes. The pack is refused when the
walk has a finding, verification fails, `decide` refuses it, or a rule of
the pack is invalid (`PackStatus::Failed`). The loader builds the IOC set
from verified `ioc/` bytes and local lists. It compiles `yara/` sources
only from the verified pack; it never deserializes compiled code. Any invalid
pack list or YARA compilation error rejects all pack content. A bad local
list is reported and skipped. FIM inventory is verified, but watchlist
parsing is planned (P3.4.1).

Start. A refused pack (including a missing directory) leaves only local
rules, an error line naming the reason and `rules.last_pack_refused` 1 in
`ctl status`. A generation-wide compilation failure, including exhaustion
of the 16 matcher build attempts (RULES.md 11.3), prevents startup or
refuses a reload. It does not by itself count as a pack refusal. If an
invalid pack rule already refused the pack, the error line keeps that
reason, the pack's findings are logged, and the attempt counts as a pack
refusal.

Reload (SIGHUP). The rule directories are read again from the reloaded
configuration's `rules.*` keys, and the new set is published in the same
step as the new configuration: both or neither. If the pack is refused
while a pack is active, the whole reload is refused: the running
configuration and rule set stay, the reload counts as a failure
(`config.reload_failures`), and the error line names the pack's reason.
If no pack is active (it was already refused before), the reload goes on
with the local rules only, as at start. Skipped local files never refuse
a reload. Even a mode-only reload recompiles. `ConfigState::rules()`
returns an `Arc` holding the matchers, effective settings, home snapshot,
IOC set, optional YARA set and pack record. Existing readers keep their
generation across a swap. A failed home read uses the last good list or, without one,
`/root` alone. A passwd change does not itself request a reload.

Health signal: an error line for a refused pack, a warning per skipped
local entry or file, and the counters `rules.loaded`,
`rules.overrides`, `rules.local_skipped`, `rules.pack.<id>.version` (the
active pack), `rules.pack_refusals` and `rules.last_pack_refused`. A
pack refused at start or on a reload also raises the `agent:pack-refused`
health alert (critical), and skipped local files `agent:local-rules-skipped`
(low) (P1.6.2). A reload refused for its configuration alone raises
neither.

## Local storage

SQLite (bundled in the binary) in WAL mode: `/var/lib/syte/store.db`,
root-only (`0600` files in a `0700` directory). The store creates them with
those modes and refuses to open a directory or file that is group- or
world-accessible, owned by another user or a symlink, rather than repair it
(P1.4.5). The rolling event window stays in memory (bounded), so normal
activity causes no disk writes; an alert stores the events it cites, and
the process chain from the session leader down inside its evidence.

- `alerts`, `events`, `alert_events`: alerts with their event context,
  kept until acknowledged plus retention period (below). A dedupe update sets an
  alert's count and last seen in its stored event and its columns in one
  transaction. Every alert write (insert, update, acknowledgement) takes
  the next change position from one counter (`alert_change_counter`,
  never reused), so a client that catches up by change position sees an
  updated alert again, once, with its new state; that position is the
  `alerts.list` cursor (P5.1.1).
- `incidents`, `incident_alerts`: alerts grouped by process tree or
  login session, with severity and time span; incident writes take their
  change position from the same counter, so one cursor catches up on both
  ([INCIDENTS.md](INCIDENTS.md), P3.2.2).
- Planned `fim_baseline`: path, hash, size, mode, owner, group, xattrs,
  mtime, ctime, package owner, class. The current digest history lives
  only in the scanner's memory; integrity alerts use normal alert storage.
- `first_seen`: executable paths (P3.6.1), bounded and never pruned;
  parent-child pairs, process destinations, SSH origins and sudo users are
  planned.
- `scan_history`, `scan_findings`: scan runs, profiles, counts and
  findings for `ctl report` (P5.1.4).
- Planned `quarantine` index. Manual quarantine uses a private metadata
  file and the original audit row, not a browsable inventory.
- `allowlists`: entries with scope, expiry and who added them
  ([ALLOWLISTS.md](ALLOWLISTS.md)).
- `action_audit`: manual previews, refusals, intents and outcomes alongside
  other audited changes (P4.1.3).

**Retention (P5.3.3).** The `alerts` thread prunes the store to the
`[store]` limits: right after start, then every minute, one bounded
transaction per run (at most 256 alerts by age and 256 by the cap) and
the next run right after the next request while work is left.

- An acknowledged alert goes `store.retention_ms` after its
  acknowledgement, unless an open incident holds it. Unacknowledged
  alerts never age out.
- Above `store.max_bytes` of pages in use, the least recently changed
  alerts go, acknowledged first, whatever their age or incident; each is
  counted (`alerts.pruned_capped`) and raises the health alert
  `agent:store-capped` (medium).
- An alert goes with its links, the cited events no other alert cites,
  and its incident if that is closed and has no alert left; no incident
  lists a removed alert. Audit records go `store.audit_retention_ms`
  after they were written, once their alert is gone. Unretired pending
  manual intents and successful reversible receipts are exempt, except
  for unclaimed block receipts after a 20-minute safety window measured
  by both wall time and monotonic observation on this store connection.
- New databases use incremental auto-vacuum: each run gives back at
  most 4 MiB of free pages. A database made before keeps reusing its free
  pages; its file does not shrink.
- Open reads the whole file (`quick_check`), so the cap also bounds start
  time: about half a second for 128 MiB in a debug build; pages and prune
  batches take milliseconds whatever the size (tested with 100k and 1M
  alerts, `crates/store/tests/retention.rs`).

Commits are durable on power loss (`synchronous=FULL`), deleted rows are
zeroed (`secure_delete`), and the file is integrity-checked on open. The
schema version is `PRAGMA user_version`; migrations are embedded,
append-only and each runs in one transaction; a database from a newer build
is refused unchanged. The API is synchronous, one connection, bound
parameters only. Columns, forms and indices: `crates/store/SCHEMA.md`.

In the agent (P1.6.2, `crates/agent/src/alerts.rs`):

- **One owner.** The `alerts` thread opens the store in
  `agent.state_dir` before the pipeline starts and is the only code
  that touches it; a second open of the same directory in the process is
  refused while that thread lives, also after a shutdown that ran out of
  time. Writes, dedupe updates and client reads run there one at a time,
  in submission order, each write one transaction. No lock is held across
  a database call; the consumer and the control thread never wait on it.
- **Bounds.** One request channel: at most 32 queued writes and at most
  8 MiB of their estimated bytes (the alert and its cited events,
  `Event::size_estimate`), at most 4 client reads (each holds its
  channel place until taken and its answer place until the client drops
  it; pages of at most 100 alerts), and one place always free for the
  stop request. A refused write is counted (`alerts.store_refused`) and
  its dedupe entry forgotten, so the next match raises a full alert; a
  refused update is counted only, the next one carries the whole count.
- **Client requests** (for the P5.1.1 handlers): a page of alerts by
  change position, optionally by acknowledgement state, with the next
  position and whether the page reached the latest change; one alert by
  its exact key with its cited events, reopened state and latest 16
  acknowledge or reopen records (and whether older ones exist); an
  acknowledgement that reads the alert back in the same request, so no
  repeat can reopen it in between, and returns the original operator and
  time when it was already acknowledged. The operator comes from the
  connection's peer credentials. An unknown key is a distinct answer, not
  a failure.
- **Failures.** A failed write sends the alert's key back to the
  consumer, which drops its dedupe entry; the first failure after a
  success is logged, later ones counted until a write succeeds. Nothing
  is retried and nothing goes back into the event queue.
- **Health alerts.** A thread that notices a problem (queue loss, a
  refused pack, skipped local rules) sets an atomic flag and wakes the
  consumer once; the consumer stamps the health alert and submits it.
  Queue loss, dropped homes, home read failures and evaluation exhaustion
  have independent one-second gates. Pack, skipped local rule and sensor
  failures are raised whenever set. A gated flag is raised when due or, at
  the latest, when the queue closes at shutdown. Health alerts and their
  gates use `CLOCK_BOOTTIME`, so a suspend counts. Linux sensors must stamp
  `ts_mono_ns` on the same clock for health alerts to order and dedupe
  with their events; P1.3.1 settles the sensor clock, and the health
  clock follows it if it differs. The consumer's timed wait is a relative
  duration on `CLOCK_MONOTONIC` (`Instant`), and the systemd reload
  notification keeps `CLOCK_MONOTONIC`.
- **Degraded mode.** A store that does not open is logged at error level;
  the agent runs without stored alerts and `ctl status` shows
  `alerts.store_available` 0. Detection does not depend on the store.
  Until restart, the consumer counts only complete rule hits and exhausted
  events, without allowlist checks, dedupe or stamping alerts. The main
  thread drains these counts once per second and at shutdown, logging a
  warning only for nonzero activity, without event details. There are no
  stored health alerts or incident changes; alert requests, including
  `alerts.tail`, return `unavailable`.
- **Status.** `alerts.store_available`, the dedupe counters
  (`alerts.raised`, `merged`, `dedupe_evicted`, `dedupe_full`,
  `suppressed`) and the write and read outcomes (`alerts.stored`,
  `store_failed`, `store_refused`, `updated`, `update_stale`,
  `update_failed`, `update_refused`, `unstamped`, `forget_lost`,
  `reads`, `read_refused`, `failed`), and retention (`alerts.pruned`,
  `pruned_capped`, `pruned_incidents`, `pruned_events`, `pruned_audit`,
  `prune_failed`, `store_bytes`), exec hash checks (`alerts.exec_ioc_*`),
  live scans (`alerts.live_*`) and first-seen paths (`alerts.first_seen_*`).
  The optional `rule_health` object sits beside `pipeline`, leaving its
  counters unchanged. It contains four counts since startup as decimal
  strings: `homes_dropped`, `homes_unresolved`, `home_read_failures` and
  `evaluations_exhausted`. Older clients ignore the object. Its absence
  means unreported, not zero. The daemon counts every home lookup once,
  even on refused reloads. Unresolved homes are counted without raising
  an alert. `evaluations_exhausted` counts each input that exhausts a pass
  once, independent of health gates and storage. With storage,
  `alerts.sequence_active` counts live partials. Partial evictions
  (`alerts.sequence_evicted`) share the evaluation health gate;
  lifecycle barrier evictions (`alerts.sequence_barrier_evicted`) do not.
  An optional `rule_health.content` list reports the same publication as
  the pack version: `ioc.lists`, `ioc.sha256`, `ioc.ip`, `ioc.local_skipped`
  and `yara.rules`. Values are decimal strings. It is absent on older agents
  and when no IOC or YARA input was loaded or skipped.
  `rule_health.ip_quality` is a separate list for that generation. It
  reports `ioc.ip.local.{lists,stale,future,undated}` at status time,
  including zeros. Absence means unreported. These are advisory counts
  of local IP lists, not distinct addresses or cumulative errors.
  The CLI and desktop distinguish agent health from live hook and watch
  gauges and cumulative drop reports. Health checks the store, consumer,
  alert service, exec, fork, exit and required capabilities. It does not
  certify TCP or file coverage. Drop counters do not measure current
  attachment or prove complete capture when zero.

## Outputs

Today alerts reach SQLite, socket clients and the desktop session helper.
The service logs diagnostics, not a journal record per alert. Planned
outputs include journald, a JSON lines file, webhooks and email. Each
planned output has a severity threshold. Webhook URLs and mail credentials are secrets: root-only config,
never logged. The JSON lines alert file is `0640` (root and the admin group).
Remote outputs (webhooks, email) redact likely secrets in command lines by
default (for example password and token arguments, credentials in URLs);
the redaction can be turned off per output. Local logs keep full data.

The [session helper](../../crates/ctl/README.md#desktop-notifications)
lists unacknowledged alerts and follows `alerts.tail` independently of
journald and the app. Its minimum severity is **high**. It groups up to
256 pending alerts. Alongside count and highest severity, a batch can show
one fixed reason and a numeric PID if available for a recognized sequence.
No event or rule text is forwarded. An acknowledgement cancels pending
delivery for that alert. Critical batches
request critical urgency. The resume cursor stays behind unsent alerts,
including on notification failure or overflow. Shutdown or EOF during
login or replay retries from that cursor, or lists again if none is safe.

## Filesystem layout on a host

Syte uses the following paths (ADR-0023).

- `/etc/syte/agent.toml`: configuration.
- `/usr/share/syte/rules/`: rule packs shipped with the package, each
  verified against its manifest `pack.manifest` before loading
  ([PACKS.md](PACKS.md)).
- `/var/lib/syte/`: local state database and, on first quarantine,
  the private `quarantine/` vault. Separate pack updates are planned.
- `/etc/syte/rules.d/`: local rules, overrides and IOC lists. Allowlist
  entries live only in the store ([ALLOWLISTS.md](ALLOWLISTS.md)).
- Rule precedence, lowest first: packaged packs, updated packs, local
  overrides.
- `/run/syte/ctl.sock`: control socket.
- Logs: service diagnostics in journald. Per-alert exports are planned.

## Configuration

TOML. One file, `/etc/syte/agent.toml`, sections per component. Every key
has a default, so an empty file is valid. Unknown keys are an error. `ctl
config check` validates before reload. Reload on SIGHUP without dropping
sensors (P1.4.6).

`Config` in `crates/common` (`config.rs`, P1.4.1) holds the types, the
parser and the validation; it does no I/O. The packages install
`packaging/agent.toml` with every key commented out at its default; a test
keeps the file and the defaults equal. A key exists only once a task reads it.
"Reload" says whether a change applies on reload or needs a restart (the
`RELOAD` table in `config.rs`, kept in step with the keys by a test):

| Key | Default | Allowed | Read by | Reload |
|---|---|---|---|---|
| `agent.state_dir` | `/var/lib/syte` | path | store (P1.4.2, P1.6.2) | restart: the store and host id stay open in it |
| `agent.log_level` | `info` | `error`, `warn`, `info`, `debug`, `trace` | logging (P1.4.2) | applied |
| `store.retention_ms` | `7776000000` (90 days) | 1 to 3650 days | store retention (P5.3.3) | restart: the alerts thread takes the limits at start |
| `store.audit_retention_ms` | `31536000000` (365 days) | 1 to 3650 days | store retention (P5.3.3) | restart |
| `store.max_bytes` | `268435456` (256 MiB) | 16 MiB to 64 GiB | store size cap (P5.3.3) | restart |
| `pipeline.queue_capacity` | `16384` events | 1024 to 262144 | pipeline (P1.4.2) | restart: the queue is built once |
| `pipeline.queue_bytes` | `25165824` (24 MiB) | 4 MiB to 256 MiB | pipeline (P1.4.8) | restart: the queue is built once |
| `control.socket_path` | `/run/syte/ctl.sock` | path, at most 107 bytes | control socket (P1.4.4) | restart: bound once |
| `control.admin_group` | `syte` | group name, 1 to 32 bytes | control socket (P1.4.4) | restart: set on the socket when it is bound |
| `control.client_buffer_bytes` | `2097152` (2 MiB) | 1 MiB to 16 MiB | clients (P1.4.4, P1.4.7) | applied to subscribers that attach later |
| `response.mode` | `audit` (ADR-0006) | `off`, `audit`, `protect` | rules, manual worker and lab policy | applied; `protect` permits confirmed manual forwards, rules capped at `audit` |
| `response.pre_exec_list` | `""` (disabled) | empty or one exact SHA-256 list ID starting with `local-`, at most 48 bytes (`a-z`, `0-9`, `-`), ending in a letter or digit; no path or glob | [preexec-lab](RESPONSE.md#experimental-pre-exec-denial) | applied |
| `response.pre_exec_timeout_ms` | `100` | 0 to 250 ms; zero allows immediately | preexec-lab | applied |
| `response.pre_exec_max_bytes` | `67108864` (64 MiB) | 1 to 67108864 bytes; Syte skips larger files | preexec-lab | applied |
| `rules.packaged_dir` | `/usr/share/syte/rules` | path | rule loader (P3.1.6) | applied: re-read on reload |
| `rules.local_dir` | `/etc/syte/rules.d` | path | rule loader (P3.1.6) | applied: re-read on reload |
| `updates.enabled` | `false` | boolean | `ctl update apply --auto` (UPDATES.md) | applied: read by ctl on every run, never by the agent |
| `updates.auto_apply` | `false` | boolean | `ctl update apply --auto` | applied: read by ctl |
| `updates.channel` | `stable` | `stable`, `beta` | `ctl update` | applied: read by ctl |
| `updates.repo` | `tifuck/Syte` | `owner/name` | `ctl update` (GitHub Releases) | applied: read by ctl |
| `updates.base_url` | empty (GitHub) | `https://` or `file:///` URL | `ctl update` (mirror) | applied: read by ctl |
| `updates.public_keys` | `[]` (the built-in release key) | 0 to 2 minisign Ed25519 keys | `ctl update` | applied: read by ctl |

The queue default holds about 16 MiB at about 1 KiB per queued event, a
tenth of the memory budget (PLAN.md section 8); the byte bound binds only
when queued events average more than 1.5 KiB. A client buffer holds at
least one line of the longest size (1 MiB).

- **Errors:** an unknown key or section, a wrong type (a section that is not
  a table included), a value out of range and a duplicate key refuse the
  whole file. The error names the key as a dotted path and its line. It
  never shows the value of a secret key (webhook URLs, mail credentials:
  THREAT-MODEL.md) and never quotes the source line.
- **Values:** paths are absolute, at most 4095 bytes, with no `..`
  component and no control character; they must not overlap where owners
  differ (state directory, socket, packaged and local rules). Integers have
  a minimum and a maximum and reject negatives. Sizes are integer bytes and
  durations integer milliseconds, with the unit in the key name
  (`_bytes`, `_ms`). Booleans are `true` or `false`. Names from a closed
  set are lowercase; an error lists the valid ones.
- **Reading the file** (agent at start and on reload, `ctl config check`;
  one reader for both, `crates/trusted-files`, P1.4.9): check the opened
  file, not the path: a regular file, not a symlink, owned by root or by
  the reader's own effective uid, not writable by group or others, at
  most 64 KiB, UTF-8.
  The agent runs as root, so in production the file must be owned by root;
  the effective uid is accepted so tests and checks run unprivileged on a
  user's own file. Packages install it `0600`, because output sections
  will hold secrets.
- **New keys** arrive with the task that reads them: a new section struct
  with `#[serde(default, deny_unknown_fields)]` and defaults, or a field in
  an existing one, a line in `packaging/agent.toml` and a row in
  `RELOAD`. Adding keys keeps old files valid. Outputs (P5.2.x), FIM,
  scanning and update settings come that way.
- **Reload** (SIGHUP; `systemctl reload` sends it): the main thread reads
  the file again with the start-up checks and parser. A file that cannot
  be read, is invalid or unsafe, was removed since the agent read it, or
  whose reloadable paths overlap the running value of a restart-only path
  leaves the reporting policy unchanged. The [lab responder](RESPONSE.md#arming-and-opt-out)
  must not rearm on refusal. One error line names the file, key and line
  (the text `--check-config` prints), and `ctl status` counts it
  (`config.reload_failures`, `config.last_reload_failed`). Once the rule
  generation also passes ("Loading detection content"), every reloadable
  key takes the file's value at once, each change logged
  with old and new value, and every restart-only key keeps its start-up
  value with a warning that names it. The running configuration is always
  last accepted file's reloadable keys plus the start-up values of the
  others, held in one shared handle later consumers read. Values of secret
  keys are never logged. Sensors, the queue, the consumer and the control
  thread keep running; signals during a reload cause one more reload at
  most. A removed file keeps the configuration the agent has (more likely
  an accident or tampering than a wish for defaults; an empty file gives
  the defaults); an agent that started without a file stays on the
  defaults. The agent sends `RELOADING=1` (with `MONOTONIC_USEC=`) and
  `READY=1` with a status text saying whether the reload applied.
  `ctl status` also shows `config.reloads` and `config.loaded_unix_s`.
