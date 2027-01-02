# Architecture overview

This document combines implemented paths with target designs. For the
current Linux preview, see [what works](../status/README.md).

## Components

| Component | Crate / dir | Runs as | Role |
|---|---|---|---|
| Agent daemon | `crates/agent` | root, systemd service | Wires everything below; one per host |
| Linux sensors | `crates/sensor-linux`, `crates/sensor-linux-ebpf` | inside agent | Collect raw telemetry, enrich, emit events |
| Detection engine | `crates/engine` | inside agent | Process tree, behavior rules and sequences, IOC, YARA-X, alerts and incident grouping |
| Response | `crates/response` | manual worker in agent | Check and execute confirmed local root requests only |
| Local store | `crates/store` | inside agent | SQLite: alerts with event context, incidents, first-seen paths, allowlists and action audit |
| Shared types | `crates/common` | library | Event schema, IPC messages, config, ids, errors; the platform boundary: sensor and response traits and types, provenance (P1.2.4) |
| Trusted files | `crates/trusted-files` | library, in agent and ctl | Unix files the agent trusts, read with owner, mode and type checks: the `agent.toml` reader (P1.4.9) |
| CLI | `crates/ctl` | admin group (read-only) or root (changes) | Local control over the unix control socket |
| Session helper | `crates/ctl` (`syte-session`) | graphical user, user unit or XDG autostart | Desktop notifications from committed alerts; top bar Watcher status indicator (StatusNotifierItem, P10.3.1) |
| Desktop app | `crates/desktop` | the user, unprivileged | Read-only views through `syte-ctl`; the optional desktop bundle includes the agent (ADR-0017) |
| Detection content | `rules/` | data | Behavior rules, YARA rules, IOC lists, FIM watchlists |

## Data flow on one host

**Linux event path.** When attached, the process hooks report exec, fork,
exit and outbound TCP attempts. The [socket monitor](LINUX-SENSORS.md#socket-monitor)
adds TCP listen, accept and close events. [PAM reports](LINUX-SENSORS.md#auth-sensor)
require separate consent. File notifications cover selected paths.
Events that reach the consumer update the process tree and tap, then feed
single-event and bounded sequence rules. Matches can produce alerts for
the local store. This path never takes action, even in `protect` mode.
The portable build requires a separate [manual request](RESPONSE.md) to
reach an executor. Sampled holders and recent packet and flow histories
never feed detection. The [network audit detector](DETECTION.md#network-audit)
uses live socket and DNS evidence, not client pages. A separate baseline
opt-in compares verified callers with earlier local observations; it never
uses absent measurements as zero.

**Target design.** The diagram includes proposed sources, enrichment and
outputs. It is not a list of active sensors or delivery guarantees.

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

- One daemon process. Dedicated OS threads poll the eBPF rings and the
  fanotify notification group. Optional home watches use a separate inotify
  sensor. An opt-in UDP worker uses `AF_PACKET` for bounded observations
  and optional DNS parsing. Only the [preexec-lab experiment](RESPONSE.md#experimental-pre-exec-denial)
  adds a separate permission responder and analysis worker.
- With `network_monitor`, `network-feed` joins socket records to stamped
  event IDs and verified image IDs. Its bounded inputs hold 512 facts and
  1,024 event notes. The `network` worker accepts up to 256 queued inputs,
  keeps a journal and traffic windows, and offers live evidence to the
  consumer and retained records to `alerts` on separate bounded queues.
  `network_packets` separately enables host packet header counts and raw
  socket events. Packet observations alone do not identify a process.
  The optional context loader reads local files off the event path.
- No async runtime (ADR-0020). One `control` thread serves the control
  socket with a `poll(2)` loop over the listening socket, the client
  sockets (non-blocking) and an `eventfd` for wake-ups; it sleeps until
  the nearest client deadline or a wake-up. The pipeline (P1.4.2) uses
  threads, a mutex and condition variables; the `events.tail` tap feeds
  the control thread from the consumer thread without blocking. Update
  checks run in `syte-ctl`, not an agent thread. A runtime needs a new ADR.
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
  waiting for shutdown or reload, with a one-second deadline to report
  delivery failures or aggregate activity without a store. A one-shot
  `process-seed` worker waits for exec attachment before reading `/proc`.
  The consumer does not poll for it. While exits need reclamation the
  consumer wakes after at most 1 s of idle time to expire records on
  `CLOCK_BOOTTIME`. An earlier health gate wins (section "Local storage").
  With no pending work or deadline the consumer waits indefinitely.
- Signals: SIGTERM and SIGINT shut down; SIGHUP reloads the
  configuration (P1.4.6): the `signals` thread only forwards the request,
  the main thread performs the reload (section "Configuration") and goes
  back to waiting. Shutdown stops scan admission and waits at most 1 s for
  the scanner before draining the pipeline. It cancels seeding, stops the
  sensors and closes the queue. The consumer seals the scan inbox before
  its final drain and flushes outstanding health flags. Late findings are
  refused. If the consumer fails or times out, the daemon counts any
  findings it removes from the inbox as lost.
  The pipeline joins the seed worker last, with no extra time for blocked
  I/O. The daemon then removes the control socket, attempts to send
  `end` (`shutdown`) and closes connections. It attempts to drain pending
  writes and close the store within `SHUTDOWN_DEADLINE` (5 s), of which the
  `alerts` thread keeps the last 1 s (`SHUTDOWN_RESERVE`); a thread still
  running then is logged and the process exits anyway with code 1 (a hung
  agent protects nothing; systemd restarts it). A clean stop does not
  guarantee every write succeeded. Exit codes: 0 clean, 1
  unclean, 2 usage, 3 configuration refused, 4 startup error (including
  another agent on the control socket).
- A sensor that returns an error or panics (caught at its thread) is
  recorded with the kinds it no longer covers; the others keep running.
  A sensor failure alone does not restart the agent. A service restart
  repeats the initial namespace checks and capability probe (P1.4.3).
- After exec, `exec-ioc` at nice 10 hashes a verified executable. A separate
  bounded `live-scan` worker handles YARA-X on pinned descriptors and
  [watched-file checks](DETECTION.md#content-scanning-and-updates).
  Neither delays the sensor or consumer. Archive unpacking and optional
  `clamd` requests are planned.
- Idle CPU and I/O priorities and battery or load throttling are design
  goals for scheduled scans (P3.3.6), not guarantees of the live workers.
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
- `host_id`: UUID loaded or created in the state directory at agent startup.
- `ts_mono_ns` (ordering) and `ts_wall` (display).
- `kind`: `process.exec`, `process.exit`, `file.write_close`, `net.connect`,
  `alert.raise`, ...
- `proc`: optional process key with an optional snapshot (see below).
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
Its single guard remembers up to 16384 live keys outside the byte budget.
Lifecycle events and snapshots block seeds even after eviction or refusal.
A key alone on another event blocks only a seed at or before that event;
a later seed cannot supply an earlier event's executable. Overflow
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

The live exec snapshot can include parent key, process name, exe path and
file id, credentials, kernel session id, tty and cgroup id. The payload
can include bounded argv, standard stream types, fileless evidence and
capabilities. Linux live exec does not supply cwd, environment, login
origin IP or container identity. Missing fields are unknown. When the
snapshot lacks a verified `exe`, the optional `requested_path` is only an
unverified filename. Rules can read it only on the exec event. Later
content checks do not rewrite the event.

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
- Schema kinds by domain: `process` (`exec`, `fork`, `exit`, `cred_change`,
  `rename`, `ptrace`, `vm_write`, `memfd_create`), `file` (`create`,
  `write_close`, `rename_to`, `delete`, `attr_change`, `sensitive_read`),
  `net` (`connect`, `accept`, `listen`, `close`, `raw_socket`, `promisc`),
  `auth` (`login`, `sudo`, `su`), `kernel` (`module_load`,
  `module_unload`, `bpf_load`, `kexec_load`, `mount`) and `alert.raise`.
  A payload type in the schema does not imply a live Linux source.
- `file.rename_to` is one event: the destination in `path` and `id`, as
  for the other file kinds, and the source in `from`. Fileless execution is
  a `fileless` flag (`memfd` or `deleted`) on `process.exec`, not a kind.
  The sensor needs an unlinked image at exec and verified enrichment;
  absence of the flag is not proof of a disk-backed executable.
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
  files, connections, the second process of the event). The store keeps
  the supplied cited events, not a full process tree. A committed dedupe
  update advances count and last seen without replacing the original
  evidence (DETECTION.md, alert model). An alert is an `alert.raise` event,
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
  These are schema values for the proposed resolver (P3.6.2). Sampled
  package metadata is not a provenance verdict in the tree or alerts.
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

- The portable install enables the system service. It is ordered before
  `systemd-user-sessions.service`; failure does not block login. Restart
  policy excludes usage and configuration errors and has a start limit.
  Opening a client does not start the agent.
- The [portable test installer](../../packaging/README.md#portable-linux-test-bundle)
  stages before stopping the old service. It owns one boot link, not all
  links to the unit. When agent bytes change, it saves existing SQLite
  originals and activates on copies. The [upgrade interlocks](UPDATES.md#transactional-upgrade)
  block store open during the file switch and manual response through
  activation. The startup gate checks selected signals only. Rollback is
  best effort and does not undo host actions.
- `ctl`, the session helper and the desktop app are clients. Closing
  them does not stop monitoring. The [desktop list pager](../../crates/desktop/ui/README.md#list-pages)
  partitions the already loaded records in the window. Resize and page turns
  never request another agent batch or widen the read bounds. The desktop
  presents the alert window limit beside alert results. Opening the process
  map or monitoring details reveals data from the same snapshot.
- [Desktop acknowledgement](DESKTOP-ACK.md) proposes a separately supervised
  [desktop-only helper](../decisions/0022-desktop-ack-helper.md) for one
  polkit-authorized change. Neither service activates or depends on the
  other. Socket roles are unchanged; the window remains read-only.
- Alert writes do not require a connected client. Committed alerts still
  unacknowledged remain available for catch-up across disconnects and agent
  restarts on the same store. A refused write or a change that never
  committed has no replay position.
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
- `ctl` exits 3 with the socket path when the agent is not running
  (P1.4.4). `ctl events tail --reconnect` and `ctl alerts tail
  --reconnect` (P1.4.7) subscribe again after a shutdown, a lost
  connection or `busy`, with a backoff of 0.1 s doubling to 5 s; the
  first contact, a denied socket, protocol errors and `too_slow` exit
  as without the option, and no request that changes something is
  retried. `alerts tail` resumes from its checkpoint (`--since`): the
  agent replays the latest retained states changed after it, then
  streams live changes. `events tail` compares the boot id and
  `next_event_id` of the new acknowledgement with the last event and
  names the ids not received; within one agent run and without a kind
  filter it bounds their number from above, never exactly, since behavior
  and health alerts share the counter but never reach `events.tail`
  (crates/ctl/README.md).
- On `lost`, `ctl alerts tail` keeps its checkpoint before the first
  gap. A reconnect or a fresh list from there can repeat rows; replace
  them by alert key. The store is not a change log. Intermediate states
  can be superseded, pruning sends no deletion notice and a cursor does
  not identify the database. Events are never replayed.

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
  pipeline counters, namespace checks and optional `coverage` with monitor
  settings, observed checks, delivery evidence and the latest manual scan
  summary when available), `events.tail` (live
  events, optional kind filter, no replay), `alerts.list` (stored alerts
  changed after an opaque cursor, in increasing change position, not event
  time, pages of at most 1000, optionally only acknowledged or only
  unacknowledged ones, including those raised while no client was
  connected; an alert changed again is sent again at its later position,
  also within one page, and clients keep the latest line per alert;
  `end` carries the cursor to continue from, which never moves back),
  `alerts.get` (one alert with its state, its latest 16 acknowledgement
  or reopen records in audit order, whether older ones exist, and the
  cited events the store holds),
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
  client never drops the conditions or retries without them) and
  `alerts.tail` (committed alert changes with optional catch-up from a
  cursor, `unavailable` without the store or feed).
- `processes.list`, `rules.list`, `config.show` and `observations` (read
  role) each return one bounded projection. The process view contains up
  to 512 observed live records, not a host census. Rule pages contain
  metadata for up to 64 rules per `offset` (`next_offset` or `null`),
  not expressions. `config.show` omits paths, group names and monitor
  switches; see `status` for packet and home settings, `network.list` for
  socket coverage. The `observe` thread rotates [windows of live keys](LINUX-SENSORS.md#on-demand-console-observations-p1015)
  beyond the public process page on demand, shared across clients.
  It starts a sample at most once
  per 5 s with a 2 s deadline. The control thread waits only until that
  deadline and does not sample `/proc` itself. A sample carries `boot_id`,
  `observed_ns` (BOOTTIME), `age_ns`, `stale` (a refresh failed or
  older than 10 s), `eligible` and `offered` counts and the process and
  socket gap counts as two separate groups. `incomplete` flags gaps or
  cuts. Optional `session_leader`, `net_namespace`, `executable.package`,
  `executable.package_checksum` and socket `tcp_state` describe the sample
  only. The agent does not join socket holders to events. Optional
  `tcp_flows` and `udp_activity` are separate [recent histories](LINUX-SENSORS.md#recent-network-activity)
  of up to 64 entries each, newest first, not restricted to sampled keys.
  To fit one line the agent drops older history before holders and sets
  `incomplete`. Missing values are unknown, not necessarily a gap. Without a
  sample the answer is `unavailable`, never an empty sample. See the
  [CLI contract](../../crates/ctl/README.md#process-observations).
- `network.list` (read role, v1) returns a single `network` page, including
  policy, checks, gaps and both clocks. Off at startup returns generation
  zero, `coverage.enabled=false`, no evidence or continuation, no measured
  loss counts and `gaps.cursor_lost` if a cursor was supplied. Accepted
  opt-ins can show `restart_required` without starting collection. An
  enabled run missing its worker returns `unavailable`, not a disabled
  page. An older agent can return `unknown_request`.
  `limit` (1–64, default 64) pages records only, newest admissions first.
  Pass the exclusive `next_before` as `before`, never a record sequence.
  With a history reader this reads the store, not a union with memory.
  Without one the journal can still supply records; check `network_history`
  for `store_incomplete`. A busy or timed-out reader is not an empty
  history. Restart without a cursor on `gaps.cursor_lost`. Discard prior
  results on boot or generation change, pause, disable or access loss.
  Pages are not atomic.
  `CLOCK_BOOTTIME` times compare within one agent boot only. Wall times
  are Unix nanoseconds; do not infer durations from them. See the
  [CLI contract](../../crates/ctl/README.md#network-evidence).
  - `traffic`, `totals`, `dns` and `activity` each have their own limit of
    64 entries and do not page. Never sum across requests. `traffic` shows
    completed one-second operation buckets or linked TCP counter intervals
    ending in the last minute. Keep socket, peer source, caller, direction
    and measurement basis separate. Rates use actual interval lengths.
  - `totals`, when reported, accumulate measured bytes in the current
    accounting scope, including the unfinished second. Groups span peers
    but separate protocol, socket namespace, source, caller and image.
    `since` dates the scope, `last` the latest included observation.
    This is neither a login session nor lifetime traffic. Missing directions
    are unknown; a missing list is unavailable, an empty list means no
    measurements reported. Counter deltas stay unassigned. Eviction,
    saturation or an [unmeasured TCP direction](LINUX-SENSORS.md#socket-monitor)
    can mark participating subtotals incomplete. Even without the flag,
    sampled caller bytes are lower bounds. Check `gaps.traffic` separately.
  - Optional `packets` is one current host window, independent of the record
    cursor and of socket-byte accounting. Up to 64 groups separate peer address,
    interface, observed direction, IP protocol and ICMP type/code where
    applicable. UDP requires the separate UDP opt-in. The window expires
    at the earlier of 60 seconds from start and five seconds after its last
    check. An absent or expired window is not a measured zero. Kernel drops,
    rejected packets or omitted groups mark it degraded; even a live window
    cannot prove wire totals or delivery.
  - `context` labels record peers at read time, not as of the event.
    [DNS](LINUX-SENSORS.md#dns-evidence) and [Activity](DETECTION.md#network-audit)
    are transient. The server rechecks scope, packet and context generations
    and applicable deadlines before sending queued pages. Bytes already
    delivered cannot be recalled.
- `scan` (change role, P3.3.8): the `scan` thread scans one file or
  directory with the published IOC and YARA content, one scan at a time,
  at nice 10, without following symlinks below the requested path's parent
  or crossing file systems, within
  bounds on file size, time, entries, depth and bytes. The control thread
  waits for it without reading further requests, then writes one
  `scan_file` line per entry, a `scan` summary and `end`. The summary
  distinguishes completed checks from gaps and counts findings queued and
  dropped. A drop leaves the match visible but the scan incomplete. A queued
  finding is not proof of a committed alert. See the
  [CLI contract](../../crates/ctl/README.md#scan).
- `incidents.list` and `incidents.show` (read role, P5.1.6) each
  return one line through the same store queue: `incidents`, a page of
  at most 100 incidents changed after an optional `since` cursor (the
  cursor of `alerts.list`: both share one change counter), oldest change
  first, with `cursor` to continue from and `more` when the page is
  full; `incident`, one incident by id (the key of the alert that opened
  it) with the keys of its alerts, at most 64, or `not_found`. Rows carry
  state, severity, times, root and session process keys and a count of
  retained alert links, possibly zero.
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
  never raw targets, operator identities, receipt links or arbitrary
  details. These are audit records, not live state or proof of recovery
  eligibility. See the [CLI examples](../../crates/ctl/README.md#stored-allowlist-and-action-history).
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
  again). `unavailable`: the agent cannot serve or finish the request
  in this build or state. `busy` can mean a capacity limit or a timeout
  after submission. Neither code proves a change did not take effect.
  For an unconfirmed manual apply, check `syte-ctl actions list` and
  actual host state; never retry automatically. `internal` indicates an
  unexpected agent failure. Requests are answered in order, never
  interleaved; clients may pipeline. An unknown request type gets
  `unknown_request` and the connection stays usable.
- Connection errors are the only lines without an id: `malformed` for a
  line without a readable header or id, or over the limit, and `busy` for
  a connection over the client limit (sent at accept, before any
  request). The agent closes the connection after one. A timeout or
  disconnect can leave a request without a final reply.
- On shutdown the agent queues `end` with reason `shutdown` for streams,
  pending alert answers and scans, even if results are incomplete. For a
  pending manual request it queues `unavailable` with outcome unknown.
  Other pending requests can close without a reply. The shutdown deadline
  limits flushing; a missing reply does not prove a request was not served.
- A subscription takes its connection over (the last request on it). Its
  first line is `subscribed`, sent once the stream is live, before any
  item: the agent's boot id and, for `events.tail`, `next_event_id`:
  the filter applies to stamped events from that id onward. Events lost
  before stamping have no id and are not counted by subscriber `lost`.
  `alerts.tail` carries the live boundary as `cursor`: the store's
  last change when the `alerts` thread attached the subscriber. With
  `since`, retained states through the boundary are replayed first;
  a client resumes from `since` or its last safe cursor. A `since` past
  the boundary is refused with `invalid_request`. A refused subscription
  gets an `error` line instead. The agent sends `lost` with a count of
  dropped stream items and `end` with a reason (`complete`, `too_slow`,
  `shutdown`). After lost alerts, a client lists again from the last
  cursor before the first loss. `ctl` tolerates a missing `subscribed`
  only for `events.tail`. For `alerts.tail`, it requires `subscribed`
  with a cursor before accepting alert items.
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
  of further requests. Alert requests reach the store through the
  `alerts` thread (section "Local storage").

## Pipeline and efficiency rules

- **Bounded queues:** sensor queue overflow can evict lower-priority events
  or refuse a send. Loss is counted and sets a health flag. The pipeline
  (P1.4.2) has one queue for all sensors, at most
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
  Alert-priority entries cannot be evicted. Alert writes use a separate
  bounded queue and can be refused.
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
- **Verdict cache:** exec checks cache digests by file identity and look
  them up in the active IOC lists. Reusing a clean live YARA result
  requires the same digest and rule set.
- **Package checks:** sampled dpkg checksum agreement does not bypass
  scans or confer trust. Full package verification is planned (P3.4.3, P3.6.2).
- **Indexed dispatch:** rules are indexed by event kind and matched via
  compiled multi-pattern matchers (P3.1.3).
- **Risk-gated escalation:** a risk threshold for deeper checks is a
  design proposal (P6.6.1), not a gate on the live content checks.

## First-run onboarding and updates

- **Startup:** the daemon validates configuration, loads detection
  content, establishes host and boot identities, attempts to open the
  store and probes capabilities and namespaces. The default mode is
  `audit`. A bounded process walk can seed lineage after exec attachment.
  First-seen learning starts with the first stored executable observation;
  new verified paths learned during the 24-hour window do not signal
  first use. This is not a scan of running binaries or libraries, an
  automatic quick scan or a persistent file integrity baseline.
- **First-run checks:** inspect `syte-ctl status` for the loaded pack,
  active hooks, watches, losses and store counters. Confirm read access
  with `syte-ctl alerts list --limit 1`. Service readiness alone is not
  evidence of coverage.
- **Updates:** [signed whole-bundle updates](UPDATES.md) include the pack.
  Independent pack distribution is a separate design (ADR-0012).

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
(P1.4.5). The event queue and process tree stay in memory. First-seen
paths, for example, can cause writes even when no alert is raised.

- `alerts`, `events`, `alert_events`: alerts with bounded evidence and
  supplied event context. Dedupe updates change count and last seen in
  the stored event and its columns together. Each insert, update and
  acknowledgement takes a change position from `alert_change_counter`.
  Catch-up selects the latest retained state, not each transition.
- `incidents`, `incident_alerts`: grouping by process tree or login
  session is written separately after the alert commits. Links can lag
  or be lost. Incident and alert pages share a change counter but must
  be read separately ([INCIDENTS.md](INCIDENTS.md), P3.2.2).
- Planned `fim_baseline`: path, hash, size, mode, owner, group, xattrs,
  mtime, ctime, package owner, class. The current digest history lives
  only in the scanner's memory; integrity alerts use normal alert storage.
- `first_seen`: executable paths (P3.6.1), bounded and never pruned.
  Separate opt-in `process_dest` rows summarize verified caller images by
  minute, peer addresses, service ports and available traffic measurements.
  These [baselines](../../crates/store/src/baselines.rs) use the network
  history age limit but not its record cursor or DNS names. Capacity or
  partial observations can prevent a comparison. Parent-child pairs, SSH
  origins and sudo users are planned.
- `network_history` (migration 6): optional [socket records](../../crates/store/README.md#network-history)
  across agent runs with an independent cursor. Memory alone keeps up to
  1,024 records for at most five minutes. Disk keeps at most 1,024 records
  and 512 KiB of JSON (2 KiB each). Configured wall-clock age is a ceiling,
  not a promise. No DNS rows, packet history, context, activity or aggregate
  totals. Scope cuts hide earlier records for the run. Reads exclude future,
  expired and disallowed rows. Maintenance prunes them, clearing history
  when disabled. This is not secure erasure and does not delete alerts.
  - Keep TCP transitions with their original counters, not transfer samples.
    For up to 256 UDP streams keep at most four eligible uncited operations
    per second from first admission. Group only matching socket, endpoints,
    direction, peer source, caller, image and measurement fields. No grouping
    without socket or peer provenance or for delays of a second or more.
    Coalescing omits repeats, never sums them or reduces live accounting.
  - After sampling, admit up to 64 UDP operations per boot-clock second.
    Reserve 64 of 256 queue slots for transitions. During rotation protect
    up to 64 transitions against UDP operations. Expiry and alert pressure
    still apply. The writer yields to alerts and normally appends at most
    64 rows every 200 ms. Count budget refusals, expired tickets, failed
    writes and sacrifices to alerts in `gaps.store`, not coalesced repeats.
    Logs report omitted repeats without peers. History admission must leave
    2 MiB for alerts plus 64 KiB for acknowledgements; pressure can clear
    the entire history.
- `scan_history`, `scan_findings`: reserved schema. On-demand results go
  to the caller; committed scan alerts use normal alert storage.
- Planned `quarantine` index. Manual quarantine uses a private metadata
  file and the original audit row, not a browsable inventory.
- `allowlists`: entries with scope, expiry and who added them
  ([ALLOWLISTS.md](ALLOWLISTS.md)).
- `action_audit`: manual previews, refusals, intents and outcomes alongside
  other audited changes (P4.1.3).

**Alert retention and admission.** The `alerts` thread uses
[`prune_acknowledged` and bounded writes](../../crates/store/README.md#retention).
Unlike the legacy `prune` API, both protect unacknowledged alerts.

- `store.max_bytes` measures SQLite pages in use across the database,
  excluding free pages and the WAL. It is not a disk quota. Alert inserts
  and applied repeats must leave 64 KiB of acknowledgement headroom. If
  needed, one bounded pass reclaims space from the least recently changed
  acknowledged alerts, regardless of age or incident. The write, evidence,
  any reopen audit, cursor advance and removals commit together or roll
  back together. Other writes can still take the store over budget.
- Maintenance runs at startup, then normally every minute. A batch with
  more work schedules another pass after 100 ms. A capacity refusal brings
  the next pass forward, at most once between successful alert writes. It
  does not lower the size threshold.
- A batch removes up to 256 alerts acknowledged longer ago than
  `store.retention_ms` unless held by open incidents, 256 eligible audit
  records and 256 acknowledged alerts by size while above `store.max_bytes`.
  `alerts.pruned_capped` includes committed admission removals reported by
  the next successful batch. The first in a series of batches reporting size
  removals signals `agent:store-capped`; a refusal alone does not.
- Pruning removes alert links, events no other alert cites and an incident
  if already closed when its last link goes. An open incident can lose
  every link and stay empty even after closure. Pruning publishes no
  deletion or change position.
- Audit records become eligible after `store.audit_retention_ms` if no
  stored alert holds them. Unresolved intents and reversible receipts
  have [additional protections](../../crates/store/README.md#retention).
- New databases use incremental auto-vacuum: each run can return up to
  1024 free pages (4 MiB at the default page size). Older stores without
  auto-vacuum reuse free pages without shrinking the file.
- `quick_check` on open and incident recovery can scan the database.
  The pruning target does not bound startup time.

SQLite syncs the WAL on commit (`synchronous=FULL`). `secure_delete`
reduces deleted data left in pages but does not guarantee erasure. The
schema version is `PRAGMA user_version`. Migrations are embedded and
append-only; each runs in one transaction. The store refuses a schema
newer than its last known migration without modifying the database. It
does not compare agent build versions. The API is synchronous, one
connection, bound parameters only. Columns, forms and indices:
`crates/store/SCHEMA.md`.

In the agent (P1.6.2, `crates/agent/src/alerts.rs`):

- **One owner.** Before starting the pipeline, `AlertService::start`
  opens the store in `agent.state_dir`, loads first-seen paths, refreshes
  allowlists and attempts incident recovery. It then hands the connection
  to the `alerts` thread. A second service in the process cannot claim
  that directory while the thread lives. Only the owner performs SQLite
  calls; the consumer and control threads do not block on them.
- **Bounds.** One request channel admits at most 32 queued writes with
  an 8 MiB estimated byte budget shared with first-seen batches, and at
  most four ordinary client requests. Manual finalization and shutdown
  have separate reserved places. Refused inserts (`alerts.store_refused`)
  drop the dedupe entry. A refused update (`alerts.update_refused`) is
  counted; a later update can carry the cumulative count.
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
- **Write attempts.** Acquiring the alert insert/update lock has a 200 ms
  busy timeout. A network history writer does not wait for another writer.
  These are not I/O deadlines. On capacity refusal, reclaiming socket
  history allows one immediate retry before reporting a failed attempt
  (`alerts.store_failed` or `alerts.update_failed`). For transient SQLite
  busy, locked, I/O or full errors and selected transient system I/O errors,
  the worker can retry the same transaction twice in place, 10 ms apart.
  Retries require an estimate of at most 2 MiB, less than 1 s since the
  first attempt (including suspend) and an alert service not stopping.
  These bounds limit starts, not SQLite call duration. A remaining capacity
  refusal, invalid evidence or a missing key is final. Incident writes and
  audit finalization have separate retry policies; no action is replayed.
- **Dedupe after failure.** A terminal insert failure or missing repeat
  target sends the key back for the consumer to forget, subject to a
  bounded feedback queue (`alerts.forget_lost`). Other failed repeats keep
  the key so a later match can supply the cumulative count.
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
- **Degraded mode.** A failure to start the alert service is logged.
  `alerts.store_available` is 0. Event evaluation, sequence correlation
  and content checks can continue, but there is no first-seen signal,
  allowlist suppression, alert dedupe, persistent alert or incident feed.
  The main thread logs nonzero match and exhaustion counts without event
  details. Alert requests, including `alerts.tail`, return `unavailable`.
  Restart is required to try opening the store again.
- **Delivery.** `alerts.store_available` 1 means the service started, not
  that a write succeeded or the worker is still healthy (`alerts.failed`).
  `syte-ctl status --json` reports `coverage.delivery` for this run only.
  The agent withholds the sample (`null`, unknown) if it detects a
  concurrent failure or recovery, even if both occur during one read.
  Pipeline counters and delivery evidence are not an atomic snapshot:
  the writer increments `alerts.stored` or `alerts.updated` before it
  publishes the change, groups incidents and records the verified write.
  An unresolved failure sets `degraded`; `episodes` counts transitions
  into failure, logged independently of the alert feed. `retries` counts
  alert and incident retry attempts. `losses` counts known gaps, not
  distinct alerts: missed matches without a store, scan inbox refusals or
  abandoned findings, unstamped alerts, queue refusals, terminal write
  failures, lost dedupe feedback, discarded incident changes and failed
  publications or drops per alert subscriber.
  Neither a transient failure alone nor normal retention counts as a loss.
- **Recovery.** `last_write_age_s` measures seconds including suspend since
  the last committed alert insert or applied repeat in this run. Only such
  a write can clear `degraded`, and not if a newer failure intervened.
  Reads, acknowledgements, stale repeats and successful pruning do not
  count. `over_budget` compares the last successful prune's live bytes
  (`alerts.store_bytes`) with `store.max_bytes`, not projected growth from
  a rolled-back write. Admission can fail with `over_budget=false`. A true
  value keeps the delivery check degraded until remeasured within budget,
  even after a successful write. Recovery does not erase earlier losses.
- **Status.** Counters cover dedupe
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
  In this source, `health ok` in `syte-ctl status` requires live core
  checks including process and TCP hooks, system watches, detector and worker
  evidence, loss checks, store and delivery. A quiet store with no verified
  write is unknown, not healthy. Optional checks such as `delivery_history`,
  monitor coverage and the last manual scan can still report gaps. Missing
  coverage on an older agent is unknown; checking status does not trigger
  a write or scan. See [audit coverage](../../crates/agent/README.md#check-audit-coverage).

**Optional network checks.** `network.list` distinguishes TCP state,
listen and accept, UDP socket hooks, accounting, DNS packet and requester
coverage, context, approved indicators, detection and retained reads.
Socket and DNS source ages date admission to the worker queue, not
receipt by a client. A detector poll is a heartbeat, not a match. A
history read dates neither a write nor a purge. The detector and history
checks can become unknown after five seconds without a poll or read.
`status` can report output checks even when a history read fails. A failed
purge degrades `network_history` until maintenance succeeds. With history
off or paused, `network_purge` reports the failure separately without
reenabling reads or counting an invented row loss.

- `status` and `network.list` report TCP state hook health under
  `network_monitor`. `network.socket.delivered` counts socket records sent
  to the feed. `network.socket.lost` aggregates known tracking, ring, field
  and delivery gaps, not packet drops. `network.socket.udp_excluded` counts
  excluded operations and unsupported endpoints separately. An excluded
  worker can leave a tracking gap. `alerts.network_observed` and
  `alerts.network_lost` concern detector inputs and gaps. `alerts.network_stored`
  and `alerts.network_store_lost` concern history, not alert commits.
- `network.list` reports `network_auth` in `coverage.checks`, not as a
  separate policy bit. With a network worker, `status` includes the same
  check. Only a verified report admitted to the queue less than five
  boot-clock seconds ago in this scope can show `live` and a success age.
  Waiting or idle is `unknown`, not evidence of no authentication. A full
  queue is `degraded`; unavailable structured data, a stopped reader or a
  missing detector can give `unavailable`. A changed check or expired age
  revokes queued pages. The check carries no reporter or session details.
  When registered, the sensor also appears in `status`:
  `seen`, `filtered`, `sent` and `dropped` count reader and queue outcomes,
  not logins. Neither registration nor zero drops proves that the journal
  supplies the required fields.
- Compare like scopes only. Page gaps distinguish tracking, ring, invalid
  data, queues, history, traffic, DNS, store and activity. Counts can overlap
  or saturate. An absent count is unknown. Zero reported losses or `live`
  does not prove complete collection. See [packet losses](LINUX-SENSORS.md#udp-gaps)
  separately.

## Last successful checks

`coverage.checks[].last_success_age_s` dates the operation below, not an
event. Ages are whole seconds at the status snapshot, capped at `u32::MAX`.
Missing means unknown, not zero. Reading status never records a success.
The snapshot is not atomic: read `state`, `reason` and losses separately.
A batch timestamp means at least one success in that scope, not that all
items succeeded. A later failure can leave an earlier success visible.
Restart discards all check history.

Ages use `CLOCK_BOOTTIME` (including suspend) except for uptime, manual
scan completion and observation publication, which use `Instant` on Linux
(excluding suspend). Do not bound BOOTTIME ages by agent uptime.

**Current generation.** Startup and each accepted reload publish a new
configuration and rule generation. Detector and manual scan ages start
unknown. Late results from the old generation cannot update the new one.
A refused reload preserves history. A completed detector check counts on
a hit or miss, not on load. Cumulative digest counts do not establish
a check: `exec_ioc_checks` and `live_file_checks` can still report
`unknown` with an age.

| Check | What succeeded |
|---|---|
| `configuration`, `rule_pack` | The configuration was published. The pack age also requires a verified pack. Reload samples both times before the swap. |
| `ip_list_dates` | All loaded local IP lists (at least one, even if empty) had current dates at load. Status reassesses dates without resetting this age. |
| `behavior_rules` | An enabled rule or sequence step ran without exhausting a pass or evicting a sequence partial on that input. |
| `ioc_ip` | A behavior pass looked up a valid peer in a nonempty IP set, including for sequence grouping. |
| `ioc_sha256` | A verified digest was checked against a nonempty SHA-256 set. Manual scans require `ioc_check=checked`. |
| `yara` | A scan with public YARA rules returned a verified clean or matched verdict. |
| `exec_ioc_checks` | A post-exec SHA-256 lookup completed. |
| `live_file_checks` | A watched-file SHA-256 lookup (including Downloads) or a live public YARA scan (including post-exec) completed. |
| `detectors` | At least one applicable behavior or content check ran, not necessarily all of them. |
| `scan_worker`, `last_scan` | A complete manual scan, with or without matches. Partial scans and restore rescans do not count. |

**Same agent run.** These checks survive reloads.

| Check | What succeeded |
|---|---|
| `probes` | Required startup probes passed with an uncut report. Uptime bounds their age. |
| `process_exec`, `process_fork`, `process_exit`, `tcp_connect` | The queue admitted an event of that kind. Later eviction is possible. A connect is an attempt. |
| `tcp_flows` | The reader retained a new establishment or close transition, including an explicit failed connection. |
| `consumer` | The consumer finished a nonempty batch of stamped events (up to 64), not an idle wake. |
| `process_tree` | After seeding, a complete, untruncated page with changed live process keys was published. Skipped identities or unresolved seed parents prevent this age. |
| `observations` | A complete process sample was published, not necessarily the latest sample. |
| `udp_monitor` | Local addresses were revalidated and socket statistics read, even without traffic. |
| `dns_queries` | A revalidated batch added a parsed outbound question to the worker’s history. |
| `ld_so_preload`, `shell_startup` | The same marked `/etc` directory was identified again. Both share one age. |
| `cron_d`, `profile_d`, `systemd_system` | The same marked directory was identified again, independently per root. |
| `scan_downloads`, `watch_user_persistence` | A complete, stable account refresh found eligible homes. Every expected directory for that option was already marked and its entire path revalidated. |
| `first_seen` | A verified executable path was already known or the store confirmed at least one new or existing path in a batch. |
| `store`, `delivery` | An alert insert or changed repeat was verified. Both ages are unknown without a delivery sample. |
| `event_stream`, `alert_stream` | A full `events.tail` or `alerts.tail` data line, including its newline, was written to a subscriber socket. Alert replay counts. |

A failed directory recheck preserves history. A new mark resets only that
system root or home option until a later recheck. Neither checks file contents.
Buffered or partial lines, control messages and list replies do not count
as stream writes. Writing to one socket does not prove catch-up, client
receipt or display. Loss, queue and delivery history rows have no success
age. `network_history` instead dates a successful retained read on the boot
clock. On `network.list`, `udp_monitor` and `dns_queries` date evidence
admissions, not the packet worker checks of the same names in `status`.

## Outputs

Socket clients and the desktop session helper can read retained alerts
from SQLite through the agent. The service logs diagnostics, not a journal
record per alert. Per-alert journald, JSON lines, webhook and email
outputs and remote redaction are design proposals. Treat local evidence,
including command lines, as sensitive.

The [session helper](../../crates/ctl/README.md#desktop-notifications)
lists unacknowledged alerts and follows `alerts.tail` independently of
journald and the app. In this source it also checks `status` for delivery
failures and recovery, so it can warn even without an alert stream. The
minimum severity for **alert** notifications is **high**. Critical batches
request critical urgency. Each batch exposes the count, highest severity
and one canonical alert ID (`<boot-uuid>/<decimal-event-id>`) to the desktop
notification service. A recognized sequence can add a fixed reason and a
numeric PID if known. The ID identifies that example, otherwise an alert at
the highest severity. No paths, observed command lines, addresses, rule
text or cursors are forwarded. Use the displayed `syte-ctl alerts show <id>`
or paste the full ID into Ctrl+K to look up a retained alert outside the
window's loaded list or time range.

On login the helper lists up to 32 unacknowledged alerts, then follows
`alerts.tail` from the page's end cursor for replay and live changes. A
same-run reconnect resumes from the last safe checkpoint, not the live
boundary. Without a checkpoint, on cursor refusal or on a changed agent
boot, it lists again, even if the new agent accepts the old cursor.
Unknown state, failed submission and overflow hold back the checkpoint.
Pending and failed notices share a limit of 256 distinct alert keys. An
observed acknowledgement cancels pending delivery and clears the delivered
mark. Relisting preserves up to 8192 such marks in memory, keyed by alert
ID and compared by severity and reopened state. Eviction or helper restart
can repeat a notice; latest-state replay can miss an intervening offline
acknowledgement and reopen.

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
- `/etc/syte/network.d/`: only files named by separate [operator approvals](../../crates/agent/NETWORK-SOURCES.md)
  for display context or audit indicators. Not a pack or a feed. Context
  accepts a single operator-authored snapshot of up to 4,096 disjoint
  ranges and 512 KiB. Reject overlaps and special-use space, including
  documentation ranges. Normalize mapped peers to IPv4. A lookup cannot
  verify labels against registries. Never store or score the estimate.
- Local overrides apply to packaged rules. There is no separate active
  layer of downloaded packs.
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
keeps the file and the defaults equal. The optional [recommended network
profile](../../packaging/README.md#recommended-network-profile) changes
only a fresh portable install's staged configuration. It enables socket,
UDP, DNS and packet observations, accounting, detection and baselines with
a 24-hour history limit, not authentication or enforcement. Portable
upgrades preserve an existing file; older configurations can omit new
optional keys.
"Reload" says whether a change applies on reload or needs a restart (the
`RELOAD` table in `config.rs`, kept in step with the keys by a test):

| Key | Default | Allowed | Read by | Reload |
|---|---|---|---|---|
| `agent.state_dir` | `/var/lib/syte` | path | store (P1.4.2, P1.6.2) | restart: the store and host id stay open in it |
| `agent.log_level` | `info` | `error`, `warn`, `info`, `debug`, `trace` | logging (P1.4.2) | applied |
| `agent.udp_monitor` | `false` | boolean | local UDP packet metadata; socket operations with `network_monitor` | restart; see scope cuts below |
| `agent.dns_queries` | `false` | boolean; requires UDP | outgoing UDP/53 questions; selected answers with `network_monitor` | restart; see scope cuts below |
| `agent.network_monitor` | `false` | boolean | TCP socket records and events, gates additional socket features | restart to enable |
| `agent.network_accounting` | `false` | boolean; requires `network_monitor` | measured socket traffic | restart to enable |
| `agent.network_detection` | `false` | boolean; requires `network_monitor` | audit live network evidence | restart to enable |
| `agent.network_auth` | `false` | boolean; requires `network_detection` | selected local journal PAM outcomes | restart to enable |
| `agent.network_packets` | `false` | boolean; requires `network_monitor` | host packet header counts and raw socket events | restart to enable |
| `agent.network_baselines` | `false` | boolean; requires `network_detection` and positive `store.network_history_ms` | local per-image network learning | restart to enable |
| `agent.scan_downloads` | `false` | boolean | live checks of direct Downloads entries | restart |
| `agent.watch_user_persistence` | `false` | boolean | selected user startup and SSH authorization metadata | restart |
| `store.retention_ms` | `7776000000` (90 days) | 1 to 3650 days | store retention (P5.3.3) | restart: the alerts thread takes the limits at start |
| `store.audit_retention_ms` | `31536000000` (365 days) | 1 to 3650 days | store retention (P5.3.3) | restart |
| `store.max_bytes` | `268435456` (256 MiB) | 16 MiB to 64 GiB | alert admission and pruning by live pages | restart |
| `store.network_history_ms` | `0` (memory only) | 0–604800000; positive requires `network_monitor` | socket history | restart to extend |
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
| `updates.enabled` | `false` | boolean | `ctl update apply --auto` (UPDATES.md) | read by ctl at invocation |
| `updates.auto_apply` | `false` | boolean | `ctl update apply --auto` | applied: read by ctl |
| `updates.channel` | `stable` | `stable`, `beta` | `ctl update check` and `apply` | applied: read by ctl |
| `updates.repo` | `tifuck/Syte` | `owner/name` | `ctl update check` and `apply` (GitHub Releases) | applied: read by ctl |
| `updates.base_url` | empty (GitHub) | `https://` or `file:///` URL | `ctl update check` and `apply` (mirror) | applied: read by ctl |
| `updates.public_keys` | `[]` (the built-in release key) | 0 to 2 minisign Ed25519 keys | `ctl update check` and `apply` | applied: read by ctl |

The queue default holds about 16 MiB at about 1 KiB per queued event, a
tenth of the memory budget (PLAN.md section 8); the byte bound binds only
when queued events average more than 1.5 KiB. A client buffer holds at
least one line of the longest size (1 MiB).

- **Errors:** an unknown key or section, a wrong type (a section that is not
  a table included), a value out of range and a duplicate key refuse the
  whole file. Errors identify the key and line where available. Never
  put credentials in `agent.toml` or mirror URLs. Configuration errors
  hide the values of `updates.repo` and `updates.base_url`. See
  [public update status](UPDATES.md#public-update-status).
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
  user's own file. Packages install it `0600`.
- **New keys** arrive with the task that reads them: a new section struct
  with `#[serde(default, deny_unknown_fields)]` and defaults, or a field in
  an existing one, a line in `packaging/agent.toml` and a row in
  `RELOAD`. An older parser can reject new keys even at their default
  values. Omit unsupported keys on older agents. `status` distinguishes
  requested and running packet and home settings from observed coverage.
- **Network scope cuts.** While the socket monitor runs, a valid reload
  can revoke the monitor, UDP, DNS, accounting, detection, authentication,
  packet collection or baselines, or shorten retention. Disable dependent
  keys too: turn off baselines when disabling history, and both baselines
  and authentication when disabling detection. No key silently enables
  a prerequisite. Restrictions apply before
  rule loading and survive a refused rule replacement. Socket scope changes
  invalidate queues, windows and outstanding pages; sensor policy follows
  on the reader's next pass. An auth-only opt-out gates queued auth events
  and resets detector citations without clearing unrelated socket records.
  Restoring access requires restart. With the socket monitor off
  at startup, standalone UDP and DNS settings remain restart-only. Disabling
  socket monitoring alone does not turn off separately enabled UDP packet
  observations, legacy TCP tracking or the default attempt hook.
- **Reload** (SIGHUP; `systemctl reload` sends it): the main thread reads
  the file again with the start-up checks and parser. A file that cannot
  be read, is invalid or unsafe, was removed since the agent read it, or
  whose reloadable paths overlap the running value of a restart-only path
  leaves the reporting policy unchanged. The [lab responder](RESPONSE.md#arming-and-opt-out)
  must not rearm on refusal. One error line names the file, key and line
  (the text `--check-config` prints), and `ctl status` counts it
  (`config.reload_failures`, `config.last_reload_failed`). Once the rule
  generation also passes ("Loading detection content"), every reloadable
  key takes the file's value at once. Changes log old and new values
  except that update source locations are redacted. Restart-only keys
  keep their start-up values with a warning. The running configuration is always
  the last accepted file's reloadable keys plus the start-up values of the
  others. `ctl update check` and `apply` read the file independently;
  `ctl update status` reads only local installation and status records.
  Sensors, the queue, the consumer and the control thread keep running;
  signals during a reload cause at most one more reload. Removing a
  previously loaded file does not reset the agent. Use an empty file for
  defaults, subject to the same restart rules. The agent sends
  `RELOADING=1` (with `MONOTONIC_USEC=`) and
  `READY=1` with a status text saying whether the reload applied.
  `ctl status` also shows `config.reloads` and `config.loaded_unix_s`.
