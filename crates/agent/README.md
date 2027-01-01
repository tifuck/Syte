# crates/agent

The daemon. Reads and checks the configuration, keeps the host and boot
ids, runs each sensor on its own thread, moves their events through one
bounded queue to a consumer thread that stamps them, logs to stderr for
journald, serves its control socket to `ctl` and other clients, and
shuts down within a deadline on SIGTERM or SIGINT, and reloads its
configuration on SIGHUP without restarting the daemon. Under systemd it
reports readiness and stopping and feeds the watchdog. It loads the
detection rules (the packaged pack and `rules.d`) at start and on
reload. The consumer checks live events against compiled behavior rules
(P1.6.4). The `alerts` thread owns the local store and writes behavior
and health alerts. Behavior rules only report. The manual worker
accepts explicit local root requests only. External alert outputs are not
wired.

Process and system file sensors start independently. Check their live
coverage [after startup](#check-audit-coverage), not just readiness.

`alerts.list`, `alerts.get` and `alerts.ack` are served from the store by
the `alerts` thread (P5.1.1, `control::server` module docs): lists in
small chunks by change position, acknowledgements as the peer's uid at
the agent's time.
A conditional `alerts.ack` (P5.1.8, `if_cursor` and `if_agent_boot_id`)
must name this run's boot id (checked on the control thread, no store
request) and goes to `Store::acknowledge_alert_if` with the cursor's
exact change position; a mismatch answers `stale` and writes, audits and
publishes nothing. The key-only form is unchanged and idempotent.
`alerts.tail` (P1.6.3) sends `subscribed` with the live boundary the
`alerts` thread read while attaching the subscriber, replays the latest
retained states changed after `since` up to that boundary, then streams
live changes through the subscriber's bounded buffer (`lost`, `too_slow`).
After `lost`, resume from the last safe cursor before the gap and replace
rows by alert key. Catch-up cannot recover uncommitted writes, intermediate
states or deletions.
`incidents.list` and `incidents.show` (P5.1.6) read
`Store::list_incident_changes` and `Store::get_incident` on the same
thread: one page of at most 100 incidents by change position (the
alert cursor), or one incident with its alert keys; no status counters
are added.
`allowlist.add` and `allowlist.remove` (P5.1.9, root only) also run
on the `alerts` thread: `Entry::parse`, the store write with its audit
record, then the allowlist rebuild, so the answer comes after the new
set is offered to the consumer. `rules.set`, `rules.reset` and
`config.reload` go to the main thread through the policy desk
(`policy` module docs): managed override files are checked with the
rule loader (`rules::load_changed`), written atomically, then the
configuration is reloaded as on SIGHUP.
`allowlist.list` and `actions.list` use the same serialized store owner,
queue limits and deadlines. Each returns one page, with one lookahead row
used only to decide whether to send a continuation cursor. Read-only peers
get no free-form operator notes or names on stored exemptions. Audit pages
contain only public action metadata; see the
[CLI contract](../ctl/README.md#stored-allowlist-and-action-history).

`respond` (`control::manual`) requires a uid 0 `SO_PEERCRED` peer with a
nonzero PID and matching live Linux `SO_PEERPIDFD`, even for preview.
Only x86_64 and aarch64 are supported. The worker needs the control socket,
store and a root agent in the initial user, PID and time namespaces. It is
disabled under `cfg(test)` and `test-hooks`. It checks operator namespaces
and liveness and handles one request at a time with a 10-second budget.
The control thread waits up to 15 seconds. A timeout is not cancellation.
The [portable upgrade interlocks](../../docs/architecture/UPDATES.md#transactional-upgrade)
serve different purposes. `.portable-transition` blocks opening the store.
During activation the completed copies can open, but the private directory
lock and `/var/lib/syte.portable-old` still exclude manual requests. The
store retains a manual request's shared lock through any delayed audit
reconciliation. Health and status reads do not take it.

Only configured `protect` allows forward apply. Rules remain capped at
`audit`. The worker caches up to 32 one-use previews, including process
pidfds when applicable. Tokens expire after 60 seconds on `CLOCK_BOOTTIME`
(including system suspend). Apply rechecks the generation, request and
exact selection. The `alerts` thread rechecks forward alert revision,
acknowledgement and stored exemptions for preview and intent. Resume
requires `done` for a single suspended task. Recovery uses a matching
receipt and separate preview even if the mode changes. The worker executes
outside the store thread and requests finalization. Never replay intents.
See [guards and recovery](../../docs/architecture/RESPONSE.md).

`rules.list` and `config.show` read the published configuration state
on the control thread. `observations` (`control::observe`) is served by
the `observe` thread, started only in the initial pid and time
namespaces. Authorized readers share one refresh at a time, at most one
start per 5 s. With no request the worker sleeps. `procfs::observe` samples
the published process list (at most 512 keys), not the host. `eligible`
and `offered` refer to that list before read gaps and response trimming.
`gaps` and `socket_gaps` count causes, not distinct processes. Socket
rows show sampled holders, not who connected or sent data. The worker
appends independent TCP transitions and optional UDP observations only
from sources reporting active at sampling time.

An oversized answer sets `incomplete` and gives holders priority over
recent activity. If the first holder alone is too large, the agent keeps
that process, trims its socket list to fit and increments `socket_gaps.limited`.
If processes are omitted, it increments `gaps.limited` and resumes at the
first omitted index. A changed list can skip or repeat keys. Shutdown or a
missed deadline discards the sample, including at publication. The previous
sample keeps its original time and is marked stale. A cached sample older
than 10 s is stale even without a missed refresh.
The control thread waits for a sample in flight at most until its
deadline, 2 s after the request that started it, then answers with the
cached one marked stale or `unavailable`. A sample past its deadline
(a read blocked in the kernel, or a dead worker) is not waited for:
later requests get that answer at once and start no second sample until
it ends (P10.1.8). See the
[CLI contract](../ctl/README.md#process-observations).

The worker links a stable session ID only to a unique sampled process
whose PID and session ID both match it and whose start is no later than
the member’s. A size cut drops links to omitted leaders. This identifies
a kernel session leader, not a login.

An `observations` refresh can read host package records and executable
bytes without a `scan` request. The worker looks for one installed dpkg
package claiming the exact path, excluding both ends of diversions. It
budgets 400 ms for lookup, reserving the last 200 ms of the sample for
publication. Database scans start at most once per minute. The cache
covers at most two scan windows including misses and rechecks database metadata.
The host file must still match the sampled device, inode, size, mode and
mtime in seconds. `openat2` from `/` follows no links and crosses no mounts.
For eligible files, comparison with dpkg's `md5sums` has a 50 ms work
budget and 4 MiB content limit per pass. Checks of executables up to
256 MiB can resume across samples while the file and manifest still match.
There is no RPM comparison. A pending or missing comparison leaves
`package_checksum` absent without negating an owner hint. Neither
agreement nor disagreement changes trust, raises an alert or takes action.

`scan` (change role, `control::scan`, P3.3.8) runs on the `scan`
thread at nice 10, one scan at a time, with one published generation
for the whole scan. It walks by descriptor (`openat`; symlinks in the
requested path's parent are resolved, none is followed below it, and no
other file system is entered), opening only regular files with
`O_NONBLOCK`), excludes a path on a virtual file system and bounds file
size, time per file and scan, entries, depth and bytes. The control
thread writes its `scan_file` lines under the soft buffer limit after
the scan finished, waiting at most the scan limit plus 10 s. The summary
counts findings queued for the consumer and findings dropped. A full or
closed inbox drops the finding, not the file result, and counts a delivery
loss. A queued finding is not a committed alert. On shutdown the consumer
closes the inbox before its final drain. If it fails or times out, the
daemon counts findings it takes from the remaining inbox as lost. See the
[CLI contract](../ctl/README.md#scan).

The `alerts` thread also builds the allowlist set from the store at
start, leaves out and counts rows the engine refuses, removes expired
rows when they are due and hands each new set to the consumer without
blocking it (P1.6.5, `alerts` module docs, ALLOWLISTS.md section 9);
`ctl status` shows `alerts.allowlist_entries`, `alerts.allowlist_invalid`,
`alerts.allowlist_expired`, `alerts.allowlist_load_failed`,
`alerts.allowlist_expire_failed` and `alerts.suppressed`. It groups
stored non-health alerts and their repeats into incidents, writes each
change and closes quiet incidents on a timer. At startup it attempts
[recovery](../../docs/architecture/INCIDENTS.md#6-storage-and-catch-up)
before closing incidents left open. It logs relinks and reports separate
recovered incidents and alerts left unlinked (`alerts.incidents_restart_split`,
`alerts.incidents_restart_unlinked`). Discarding a pending change after
bounded retries counts in `alerts.incidents_record_lost` but does not undo
the alert. Failed allowlist expiry retries after 60 s; expired entries
never suppress (the engine checks the alert's wall time).

In 0.1.6, the restart-only `[store]` limits govern
[retention and admission](../store/README.md#retention). Only acknowledged
alerts can be removed. A new alert or repeat must leave 64 KiB of headroom
for acknowledgements. If bounded reclamation cannot make it fit, the write
and any removals roll back together. The worker retries only transient
alert write errors, not capacity refusals. It prunes at startup and normally
every minute, scheduling another batch after 100 ms when more work remains.
`alerts.store_bytes` is the last successful prune's live-page measurement,
not disk use or a guarantee the next write will fit. See
[write limits and counters](../../docs/architecture/OVERVIEW.md#local-storage).

If the store cannot start, `alerts.store_available` is 0 and alert requests
answer `unavailable`. Evaluation continues without stored allowlists, dedupe,
alert ids, incidents or a live alert feed until restart. Delivery stays
degraded. The main thread logs aggregate matches and exhausted events at
one-second intervals when active and once more at shutdown, not alert or
event details.

Every accepted `events.tail` starts with a `subscribed` line that names
the first event id the stream may carry; a connection over the limit gets
`busy` without an id (P1.2.6).
Design: docs/architecture/OVERVIEW.md (process and thread model, local
IPC, pipeline and efficiency rules), ADR-0020 (I/O model). Each module's
docs state its rules.

## Layout

A library plus a thin binary, so the pipeline is unit-tested:

- `queue`: the bounded priority queue (events and bytes), drop policy,
  counters, health, memory bound.
- `runner`: sensor threads, stop deadline, failure recording,
  `MAX_POLL_TIMEOUT` for sensor authors.
- `stage`: the consumer thread, stamping, the `Consumer` trait,
  `Observer` and `Observed` (composition for the tap and the engine).
  `stage::lineage` owns the process tree and the startup handoff.
- `pipeline`: the three together; counters for `ctl status`, including
  those of added sources (`CounterSource`).
- `sensors`: the built-in process sensor and its counters (below);
  `daemon::file` is the file sensor.
- `alerts`: the `alerts` thread, the only owner of the store in
  `agent.state_dir`; `LiveRules` (evaluation and output selection),
  `AlertPath` (consumer side: alerter, stamping,
  health flags), `AlertClient` and `Pending` (control side, answers by
  value with an `eventfd` wake-up); bounded writes and reads.
- `identity`: boot id, host id file in `agent.state_dir`.
- `probe`: startup checks for the initial pid and time namespaces (P1.4.10)
  and, in `probe::features`, the kernel and system capabilities (P1.4.3).
- `reload`: SIGHUP reload: refuse or apply all at once, the shared
  running configuration (`ConfigState::current`) and rule set
  (`ConfigState::rules`) and their counters.
- `rules`: the rule loader: `walk` reads a rule directory without
  following symlinks and within bounds; `rules` verifies the pack,
  builds the rule set and logs what it found (below, "Rules").
- `logger`: one line per record with sd-daemon priority prefixes.
- `control`: the control socket: `socket` (file, mode, stale socket),
  `access` (peer credentials, roles, group database), `tap`
  (`events.tail` fan-out, subscriber buffers, where a subscription
  starts), `server` (the `control` thread, requests, `status`, limits).
- `service`: systemd integration: `notify` (the `sd_notify` protocol)
  and `watchdog` (liveness check and keep-alives).
- `daemon`: command line, signals, exit codes.
  `daemon::preexec` is absent in stock builds. For isolated disposable
  guest validation only, compile `syte-agent` with the non-default Cargo
  feature `preexec-lab`. Neither `cfg(test)` nor `test-hooks` can arm it.
  See [eligibility, deadlines and audit](../../docs/architecture/RESPONSE.md#experimental-pre-exec-denial).
  Never enable it on a workstation.
- `test_hooks`: mock sensor and short timeouts for the integration
  tests; only in debug builds with the `test-hooks` feature.

## Running it

```text
syte-agent [--config <path>] [--check-config] [--version]
```

Without `--config` it reads `/etc/syte/agent.toml`, or the
defaults if that file does not exist. As a normal user, give a config
file you own (mode `0600`) whose `agent.state_dir` you can create, for
example:

```toml
[agent]
state_dir = "/tmp/agent-state"
```

To run it with its control socket somewhere you can write, add:

```toml
[control]
socket_path = "/tmp/agent-run/ctl.sock"
```

and query it with `syte-ctl --socket /tmp/agent-run/ctl.sock status`.

Exit codes: 0 clean stop, 1 unclean shutdown, 2 usage, 3 configuration
refused, 4 startup error (including another agent on the socket);
`--check-config` exits 5 when it cannot read the file (at start that is
3).

## Check audit coverage

For the [disposable guest validation](../../tests/integration/README.md#live-alertsh),
check `syte-ctl --socket "$sock" status` against the guest's
`control.socket_path`. The service can report ready without a sensor,
pack or store. With the matching 0.1.6 CLI and agent, `health ok`
requires live **core** checks, including TCP, system watches, detectors,
workers and verified alert delivery. Read each `state` and `reason`;
optional gaps can remain. Missing coverage on older agents is unknown,
not success.

Read `coverage.checks[].last_success_age_s` in `syte-ctl status --json`
against the [operation for that row](../../docs/architecture/OVERVIEW.md#last-successful-checks).
Compare snapshots within one `boot_id` and, for detectors and manual
scans, one `coverage.generation`. An absent age is unknown. An age alone
proves neither recovery nor complete coverage.

Check again after restart:

- `sensor.process.built_in` and all four live gauges must be 1:
  `sensor.process.attached` (exec), `sensor.process.fork.attached`,
  `sensor.process.exit.attached` and `sensor.process.connect.attached`
  (outbound TCP). Check the logged object SHA-256 too.
- `sensor.process.tcp.available` reports separate TCP tracking, not IP rule
  coverage. Compare `established`, `closed`, `failed` (a subset of closes),
  `missed`, `lost` and `invalid` under that prefix. LRU eviction can leave
  uncounted gaps. See [optional monitors](#optional-monitors) for UDP and homes.
- Check `sensor.file.ld_so_preload.watched` for the exact name, even when
  the file is absent. `sensor.file.shell_startup.watched` shares that mark.
  Check `cron_d.watched`, `profile_d.watched` and `systemd_system.watched`
  under `sensor.file.` where the directories exist.
- Expect `rules.pack.default.version` and the logged manifest SHA-256 to be
  those of the verified pack, `rules.loaded` its number of behavior rules,
  no overrides, skipped files or pack refusals. The count alone does not
  identify the rules.
- Require `alerts.store_available` 1 and `alerts.failed` 0. Compare
  `alerts.raised`, `alerts.stored` and `alerts.updated` across the trigger.
  `alerts.published` can stay zero without subscribers. Check
  `alerts.store_refused`, `alerts.update_refused`, `alerts.store_failed`,
  `alerts.update_failed`, `alerts.publish_failed` and `evaluations_exhausted`.
- Read `delivery` (`coverage.delivery` in `syte-ctl status --json`).
  If delivery is unknown, check again. `alerts.stored` and `alerts.updated`
  can advance before the write is verified. Neither proves recovery.
  `last_write_age_s` is unknown until an insert or changed repeat commits
  this run. Reads, acknowledgements and pruning do not verify delivery.
  Check `degraded` and `over_budget` even with a recent write. `episodes`,
  `retries` and `losses` survive recovery, not restart. A live `delivery`
  check can coexist with degraded `delivery_history`: earlier losses are
  not repaired by a later commit.
- Look for loss at each hook (`lost.ring`), `sensor.process.lost.assembly`,
  `sensor.process.connect.lost.unreadable`,
  `sensor.process.count_read_failed`, `sensor.file.lost.overflow`,
  `queue.refused`, `queue.evicted`,
  `control.events.lost` and `control.alerts.lost`. Compare cumulative counts
  before and after the trigger within one agent run. The clean run expects
  zero; a sample cannot establish complete capture.

Use [list, show and tail](../ctl/README.md#inspect-alerts) to confirm
`LNX-EXEC-0004`, the process chain and the cited `process.exec`. The
rule reports an invocation, not script execution or malicious content.

## Reload

SIGHUP (`systemctl reload`, or `kill -HUP`) re-reads the file the agent
started with, with the same checks, on the main thread; the `signals`
thread only forwards it, and signals during a reload give one more reload
at most. A file that cannot be read, is invalid or unsafe, or was removed
leaves the running configuration intact. Check the error line
(`reload: configuration refused: ...`, the `--check-config` text) and `ctl status`
(`config.reload_failures`, `config.last_reload_failed`). Once the rule generation
also passes the checks below, reloadable keys apply at once
(`agent.log_level`; `control.client_buffer_bytes` for subscribers that
attach later; `response.*` and `rules.*`). Reload logs changes but hides
both old and new `updates.repo` and `updates.base_url` values. Restart-only
keys keep their values with a warning.
The agent disarms the [lab responder](../../docs/architecture/RESPONSE.md#arming-and-opt-out)
before reload. Refusal preserves reporting without rearming. If disarm
fails, group closure is unconfirmed. Sensors, queue,
consumer and control thread keep running. The `RELOAD` table in `crates/common`
says which key is which; the `reload` module docs give the full rule.

## Rules

At start and on every reload the agent reads `rules.packaged_dir` (the
pack root, with `pack.manifest`) and `rules.local_dir` (`rules.d`,
`*.rules.yaml` and `*.ioc.txt`), verifies the pack against its manifest
and compiles the captured bytes. Even a mode-only change rebuilds the
matchers. The agent publishes the configuration and generation together.
`ConfigState::rules()` returns a snapshot: readers keep their matchers,
mode, homes, pack record, IOC set and optional YARA set across a reload
(docs/architecture/OVERVIEW.md, "Loading detection content"; formats:
PACKS.md, RULES.md, IOC-LISTS.md and YARA.md).

- No symlink is followed below the configured path; symlinks, nested
  directories, special files, names that are not UTF-8, entries owned by
  another user than root or the agent's, or writable by group or others,
  and read errors are findings. Bounds: pack 3 levels, 16384 entries,
  256 MiB, 64 MiB per file (manifest 1 MiB); `rules.d` 1 level, 8192
  entries, 64 MiB, 1 MiB per behavior file. The separate local IOC walk
  has the same depth and entry bounds, 128 MiB total, 64 MiB per file,
  and hands each list to the parser before it reads the next (P3.3.10).
- `Rules::ioc` (P3.3.7) combines verified `ioc/` lists with local lists
  through `IocSetBuilder`. The pack's bytes are released before the local
  list walk, and each local file's bytes after parsing. `Rules::yara`
  (P3.3.9) holds YARA-X rules compiled only from verified `yara/*.yar`
  sources, or `None` without rules. Both on-demand `scan` and eligible
  [live checks](#live-rule-matches-p164) use them.
- Pack verification covers `fim/*.yaml` bytes, not watchlist semantics.
  The agent does not load FIM lists, local `*.fim.yaml` overrides or a
  built-in self-watch list. Rule paths do not install watches.
- Any pack walk finding, failed verification, older or conflicting pack
  (`decide`), invalid behavior rule, invalid IOC list or YARA compilation
  error refuses the entire pack. At start or without an active pack,
  only local rules and lists load. With an active pack, refusal keeps
  the running configuration and all three sets.
- A bad local entry or file is skipped, including a file that enables a
  rule beyond the matcher budget. A generation-wide compilation failure
  stops startup or refuses the entire reload; it is not a pack refusal,
  unless an invalid pack rule already refused the pack. Then the reason
  names both failures and the pack's findings are logged.
- Logged: one `rules loaded:` line with the pack id, version, manifest
  digest and behavior rule counts; `IOC lists loaded:` with pack and local
  list counts, distinct SHA-256 and IP counts, skipped local files and
  generation; `YARA rules loaded:` with count and generation when present.
  A refused pack gets an error line. Findings, diagnostics and IOC list
  details (id, type, entries, file) share a cap of 100 escaped lines per
  load, followed by a count of omitted lines.
- In `syte-ctl status`, `rules.loaded` counts all loaded behavior rules.
  For a nonempty set, `rules.active` counts those whose effective mode is
  not `off` after rule status and overrides. `rules.overrides` counts loaded
  overrides, not active rules. Global `off` is a default, not a pause in
  collection; an override can still enable a rule. Check `syte-ctl rules list`
  for effective modes and the separate `pre-exec` status for lab arming.
- Other counters: `rules.local_skipped`, `rules.pack.<id>.version` (the
  active pack), `rules.pack_refusals` and `rules.last_pack_refused`. The optional
  `rule_health.content` list holds `ioc.lists`, `ioc.sha256`, `ioc.ip`,
  `ioc.local_skipped` and `yara.rules` for the same pack generation.
  A separate `rule_health.ip_quality` counts loaded local IP lists by
  generation date at status time, even without a reload. It does not
  change matching or the active generation.
  `rules.local_skipped` counts behavior input only. A refused pack
  raises `agent:pack-refused` (critical), skipped local rules or IOC lists
  `agent:local-rules-skipped` (P1.6.2); a failed or partly covering process
  or file sensor `agent:sensor-failed` (P1.3.1, P2.1.1, below). Reclaiming
  acknowledged alerts by size signals `agent:store-capped` (medium), not
  necessarily a failed write. This alert itself can fail to store.
- Status reports `rule_health` outside the pipeline counters. It counts
  `homes_dropped`, `homes_unresolved` and `home_read_failures` once per
  lookup, even on refused reloads. Drops and read failures have separate
  one-second alert gates; unresolved entries only count.

### Live rule matches (P1.6.4)

For each stamped sensor event the consumer updates lineage, offers the
input to `events.tail`, then evaluates one published generation against
that event and tree. A lost tap item does not drop a match. `off` rules
are excluded; `audit` and `protect` both only report. With a store,
`Alerter::rule_match` checks allowlists before dedupe. Each new alert gets
its own id and cites the triggering events in order, available via
`alerts.get`. Repeats keep the first evidence. Derived alerts never
reenter the queue.

`LiveRules` advances bounded sequences once per original input, separately
from single-event matching and never on first-seen retries. While draining
queued events it expires partials by event time. Only an idle consumer
uses the current boot clock for expiry. Exec and exit still invalidate
stale `process.key` evidence when the sequence pass exhausts its budget.
A verified exec digest can enrich a pair but is not required. A new publication
clears partials, replay state and cached sequence digests. With storage,
`alerts.sequence_active` reports live partials. `alerts.sequence_evicted`
counts partial evictions and `alerts.sequence_barrier_evicted` counts
lifecycle barrier evictions across publications. Only partial evictions
share the health gate below. Neither counts as an exhausted evaluation.

An exhausted work budget discards matches for the affected pass and increments
`rule_health.evaluations_exhausted` once, even without a store. With a
store, `agent:rule-evaluation-exhausted` has its own one-second gate;
several exhausted events can share one health report. Missing inputs stay
absent. Thresholds are not supported (P3.1.4).

Two signals need more than the event:

- `net.remote.ioc` looks up the remote address of an outbound TCP attempt
  (`net.connect`), not a successful connection, sampled socket or packet.
  The pack has no IP lists: add a `*.ioc.txt` list of type `ip` to
  `rules.d` and reload. `rule_health.content` shows `ioc.ip` above 0.
- `process.first_seen.exe` needs the store. For 24 hours from the first
  stored path the agent only learns (`alerts.first_seen_learning` 1).
  Afterwards a match on a new path is raised once the store has committed
  the path. `alerts.first_seen_unverified`, `_saturated`, `_full`,
  `_failed` and `_abandoned` count what gave no signal. A full store stays
  full: from then on no new path is reported.

With SHA-256 lists or YARA rules, `exec-ioc` checks the process key and
`exe_id` around hashing `/proc/<pid>/exe`, never opening `requested_path`.
A fast exit or identity change can cost a check. `alerts.exec_ioc_*` counts
checks, matches and misses. A separate worker handles eligible pinned exec
files, system file events and opt-in downloads. Live YARA-X checks have a
32 MiB file limit and a 2 s scan budget, not an end-to-end deadline. Only
hits from the still-active YARA generation count. Neither the consumer nor
the sensor waits for a scan result
([limits](../../docs/architecture/DETECTION.md#content-scanning-and-updates)).

Consumer tests load the packaged rules and supply synthetic exec events for
`LNX-EXEC-0004`. The socket tests use a mock sensor and a local rule.
[Real sensor results](../../tests/integration/README.md#live-alertsh-results-2026-12-16)
cover the packaged rule with a benign, non-root Bash invocation.

### Home input for `~` (P3.1.10)

Startup and SIGHUP reload read `/etc/passwd` once per candidate, off the
event path and outside publication locks. Changes to the file alone do
not trigger a reload. `rules::homes` keeps up to 4096 distinct canonical
directories (RULES.md 5.6). A successful read can yield an empty set.
On read failure the agent logs a warning and uses the last successfully
published list, even if empty, or `/root` alone if there is none. A
refused reload never replaces that list.

## Service integration

In production systemd runs the agent with `packaging/syte-agent.service`
(`packaging/README.md`). Without `NOTIFY_SOCKET` (tests, development)
none of this happens.

- A reload sends `RELOADING=1` with `MONOTONIC_USEC=`, then `READY=1`
  with `STATUS=running, N sensors; configuration reloaded` or `...;
  configuration reload failed, previous configuration kept (see the
  journal)`.
- `READY=1` with `STATUS=running, N sensors` once the pipeline and the
  control thread run (the same point as the "agent ready" log line);
  `STOPPING=1` with `STATUS=shutting down` when the shutdown begins.
  One datagram per message over `UnixDatagram` to the path or abstract
  address in `NOTIFY_SOCKET`: no libsystemd, no `unsafe`. A failed send
  is logged once at warn level and never stops the agent.
  `NOTIFY_SOCKET` stays in the environment (removing it is `unsafe` in
  edition 2024); the unit's `NotifyAccess=main` ignores children.
- Watchdog: with `WATCHDOG_USEC` set for this pid, a `watchdog` thread
  checks every quarter of the interval that the consumer, the control
  thread and every running sensor made progress since the last check,
  and sends `WATCHDOG=1` only then. The consumer and the control thread
  beat a counter on every wake-up and are poked (a condition-variable
  notification, an `eventfd` write) so an idle thread still shows
  progress; a sensor shows progress through its thread's voluntary
  context switches (each bounded wait on its source) plus its event
  counters, so sensor code reports nothing. A failed sensor is not a
  stall. A stall is logged once at error level with the thread names;
  systemd kills the agent when no keep-alive arrived for the interval.
  Idle cost with `WatchdogSec=10s`: three thread wake-ups every 2.5 s;
  measured 2.4 ms CPU per minute (0.004 % of a core) in the VM test.
- Release builds keep `panic = "unwind"` (root `Cargo.toml`): panics are
  caught at thread boundaries. `src/lib.rs` refuses to build with
  `panic = "abort"`.

## Tests

Unit tests per module (`src/rules/tests.rs`: real pack and `rules.d`
trees in a temp directory, each refusal class, symlinks, bounds,
IOC lookups, benign YARA matches and snapshot isolation across reloads);
`tests/daemon.rs`, `tests/control.rs`, `tests/reload.rs` (SIGHUP with
`ctl events tail` attached) and `tests/rules.rs` (rules and IOC lists at
start, swapped and kept on reload, status counters), `tests/alerts.rs`
(a mock file event with cited evidence over the socket and aggregate
logging without a store; health alerts from rule loading read back after a
clean stop and a restart, and listed, shown and acknowledged over the
socket, and followed by `alerts.tail` across its live boundary, through
abrupt client disconnects and a shutdown while attached; stored
allowlist entries loaded at start, an invalid row counted, an entry
expired while the agent runs; an incident left open closed once at the
next start) run the
built binary unprivileged (`tests/daemon.rs` also as systemd would run
it, with a test socket in `NOTIFY_SOCKET`); `tests/unit_file.rs` checks
that the systemd unit and the code agree. The unit runs for real in
`tests/integration/systemd-unit.sh` (disposable VMs). The crate's own dev-dependency enables its
`test-hooks` feature for them: `SYTE_TEST_SENSOR` (`tick`,
`flood`, or `burst`: a counted burst on each write of the trigger file
`SYTE_TEST_BURST`) adds a mock sensor and `SYTE_TEST_CONTROL`
(`request=,idle=,write=,too_slow=` in milliseconds) shortens the control
timeouts. `SYTE_TEST_PROC` points the namespace and kernel version probes
at a fixture directory instead of `/proc`; `SYTE_TEST_SYS` and `SYTE_TEST_RUN`
do the same for the capability probe's `/sys` and `/run`. All these hooks
require a debug build with `test-hooks`; release builds ignore them.

## Dependencies

- `syte-trusted-files` (workspace): the `agent.toml` reader.
- `syte-engine` (workspace): pack verification, behavior and YARA
  compilers, IOC set builder, process tree, live evaluator, alert builder
  and dedupe.
- `syte-store` (path): the local SQLite store, owned by the
  `alerts` thread.
- `sha2` (workspace, dev-dependency only): manifest digests of the test
  packs.
- `log` (MIT OR Apache-2.0, no dependencies): the logging facade, so
  other crates log through the agent's logger.
- `signal-hook` (MIT OR Apache-2.0; `libc`, `signal-hook-registry`):
  signal handling without `unsafe` in this crate.
- `rustix` (already in the workspace) with `std`, `fs`, `rand`, `net`,
  `event` and `time`: `O_NOFOLLOW` opens, `getrandom(2)`, socket setup,
  `poll(2)` and `eventfd` (ADR-0020), `CLOCK_MONOTONIC` for the reload
  notification.
- `libc`: `getsockopt(2)` reads `SO_PEERCRED` into a type that can hold
  pid 0 (a peer invisible in the agent's pid namespace). Before assigning a
  role, the control socket refuses a failed read, a wrong reply length
  or a nonpositive pid. The capability probe calls `fanotify_init(2)` and
  `fanotify_mark(2)` with `FAN_MARK_REMOVE` only.

## Process sensor

At startup `ctl status` reports `namespace.pid.initial` and
`namespace.time.initial` independently. Each is available for the initial
namespace or when the kernel lacks that namespace type. If either is
non-initial or unknown, the agent starts without registering the process
sensor. An embedded sensor then shows `sensor.process.built_in` 1 and
`sensor.process.attached` 0 and raises `agent:sensor-failed`. The daemon skips
the startup `/proc` walk if either check fails or the sensor is absent
or mocked.

The capability probe follows: `kernel.btf`, `bpf.ring_buffer`, `bpf.lsm`,
`cgroup.v2`, `fanotify` and `systemd` (`probe::features` docs). The ring
buffer and fanotify probes are system calls that run only as root;
unprivileged they are unknown. A capability that is unknown is reported
unavailable with the reason. When `kernel.btf` or `bpf.ring_buffer` is known
missing, an embedded sensor is left out as for the namespaces; when either
is unknown, it is attempted. `status` marks the four capabilities an
embedded sensor needs as `required`, so `ctl status` reports the agent as
degraded while one of them is unavailable. The file sensor adds `fanotify`
to the required ones. The [kernel version and fanotify API checks](../../docs/architecture/LINUX-SENSORS.md#backends)
are optional; they do not change sensor registration or enable enforcement.

`build.rs` embeds the exec-sensor eBPF object when the build names it;
the agent never loads an eBPF object from a path at runtime. A wrong
digest, a non-eBPF file or only one of the two variables fails the
build.

Development and test builds need neither variable: there is no process
sensor, startup logs a warning that `process.exec` is not covered and
`ctl status` shows `sensor.process.built_in` 0. Test-hook builds that
ask for the mock sensor run only that.

Packaging builds enable `require-exec-sensor`, which fails the build
without both variables or together with `test-hooks`, so a package
cannot ship without the sensor. For the release binaries, set `OBJ` to
the absolute path of the [production object](../sensor-linux-ebpf/README.md#building-the-bpf-object)
(`bpfel-unknown-none/release/exec-sensor` under the eBPF target), `SHA` to
its recorded SHA-256 and `CARGO_TARGET_DIR` to a fresh absolute host
build directory outside the repository. From the repository root:

```sh
set -eu
: "${OBJ:?verified exec-sensor object}" "${SHA:?recorded object digest}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:?host build directory}"
SYTE_EXEC_SENSOR_OBJECT="$OBJ" SYTE_EXEC_SENSOR_SHA256="$SHA" \
    cargo build --release --locked -p syte-agent -p syte-ctl \
    --features require-exec-sensor
B="$CARGO_TARGET_DIR/release"
sha256sum "$B/syte-agent" "$B/syte-ctl"
```

The feature can be named plain or package-qualified
(`--features syte-agent/require-exec-sensor`). The agent's
self dev-dependency that enables `test-hooks` for its integration tests
is renamed (`syte_agent`, the library's crate name) so the
qualified form names the package; under its own name it captured that
form, and a build then enabled nothing and shipped without the sensor
(found in P1.3.1). Any other rename breaks `cargo-deny`: cargo metadata
reports the self dev-dependency under the library's name.
`sh scripts/tests/exec-sensor-guard-test.sh [<object> <sha256>]` checks the
guard: no object, half-set variables, a wrong digest, the verified object,
absent again after a valid build, and `test-hooks`.

The object comes from `sh scripts/ebpf-build.sh exec-sensor` (nightly
toolchain, `crates/sensor-linux-ebpf` README); record its SHA-256 there
and pass the same value here.

The digest pins the exact object; it does not say which record layout
the object writes. Build the object and the agent from the same commit
(`scripts/ebpf-build.sh exec-sensor`, then the command above with that
object's SHA-256). A wrong exec scratch size fails before attachment;
a recognized earlier exec record stops the reader at that record.

Registration, `READY=1` and the object digest do not confirm coverage.
The sensor needs root, BTF, a successful object load and the exec hook.
It then tries fork, exit and connect independently. `HealthRelay::process_startup`
retains the initial results, not live coverage. Check `ctl status` under
`sensor.process.`:

- `attached` is for exec only. `fork.attached`, `exit.attached` and
  `connect.attached` show the other live hooks. A missing program, verifier
  rejection or attach error for one optional hook increments its
  `attach_failed` and leaves exec running. A missing `LIFECYCLE_COUNTS` map
  costs fork and exit, as with the archived exec-only v2 object; a missing
  `CONNECT_COUNTS` map costs connect.
- Each failed hook is logged separately. Partial coverage or a sensor
  failure (error or panic, not a clean stop) raises `agent:sensor-failed`
  through the bounded health flags, not a separate alert per hook.
- `fork.records.accepted`, `exit.records.accepted` and
  `connect.records.accepted` count events before queue drops. Check each
  hook's `lost.ring`, `connect.lost.unreadable` and the shared
  `count_read_failed` (failed reads retain the last values). `tcp.invalid`
  includes failures to read the separate flow counters.
- `exe.enriched` counts successful lookups, not delivered paths. A later
  exec or full batch can discard enrichment (`exe.superseded`, `exe.busy`).
  Live `fileless` needs zero links at exec and verified `/proc` evidence;
  missing evidence is unknown, not proof of a disk-backed executable.

[Guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15).

## File sensor (P2.1.1)

`daemon::file` watches `/etc/ld.so.preload`, `/etc/profile`, `/etc/bash.bashrc`,
`/etc/crontab` and direct children of `/etc/cron.d`, `/etc/profile.d` and
`/etc/systemd/system` with a fanotify notification group.
It needs root and fanotify, not the eBPF object, and holds no file
operation up. Only process attribution (`proc`) requires the initial PID
and time namespaces, a live event pidfd and a verified process key.
Non-delete `id` and `meta` require a pinned regular child matching the
kernel's target handle. The sensor timestamps a batch at read time.
A process key does not identify the writer of the bytes. The two checks
are independent; missing fields mean unknown. Debug builds with
`test-hooks` do not register this sensor.

The `/etc` mark matches exact names for creation, close after write,
attribute changes and deletion. Moving a name away reports a deletion.
A rename onto it reports `file.rename_to` only with a source
in scope. Otherwise it reports `file.create` without the source name,
including atomic replacement from a temporary sibling.

Verified `file.write_close` and `file.rename_to` targets are eligible for
live IOC, YARA-X and [in-memory digest checks](../../docs/architecture/DETECTION.md#file-integrity-monitoring),
but a verified target does not guarantee a scan. The worker resolves system
paths from `/` without following links or crossing mounts (`NO_XDEV`), then
rechecks identity and metadata. A watched directory on a separate mount can
therefore produce events without content checks.

A verified `file.create` normally requires a prior digest for a content
check. The exact shell startup and crontab names and direct
`profile.d/*.sh` entries also qualify on first create, without seeding a
baseline.
If `/etc/ld.so.preload` is a symlink, the entry watch does not
report writes to its target elsewhere.

Check `ctl status` under `sensor.file.`:

- `ld_so_preload.watched` and `shell_startup.watched` are 1 while `/etc` is
  marked, even when files are absent. Losing that mark raises `agent:sensor-failed`.
- `cron_d.watched`, `profile_d.watched` and `systemd_system.watched` are 1 for a watched
  directory. A missing one is 0 and logged, without an alert, and is
  watched once it appears.
- `rename_pairs` 0 means moves can only yield separate create/delete
  events for in-scope ends. `records.actor_known` and `records.actor_unknown`
  count attribution once per record producing events. `records.target_known`
  and `records.target_unknown` exclude deletion-only records.
- `lost.overflow` raises `agent:queue-loss` and triggers a directory
  recheck, not a rescan or replay. `marks.failed` and
  `marks.unsupported_filesystem` raise `agent:sensor-failed`.
  `roots.late` counts directories that appeared or were replaced: changes
  made in them before the new mark are not reported.

[Limits](../../docs/architecture/FIM-WATCHLISTS.md#86-first-slice-p211).

## Optional monitors

**For the 0.1.6 preview.** Omit all four keys below on v0.1.5:
its `agent.toml` parser rejects them as unknown even when set to `false`.

Edit the existing `[agent]` section in `/etc/syte/agent.toml`. These are the
**defaults**. Enable only what you need. Authorized readers can see network
endpoints and DNS names in `observations`, and home paths and metadata in
`events.tail`. Download checks read file contents locally and can produce
alerts. `syte-ctl config check` validates `agent.toml`, not coverage or rule
files. Restart the service; reload keeps the running values. Compare
`requested` (last accepted configuration) with `running` (startup settings)
in `syte-ctl status`. A mismatch reports `restart_required`, even for a
pending opt-out. Check each optional row's `state` and `reason` for actual
coverage; neither setting proves activity. These monitors observe without
blocking and do not replay past activity.

```toml
[agent]
udp_monitor = false
dns_queries = false
scan_downloads = false
watch_user_persistence = false
```

- **UDP:** `udp_monitor = true` starts a host packet worker. Ordinary UDP
  capture is header-only. `dns_queries = true` requires UDP and permits a
  bounded look at outgoing UDP/53 candidates to extract a question name.
  No other payload is reported. No packet is attributed to a process or
  sent to rules. Forwarding, ambiguous addresses, bridges or any link
  other than Ethernet or loopback (including TUN or WireGuard) stop UDP
  capture for the whole host. Check `network.udp.active`, `sent`,
  `received`, `invalid`, `dropped` and `pauses`, and `network.dns.enabled`
  and `queries`. Capture, address recheck or statistics failure clears
  recent packets and both active flags, not prior check times. Retries
  back off from 1 to 30 s. `pauses` counts outages, not retries. Cached
  `observations` can still show earlier packets and names. Compare the
  [drop sources and failed reads](../../docs/architecture/LINUX-SENSORS.md#udp-gaps)
  separately; zero known drops does not establish coverage.
- **Homes:** `scan_downloads` checks eligible direct children of Downloads
  on writable close and move-in. `watch_user_persistence` reports selected
  startup and SSH authorization metadata only. Both use `daemon::homes`
  (inotify, no process attribution); see [scope and path checks](../../docs/architecture/FIM-WATCHLISTS.md#home-notifications).
  `sensor.home.downloads.watched` and `sensor.home.persistence.watched`
  count marked directories. Late watches do not scan existing files.
  Inotify overflow raises `agent:queue-loss` without forcing a refresh.
  Under `sensor.home.` check `roots.*`, `homes.limited`, `passwd.failed`,
  `lost.overflow`, `records.rejected` and `failed`.
- **Download checks:** the worker rechecks the account, directories and
  single-link, user-owned file. It skips common partial-download suffixes.
  Eight download slots are separate from system and exec work. A 2 s
  deadline from submission is checked before opening and before scanning;
  it does not interrupt a scan. `alerts.download_checked` counts verified
  digests delivered to the consumer, not distinct downloads, clean verdicts
  or completed YARA matches. A YARA failure or timeout can still leave a
  usable digest and increment `alerts.live_missed`. `alerts.download_missed`
  counts missing evidence or undelivered digests. `alerts.download_saturated`
  counts refusals at the slot limit. Downloads do not seed a baseline.

Home monitoring and UDP require real and effective root, initial user,
PID and time namespaces and the mount namespace of PID 1. UDP also requires
PID 1's network namespace. `sensor.home.*` is absent when both home options are
off. UDP monitoring supplies both `network.udp.*` and `network.dns.*`.
Missing counters are unknown, not zeros.

## Network monitoring

`agent.network_monitor = true` adds the socket sources behind
`network.list`. It starts two threads: `network-feed` joins the sources and
`network` keeps the current records and traffic windows (`network` module).
`network.list` has a check for each source with the age of its last admitted
record. `live` means attached and no loss counted, not complete.

- **TCP** needs the process sensor. Listen, accept and close also become
  ordinary events, so rules can see them. `net.connect` is unchanged and is
  still sent once.
- **UDP** needs `udp_monitor` and the host namespaces listed above, but not
  a working packet capture. The packet worker needs its own address checks
  and only it supplies DNS names.
- **Links.** A record cites its event only when both came from the same
  kernel record, as with every TCP start and close. It names the
  caller's executable only if that file was known before the operation and
  `/proc` still shows it afterwards. Short-lived processes often have none.
- **DNS callers** need an exact local address, peer and length on the send,
  no uncertain send from the same local port, and proof that no send was
  missed. The sensor measures lengths for this without `network_accounting`
  and keeps only those of sends to port 53. An unbound or wildcard socket, a
  lost record or a kernel worker's send leave the question without one.
- **Opting out** in a valid `agent.toml` takes effect on reload, even if its
  rules are refused. The programs stop too, also for accounting alone; with
  DNS still on they go on measuring UDP lengths. Opting in needs a restart.
- **History and detection** run on the alert path
  (`alerts::network` module docs). On shutdown, facts are flushed before the
  consumer ends and stored before the worker stops.
- **Peer context** is read from [approved local files](NETWORK-SOURCES.md)
  at start and on every accepted reload, for display only.

`ctl status` adds three `network.socket.*` totals: the attached TCP state
hook, records delivered and every loss. `network.list` says which.

## Process lineage (P1.3.4)

The consumer updates one in-memory tree from each stamped event before
`events.tail` and rule evaluation, with or without a store or subscribers.

Only the exec attachment callback releases the `process-seed` worker,
even if fork or exit failed. The worker hands the consumer one bounded
[process snapshot](../../docs/architecture/LINUX-SENSORS.md#startup-lineage-p134),
not events. The consumer applies up to 16 records after each event or
idle wake. The consumer takes one BOOTTIME reading at handoff. Rules do
not see seed facts on earlier queued events. Live observations win over
seeds. Seed `fileless` is a link-text and path-identity hint, not evidence
of the link count at exec. Re-exec keeps the process key; same-tick PID
reuse, missing hooks, dropped events and unreadable processes can leave
ambiguous or stale records.

The read-only `processes.list` request gets one immutable view of the
observed live records. The consumer coalesces changes at one-second
intervals, even when the last event leaves the queue idle. It copies at
most 512 rows plus a truncation probe from the live index and swaps the
view with a nonblocking lock, retrying on contention. The view can shorten
names and paths and omits exec-only fields such as argv and `fileless`.
Only the control thread encodes it, once per requested generation outside
the lock. No list request walks the tree, reads `/proc` or waits on the
pipeline. See the
[CLI output](../ctl/README.md#observed-processes) for limits and fields.

`ctl status` lists these counters with the `tree.` prefix. The list has
a fixed bound (`STATUS_COUNTERS_MAX`); a test checks that a full status
stays within it. These are not tree occupancy or memory measurements.

- `live_events` counts stamped events observed, not distinct processes.
  `exit_visible` counts exits whose timestamp matches the latest record's
  exit by key just after observation. A later lifetime can hide an exit.
- `expired` counts records removed after retention, `evicted` those lost
  earlier to pressure and `refused` live updates too large to keep.
- `seed_pending` is 1 while awaiting attachment, walking or draining.
  `seed_incomplete` is 1 if seeding hit a walk limit, failed or was
  cancelled. Both are 0 when no walk was requested. Neither reports
  individual read gaps or guarantees complete coverage. The worker logs
  aggregate counts for denied, malformed or failed reads and missing
  stdio classifications separately.
- `seeded` counts accepted images; `seeds_rejected` counts attempted
  images rejected for zombie state, live precedence or tree limits, not
  skipped reads or an unprocessed tail. `guard_overflow` is 1 if the
  live-key guard overflowed and stopped seeding.
