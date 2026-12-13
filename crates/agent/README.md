# crates/agent

The daemon. Reads and checks the configuration, keeps the host and boot
ids, runs each sensor on its own thread, moves their events through one
bounded queue to a consumer thread that stamps them, logs to stderr for
journald, serves its control socket to `ctl` and other clients, and
shuts down within a deadline on SIGTERM or SIGINT, and reloads its
configuration on SIGHUP without stopping anything. Under systemd it
reports readiness and stopping and feeds the watchdog. Later tasks add the
engine and store (P1.6.1) and outputs.

Status: pipeline (P1.4.2) and control socket with `status` and
`events.tail` (P1.4.4), systemd notifications and watchdog (P5.3.1),
configuration reload (P1.4.6). No sensor is wired yet: the agent runs the
pipeline idle until P1.3.1 registers the process sensor in
`daemon::sensors`. The alert requests answer `unavailable` ("not
available yet") until P1.6.1. Every accepted `events.tail` starts with a
`subscribed` line that names the first event id the stream may carry;
a connection over the limit gets `busy` without an id (P1.2.6).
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
- `pipeline`: the three together; counters for `ctl status`.
- `identity`: boot id, host id file in `agent.state_dir`.
- `config_file`: reading `agent.toml` with owner and mode checks; a
  re-export of `crates/trusted-files`, which `ctl` shares (P1.4.9).
- `reload`: SIGHUP reload: refuse or apply all at once, the shared
  running configuration (`ConfigState::current`) and its counters.
- `logger`: one line per record with sd-daemon priority prefixes.
- `control`: the control socket: `socket` (file, mode, stale socket),
  `access` (peer credentials, roles, group database), `tap`
  (`events.tail` fan-out, subscriber buffers, where a subscription
  starts), `server` (the `control` thread, requests, `status`, limits).
- `service`: systemd integration: `notify` (the `sd_notify` protocol)
  and `watchdog` (liveness check and keep-alives).
- `daemon`: command line, signals, exit codes.
- `test_hooks`: mock sensor and short timeouts for the integration
  tests; only in debug builds with the `test-hooks` feature.

## Running it

```sh
antimalware-agent [--config <path>] [--check-config] [--version]
```

Without `--config` it reads `/etc/antimalware/agent.toml`, or the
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

and query it with `antimalware-ctl --socket /tmp/agent-run/ctl.sock status`.

Exit codes: 0 clean stop, 1 unclean shutdown, 2 usage, 3 configuration
refused, 4 startup error (including another agent on the socket);
`--check-config` exits 5 when it cannot read the file (at start that is
3).

## Reload

SIGHUP (`systemctl reload`, or `kill -HUP`) re-reads the file the agent
started with, with the same checks, on the main thread; the `signals`
thread only forwards it, and signals during a reload give one more reload
at most. A file that cannot be read, is invalid or unsafe, or was removed
changes nothing: one error line (`reload: configuration refused: ...`,
the `--check-config` text) and the counters `config.reload_failures` and
`config.last_reload_failed` in `ctl status`. Otherwise the reloadable
keys apply at once (`agent.log_level`; `control.client_buffer_bytes` for
subscribers that attach later; `response.mode` and `rules.*` in the
shared configuration for their consumers, P4.1.1 and P3.1.6), each change
logged with old and new value, and restart-only keys keep their values
with a warning. Sensors, queue, consumer and control thread are not
touched. The `RELOAD` table in `crates/common` says which key is which;
the `reload` module docs give the full rule.

## Service integration

In production systemd runs the agent with `packaging/antimalware-agent.service`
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

Unit tests per module; `tests/daemon.rs`, `tests/control.rs` and
`tests/reload.rs` (SIGHUP with `ctl events tail` attached) run the
built binary unprivileged (`tests/daemon.rs` also as systemd would run
it, with a test socket in `NOTIFY_SOCKET`); `tests/unit_file.rs` checks
that the systemd unit and the code agree. The unit runs for real in
`tests/integration/systemd-unit.sh` (disposable VMs). The crate's own dev-dependency enables its
`test-hooks` feature for them: `ANTIMALWARE_TEST_SENSOR` (`tick` or
`flood`) adds a mock sensor and `ANTIMALWARE_TEST_CONTROL`
(`request=,idle=,write=,too_slow=` in milliseconds) shortens the control
timeouts. Release builds and builds without the feature have neither.

## Dependencies

- `antimalware-trusted-files` (workspace): the `agent.toml` reader.
- `log` (MIT OR Apache-2.0, no dependencies): the logging facade, so
  other crates log through the agent's logger.
- `signal-hook` (MIT OR Apache-2.0; `libc`, `signal-hook-registry`):
  signal handling without `unsafe` in this crate.
- `rustix` (already in the workspace) with `std`, `fs`, `rand`, `net`,
  `event` and `time`: `O_NOFOLLOW` opens, `getrandom(2)`, socket setup
  and `SO_PEERCRED`, `poll(2)` and `eventfd` (ADR-0020),
  `CLOCK_MONOTONIC` for the reload notification.
