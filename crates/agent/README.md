# crates/agent

The daemon. Reads and checks the configuration, keeps the host and boot
ids, runs each sensor on its own thread, moves their events through one
bounded queue to a consumer thread that stamps them, logs to stderr for
journald, serves its control socket to `ctl` and other clients, and
shuts down within a deadline on SIGTERM or SIGINT. Later tasks add the
engine and store (P1.6.1) and outputs.

Status: pipeline (P1.4.2) and control socket with `status` and
`events.tail` (P1.4.4). No sensor is wired yet: the agent runs the
pipeline idle until P1.3.1 registers the process sensor in
`daemon::sensors`. The alert requests answer "not available yet" until
P1.6.1.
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
- `config_file`: reading `agent.toml` with owner and mode checks.
- `logger`: one line per record with sd-daemon priority prefixes.
- `control`: the control socket: `socket` (file, mode, stale socket),
  `access` (peer credentials, roles, group database), `tap`
  (`events.tail` fan-out, subscriber buffers), `server` (the `control`
  thread, requests, `status`, limits).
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
refused, 4 startup error (including another agent on the socket).

## Tests

Unit tests per module; `tests/daemon.rs` and `tests/control.rs` run the
built binary unprivileged. The crate's own dev-dependency enables its
`test-hooks` feature for them: `ANTIMALWARE_TEST_SENSOR` (`tick` or
`flood`) adds a mock sensor and `ANTIMALWARE_TEST_CONTROL`
(`request=,idle=,write=,too_slow=` in milliseconds) shortens the control
timeouts. Release builds and builds without the feature have neither.

## Dependencies

- `log` (MIT OR Apache-2.0, no dependencies): the logging facade, so
  other crates log through the agent's logger.
- `signal-hook` (MIT OR Apache-2.0; `libc`, `signal-hook-registry`):
  signal handling without `unsafe` in this crate.
- `rustix` (already in the workspace) with `std`, `fs`, `rand`, `net`
  and `event`: `O_NOFOLLOW` opens, `getrandom(2)`, socket setup and
  `SO_PEERCRED`, `poll(2)` and `eventfd` (ADR-0020).
