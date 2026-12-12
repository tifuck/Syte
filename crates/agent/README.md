# crates/agent

The daemon. Reads and checks the configuration, keeps the host and boot
ids, runs each sensor on its own thread, moves their events through one
bounded queue to a consumer thread that stamps them, logs to stderr for
journald, and shuts down within a deadline on SIGTERM or SIGINT. Later
tasks add the engine (P1.6.1), store, outputs and the control socket
(P1.4.4).

Status: pipeline skeleton (P1.4.2). No sensor is wired yet: the agent runs
the pipeline idle until P1.3.1 registers the process sensor in
`daemon::sensors`.
Design: docs/architecture/OVERVIEW.md (process and thread model, pipeline
and efficiency rules). Each module's docs state its rules.

## Layout

A library plus a thin binary, so the pipeline is unit-tested:

- `queue`: the bounded priority queue, drop policy, counters, health.
- `runner`: sensor threads, stop deadline, failure recording,
  `MAX_POLL_TIMEOUT` for sensor authors.
- `stage`: the consumer thread, stamping, the `Consumer` trait.
- `pipeline`: the three together; counters for `ctl status`.
- `identity`: boot id, host id file in `agent.state_dir`.
- `config_file`: reading `agent.toml` with owner and mode checks.
- `logger`: one line per record with sd-daemon priority prefixes.
- `daemon`: command line, signals, exit codes.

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

Exit codes: 0 clean stop, 1 unclean shutdown, 2 usage, 3 configuration
refused, 4 startup error.

## Dependencies

- `log` (MIT OR Apache-2.0, no dependencies): the logging facade, so
  other crates log through the agent's logger.
- `signal-hook` (MIT OR Apache-2.0; `libc`, `signal-hook-registry`):
  signal handling without `unsafe` in this crate.
- `rustix` (already in the workspace) with `std`, `fs` and `rand`:
  `O_NOFOLLOW` opens and `getrandom(2)`.
