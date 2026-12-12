# Architecture overview

Status: design draft (P0). Update this file when the implementation diverges.

## Components

| Component | Crate / dir | Runs as | Role |
|---|---|---|---|
| Agent daemon | `crates/agent` | root, systemd service | Wires everything below; one per host |
| Linux sensors | `crates/sensor-linux`, `crates/sensor-linux-ebpf` | inside agent | Collect raw telemetry, enrich, emit events |
| Detection engine | `crates/engine` | inside agent | Process tree state, rules, IOC, YARA-X, FIM, scoring |
| Response | `crates/response` | inside agent | Enforce actions under mode and guard checks |
| Local store | `crates/store` | inside agent | SQLite: events window, alerts, FIM baseline, quarantine index |
| Shared types | `crates/common` | library | Event schema, config, ids, errors |
| CLI | `crates/ctl` | admin user via sudo | Local control over a unix socket; remote mode against server |
| Fleet server | `crates/server` | service user | Ingest, storage, API, web dashboard, notifications |
| Contracts | `proto/` | n/a | Protobuf for agent-server and ctl-agent |
| Detection content | `rules/` | data | Behavior rules, YARA rules, IOC lists, FIM watchlists |

## Data flow on one host

```text
 kernel                                  agent daemon (root)
+-----------------------------+         +-----------------------------------------------+
| eBPF programs               |  ring   | sensors: decode, enrich                       |
|  tracepoints, kprobes/fentry| buffer  |  (process tree, users, containers, DNS cache) |
|  cgroup_skb, LSM (optional) +-------->|                    |                          |
| fanotify (file + exec perm) +-------->|                    v  bounded queue           |
| netlink, procfs, journald   +-------->| engine: rules, IOC, YARA-X, FIM, scoring      |
+-----------------------------+         |                    |  alerts                  |
                                        |                    v                          |
                                        | response: mode + guards -> kill, suspend,     |
                                        |           quarantine, nftables, exec deny     |
                                        |                    |                          |
                                        | store (SQLite) <---+---> outputs: journald,   |
                                        |                    |     JSONL, webhook, email|
                                        | uplink (gRPC, mTLS) <----> fleet server       |
                                        | control socket      <----> ctl                |
                                        +-----------------------------------------------+
```

## Process and thread model

- One daemon process. Dedicated OS threads poll the eBPF ring buffers and the
  fanotify descriptor, so slow analysis never delays the kernel side.
- A tokio runtime handles I/O: control socket, uplink, outputs, timers.
- A bounded worker pool does CPU-heavy work: hashing, YARA-X scans.
- fanotify permission events have their own fast path: cache lookup, then
  allow or deny within the timeout. Slow verdicts fail open and are finished
  asynchronously (alert, and quarantine if needed).
- P7-04 moves scanning of untrusted file content into a separate, sandboxed
  child process (seccomp, no network, resource limits).

## Event model

Every event shares an envelope:

- `event_id`: u64, monotonic per agent boot, plus `boot_id` for global uniqueness.
- `host_id`: UUID assigned at install or enrollment.
- `ts_mono_ns` (ordering) and `ts_wall` (display).
- `kind`: `process.exec`, `process.exit`, `file.write_close`, `net.connect`, ...
- `proc`: a process key plus a cached snapshot (see below).
- `payload`: kind-specific fields.

**Process key** = (pid, process start time in ns). PIDs are reused; the key is
not. Every event references the key so lineage stays correct after PID reuse.

The process tree keeps, per process: key, parent key, exe path, exe hash
(lazy), argv (bounded), cwd, uids and gids, capabilities summary, tty,
session id, login origin (for example SSH source IP), cgroup and container id,
start time, exit time. Exited processes stay for a retention window so late
events and sequence rules can still resolve them.

The schema is defined once in `proto/` and mirrored in `crates/common`
(P1-02). Breaking changes bump the schema version.

## Pipeline rules

- Every queue is bounded. On overflow, drop the oldest low-priority events
  first (never alerts), count drops per sensor, raise a health alert.
- Filter in the kernel first (eBPF maps hold watched paths, ignored
  processes, sampled kinds) so userspace sees only what matters.
- Cache verdicts by file identity (device, inode, mtime, size, ctime) so a
  file is hashed and scanned once until it changes.

## Local storage

SQLite in WAL mode under the state directory:

- `events`: rolling window, size-capped, for context and investigations.
- `alerts`: kept until acknowledged plus retention period.
- `fim_baseline`: path, hash, mode, owner, xattrs, mtime, package owner.
- `quarantine`: index of vault entries with original metadata.
- `outbox`: alerts and events not yet acknowledged by the fleet server.

## Filesystem layout on a host

`<name>` is the final project name (OPEN-QUESTIONS Q1).

- `/etc/<name>/agent.toml`: configuration.
- `/etc/<name>/rules.d/`: local rule overrides and allowlists.
- `/var/lib/<name>/`: state database, rule packs, quarantine vault, keys.
- `/run/<name>/ctl.sock`: control socket (root and an admin group only).
- Logs: journald; alerts also as JSON lines under `/var/log/<name>/`.

## Configuration

TOML. One file, sections per component. Every key has a default, so an empty
file is valid. Unknown keys are an error. `ctl config check` validates before
reload. Reload on SIGHUP without dropping sensors.
