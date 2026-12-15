# packaging

systemd unit, deb and rpm packaging, tarball layout, install script, default `agent.toml`.

What exists:

- `agent.toml`: the default configuration the packages install as
  `/etc/<name>/agent.toml` (root-owned, mode `0600`). Every key is
  commented out and shows its default. A test in `crates/common`
  (`config.rs`) checks that the file, and the file with every key
  uncommented, parse to the defaults, and that it lists exactly the keys
  of the configuration type, in order. A task that adds a key adds it
  here. The paths use the working name `antimalware`; the rename
  (P0.1.3) changes them with the name in `crates/common`.
- `antimalware-agent.service`: the systemd unit of the agent (P5.3.1),
  named after the binary. Every directive has its reason in a comment
  above it; the sections below summarise them.

Status: default configuration (P1.4.1), systemd unit (P5.3.1). Packages
not started (P5.3.2); enabling the unit on install is P5.3.6. See
docs/progress/TRACKER.md.
Design: docs/architecture/OVERVIEW.md, ADR-0011, ADR-0016.

## The unit

Every directive exists in systemd 249 (Ubuntu 22.04, the oldest systemd
in the test matrix) and 252 (Rocky 9, ADR-0011) with the meaning it has in
current systemd; `systemd-analyze verify` accepts the unit on all six
matrix entries (systemd 249 to 262, `tests/integration/systemd-unit.sh`).

- Start: `Type=notify`. The agent sends `READY=1` once its pipeline and
  control socket run, so `systemctl start` returns only then.
  `NotifyAccess=main`: child processes that inherit `NOTIFY_SOCKET`
  cannot report readiness or feed the watchdog. Default dependencies
  (after `basic.target`: local file systems, `/run`, `/var`, journald),
  no network dependency, and `Before=systemd-user-sessions.service`:
  logins are allowed only after the agent is ready (ADR-0016). That is
  ordering only; a failed agent does not block logins, a hung start
  delays them by at most `TimeoutStartSec=30s`.
- eBPF programs: built into the agent binary at build time (the exec
  sensor's object, checked against its recorded SHA-256 by
  `crates/agent/build.rs`); the packages install no separate object and
  the agent reads none from disk. Package builds enable the agent's
  `require-exec-sensor` feature, which fails the build without the
  verified object or with `test-hooks` (`crates/agent` README, "Process
  sensor").
- Binary: `/usr/bin/antimalware-agent`, no arguments, so it reads
  `/etc/antimalware/agent.toml` or runs on the defaults when the file is
  missing. `/usr/bin` rather than `/usr/sbin` or `/usr/libexec`: one path
  on every supported distribution (Fedora merged sbin into bin), and
  admins run `--check-config` and `--version` by hand. `ctl` goes to
  `/usr/bin` as well.
- Reload: `ExecReload=/bin/kill -HUP $MAINPID`; the agent re-reads
  `agent.toml` and sends `RELOADING=1` and `READY=1` around it
  (below, "Changing the configuration"). `Type=notify-reload`, which
  sends the signal itself and waits for `READY=1`, needs systemd 253;
  the matrix starts at 249. `/bin/kill` exists on every matrix system
  (a link into `/usr/bin` on merged `/usr`; Debian's procps installs it
  in `/bin`).
- Restarts: `Restart=always` (ADR-0016), also after exit 0, with
  `RestartSec=2s`. Exit codes 2 (usage) and 3 (configuration refused) are
  excluded (`RestartPreventExitStatus=2 3`): the unit shows
  `failed (Result: exit-code)` with status 3, and the journal line names
  the file, line and key. A start limit of 10 starts in 300 s
  (`StartLimitIntervalSec`, `StartLimitBurst` in `[Unit]`) stops only a
  tight crash loop, which protects nothing anyway; a single crash comes
  back in about 2 s. When the limit is hit the unit is failed ("start
  request repeated too quickly") until an admin runs
  `systemctl reset-failed antimalware-agent` and starts it. systemd 252
  has no restart backoff (`RestartSteps=` arrived in 254).
- Watchdog: `WatchdogSec=10s`, `WatchdogSignal=SIGKILL`. The agent sends
  a keep-alive every 2.5 s, only while its consumer, control and sensor
  threads all make progress (`crates/agent`, `service::watchdog`). A
  hung or stopped agent stalls file access under fanotify permission
  marks until it dies (THREAT-MODEL.md); the kill releases them. Worst
  case an end user waits about 12.5 s for a hung thread, 10 s for a
  stopped (`SIGSTOP`) agent, then the restart follows after `RestartSec`.
  SIGKILL instead of the default SIGABRT: no core dump holding the events
  for longer or holding scanned data on disk.
- Timeouts: `TimeoutStartSec=30s`; `TimeoutStopSec=15s`, above the
  agent's 5 s shutdown deadline. `KillMode` stays `control-group`, so stop
  and kill reach helper processes too.
- Resources: `MemoryHigh=320M` throttles and reclaims, `MemoryMax=512M`
  is the hard cap (an OOM kill inside the unit, then a restart). The
  budget is 150 MB RSS typical including the scanner child and YARA-X
  rules (PLAN.md section 8); the cgroup is also charged for page cache
  of files the agent reads. `TasksMax=512`, `LimitNOFILE=65536`
  (fanotify event descriptors, eBPF objects, client sockets),
  `OOMScoreAdjust=-900` (a memory-exhaustion attack should not take
  protection down first; not -1000, so `MemoryMax` can still kill it).
  No CPU or IO weights: background scans lower their own priority.
- Directories: `StateDirectory=antimalware` (`/var/lib/antimalware`,
  `0700`) and `RuntimeDirectory=antimalware` (`/run/antimalware`,
  `0711`), owned by root: the modes the agent itself creates and accepts
  (it refuses a group- or world-writable directory). The runtime
  directory is removed on every stop and restart
  (`RuntimeDirectoryPreserve=no`), so no stale socket survives. No
  `ConfigurationDirectory=` (the packages own `/etc/antimalware`) and no
  `LogsDirectory=` yet (the alert file, P5.2.1, decides its mode).
- Sandboxing: only what holds for the whole planned feature set:
  `NoNewPrivileges=yes`, `LockPersonality=yes`,
  `SystemCallArchitectures=native`. Note for P6.1.1 and P6.3.2:
  `NoNewPrivileges` also stops SELinux domain transitions on exec unless
  the target domain is bounded, and AppArmor profile transitions; a MAC
  policy with a separate scanner domain must account for it.

Deliberately not set, each with the reason in the unit:

- `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
  `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`,
  `ProtectControlGroups`, `ProtectProc`, `ReadWritePaths` and the like:
  each gives the agent its own mount namespace. fanotify mount marks
  would then watch the agent's copies of the mounts instead of the
  host's, event paths would be the agent's view, and quarantine restore
  writes anywhere. `ProtectSystem=strict` with `ReadWritePaths` for the
  state directory fails on the last point alone.
- `PrivateNetwork`, `ProtectHostname`: nftables, netlink and the
  hostname must be the host's.
- `CapabilityBoundingSet`: needs the capability list of every planned
  sensor and action (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` for
  fanotify, `CAP_KILL`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`,
  `CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE`, `CAP_CHOWN` and `CAP_FOWNER` for
  quarantine restore, and more); a wrong set fails closed in confusing
  ways in a later task. Left to a hardening review once the sensors and
  actions exist.
- `SystemCallFilter`: left to the sandboxed scanner (P6.3.2).
- `RestrictAddressFamilies`: unix, netlink, inet and later `AF_PACKET`
  (packet capture, P7) are all needed.
- `RestrictNamespaces` (the scanner sandbox may unshare),
  `RestrictSUIDSGID` (restoring a quarantined setuid file),
  `RestrictRealtime` (the permission responder, P2.1.7, may need it),
  `MemoryDenyWriteExecute` (YARA-X runs a JIT), `ProtectClock` (implies
  a device policy), `UMask` (would silently narrow files a later task
  means to share).

`systemd-analyze security` rates the unit 9.0 ("UNSAFE"); for a root
security agent with this feature set that is expected, and the score is
information, not a target.

## Installing by hand

Until packages exist (P5.3.2), as root:

```sh
install -m 0755 antimalware-agent antimalware-ctl /usr/bin/
install -m 0644 packaging/antimalware-agent.service /usr/lib/systemd/system/
install -d -m 0755 /etc/antimalware
install -m 0600 packaging/agent.toml /etc/antimalware/agent.toml
groupadd --system antimalware   # read-only ctl access for its members
systemctl daemon-reload
systemctl enable --now antimalware-agent
```

On SELinux systems run `restorecon` on the installed files. The release
binary needs glibc 2.34 or later (every supported distribution has it).
Local changes go in a drop-in: `systemctl edit antimalware-agent`.

## Changing the configuration

`/etc/antimalware/agent.toml` must stay owned by root and not writable by
group or others (the packages install it `0600`); the agent refuses it
otherwise. After an edit, as root:

```sh
antimalware-ctl config check          # exit 0: valid; 8: refused; 9: unreadable
systemctl reload antimalware-agent
journalctl -u antimalware-agent -n 20 # what changed, what needs a restart
```

`ctl config check` reads the file with the agent's own reader, so its
verdict and message are the agent's. `systemctl reload` only sends SIGHUP: it
succeeds even when the agent refuses the file. A refused file changes
nothing; the journal has one error line with the key and line, the status
text (`systemctl status`) says the reload failed, and
`antimalware-ctl status` counts it (`config.reload_failures`,
`config.last_reload_failed` 1 until a reload succeeds).

A reload applies `agent.log_level`, `response.mode`, the `rules.*`
directories and `control.client_buffer_bytes` (for clients that attach
later). It reads the rule pack and `rules.d` again: their files and
directories must be owned by root and not writable by group or others,
and symlinks are not followed. A rule pack that fails while one is
active refuses the whole reload (the journal names the reason); see
`crates/agent/README.md`, "Rules". `agent.state_dir`, `pipeline.*`, `control.socket_path` and
`control.admin_group` need `systemctl restart antimalware-agent`; a
reload logs a warning for each one that differs and keeps the old value.
The table in docs/architecture/OVERVIEW.md, section "Configuration",
lists every key. Deleting the file does not reset to the defaults: the
running agent keeps its configuration (write an empty file for the
defaults). Sensors and connected clients keep running during a reload.

## Reading its status

- `systemctl status antimalware-agent`: state, main pid, the status text
  the agent sends (`running, N sensors`), memory and tasks.
- `journalctl -u antimalware-agent`: the agent's log at the right
  priorities (`-p warning` for problems only); restarts and watchdog
  kills appear as systemd lines (`Watchdog timeout (limit 10s)!`,
  `Scheduled restart job, restart counter is at N`).
- `systemctl show -p NRestarts -p ExecMainStatus -p Result antimalware-agent`:
  automatic restarts since the last manual start, the last exit status
  and why it ended.
- `antimalware-ctl status`: the agent's own view (identity, sensors,
  counters, `config.*` reload counters).
