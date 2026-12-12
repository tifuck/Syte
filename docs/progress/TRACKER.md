# Implementation tracker

Index of all work: phases, sub-phases, tasks. The live state of every started
task (owner, steps done, where things live, handoff) is in its task file,
`tasks/<ID>.md`. Rules and procedures: [AGENTS.md](../../AGENTS.md) section 5.
This file changes only on `main`, through progress commits.

Markers: `[ ]` open · `[~]` started (task file says `active` or `paused`) ·
`[x]` done (merged to main) · `[!]` blocked · `[-]` dropped

Line formats:

- `- [ ] P2.2.1 Title. Needs: P1.3.1.`
- `- [~] P2.2.1 Title. Needs: P1.3.1. → [task](tasks/P2.2.1.md)`
- `- [x] P2.2.1 Title. → [task](tasks/P2.2.1.md) (done YYYY-MM-DD)`
- `- [!] P0.1.3 Title. (blocked: <reason>)`

Available work: `[ ]` tasks whose `Needs` are all `[x]`, and `[~]` tasks whose
task file says `paused`.

**Current phase:** P0 Foundation

## P0 Foundation

### P0.1 Repository and decisions

- [x] P0.1.1 Repository scaffold: git, AGENTS.md, plan, architecture drafts, research, ADRs, tracker, directory READMEs. → [task](tasks/P0.1.1.md) (done 2026-12-12)
- [x] P0.1.2 Tracking v2 (sub-phases, task files, live progress on main) and client-only scope. → [task](tasks/P0.1.2.md) (done 2026-12-12)
- [!] P0.1.3 Choose the project name; replace the working name `antimalware` and `<name>` placeholders. (blocked: owner decision Q1)
- [!] P0.1.4 Choose the license; add `LICENSE`; GPL-compatible license for the eBPF crate. (blocked: owner decision Q2)
- [!] P0.1.5 `SECURITY.md` with private vulnerability reporting, and a code of conduct, before publishing. (blocked: owner decision Q8)
- [~] P0.1.6 Refine plan, feature set (base AV + advanced + efficiency, excluding interactive firewall prompts), platform order (Linux, Windows, macOS), and tracker. → [task](tasks/P0.1.6.md)

### P0.2 Tooling

- [ ] P0.2.1 Cargo workspace skeleton: root `Cargo.toml`, one empty crate per `crates/` directory, `rust-toolchain.toml`, rustfmt and clippy config. Acceptance: `cargo build` and `cargo test` pass.
- [ ] P0.2.2 `scripts/check-hygiene.sh` (AGENTS.md section 8 patterns; also fails when a non-main branch changes `docs/progress/`) plus opt-in pre-commit hook. Acceptance: flags a staged fake private key header, a `/home/<real-name>/` path, and a progress edit on a branch; passes on a clean tree.
- [ ] P0.2.3 CI workflow (GitHub Actions, enabled when published): fmt, clippy `-D warnings`, test, `cargo deny`, secret scan, hygiene script. Needs: P0.2.1, P0.2.2.
- [ ] P0.2.4 Test VM guide in `tests/README.md`: disposable VM matrix (Ubuntu 24.04, Debian 12, Fedora current, Rocky 9), running privileged tests safely.
- [ ] P0.2.5 Replace AGENTS.md section 10 with the real build, test, lint and run commands. Needs: P0.2.1.
- [ ] P0.2.6 `scripts/progress.sh`: claim, step, pause, done subcommands that edit progress files and make the progress commit with lock retry and verification.

## P1 Telemetry spike and event pipeline (Linux)

### P1.1 eBPF feasibility

- [ ] P1.1.1 Spike: aya program on the `sched_process_exec` tracepoint, CO-RE, ring buffer to userspace, in a dev VM. Needs: P0.2.1, P0.2.4.
- [ ] P1.1.2 Run the spike on the oldest and newest target kernels; research note with results; go/no-go for ADR-0002 (supersede it if no-go). Needs: P1.1.1.

### P1.2 Data model

- [ ] P1.2.1 Event envelope and process key types in `crates/common`. Needs: P0.2.1.
- [ ] P1.2.2 Payload types: process, file, network, auth, kernel, alert. Needs: P1.2.1.
- [ ] P1.2.3 JSON lines encoding with schema version; control-socket message types; update OVERVIEW.md. Needs: P1.2.2.

### P1.3 Process telemetry

- [ ] P1.3.1 Exec events with full context (LINUX-SENSORS.md, process sensor). Needs: P1.1.2, P1.2.2.
- [ ] P1.3.2 Fork and exit events. Needs: P1.3.1.
- [ ] P1.3.3 Startup snapshot: walk `/proc` to seed the process tree. Needs: P1.2.2.
- [ ] P1.3.4 Process tree with lineage and exited-process retention. Needs: P1.3.2, P1.3.3.

### P1.4 Agent daemon skeleton

- [ ] P1.4.1 TOML config: defaults, validation, unknown-key errors. Needs: P0.2.1.
- [ ] P1.4.2 Pipeline: bounded queues, drop counters, logging, clean shutdown. Needs: P1.2.1.
- [ ] P1.4.3 Kernel capability probe (BTF, ring buffer, BPF LSM, fanotify permissions, cgroup v2) and backend selection. Needs: P1.1.2.
- [ ] P1.4.4 Control socket with peer-credential check; `ctl status` and `ctl events tail`. Needs: P1.2.3, P1.4.2.
- [ ] P1.4.5 Local store: SQLite schema and migrations for the event window and alerts. Needs: P1.2.2.

### P1.5 Measurement

- [ ] P1.5.1 Overhead benchmark harness (exec, file, connection storms); baseline numbers in a research note. Needs: P1.3.1, P1.4.2.

## P2 Linux sensor coverage

### P2.1 File sensor

- [ ] P2.1.1 fanotify watcher on watched trees: create, write-close, move, delete, attribute change. Needs: P1.4.2.
- [ ] P2.1.2 Attribute file events to process keys. Needs: P2.1.1, P1.3.4.
- [ ] P2.1.3 FIM watchlist format and default lists in `rules/fim/` (DETECTION.md sensitive list, per-distro paths). Needs: P1.4.1.
- [ ] P2.1.4 Sensitive file reads (shadow, SSH private keys, cloud credentials) filtered in kernel. Needs: P1.1.2.

### P2.2 Network sensor

- [ ] P2.2.1 Connection events per process: connect, accept, listen, close; TCP and UDP; IPv4 and IPv6. Needs: P1.1.2, P1.2.2.
- [ ] P2.2.2 Per-remote-IP traffic accounting per process (bytes and packets in and out). Needs: P2.2.1.
- [ ] P2.2.3 DNS queries and answers per process; IP-to-domain cache. Needs: P2.2.1.
- [ ] P2.2.4 Raw and packet sockets; promiscuous mode changes. Needs: P1.1.2.

### P2.3 Security syscalls and kernel events

- [ ] P2.3.1 ptrace and `process_vm_writev`. Needs: P1.3.1.
- [ ] P2.3.2 `memfd_create` and exec of memory or deleted files. Needs: P1.3.1.
- [ ] P2.3.3 Module load, `bpf()` loads by other processes, kexec, mount. Needs: P1.1.2.
- [ ] P2.3.4 Credential and capability changes. Needs: P1.3.1.

### P2.4 Auth and sessions

- [ ] P2.4.1 journald auth events: sshd (success and failure), sudo, su, login. Needs: P1.4.2.
- [ ] P2.4.2 Link login sessions (user, source IP) to the processes they start. Needs: P2.4.1, P1.3.4.

### P2.5 Coverage and context

- [ ] P2.5.1 Degraded-mode backends (netlink proc connector, sock_diag polling, inotify) and coverage-gap report in `ctl status`. Needs: P1.4.3, P1.4.4.
- [ ] P2.5.2 Container awareness: cgroup to container id and runtime. Needs: P1.3.1.

## P3 Detection engine

### P3.1 Rule language

- [ ] P3.1.1 Rule format v1 spec in DETECTION.md. Needs: P1.2.2.
- [ ] P3.1.2 Rule parser with line-numbered validation errors. Needs: P3.1.1.
- [ ] P3.1.3 Evaluator: single-event and process-lineage conditions. Needs: P3.1.2, P1.3.4.
- [ ] P3.1.4 Evaluator: sequences and thresholds in time windows. Needs: P3.1.3.

### P3.2 Alerts

- [ ] P3.2.1 Alert model: severity, confidence, ATT&CK ids, evidence, dedupe; stored locally. Needs: P1.4.5.
- [ ] P3.2.2 Incident grouping per process tree or session. Needs: P3.2.1.
- [ ] P3.2.3 Allowlists (path, hash, lineage, user, rule) with expiry and audit trail. Needs: P3.2.1.

### P3.3 Content scanning

- [ ] P3.3.1 SHA-256 IOC matching with a verdict cache keyed by file identity. Needs: P1.4.2.
- [ ] P3.3.2 YARA-X scanning: `ctl scan` and scheduled scans, with limits. Needs: P1.4.4.
- [ ] P3.3.3 Scan on write-close and on exec. Needs: P3.3.2, P2.1.1.

### P3.4 Integrity

- [ ] P3.4.1 FIM baseline database and real-time diff. Needs: P2.1.2, P2.1.3, P1.4.5.
- [ ] P3.4.2 Scheduled full verification; classes sensitive, system, custom. Needs: P3.4.1.
- [ ] P3.4.3 Package integrity verification (dpkg, rpm) and package-transaction awareness. Needs: P3.4.1.

### P3.5 Rule pack v1 (catalog in DETECTION.md; each rule with a scenario and a test)

- [ ] P3.5.1 Execution rules. Needs: P3.1.4.
- [ ] P3.5.2 Persistence rules. Needs: P3.1.4.
- [ ] P3.5.3 Privilege escalation and defense evasion rules. Needs: P3.1.4.
- [ ] P3.5.4 Credential access, discovery and lateral movement rules. Needs: P3.1.4.
- [ ] P3.5.5 Command and control, exfiltration and impact rules. Needs: P3.1.4, P2.2.3.
- [ ] P3.5.6 Rule pack versioning and per-rule enable and disable. Needs: P3.1.2.

## P4 Response

### P4.1 Control

- [ ] P4.1.1 Modes off, audit, protect; global and per rule; default audit (ADR-0006). Needs: P3.2.1.
- [ ] P4.1.2 Guards: critical-process list, self, allowlist, rate limits, dry run. Needs: P4.1.1.
- [ ] P4.1.3 Action audit records. Needs: P4.1.1.

### P4.2 Process and file actions

- [ ] P4.2.1 Kill and suspend (SIGSTOP or cgroup freeze) for a process or tree. Needs: P4.1.2.
- [ ] P4.2.2 Quarantine vault with exact restore. Needs: P4.1.2.
- [ ] P4.2.3 Pre-execution block via fanotify `FAN_OPEN_EXEC_PERM`; timeout and fail open. Needs: P4.1.2, P3.3.3.

### P4.3 Network actions

- [ ] P4.3.1 IP block via nftables set with expiry. Needs: P4.1.2.
- [ ] P4.3.2 Host isolation that keeps loopback, the allowlist and the operator's SSH access; auto-expiry. Needs: P4.3.1.

## P5 Local operations (MVP release)

### P5.1 CLI

- [ ] P5.1.1 `ctl alerts` list, show, acknowledge. Needs: P1.4.4, P3.2.1.
- [ ] P5.1.2 `ctl` scan, quarantine, rules, allowlist, mode commands. Needs: P5.1.1, P4.2.2.
- [ ] P5.1.3 `ctl` process tree view. Needs: P1.4.4, P1.3.4.

### P5.2 Outputs

- [ ] P5.2.1 Alert output to journald and a JSON lines file. Needs: P3.2.1.
- [ ] P5.2.2 Webhooks (Discord, Slack, ntfy, generic JSON) and email. Needs: P5.2.1.
- [ ] P5.2.3 Desktop notifications on GUI hosts. Needs: P5.2.1.

### P5.3 Install and run

- [ ] P5.3.1 systemd unit: resource limits, watchdog, restart policy. Needs: P1.4.2.
- [ ] P5.3.2 Packaging: deb, rpm, tarball, install script; static build if feasible. Needs: P5.3.1.
- [ ] P5.3.3 Local store retention and size caps. Needs: P1.4.5.

### P5.4 Release

- [ ] P5.4.1 User documentation: install, configure, tune, enable protect mode. Needs: P5.1.2.
- [ ] P5.4.2 MVP release checklist and tag. Needs: every other P1 to P5 task.

## P6 Hardening and performance (v1 release)

### P6.1 Self-protection

- [ ] P6.1.1 Guard agent binary, config, rules and state against modification. Needs: P4.2.3.
- [ ] P6.1.2 Detect stop and tamper attempts; disable passphrase; last-gasp alert to remote outputs. Needs: P5.2.2.

### P6.2 Supply chain

- [ ] P6.2.1 Signed releases. Needs: P5.3.2.
- [ ] P6.2.2 Signed rule packs, verified before load. Needs: P3.5.6.

### P6.3 Robustness

- [ ] P6.3.1 Fuzz targets: rule parser, control-socket messages, file inputs to scanners. Needs: P3.1.2, P1.4.4.
- [ ] P6.3.2 Sandboxed scanner process (seccomp, no network, limits). Needs: P3.3.3.

### P6.4 Performance and compatibility

- [ ] P6.4.1 Performance pass against PLAN.md budgets; publish numbers. Needs: P5.4.2.
- [ ] P6.4.2 Distro and kernel test matrix in VMs. Needs: P0.2.4.
- [ ] P6.4.3 External security review before v1. Needs: P6.1.2, P6.3.2.

## P7 Advanced detection

### P7.1 Network depth

- [ ] P7.1.1 Packet metadata: TLS SNI, JA4, HTTP host. Needs: P2.2.1.
- [ ] P7.1.2 Opt-in pcap ring for flagged flows. Needs: P7.1.1.
- [ ] P7.1.3 Beaconing and DNS-tunneling detection. Needs: P2.2.3.

### P7.2 Behavior depth

- [ ] P7.2.1 Per-host baselines and anomaly scoring (learning mode). Needs: P5.4.2.
- [ ] P7.2.2 Ransomware: canary files, write entropy, rename rate. Needs: P2.1.2.

### P7.3 Host depth

- [ ] P7.3.1 Rootkit cross-view checks; foreign eBPF programs; kernel taint. Needs: P2.3.3.
- [ ] P7.3.2 Process memory scanning with YARA-X (opt-in). Needs: P3.3.2.
- [ ] P7.3.3 Hardening and posture report. Needs: P5.4.2.

### P7.4 Opt-in extras

- [ ] P7.4.1 TLS plaintext via uprobes (opt-in; privacy review first; owner decision Q7). Needs: P7.1.1.
- [ ] P7.4.2 Rollback of protected directories via filesystem snapshots. Needs: P4.2.2.
- [ ] P7.4.3 Threat-intel feed ingestion with license checks. Needs: P3.3.1.

## P8 macOS

### P8.1 macOS sensor

- [ ] P8.1.1 Research note and ADR: Endpoint Security system extension (Swift) with a bridge to the Rust core.
- [ ] P8.1.2 Apply for the Endpoint Security entitlement (owner action; long lead time). Needs: P8.1.1.
- [ ] P8.1.3 macOS sensor MVP: exec, file and network events into the shared engine. Needs: P8.1.2.

## P9 Windows

### P9.1 Windows sensor

- [ ] P9.1.1 Research note and ADR: ETW user-mode sensor first; driver and signing path later.
- [ ] P9.1.2 Windows sensor MVP via ETW. Needs: P9.1.1.
