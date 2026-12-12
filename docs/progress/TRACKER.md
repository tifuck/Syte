# Implementation tracker

Single source of truth for task status. Rules: [AGENTS.md](../../AGENTS.md)
section 5. Mark each task by hand the moment it is done and verified.

Markers: `[ ]` not started · `[~]` in progress · `[x]` done · `[!]` blocked · `[-]` dropped

- `[~]` append `(<branch>, started YYYY-MM-DD)`
- `[x]` append `(done YYYY-MM-DD, <branch>)`
- `[!]` append `(blocked: <reason>)`
- `[-]` append `(dropped: <reason>)`

IDs are permanent. New tasks take the next free number in their phase.

**Current phase:** P0 Repository foundation
**Next up:** owner answers Q1 to Q5 in OPEN-QUESTIONS.md; then P0-04, P0-05.

## P0 Repository foundation

- [x] P0-01 Repository scaffold: git, AGENTS.md, docs tree, plan, research, ADRs, tracker, directory READMEs (done 2026-12-12, chore/P0-01-repo-scaffold)
- [!] P0-02 Choose the project name; replace the working name `antimalware` and `<name>` placeholders (blocked: owner decision Q1)
- [!] P0-03 Choose the license; add `LICENSE`; GPL-compatible license for eBPF crate (blocked: owner decision Q2)
- [ ] P0-04 Cargo workspace skeleton: root `Cargo.toml`, one empty crate per `crates/` dir, `rust-toolchain.toml`, rustfmt and clippy config. Acceptance: `cargo build` and `cargo test` pass.
- [ ] P0-05 `scripts/check-hygiene.sh` implementing AGENTS.md section 8 patterns, plus opt-in pre-commit hook docs. Acceptance: flags a staged fake private key header and a `/home/<real-name>/` path; passes on a clean tree.
- [ ] P0-06 CI workflow (GitHub Actions, enabled when published): fmt, clippy `-D warnings`, test, `cargo deny` (licenses, advisories), secret scan.
- [ ] P0-07 Dev and test VM guide: disposable VM matrix (Ubuntu 24.04, Debian 12, Fedora current, Rocky 9), how to run privileged tests safely. Lives in `tests/README.md`.
- [ ] P0-08 `SECURITY.md` (private vulnerability reporting) and code of conduct before publishing (needs owner contact, Q8)
- [ ] P0-09 Replace AGENTS.md section 10 with real build, test, lint, run commands after P0-04.

## P1 Telemetry spike and event pipeline (Linux)

- [ ] P1-01 Spike: aya program on `sched_process_exec` tracepoint, CO-RE, ring buffer to userspace. Run on the oldest and newest target kernels. Write a research note with results and the go/no-go for ADR-0002.
- [ ] P1-02 Event schema v0 in `proto/` and `crates/common`: envelope, process key, process, file, network, auth, kernel, alert. Update architecture/OVERVIEW.md.
- [ ] P1-03 Process exec, fork, exit events with full context (see LINUX-SENSORS.md, process sensor).
- [ ] P1-04 Startup snapshot: walk `/proc` to seed the process tree.
- [ ] P1-05 Process tree state with lineage and exited-process retention window.
- [ ] P1-06 Kernel capability probe (BTF, ring buffer, BPF LSM, fanotify permissions, cgroup v2); backend selection; shown by `ctl status`.
- [ ] P1-07 Agent daemon skeleton: TOML config, logging, sensor to engine pipeline with bounded queues and drop counters.
- [ ] P1-08 `ctl events tail` over the control socket with peer-credential check.
- [ ] P1-09 Overhead benchmark harness (exec storm, file storm, connection storm); record baseline numbers in a research note.

## P2 Linux sensor coverage

- [ ] P2-01 File events on watched trees via fanotify (create, write-close, move, delete, attribute change) with process attribution.
- [ ] P2-02 FIM watchlists in `rules/fim/` (default sensitive list from DETECTION.md, per-distro paths).
- [ ] P2-03 Network connection events per process: connect, accept, listen, close; TCP and UDP; IPv4 and IPv6.
- [ ] P2-04 Per-remote-IP traffic accounting per process (bytes and packets in and out).
- [ ] P2-05 DNS queries and answers per process; IP-to-domain cache.
- [ ] P2-06 Security syscalls: ptrace, process_vm_writev, memfd_create and memfd exec, module load, bpf(), credential and capability changes, mount, kexec.
- [ ] P2-07 Auth events: SSH logins (success and failure), sudo, su, sessions; link sessions to processes.
- [ ] P2-08 Degraded-mode backends (netlink proc connector, sock_diag polling, inotify); document coverage gaps.
- [ ] P2-09 Container awareness: cgroup to container id and runtime.
- [ ] P2-10 Sensitive file reads (shadow, SSH private keys, cloud credentials) filtered in kernel.

## P3 Detection engine

- [ ] P3-01 Rule format v1 spec in DETECTION.md; parser with line-numbered validation errors.
- [ ] P3-02 Evaluator: single-event conditions, lineage conditions, sequences and thresholds in time windows.
- [ ] P3-03 Alert model: severity, confidence, ATT&CK ids, evidence, dedupe, incident grouping.
- [ ] P3-04 Built-in rule pack v1 from the DETECTION.md catalog; each rule with a scenario in `tests/scenarios/` and a test.
- [ ] P3-05 SHA-256 IOC matching with a verdict cache keyed by file identity.
- [ ] P3-06 YARA-X scanning: `ctl scan`, scheduled scans, scan on write-close and exec, limits.
- [ ] P3-07 FIM baseline DB, real-time diff, scheduled verify, classes (sensitive, system, custom).
- [ ] P3-08 Package integrity verification (dpkg, rpm) and package-transaction awareness.
- [ ] P3-09 Allowlists (path, hash, lineage, user, rule) with expiry and audit trail.
- [ ] P3-10 Rule pack versioning, per-rule enable and disable.

## P4 Response

- [ ] P4-01 Modes off, audit, protect; global and per rule; default audit (ADR-0006).
- [ ] P4-02 Guards: critical-process list, self, allowlist, rate limits, dry run.
- [ ] P4-03 Kill and suspend (SIGSTOP or cgroup freeze) for process or tree.
- [ ] P4-04 Quarantine vault with exact restore.
- [ ] P4-05 Pre-execution block via fanotify `FAN_OPEN_EXEC_PERM`; timeout and fail open.
- [ ] P4-06 IP block via nftables set with expiry.
- [ ] P4-07 Host isolation keeping the fleet server reachable; auto-expiry when server unreachable.
- [ ] P4-08 Action audit records.

## P5 Local operations (MVP release)

- [ ] P5-01 `ctl`: status, alerts, scan, quarantine, rules, allowlist, mode, process tree view.
- [ ] P5-02 systemd unit: resource limits, watchdog, restart policy.
- [ ] P5-03 Packaging: deb, rpm, tarball, install script; static build if feasible.
- [ ] P5-04 Outputs: journald, JSON lines file, webhooks (Discord, Slack, ntfy), email.
- [ ] P5-05 Local store retention and size caps.
- [ ] P5-06 User documentation: install, configure, tune, enable protect mode.
- [ ] P5-07 MVP release checklist and tag.

## P6 Fleet server

- [ ] P6-01 Protocol v1 in `proto/`: enroll, stream, heartbeat, commands, config and rule push.
- [ ] P6-02 Server skeleton: gRPC ingest, HTTPS API, SQLite with migrations.
- [ ] P6-03 Enrollment: tokens, internal CA, issue, rotate, revoke; mutual TLS.
- [ ] P6-04 Agent uplink: outbox, sequence resume, backoff.
- [ ] P6-05 Fleet views: hosts, health, alerts across hosts, timelines.
- [ ] P6-06 Remote actions with audit; per-agent accepted-action policy.
- [ ] P6-07 Web dashboard (TypeScript; framework ADR first).
- [ ] P6-08 Server notifications: email, webhooks, digest.
- [ ] P6-09 `ctl --server` remote mode.
- [ ] P6-10 Admin auth: password plus TOTP, scoped API tokens.

## P7 Hardening and performance (v1 release with P6)

- [ ] P7-01 Self-protection: guard agent files, detect stop and tamper, disable passphrase, last-gasp alert.
- [ ] P7-02 Signed releases and signed rule packs; verification before load.
- [ ] P7-03 Fuzz targets: rule parser, protocol decoding, file inputs to scanners.
- [ ] P7-04 Sandboxed scanner process (seccomp, no network, limits).
- [ ] P7-05 Performance pass against PLAN.md budgets; publish numbers.
- [ ] P7-06 Distro and kernel test matrix in VMs.
- [ ] P7-07 External security review before v1.

## P8 Advanced detection

- [ ] P8-01 Packet metadata: TLS SNI, JA4, HTTP host.
- [ ] P8-02 Opt-in pcap ring for flagged flows.
- [ ] P8-03 Per-host baselines and anomaly scoring (learning mode).
- [ ] P8-04 Beaconing and DNS-tunneling detection.
- [ ] P8-05 Ransomware: canary files, entropy and rename-rate heuristics.
- [ ] P8-06 Rootkit cross-view checks; foreign eBPF programs; kernel taint.
- [ ] P8-07 Process memory scanning with YARA-X (opt-in).
- [ ] P8-08 TLS plaintext via uprobes (opt-in; privacy review first).
- [ ] P8-09 Rollback of protected directories via snapshots.
- [ ] P8-10 Hardening and posture report.
- [ ] P8-11 Threat-intel feed ingestion with license checks.
- [ ] P8-12 Live queries across the fleet.
- [ ] P8-13 Desktop notifications on GUI hosts.

## P9 macOS

- [ ] P9-01 Research note and ADR: Endpoint Security system extension (Swift) plus Rust core bridge.
- [ ] P9-02 Apply for the Endpoint Security entitlement (owner action, lead time).
- [ ] P9-03 macOS sensor MVP: exec, file, network events into the shared engine.

## P10 Windows

- [ ] P10-01 Research note and ADR: ETW user-mode sensor first; driver and signing path later.
- [ ] P10-02 Windows sensor MVP via ETW.
