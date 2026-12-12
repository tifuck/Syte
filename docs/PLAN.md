# Project plan

Draft 1, 2026-12-12. Pending owner decisions are listed in
[progress/OPEN-QUESTIONS.md](progress/OPEN-QUESTIONS.md). Task-level status is
in [progress/TRACKER.md](progress/TRACKER.md); this file is the "what and why".

## 1. Vision

An open-source endpoint protection agent that sees what a machine is doing in
real time (processes, files, network, logins, kernel changes), recognizes
malicious behavior while it is happening, and stops it when it is sure. It
runs headless on servers, works fully offline on one machine, and optionally
reports to one self-hosted server so a handful or hundreds of machines are
watched from one place.

## 2. Principles

1. **Behavior first.** Signatures catch known files; behavior catches the
   attack in progress. We do both, but the engine is built around live
   behavior with full process context.
2. **See everything, stop only when sure.** Detection is always on. Automatic
   blocking happens only for high-confidence detections, and only when the
   operator enabled it (ADR-0006).
3. **Rare is suspicious.** Some changes are rare enough to always alert, even
   when the owner made them: SSH authorized keys, sudoers, PAM, `ld.so.preload`,
   kernel modules, new systemd units.
4. **Cheap by design.** Filter in the kernel, cache verdicts, bound every
   queue, measure the overhead of every sensor.
5. **Never the weakest link.** The agent runs as root and parses hostile data:
   memory-safe language, strict input limits, least privilege where possible,
   and no remote-shell feature.
6. **No vendor cloud.** Everything works offline. The fleet server is
   self-hosted and optional.
7. **Explainable alerts.** Every alert carries its evidence: process tree,
   user, session origin, files, connections, matched rule.

## 3. Scope

Goals:

- Real-time monitoring of processes, files, network and authentication.
- Detection: behavior rules, file content (YARA-X), hashes, file integrity,
  anomalies, rootkit checks.
- Response: kill, suspend, quarantine, block execution, block IPs, isolate host.
- Headless operation with a complete CLI; optional desktop notifications.
- Self-hosted fleet server with web dashboard and alert notifications.

Non-goals for now:

- Kernel modules (eBPF and fanotify only; ADR-0002).
- Email or web-proxy scanning, vulnerability or patch management, MDM.
- A hosted SaaS backend.
- Mobile platforms.
- Replacing a network firewall or a dedicated network IDS appliance.

## 4. Platforms

- **Linux first**, including headless server distributions.
- Proposed support target (owner to confirm, OPEN-QUESTIONS Q5):
  - Full feature set: kernel 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`).
    Covers Ubuntu 22.04+, Debian 11+, RHEL/Rocky/Alma 9+, current Fedora,
    Arch, openSUSE Leap 15.6+ and Tumbleweed.
  - Degraded mode on older kernels: fanotify, netlink proc connector, procfs,
    optional audit (see `architecture/LINUX-SENSORS.md`).
  - CPU architectures: x86_64 and aarch64.
- **macOS** after Linux v1 (P9): Endpoint Security system extension in Swift.
  Needs an Apple-granted entitlement.
- **Windows** after macOS (P10): ETW first; kernel drivers need Microsoft signing.

## 5. Feature set

Tiers: **MVP** = first usable single-host Linux release. **v1** = fleet
server and enforcement. **Later** = advanced. Research basis:
[research/2026-12-12-competitor-survey.md](research/2026-12-12-competitor-survey.md).

### 5.1 Visibility (sensors)

- MVP: process exec, fork, exit with full context (user, parent chain,
  command line, cwd, tty, session, container/cgroup).
- MVP: startup snapshot of all running processes, sockets and loaded modules.
- MVP: file events on watched paths (create, write, rename, delete, permission
  and ownership changes) with the responsible process.
- MVP: network connections per process (connect, accept, listen) for TCP and
  UDP, IPv4 and IPv6.
- MVP: per-remote-IP traffic accounting per process (bytes and packets in/out).
- MVP: security-relevant syscalls: ptrace, `process_vm_writev`, `memfd_create`
  plus exec of memory files, kernel module load, `bpf()`, credential changes,
  `mount`, capability changes.
- MVP: login and privilege events: SSH logins (success and failure), sudo, su.
- v1: DNS queries and answers per process, with an IP-to-domain cache.
- Later: packet metadata (TLS SNI, JA4 fingerprints, HTTP host), optional
  payload capture for flagged flows, opt-in TLS plaintext via uprobes.

### 5.2 Detection

- MVP: behavior rules on the live event stream, with process-lineage and
  time-window sequence conditions (`architecture/DETECTION.md`).
- MVP: built-in rule pack covering Linux persistence, privilege escalation,
  defense evasion, credential access, reverse shells, fileless execution,
  cryptominers, web-shell activity (catalog in DETECTION.md).
- MVP: file integrity monitoring with a hashed baseline, real-time diffs and
  scheduled full verification. A "sensitive" class always alerts.
- MVP: on-demand and scheduled scans: SHA-256 IOC lists and YARA-X rules.
- MVP: real-time scan on write-close and on execution.
- MVP: allowlists by path, hash, process lineage and rule.
- v1: package integrity verification (`dpkg --verify`, `rpm -V`) for system binaries.
- v1: versioned, signed rule packs with per-rule enable and disable.
- Later: per-host behavior baselines and anomaly scoring (learning mode).
- Later: beaconing and DNS-tunneling detection; ransomware heuristics
  (canary files, write entropy, rename rate).
- Later: rootkit checks (cross-view of processes, modules and sockets;
  foreign eBPF programs; kernel taint).
- Later: process memory scanning with YARA-X.

### 5.3 Response

- MVP: modes `off`, `audit`, `protect`, globally and per rule. Default `audit`.
- MVP: kill or suspend a process or a whole process tree.
- MVP: quarantine with exact restore (content, owner, mode, timestamps).
- v1: pre-execution block of known-bad files (fanotify `FAN_OPEN_EXEC_PERM`).
- v1: block remote IPs (nftables set with expiry).
- v1: host isolation: all traffic blocked except the fleet server and allowlist.
- Later: BPF LSM enforcement where the kernel enables it.
- Later: rollback of protected directories via filesystem snapshots.

### 5.4 Operations

- MVP: `ctl` CLI: status, alerts, scans, quarantine, rules, allowlist, mode,
  live event tail, process tree view.
- MVP: systemd service with resource limits and watchdog.
- MVP: alert output to journald, a JSON lines file for SIEM ingestion, and
  webhooks (Discord, Slack, ntfy), plus email.
- v1: `.deb`, `.rpm`, tarball and install script; static build if feasible.
- Later: desktop notifications on GUI hosts; Lynis-style hardening report.

### 5.5 Fleet

- v1: self-hosted server, single binary, SQLite by default.
- v1: enrollment with one-time tokens, mutual TLS, outbound-only agent connections.
- v1: all hosts, health, alerts and timelines in one web dashboard and CLI.
- v1: remote actions (scan, kill, quarantine, release, isolate, fetch file,
  push rules and config), all audited. No remote shell, by design.
- v1: offline buffering on the agent, resumed on reconnect.
- Later: live queries across hosts (osquery-style), PostgreSQL backend, RBAC.

### 5.6 Self-protection

- v1: protect the agent's binary, config, rules and state from modification.
- v1: alert on stop or tamper attempts; send a last alert to the server first.
- v1: passphrase required to disable protection locally.
- v1: signed releases and signed rule updates.

### 5.7 Simple extras with high value

- Alert on new listening ports, new SUID or capability binaries, new users or
  groups, sudoers and SSH config changes.
- Show who made a sensitive change: user, process, tty, SSH source IP.
- Honey files (canaries) in home and data directories.
- USB device attach events.
- Package-manager awareness: label changes made inside a package transaction.

## 6. Architecture summary

One privileged daemon per host. Sensors feed a bounded event pipeline into the
detection engine; alerts go to the response layer (gated by mode and guards),
the local store, local outputs, and the uplink to the fleet server. Details:

- [architecture/OVERVIEW.md](architecture/OVERVIEW.md): components, data flow, event model
- [architecture/LINUX-SENSORS.md](architecture/LINUX-SENSORS.md): telemetry sources and fallbacks
- [architecture/DETECTION.md](architecture/DETECTION.md): rules, FIM, scanning, catalog
- [architecture/RESPONSE.md](architecture/RESPONSE.md): modes, actions, guards
- [architecture/FLEET.md](architecture/FLEET.md): server, protocol, enrollment
- [architecture/THREAT-MODEL.md](architecture/THREAT-MODEL.md): attacks on the agent itself

## 7. Tech stack

- Rust (stable) for agent, CLI and server: ADR-0001.
- eBPF in Rust with aya, plus fanotify, for Linux telemetry: ADR-0002.
- gRPC (tonic) over mutual TLS (rustls), SQLite, single-binary server: ADR-0003.
- YAML behavior rules, YARA-X, SHA-256 IOC lists, signed packs: ADR-0004.
- TOML configuration.
- TypeScript web dashboard (framework chosen at P6).
- Swift for the macOS system extension (P9).

## 8. Performance budgets

Targets to validate in P1-09 and P7-05. Change them only with measurements.

- Idle steady state: under 1% of one CPU core, averaged.
- Heavy workload (for example a large compile): under 5% added wall time.
- Memory: under 150 MB RSS typical; hard cap enforced by systemd `MemoryMax`.
- Sensor-to-alert latency: p99 under 100 ms.
- fanotify permission decision: p99 under 5 ms on a cache hit; fail open on timeout.
- No unbounded queues. Dropped events are counted and raise a health alert.

## 9. Roadmap

Phases (task detail in [progress/TRACKER.md](progress/TRACKER.md)):

- **P0** Repository foundation: docs, workflow, workspace, CI, hygiene tooling.
- **P1** Telemetry spike and event pipeline: aya spike, event schema, process tree, daemon skeleton.
- **P2** Linux sensor coverage: files, network, syscalls, auth, fallbacks, containers.
- **P3** Detection engine: rule format, evaluator, rule pack, IOC, YARA-X, FIM.
- **P4** Response: modes, guards, kill, quarantine, exec block, IP block, isolation.
- **P5** Local operations: CLI, systemd, packages, outputs. **MVP release.**
- **P6** Fleet server and dashboard. **v1 release** together with P7.
- **P7** Hardening and performance: self-protection, signing, fuzzing, benchmarks.
- **P8** Advanced detection: packet metadata, baselines, ransomware, rootkits.
- **P9** macOS.
- **P10** Windows.

## 10. Risks

- **aya maturity for CO-RE across kernels.** Mitigation: P1-01 spike is a
  go/no-go gate; fallback is C eBPF with libbpf-rs (ADR-0002).
- **False positives with enforcement on.** Mitigation: audit by default,
  confidence gating, allowlists, scenario tests for every rule.
- **fanotify permission events can stall the system** if the agent is slow or
  hung. Mitigation: strict timeouts, fail open, exclude the agent's own I/O,
  watchdog.
- **Kernel diversity** (BPF LSM disabled by default on most distros, older
  enterprise kernels). Mitigation: capability probe at startup and documented
  degraded modes.
- **The agent as an attack target.** Mitigation: THREAT-MODEL.md, fuzzing,
  privilege separation of scanners, no remote shell.
- **Scope size.** Mitigation: strict phase order; MVP is single-host Linux.

## 11. Position

Open-source Linux tools each cover a slice: ClamAV and LMD scan files; Wazuh
is a broad HIDS with a heavy server stack; Falco, Tetragon and Tracee focus on
container runtime detection; osquery gives visibility, not prevention;
OpenSnitch is a desktop network firewall. Commercial EDRs combine everything
but are closed and paid. The gap we target: one light, open-source agent that
combines file scanning, behavior detection, file integrity, per-process network
monitoring and response, with a simple self-hosted server for small fleets.
