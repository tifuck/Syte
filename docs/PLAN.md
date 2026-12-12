# Project plan

Draft 2, 2026-12-12. Pending owner decisions are listed in
[progress/OPEN-QUESTIONS.md](progress/OPEN-QUESTIONS.md). Task-level status is
in [progress/TRACKER.md](progress/TRACKER.md); this file is the "what and why".

## 1. Vision

An open-source endpoint protection client that sees what a machine is doing in
real time (processes, files, network, logins, kernel changes), recognizes
malicious behavior while it is happening, and stops it when it is sure. It runs
on desktops and on headless servers, managed through a CLI, and keeps all of
its data on the host.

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
   memory-safe language, strict input limits, least privilege where possible.
6. **Local first.** No vendor cloud and no central server. Everything works
   offline; data leaves the host only through outputs the operator configures.
7. **Explainable alerts.** Every alert carries its evidence: process tree,
   user, session origin, files, connections, matched rule.

## 3. Scope

Goals:

- Real-time monitoring of processes, files, network and authentication.
- Detection: behavior rules, file content (YARA-X), hashes, file integrity,
  anomalies, rootkit checks.
- Response: kill, suspend, quarantine, block execution, block IPs, isolate host.
- Full CLI for headless use; desktop notifications on GUI hosts.

Non-goals for now:

- A central management server or web dashboard for many clients (ADR-0007).
- Kernel modules (eBPF and fanotify only; ADR-0002).
- Email or web-proxy scanning, vulnerability or patch management.
- Mobile platforms.
- Replacing a network firewall or a dedicated network IDS appliance.

## 4. Platforms

- **Linux first**: desktops and headless server distributions.
- Proposed support target (owner to confirm, OPEN-QUESTIONS Q5):
  - Full feature set: kernel 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`).
    Covers Ubuntu 22.04+, Debian 11+, RHEL/Rocky/Alma 9+, current Fedora,
    Arch, openSUSE Leap 15.6+ and Tumbleweed.
  - Degraded mode on older kernels: fanotify, netlink proc connector, procfs,
    optional audit (see `architecture/LINUX-SENSORS.md`).
  - CPU architectures: x86_64 and aarch64.
- **macOS** after Linux v1 (P8): Endpoint Security system extension in Swift.
  Needs an Apple-granted entitlement.
- **Windows** after macOS (P9): ETW first; kernel drivers need Microsoft signing.

## 5. Feature set

Tiers: **MVP** = first usable Linux release (phases P1 to P5). **v1** = MVP
plus hardening (P6). **Later** = P7 and beyond. Research basis:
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
- MVP: DNS queries and answers per process, with an IP-to-domain cache.
- MVP: security-relevant syscalls: ptrace, `process_vm_writev`, `memfd_create`
  plus exec of memory files, kernel module load, `bpf()`, credential changes,
  `mount`, capability changes.
- MVP: login and privilege events: SSH logins (success and failure), sudo, su.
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
- MVP: package integrity verification (`dpkg --verify`, `rpm -V`).
- MVP: on-demand and scheduled scans: SHA-256 IOC lists and YARA-X rules.
- MVP: real-time scan on write-close and on execution.
- MVP: allowlists by path, hash, process lineage and rule.
- MVP: versioned rule packs with per-rule enable and disable.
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
- MVP: pre-execution block of known-bad files (fanotify `FAN_OPEN_EXEC_PERM`).
- MVP: block remote IPs (nftables set with expiry).
- MVP: host isolation: all traffic blocked except loopback, the allowlist and
  the operator's SSH access; expires unless confirmed.
- Later: BPF LSM enforcement where the kernel enables it.
- Later: rollback of protected directories via filesystem snapshots.

### 5.4 Operations

- MVP: `ctl` CLI: status, alerts, scans, quarantine, rules, allowlist, mode,
  live event tail, process tree view.
- MVP: systemd service with resource limits and watchdog.
- MVP: alert outputs: journald, a JSON lines file for SIEM ingestion,
  webhooks (Discord, Slack, ntfy, generic JSON), email, desktop notifications.
- MVP: `.deb`, `.rpm`, tarball and install script; static build if feasible.
- Later: hardening and posture report.

### 5.5 Self-protection (v1)

- Protect the agent's binary, config, rules and state from modification.
- Alert on stop or tamper attempts; send a last alert to remote outputs first.
- Passphrase required to disable protection locally.
- Signed releases and signed rule packs.

### 5.6 Simple extras with high value

- Alert on new listening ports, new SUID or capability binaries, new users or
  groups, sudoers and SSH config changes.
- Show who made a sensitive change: user, process, tty, SSH source IP.
- Honey files (canaries) in home and data directories.
- USB device attach events.
- Package-manager awareness: label changes made inside a package transaction.

## 6. Architecture summary

One privileged daemon per host. Sensors feed a bounded event pipeline into the
detection engine; alerts go to the response layer (gated by mode and guards),
the local store and the configured outputs. `ctl` talks to the daemon over a
unix socket. Details:

- [architecture/OVERVIEW.md](architecture/OVERVIEW.md): components, data flow, event model, IPC
- [architecture/LINUX-SENSORS.md](architecture/LINUX-SENSORS.md): telemetry sources and fallbacks
- [architecture/DETECTION.md](architecture/DETECTION.md): rules, FIM, scanning, catalog
- [architecture/RESPONSE.md](architecture/RESPONSE.md): modes, actions, guards
- [architecture/THREAT-MODEL.md](architecture/THREAT-MODEL.md): attacks on the agent itself

## 7. Tech stack

- Rust (stable) for the agent and CLI: ADR-0001.
- eBPF in Rust with aya, plus fanotify, for Linux telemetry: ADR-0002.
- YAML behavior rules, YARA-X, SHA-256 IOC lists, signed packs: ADR-0004.
- Local IPC as JSON lines over a unix socket: ADR-0007.
- SQLite for the local store; TOML configuration.
- Swift for the macOS system extension (P8).

## 8. Performance budgets

Targets to validate in P1.5.1 and P6.4.1. Change them only with measurements.

- Idle steady state: under 1% of one CPU core, averaged.
- Heavy workload (for example a large compile): under 5% added wall time.
- Memory: under 150 MB RSS typical; hard cap enforced by systemd `MemoryMax`.
- Sensor-to-alert latency: p99 under 100 ms.
- fanotify permission decision: p99 under 5 ms on a cache hit; fail open on timeout.
- No unbounded queues. Dropped events are counted and raise a health alert.

## 9. Roadmap

Phases (sub-phases and tasks in [progress/TRACKER.md](progress/TRACKER.md)):

- **P0** Foundation: repository, decisions, tooling.
- **P1** Telemetry spike and event pipeline: aya spike, data model, process telemetry, daemon skeleton, measurement.
- **P2** Linux sensor coverage: files, network, syscalls, auth, degraded mode, containers.
- **P3** Detection engine: rule language, alerts, content scanning, integrity, rule pack v1.
- **P4** Response: control, process and file actions, network actions.
- **P5** Local operations: CLI, outputs, install, release. **MVP release.**
- **P6** Hardening and performance: self-protection, signing, robustness, performance. **v1 release.**
- **P7** Advanced detection: network, behavior and host depth; opt-in extras.
- **P8** macOS.
- **P9** Windows.

## 10. Risks

- **aya maturity for CO-RE across kernels.** Mitigation: P1.1 spike is a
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
  privilege separation of scanners.
- **Locking out a remote operator** with host isolation or blocks.
  Mitigation: SSH access kept by default, automatic expiry, audit mode first.
- **Scope size.** Mitigation: strict phase order; the MVP is Linux only.

## 11. Position

Open-source Linux tools each cover a slice: ClamAV and LMD scan files; Wazuh
is a broad HIDS that needs a heavy server stack; Falco, Tetragon and Tracee
focus on container runtime detection; osquery gives visibility, not
prevention; OpenSnitch is a desktop network firewall. Commercial EDRs combine
everything but are closed, paid and cloud-managed. The gap we target: one
light, open-source, local-first client that combines file scanning, behavior
detection, file integrity, per-process network monitoring and response.
