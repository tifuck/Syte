# Project plan

This is the target design, not a coverage claim. For implementation status,
see [what works](status/README.md) and [what remains](status/REMAINING.md).
Record major trade-offs in [architecture decisions](decisions/README.md).

## 1. Vision

An open-source endpoint client for desktops and headless servers. Show what
ran, what changed and which peers were involved. Explain the evidence, what
Syte could not observe and what the operator can safely do next. Keep the
same answers available from the CLI, without a cloud service or a desktop
session. Limit CPU and disk use so monitoring can run continuously.

Name: Syte (ADR-0015). Binaries, packages and paths use `syte` (ADR-0023).

## 2. Principles

1. **Behavior first, signatures too.** Signatures catch known files; behavior,
   provenance and first-seen tracking catch attacks in progress. We combine
   both around live process context.
2. **Report coverage before confidence.** Distinguish what was requested,
   what is running and what delivered evidence. Silence, stale samples and
   partial checks are not a clean result. Default to audit. Automatic action
   needs explicit protection policy, high confidence and guards (ADR-0006).
3. **Rarity is context.** Keep first observations and routine changes easy to
   inspect without interrupting the operator. A rule protecting a sensitive
   target such as sudoers can warrant a finding on its own. Learning never
   hides such a match.
4. **Bound the cost.** Filter kernel events, verify package metadata, cache
   results only while their inputs remain valid and reserve expensive checks
   for selected targets.
5. **Never the weakest link.** The agent runs as root and parses hostile data:
   memory-safe language, strict input limits, least privilege where possible.
6. **Local first.** No vendor cloud and no central server in this repository
   (ADR-0007). Everything works offline; data leaves the host only through
   outputs the operator configures.
7. **Always on; every interface is a client.** The agent is a system
   service that starts at boot and runs whether or not anyone is logged in or
   has the CLI or desktop app open. `ctl`, the desktop app and the session
   helper only connect to it; closing them never pauses protection or
   alerting (ADR-0016).
8. **Explainable alerts.** Cite the rule, observed events, time and available
   process, identity, file and network context. Mark gaps rather than filling
   them from a later snapshot.

**Activity** is the record of observations worth keeping, such as a new
path. A **finding** explains why evidence warrants review. An **incident**
groups related evidence without changing individual findings. An
**interruption** is a separate decision: notify once when the operator has
something to investigate or coverage needs repair. A stored alert can carry
Activity. Neither its storage nor a higher incident score alone warrants a
notification or authorizes a response.

## 3. Scope

Goals:

- Real-time monitoring of processes, files, network, auth, devices and kernel
  state. Link software inventory and install, update and removal history to
  execution evidence without inferring one from the other.
- Base antivirus capabilities: on-access and on-demand scans (quick, full,
  custom), startup scan of running binaries, first-run onboarding, quarantine
  with restore, signed automatic updates, scan reports, archive scanning,
  optional ClamAV integration, PUA/hacktool category.
- Advanced detection: behavior rules, PATH and library hijacking, sensitive
  file integrity monitoring, data-stealer monitoring, command-line
  obfuscation, first-seen tracking, binary provenance, risk-scored process
  trees, unusual logins, network intelligence, desktop spyware signals,
  supply-chain install hooks, boot integrity, and later baselines, ransomware,
  rootkits and container escapes.
- Response: kill, suspend, quarantine, pre-exec block, IP block, host
  isolation.
- Full CLI for headless Linux servers and desktops; desktop notifications on
  GUI hosts. Linux GUI and installer work runs alongside the CLI before v1
  ([ADR-0021](decisions/0021-linux-desktop-runtime.md)).

Non-goals for now:

- A central management server or web dashboard for many clients (ADR-0007).
- Per-application interactive outbound firewall prompts on desktop
  (OpenSnitch-style).
- Kernel modules (eBPF and fanotify only; ADR-0002).
- Email or web-proxy scanning, vulnerability or patch management.
- Mobile platforms.
- Replacing a network firewall or a dedicated network IDS appliance.
- TLS plaintext inspection (decided 2026-12-12).
- Non-systemd distributions and kernels below 5.14 in the MVP (ADR-0011).

## 4. Platforms

Priority order:

1. **Linux and Linux CLI first** (phases P0 to P7): desktops and headless
   server distributions.
   - Support target (ADR-0011):
     - Full feature set: kernel 5.14+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`) on
       distributions in free vendor support: RHEL/Rocky/Alma 9+, Ubuntu 22.04
       LTS+, Debian 12+, current Fedora, Arch, openSUSE Leap 16+ and
       Tumbleweed. Oldest test kernel: Rocky 9.
     - Degraded mode on older kernels (v1, P6.7.7): fanotify, netlink proc
       connector, procfs, optional audit (see `architecture/LINUX-SENSORS.md`).
     - systemd is required (watchdog, journald, resource limits).
     - CPU architectures: x86_64 and aarch64.
2. **Windows second** (phase P8): user-mode ETW sensor first; kernel drivers
   (minifilter, WFP, ELAM) require Microsoft WHQL signing later.
3. **macOS third** (phase P9): Endpoint Security and Network system extensions
   in Swift bridging into the shared Rust core. Needs an Apple-granted
   entitlement.

## 5. Feature set

Tiers: **MVP** = first usable Linux release (P1 to P5). **v1** = MVP plus
hardening and v1 detection/scanning additions (P6). **Later** = P7 and beyond.
Research basis:
[research/2026-12-12-competitor-survey.md](research/2026-12-12-competitor-survey.md).

### 5.1 Visibility (sensors)

- MVP: process exec, fork, exit with full context (user, parent chain,
  command line, cwd, tty, session, container/cgroup).
- MVP: startup snapshot of all running processes, sockets and loaded modules.
- MVP: file events on watched paths (create, write-close, move, delete,
  attribute changes) with the responsible process, plus a clean-file cache
  using fanotify ignore marks, which the kernel clears on modification.
- MVP: kernel-filtered reads of sensitive files (`/etc/shadow`, SSH private
  keys, cloud/Kubernetes credentials, browser profiles, crypto wallets,
  password managers, GPG keys, `.git-credentials`, `.netrc`, shell history).
- MVP: per-process IPv4 and IPv6 network history. Distinguish TCP attempts,
  observed outcomes, listeners, accepts and closes from sampled socket
  holders and opt-in UDP activity. Keep unknown outcomes explicit.
- MVP: raw and packet sockets, promiscuous mode changes.
- MVP: security-relevant syscalls: ptrace, `process_vm_writev`, `memfd_create`
  plus exec of memory or deleted files, kernel module load, `bpf()` loads by
  other processes, credential and capability changes, `mount`, `kexec`.
- MVP: login and privilege events: SSH logins (success and failure), sudo, su,
  correlated with the processes each session starts.
- MVP: container awareness (cgroup to container id and runtime).
- v1: degraded mode on kernels below the support floor (P6.7.7).
- v1: opt-in per-process traffic accounting by peer (bytes and packets in
  each direction). Attribute DNS questions and answers to the requesting
  application, not just its resolver. Limit retention and expire links with
  the answer. Do not infer a visit from a query.
- v1: USB device attach alerts and optional scan on mount.
- v1: desktop spyware device access (input/keyboard `evdev`, webcam
  `video4linux`, microphone, screen capture).
- v1: boot integrity signals (Secure Boot state, `/proc/cmdline`, `/boot` and
  bootloader changes).
- Later: packet metadata (TLS SNI, JA4 fingerprints, HTTP host) and opt-in
  local packet capture of flagged flows, never sent to remote outputs.

### 5.2 Detection

- MVP: behavior rules on the live event stream, with event-type-indexed
  dispatch, fast multi-pattern matching, process-lineage conditions and
  time-window sequences (`architecture/DETECTION.md`).
- MVP: built-in rule pack v1 covering execution, persistence, privilege
  escalation, defense evasion, credential access and data-stealers, discovery,
  lateral movement, command and control, exfiltration, impact, and PATH and
  library hijacking (catalog in DETECTION.md).
- MVP: **first-seen tracking** (lightweight anomaly detection): new binary run
  on host, new parent-to-child pair, new network destination for a process,
  SSH login from a new IP or user, first sudo by a user.
- MVP: **binary provenance**: record package and checksum evidence alongside
  recent writes and user-writable locations. Leave missing facts unknown.
- MVP: **suspicious command-line analysis**: base64/hex blobs, encoded
  payloads, high-entropy arguments.
- MVP: file integrity monitoring (FIM) with a hashed baseline, real-time diffs
  and metadata-first scheduled verification. Prioritize `sensitive` entries:
  SSH keys and config, sudoers, PAM, `/etc/environment`, `/etc/update-motd.d/`,
  apt/dnf hooks, polkit, NSS, `~/.local/bin`, systemd generators, logrotate,
  sysctl, cron, `ld.so.preload`, kernel module and boot config. Apply the
  [watchlist policy](architecture/FIM-WATCHLISTS.md#51-classes): report
  expected writes at `info` only with evidence. Package transactions never
  lower severity on `packages_never_write` paths.
- MVP: inspect dpkg and RPM metadata and transaction records read-only.
  Compare files with recorded checksums without running package scripts.
  Distinguish ownership, checksum agreement, execution and trust.
- MVP: content scanning with SHA-256 IOC lists (verdict cached by file
  identity) and YARA-X rules: on write-close, on exec, on demand, scheduled
  (low CPU/IO priority, pauses on battery/heavy load), scan profiles (quick,
  full, custom), and install/boot scan of every running binary and loaded
  library.
- MVP: allowlists by path, hash, process lineage, user and rule (with expiry
  and audit trail).
- MVP: versioned rule packs with per-rule enable/disable, shipped with the
  package. Initial YARA and IOC content under the ADR-0009 content policy.
- v1: **automatic signed updates** with downgrade protection, atomic swap and
  rollback (release assets, Ed25519 signatures: ADR-0012).
- v1: **risk score per process tree**; suspicious trees escalate to deeper
  checks (deep scan, later memory scan and packet capture).
- v1: archive scanning (zip, tar, gz, xz) with depth, compression-ratio and
  size limits.
- v1: optional ClamAV integration (`clamd`) for extended signature coverage.
- v1: lower-severity category for unwanted software and hacking tools (PUA,
  miners, scanners).
- v1: unusual login patterns (new source, odd hours, success after repeated
  failures) and network signals such as new listeners, first network use,
  unusual transfers, generated domain names and corroborated Tor indicators.
- v1: optional [offline address context](research/2026-12-26-offline-network-context-and-intelligence.md)
  after traffic and DNS attribution. Display country, autonomous system
  number (ASN) and matched prefix with source and age. No per-address
  requests, identity inference, scoring, alerts or blocking from geography
  or affiliation. Context is separate from indicator matches and later feeds.
- v1: supply-chain install-script detection (npm, pip, cargo and similar
  spawning shells or unexpected network activity).
- v1: desktop spyware and boot integrity rules.
- Later: full per-host behavior baselines and anomaly scoring (learning mode).
- Later: beaconing and DNS-tunneling detection; ransomware heuristics
  (canary files, write entropy, rename rate).
- Later: rootkit cross-view checks (processes, modules, sockets; foreign eBPF
  programs; kernel taint); container escape detections; process memory
  scanning with YARA-X; threat-intel feed ingestion.

### 5.3 Response

- MVP: modes `off`, `audit`, `protect`, globally and per rule. Default `audit`.
- MVP: guards (critical-process list, self, allowlist, rate limits, dry run)
  and action audit records.
- MVP: kill or suspend (`SIGSTOP` or cgroup freeze) a process or tree.
- MVP: verified quarantine and receipt-bound restore without overwriting a
  new file. Preserve content, ownership and supported metadata; disclose
  differences and uncertain outcomes. A saved copy is not containment.
- MVP design goal, **lab only until safety is proven**: pre-execution denial
  of known-bad files (`FAN_OPEN_EXEC_PERM`). A dedicated responder must
  fail open on uncertainty. Bound cache misses in `protect` to a short hash
  and IOC check (ADR-0013). Interpreter scripts, direct `ld.so` invocation
  and memfd exec need separate detection; do not assume prevention.
- MVP: block remote IPs (nftables set with expiry, in the agent's own table,
  alongside firewalld, ufw and Docker rules).
- v1: host isolation keeping loopback, allowlist and active operator SSH
  access; auto-expiry unless confirmed.
- Later: evaluate BPF LSM enforcement where enabled for pre-exec gaps
  and snapshot-based rollback of protected directories.

### 5.4 Operations

- MVP: `ctl` CLI: status, alerts, scans (quick/full/custom), scan history and
  summary reports (`ctl report`), quarantine, rules, allowlist, mode, resume,
  unblock, config check, live event tail, process tree view. Read-only
  commands for an admin group; changes for root only. Separate whole-release
  updates from independent rule-pack updates (v1).
- MVP: report effective coverage and alert delivery consistently in the CLI
  and desktop clients. Show omissions, loss and recovery. A rule default of
  `off` is not a privacy pause.
- MVP: first-run onboarding: initial scan of running binaries and quick paths,
  FIM baseline creation, audit learning window.
- MVP: systemd service with resource limits (`MemoryHigh` throttle under a
  higher `MemoryMax`), watchdog, and reload on SIGHUP. Enabled and started on
  install, runs from boot with no login and restarts on exit; clients are
  optional (ADR-0016, P5.3.6, P1.4.7).
- MVP: alert outputs: journald, JSON lines file for SIEM ingestion, webhooks
  (Discord, Slack, ntfy, generic JSON). Remote outputs redact likely secrets
  in command lines by default.
- v1: email; desktop notifications through a per-user session helper. Link
  notifications to retained evidence, even outside the current page.
- MVP: `.deb`, `.rpm`, tarball and install script; static build if feasible.
- P10: one desktop download per distribution family that installs the app,
  the agent service, `ctl` and the session helper, and starts the service
  during install; the app connects to it when opened (ADR-0017, P10.3.4).
- MVP: local store retention and size caps.
- Later: hardening and posture report.

### 5.5 Self-protection (v1)

- Protect the agent's binary, config, rules and state from modification with
  BPF LSM hooks where the kernel enables them (fanotify cannot block writes,
  unlinks or renames); elsewhere, FIM tamper alerts and MAC policy guidance.
- Alert on stop or tamper attempts; send a last-gasp alert to configured
  remote outputs first.
- Passphrase required to disable protection locally.
- Signed releases and rule-pack signing key rotation (downgrade protection
  ships with automatic updates).

## 6. Architecture summary

One privileged daemon per host. Sensors feed a bounded event pipeline into the
detection engine; alerts go to the response layer (gated by mode and guards),
the local store and configured outputs. `ctl` talks to the daemon over a unix
socket. The daemon is always on and never waits for a client; `ctl`, the
session helper and the desktop app (P10) connect to it and catch up on
unacknowledged alerts when they start. Keep alerts until acknowledgement
(ADR-0016). Surface delivery failures even if the store itself is unavailable.
Details:

- [architecture/OVERVIEW.md](architecture/OVERVIEW.md): components, data flow, event model, IPC, efficiency pipeline
- [architecture/LINUX-SENSORS.md](architecture/LINUX-SENSORS.md): telemetry sources, clean-file cache, permission responder, fallbacks
- [architecture/DETECTION.md](architecture/DETECTION.md): rules, first-seen, provenance, FIM, scanning, catalog
- [architecture/RESPONSE.md](architecture/RESPONSE.md): modes, actions, guards
- [architecture/THREAT-MODEL.md](architecture/THREAT-MODEL.md): attacks on the agent itself

## 7. Tech stack

- Rust (stable) for the agent and CLI: ADR-0001.
- eBPF with aya, plus fanotify, for Linux telemetry: ADR-0002. CO-RE field
  reads through small C shims until Rust emits CO-RE relocations: ADR-0010.
- Licenses: `MIT OR Apache-2.0`; the eBPF crate `MIT OR GPL-2.0-only`:
  ADR-0009.
- Signed rule-pack updates (v1): ADR-0012.
- YAML behavior rules, YARA-X, SHA-256 IOC lists, signed packs: ADR-0004.
- Local IPC as JSON lines over a unix socket: ADR-0007.
- SQLite for the local store; TOML configuration.
- Swift for the macOS system extension (P9).

## 8. Performance budgets and efficiency design

Budgets to validate in P1.5.1 and P6.4.1. Change them only with measurements:

- Idle steady state: under 1% of one CPU core, averaged.
- Heavy workload (for example a large compile): under 5% added wall time.
- Memory: under 150 MB RSS typical, including the scanner child and YARA-X
  compiled rules (measured in P3.3.2); systemd `MemoryHigh` throttles before a
  higher `MemoryMax` hard cap.
- Sensor-to-alert latency: p99 under 100 ms.
- Lab permission decision: p99 under 5 ms on a cache hit; fail open on
  timeout. Target at most the configured hold budget on a cache miss in
  `protect` (default 100 ms, ADR-0013). Measure the full wait separately:
  a userspace deadline does not bound kernel delivery.
- No unbounded queues. Dropped events are counted and raise a health alert.

How to stay within budget:

1. **Event-driven monitoring.** Use kernel hooks for live events and bounded
   background passes for inventory, verification and gap recovery.
2. **Kernel-side filtering and clean-file cache.** Uninteresting events never
   cross into userspace. Clean files get a fanotify ignore mark, which the
   kernel clears when the file is modified.
3. **Reuse verified work.** Compare file bytes with package checksums. A
   path match alone must not exempt a file from scanning.
4. **Metadata-first FIM.** Scheduled integrity checks compare size, mode,
   owner, mtime and `ctime` first, hashing only when metadata changed.
5. **Smart content filtering.** Real-time scanning targets executables,
   scripts, shared libraries and configured types; skips large media and
   unmonitored filesystems. Verdicts are cached by file identity.
6. **Indexed rule dispatch.** Rules are indexed by event type and matched with
   compiled multi-pattern matchers (Aho-Corasick / RegexSet) instead of linear
   scans over every rule.
7. **Risk-gated expensive checks.** Deep scans, memory scans and packet
   capture trigger only on process trees whose risk score crosses a threshold.
8. **Polite background work.** Scheduled scans run at idle CPU and I/O
   priority (`nice`/`ionice`) and throttle or pause on battery or high load.

## 9. Roadmap

The 0.1.x Linux bundles are previews, not the MVP. The phases below define
scope. The [implementation order](status/REMAINING.md#detection-handoffs)
starts with [coverage and alert delivery](status/REMAINING.md#1-finish-the-existing-linux-paths)
before adding sensors. Include the CLI and desktop view with each change.
Wave numbers are priorities, not phase IDs or release commitments. Keep the
[Linux MVP](status/REMAINING.md#4-polish-installation-and-ship-the-linux-mvp),
[v1](status/REMAINING.md#5-harden-for-v1) and
[after-v1](status/REMAINING.md#6-after-v1) boundaries and accepted ADRs.

- **P0** Foundation: repository, decisions, tooling.
- **P1** Telemetry spike and event pipeline: aya spike, data model and platform-neutral core types, process telemetry, daemon skeleton, measurement, first end-to-end alert.
- **P2** Linux sensor coverage: files, clean-file cache and permission responder, network connections, syscalls, auth, containers.
- **P3** Detection engine: rule language, alerts, content scanning and profiles, integrity, rule pack v1 and initial content, provenance and first-seen.
- **P4** Response: control, process and file actions, network actions.
- **P5** Local operations: CLI and reports, outputs, install and first-run, release. **MVP release.**
- **P6** Hardening, performance and v1 detections: self-protection, supply chain, robustness, performance, v1 scanning/USB/ClamAV/PUA, v1 behavioral/risk-score/spyware/boot detections, v1 telemetry and outputs moved from MVP (traffic accounting, DNS, automatic updates, host isolation, email, desktop notifications, degraded mode). **v1 release.**
- **P7** Advanced detection: packet metadata/pcap, host baselines,
  ransomware, rootkits, container escapes, memory scan, posture report,
  BPF LSM enforcement and licensed feed ingestion.
- **P8** Windows, after the v1 release.
- **P9** macOS; its research can start with P8 because the Apple entitlement
  has a long lead time.
- **P10** Linux desktop alongside the CLI before v1: local read API, app
  shell, coverage, incident review, process and network evidence, indicator
  and packaging. See the [desktop design](design/DESKTOP-APP.md).

## 10. Risks

- **eBPF CO-RE from Rust is not native yet.** aya loads CO-RE objects, but
  Rust does not emit CO-RE relocations, so kernel-struct reads go through
  small C shims (ADR-0010; libbpf-rs as fallback). Mitigation: the P1.1 spike
  reads a field whose offset differs across kernels and runs one unrebuilt
  object on Rocky 9 and the newest kernel with the VM runner (P0.2.7).
- **Overlapping changes.** Use separate worktrees, review pull requests, and
  update [implementation status](status/README.md) with the code (ADR-0024).
- **False positives with enforcement on.** Mitigation: audit by default,
  first-run learning period, confidence gating, allowlists, scenario tests for
  every rule.
- **Permission events can stall execution or deny it before delivery.**
  Narrow marks, helper exclusions, deadlines and a watchdog cannot guarantee
  fail-open behavior. Keep the [permission path](architecture/LINUX-SENSORS.md#file-sensor)
  separate from monitoring and out of stock builds.
- **FIM noise on upgrades.** Package upgrades and DHCP rewrite watched files.
  Mitigation: package-transaction awareness in every FIM class, expected
  writers for dynamic files, package-managed paths in the `system` class.
- **Kernel diversity** (BPF LSM disabled by default on most distros, older
  enterprise kernels). Mitigation: capability probe at startup and documented
  degraded modes; kernel-matrix VM tests from P0 (P0.2.7).
- **The agent as an attack target.** Mitigation: THREAT-MODEL.md, fuzzing,
  privilege separation of scanners, signed updates with downgrade protection.
- **Locking out a remote operator** with host isolation or blocks.
  Mitigation: SSH access kept by default, automatic expiry, audit mode first.
- **Scope size.** Require end-to-end evidence from the first alert (P1.6.1)
  onward. Keep the MVP to single-host Linux; optional telemetry and outputs
  retain their v1 gates (P6.7).

## 11. Position

Open-source Linux tools each cover a slice: ClamAV and LMD scan files; Wazuh
is a broad HIDS that needs a heavy server stack; Falco, Tetragon and Tracee
focus on container runtime detection; osquery gives visibility, not
prevention; OpenSnitch is an interactive desktop firewall. Commercial EDRs
combine everything but are closed, paid and cloud-managed. The gap we target:
one light, open-source, local-first client that combines real-time file
scanning, behavior and first-seen detection, file integrity, per-process
network monitoring and safe response.
