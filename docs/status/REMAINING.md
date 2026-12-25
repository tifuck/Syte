# Syte: remaining work

[What works today](README.md) is an audit-only preview with narrow live
coverage. Widen it before enforcement. Use disposable
guests for privileged checks. IDs refer to the original task details in Git
history.

## Detection handoffs

Run the detection work in sections 1–3 in these waves. Keep the release
boundaries below: offline enrichment needs attributed traffic and DNS in
v1; feed ingestion stays after v1.

Use up to ten workers per wave. One owner settles shared event, evidence,
store and IPC changes (including unknown values and compatibility) with
example inputs and outputs first. Split up to seven independent slices by
file ownership; serialize edits to shared wiring and the pack manifest.
One worker maintains regression fixtures. Each slice hands its tests and
expected results to one integrator. Run one combined build and test pass
per wave, including applicable UI and disposable guest checks, not a build
per worker. Replay benign installs, upgrades, builds and logins every wave;
compare alert and notification counts, losses and latency to the baseline.
Require all expected matches and no unexpected alerts or notifications.

1. **Now: separate activity from alerts.** Split client presentation,
   network readiness, the exact `/etc/ld.so.preload` watch and its rule.
   Fixtures must keep low-confidence first-seen paths visible as activity
   without hiding stronger matches or changing stored evidence. Distinguish
   TCP sensor coverage from IP list availability. Match the watched path,
   not a sibling. This does not establish writer identity.
2. **Establish trustworthy inputs.** In parallel, cover short-lived execs,
   probe file capabilities, resolve package owners, validate local IP lists
   and extend socket and session attribution. Hand off stable identities
   or explicit gaps. Test PID reuse, unowned files and missing lists.
3. **Verify and scan.** After the probes, attribute file events. Use verified
   file identities for package checks and automatic post-exec scans; add
   FIM and write-close scans once writer events land. Test expected upgrades,
   changed bytes, replacement races and scanner stalls independently.
4. **Correlate and notify.** Feed attributed events and verified provenance
   into bounded sequences. Develop rules and client views against the same
   evidence fixtures. Require one actionable notification with reason and
   affected process for a qualifying chain, none for isolated novelty or a
   replayed duplicate. Test window expiry and out-of-order delivery.
5. **Manual response first.** After policy and dry-run checks, split local
   and network actions from authorized CLI controls. Demonstrate refusal,
   audit records and recovery for each applicable action in a guest.
6. **Opt-in protection last.** Reuse the tested guards and live scanner.
   Prove audit never intervenes, protected targets survive and timeouts
   fail open within the limits in section 3.

## 1. Finish the existing Linux paths

- **Cover short-lived execs.** The executable path is read from `/proc`
  after the exec. A process that exits first has none, so path rules, the
  SHA-256 check and first-seen tracking miss it. Overlayfs executables have
  the same gap. (P1.3.1, P3.3.3, P3.6.1)
- **Bound resource use.** Repeat the [process baseline](../research/2026-12-18-core-performance.md)
  now that one observation sample covers the whole live list, and extend
  it to concurrent queue send latency at saturation, rule and allowlist
  fan-out, and file and connection loads.
  Databases made before store retention keep `auto_vacuum` off: their file
  never shrinks. (P1.5.1, P1.5.8, P5.3.3)
- **Verify the publication settings.** Confirm private vulnerability
  reporting, PR protections and required checks on pushes and fork PRs.
  Update preview support and security response guidance. Keep CI pins
  current. (P0.1.10, P0.2.10)

## 2. Start live coverage and broader detection

- **Finish the capability probe.** Before the permission and wider file
  sensors use them, probe fanotify permission events, `FAN_MARK_IGNORE`, `FAN_MARK_EVICTABLE` and
  `FAN_REPORT_TARGET_FID`, and report the kernel against the support floor.
  Choose between backends once a fallback exists (P6.7.7). (P1.4.3)
- **File events.** Beyond narrow path watches, attribute changes to process
  keys, load the FIM watchlists and rule-derived paths, and cover
  subdirectories. Rescan a directory that appears late and notice file
  systems mounted over one. Retry transient failures when refreshing
  parent-directory marks, especially if the `/etc` mark is lost after a
  queue overflow. Add filtered sensitive reads. Test rename, replacement
  and unreadable handles on each new kind of watch.
  (P2.1.1, P2.1.2, P3.1.5, P2.1.4)
- **Integrity.** After file attribution, build a baseline from the watchlists.
  Show sensitive overrides, flag real-time changes and backwards timestamps,
  schedule metadata-first checks and verify dpkg/rpm transactions. Distinguish
  expected updates from tampering. Ownership alone is not verification:
  compare the observed file with package metadata and checksums. Missing
  proof must never mark it unmodified. (P3.4.1, P3.4.2, P3.4.3)
- **Live scans.** Keep the permission responder separate from notifications
  and analysis. Exempt tracked helpers, fail open on timeout and invalidate
  clean-file marks on change or rule reload. Then scan on write-close and
  extend the exec check, which only compares SHA-256 after the start, to
  YARA-X and scripts. Prove a stalled scanner cannot hang file opens.
  (P2.1.7, P2.1.6, P3.3.3)
- **Scheduled scans.** Build quick, full and custom profiles on the same
  scanner. Cover running binaries and loaded libraries at install and boot.
  Throttle background work on battery or under load. (P3.3.4, P3.3.5, P3.3.6)
- **Connections and identity.** Only the start of an outbound TCP connect
  is reported. Add its outcome and close, accept, listen, UDP,
  raw sockets and promiscuous mode. Join socket snapshots across namespaces
  to owners. Link journal authentication events to sessions and processes;
  add container context from cgroups. Test attribution across PID reuse.
  (P2.2.1, P2.2.4, P2.2.5, P2.4.1, P2.4.2, P2.5.2)
- **Process and kernel changes.** Extend process telemetry to cross-process
  access, memory-backed or deleted executables, module/BPF loads, kexec,
  mounts, credential changes and renames. Check event identity and loss
  reporting for each source. (P2.3.1, P2.3.2, P2.3.3, P2.3.4, P2.3.5)
- **Network indicators.** Require a trusted source, licence review and
  explicit expiry policy before relying on fresh IP indicators. A reload
  time cannot prove source freshness. Test fresh, expired, untrusted and
  failed-reload cases; never present stale or unknown data as current, or
  a TCP attempt as a successful connection. (P3.5.5)
- **Rule inputs.** Add bounded sequences and thresholds with out-of-order
  tests. First-seen history covers executable paths only and stops
  reporting new ones once full: decide how to make room, then track content
  hashes, parent-child pairs and, after network and login coverage,
  destinations, logins and sudo. Derive
  provenance from package checks and classify suspicious command arguments.
  (P3.1.4, P3.6.1, P3.6.2, P3.6.3)
- **Behavior pack.** Extend the few narrow experimental rules. As inputs
  land, cover execution, persistence, privilege
  changes, credential access, command and control, exfiltration, impact,
  path/library hijacking, evasion, discovery and lateral movement. Require a
  benign scenario, positive test and false-positive check per rule.
  (P3.5.1, P3.5.2, P3.5.3, P3.5.4, P3.5.5, P3.5.8, P3.5.10, P3.5.11, P3.5.12)

## 3. Add guarded response and operator controls

- **Policy before actions.** Once session and package identity are available,
  enforce global and per-rule modes, keeping audit as default. Require high
  confidence for automatic action. Test dry runs, allowlists, self, critical
  processes, operator SSH, package protection, rate limits and audit records
  for approvals and refusals. (P4.1.1, P4.1.2, P4.1.3)
- **Local actions.** Behind those guards, support process/tree termination,
  suspend and resume, plus quarantine with identity checks and exact restore.
  After live scans, test pre-exec denial on a fixture and fail-open behavior
  under a stall. Audit never holds exec. In protect mode, cap cache misses
  at 100 ms by default, 250 ms maximum. (P4.2.1, P4.2.2, P4.2.3)
- **Network actions.** Add expiring nftables IP blocks. Verify host and
  container coverage, recovery after a flush and coexistence with other
  firewall managers. (P4.3.1)
- **CLI and outputs.** Connect scan profiles, quarantine, restore, resume and
  unblock to the finished operations. Add scan history and daily/weekly
  reports. Deliver alerts to journald and JSON lines, then opt-in webhooks
  with secrets redacted by default. (P5.1.2, P5.1.4, P5.1.5, P5.2.1, P5.2.2)

## 4. Polish installation and ship the Linux MVP

- **Native packaging.** Build deb and rpm packages with the verified sensor,
  config, pack and service. Resolve admin membership through NSS. Test boot
  before login, crash recovery, stop/disable alerts and recovery from failed
  activation or removal. (P5.3.2, P5.3.7, P5.3.6)
- **Desktop distribution.** Extend the portable install and removal choices
  to native packages with icons and AppStream metadata. Verify both removal
  outcomes, relogin, notification catch-up and no duplicate helper. Only XDG
  autostart has installed evidence; check the systemd user launcher, lingering
  sessions, accessibility, HiDPI and other supported desktops. Verify the
  Groups sidebar, Atlas, health and capability details, and adaptive page
  controls in the installed guest at enlarged text sizes, beyond the isolated
  browser checks.
  (P10.3.2, P10.3.4, P10.3.5, P6.7.8, P10.3.3, P10.3.6, P10.2.8)
- **Desktop actions are separate from read access.** Before shipping the
  proposed acknowledgement helper, resolve the bus name, review polkit
  policy and test authorization, cancellation and stale alerts in an installed
  guest. Keep other mutations unavailable until their guarded backends and
  per-action authorization exist. Show real risk scores only once computed.
  (P10.1.7, P10.2.3, P10.2.6, P10.2.7)
- **MVP gate.** Combine first-run scans, baseline and first-seen learning in
  audit mode. Document installation, tuning and safe opt-in protection. Tag
  the MVP only after the Linux P1–P5 work and release checks pass; a signed
  preview is not that gate. (P5.3.4, P5.4.1, P5.4.2)

## 5. Harden for v1

- **Scanner and service.** Isolate scanning with input-only access, no network
  and resource limits. Bound archive expansion before fuzzing scanner, rule
  and socket inputs. With real sensor and action requirements known, reduce
  service privileges, guard files with LSM or FIM fallback, and test protected
  disable and remote tamper alerts. (P6.3.2, P6.5.1, P6.3.1, P6.1.3, P6.1.1,
  P6.1.2)
- **Updates.** Verify the release helper against GitHub on the next approved
  release. Extend release signing to native packages. For independent
  pack updates, verify signatures before parsing, reject downgrades, swap
  atomically, invalidate caches and test rollback and key rotation.
  (P6.2.1, P6.7.3, P6.2.2)
- **Coverage.** Add bounded optional ClamAV checks, USB alerts and mount scans,
  and lower-severity unwanted software findings. Report gaps on fallback
  sensor backends. Add redacted email and expiring host isolation that keeps
  loopback, allowlisted traffic and operator SSH reachable.
  (P6.5.2, P6.5.3, P6.5.4, P6.7.7, P6.7.5, P6.7.4)
- **Detection depth.** Attribute traffic totals and DNS to applications before
  adding offline network intelligence, unusual login, upload and miner rules.
  Use provenance and first-seen history to score trees and trigger deeper
  scans. Validate device-access, install-script and boot-integrity alerts
  against benign workloads. (P6.7.1, P6.7.2, P6.6.3, P6.6.2, P6.6.7, P6.6.1,
  P6.6.4, P6.6.5, P6.6.6)
- **v1 gate.** Publish packaged VM matrix results and measurements against
  targets: idle under 1% of one core, build overhead under 5%, typical RSS
  under 150 MB, p99 alert latency under 100 ms and permission cache hits
  under 5 ms. Complete external review and remaining v1 checks before tagging.
  (P6.4.1, P6.4.2, P6.4.3, P6.4.4)

## 6. After v1

- **Advanced Linux detection.** Build on flow and DNS telemetry for metadata,
  beaconing and tunneling signals. Keep flagged-flow capture opt-in, capped
  and local. Use host baselines and file events for anomaly and ransomware
  checks. (P7.1.1, P7.1.2, P7.1.3, P7.2.1, P7.2.2)
- **Host protection.** Use kernel and container context for cross-view and
  escape checks. Validate opt-in memory scans, posture reports, LSM coverage
  beyond fanotify, snapshot restore and licensed intelligence feeds.
  (P7.3.1, P7.3.2, P7.3.3, P7.3.4, P7.3.5, P7.4.2, P7.4.3)
- **Windows, then macOS.** Document the Windows sensor and signing design,
  then demonstrate ETW events in the shared engine. Start macOS design and
  entitlement work alongside Windows after that design is set. Once approved,
  demonstrate Endpoint Security process, file and network events.
  (P8.1.1, P8.1.2, P9.1.1, P9.1.2, P9.1.3)
