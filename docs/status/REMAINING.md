# Syte: remaining work

[What works today](README.md) defaults to audit and has narrow live
coverage. Manual response is separate from detection. Use disposable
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

1. **Keep activity separate from alerts.** Regression fixtures must keep
   low-confidence first-seen paths and informational digest changes distinct
   in Activity without hiding stronger matches or changing stored evidence.
   Distinguish TCP coverage from IP list availability. Match the exact
   `/etc/ld.so.preload` name, not a sibling.
2. **Now: validate input boundaries.** Exercise rapid exits, optional file
   probes, missing or ambiguous package owners, PID reuse, namespace
   changes and absent or old local IP lists. Preserve unknowns. Do not
   promote a filename, path owner, session leader or date to proof.
3. **Verify and scan.** Validate file attribution, dpkg comparisons,
   post-exec checks and watched write-close and rename scans in guests.
   Test expected upgrades, changed bytes, missing handles, replacement
   races, baseline reset and scanner stalls independently.
4. **Correlate and notify.** Validate both shipped sequences end to end in
   guests, comparing stored citations with the CLI and desktop timeline.
   Require one notification with a fixed reason and PID for a qualifying
   chain, none for isolated novelty or a replayed duplicate. Check expiry,
   out-of-order delivery, reload boundaries and losses under pressure.
5. **Manual response.** Extend the [stock guest checks](README.md#experimental-manual-response)
   to partial effects, unknown outcomes, redacted history and the remaining
   actions and recoveries.
6. **Lab-only protection.** Validate the permission path separately from live scans.
   Prove audit never intervenes, protected targets survive and timeouts
   fail open within the limits in section 3.

## 1. Finish the existing Linux paths

- **Verify short-lived execs.** A filename hint cannot recover the verified
  path when a process exits before the `/proc` read. `process.exe` rules and
  first-seen tracking still miss it, and hashing needs the live executable.
  Prove file identity on overlayfs too. (P1.3.1, P3.3.3, P3.6.1)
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

- **Validate file coverage.** Test actual mark behavior and event delivery
  on each target filesystem in a guest. Startup API checks alone cannot
  prove coverage. Choose between backends once a fallback exists.
  (P1.4.3, P6.7.7)
- **File events.** Extend attribution beyond kernels with usable event
  pidfds. Load the FIM watchlists and rule-derived paths, and cover
  subdirectories. Rescan a directory that appears late and notice file
  systems mounted over one. Retry transient failures when refreshing
  parent-directory marks, especially if the `/etc` mark is lost after a
  queue overflow. Add filtered sensitive reads. Test rename, replacement
  and unreadable handles on each new kind of watch.
  (P2.1.1, P2.1.2, P3.1.5, P2.1.4)
- **Integrity.** Extend the in-memory digest history to a persistent
  watchlist baseline. Show sensitive overrides, flag backwards timestamps,
  schedule metadata-first checks and verify dpkg/rpm transactions. Distinguish
  expected updates from tampering. Extend the sampled dpkg checksum check
  to full package metadata and rpm.
  Missing proof must never mark it unmodified. (P3.4.1, P3.4.2, P3.4.3)
- **Live scans.** Keep the permission responder separate from notifications
  and analysis. Exempt tracked helpers, fail open on timeout and invalidate
  clean-file marks on change or rule reload. Extend write-close checks
  beyond fixed watches and post-exec coverage beyond the interpreter to
  scripts. Prove a stalled scanner cannot hang file opens.
  (P2.1.7, P2.1.6, P3.3.3)
- **Scheduled scans.** Build quick, full and custom profiles on the same
  scanner. Cover running binaries and loaded libraries at install and boot.
  Throttle background work on battery or under load. (P3.3.4, P3.3.5, P3.3.6)
- **Connections and identity.** Track actual outbound TCP outcomes. A
  sampled `established` state cannot confirm a particular attempt, and a
  missing socket cannot prove refusal. Add live close, accept, listen and
  UDP events, raw sockets and promiscuous mode. Cover sockets held outside their
  original network namespace and gaps in bounded snapshots. Link journal
  authentication events to processes; a sampled session leader alone does
  not identify a login. Add container context from cgroups and test PID reuse.
  (P2.2.1, P2.2.4, P2.2.5, P2.4.1, P2.4.2, P2.5.2)
- **Process and kernel changes.** Extend process telemetry to cross-process
  access, memory-backed or deleted executables, module/BPF loads, kexec,
  mounts, credential changes and renames. Check event identity and loss
  reporting for each source. (P2.3.1, P2.3.2, P2.3.3, P2.3.4, P2.3.5)
- **Network indicators.** Require a trusted source, licence review and
  explicit expiry policy before relying on fresh IP indicators. Neither
  the reported generation date nor reload time proves freshness. Test
  fresh, expired, untrusted and failed-reload cases; never present stale
  or unknown data as current, or an attempt as a connection. (P3.5.5)
- **Rule inputs.** Extend references beyond direct two-step equality and
  add bounded thresholds. Measure missed out-of-order events and expose
  per-rule eviction reports. Sequences cannot use asynchronous first-seen
  results. First-seen history covers executable paths only and stops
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

## 3. Validate guarded response and operator controls

- **Manual policy.** Verify [the guards](../architecture/RESPONSE.md) on
  the production path in disposable guests: peer and namespace checks,
  preview expiry and reuse, stale or exempt targets, rate limits, store
  failure before and after intent, recovery after restart and concurrent
  changes. Resolve stranded receipts and partial effects without automatic
  replay. (P4.1.1, P4.1.2, P4.1.3)
- **Local actions.** Live tests of kill, kill-tree and successful quarantine
  and restore are still needed. Use files already sealed with fs-verity on
  a supported filesystem. Validate `SO_PEERPIDFD` availability and refusal,
  suspend-aware expiry, task pins, PID reuse, tree changes, protected
  processes, operator SSH and incomplete rollback. A same-layout re-exec
  may be indistinguishable. Multi-member suspension and resume need
  durable per-member progress. Verify active fs-verity and exact spelling,
  unsupported earlier vault entries and occupied restore paths. Package
  ownership, broader file support, vault inventory and retention remain
  open. (P4.2.1, P4.2.2)
- **Network actions.** Test block and unblock live in an isolated guest.
  Validate single-peer evidence, iproute2 JSON and
  nft compatibility, NEW-only filtering including forwarded container
  traffic, expiry and receipt ownership alongside other firewall managers.
  Forward hooks do not prove full coverage. A ruleset flush is not repaired.
  (P4.3.1)
- **Release blocker for `preexec-lab` only.** Keep it out of stock builds.
  [Linux event delivery errors](../architecture/LINUX-SENSORS.md#file-sensor)
  can deny an exec without a Syte decision or audit. Descriptor headroom
  checks and group closure do not guarantee fail-open behavior.
- **Automatic protection is separate.** Keep rules report-only until
  global and per-rule policy, high confidence and all guards are verified.
  In isolated disposable guests, verify stock, `off`, `audit` and ineligible
  configurations install no permission mark. Exercise a synthetic eligible
  match in `preexec-lab`, scope and actor exclusions, allowlist changes,
  shutdown and uncertain audits. Verify a refused reload keeps reporting
  without rearming and a disarm timeout leaves closure unconfirmed.
  Measure fail-open latency under queue pressure, stalled reads and a slow
  store. A userspace budget is not a kernel deadline. (P2.1.7, P4.2.3)
- **CLI and outputs.** Validate `respond` against the guest agent. Connect
  scan profiles and add scan history and daily/weekly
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
  Groups sidebar, Atlas, health and capability details, hook and drop
  summaries, TCP filters and adaptive page controls in the installed guest
  at enlarged text sizes. Check partial alert history and retry after long
  runs of Activity, beyond the isolated browser checks.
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
