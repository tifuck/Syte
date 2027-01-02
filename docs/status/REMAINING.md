# Syte: remaining work

Start with [what works today](README.md). The `v0.1.5` tag has pack v10;
this source uses pack v12. Close the gaps in protection status and
alert delivery **before adding coverage**. Audit remains the default.

## Detection handoffs

Waves 10–20 give implementation priority, not release dates or new task
IDs. The P numbers retain their [phase and release scope](../PLAN.md#9-roadmap)
and historical references. Work on a prerequisite does not move a later
feature into the MVP or v1, authorize a release or supersede an ADR.

Apply these rules to **every wave**, including each part of wave 11:

- **One contract owner.** Assign one person to the role named in each wave.
  Agree on inputs, outputs, unknowns, compatibility and migrations first.
  The bold work items in each wave are proposed parallel assignments.
  Split by file, with one writer per shared interface. Serialize wiring,
  schema, IPC, pack manifest and packaging pins. Allow up to seven assignments
  alongside the contract owner, fixture owner and integrator. Require
  independent review before integration.
- **One acceptance pass.** Each slice includes its CLI and desktop behavior,
  tests and expected results. Integrate once per wave with the applicable
  [repository checks](../../AGENTS.md#build-and-test). Never weaken a
  check, guard, sandbox or fixture to pass. Use [disposable guests](../../tests/README.md)
  for the agent, installation and privileged checks. Require stock release
  builds with the matching sensor and pack, no test hooks or lab features.
  Verify installed UI behavior, not only browser fixtures. Report untested
  combinations as gaps, not passes.
- **Default gate.** First use a fresh install with unchanged packaged config,
  no overrides, local indicators or opt-ins. Set expected counts for Activity,
  reviewable detections and notifications. Compare with observed counts.
  Run opt-ins and local content separately with their own expectations.
  A stock binary with custom settings does not establish default coverage.
- **Evidence for exit.** Replay a positive, a near miss and benign use for
  each rule or feature. Include installs, upgrades, builds and logins. Require
  every expected match and **zero unexpected alerts or notifications**.
  Exercise hostile and oversized input, slow readers, saturation, loss,
  reload, disconnect and restart. Account for missing evidence and compare
  losses, latency, CPU and memory with the [baseline](../research/2026-12-18-core-performance.md).
  Bound queues, bytes, retention and time; never block collection on a
  client. Record results in tests and PRs; update [coverage](README.md) and
  remaining gaps with the code (ADR-0024).

## 1. Finish the existing Linux paths

### Wave 10. Trustworthy protection status and alert delivery

**Acceptance remains open.** The **common types lead** owns the status and
delivery contract across existing sensors, store and clients. The [installed
CLI](README.md#detect-and-investigate) and [desktop
checks](README.md#install-and-use-the-desktop) used local, unsigned bundles.
The corrected agent, CLI and desktop checks used `cde3fbeb`. The newer
`ca366ee0` covered [installed watch ages](README.md#monitor-a-host) by CLI
and on GNOME Wayland. Its [pressure and interruption
check](README.md#mixed-findings-and-interrupted-scans) failed the tray
comparison. The [`971ccd1b` evidence](README.md#wave-10-evidence) covers
some ages and one isolated reconnect, not all checks or fault paths.
Keep the clean-tree guard in `packaging/bundle.sh`. Use disposable guests
for remaining checks. Report faults that cannot be induced safely or
deterministically as unverified.

- **Coverage.** Verify [last successful
  checks](../architecture/OVERVIEW.md#last-successful-checks) where still
  missing for sensors, watches, detectors and outputs. Do not infer
  success from observation time, attachment or cumulative digest counts
  across generations. Confirm that accepted reloads reset detector and
  manual scan ages, not same-run sensor history. The staged tree result
  does not establish installed coverage. A positive `observations` age
  still needs a complete sample. All 12 [Debian visibility configurations](README.md#network-guest-evidence)
  reported incomplete samples, independently of the traffic checks.
  Stock system watches use fixed roots such as `/etc/cron.d`. Replacing
  a child file or a home watch does not replace the system root. Leave
  replacement unverified rather than disrupt live system directories.
  On installed guests, verify a failed directory recheck leaves the last
  success unchanged. A replacement mark must start with unknown age without
  resetting other directories.
  Keep missing evidence and gaps before restart unknown. Verify degraded
  health with missing, truncated, stale or malformed required evidence.
  `alerts.stored` and `alerts.updated` can advance before delivery is
  verified. The snapshot is not atomic. Verify that clients never infer
  recovery from a counter or overlook an outage when delivery is unknown.
- **Clients.** Compare CLI, tray, Overview and Settings for those gaps on
  installed GNOME Wayland. Exercise topology changes with active UDP and
  DNS traffic. Reconcile [drop sources](../architecture/LINUX-SENSORS.md#udp-gaps)
  on the installed clients. The three staged topology passes on `7aa1459b`
  neither explain earlier losses nor test the installed desktop. Resolve
  the Network role mismatch separately from checking that
  the controls work. Distinguish per-rule overrides and report-only behavior
  from pre-exec arming. Stock builds lack the permission responder even in
  `protect`. Positive arming belongs to the [separate lab
  gate](#separate-lab-gate-pre-execution-denial). `off` is not a privacy pause.
  Verify each age against its clock at the snapshot. Past success must not
  mask failure. The tray reports health, not individual ages.
  Check its status and label after disconnect, subscription and restart
  with the [new wake-ups](../../crates/ctl/README.md#status-indicator).
  Isolate the helper's status read under pressure and on restart. Require
  agreement after settlement, not just eventual convergence.
- **Wayland accessibility.** Recheck the redesigned lists, disclosure
  controls and alert-history notices in the installed WebKit window. For the [450×300 Overview
  check](../../tests/desktop-ui/overview/README.md), verify the exact last
  section bounds and selected range via AT-SPI. Confirm foreground focus
  during dialog and keyboard navigation, accessible labels and full screen
  reader traversal without blank windows or lost controls. In a five-key
  Orca check, positive SSIP replies covered only key echo, not control or
  heading labels. This does not prove silence. Live text alone did not prove
  the native selection. The Notifications role mismatch, compact layout,
  foreground activation and full Orca traversal remain open.
  Neither geometry retry yielded a valid grade: one missed the active-window
  check and the other the exact viewport. The separate Orca retry stopped
  at the quiet-start prerequisite. These retries do not establish application
  behavior.
- **Scan answers.** Compare file results, the last manual summary and
  stored alerts during mid-scan shutdown, missing or unreported checks
  and inbox overflow. A stopped service alone does not test interruption.
  The interrupted scan reply was observed, but its status summary was
  inaccessible during shutdown. A new boot cannot supply that comparison.
  Require exit 0 only for complete checks without a match, 16 for incomplete
  results without a match and 13 for a match even with gaps. No `clean` on
  a digest alone or without an applicable detector. Both clients must
  distinguish queued findings from commits.
- **Delivery.** Under mixed IOC/YARA inbox overflow, verify live client
  behavior before recovery, not just the final totals. Extend retry count,
  byte and age limits from source tests to installed guests. Test lost
  feedback, ordering, deduplication and losses.
  Recheck insert and update retries within one second under contention
  with the 200 ms lock timeout. This is not an I/O deadline. Earlier
  idle expiry did not exercise blocked writes. Force initial incident link
  retries, retry queue overflow, expiry and exhaustion.
  Observe the desktop, tray and helper during `alerts.update_refused` and
  `alerts.store_refused`, before a later commit restores delivery. The
  capacity test did not cover disk exhaustion. Verify it separately.
  Require live status, one local warning per episode even without SQLite
  and a later committed write for recovery. No response action may repeat.
- **Catch-up.** Extend the [alert cases](../../tests/desktop-ui/alerts/README.md)
  to GNOME rejection, not just client interruption. Suppressing a banner
  affects display; it does not show that GNOME rejected the submission.
  The [oversized-page check](README.md#oversized-alert-pages) passed on
  the installed Debian desktop under Xvfb.
  Verify original citations across restart, interrupted reads and explicit
  failures for an unreadable single row, missing targets or broken cursors.
  No loops, silent skips, false completion or duplicate findings.
- **Retention gate.** The installed pruning checks for
  [ADR-0016](../decisions/0016-always-on-service-and-clients.md) covered
  fresh helper logins with and without restart.
  Verify an already running helper reconnects after pruning, resuming
  from its in-memory checkpoint or relisting on agent restart. Require
  one replay with original evidence. Reconcile notifications under pressure,
  including refused inserts and updates, incident overflow and recovery
  after acknowledgement at the same cap. Batch totals and sample IDs
  cannot rule out missed or duplicate alerts.
  A [valid cursor](../../crates/store/SCHEMA.md#alert_change_counter)
  cannot prove replay. Only a superseding ADR may permit a durable, explicit
  gap instead of retention until acknowledgement.

**Exit.** Require the stock guest, installed UI and notification checks
above, including failure and recovery. Reach each retained target or show
its specific gap. Replay cannot restore pruned records, reconstruct unknown
history or prove a user saw a notification.

### Safety and release gates

- **Before new coverage**, verify the [default scenarios](../../tests/scenarios/README.md)
  in isolation. During learning, expect one `LNX-EXEC-0004` detection, no
  Activity and no notification for its fixture. After learning, expect one
  `LNX-EXEC-0009` Activity row across both launches, no reviewable detection
  and no notification. Separately verify installed behavior for the two
  `visibility-files.py` opt-ins with local hashes and listed-peer matches
  with local IP indicators. Date counters alone do not verify matching.
- **Also before new coverage**, validate rapid exits, key-only actors, PID
  reuse, namespace changes, unavailable optional probes, dpkg checksums and
  ambiguous or absent owners, stale or absent IP lists and exact
  `/etc/ld.so.preload` versus a sibling. Check post-exec, write-close, rename
  and download scans with replacement, missing handles, baseline reset and a
  stalled worker. Compare
  retained citations, CLI and desktop for all three pack v12 sequences,
  including expiry, reordering, reload and pressure. Require one fixed-reason
  notification with PID for each isolated qualifying chain, none for novelty
  or replay. The [fileless guest case](../../tests/scenarios/README.md#lnx-c2-0003-t1071)
  is negative only. Require a benign live positive too; constructed events
  and rule metadata do not close this gate.
- **Before widening response or releasing an upgrade**, verify the
  [portable interlocks](../architecture/UPDATES.md#transactional-upgrade) in a live
  upgrade, including failure, interruption and restart. Older agents may
  lack these checks. Verify that no mixed SQLite file set opens and no
  effect loses its audit, receipt or recovery claim on rollback. This is
  a risk to verify, not a demonstrated loss. Include partial vault moves,
  failed finalization and actual rescan results in the [stock action
  checks](#3-validate-guarded-response-and-operator-controls).
- **Before release**, verify [public update diagnostics](../architecture/UPDATES.md#public-update-status)
  on installed clients. Check CLI output, saved status, logs and Settings
  after fetch and activation failures. Require fixed reasons without
  mirror URLs, paths or free-form errors. A saved signature check proves
  neither installation nor current health. Older clients, pre-existing
  records and logs may still expose details.
  Check [release prerequisites](../../scripts/README.md#optional-release).
  Recheck the [pack v12 inventory](../../rules/README.md#pack-manifest),
  both packaging pins and stock guests before drafting. The
  `visibility-files.py` fixture expects `#min_agent: 0.1.6`. The release
  manifest's `min_agent` is a separate check.

See the [upgrade and diagnostic checks](README.md#install-and-use-the-desktop)
for the evidence and limits of each case.

## 2. Start live coverage and broader detection

### Wave 11a. Inbound TCP and connection history

**Acceptance open for 11a–c.** Wave 10 and the safety gates still apply.
The **network sensor lead** owns the event and evidence schema. Extend
[staged Debian checks](README.md#network-guest-evidence) to installed CLI,
native desktop and tray. Verify upgrades, older client and agent behavior
and schema migration separately. (P2.2.1, P3.5.5)

- **Sensor.** Extend [network acceptance](../../tests/integration/README.md#network-acceptance)
  across the kernel and architecture matrix, including older kernels,
  four-argument TCP receive, missing helpers or trampolines, BTF differences
  and partial attachment. The Fedora regression did not enable these hooks.
  Check that opt-ins off leave legacy hooks and event counts intact.
  Measure missed transitions under load, after detachment and on restart.
  Legacy LRU evictions and skipped kernel runs are not fully countable.
- **Identity.** Check actual callers on shared and transferred sockets,
  key-only actors before seeding, re-exec and exit races. Never backdate an
  image or infer current ownership, a container name or a route. Compare
  holder samples with socket lifetimes without joining by PID or tuple.
- **Indicators and views.** Verify sensor, list and effective rule status
  separately. Check installed destination help against actual inbound and
  UDP coverage. Test ordinary and approved lists separately and together
  on `net.connect` and `net.accept`. Verify `LNX-C2-0002`
  and `LNX-C2-0003` survive turning `LNX-C2-0001` off. Ordinary list
  dates remain advisory, not trusted expiry. Close provenance gaps: neither
  alert form alone shows outcome, peer, direction, matched prefix, list, source,
  generation and match time together. Require stale or invalid approvals
  to neither add hits nor suppress independent matches. Package
  `syte-network-import` in the portable bundle and exercise the signed
  offline importer on installed guests, including rollback refusal, expiry,
  interrupted publication and revocation. No third-party feed is approved.

**Exit.** Reconcile both families and directions against known guest peers,
including refusal, close, missing transitions, PID/socket reuse, namespace
changes and more than 512 stable tasks. Require each eligible task to appear
within a bounded rotation or have a recorded gap. Check exact and overlapping
prefixes, mapped IPv4, absent, expired, future and removed lists and failed
reload. Require one listed-peer match per isolated eligible attempt or
accept and none from a listener. Both clients must agree. History alone
cannot prove the sending process or authorize a response.

### Wave 11b. Private traffic accounting and DNS

After 11a, the **observations lead** owns attribution and retention fields.
(P2.2.4, P6.7.1, P6.7.2)

- **Traffic.** Extend the inherited TCP socket and UDP caller checks to
  descriptor transfers, concurrent owners, partial hooks and missed closes.
  Verify that unmeasured directions flag affected groups without assigning
  a socket delta to a caller. Check interval and running totals under pressure.
  Reconcile transient per-peer packet groups, losses and expiry on actual
  interfaces. Test point-to-point links, partial topology, address changes
  and pause/recovery separately from socket hooks. A socket call is not a
  wire packet.
- **DNS.** The live positive and ambiguity checks did not exercise a send
  returning after the question was observed. Verify [reply corroboration](../architecture/LINUX-SENSORS.md#dns-evidence)
  and its negative controls live, including missing accounting or a competing
  receive. Exercise dual A/AAAA sends, retries, shared addresses, unsupported
  replies, queue loss and resolver processes. No encrypted DNS visibility or
  inferred visits from shared addresses.
- **Privacy and clients.** Test accounting-only opt-out, a valid restriction
  with refused rules, UDP/DNS pause, access loss and expiry during slow reads.
  Check Settings, graphs, filters, scope changes, lost cursors, retained
  rows after restart, store pressure and failed purges including startup
  with monitoring disabled. Distinguish intentional UDP sampling from real
  losses. Verify transition headroom and that disk pressure yields to alerts.
  Compare CLI text and JSON against installed GTK Network, including window
  versus running totals, exact event and process keys, retained membership
  and partial searches. The [offline fixture](README.md#inspect-network-activity)
  does not verify the native bridge, accessibility or installer.

**Exit.** Compare known counts and gaps for local traffic, forwarding,
address changes, tunnels and recovery. Replay malformed, unanswered, expired
and conflicting responses. Require zero false links and no test names or
payloads in disabled views, caches, logs or notifications. A question does
not prove a visit; a resolver process need not identify its caller.

### Wave 11c. Offline address context

Keep acceptance behind 11b. The **offline data lead** owns the context
record. Validate the local display path in both clients. (P6.6.3)

- **Source review.** Follow the [research gates](../research/2026-12-26-offline-network-context-and-intelligence.md)
  and ADR-0009. Review operator-supplied snapshots, actual schemas, rights,
  credit, retention and removal. Record credential-free source and terms,
  edition, digest, trusted publication time, expiry and uncertainty.
- **Import and display.** Test the operator-authored format, root path
  checks, pins and refusal limits off the event path. Compare IPv4, IPv6,
  mapped and excluded special-use peers, country name and code, ASN,
  organization, prefix, source, generation and dates. Check that a revoked
  or expired snapshot cannot reach slow readers. Do not label historical
  ownership from a current estimate or identify a service by its ASN.

**Exit.** Use synthetic ranges, boundary addresses, reassignment, malformed
files, revocation, clock errors and failed reload. Require identical results
or explicit unknowns, no network requests, and no change in scores, alerts,
notifications or actions. Measure lookup latency and peak RSS. Never infer a
person, precise location or risk. Defer approximate city and region. No
provider, download, redistribution or feed is approved here.

### Wave 12. Installed software and execution

Use coverage and identity from 10 and 11a. Distinguish initial inventory,
installs, updates, removals and observed launches in Files, Processes and the
CLI. The **inventory lead** owns provenance records. (P3.6.2, P3.4.3, P6.6.5)

- **Inventory.** Reconcile bounded snapshots and transaction evidence by
  package, architecture, version, source and time. Cover dpkg/apt, rpm with
  dnf or zypper, and pacman. Distinguish Flatpak, Snap and language-managed
  packages from distro records, portable AppImages and manual copies. Never
  infer installation from execution.
- **Verification and views.** Extend sampled dpkg checks beyond the 256 MiB
  limit with fair, incremental work. Check rpm and full package metadata.
  Invalidate on file or database change. Link verified executions and
  npm, pip or cargo install-script children to transactions when supported.
  Never execute package code to inventory it or equate ownership with trust.

**Exit.** Compare install, upgrade, rollback, removal and restart with guest
package records. Contrast install without launch, launch without install,
changed bytes, diversions, conflicting owners and unreadable databases.
Require correct versions, no inferred history and no interruption for
routine updates. Skipped checks and unsupported sources stay unknown.

### Wave 13. Persistent file integrity

After 12, show in Files and the CLI what changed since a recorded baseline,
which paths are watched and where reconciliation is overdue. The **FIM lead**
owns watch scope and the baseline schema. (P1.4.3, P2.1.1, P2.1.2, P3.1.5,
P3.4.1, P3.4.2, P3.4.3, P6.7.7)

- **Watch coverage.** Load [watchlists](../architecture/FIM-WATCHLISTS.md)
  and rule paths. Prioritize authentication, privilege, loader, startup,
  service and package hooks before broader system trees. Add bounded nested
  watches. Account for the 32-home limit, nonstandard homes, nested mounts
  and missing roots.
- **Sensitive user scopes.** Keep home persistence, Downloads, browser
  extensions and document metadata separately opt-in. Never read document
  contents for metadata watches. Show exclusions and verify they also apply
  during reconciliation.
- **Reconciliation.** Persist versioned metadata and digests, flag backwards
  timestamps and schedule metadata-first checks. Reconcile on startup, late
  marks, replacement, mount changes, overflow and restart. Show overrides,
  expected writers, package evidence and `packages_never_write` exceptions.
- **Attribution and views.** Test actual event delivery per filesystem before
  selecting a backend. Extend beyond event pidfds only with lifetime proof.
  Pin targets, bound marks and hashing, never follow substituted paths.

**Exit.** Check rename, exchange, deletion, missed events, symlinks, unreadable
handles, reset and upgrade against independent before/after inventories.
Account for every change or report its gap. An upgrade must not hide an
unrelated change. A first digest is not known good; a later diff cannot
identify a missing writer or reconstruct every intermediate edit.

### Wave 14. Explainable baselines and incident scoring

Use attributed network, software and file evidence from 11–13. Show why a
process tree or incident warrants review, with contributing and missing facts
in Alerts and the CLI. The **engine lead** owns correlation and scoring.
(P2.4.1, P2.4.2, P3.1.4, P3.6.1, P3.6.3, P6.6.1, P6.6.2, P6.6.3, P6.6.7)

- **Learning.** Define expiry, reset and fair eviction for full first-seen
  storage. Extend verified paths to hashes, parent-child pairs and peers.
  Link journal authentication to session lifetimes before learning logins
  and sudo. A session leader is not authentication. Do not feed asynchronous
  first-seen results into sequences as contemporaneous events.
- **Network audit.** Extend [live detector checks](../architecture/DETECTION.md#network-audit)
  beyond the staged IP, domain, failure, bind and activity cases. Verify
  listener, inbound and outbound service changes, upload and download spikes,
  DNS bursts and near misses. Verify correlated findings and installed
  notifications against ordinary polling, fan-out, novelty and list hits
  alone. Test per-image profile expiry, file ID reuse, pressure, restart and
  erasure after opt-out with refused rules. Check same-key exec and write-close
  citations against unrelated, stale and reordered events. Sensitive reads
  still need a live producer. Verify the separately consented [PAM reader](../architecture/LINUX-SENSORS.md#auth-sensor)
  on stock guests with and without structured audit fields. Require a
  verified reporter, no user or session inference and no credential or
  message collection. Exercise exit, PID reuse, clock changes, journal
  rotation, source failure and auth-only opt-out with queued events.
  Synthetic projections do not establish deployed correlation.
- **Rules.** Extend two-step equality with bounded references and thresholds.
  Count late events and per-rule evictions. Combine provenance and argument
  signals with abnormal logins, new listeners, first network use, unusual
  uploads, generated domains and miner indicators. Check new destinations,
  bursts and repeated failed attempts separately from unknown outcomes.
  Require corroboration; never score address context. Gate deeper scans on
  evidence and cost.
- **Scoring and views.** Explain weights, time windows, confidence and dedupe
  keys. Review [incident escalation](../architecture/INCIDENTS.md#4-severity):
  low first-seen Activity can count toward three distinct rules; informational
  digest changes cannot. Separate that vote from actionable risk and delivery.

**Exit.** Replay learning, saturation, clock changes, reversed order, reload,
expiry and restart. Require reproducible scores with citations. Deduplicate
exact repeats without extra votes; preserve changes in digest, path or
severity within the same window. No notification from Activity or escalation
alone. Keep full host anomaly learning after v1.

### Wave 15. Process, kernel and sensitive access

After 13–14, explain unusual access and system changes in Processes, Files
and Alerts. The **Linux telemetry lead** owns actor, target and operation
fields.
(P1.3.1, P2.1.4, P2.2.5, P2.3.1, P2.3.2, P2.3.3, P2.3.4, P2.3.5, P2.5.2,
P3.5.1, P3.5.2, P3.5.3, P3.5.4, P3.5.5, P3.5.8, P3.5.10, P3.5.11,
P3.5.12, P6.6.4, P6.6.6)

- **Processes.** Recover verified short-lived exec and overlayfs identity
  where possible. Cover cross-process access, memfd creation, credentials,
  capabilities, renames and cgroup/container context. Filename hints never
  supply `process.exe`, a hash or a first-seen identity.
- **System and access.** Verify raw/packet socket opens and promiscuity
  transitions in guests, including missing FEXIT hooks, namespace filtering,
  opt-out and asynchronous release. Cover module and BPF loads, kexec,
  mounts, boot integrity and device access. Filter
  sensitive reads at source. Record metadata, not secret contents. Bound
  per-source rates and report missing hooks, portal visibility and losses.
- **Rules and views.** Extend the [catalog](../architecture/DETECTION.md)
  across execution, persistence, privilege, credential access, PATH/library
  hijacking, evasion, discovery, lateral movement, C2, exfiltration and
  impact. Separate destructive bulk changes from routine administration.

**Exit.** Check identity and outcome for each supported source, including
short exits, reuse and unavailable hooks. Compare inert mass rewrites,
renames, deletion and interference with synthetic backups against routine
backup rotation, restores, builds, sync, compression and upgrades. Require
zero benign bulk interruptions. Keep ransomware-specific
canaries, entropy and rate models on the [after-v1 track](#6-after-v1);
no automatic kill or claim of prevention.

### Wave 16. Automatic and scheduled scans, content and updates

Use verdicts from 10 and verified targets from 12–15. Show scope, progress,
coverage, content version and history in Files, Rules, Settings and the CLI.
The **scanner lead** owns job and content-generation records. (P2.1.6,
P3.3.3, P3.3.4, P3.3.5, P3.3.6, P5.1.2, P5.1.4, P5.1.5, P6.2.1, P6.2.2,
P6.3.2, P6.5.1, P6.5.2, P6.5.3, P6.5.4, P6.7.3)

- **Scheduling.** Extend verified write-close and rename checks beyond fixed
  watches and post-exec checks beyond interpreters to scripts. Share quick,
  full and custom profiles with scheduled, install and boot scans of running
  binaries and libraries. Add USB alerts and optional mount checks. Throttle
  on battery or under load; bound concurrent work, cancellation and retries.
- **Scanning and reports.** Isolate workers with input-only access, no
  network and resource limits. Cap archive depth, expansion and time. Bound
  optional ClamAV checks. Separate lower-severity unwanted software. Show
  per-engine skips and losses in scan history and daily/weekly reports.
  List profile exclusions and test scope boundaries; excluded is not clean.
  Invalidate clean-file marks on change or reload. Never hold an open for
  analysis or use the permission responder for these scans.
- **Content.** Review licences, source, confidence, positive matches and
  false positives for each refresh. Deduplicate overlapping indicators
  without losing source citations or inflating confidence. Distinguish whole
  releases from independent [signed packs](../decisions/0012-rule-pack-distribution-and-signing.md).
  Verify signatures, sizes and hashes before parsing, enforce agent and
  channel versions, reject downgrades, atomically swap and invalidate caches.

**Exit.** Exercise known test matches and benign corpora, oversized archives,
changed files, stalled workers, busy scans and interrupted schedules. No hung
opens or false completion. Reject invalid and incompatible updates, keep a
verified generation on failed replacement and prove rollback and key rotation.
An automatic scan is not an execution barrier or a guarantee of detection.

## 3. Validate guarded response and operator controls

### Wave 17. One investigation across clients

Use delivery, grouping and scan evidence from 10, 14 and 16. Open one
incident timeline from a notification, Alerts or the CLI. The **incident
lead** owns the read API and notification policy. (P5.2.1, P5.2.2, P6.7.5,
P10.2.3)

- **Evidence.** Page by stable IDs. Link member findings and Activity to
  cited events, process lineage, software, file changes, network history,
  scans and response records. Show observed versus inferred order, missing
  links, splits, pruning and recovery. Keep health separate from incidents.
- **Delivery.** Group related changes into one actionable notification with
  a fixed reason and safe local review target. Define acknowledgement,
  reopening and meaningful escalation without hiding a new critical finding.
  Bound retries and dedupe across login and reconnect. Add journald and JSON
  lines, then opt-in webhooks and email. Redact secrets and sensitive fields
  by default. No arbitrary links or commands from evidence.

**Exit.** Compare IDs, citations and severity across store, CLI and installed
window. Verify one interruption per qualifying episode, none for isolated
Activity, repeat delivery or score alone. Exercise client absence, hostile
text, large incidents and failed outputs. Expose unavailable evidence;
replay is retained state, not a complete event log.

### Wave 18. Guarded desktop actions and practical recovery

Use stable targets from 17 and enforce the safety gates in 10 before any
expansion. Show preview, refusal, audited outcome and recovery eligibility
separately in Alerts, Quarantine and Response Log. The **response lead**
owns the action and recovery protocol.
(P4.1.1, P4.1.2, P4.1.3, P4.2.1, P4.2.2, P4.3.1, P6.7.4, P10.1.7,
P10.2.6, P10.2.7)

- **Authorization.** Keep reads unprivileged. Resolve the bus name and
  independently review [proposed ADR-0022](../decisions/0022-desktop-ack-helper.md)
  and polkit policy before shipping acknowledgement. Bind it to the reviewed
  alert ID, revision and agent run. Refuse stale acknowledgements after a
  repeat, reopen or restart. Test that refusal, cancellation and denial write
  nothing. Require per-action authorization and agent-side guards. No
  elevated renderer or reconnect replay.
- **Exceptions.** Preview the exact allowlist scope, reason and expiry.
  Audit addition, removal and expiry. Verify unrelated matches remain visible
  and acknowledgement grants no exception.
- **Stock response.** Finish the [guest checks](README.md#experimental-manual-response)
  before widening any action. Validate `respond` on the production path:
  peer and namespace checks, missing `SO_PEERPIDFD`, one-use previews,
  suspend-aware expiry, changed or exempt targets, rate limits, redacted
  history and store failure before and after intent. Check actual state and
  receipts across restart. Resolve stranded claims without replaying effects.
- **Processes and network.** Verify kill and kill-tree, task pins, PID reuse,
  membership changes, protected processes, operator SSH and partial stops.
  Require durable per-member progress before multi-member suspend/resume.
  Test single-peer block/unblock, iproute2 JSON, nft compatibility, receipt
  ownership and expiry alongside other firewall managers. Check NEW-only
  rules including forwarded containers. Keep isolation separate, expiring
  and safe for loopback, allowlisted traffic and operator SSH.
- **Vault.** Prove quarantine and restore on a supported filesystem with
  pre-existing active fs-verity both ways. Verify exact names, pinned identity,
  metadata, package ownership, occupied paths, unsupported earlier entries,
  inventory and retention. Inject move, chmod, sync, rollback and audit failures.
  Inspect both locations and the receipt. Track rescan unavailable, scheduled,
  incomplete and completed separately, including the 32 MiB scanner versus
  64 MiB vault limits. Scheduling is not a verdict.
- **Ordinary files: design investigation only.** Separately review writer and
  mapping exclusion, descriptor pinning through replacement, crash-safe
  rollback, no-overwrite restore and package recovery. A copy is not
  containment. Without proof, refuse; never relax the fs-verity path.

**Exit.** Require live positive and refusal cases for each action and
recovery in isolated stock guests. No effect without confirmed intent, no
wrong target, no replay and no success for a partial or unknown outcome.
Kill is irreversible; identical-layout re-exec may be indistinguishable.
Forward hooks cannot prove full coverage or repair a flushed ruleset.

### Separate lab gate: pre-execution denial

Keep `preexec-lab` out of stock builds. Keep rules report-only until
explicit global and per-rule policy, high confidence and all [guards](../architecture/RESPONSE.md)
are verified. [Kernel delivery failures](../architecture/LINUX-SENSORS.md#file-sensor)
can deny execution without a Syte decision or audit. Descriptor headroom
and group closure cannot prevent this. It blocks release of the experiment,
not stock monitoring. (P2.1.7, P4.2.3)

In isolated disposable guests, prove stock, `off`, `audit` and ineligible
configurations set no permission mark. Separately exercise a synthetic
eligible lab match, exclusions for helpers, actors and scope, allowlist
changes, shutdown and uncertain audits. A refused reload after disarm must
keep reporting without rearming; a disarm timeout leaves closure unknown.
Measure full wait and fail-open latency under queue pressure, stalled reads
and slow storage. A userspace budget is not a kernel deadline.

## 4. Polish installation and ship the Linux MVP

### Wave 19. Consolidation, installation and accessibility

Use the validated views and guards from 10–18. Give desktop users one
install, consistent navigation and an accessible path from health to
review. Preserve headless operation. The **packaging lead** owns the install
and client lifecycle contract. (P5.3.2, P5.3.4, P5.3.6, P5.3.7, P5.4.1, P5.4.2,
P6.7.8, P10.2.8, P10.3.2, P10.3.3, P10.3.4, P10.3.5, P10.3.6)

- **Packaging.** Build signed deb and rpm packages with verified sensor,
  service, config and pack, plus desktop icons and AppStream metadata where
  requested. Resolve admin membership through NSS. Preserve CLI-only installs
  and both desktop removal choices; unattended removal keeps the service.
- **Lifecycle.** Combine first-run scans, baseline and learning in audit.
  Check boot before login, crash, stop/disable alerts, failed activation and
  removal, relogin and catch-up. Verify the systemd user launcher as well as
  XDG autostart, lingering sessions and no duplicate helper.
- **Desktop.** Consolidate repeated controls without hiding evidence. Verify
  Groups, Atlas, health, capabilities, hooks, drops, TCP filters, history,
  partial read retry and adaptive paging. Bound refresh work. Check keyboard,
  focus, screen reader, contrast, enlarged text and HiDPI on supported
  desktops. Repeat narrow-window validation in installed GTK/WebKit.
- **Pre-MVP measurements and retention.** Repeat the process baseline with
  whole-list sampling, concurrent readers, saturated send latency, rule and
  allowlist fan-out, file, network, scan and reload loads. Measure queue loss,
  disk high-water marks and retention lag. Prove safe migration and recovery
  for older stores without `auto_vacuum`. A page cap is not a disk cap.
  (P1.5.1, P1.5.8, P5.3.3)

**Exit.** Verify one agent, one helper per session, no duplicate notifications
and reachable controls after install, upgrade and relogin. Check both removal
outcomes against the selected service and data retention policy.
Document support gaps, setup, tuning and safe opt-in protection. One desktop
session does not establish distribution support.

**MVP gate.** Require the measurements and retention work above before
tagging, alongside all Linux P1–P5 and applicable pre-tag checks. A signed
preview, partial feature or lab evidence does not meet this gate.

## 5. Harden for v1

### Wave 20. Measured budgets, hardening and release gates

After integrated packaging, show measured support, fallback limits and
service degradation in `status`, Overview and Settings. The **release lead**
owns the acceptance matrix. (P0.1.10, P0.2.10, P6.1.1, P6.1.2, P6.1.3,
P6.3.1, P6.4.1, P6.4.2, P6.4.3, P6.4.4, P6.7.7)

- **Performance.** Repeat the pre-MVP measurements with the full v1 feature
  set on the packaged [VM matrix](../../tests/README.md#vm-matrix). Compare
  losses, storage growth and latency with the earlier results.
- **Hardening.** Fuzz bounded scanner, archive, rule and IPC inputs. Reduce
  service privileges against actual sensor and action requirements. Verify
  LSM guards or FIM fallback, protected disable and remote tamper alerts.
  Measure actual event delivery and unsupported rules on fallback backends.
- **Release.** Confirm private reporting, branch protections and required
  checks on pushes and fork PRs. Refresh CI pins and preview support and
  security guidance. Verify the release helper against GitHub on the next
  approved release. Do not infer support from startup probes or one benchmark.

**v1 gate.** Before tagging, require the earlier safety gates, independent
external review, all v1 checks and passing CI on the exact commit. Publish
packaged VM matrix results against the
[budgets](../PLAN.md#8-performance-budgets-and-efficiency-design): idle under
1% of one core, build overhead under 5%, typical RSS under 150 MB and p99
sensor-to-alert latency under 100 ms. Measure the lab permission path
separately: p99 cache hit under 5 ms and cache misses against the configured
budget. Meeting timing targets alone cannot clear the lab safety blocker.

**Publication gate.** The approved tag triggers an unsigned draft. Check
its assets against the manifest, sign the manifest offline and verify the
signature before publication. A tag or draft is not a signed release.

## 6. After v1

- **Advanced Linux detection.** Validate beaconing and DNS tunneling
  alerts against benign polling and resolver traffic. Add opt-in, capped
  local capture for flagged flows. Gate full host baselines and ransomware heuristics on
  validated file coverage, learning, benign bulk controls and measured false
  positives. (P7.1.1, P7.1.2, P7.1.3, P7.2.1, P7.2.2)
- **Host protection.** Use kernel and container context for cross-view and
  escape checks. Validate opt-in memory scans, posture reports, LSM coverage
  beyond fanotify and snapshot restore. (P7.3.1, P7.3.2, P7.3.3, P7.3.4,
  P7.3.5, P7.4.2)
- **Intelligence feeds.** Require separate licence and redistribution review,
  authenticated opt-in updates, expiry, delisting and rollback. Validate
  domain boundaries, reassigned peers and benign traffic. No approval follows
  from offline context or local IP lists. (P7.4.3)
- **Windows, then macOS.** Document the Windows sensor and signing design,
  then demonstrate ETW events in the shared engine. Start macOS design and
  entitlement work alongside Windows after that design is set. Once approved,
  demonstrate Endpoint Security process, file and network events.
  (P8.1.1, P8.1.2, P9.1.1, P9.1.2, P9.1.3)
