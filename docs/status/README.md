# Syte: what works today

**Linux preview, not the MVP.** The `v0.1.5` tag contains pack v10 (10
experimental behavior rules, including two sequences). This page describes
the **source tree** with pack v12 (13 experimental behavior rules,
including three sequences), not a release. See the [socket monitor](#inspect-network-activity)
and [guest evidence](#network-guest-evidence) for tested coverage and limits.
Check `syte-ctl rules list` for the active pack and modes.

By default the packaged agent attempts to observe **process exec, fork and
exit**, **outbound TCP attempts**, selected TCP transitions and **changes at
specific persistence paths**. Additional socket monitoring, UDP, DNS,
traffic accounting, network audit, journal authentication reports, disk
history and home watches are opt-in.
Audit is the default. Even in `protect`, behavior rules never act automatically.

See [remaining work](REMAINING.md) for gaps and release criteria. Task IDs
connect these summaries to the detailed logs in Git history. Where a feature
is partly implemented, only the working part is described here.

## Monitor a host

- The systemd agent runs independently of clients. A missing default
  configuration file selects defaults; an invalid file stops startup.
  SIGHUP reloads policy and other live settings. A refused rule replacement
  keeps the previous configuration but does not undo [network opt-outs](#inspect-network-activity).
  Readiness and watchdog messages do not guarantee a working
  store, control socket or sensors. Queues have count and byte limits.
  Slow readers can lose events without stopping detection.
  (P0.1.13, P1.4.1, P1.4.2, P1.4.6, P1.4.7, P1.4.8, P1.4.9, P5.3.1)
- Packaging requires the eBPF CO-RE object. A source build without it has
  no process or TCP attempt sensor. After exec attaches, a bounded `/proc`
  snapshot seeds ancestry; live observations take precedence. The tree keeps
  some exited processes for context. Fork, exit, TCP attempt and attributed
  file events carry at most a process key (PID and start time) for the actor,
  not an executable snapshot. The tree does not fill in `process.exe` on
  key-only events. Ancestry can be incomplete.
  Startup checks the PID and time namespaces and probes BTF,
  BPF ring buffers, the BPF LSM, cgroup v2, fanotify and
  systemd. Outside the initial PID or time namespace, or without BTF or
  ring buffers, the process sensor is not attempted.
  The kernel version floor and optional fanotify API checks are diagnostic;
  they do not establish file coverage or enable blocking.
  (P1.1.1, P1.1.2, P1.3.1, P1.3.2, P1.3.3, P1.3.4, P1.3.5, P1.3.6, P1.3.7,
  P1.4.3, P1.4.10)
- The same sensor reports outbound IPv4 and IPv6 TCP attempts at `SYN_SENT`.
  `net.connect` includes refused attempts without reporting the outcome.
  Separately, the stock sensor tracks establishment and close for recent
  outbound attempts in memory, not as additional rule events. Only an
  observed `SYN_SENT` to `CLOSE` counts as failure. Optional socket byte
  counters at close are not wire totals or proof of who sent the bytes.
  Missing transitions are unknown, not current socket state. (P2.2.1)
- A fanotify sensor reports changes to `/etc/ld.so.preload`, `/etc/crontab`,
  `/etc/profile`, `/etc/bash.bashrc` and direct children of `/etc/cron.d`,
  `/etc/profile.d` and `/etc/systemd/system`, not subdirectories.
  Process attribution requires the initial PID and time namespaces and a
  verified lifetime, never a PID alone. This does not identify the writer.
  File identity and metadata require a matching kernel target handle and
  pinned regular child, and are absent on deletes.
  `sensor.file.ld_so_preload.watched` reports coverage of that exact name,
  not whether the file exists. (P2.1.1)
- [Packet and home monitors](../../crates/agent/README.md#optional-monitors)
  require root in host namespaces and a restart to enable.
  `udp_monitor` reports local unicast endpoints and lengths in `observations`.
  `dns_queries` requires it and adds selected outbound UDP/53 questions.
  This packet view shows no caller, answer or delivery. Verified local
  point-to-point links can participate. Excluded addresses (for example,
  on forwarding or bridged interfaces) can leave `network.udp.partial`
  coverage. Failed topology checks can pause capture independently of
  socket operations.
- The two home options use inotify on at most 32 eligible local accounts
  (`/home/<user>`, UIDs 1000–59999). They report writable closes and moves
  into watched directories, not existing contents, nested trees or writers.
  `scan_downloads` checks eligible single-link, user-owned files directly
  in Downloads, excluding common partial-download names.
  `watch_user_persistence` reports metadata only at selected shell startup,
  SSH authorization, desktop autostart and user systemd paths.
- **Health is a snapshot.** A successful `syte-ctl status` can report
  degraded health. It shows the running generation, observation time in
  agent uptime and a state and reason per check. For the packet and home
  monitors it separates requested settings, running settings and observed
  coverage. A pending restart or paused capture can leave optional gaps
  even with `health ok`.
- `coverage.checks[].last_success_age_s` gives whole seconds since a
  [specific operation](../architecture/OVERVIEW.md#last-successful-checks)
  at the status snapshot. An absent age is unknown. A later failure can
  leave the earlier success visible. Uptime bounds the age of successful
  startup probes. `observations` dates the last complete published sample.
  System watches date directory rechecks, not file reads. A new mark
  starts without an age.
- The CLI, Overview and Settings label each reported age. Examples
  include process and connect queue admissions, TCP transitions, UDP and
  DNS checks, home watch rechecks, consumer batches, process list changes,
  first-seen paths and stream writes. A full socket write does not prove
  receipt or display. Store and delivery share the verified write age.
  Accepted reloads reset [detector and manual scan
  ages](../architecture/DETECTION.md#content-scanning-and-updates), not
  same-run sensor history. Configuration, pack and IP list date checks
  are distinct from behavior passes, IOC lookups and public YARA scans.
  CLI status and Network's **Recent activity** separate [UDP drop
  sources](../architecture/LINUX-SENSORS.md#udp-gaps) from failed
  statistics reads. Earlier totals cannot identify a drop's cause.
- `health ok` requires live core checks for startup probes, exec, fork, exit,
  TCP, system watches, the process tree, queues, workers, configuration,
  rule pack, detectors, store and alert delivery. Missing required evidence,
  truncated counters or a refused pack prevent it. At least one active
  behavior rule, SHA-256 indicator or public YARA rule is needed. An open
  store alone leaves delivery unknown until a verified alert write this run.
  CLI status shows `active=0` for a known empty behavior rule set and
  `unknown` for ambiguous counts.
  Compare [loss counters](../../crates/agent/README.md#check-audit-coverage)
  across reads in the same run. Missing counts are unknown; zero does not
  prove complete capture. `events tail` streams live events without replay.
  Authentication reports require a separate [opt-in](#detect-and-investigate).
  Kernel module events have no live producer here. (P1.4.4, P5.1.3)
- **Access and mode.** Read access to the control socket exposes host-wide
  data, including command arguments, paths and network activity. Mode `off`
  sets the default for behavior rules; explicit rule modes can override it.
  It does not pause collection, content checks, health alerts or access to
  cached and stored data. Check `syte-ctl rules list` for effective modes;
  a loaded override or `protect` setting does not establish pre-exec arming.
- `syte-ctl observations` rotates windows of up to 512 live process keys
  beyond the fixed `processes` page. Compare `offered`, `eligible` and gaps:
  a key offered is not necessarily readable. All clients share a cached
  sample refreshed on demand at most once every five seconds. Only a fresh
  sample advances. It covers resource use, executable metadata and
  TCP/UDP holders across readable network namespaces. Desktop Network
  filters TCP holders by **Established** or **Pending (SYN)**. UDP has no
  TCP state. Holders show neither direction, byte counts nor history.
  **Recent activity** and the CLI show up to 64 TCP flows and 64 UDP
  observations independently of the sampled holders. Neither history
  feeds rules or actions.
  A response can omit history or process rows to fit. Past the two-second
  deadline readers get the last sample marked stale, or `unavailable`.
- A sampled kernel session leader is not a login. The on-demand host dpkg
  lookup covers sampled executable paths, not an installed package inventory.
  A unique path match is an ownership hint. An optional checksum comparison
  reports whether bytes agree with the dpkg record, not a trust verdict.
  Files up to 256 MiB can take multiple samples (4 MiB and 50 ms per pass).
  Kernel threads without executables and Unix or netlink sockets are not
  counted as gaps. (P10.1.2, P10.1.5, P10.1.8)

**Installed watch ages.** Five checks covered four directories, two checks
sharing `/etc`. After fresh install and again after agent restart, ages
started unknown, reached zero at the first scheduled recheck near 30
seconds and then increased. Matching ages cannot prove independence;
unit tests cover that with staggered rechecks.

- On Debian 13, 13 paired JSON and text CLI samples per run covered two
  rechecks, near 30 and 60 seconds. The file event counters (`seen`,
  `filtered`, `sent`) stayed at zero.
- On GNOME Wayland, the CLI, Overview and Settings covered one recheck
  per run. Both screens shared the zero-age snapshot. Later, separate
  snapshots showed 8 seconds in Settings and 9 or 10 in Overview. The
  keyboard opened the watch details in Overview in all six checks.

**Direct guest evidence.** Eight direct Debian 13 KVM runs exited 0. The
release-mode build and its embedded production sensor were verified
separately. Not every run independently checked hashes inside the guest.
The runs used pack v11 where applicable, without installing a bundle.
Hiding BTF left
the process sensor detached and health degraded. Other checks covered
fanotify probes, seeded socket holders, one dpkg owner, IP list date counts
across reloads and a cited file digest change. Loopback checks covered TCP
and compared UDP off, UDP alone and UDP with DNS. The home watch fixture
used both opt-ins and local hashes, not defaults.

## Inspect network activity

**Audit only.** Use matching agent and clients. Root or the control socket's
admin group can read **host-wide** data. Neither client enables monitoring.
See [guest evidence](#network-guest-evidence) and [open gates](REMAINING.md#wave-11a-inbound-tcp-and-connection-history).

- **What's open?** Use **Network → Socket holders** or `syte-ctl observations`
  for sampled listeners and TCP states. A holder is not necessarily the
  connector, message sender or current owner. **Recent activity** is the
  separate packet and outbound flow view above.
- **What happened?** `agent.network_monitor = true` adds **Traffic & history**
  and [syte-ctl network](../../crates/ctl/README.md#network-evidence) evidence.
  Check **Settings → Monitoring → Network monitoring → Check network scope**, source checks and gaps before
  interpreting an empty page. Off at startup returns `coverage.enabled=false`
  with no records, even if a new opt-in awaits restart. A missing worker
  on an enabled run is `unavailable`. Older agents may lack `network.list`.
  `health ok` alone does not establish coverage of optional hooks.
- **TCP and UDP.** The [socket hooks](../architecture/LINUX-SENSORS.md#socket-monitor)
  can report IPv4/IPv6 listens, inbound accepts, attempts, establishment,
  explicit failure, close, endpoints, elapsed time and sampled socket errors
  when known. With `udp_monitor`, see UDP creation, bind, send, receive and
  release. A connected UDP destination can support a labelled send, not
  identify a received datagram's sender. Missing transitions stay unknown.
  The actor field distinguishes the caller from an earlier originator.
  Image and cgroup IDs can be absent.
  Socket namespace IDs do not identify a container, interface or tunnel.
- **Traffic.** Add `agent.network_accounting` for measured upload/download
  intervals and rates. Measured TCP and UDP calls count for the verified
  caller, not a presumed owner. Application bars and window subtotals use
  up to 64 intervals ending in the last minute. **Running totals** and
  `syte-ctl network` show up to 64 groups across peers since the current
  accounting scope began, including unfinished seconds (`totals` in JSON).
  Direction filters omit them. Do not add those totals, window deltas and
  cumulative TCP readings. Socket counter differences remain unassigned.
  Sampled call bytes are **lower bounds** on bytes accepted or copied.
  A TCP close can flag an unmeasured direction in `gaps.traffic` and mark
  participating totals `incomplete` without identifying a missing caller.
  An unflagged group can still miss calls. Neither view measures wire bytes.
- **Host packets.** `agent.network_packets` adds a transient window of up
  to 64 peer, interface, direction and protocol groups to Applications and
  the CLI. UDP requires `udp_monitor`. These are observed copies, not wire
  totals, payloads or process evidence. The same opt-in gates separate
  events for successful raw/packet socket opens and device promiscuity
  transitions. A device transition does not identify a responsible process.
- **DNS.** With both `udp_monitor` and `dns_queries`, the socket page can
  show [questions and matched answers](../architecture/LINUX-SENSORS.md#dns-evidence)
  with TTL. Only verified sends identifying one caller can add a requester,
  which may be a resolver. No proof of a visit, encrypted DNS visibility or
  payload storage.
- **Investigation.** Filter the displayed page by protocol, direction or
  process, for example `syte-ctl network --protocol tcp --direction inbound`.
  [Desktop Network](../../crates/desktop/README.md#network--traffic--history)
  adds peer and image search and optional five-second foreground refresh.
  **Follow traffic** stops for inspection, including when focus moves into
  the results while a read is pending. A sampled name requires matching
  boot, process key and image ID. The history graph counts matching
  records on this page, not connections or bytes. **Find older matches**
  checks up to four more pages. Open Processes only for a current-run key.
  Check retained alerts for exact event citations, then retained incidents
  for confirmed alert membership. These bounded
  searches can miss links. An event key is not an alert ID.
- **Peer context.** Only [approved local data](../../crates/agent/NETWORK-SOURCES.md)
  can label a record peer with a current country, ASN and organization
  estimate, prefix, source and dates. No provider, download, location-based
  risk or claim to identify the operator of a service.
- **Retention.** Memory holds up to 1,024 records for at most five minutes.
  `store.network_history_ms` defaults to 0. A positive value requests
  [persistent records](../../crates/store/README.md#network-history) instead,
  up to seven days, 1,024 rows and 512 KiB of JSON. Pressure can shorten
  this or clear the history to make room for alerts. Disk history samples
  repeated UDP operations and excludes TCP call samples, DNS names, context
  and aggregate totals. Only records page; never sum windows across
  `--before` requests. Start over on a lost cursor, boot or scope change.
- **Gaps.** Check `network_monitor` for TCP state coverage. `syte-ctl status`
  separates `network.socket.udp_excluded` from measured socket losses and
  packet drops. Check `network_history` for read, write and pruning gaps.
  A failed purge can still appear as `network_purge` when history is off.
  Disabling access is not proof of deletion.
- **Privacy.** [Enable or expand](../architecture/OVERVIEW.md#configuration)
  by restart. With the monitor running, reload a valid file to narrow scope
  or retention even if the rules are refused. Disable dependent keys too.
  Accounting can be disabled alone. DNS can still measure send lengths
  for attribution. `agent.udp_monitor` can keep measuring UDP packets after
  socket monitoring stops. `agent.network_packets` requires
  `agent.network_monitor` and is revoked with it.
  Revocation invalidates affected queues and cached results, not bytes
  already sent or stored alerts. Refresh to check access. Desktop clears
  the network page on failed reads, reported scope loss, hiding or expiry.

**Offline checks.** Focused Rust tests and the three network evidence
verifiers passed. Synthetic Chrome checks at 1280×800, 900×600 and 450×300
covered the [grouped dashboard and evidence](../../tests/desktop-ui/observations/README.md#traffic--history),
packet display, totals and [alert links](../../tests/desktop-ui/alerts/README.md#network-findings)
to History and DNS. These checks do not establish native GTK/WebKitGTK,
installed service, live sensor or notification behavior.

### Network guest evidence

On `7aa1459b`, all seven fresh, egress-restricted KVM guests passed on the
first attempt with a locked release-mode build linked to the hash-verified
production sensor. Six ran the [network fixtures](../../tests/integration/README.md#network-acceptance)
on Debian 13 x86_64, kernel 6.12.123:

- `network-visibility.py`: one baseline and three independent topology
  runs each checked IPv4 and IPv6 with UDP off, UDP alone and UDP with DNS. All
  three loopback address changes exercised pause and recovery with zero
  reported UDP drops. **All 12 configurations reported incomplete sampled
  observations**; the last successful complete sample remained unknown.
  Passing the traffic checks does not mean every socket was observed.
- `network-evidence.py` **15/15 stages**: checked disabled pages, both IP
  families, TCP listen, establishment before accept, refusal and close.
  After the connecting child exited, the parent used the shared socket.
  Caller deltas and running totals were checked separately from cumulative
  socket counters. UDP caller and peer checks, DNS off, requester and
  answer matching, TTL expiry, two-caller ambiguity, paging, reload,
  opt-out and history across restart passed. No checked page reported
  `loss_since_start` for detection. Scope alone did not prove a match.
  The late DNS send-return case was covered offline, not observed live.
- `network-detection.py` **14/14 subcases**: checked stored alerts for TCP
  attempts and accepts with listed peers, connected UDP sends, a DNS
  question, five failed sockets and a changed UDP bind. Covered ordinary
  and approved lists, expired and tampered approvals, CLI agreement,
  restart and opt-outs.
  Six periodic sends produced transient Activity, no alert or incident
  and no alert-stream publication. No response actions were recorded.

The seventh guest, Fedora 45, passed all four runs of the default
[live-alert.sh regression](../../tests/integration/README.md#live-alertsh).
That regression did not test the optional socket hooks. These staged runs
are not installer, upgrade, live journal, native desktop or kernel-matrix
acceptance. They do not explain losses on earlier builds.

## Detect and investigate

- Default pack v12 has 19 members. Its `#min_agent: 0.1.6` is a manifest
  requirement, not evidence that the release supplies the new inputs. The
  [behavior rules](../../rules/README.md) are experimental and report only.
  A match does not prove malice. A benign VM scenario for
  [LNX-EXEC-0004](../../rules/behavior/execution/LNX-EXEC-0004.yaml)
  exercises the path from exec through stored alert to CLI.
  (P3.5.1, P3.5.2, P3.5.5, P3.5.13, P1.6.1, P1.6.4)
- [LNX-PERSIST-0003](../../rules/behavior/persistence/LNX-PERSIST-0003.yaml)
  reports changes to `/etc/ld.so.preload` at high severity. It does not
  inspect the file or establish that a library loaded. (P3.5.10)
- `LNX-PERSIST-0006` flags system shell startup and crontab paths;
  `LNX-PERSIST-0007` covers selected user startup and authorization names
  with home monitoring enabled. Both are medium severity, low confidence:
  routine administration can trigger them, and neither proves execution.
- Three [sequences](../architecture/DETECTION.md) report at high severity
  with medium confidence. All require verified execution and a second
  observation under the same process key within 60 seconds. The timestamps
  do not establish when a file changed or who wrote it.
  `LNX-C2-0002` pairs `/dev/shm` execution
  with an outbound TCP attempt subject to CIDR and indicator exclusions.
  `LNX-C2-0003` pairs a memfd or deleted executable with the same kind of
  attempt, excluding complete `/dev/shm` paths covered by `LNX-C2-0002`.
  The executable must have zero links at exec and before and after
  enrichment. Unlinking it only after exec does not qualify. A fast exit
  can prevent verification. Positive matching is tested with constructed
  events. The live fileless scenario is a **negative control** using a
  linked executable, not evidence of an end-to-end positive detection.
  `LNX-PERSIST-0005` pairs execution under `/tmp`, `/var/tmp` or `/dev/shm`
  with a write-close or paired rename to an identified direct child of
  `/etc/cron.d` or `/etc/systemd/system`. A move reported as `file.create`
  does not count. The alert cites both events in order. A shared process
  key does not prove which image made a connection, that it succeeded or
  that persistence was enabled. (P3.1.4)
- The engine validates behavior rules, resolves typed fields and matches
  single events, lineage and bounded sequences. The agent verifies pack
  inventory and applies local overrides. At startup or with no active pack,
  a refused pack can leave only local rules and IOC lists, possibly none.
  With a pack active, a rejected replacement keeps the running configuration
  and rules. Invalid local files can be skipped without rejecting a reload.
  Evaluation limits and missing home-directory inputs have health counters.
  If the verified path is missing after a rapid exit, a rule can explicitly
  match `process.requested_path` on the exec event. This unverified filename
  never supplies `process.exe`.
  (P3.1.1, P3.1.2, P3.1.3, P3.1.6, P3.1.7, P3.1.8, P3.1.9, P3.1.10, P3.5.6,
  P1.6.7)
- A regex that validates builds alone in the shared matcher within the
  reservation it is charged. A pack refused inside the compiler keeps its
  reason and findings when the local fallback fails too, and the running
  generation stays. (P3.1.11, P3.1.12)
- **File content.** Post-exec checks use the verified image pinned through
  `/proc/<pid>/exe`. For an interpreted script that is the interpreter,
  not the script. The agent checks eligible images up to 64 MiB against
  SHA-256 indicators of compromise (IOCs). A separate worker checks the
  pinned image with YARA-X. Neither gates execution. YARA-X targets ELF
  files and scripts up to 32 MiB; script contents can be checked on demand
  or through eligible file watches. Rapid exits,
  unverified identities (including overlayfs, network and FUSE filesystems)
  and full queues can leave gaps. Verified `file.write_close` and
  `file.rename_to` targets in system watches can also get content checks
  up to 32 MiB. A verified `file.create` normally needs a previous digest.
  System shell startup and crontab targets and eligible moved-in downloads
  can be scanned without one. `alerts.download_checked` counts delivered
  digests, not completed YARA scans or clean results. A digest can survive
  a YARA timeout.
- The agent loads pack and local IOC lists and compiles YARA from verified
  pack bytes. The pack includes 311 Linux malware SHA-256 digests from ESET.
  Of 67 YARA definitions, 55 are public ESET and ReversingLabs rules, 11 are
  private helpers and one is an EICAR test rule. See
  [sources and refresh steps](../../rules/README.md).
- File integrity monitoring (FIM) compares digests in memory for up to 4,096
  watched system paths. Restart loses this history. First observations are
  not known-good baselines. Neither downloads nor an initial `file.create`
  seed this history. A content match takes precedence over a change
  notice. File exchanges or missed events can leave gaps. The sensor does
  not read the packaged watchlists.
  (P3.3.1, P3.3.2, P3.3.3, P3.3.7, P3.3.9, P3.3.10, P3.5.9, P2.1.3)
- `LNX-C2-0001` matches a listed TCP attempt or opt-in `net.accept`, not a
  listener or handshake alone. Check hooks, lists and rule modes separately.
  The pack has no IP list. For [ordinary lists](../architecture/IOC-LISTS.md),
  Rules and `syte-ctl status` flag missing, unusable, future and over-30-day
  dates; these warnings do not verify or expire a list. `LNX-C2-0002` and
  `LNX-C2-0003` exclude ordinary listed IPs unless `LNX-C2-0001` is off.
  Approved-only hits never exclude them. (P3.3.1, P3.3.7, P3.5.5)
- `agent.network_detection` adds [live audit checks](../architecture/DETECTION.md#network-audit)
  with the socket monitor and store. Independently approved IP and domain
  indicators can add matches. Other alerts cover learned service changes,
  repeated explicit failures, measured volume spikes and bursts of unusual
  DNS labels with the relevant inputs enabled. Earlier exec and identified
  write-close events can be cited for the same caller. No inferred login,
  file read, causation or automatic action. **Network → Activity** shows
  first peers in detector memory and similar intervals for up to 30 minutes,
  not alerts, notifications or a persistent baseline.
- Corroborated patterns can raise review alerts for beaconing, fan-out,
  unexpected services, unusual uploads or downloads and suspect DNS
  patterns. The [signed offline import](../../crates/agent/NETWORK-SOURCES.md#signed-offline-indicator-import)
  accepts approved first-party indicators, not an automatic feed.
  `syte-network-import` is a source-build example only
  (`cargo build --example syte-network-import`), not part of the portable bundle.
- `agent.network_baselines` requires detection and positive history retention.
  [Bounded per-image profiles](../../crates/store/README.md#network-baselines)
  compare peers, service ports and measured minute peaks against prior
  observations. A familiar profile does not suppress a finding. A valid
  baseline-only opt-out applies even if replacement rules are refused.
- `agent.network_auth` additionally requires `network_detection`. Selected
  [local PAM reports](../architecture/LINUX-SENSORS.md#auth-sensor) can
  supply `auth.login`, `auth.su` and `auth.sudo` events. A later network
  finding can cite a report only for the same verified caller within a
  minute. Service, outcome, time and process key can reach retained alerts
  even without disk history. No credentials, account names or journal
  messages are collected by this reader. Missing structured audit fields,
  a fast exit or a clock gap can prevent attribution. This is not session
  tracking or proof of a login. The `network_auth` check on `network.list`
  reports source health, not the reports themselves. Only a verified queue
  admission less than five seconds old can supply a success age and `live`.
  This does not date a login. Live journal acceptance remains open.
- **First seen** means the store first recorded a verified executable
  path after its 24-hour learning period. Learning starts with the first
  stored executable path. Recorded paths stay known across restarts.
  This signal does not establish a first-ever execution, a new installation
  or a change in content. Failed writes and a full path store do not
  produce a new-path signal. (P3.6.1)
- **Alerts → Activity** separates two signals by exact, complete rule ID:
  first-seen paths (`LNX-EXEC-0009`, `anomaly`, `low` confidence and `low`
  or `info` severity) and changed content (`fim:content-changed`, `integrity`,
  `info` severity). Stored Activity is visible in `syte-ctl alerts list`
  but does not count toward desktop Alerts totals, review or indicator
  attention. Other integrity alerts still count. Activity can join incidents.
  Three distinct rules at `low` or above can raise incident severity one
  level, at most to `high`. A low first-seen alert can count;
  an informational change cannot. This does not raise alert severities or
  trigger a notification for the incident.
- The desktop retains up to 200 records, favoring alerts. Refresh reads
  changes oldest first, up to four requests of at most 100 rows. It can
  continue through full Activity pages or retry oversized replies with
  smaller pages at the same cursor. **Load newer alerts** resumes a partial
  read. An unreadable single row or stalled cursor stops catch-up rather
  than skipping records. After an agent restart the desktop reads from the
  first retained change. For a blocked cursor use **Ctrl+K → Read alerts
  from start**.
- **Ctrl+K** opens a retained alert by full `boot-id/event-id` even outside
  the loaded window or time range. The CLI can page `syte-ctl alerts list`
  with `--since` or read `syte-ctl alerts show <id>`. The CLI rejects
  repeated row cursors within a reply. With `reason=complete`, the end
  cursor may repeat the current position but not return to an earlier
  one. Neither error gives a resume hint. With `--json`, `show` uses
  exit 17 for a missing target, distinct from a refused read. A missing
  record does not prove it was pruned.
- Root can run `syte-ctl scan <path>` on a file or directory. One
  low-priority scan runs at a time, with limits on size, time, entries
  and depth. It skips symlinks below the requested path's parent and
  entries on other devices. Each entry reports SHA-256 indicator and YARA
  checks separately. `clean` means the applicable checks found no match,
  not that the file is safe. A digest alone is not a verdict; no applicable
  detector gives `skipped` with `no_detector`.
  **Exit 0 requires a complete, nonempty scan with no match.** Incomplete
  or unverified results without a match give 16, including skips, timeouts
  and early stops. Request and protocol failures have separate codes.
  A reported match gives 13 even with gaps. The summary counts queued and
  dropped findings; a queued finding is not a committed alert. Status shows
  the last manual summary without paths and marks an older generation stale.
  (P3.3.8)
- **Installed CLI.** Both phases of the [Debian 13 guest
  case](../../tests/integration/README.md#wave10py) passed with a local,
  unsigned preview bundle (release build, production sensor, pack v11).
  With unchanged defaults, scans returned 0 for complete checks without a
  match, 16 for skips, 1 for a missing path and 13 for a match. One scan
  alert survived restart, with no Activity. Only the directly staged
  pre-check included a second, low-severity exec alert.
  Separate state produced no Activity and four alerts: pack refusal, a mixed
  scan and two opt-in Downloads alerts. With no detector the scan returned
  16; a partial match gave 13. A refused reload kept the generation. Both
  downloads replayed once, one across restart. Neither phase tested notices.
  Both phases passed again with the corrected CLI. Status showed `active=13`
  with the stock pack and `active=0` after refusal, when no rules
  loaded and the active count was absent. This retest did not force pruning.
  Separately, 58 synthetic CLI exchanges covered status, scans and alerts.
  Synthetic UI checks covered the bridge and Overview text, not a browser
  or native desktop.
- **Idle expiry.** In a second Debian 13 guest with stock settings, all
  256 open incidents reached the 30-minute idle limit naturally. None
  closed on a timer first. The agent stored the next alert, recorded all
  256 closures in order, then linked the new alert. All 257 links were
  verified by full ID. There were no losses, retries, overflows, response
  actions or restarts.
- In earlier Debian 13 checks, truncation and shutdown gave 16 without a
  match, as did file and scan timeouts under throttled guest reads. A
  match plus a timeout gave 13. With local rules, not shipped signatures,
  17 YARA hits and one hash match gave 13 and an incomplete summary. One
  hit exceeded the YARA limit; all 17 queued findings were stored without
  delivery loss. In source tests, a full scan inbox preserved both reported
  matches but counted both refused findings as delivery losses.
- **Storage is best effort.** If SQLite cannot open, rules can still run
  without stored alerts or allowlists until restart. The agent deduplicates
  repeats, applies expiring allowlists and records health alerts. It retries
  transient alert inserts and updates in place at most twice, subject to
  size and age limits. Refused work can be lost. Incident changes retry in
  order with age and attempt limits. At 256 pending changes the agent
  tries to drain the queue before dropping the oldest. Alert retries never
  repeat a response action. Startup can relink or split up to 4,096 unlinked
  alerts, not reconstruct every original group.
- **Delivery** reports failure episodes, retries, known losses, budget
  pressure and age of the last verified write. The agent logs failures by
  episode independently of SQLite. Only a committed insert or changed
  repeat after the failure can confirm recovery. That does not repair
  earlier losses. Counters can overlap and reset on restart; gaps before
  this run are unknown. Status omits a delivery sample when it detects
  a partially reported failure or a transition into or out of failure.
- Age pruning targets acknowledged alerts outside open incidents and
  eligible old audit records. Size pressure can remove socket history;
  among alerts, only acknowledged ones are eligible for reclamation.
  Inserts and repeats leave 64 KiB of headroom
  for acknowledgements or roll back if bounded reclamation cannot make room.
  New findings can be lost, but open alerts stay. The cap measures database
  pages in use, not disk usage; the store can stay over budget. Size pruning
  signals `agent:store-capped`. Pruned records cannot be replayed. Store tests
  cover opening, paging and pruning a 100k-alert store and, separately,
  replay of an unseen open alert after pruning with and without reopening
  the store. (P5.3.3)
- **Supplemental installed CLI checks** used separate Debian 13 guests
  before the fanotify directory-self fix. File, byte and entry limits gave
  16. Read-only startup lost two queued findings with one warning. A full
  filesystem (`ENOSPC`) exhausted two retries each for an insert and an
  update. Queue saturation refused both kinds of write; admitted inserts
  drained in order. SQLite lock timeouts exceeded the retry window in that
  build, before the 200 ms alert lock limit. An idle incident close succeeded
  on retry. Neither unlocking, freeing space nor closing the incident
  restored delivery before a later alert commit.
  These passes are separate from the incomplete direct contention and
  idle-close pre-checks.
- In the same supplemental checks, 44 inserts and four updates failed
  at 16 MiB. Acknowledgements allowed recovery at the same cap. Two unseen
  Downloads alerts survived forced pruning and replayed once each with their
  original close citations, one without and one with an agent restart. The
  3,159 incident overflow closures were distinct from the 48 lost writes.
  This check did not measure desktop replay or notifications.
- After brief disk exhaustion in an earlier Debian 13 guest, an insert
  and an update each succeeded on one retry within a second. The agent
  logged one warning and recovery per episode. The same alert reopened
  once in the same incident, with no recorded loss or duplicate action.
- The CLI lists, shows and tails alerts, inspects incidents and exposes
  action history.
  Root can acknowledge alerts, edit allowlists, set or reset rule overrides
  and change the configured mode. (P1.4.5, P1.6.2, P1.6.3, P1.6.5, P1.6.6,
  P3.2.1, P3.2.2, P3.2.3, P3.2.4, P5.1.1, P5.1.6, P5.1.7, P5.1.8, P5.1.9,
  P5.3.3, P10.1.6)

## Experimental pre-exec denial (lab only)

Stock builds have no exec permission responder. The non-default
[preexec-lab feature](../architecture/RESPONSE.md#experimental-pre-exec-denial)
adds a separate opt-in for known-bad SHA-256 matches on eligible files
directly in `/var/tmp`. It requires `protect`, an active pack and an
explicitly selected high-confidence local list of high or critical
severity. The bundled list cannot arm it. Check `preexec.armed` in
`syte-ctl status`, not just the configured mode. The responder aims to
allow uncertain cases. Use only synthetic fixtures in an isolated
disposable guest.

In an offline Debian 13 KVM guest, earlier stock and lab builds passed the
[`preexec.py` comparison](../../tests/integration/README.md#preexecpy)
after an inherited capability was dropped. This does not establish fail-open
behavior. [Denial before delivery](../architecture/LINUX-SENSORS.md#file-sensor)
can leave no Syte decision or audit. This blocks release of the experiment,
not stock monitoring.

## Experimental manual response

Stock builds include [`syte-ctl respond`](../../crates/ctl/README.md#manual-response)
for local root only. Even preview requires `SO_PEERPIDFD` (Linux 6.5+ or a
working backport) on x86_64 or aarch64.
The [portable upgrade interlock](../architecture/UPDATES.md#transactional-upgrade)
can make preview, apply and recovery unavailable. A successful preview is
audited and takes no action. Forward actions require an open
behavior or malware alert from this agent run, less than five minutes old,
with high or critical severity, at least medium confidence and triggering
events. Manual scan results alone do not qualify. Apply requires configured
`protect` and a one-use confirmation within 60 seconds, including system
suspend. Recovery in any mode needs a matching receipt and fresh confirmation.

- Process actions require a matching live subject and verified executable
  identity. The guard rejects images marked `(deleted)`. Each target must
  be single-threaded, untraced and in a separate login from the operator,
  with a distinct audit session, a systemd user session scope and
  `NoNewPrivs: 1`. All UIDs, GIDs, supplementary groups and the login UID
  must match one UID in 1000–59999. Effective, permitted, inheritable and
  ambient capabilities must be empty.
- `kill` and `kill-tree` also require high confidence, which no default
  behavior rule, bundled hash list or YARA alert supplies. Kill is
  irreversible. Only `kill-tree` supports multiple members. Resume needs a
  `done` suspension, never a pending intent.
- `block-ip` needs a single contributing event with one eligible public
  outbound TCP peer and a verified live host process. Neither a sequence
  nor passive history qualifies. The default pack alone cannot supply this
  alert: `LNX-C2-0001` needs a local IP list. A ten-minute block covers new
  tracked traffic for the address, including forwarded container traffic,
  not just that process.
- Quarantine requires one identified, hashed `root:root` regular file up
  to 64 MiB with one link directly in `/tmp` or `/var/tmp`. Files in
  Downloads do not qualify. Both preview and apply require `--force` to
  acknowledge uncertain package ownership. The file and vault must be on
  the same supported root mount. Both moves require pre-existing active
  fs-verity. Restore needs the original directory, a vacant name and
  matching vault evidence. A scheduled rescan is best effort, not a verdict.

`actions list` and the read-only desktop show redacted history, not live
state or a vault inventory. The desktop cannot apply or undo actions. A
pending result means the effect is unknown. See
[limits](../architecture/RESPONSE.md).

**Earlier evidence, not validation of this source.** The `v0.1.5` tag
already documents a supplemental Debian 13 KVM check with a stock build,
the production sensor and an inert `sleep` copy in a separate `tty1` login.
Suspend and receipt-bound resume succeeded. In `audit`, preview returned
`simulated` and forward apply was refused. The agent also refused a read-only peer,
token replay, a spent receipt and quarantine preview of an unsealed file.
The guest root filesystem lacked fs-verity support. Successful quarantine
and restore, kills and firewall actions [remain unverified live](REMAINING.md#3-validate-guarded-response-and-operator-controls).

## Install and use the desktop

- [Portable bundles](../../packaging/README.md) install the service and CLI,
  optionally with the desktop and login helper. Desktop removal can keep or
  remove the service; unattended desktop removal keeps it unless explicitly
  told otherwise. CLI installation has guest evidence on Ubuntu 22.04 and
  24.04, Arch Linux and CentOS Stream 9. No deb or rpm packages ship.
  (P0.1.14, P0.1.15, P0.2.12, P5.3.5, P5.3.8, P10.3.4, P10.3.5)
- `syte-ctl update check|status|apply` handles signed **whole-bundle**
  releases, not independent packs. Scheduled checks and automatic updates
  are opt-in. [Update status](../architecture/UPDATES.md#public-update-status)
  separates the reported version from the recorded manifest. After an
  installation failure without a usable receipt the version can be stale.
  Success requires a matching receipt. An interrupted store
  switch can block store open even after restart. New diagnostics use fixed
  reasons; reads do not sanitize old files. The [release helper](../../scripts/README.md#optional-release)
  can merge a version-only PR or prepare a tagged draft. Signing and
  publication remain separate maintainer steps. (P6.2.1)
- **Portable update checks.** Unprivileged worker and store tests confirmed
  that the manual response lock survived delayed audit finalization and failed
  reconciliation. Staged installer checks covered lock contention, missing
  backups and interruptions during copy and rollback using placeholder
  DB, WAL and SHM files. A separate store-open guard unit test used a real
  SQLite database and its WAL and SHM files.
  A local signed mirror exercised download failures, simulated installer
  failures, receipt mismatches, legacy records and the timer’s `--auto`
  CLI output. All nine [Settings fixtures](../../tests/desktop-ui/rules-settings/README.md#saved-update-status)
  passed at both browser widths. Those tests did not exercise a live
  service or native Settings.
- **Installed CLI upgrades.** Three stock Debian 13 guest runs used pack
  v11 and changed the agent binary without changing the version. Reads
  succeeded while the lock was held. The successful upgrade kept the new
  agent and the database copy. The other runs restored the old agent,
  receipt and original database after `SIGTERM` to the installer or a
  cancelled service start during activation. The cancellation was induced,
  not a naturally occurring startup failure. In all three cases the
  service was active after the transaction and after restart, with the
  expected database and original `LNX-EXEC-0004`
  citation. Delivery was unknown at both snapshots. No manual response
  effects occurred. The runs did not test power loss or a live split
  between the database and its WAL.
- **Installed update diagnostics.** On Wayland, the CLI exited 1 for
  failed manifest and archive downloads and a simulated installer error.
  A harmless signed fixture produced that error, not a live activation
  rollback. CLI text and JSON, the seven-field saved status, the system
  journal and native Settings showed the
  [fixed reasons](../architecture/UPDATES.md#public-update-status) without
  mirror URLs, paths or free-form errors. All six displayed fields and the
  warning matched in the same Settings document. Only the failed manifest
  download left verification and availability false. In the other cases
  the `0.2.0` test manifest was verified and the update was marked
  available, not installed.
  Settings labelled `0.1.5` as installed for both download failures and as
  **Last observed version** for the installer failure. A staged read also
  covered a missing receipt. The installed receipt never changed and no
  new release was activated. See the
  [remaining limits](REMAINING.md#safety-and-release-gates).
- The unprivileged GTK 3 / WebKitGTK 4.1 app has ten read-only screens for
  overview, alerts, processes, network, files, quarantine, allowlist, response
  log, rules and settings. Overview and Settings share the CLI's health
  assessment and show coverage, delivery and the last manual scan summary.
  Startup probes mark required capabilities and show reported details.
  Overview puts alerts before expandable history, process map and monitoring
  details. Filters and Settings groups open on demand. Processes and Network lead with names when available; exact
  keys remain in details. The sidebar links to
  [eight adaptive lists](../../crates/desktop/ui/README.md#list-pages). Page
  controls stay visible as the list resizes, independently of agent batches.
  Settings pairs each configured and effective mode label with its value.
  No desktop acknowledgement helper ships.
  (P10.1.1, P10.1.3, P10.1.4, P10.2.1, P10.2.2, P10.2.3, P10.2.4,
  P10.2.5, P10.2.6, P10.2.7, P10.2.8, P10.3.6)
- XDG autostart launches the indicator and login helper. **Watching**
  requires the same core health assessment as the CLI, consistent policy,
  a rule default other than `off` and no open alert needing review. The
  indicator checks up to eight pages of 32 open records per probe. If
  Activity fills that budget, it reports an incomplete check and verifies
  the saved position before resuming. The helper can warn of delivery
  failures from live status even when the alert store is unavailable.
  A missing delivery sample cannot confirm recovery. Even on retry, the
  helper requires a verified write before reporting that delivery resumed.
  In source, the [status reader](../../crates/ctl/README.md#status-indicator)
  also gets a nonblocking wake when a subscription is accepted, a confirmed
  stream ends or disconnects, or a resume reply reveals a change from a
  known serving boot. Requests coalesce. Only the separate poll can confirm
  health, not the stream.
- Alert notifications are best effort for open high or critical alerts.
  For `network:` IDs the helper further requires a recognized corroborated
  anomaly with at least medium confidence, not a list hit or novelty alone.
  Login reads up to 32 open alerts, then tails remaining changes. Batches
  hold up to 256 alerts with at least ten seconds between attempts. The
  helper holds its checkpoint on failed delivery or unknown alert state
  and rechecks open alerts on agent restart. Replay reflects retained state,
  not every change. Bounded in-memory deduplication can allow repeat notices.
  Each batch names the count, highest severity and one alert's full ID
  for `syte-ctl alerts show`. It can include a fixed sequence reason and PID,
  never captured command lines, paths or addresses. Closing the window
  leaves the helper and agent running. (P6.7.6, P6.7.8, P10.3.1, P10.3.3)
- **Corrected build on GNOME Wayland.** Across six phases, 7 CLI checks,
  6 tray checks, 12 native Overview and Settings checks (live or
  disconnected) and 8 detail checks passed. When the service stopped or
  failed to start, the CLI exited 3 and both screens showed disconnection
  without stale values.
  - Without a store, health was degraded, one queued finding was lost and
    write age was unknown. GNOME accepted one warning from the helper.
    GNOME accepted no duplicate during 33 seconds covering a second poll.
    Acceptance does not prove display.
  - After pack refusal, the CLI and both screens agreed on zero active
    rules and degraded health. This corrects the earlier CLI `unknown`
    versus Settings `0` mismatch.
  - After restart, the CLI reported unknown delivery until a verified
    commit. The CLI and Overview showed a write age of zero seconds;
    the later Settings snapshot showed 34 seconds.
  - A burst queued 48 findings. There were 33 new commits (34 that boot,
    including the prior write) and 15 refused inserts. The CLI and both
    screens showed `health ok` with all 15 historical losses still visible.
- **GNOME Wayland opt-ins.** Settings showed unknown write age before a
  verified write, then zero seconds. Retry refreshed an expired snapshot.
  With the topology changed before opt-in, UDP and DNS capture started
  paused. The CLI and both screens showed opt-out pending restart while
  the running settings stayed on. Restoring both requests and the topology
  resumed capture without another restart. The tray cleared both gaps.
  `network.udp.dropped` stayed at zero. **Recent activity** showed UDP
  and DNS records but flagged a separate sampling gap.
  In a separate run, changing topology during capture failed the zero-loss
  check: two UDP drops were reported. Capture resumed, but both monitors
  retained `loss_since_start` despite overall `health ok`.
- **GNOME Wayland scans.** Eight CLI and 18 screen checks passed. With
  throttled reads, a file timeout gave 16 alone or 13 alongside a match.
  The overall timeout gave 16 and queued nothing. Settings showed one
  insert that boot from the earlier match. With configured inert rules,
  the fixed YARA hit cap omitted one hit before queuing. Settings showed
  17 committed inserts. Neither screen retained stale values on disconnect.
- At 450×300 on Wayland, wheeling over the toolbar left the page still;
  wheeling over content scrolled only the main pane. End exposed **Alerts
  over time** and its legend; Home returned to the top. With the range
  control focused, End and Home visibly selected **All loaded** and
  **Last hour**. The original **Last 24 hours** selection was restored.
- **Earlier desktop build.** The local unsigned pack v11 preview passed the
  [Ubuntu 24.04 GNOME check](../../tests/desktop/README.md#what-a-pass-verifies)
  on X11 and native Wayland. It uses a severity override, not default alert
  counts. The earlier baseline passed, but a separate no-loss check failed
  with one malformed file record. An independent observer saw a directory-self
  attribute notification at the same time, not necessarily the same event.
  After the fanotify parser fix, the installed CLI guest case passed again.
  Only the desktop binary changed between that retest and the desktop check.
  All 18 samples had the monitored loss counters present and zero. This
  does not establish coverage of all optional monitors.
- On Wayland, 14 supplemental comparisons matched CLI and tray health to
  Overview and Settings across restart without a verified write, a verified
  write, refused reload, restart pending, `off`, configured `protect` with
  effective `audit`, and restored audit. GNOME accepted a redacted request
  on each backend; this does not prove display. The Wayland notice ID opened
  an alert with acknowledgement disabled. At 450×300 on X11 the toolbar
  stayed fixed, only content scrolled and End/Home reached the last panel
  and returned to the top.
- **GNOME Wayland catch-up.** All 401 Activity rows and 257 high alerts
  remained open across agent restart before login. Two incidents closed
  on overflow. GNOME accepted redacted batches of 256 and 1, then a live
  notice. All three IDs resolved. The desktop opened a prior alert outside
  the 200 loaded rows and distinguished a missing ID.
  With the notification client interrupted before submission, the helper
  retried once. GNOME accepted one redacted batch combining the pending
  and new alerts and naming the pending alert by ID. No extras were seen.
  This tested neither GNOME rejection nor display, and did not verify all
  cited events.
- **Earlier Debian 13 checks under Xvfb, not GNOME.** The login helper
  recovered from failed submission across agent restart.
  In the final backlog check, 401 Activity rows and 257 high alerts produced
  two incident overflows. Dunst received two redacted batches (256 + 1),
  then one notice for a new high alert after restart. No extras appeared
  during observation. All three notice IDs resolved. **Ctrl+K** opened a
  prior-boot alert outside the 200 loaded rows. AT-SPI exposed both Settings
  mode pairs. This is not a screen reader test.
- **Debian 13 under Xvfb, 16 MiB cap.** Two unseen Downloads alerts
  survived forced pruning, one across agent restart. The CLI and desktop
  replayed each once with its original close citation. After restart the
  desktop read all 32 pages (3,156 records, 200-row window). Dunst showed
  one replay notice per fresh helper login without live publication.
  Each login listed open alerts afresh. The helper keeps its checkpoint
  in memory only.
- In a separate run at that cap, 15 inserts and two updates failed.
  The desktop showed all 17 losses after recovery at the same cap. The
  tray flagged limited coverage during both episodes and cleared it on
  recovery. Dunst accepted one warning and one recovery per episode.
  These were failed writes, not queue refusals.
- **Queue refusals under Xvfb.** Of 64 updates, 34 committed and 30 were
  refused. Of 48 inserts, 33 committed and 15 were refused. The agent
  logged two warnings and two recoveries. Only post-commit client states
  were observed. The desktop distinguished queued work from commits and
  showed all 45 losses despite `health ok`. The tray showed no coverage
  limit. Dunst accepted one gap notice per episode, with no duplicates
  through a second poll.

### Mixed findings and interrupted scans

The installed desktop check on `ca366ee0` **did not pass** (overall exit 4).
It predates the new check ages, UDP breakdown and session wake changes.

All three mixed scans under pressure returned 13 with no omitted hits.
The second was complete despite refused inserts. The third filled the
inbox. Status reported `finding_dropped`.

| Files | IOC + YARA findings | Queued | Inbox drops | Stored | Refused inserts | Scan complete |
|---:|---:|---:|---:|---:|---:|---|
| 1 | 1 + 16 | 17 | 0 | 17 | 0 | yes |
| 16 | 16 + 256 | 272 | 0 | 33 | 239 | yes |
| 32 | 32 + 512 | 511 | 33 | 32 | 479 | no |

Of 833 reported findings, 800 entered the inbox. The 33 inbox drops and
718 insert refusals account for all 751 recorded losses across two episodes.
The store retained 82 alerts (6 IOC and 76 YARA), with no updates. The CLI,
Overview and Settings were checked after settlement. A verified write and
`health ok` coexisted with historical losses. The 32 stream publications
and zero reported stream drops do not establish notification delivery.
The active refusal window was not observed.

With stock settings restored, a complete scan returned 0. Service shutdown
interrupted the next scan during reads. The CLI returned 16 with five of
64 files checked, all five clean. The scan reply reported `stopped=shutdown`,
`complete=false` and no findings queued or dropped. Both screens showed
disconnection. `status` exited 3, so its copy of the interrupted summary
could not be checked. After restart there was no scan summary or verified
write for the new run. All 82 prior alerts remained, with no response actions.

After settlement the tray label disagreed in 15 samples before shutdown.
Both status and label disagreed in one sample during disconnection.
The tray eventually agreed in both cases, not throughout the check.

### Wave 10 evidence

On `971ccd1b` the stock network checks passed with binaries staged in a
Debian KVM guest, **not installed**. Process and TCP attempt ages tracked
queue admissions separately from TCP transitions. Idle revalidation
refreshed the UDP check, not DNS. The topology change failed the zero-loss
check (exit 3): an address recheck discarded two unpublished pending
slots. No kernel drops or failed statistics reads were reported. On resume,
UDP and DNS retained `loss_since_start`. The counts identify neither the
packets nor the cause of the earlier two drops. The [later restricted
guest runs](#network-guest-evidence) used a different build.

A separate staged audit fixture used local rules after pack refusal, not
an installed stock pack or fixed system roots. For Downloads and user
persistence in turn, a failed recheck preserved the last success. Only
the replaced scope lost its age. The next same-root recheck restored it
without clearing `home_watch_gaps`. A current local IP-list header and a
later lookup miss dated separate checks. TCP close advanced the flow
check, not the connection attempt or IP lookup.

The guest exited 0 but the assessment returned 2. An early process page
had a truncated name, making `found=false` inconclusive. Later tree ages
lacked a corresponding observed complete page with changed process keys.
The sample covering 118 keys had one unmatched socket and was incomplete;
no `observations` success was recorded.

A staged follow-up verified complete process pages on the wire. One key
entered and left (105 → 106 → 105 keys), with distinct `process_tree`
success intervals. The separate CLI sample reported 107 keys. Three
fresh observation samples each offered all 106 eligible keys but reported
one unmatched socket apiece, not necessarily three distinct sockets. All
were incomplete. The `observations` age stayed unknown (assessment 2,
no contradiction).

The installed native status and pressure runs passed the integrity and
runner checks. Neither passed its strict acceptance check:

- **Native status (exit 1).** CLI, Overview and Settings comparisons
  covered selected ages, a report-only override with the default off,
  effective audit under `protect` and a refused reload. A skipped scan
  preserved the last complete scan age; an accepted reload cleared it.
  Alert replay retained the key and citation and refreshed the stream age.
  A rejected seed left the process-tree age unknown.
  In Network, **Recent activity** opened the dialog but AT-SPI exposed
  the opener as a combo box. The TCP and UDP selectors were toggle buttons:
  their pressed states switched as specified by `aria-pressed`. The opener
  and UDP selector failed the push-button role check. Network showed zero
  drops with DNS off; traffic was not tested.
  The installed active-traffic topology follow-up did not run because
  isolation after guest provisioning was not established. Neither the
  installed zero-drop control nor earlier tests substitute for it.
  In an isolated reconnect without alert lines, less than 118 ms elapsed
  from the last check confirming no subscription to the observed tray
  refresh. The 14.9 s interval started at the offline probe after service
  shutdown, not at disconnect. The increase of two in `control.accepted`
  counts accepted connections, not concurrent clients.
- **Pressure (exit 4).** Mixed scans again returned 13. The store retained
  84 alerts; 101 inbox drops and 648 refused inserts accounted for all 749
  losses. Status briefly showed degraded delivery, then a verified write.
  No tray or helper read was confirmed during refusal. Updates were not
  exercised. A scan interrupted by shutdown returned 16; its summary in
  `status` was again inaccessible.
  The disconnected tray check passed. Review of the same trace accounted
  for eight four-row reads per full helper page. It identified possible
  probe windows before each 36 s deadline after pressure and before
  shutdown. After restart, 24 early tray readings still showed the service
  stopped. All readings at or after that phase’s deadline agreed, but the
  only probe windows the trace could bound came **after** that deadline.
  This does not prove timely reconnection or a probe during live refusal.
  The original strict result remains exit 4.

**Default window (trusted result, strict exit 42).** At 1214×721 the
range kept focus and live text reflected four keyboard changes, including
the return to **Last 24 hours**. The native selection, AT-SPI value-change
and live-region events, and speech were unverified. **Notifications**
exposed a combo box role rather than the push button the check expected.
The modal took focus on Close. Escape restored focus to the opener and
Shift+Tab returned through Refresh to the range. Foreground focus held.
End from Refresh focused the main pane and brought the named **Alerts
over time** section into view.

The isolated browser smoke and matrix checks passed. They do not verify
native accessibility or notification delivery.

#### Oversized alert pages

The installed Debian Xvfb check on `971ccd1b` passed. Separate CLI samples
returned 4,373,264 bytes at row limits 100, 25 and 6, above the desktop
bridge’s 4 MiB limit, and 728,877 bytes at limit 1. These are CLI output
sizes, not measurements of the desktop replies.

After loading one baseline alert, the native desktop requested 100, 25,
6 and then 1 row at the same cursor. Each of six one-row steps advanced
the cursor but kept catch-up partial. Only the next, empty page marked
it complete. All seven exact alert IDs were retained, newest first. This
did not exercise an unreadable single row.

## Project foundations

- Syte is the final name ([ADR-0023](../decisions/0023-rename-to-syte.md)).
  Local-only scope, design, licensing and security reporting are documented.
  The code of conduct was removed. Earlier tracking tools and task logs
  are historical, not a second backlog.
  (P0.1.1, P0.1.2, P0.1.3, P0.1.4, P0.1.5, P0.1.6, P0.1.7, P0.1.8, P0.1.9,
  P0.1.11, P0.1.12, P0.2.6)
- The Rust workspace shares versioned events, JSON lines, process identities
  and local control messages. CI, hygiene checks, ShellCheck and disposable
  VM tooling cover builds and tests. CI also links the eBPF object with the
  pinned toolchain and checks its programs, maps and CO-RE records. The
  Fedora guest runs the release build with that object and checks hook
  attachment, live alerts, storage and replay across restarts.
  (P0.2.1, P0.2.2, P0.2.3, P0.2.4, P0.2.5, P0.2.7, P0.2.8, P0.2.9, P0.2.11,
  P1.2.1, P1.2.2, P1.2.3, P1.2.4, P1.2.5, P1.2.6)
- The [KVM benchmark](../research/2026-12-18-core-performance.md) measures
  process queue loss, alert delivery, pack and scan memory, idle CPU and
  build time with and without five-second status and observations requests.
  These are process-only baselines, not release guarantees. (P1.5.1, P1.5.8)
- Mutation reviews strengthened core, sensor, store, engine, agent and CLI
  tests. Measuring the isolated rule-limit test did not justify optimization;
  its boundary checks remain intact. (P1.5.2, P1.5.3, P1.5.4, P1.5.5, P1.5.6,
  P1.5.7)
