# Syte: what works today

**Signed Linux preview, not the MVP.** Syte records process activity and
raises local alerts. Live sensors cover **process exec, fork and exit**,
**outbound TCP connection attempts** and **changes at a few persistence
paths**. The pack ships a few experimental behavior rules. Audit is the
default. Even with `protect` selected, rules never act automatically.

See [remaining work](REMAINING.md) for gaps and release criteria. Task IDs
connect these summaries to the detailed logs in Git history. Where a feature
is partly implemented, only the working part is described here.

## Monitor a host

- The systemd agent runs independently of clients. It validates TOML, reloads
  configuration on SIGHUP, reports readiness and feeds a watchdog. Queues have
  count and byte limits. Slow readers can lose events without stopping detection.
  (P0.1.13, P1.4.1, P1.4.2, P1.4.6, P1.4.7, P1.4.8, P1.4.9, P5.3.1)
- The Linux eBPF sensor uses a shared CO-RE object. A bounded `/proc` snapshot
  seeds process ancestry; live observations take precedence. The tree retains
  exited processes for context. Startup checks the PID and time namespaces
  and probes BTF, BPF ring buffers, the BPF LSM, cgroup v2, fanotify and
  systemd. Without BTF or ring buffers the process sensor is not attempted.
  The kernel version floor and optional fanotify API checks are diagnostic;
  they do not establish file coverage or enable blocking.
  (P1.1.1, P1.1.2, P1.3.1, P1.3.2, P1.3.3, P1.3.4, P1.3.5, P1.3.6, P1.3.7,
  P1.4.3, P1.4.10)
- The same sensor reports outbound TCP connection attempts over IPv4 and
  IPv6 with the process that made them. `net.connect` includes refused
  attempts without reporting the outcome. The hook sees no UDP, DNS or
  incoming connections. (P2.2.1)
- A fanotify sensor reports changes to `/etc/ld.so.preload` and the direct
  children of `/etc/cron.d` and `/etc/systemd/system`, not subdirectories.
  Process attribution requires the initial PID and time namespaces and a
  verified lifetime, never a PID alone.
  File identity and metadata require a matching kernel target handle and
  pinned regular child, and are absent on deletes.
  `sensor.file.ld_so_preload.watched` reports coverage of that exact name,
  not whether the file exists. (P2.1.1)
- `syte-ctl status` and desktop Overview separate agent health, the TCP
  attempt hook and cumulative drop reports. Even with `health ok`, check
  the hook and each file watch in Overview or the CLI counters. Compare
  [loss counters](../../crates/agent/README.md#check-audit-coverage)
  across reads in the same run. Missing counts are unknown; zero does not
  prove complete capture. `events tail` streams events;
  the process view shows observed lineage. (P1.4.4, P5.1.3)
- `syte-ctl observations` samples the live list (up to 512 processes) for
  resource use, executable metadata and TCP/UDP holders across readable
  network namespaces. Desktop Network filters sampled TCP holders by
  **Established** or **Pending (SYN)**. UDP has no TCP state. Holders show neither
  direction, bytes transferred nor history. No sample is linked to an
  attempt or used to raise an alert or intervene.
  A sampled kernel session leader is not a login. A host dpkg path
  match is only an ownership hint. An optional checksum comparison reports
  agreement or disagreement with the dpkg record, not a trust verdict.
  Kernel threads without executables and unix or netlink sockets are not
  gaps. Past the deadline readers get the last sample marked stale, or
  `unavailable`. (P10.1.2,
  P10.1.5, P10.1.8)

## Detect and investigate

- Default pack v10 requires agent 0.1.5 or newer. It has 16 members,
  including 10 [behavior rules](../../rules/README.md),
  all experimental and audit only. A match does not prove malice. A benign VM
  scenario for
  [LNX-EXEC-0004](../../rules/behavior/execution/LNX-EXEC-0004.yaml)
  exercises the path from exec through stored alert to CLI.
  (P3.5.1, P3.5.2, P3.5.5, P3.5.13, P1.6.1, P1.6.4)
- [LNX-PERSIST-0003](../../rules/behavior/persistence/LNX-PERSIST-0003.yaml)
  reports changes to `/etc/ld.so.preload` at high severity. It does not
  inspect the file or establish that a library loaded. (P3.5.10)
- Two [sequences](../architecture/DETECTION.md) report at high severity
  with medium confidence. Both require verified execution and a second
  observation under the same process key within 60 seconds. The timestamps
  do not establish when a file changed or who wrote it.
  `LNX-C2-0002` pairs `/dev/shm` execution
  with an outbound TCP attempt outside excluded CIDRs and IP lists.
  `LNX-PERSIST-0005` pairs execution under `/tmp`, `/var/tmp` or `/dev/shm`
  with a write-close or paired rename to an identified direct child of
  `/etc/cron.d` or `/etc/systemd/system`. A move reported as `file.create`
  does not count. Neither connection success nor enablement is established.
  The alert cites both events in order. (P3.1.4)
- The engine validates behavior rules, resolves typed fields and matches
  single events, lineage and bounded sequences. The agent verifies pack
  inventory, applies local overrides and publishes compiled rules together
  on reload. Evaluation limits
  and missing home-directory inputs have health counters. If the verified
  path is missing, for example after a rapid exit, a rule can explicitly
  match `process.requested_path` on the exec event. This unverified filename
  never supplies `process.exe`.
  (P3.1.1, P3.1.2, P3.1.3, P3.1.6, P3.1.7, P3.1.8, P3.1.9, P3.1.10, P3.5.6,
  P1.6.7)
- A regex that validates builds alone in the shared matcher within the
  reservation it is charged. A pack refused inside the compiler keeps its
  reason and findings when the local fallback fails too, and the running
  generation stays. (P3.1.11, P3.1.12)
- **File content.** After exec the agent checks SHA-256 indicators of
  compromise (IOCs) and hands the pinned executable to a separate YARA-X
  worker. Neither delays execution. Rapid exits, unverified identities
  (including overlayfs, network and FUSE filesystems) and full queues can
  leave gaps. Verified `file.write_close` and `file.rename_to` targets in
  the fixed watches also get bounded IOC and YARA-X checks. A verified
  `file.create` qualifies only when the path already has an observed digest.
  The agent loads pack and local IOC lists one local file at a time and compiles
  YARA from verified pack bytes; reporting keeps the previous generation
  on a refused reload.
  The pack ships licensed starter content: 311 Linux malware SHA-256 digests
  from ESET and 66 ESET and ReversingLabs YARA rules plus an EICAR test rule,
  with [sources and refresh steps](../../rules/README.md). File integrity
  monitoring (FIM) compares observed digests by path in memory only. The
  first digest is not a known-good baseline. File exchanges or missed events
  can leave gaps. The sensor does not read the packaged watchlists.
  (P3.3.1, P3.3.2, P3.3.3, P3.3.7, P3.3.9, P3.3.10, P3.5.9, P2.1.3)
- A connection attempt to an address in an IP IOC list can match a rule.
  The pack ships no IP list: supply one in the local rules directory
  ([format](../architecture/IOC-LISTS.md)). Desktop Network shows TCP hook
  attachment separately from the loaded IP count. Check Rules for the
  effective modes of `LNX-C2-0001` (listed IP) and `LNX-C2-0002` (the
  sequence above, which excludes listed IPs even when the first rule is
  off). Rules and `syte-ctl status` flag loaded local IP lists
  with missing or unusable dates, future dates or dates over 30 UTC days old.
  These counts neither verify sources nor expire lists. (P3.3.1, P3.3.7, P3.5.5)
- An executable path new to the host can match a rule, once the store has
  recorded paths for 24 hours. It is a weak anomaly signal: only the path
  counts, not the content, and only for an exec with a verified path. The
  store holds a bounded number of paths and never forgets one; once it is
  full, no new path is reported. (P3.6.1)
- **Alerts → Activity** separates two signals by exact, complete rule ID:
  first-seen paths (`LNX-EXEC-0009`, `anomaly`, `low` confidence and `low`
  or `info` severity) and changed content (`fim:content-changed`, `integrity`,
  `info` severity). Both stay in the alert store and `syte-ctl alerts list`
  with their evidence, without counting toward Alerts totals, review or
  indicator attention. All other integrity alerts still count. The desktop
  retains up to 200 records, favoring alerts. A refresh reads up to four
  pages of 100 changes, continuing only after a full page of passive
  Activity while time permits. For partial results use **Load newer alerts**.
- Root can run `syte-ctl scan <path>` on a file or directory. The agent
  scans it with the running content on a low-priority thread, one scan at
  a time, never following symlinks below the requested path's parent or
  crossing file systems, within
  limits on size, time, entries and depth. Each file is reported matched,
  clean, skipped with the reason, or timed out; matches are stored as
  alerts. (P3.3.8)
- SQLite stores alerts and evidence. The agent deduplicates repeats, groups
  incidents, applies expiring allowlists and records health alerts. Failed
  incident writes are retried; at start, alerts that lost their incident
  get one back, and losses are counted. The store prunes acknowledged
  alerts and old audit records by age and enforces a size cap, removing
  the least recently changed alerts first and raising a health alert;
  open, pages and prune batches stay bounded on a 100k-alert store
  (P5.3.3). The CLI
  lists, shows and tails alerts, inspects incidents and exposes action history.
  Root can acknowledge alerts, edit allowlists, set or reset rule overrides
  and change the configured mode. (P1.4.5, P1.6.2, P1.6.3, P1.6.5, P1.6.6,
  P3.2.1, P3.2.2, P3.2.3, P3.2.4, P5.1.1, P5.1.6, P5.1.7, P5.1.8, P5.1.9,
  P5.3.3, P10.1.6)

## Experimental pre-exec denial (lab only)

Stock builds have no exec permission responder. The non-default
[preexec-lab feature](../architecture/RESPONSE.md#experimental-pre-exec-denial)
adds a separate opt-in for known-bad SHA-256 matches on eligible files
directly in `/var/tmp`. The bundled list cannot arm it. Check `syte-ctl status`
for actual arming, not just the configured mode. Use only synthetic fixtures
in an isolated disposable guest.

In an offline Debian 13 KVM guest, earlier stock and lab builds passed the
[`preexec.py` comparison](../../tests/integration/README.md#preexecpy)
after an inherited capability was dropped. This does not establish fail-open
behavior. **Release blocker for the experiment:**
[Linux can deny an exec before event delivery](../architecture/LINUX-SENSORS.md#file-sensor),
without a Syte decision or audit.

## Experimental manual response

Stock builds include [`syte-ctl respond`](../../crates/ctl/README.md#manual-response)
for local root only. Even preview requires `SO_PEERPIDFD` (Linux 6.5+ or a
working backport) on x86_64 or aarch64.
Preview is audited and takes no action. Forward apply requires configured
`protect` and a separate one-use confirmation within 60 seconds, including
system suspend. Kill is irreversible. Only `kill-tree` supports multiple tree
members. Resume needs a `done` suspension, never a pending intent. Vault
moves require pre-existing active fs-verity. A ten-minute IP block applies
only to new tracked traffic, including forwarded container traffic. All
recovery needs a matching receipt and fresh confirmation in any mode.
`actions list` and the read-only desktop show
redacted history, not live state. A pending result means the effect is
unknown. See [limits](../architecture/RESPONSE.md).

A supplemental Debian 13 KVM check used the stock build, production sensor
and an inert `sleep` copy in a separate `tty1` login. Suspend and
receipt-bound resume succeeded. In `audit`, preview returned `simulated`
and forward apply was refused. The agent also refused a read-only peer,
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
  are opt-in. The [release helper](../../scripts/README.md#optional-release)
  can merge a version-only PR or prepare a tagged draft. Signing and
  publication remain separate maintainer steps. (P6.2.1)
- The unprivileged GTK 3 / WebKitGTK 4.1 app has ten read-only screens for
  overview, alerts, processes, network, files, quarantine, allowlist, response
  log, rules and settings. Overview and Settings show the same health and
  degradation reasons as `syte-ctl status`. Startup probes mark required
  capabilities and show reported details. Groups navigation and the Atlas
  overview lead to
  [eight adaptive lists](../../crates/desktop/ui/README.md#list-pages). Page
  controls stay visible as the list resizes, independently of agent batches.
  No desktop acknowledgement helper ships. Installed desktop checks cover
  Ubuntu 24.04 GNOME on X11 and Wayland, not the full CLI
  matrix. (P10.1.1, P10.1.3, P10.1.4, P10.2.1, P10.2.2, P10.2.3, P10.2.4,
  P10.2.5, P10.2.6, P10.2.7, P10.2.8, P10.3.6)
- XDG autostart launches the indicator and login helper. It reconnects and
  notifies on open high or critical alerts, including login catch-up. A batch
  shows count and highest severity and can include one fixed sequence reason
  and numeric PID, never command lines, paths or addresses. Closing
  the window leaves the helper and agent running. (P6.7.6, P6.7.8, P10.3.1,
  P10.3.3)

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
