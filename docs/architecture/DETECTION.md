# Detection

Design and target catalog, not a list of shipped rules. See
[current coverage](../status/README.md). Decisions: ADR-0004 (content
formats), ADR-0006 (enforcement gating).

## Layers

These are design goals. The sections below distinguish the agent's event
and scan paths from planned triggers, detectors and responses.

1. **Known bad content**: SHA-256 IOC lists, YARA-X rules, and optional
   ClamAV (`clamd`, v1) on files at write-close, exec, boot/install, on
   demand and on schedule. Includes archive scanning with strict limits (v1).
2. **Behavior rules**: conditions on the live event stream with event-type
   indexed dispatch, fast multi-pattern matching, process lineage and
   time-window sequences.
3. **Provenance and first-seen (MVP)**: lightweight anomaly tracking without
   heavy ML: whether a binary comes from an unmodified OS package, plus
   first-seen records for binaries, parent-child pairs, network destinations,
   SSH logins and sudo usage.
4. **Integrity**: file integrity monitoring (FIM) against a hashed baseline
   (metadata-first on scheduled scans), package-manager verification, and
   boot integrity checks (v1).
5. **Risk-scored escalation (v1)**: small signals accumulate on each process
   tree; crossing a threshold triggers deeper inspection (deep scan, later
   memory scan and packet capture) without taxing normal processes.
6. **Deep anomaly and cross-view checks (Later)**: full per-host baselines,
   ransomware heuristics, rootkit cross-view checks, container escape
   detections. See [network audit](#network-audit) for bounded live patterns.

## Alert model

- `rule_id`, title, category (`malware`, `behavior`, `integrity`, `anomaly`,
  `pua` in v1), severity (`info`, `low`, `medium`, `high`, `critical`),
  confidence (`low`, `medium`, `high`), ATT&CK technique ids.
- Evidence, when known: event ids, the newest 16 processes in the chain
  including the actor, user and login origin, files, connections, and the second
  process of the event (the ptrace or `vm_write` target, the fork child)
  apart from the chain. RULES.md 8.1 and 8.2 map rule matches to these
  fields; the builders are in `crates/engine/src/alert/` (P3.2.1).
- Alerts without a behavior rule have rule ids in namespaces no rule file
  can use: `fim:content-changed` for watched digest changes,
  `ioc:<list id>` for hash hits, `yara:<namespace>:<rule>` for public
  YARA hits, `network:<signal>` for [network audit](#network-audit) and
  `agent:<name>` for agent health (RULES.md 8.5).
- Dedupe: same rule + same process key + same object within a window is one
  alert with a count. The key is the rule id plus the alert's dedupe key
  (RULES.md 8.3), which the alert carries with its first and last seen
  times. The window is 10 minutes, fixed from the first match: a repeat
  inside it adds to the count and updates last seen if newer. Cited events,
  process chain, file digests, category and severity stay as first raised.
  The first match at or after the end starts a new alert with fresh
  evidence. A repeat timestamped before the first match counts and moves
  neither time.
- Dedupe state is in memory and bounded: at most 1024 keys, expired ones
  evicted first. When all slots are live, a new key gets a full alert
  without a dedupe entry. `syte-ctl status` distinguishes `alerts.raised`
  from `alerts.stored`, and reports `alerts.merged`, `alerts.dedupe_evicted`
  and `alerts.dedupe_full`. A restart clears dedupe state.
- The store keeps a deduplicated alert current: a repeat updates its count
  and last seen, and every change gives the alert a new change position,
  so a client catching up sees it again with its new count. A repeat of an
  acknowledged alert is new activity after the operator accepted it: the
  alert becomes unacknowledged again and the agent writes an
  `alert.reopen` record to the action audit, next to the operator's
  `alert.acknowledge`. `syte-ctl alerts show <id>` shows the alert state
  and retained evidence. An allowlist can suppress eligible matches
  ([ALLOWLISTS.md](ALLOWLISTS.md)).
- The agent reclaims acknowledged alerts, not open ones, even under size
  pressure. A new write can be refused instead. Replay returns the latest
  retained state per changed alert, not every revision. A cursor cannot
  recover an uncommitted finding or prove a notification was seen.
- `status.coverage.delivery` reports failures even without a working store.
  The agent logs one warning per failure episode. Only a subsequent committed
  insert or changed repeat can clear the failure, not opening the store,
  pruning it or merely attempting a retry. Loss totals persist within that
  run; gaps across agent restarts are unknown.
- Health alerts: `agent:queue-loss` (category `anomaly`, severity
  `medium`, confidence `high`) when the event queue loses events;
  `Queue::note_loss` flags it and dedupe folds the repeats of one
  loss episode into one alert. `agent:pack-refused` (severity
  `critical`) when the configured rule pack is refused at start or
  reload, and `agent:local-rules-skipped` (severity `low`) when local
  rule entries or files are skipped (P1.6.2), and `agent:sensor-failed`
  (severity `high`) when a sensor the build promises (the process sensor
  of a build with its eBPF program, or the file sensor) cannot start, covers
  only part of its hooks or directories, or stops with an error or a panic
  (P1.3.1, P2.1.1). Skipped local IOC files share the local-rules signal.
  `AgentAlert::ALL` in `crates/engine/src/alert/build.rs` lists the health ids.
- Incidents: stored non-health alerts group by process tree, then login
  session. This includes records shown as Activity. Three distinct rules
  of at least `low` raise incident severity one level, capped at `high`;
  a `critical` alert remains critical. A repeat can extend activity but
  adds no rule. Session notifications use alert severity, not incident
  severity. See [INCIDENTS.md](INCIDENTS.md) for grouping and expiry.

## Behavior rule format (v1)

Full specification: [RULES.md](RULES.md) (P3.1.1): YAML subset, rule
keys, the field reference mapped to `crates/common`, operators and their
semantics on truncated and non-UTF-8 values, lineage, sequences and
thresholds with bounded state, alerts, response and overrides, limits and
validation errors.

The engine indexes rules by event kind. Single-event and sequence passes
use separate field matchers under one compilation memory budget.
After process-tree observation and the tap,
the live consumer advances sequences once per stamped input, separately
from single-event rules. Both passes borrow the same tree and rule
generation. An [approved peer check](RULES.md#49-network-payloads) can
add single-event matches. First-seen retries never advance a sequence. Publishing
a new generation clears partials and replay history. Missing sensor fields
and unknown ancestors stay absent. See RULES.md 7 for the supported subset
and limits; thresholds remain unsupported.

The [source pack](../../rules/behavior/README.md) v12 has three
high-severity, medium-confidence sequences, up from two in pack v10 at
`v0.1.5`. They require
`process.exe_id` and a second observation under the same `process.key`
within 60 seconds. Path predicates require a complete resolved `process.exe`.
The key identifies a lifetime, not an image. An observed re-exec or exit
clears the previous partial for these rules. Neither argv,
`process.requested_path` nor a PID alone suffices.

- `LNX-C2-0002`: execution under `/dev/shm`, then an outbound TCP
  `net.connect` attempt. The rule excludes loopback, unspecified, private,
  link-local and other ranges by CIDR, not by consulting host routes.
  The attempt does not establish success.
- `LNX-C2-0003`: `process.fileless` is `memfd` or `deleted`, then the same
  outbound TCP attempt criteria and IP exclusions as `LNX-C2-0002`. A
  complete `/dev/shm/**` path is excluded here, even when deleted, to
  avoid duplicate sequence alerts. Neither rule consumes TCP transitions,
  UDP observations or DNS questions. Both exclude ordinary listed IPs
  unless `LNX-C2-0001` is off. Approved-only hits never exclude them.
  The source pack contains no IP list.
- `LNX-PERSIST-0005`: execution under `/tmp`, `/var/tmp` or `/dev/shm`,
  then `file.write_close` or a paired `file.rename_to` with `file.id` for
  a direct child of `/etc/cron.d` or `/etc/systemd/system`. Moves reported
  as `file.create`, nested files and `/etc/ld.so.preload` do not qualify.
  The window measures time between observations. A delayed fanotify read
  can report a change that predates exec. The pair does not identify the
  writer, date the change or prove that a job or unit was enabled.

Two sensitive, medium-severity, low-confidence path rules match only
`file.create` (including moves in), `file.write_close` or `file.rename_to`:

- `LNX-PERSIST-0006`: `/etc/profile`, `/etc/bash.bashrc`, `/etc/crontab`
  and `/etc/profile.d/?*.sh`.
- `LNX-PERSIST-0007`: under `/home/?*/` (excluding `.` and `..`),
  `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.profile`, `.bashrc`,
  `.bash_profile`, `.zshrc`, `.config/autostart/?*.desktop`,
  `.config/systemd/user/?*.service` and `.config/systemd/user/?*.timer`.
  The [home sensor](FIM-WATCHLISTS.md#home-notifications) is opt-in and
  does not scan these files.

In both rules `?*` matches one or more bytes within one path component.
A suffix alone does not match.

Normal updates and account maintenance can match. A file observation
proves neither authorship nor execution. None of these rules proves malware.
Isolated first-seen paths and informational content changes remain Activity;
independent rules can still report.

With storage, each hit goes through `Alerter::rule_match`: allowlist
suppression precedes dedupe. Two rules can raise separate alerts citing
the same input, even if the tap dropped it. Each new alert and its cited
events travel together in one bounded write. Sequences cite the original
events in step order, with lineage for the last step. An unambiguous
verified exec digest can enrich a pair; matching never waits for it.
The consumer never waits for storage. The writer can retry a transient
insert or update failure in place, not the detection or a response action.
Only a queue refusal releases a new alert's dedupe key immediately.
If a store insert fails (including a capacity refusal) or an update finds
no original alert, the writer tries to return the key to the consumer
through a bounded feedback channel. Lost feedback (`alerts.forget_lost`)
can leave a stale key that suppresses a fresh raise. Other failed or refused
updates keep the key; the next repeat carries the cumulative count.
`off` rules do not run; neither
`audit` nor `protect` invokes response actions here (ADR-0006).

Exhaustion discards all hits in the affected pass. It counts once per input in
`rule_health.evaluations_exhausted` and, with storage, flags
`agent:rule-evaluation-exhausted`. The consumer checks that flag after
the event. Its one-second gate coalesces reports, not the status count;
shutdown flushes pending flags. Health alerts are not evaluated as inputs.
Without storage, only aggregate diagnostics are logged (OVERVIEW.md,
"Local storage").

`LNX-EXEC-0004` matches an invocation, not proof of script execution.

The format uses YAML, one rule per document, one rule per file in a pack.
Rules name their event kinds explicitly. `process.*` is the acting process
(snapshot plus exec facts), `process.parent.*` and `process.ancestors.*`
its lineage, and `file.*`, `net.*`, `auth.*`, `kernel.*` the payload. A rule
never sets its own mode, and no pack rule can contain `kill` (ADR-0006).
Example:

```yaml
format: 1
id: LNX-PERSIST-0004
title: SSH authorized_keys modified
description: >
  A process changed an authorized_keys file. Rare on most hosts and a
  common persistence technique. Alerts even when the owner made the change.
false_positives:
  - An administrator or a provisioning tool (cloud-init, Ansible) adding a key.
attack: [T1098.004]
severity: high
confidence: medium
class: sensitive          # never auto-suppressed by learning
event: [file.create, file.write_close, file.rename_to]
match:
  file.path:
    glob: ["~/.ssh/authorized_keys*"]   # every user's home, from /etc/passwd
response: []              # detect only
```

Two-step reference example (not shipped; requires both file identities):

```yaml
format: 1
id: LNX-EXEC-0007
title: Downloaded file executed within 60 seconds
description: >
  A file written by a download tool or script interpreter was executed as
  a program within a minute.
false_positives:
  - Install scripts fetched and run by an administrator.
attack: [T1105, T1059.004]
severity: medium
confidence: medium
sequence:
  window: 60s
  by: []                  # any process; the steps are tied by the file
  steps:
    - as: download
      event: file.write_close
      match:
        process.name: [curl, wget, python3, perl]
    - event: process.exec
      match:
        process.exe_id: {ref: download.file.id}
response: []
```

For rules, `~` expands to canonical homes from the bounded `/etc/passwd`
snapshot (RULES.md 5.6), not only `/home/*`. File identity is the opaque
`file.id` (OVERVIEW.md, event model), never a raw inode.

Rules live in `rules/behavior/<tactic>/<ID>.yaml` (RULES.md, section 2).
Every rule needs a benign trigger scenario in `tests/scenarios/` and an
expected-alert test.

## Network audit

`agent.network_detection` requires `agent.network_monitor` and the alert
path. This is a separate audit detector, not a YAML threshold feature.
It consumes [live socket and DNS evidence](LINUX-SENSORS.md#socket-monitor),
never sampled holders, stored history, scans or alerts. No response action,
process risk score or geographic weighting.
Use boot time, process lifetime and socket namespace. Observed exec starts
a new image window. Exit seals the last one: a delayed operation strictly
before exit can still use its earlier context. A socket can outlive its
originator. Check the linked start, not the later outcome, against the
originator's lifetime. For a caller, check the operation itself. At or after
exit an independent indicator hit can survive without a caller.
Live tables expire within 30 minutes or earlier on eviction, scope change
or detector reset. Reloading indicators resets live learning.
A 512-entry live queue holds expiring references, not copies for replay.
Expect gaps after five seconds of delay or earlier under pressure. Allow
up to 500 ms from a TCP start for an event to arrive. Keep 128 starts and,
separately, up to 2,048 direct match references for a minute. An explicit
event key never falls back to a similar event. A late or missing link can
still prevent deduplication.

**Network Activity** is transient, not a stored alert or notification.
Track the first 32 distinct non-loopback destination IPs per subject and
operation (TCP attempt or UDP send). First means in that memory, not ever.
Periodic activity needs at least six such outbound operations to one endpoint
with 10–300 second intervals within 5% of the reference gap; omit ports 53,
123 and 5353. Keep UDP peer sources separate. Polling can qualify. Keep up
to eight rows per process and kind, 64 per page. Check omissions and
incomplete groups.

**Alerts** use `network:` IDs, normal allowlisting, dedupe and storage.
The live detector limits listed hits, bind changes and other alert candidates
separately to 64 per minute each. Severity is low unless noted.

- `listed-peer` and `listed-domain` (medium): [approved indicators](IOC-LISTS.md#approved-network-indicators)
  on a TCP attempt or accept, UDP send, receive with a message-named peer,
  or complete DNS question. No answers or visits. A connected UDP send
  remains labelled. A linked `LNX-C2-0001` match avoids a second listed
  alert; turning that rule off does not turn this detector off. The detector
  still checks the approved list for corroboration on linked starts and
  verified TCP transfers. Transfers never raise a standalone listed alert.
- `listener-change`, `inbound-change`, `udp-bind-change` (info) and
  `service-change`: a new non-loopback service after at least four prior
  observations of that operation spanning at least a minute. Remember up
  to four port/loopback combinations. Compare local ports for listen,
  accept and bind, destination ports for TCP attempts and UDP sends. This
  is not a baseline for every installation of a program.
- `failures`: five distinct failed outbound TCP lifetimes to the same
  non-loopback endpoint in under a minute. Missing outcomes do not count.
- `upload` or `download` requires accounting: at least 64 MiB in a measured
  minute and at least eight times the maximum of four preceding nonempty
  minutes. Compare each direction, peer endpoint, protocol, peer source
  and measurement basis separately. Operation deltas use the caller;
  linked TCP counter deltas use the namespace without an actor. No unknown
  peer or connected-only receive identifies a sender for this comparison.
  A TCP close revealing an unmeasured direction resets participating caller
  baselines, not unrelated peers. Track at most eight caller routes per
  socket. A further caller cannot seed a baseline on that socket.
- `dns-burst` needs an attributed requester and ten distinct alphanumeric
  leading labels under one parent at one resolver in under a minute. Each
  needs at least 32 characters, four letters, four digits and 12 distinct
  symbols. Require a multi-label parent outside `.local`, `.localhost` and
  `.arpa`. This does not establish tunneling or a generated domain.

**Corroborated patterns.** These are additional review alerts, not verdicts.
Require the same verified caller lifetime, split on observed exec, and
socket namespace (for DNS, the attributed requester and resolver). Exclude
loopback socket peers and require a message-named UDP peer. Neither a sampled
holder nor a socket originator can supply the caller. A pattern must meet
both its live threshold and the corroboration test below:

- `beacon`: the periodic threshold above. TCP attempts need not have
  succeeded. The underlying periodic Activity stays transient.
- `fan-out`: eight first-seen addresses in under a minute, within the
  32-address limit above. A new port on a known address does not count.
- `unexpected-service`: a live outbound `service-change`. When the same
  operation completes more than one of these three patterns, report the
  first applicable one in this order. Keep independent observations.
- `exfiltration` and `download-surge`: the caller's measured sends or
  receives reach at least 64 MiB within one observation minute, for a single
  peer endpoint, protocol, connection direction and peer source. No socket
  counters. Recheck subsequent chunks until a finding is emitted, at most
  once per direction per bucket. An open can support a send only if it precedes **all** bytes
  counted; it cannot support a download. No content or delivery is inferred.
- `dns-tunnel`: the `dns-burst` threshold. `generated-domains`: ten distinct
  12-character prefixes in under a minute on A/AAAA questions immediately
  below one alphabetic suffix of at least two letters. Require the same
  character mix as `dns-burst`, but at least 16 characters in the leading
  label. Exclude the same local and reverse suffixes. No registrable-domain
  inference. Both use ephemeral fingerprints in a shared 256-group table;
  neither the names nor fingerprints enter findings.

**Corroboration and confidence.** A current approved list hit on the
trigger contributes two points. A cited sensitive open with file identity
and a cited `memfd` or deleted-image exec with verified image identity
contribute one each. The event must precede the trigger by less than a
minute. Normal exec, write, auth and display context do not count. A list
match used for corroboration expires with the list, even after queuing;
never reuse a match from a previous operation or a separate rule alert.

An optional trusted summary from **before** the operation can contribute
one point total: peer or service absent from that image's profile, or a
measured minute at least eight times its prior positive peak for that byte
direction. Require four complete prior active UTC minutes in that lane,
the verified caller image and a known non-loopback peer. The current UTC
minute does not contribute to maturity, novelty or peaks. No summary or missing measurement means no such comparison.
A familiar profile never cancels a live finding. Novelty alone cannot
promote polling, fan-out or service changes. Without a list or cited event,
only measured bulk movement with an unseen peer **and** the eightfold
increase qualifies, at medium severity.

One point gives medium severity, two or more high. Confidence is medium
unless at least two different live sources (list, sensitive open, fileless
exec) corroborate the pattern, then high. Dedupe by ID, caller, namespace,
operation and endpoint (omit the final endpoint for fan-out), or resolver
and query type for DNS. Include the contributing reasons and any list
identity and generation, not mutable counts, timestamps or byte totals.
These findings share the other-alert budget above; at most six findings
per operation. Ordinary `listed-*` severities and Activity remain unchanged.

**Citations.** Match a stamped TCP start by operation, time, endpoints and
caller. If no trigger event is available, say so and identify the live
basis. Earlier context needs a real stamped event on the same process key,
strictly earlier by less than a minute. A verified exec or identified
`file.write_close` can add context, not proof of the writer or causation.
[Opt-in PAM reports](LINUX-SENSORS.md#auth-sensor) can add an earlier
outcome only for the verified reporting process, not a child, another
process with the same PID or a presumed user session. An outcome alone does
not raise a network alert. `after-read` on a first peer still needs an
actual sensitive-read event; the stock sensor does not supply one.
Keep the original event key if details are gone. Normal [incident grouping](INCIDENTS.md)
can link committed alerts; it does not turn history into evidence.

## First-seen tracking and binary provenance (MVP)

- **First-seen store (P3.6.1):** holds executable paths only. For 24 hours
  from the first stored path, the agent learns paths without flagging new
  ones. Other rules still run. After that
  `process.first_seen.exe` is true once for each new verified path
  ([RULES.md](RULES.md) 4.5), a low-severity anomaly, not a sign of malware.
  A rapid exit can leave just the unverified `process.requested_path`
  hint. It never enters the first-seen store or selects a file to hash.
  At 16,384 paths or 1 MiB of path bytes the store is full and no new
  path is reported (`alerts.first_seen_full`).
  Planned: executable hashes, `(parent -> child)`,
  `(process -> remote IP/domain)`, `(SSH user + source IP)` and
  `(user -> sudo)`, seeding in the first-run learning period (P5.3.4), and
  process-tree risk scoring. Sensitive cases (new SSH source IP) are to
  alert directly.
- **Binary provenance (P3.6.2):** observations can show a host dpkg path
  owner and an optional comparison with the recorded checksum. The check
  is incremental for files up to 256 MiB (4 MiB of content and 50 ms per
  pass). Incomplete checks remain unknown. Neither hint verifies the running
  image nor affects rules. Planned: full verification
  against dpkg/rpm metadata and checksums before
  assigning `packaged_unmodified` or `packaged_modified`. Keep `local_known`
  and `unknown` distinct; never infer trust from a path match.
- **Planned command-line analyzer (P3.6.3):** `process.cmdline_signals`
  is reserved for base64/hex blobs, encoded payloads and high-entropy
  argument strings on shells and interpreters.

## File integrity monitoring

The live worker keeps the last verified SHA-256 per path in the
[fixed system watches](FIM-WATCHLISTS.md#86-first-slice-p211), not home
paths or the packaged watchlists. The first observation establishes no trust. Up to 4,096 paths
fit in memory; new names cannot evict old ones. A processed delete forgets
the path, a rename forgets the old name and a restart clears the history.
An exchange of two names or a missed filesystem event can leave a path
without a baseline or with a stale digest.
A changed digest without an active IOC or YARA-X match produces an `info`
`integrity` record (`fim:content-changed`) with the event and any verified
process key. This describes different bytes, not a verdict on the change.

Planned watchlist design:

- Persistent baseline: path, SHA-256, size, mode, owner, group, xattrs
  (including security labels and capabilities), mtime, ctime, owning
  package if known.
- Scheduled (P3.4.2): **metadata-first verification** checks size, mode,
  owner, mtime and `ctime` first, hashing only when metadata changed (plus
  periodic deep spot-checks). Package-owned files trust dpkg/rpm checksums
  (P3.4.3).
- Classes:
  - `sensitive`: always alert on any change, with who, from where, and a diff
    summary for text files. Acknowledging accepts the new baseline.
    A change made inside a package-manager transaction is reported at
    `info` with the package name only when the package manager is an
    unmodified packaged binary (P3.6.2); paths packages never write
    (`authorized_keys`, `~/.ssh/config`, `ld.so.preload`, anything in home
    directories) keep full severity even then. Transactions are detected from
    the package manager's process tree, lock and log files (P3.4.3).
  - `system`: alert unless the change happened inside a package-manager
    transaction (then log as `info` with the package name).
  - `custom`: user-defined paths and severities.
- Watchlist entries can name expected writers (for example NetworkManager
  and `systemd-resolved` for `/etc/resolv.conf`); changes by them are
  logged at `info`, changes by anything else alert. A writer is identified
  by its executable path and binary provenance, never by its name.
- Watchlists: YAML in `rules/fim/`, format in
  [FIM-WATCHLISTS.md](FIM-WATCHLISTS.md) (entries, path patterns, ownership,
  writers, watch roots, local overrides, limits). One list serves every
  distribution: a missing path is watched for its creation. Paths per
  distribution family:
  [../research/2026-12-12-fim-paths-by-distribution.md](../research/2026-12-12-fim-paths-by-distribution.md).
- Default `sensitive` list (`rules/fim/sensitive.yaml`), by family:
  SSH keys, client and server configuration and login scripts; accounts,
  sudo and polkit; PAM configuration and modules; NSS, `/etc/hosts` and
  `/etc/resolv.conf`; `/etc/environment`, `environment.d` and the
  dynamic loader's configuration, preload and cache; `~/.local/bin`,
  `~/bin`, `/usr/local/bin` and `/usr/local/sbin`; cron, anacron, at and logrotate;
  systemd units, generators and manager configuration (system and user);
  SysV init and `rc.local`; `/etc/update-motd.d/`; shell startup files;
  XDG autostart; kernel module, sysctl, GRUB, kernel-install and initramfs
  configuration; udev rules; APT, dpkg, DNF/YUM, pacman and zypper sources,
  keys and hooks. The file lists every path.
- Default `system` list (`rules/fim/system.yaml`): the package-managed
  trees `/usr/bin`, `/usr/sbin`, `/usr/lib` (including
  `/usr/lib/systemd/system/` and the kernel modules in
  `/usr/lib/modules/`), `/usr/lib64`, `/usr/libexec`, `/boot/` and
  `/efi/`; `/bin`, `/sbin`, `/lib` and `/lib64` are the merged-`/usr`
  links, or the real trees on a host without merged `/usr`.
- The agent's own binary, configuration, rules and state: a built-in
  `sensitive` list the agent adds itself (FIM-WATCHLISTS.md section 10).

## Content scanning and updates

- **Engines:** SHA-256 IOC lists (P3.3.1; format, limits and matching in
  [IOC-LISTS.md](IOC-LISTS.md), which also holds the IP lists behind
  `net.remote.ioc`; ordinary local list dates are advisory and never disable a
  match), YARA-X compiled rule sets shared across workers (P3.3.2:
  compilation, content format 1, target
  selection, limits and verdicts in [YARA.md](YARA.md); rules are compiled
  from verified source, never deserialized). ClamAV is planned for P6.5.2.
- **On demand:** [`syte-ctl scan <path>`](../../crates/ctl/README.md#scan)
  uses one generation for the whole request. A separate worker handles one
  file or directory at a time. It follows no symlinks below the requested
  path's parent. `ioc_check` and `yara_check` describe the checks per file;
  `ioc_hashes` and `yara_rules` count loaded content. A digest alone cannot
  give `clean`. With no applicable detector the file is `skipped`
  (`no_detector`). Exit 0 requires a complete scan without a match, 16
  means incomplete or unverified without a match, and 13 preserves a
  reported match even with gaps.
  `findings_dropped` includes omitted hits and failed enqueue attempts;
  either makes the scan incomplete. `findings_queued` does not prove a
  commit: suppression, deduplication or delivery failure can still leave
  no new alert. `status.coverage.last_scan` retains the last finished
  manual summary, even if the client disconnected. A failed manual job
  clears it. Restore rescans and live checks do not replace it; a different
  generation makes it stale. Both `last_scan` and `scan_worker` can date
  an earlier complete manual scan in this generation. A single file check
  can update [detector history](OVERVIEW.md#last-successful-checks) even
  during a partial scan or a restore rescan. A late manual digest can
  still match. With `ioc_check=timed_out`, that lookup updates neither
  `ioc_sha256` nor `detectors`. A separate completed check still counts.
- **After an exec (P3.3.3):** with SHA-256 entries or YARA-X rules loaded,
  the agent attempts a digest check on verified executables. A listed
  digest can raise a `malware` alert that cites the exec event. This check
  never delays, denies or stops the process.
  - The consumer thread only queues the event. One thread at nice 10 opens
    and hashes; at most 64 checks are pending. The hash budget is 64 MiB
    and 2 seconds, starting after the open and identity checks.
  - No event path is opened. The worker opens `/proc/<pid>`, checks the key,
    opens `exe` with `O_PATH`, and reads that descriptor only if its
    device and inode are the ones the kernel reported for the exec. Process
    and file are checked again after the hash. A deleted or memfd
    executable can be checked while the same image is still running.
  - The digest is looked up in the lists in force when the check ends, so a
    reload in between never raises a removed indicator. A reload does not
    check processes that already run (P3.3.5).
  - Hash gaps, each counted in `status` while either input is loaded:
    `alerts.exec_ioc_gone` (the process ended first, common for short
    commands), `_mismatched` (it runs another file now), `_changed`,
    `_unverified` (no proven file identity: overlayfs, so most container
    images, network and FUSE file systems), `_too_large`, `_timed_out`,
    `_saturated`, `_failed` and `_abandoned` (pending at shutdown).
    `_checked` counts digests, not YARA verdicts; `_matched` counts IOC hits.
    Only the executable itself is hashed: a script's interpreter, not the
    script, and no libraries.
  - The consumer offers the pinned descriptor to `live-scan` for YARA-X.
    The worker checks identity before and after and requires the digest
    to match the exec hash. IOC lookup does not wait for YARA-X.
- **System watches:** `file.write_close` and `file.rename_to` can establish
  a digest. A `file.create` normally needs a previous digest. For `/etc/profile`,
  `/etc/bash.bashrc`, `/etc/crontab` and direct `/etc/profile.d/*.sh`, a
  first create can trigger IOC and YARA-X checks without seeding FIM: a
  move into scope can appear as a create. `live-scan` pins the regular
  target beneath `/` without following symlinks or crossing mounts. It matches identity and metadata
  to the event before reading. A non-YARA target
  can still be hashed for IOC lookup and [integrity](#file-integrity-monitoring).
- **Downloads:** with `agent.scan_downloads`, a close-write or move into
  `/home/<user>/Downloads` can trigger the same content checks for direct
  children, never FIM. The worker independently rechecks the local account,
  pinned directories and target identity, ownership, single link and
  metadata. It skips `.crdownload`,
  `.part`, `.partial`, `.download` and `.tmp` suffixes. Downloads have
  eight separate pending slots, not a separate worker. Only Downloads
  jobs have a 2 s deadline from submission, checked before opening and
  again before scanning. The scan then has its own budget. See
  `alerts.download_checked`, `alerts.download_missed` and
  `alerts.download_saturated`.
- **Live scan limits:** one `live-scan` worker serves queued system events
  first, then exec YARA checks, then Downloads. It does not interrupt a
  running check. Each scan has a 32 MiB limit and a 2 s processing budget,
  not a queue-to-result deadline. Exec and system paths share 80 slots.
  At 64 pending jobs in that pool, new exec scans stop entering the queue,
  reserving 16 slots for file events. At most eight system creates can be
  pending. `alerts.live_saturated` counts jobs refused at these limits;
  `_cached` counts reused results and `_abandoned` unfinished jobs. A
  watched file can count as both `_checked` and `_missed` if YARA-X times
  out after hashing: the verified
  digest still serves IOC and integrity checks. The consumer checks the
  active IOC lists and discards YARA-X hits from replaced rule sets.
  Each check belongs to the generation it used. A watched-file IOC
  lookup can therefore count for a newer generation than the YARA-X scan.
  A digest alone is not an IOC lookup; a cache hit is not a new YARA scan.
  None of these checks is an exec permission decision.
- **Experimental pre-exec check:** in [preexec-lab](RESPONSE.md#experimental-pre-exec-denial)
  the analyst and post-exec IOC worker share a bounded digest cache, not
  verdicts. A hit still requires lookup in the current generation. For a
  duplicate digest only the highest-precedence list counts, not every
  list containing it. Neither YARA-X nor the watched-file scanner runs
  in the permission path. After an allow, a reported exec is eligible for
  normal post-exec checks, not a guaranteed continuation of a timed-out job.
- **Planned triggers and profiles:** boot and install scans (P3.3.5), USB
  mount (P6.5.3) and scheduled scans (P3.3.6) are design targets. The
  following profiles (P3.3.4) are not `scan` options or live policies:
  - `quick`: persistence locations, running binaries and loaded libs, `/tmp`,
    `/var/tmp`, `/dev/shm`, user Downloads.
  - `full`: all local filesystems (excluding virtual and network filesystems).
  - `custom`: operator-specified paths and limits.
- **Planned filtering and limits:** configurable types beyond the
  [YARA-X target selection](YARA.md#4-target-selection), archive depth and
  compression-ratio limits (P6.5.1), and background scans at idle CPU/IO
  priority that pause on battery or high host load (P3.3.6).
- **Hashing (P3.3.1):** by descriptor, never by re-resolved path. Scanners
  open a path with `O_PATH | O_NOFOLLOW`, check with `fstat` that it is a
  regular file, then reopen it through `/proc/self/fd` with `O_RDONLY |
  O_NONBLOCK | O_CLOEXEC | O_NOCTTY`: a final symlink, FIFO, socket or
  device is refused without being opened (opening `/dev/watchdog` would
  arm it). The hash reads with `pread` in 256 KiB chunks into a reusable
  buffer. A file over the size cap is not read ("too large"); the deadline
  is checked before every chunk ("budget exceeded", with the bytes hashed);
  after the read the file must not have grown and `fstat` must give the
  same identity, or the outcome is "changed" and nothing is cached. A read
  blocked in the kernel (network or FUSE file system) can overrun the
  deadline, so hashing runs on a worker, never on the permission responder.
  Sample measurements (page cache, release build):
  1.8 GB/s with the SHA extensions (64 MiB in 37 ms), 445 MB/s with the
  portable code (64 MiB in 151 ms). ADR-0013's 64 MiB in 100 ms holds only
  on CPUs with SHA extensions and for files in the page cache; without
  them the budget covers about 44 MiB (P4.2.3).
- **Caching:** the userspace digest cache is separate from the planned
  fanotify ignore marks (P2.1.6). Those marks would clear on modification
  or rule update.
  - The userspace cache (P3.3.1) maps the identity (device, inode, size,
    mtime, ctime, times in nanoseconds) to the content digest, not to a
    verdict: the verdict is the digest looked up in the current IOC set,
    so a list update never leaves a stale verdict (a removed false
    positive stops matching at once) and costs no rehash. A clean verdict
    names the set's generation. A cached YARA-X verdict needs the YARA
    rule set's generation in the entry (YARA.md section 3).
  - Bounded entry count, CLOCK eviction (a hit marks an entry; new entries
    start unmarked, so a flood of new files evicts other unused entries
    first). One mutex around the map only; hashing runs outside it.
  - Only a completed hash of an unchanged file is stored, and only for
    files on local file systems (ext4, xfs, btrfs, tmpfs and others whose
    times the kernel sets): a FUSE or network server, which an
    unprivileged user can run, can change content under an unchanged
    identity. The ignore marks of P2.1.6 have the same gap on those file
    systems.
  - The key holds ctime because an unprivileged owner can restore mtime
    after a change (timestomping) but cannot set ctime. Residual risks:
    root can set the clock and then the times, or write the block device;
    and two same-size writes within one timestamp tick keep the identity.
    Before Linux 6.13 (multigrain timestamps,
    https://docs.kernel.org/filesystems/multigrain-ts.html) ext4, xfs and
    btrfs stamp times from a clock that advances once per jiffy (1 to 10
    ms); FAT keeps mtime in 2-second steps. So the cache refuses to store a
    file whose mtime or ctime is less than 2 seconds old, or in the future
    ("racy git"); such a file is hashed again on its next check, and its
    write-close event triggers a rescan (P3.3.3).
  - An unprivileged user can only evict entries (bounded) or cause
    rehashes, never plant a wrong digest.
- **Initial content (P3.5.9):** YARA and IOC sets chosen under the ADR-0009
  content policy; source URL and license recorded in the `rules/yara/` and
  `rules/ioc/` READMEs, refreshed by hand with
  `scripts/refresh-scan-content.sh`. MVP packs ship with the package.
- **Planned pack updates (P6.7.3):** scheduled fetch of signed rule and
  signature packs, signature verification before load, monotonic pack version
  (downgrade protection), atomic swap, automatic rollback on validation or
  reload failure. Source and signing: ADR-0012.

## Default detection catalog (target for rule pack v1, P3.5)

ATT&CK technique ids in brackets. Rule tasks: execution P3.5.1; persistence
P3.5.2 and P3.5.10; privilege escalation P3.5.3; defense evasion P3.5.11;
credential access P3.5.4; discovery and lateral movement P3.5.12; C2,
exfiltration and impact P3.5.5 (v1 network rules P6.6.7); PATH and library
hijacking P3.5.8. Whether rule format v1 can express each line: RULES.md,
Appendix A.

Execution

- Shell whose stdin/stdout is a network socket: reverse shell [T1059.004]
- Interpreter one-liners opening sockets (`bash -i` with `/dev/tcp`,
  python/perl/nc variants) [T1059.004]
- Download piped into a shell (`curl ... | sh`) [T1105, T1059.004]
- Exec from `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory [T1059]
- Fileless exec: `memfd_create` then exec, or exec of a deleted file [T1620]
- Web server or app runtime (nginx, apache, php-fpm, node, java) spawning a
  shell or recon tools [T1505.003]
- Encoded or obfuscated command lines (base64/hex/high entropy) [T1027]

Persistence

- Cron, anacron, at and logrotate changes [T1053.003]; systemd services,
  timers and generators [T1543.002, T1053.006]
- Shell startup files, `/etc/environment`, `/etc/update-motd.d/` [T1546.004]
- SSH authorized keys and `~/.ssh/config` [T1098.004]
- `ld.so.preload` or `LD_PRELOAD` / `LD_LIBRARY_PATH` in service
  environments [T1574.006]
- Kernel module load [T1547.006]; PAM and polkit changes [T1556.003]
- apt/dnf hooks, rc scripts [T1037.004], XDG autostart [T1547.013], udev rules
- New local user or group, sudoers changes [T1136.001, T1548.003]

PATH and library hijacking (P3.5.8)

- New executable shadowing a system command (for example `~/.local/bin/sudo`
  or `ssh`) [T1574.007]
- `PATH` edits in shell startup files, `/etc/environment` or sudo
  `secure_path` [T1574.007]
- User-writable directory present in root's `PATH` [T1574.007]
- `LD_PRELOAD` or `LD_LIBRARY_PATH` pointing to a user-writable directory
  [T1574.006]

Privilege escalation

- New SUID/SGID binary or file capability [T1548.001]
- Unexpected uid change to 0 outside sudo, su, login, sshd [T1548]
- Writes to `/etc/passwd` or `/etc/shadow` by unusual processes [T1003.008]

Defense evasion

- Log deletion or truncation under `/var/log`, journal vacuum by non-admin
  tooling [T1070.002]
- Shell history cleared or disabled [T1070.003]
- Timestomping of binaries or configs (FIM: mtime moved backwards, P3.4.1)
  [T1070.006]
- Process name does not match its exe (masquerading; rename telemetry,
  P2.3.5) [T1036.005]
- Dynamic loader run directly on a binary (`ld-linux*.so <file>`), which
  avoids exec checks
- ptrace attach or `process_vm_writev` into another process [T1055.008]
- Stopping security tooling: this agent, auditd, SELinux `setenforce 0`,
  AppArmor unload, firewall flush [T1562.001, T1562.004]
- eBPF program loaded by an unexpected process [T1014]

Credential access and data-stealers

- Reads of `/etc/shadow`, SSH private keys, cloud and Kubernetes credential
  files by unusual processes [T1003.008, T1552.004]
- Data-stealer targets read by unusual processes: browser profiles, crypto
  wallets, password managers, GPG keys, `.git-credentials`, `.netrc`, shell
  history [T1555, T1552.001]
- Reading another process's memory (`/proc/<pid>/mem`) [T1003]

Discovery and lateral movement

- Burst of recon commands from a non-interactive parent [T1082, T1033]
- Port scanning: many connection attempts to many ports or hosts [T1046]
- Outbound SSH from processes that are not SSH clients [T1021.004]
- SSH brute force against this host (auth failures) [T1110]

Command and control, exfiltration

- Connections to IOC IPs [T1071]; IOC domains in v1 (P6.6.7)
- Large uploads to rare destinations (v1, P6.6.7) [T1048]
- Raw or packet sockets, promiscuous interfaces [T1040]
- v1 (P6.6.3): DGA domains, new listening ports, first-time network process,
  Tor indicators. Offline country and ASN estimates are display only.
- Corroborated periodic and DNS patterns [T1071.004, T1572]: see
  [network audit](#network-audit).

Impact

- Cryptominer (v1, P6.6.7): known pool domains and sustained high CPU by an
  unknown binary; stratum protocol detection needs packet metadata (Later,
  P7.1) [T1496]
- Mass deletion in configured data directories (custom FIM watch) [T1485]
- Later (P7.2.2): ransomware mass rename/rewrite with high entropy, canary
  file touched [T1486]

v1 additions (P6.6) and Later (P7.3)

- Unusual logins: new IP/country, odd hours, success right after brute-force
  failures (P6.6.2)
- Desktop spyware: unusual process reading `/dev/input/event*` (keylogger),
  webcam, microphone or screen capture (P6.6.4) [T1056, T1125, T1113]
- Supply chain: npm, pip, cargo or similar install scripts spawning shells or
  unexpected network connections (P6.6.5) [T1195.002]
- Boot integrity: Secure Boot disabled, kernel cmdline altered, `/boot`
  tampered (P6.6.6) [T1542]
- Container escape signs: namespace breakouts, sensitive host mounts, cgroup
  `release_agent` abuse (P7.3.4) [T1611]

## False-positive management

- Allowlists by path, hash, process lineage, user, rule id, with expiry and
  an audit trail of who added them.
- `syte-ctl rules set` and `syte-ctl rules reset` manage local behavior
  overrides (RULES.md 9.5). A refused pack reload keeps the running pack;
  that is not a rollback command.
- Every rule records known benign triggers in `false_positives`.
- Planned PUA and hacktool detections use a separate category (P6.5.4)
  so admin tools do not trigger malware enforcement.
