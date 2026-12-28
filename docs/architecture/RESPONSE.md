# Response

**Audit is the default. Rules never act.** A match can raise or update an
alert, subject to suppression, deduplication, queue limits and store
availability. It cannot submit a response. `off` disables behavior rules
that inherit the global mode, not explicit mode overrides, sensors, content
checks or health reporting. Setting `response.mode = "protect"` permits
local root to confirm an eligible **manual** forward action. It never
runs one or enables automatic rule actions. The [pre-exec experiment](#experimental-pre-exec-denial)
requires a separate build and explicit list selection.
`config.show` reports the configured mode separately from the effective
rule mode (`protect` capped at `audit`) and `enforcement_supported: false`.
See [ADR-0006](../decisions/0006-enforcement-off-by-default.md) and the
[operator workflow](../../crates/ctl/README.md#manual-response).

## Request and confirmation

1. The control socket authenticates the local peer with `SO_PEERCRED`.
   Even preview requires uid 0 and a live operator PID other than 0, 1 or
   the agent. Linux `SO_PEERPIDFD` must return a live handle matching the
   original socket peer. Only x86_64 and aarch64 are supported; there is
   no fallback to opening a numeric PID. Both parties must be in the
   initial PID and time namespaces. The agent also requires the initial
   user namespace, root privileges, the control socket and the alert store.
   Admin-group membership and desktop access do not authorize `respond`.
2. The [portable upgrade interlock](UPDATES.md#transactional-upgrade)
   applies to each preview and apply, including recovery. Before reading
   evidence or receipts, the worker takes a nonblocking shared `flock` on
   the agent-owned `0700` state directory. Aliases of the same inode share
   the lock. It then checks `/var/lib/syte.portable-old` without following
   the final link. If locking fails, the directory is unsafe or the worker
   cannot confirm the backup path is absent (even a dangling symlink
   counts), it returns `unavailable` before audit or effect. A matching
   apply token is consumed even then.
3. Root selects an alert and action, never a PID, path or address. Without
   `--apply` the worker checks evidence and live state and audits the
   request without changing the target. Only `simulated` gives a usable
   preview. Review its entire summary, including every process in a tree.
4. Repeat the same request with `--apply <agent-boot>/<preview-seq>`
   before 60 seconds elapse, **including system suspend** (`CLOCK_BOOTTIME`).
   The worker keeps at most 32 previews in memory, oldest evicted first.
   It consumes a matching token before rechecking arguments, configuration
   generation, forward alert revision and exact target. Restart, expiry,
   eviction or a changed selection requires a fresh review. A preview is
   not a reservation or a guarantee of success.
5. The store owner rechecks forward revision, acknowledgement and
   exemptions when recording a preview and again before writing a
   `pending` intent. Without a confirmed intent the worker cannot proceed.
   It checks the client, generation, deadline and live target again. No
   SQLite transaction spans the effect. A late disconnect or policy change
   cannot recall an operation already underway. The worker then asks the
   store to finalize that sequence.

Each request holds the directory lock separately; a preview does not reserve
it for apply. Queued store requests share the lock even after a timeout.
The store retains it for a pending manual intent through delayed finalization
and reconciliation. Ordinary status reads do not take this lock.

## Forward eligibility

- A stored, unacknowledged alert from this agent boot, less than five
  minutes old by its original boot-time timestamp. A repeat does not
  refresh that timestamp. Require high or critical severity and medium or
  high confidence; `kill` and `kill-tree` require **high** confidence.
  Require behavior or malware category, a complete non-agent rule ID and
  nonempty, untruncated references to earlier events of this boot. Health,
  anomaly and integrity alerts do not qualify. Passive scan findings
  have no triggering event, so they cannot supply a forward target, even
  for quarantine. Live exec and file checks can cite a triggering event,
  but a home download notification has no actor and its user-owned file
  is outside the vault's allowed paths.
- The store owner checks [exemptions](ALLOWLISTS.md#5-where-the-check-runs)
  even for critical alerts. A match on one file suffices. Missing evidence
  can prevent approval; an unreadable, oversized or partially validated set
  blocks forward requests. **Any** live entry prevents a forward tree action:
  descendants lack independent evidence to rule out an exemption.
- One request at a time. The worker checks a rolling budget of five
  forward execution attempts per 60 seconds. A preview spends no attempt.
  Only forward apply requires the configured global mode `protect`.

An available command does not imply an eligible alert. The bundled behavior
rules, SHA-256 list and YARA alerts supply at most medium confidence, so
none alone authorizes `kill` or `kill-tree`. A severity override does not
change confidence. See [live coverage](../status/README.md#experimental-manual-response).

## Process actions

`kill` and `suspend` select the alert subject, never a secondary target.
The subject's executable device and inode must come from its snapshot or,
for a key-only subject, a matching final snapshot in a complete chain.
A known root subject, container or login IP disqualifies it. The live guard
rejects a `/proc/<pid>/exe` link ending in ` (deleted)`. This excludes an
unchanged memfd or deleted executable cited by `LNX-C2-0003`, even when
the process key and executable ID still match.

`kill-tree` walks live descendants, at most 32 tasks including the root.
`suspend-tree` also checks descendants but refuses a tree with more than
one member. `resume` refuses multi-member receipts, including older ones:
there is no durable per-member progress record. Neither operation falls
back to a subset.

The preview pins each selected process with a pidfd. Apply compares live
pins, membership and identity with the review, then rechecks before
signalling through the apply plan's pidfds. Checks include the OS boot,
PID and start time, executable device and inode, image layout, credentials,
lineage and login scope. The pins and layout are not persisted. A pidfd
identifies a task, not an exec generation. A same-inode re-exec with an
identical layout may be indistinguishable. The guard protects
PID 1, kernel threads, the agent and operator and their ancestors, the
operator's session, critical service and session names and SSH lineage.
It requires single-threaded, untraced tasks with `NoNewPrivs`, a matching
login UID, a distinct audit session and a recognized systemd user session
scope.
All UID and GID fields must equal one UID in 1000–59999, without other
groups or effective, permitted, inheritable or ambient capabilities.

Signals use pidfds. The worker sends `SIGSTOP` parents first and rechecks
the stopped selection before any `SIGKILL`. **Kill is irreversible** and
cannot undo a syscall. Tree signals are not atomic. The worker makes a
bounded best-effort attempt to unwind staged stops after failure. Check
for partial kills and unresolved stops. `resume` sends `SIGCONT` only for
a `done` suspension of one matching task still stopped on the same OS
boot. A stopped state alone cannot attribute the stop to Syte.

## Quarantine and restore

`quarantine` requires one complete file record with path, device/inode and
SHA-256. Package ownership is not established. Acknowledge possible package
ownership with `--force` on the quarantine preview and apply; it relaxes
no other check and is invalid for every other action. Consider reinstalling
a known package instead.

**Both directions require pre-existing, active fs-verity on the file.**
Syte does not enable it. Ordinary mutable files are ineligible, even with
matching hashes or `--force`. An earlier vault entry without this proof
cannot be restored through `respond`. Preserve the entry, metadata and
receipt for independent operator review.

The recorded path must exactly spell a direct child of `/tmp` or
`/var/tmp`, including case. The restricted ASCII name and staging path
must match actual directory entries, not aliases. The source must be a
root:root regular file with one link, at most 64 MiB,
owner-readable and free of special bits, group/other write permissions
and extended attributes. Paths must traverse trusted directories without
symlinks or mount crossings on a supported root filesystem (ext family, XFS or
Btrfs). Separate temporary or state mounts, ACLs and security labels can
therefore rule out this operation. The worker also needs `CAP_DAC_OVERRIDE`
and `CAP_SYS_ADMIN` to check sealed files and attributes.

The worker checks the digest by descriptor, saves metadata under
`<agent.state_dir>/quarantine/` (root:root, `0700`), moves the inode by
no-replace rename and sets mode `0000`. It does not revoke open handles.
`restore` checks the receipt, sealed inode, digest, metadata and original
parent, restores the recorded permissions and moves back only to a vacant
name. The inode retains ownership and data; ctime changes. There is no
cross-filesystem copy, automatic exemption or deletion. A failed move or
sync can require inspection of both locations.

After a `done` restore, the worker requests audit finalization
and a best-effort single-file rescan by path, identity and SHA-256. A lost
finalization acknowledgement leaves the outcome unconfirmed but does not
prevent scheduling. The scanner must be idle with no outstanding CLI
result. The [scan](../../crates/ctl/README.md#scan) skips files over **32 MiB**,
even though the vault accepts up to 64 MiB. Scheduling returns no verdict;
neither scheduling nor silence proves coverage. Check the file independently.

## IP block and firewall coexistence

`block-ip` needs one contributing event and one outbound TCP **attempt**
with a public remote address. `net.connect` does not establish success.
Multi-event sequences cannot qualify, even with only one peer. The bundled
single-event `LNX-C2-0001` needs an IP list; the pack supplies none.
Socket samples and flow history are not targets. The subject must still
match its lifetime key in the host network namespace, including
immediately before the block transaction. Guards check operator lineage,
login addresses, port 22 and existing TCP or UDP sockets involving that
address. The block also needs trusted iproute2 `ip` JSON and procfs data
showing a nonlocal peer with an unambiguous gateway route. Custom routing
rules, nexthop objects or missing evidence prevent approval.

The worker uses a trusted system `nft` and host network namespace. It checks
the installation marker and schema of `inet syte_manual` before using an
existing table. A transaction adds one tagged element to `blocked4` or
`blocked6` (32 per family), creating the table if absent. Drops apply by
**address**, not just the observed port or process, only to `ct state new`
on input, output and forward, including container transit through those
hooks. Related, established, invalid and untracked traffic is not blocked
by these rules. Other tables are not edited. The kernel timeout is **10
minutes** from insertion. `unblock` needs the matching live element tagged
for the original alert and effect, not a current actor or route. No refresh,
flush repair or automatic reapplication. The checks assume no competing
writer to this private table.

## Recovery and uncertain outcomes

Use the original alert ID and `--receipt <forward-apply-seq>` to preview
`resume` after either suspension, `restore` after quarantine or `unblock`
after an IP block. Confirm with **that recovery preview's** new token.
Recovery uses the private receipt and live checks, not the current alert
or forward rate budget. It can still be requested after a mode change,
acknowledgement, alert pruning or agent restart. It does not authorize a
new target. A pending recovery reserves the receipt; successful recovery
retires it. A finalized refusal or failure releases the reservation.

`actions list` shows sequence, time, action, actor kind, outcome, dry-run
flag and alert reference, not operator identity, target, guard detail or
receipt linkage. The desktop reads the same history, not current state.
**Pending means intent, not success.** If a reply is lost or the result is
uncertain, inspect history and actual state before deciding what to do.
Never replay automatically.

If the store worker cannot finalize a manual audit record, it blocks **all
new manual intents** until it records the outcome. This includes `--apply`
for recovery, even if the preview succeeds. The worker retries only the
same audit update, never the effect.

Recovery needs an unclaimed, unretired original and independent target checks:

- `resume`: only a `done` suspension, never `pending` or `failed`.
- `restore`: `done` or `pending` quarantine with matching vault proof.
- `unblock`: `done` or `pending` block, or a `failed` block specifically
  recorded as an indeterminate nft transaction, with matching live tag.

No preview, refusal or other failure qualifies. Partial effects or a
stranded recovery may need independent operator intervention. Retention
protects unresolved intents and successful reversible originals beyond
alert removal. Unclaimed block receipts can age out only after normal
audit expiry, removal of the alert and a 20-minute safety window proven
both by wall time and by monotonic observation on the open store connection.
Reopening resets that observation. A pending recovery keeps its claim past
this window. Neither retention nor a claim extends the ten-minute block.

## Synthetic policy checks

For an otherwise eligible high-severity alert, hold the target and all
other checks fixed. These are expected decisions, not live operations.

| Input | Expected decision |
|---|---|
| Medium confidence, `audit`, suspend preview | `simulated`; no signal |
| Same selection confirmed in `audit` | Refuse forward apply |
| Medium confidence, `protect`, kill preview | Refuse even the preview |
| Original age exactly 300 seconds, recent repeat | Refuse as stale |
| Missing `SO_PEERPIDFD` despite root credentials | Refuse even the preview |
| Confirmation after 20 seconds awake and 40 suspended, or a reused token | Refuse; require a new preview |
| Two-member `suspend-tree` or `resume` | Refuse the whole selection |
| Reviewed task exited; numeric PID reused | Refuse despite matching PID |
| Resume with a preview or pending suspension, even if stopped | Refuse; require `done` |
| Matching hash but inactive fs-verity, or case alias | Refuse even with `--force` |
| Blocked address, related or untracked packet | No drop by Syte |
| Indeterminate block, missing or expired nft tag | Refuse unblock |
| Audit expired and alert gone, but store reopened a minute ago | Keep unclaimed block receipt |
| Unconfirmed final audit write after apply | Unknown outcome; no replay |

## Experimental pre-exec denial

**Lab only.** Use synthetic fixtures in isolated disposable guests.
See [coverage and limits](../status/README.md#experimental-pre-exec-denial-lab-only).
No configuration can enable exec permission marks in a stock agent.
The non-default `syte-agent` feature `preexec-lab` implements a narrow
subset of [ADR-0013](../decisions/0013-pre-exec-cache-miss-policy.md): deny one
known-bad file open for execution. This is neither `respond` nor a rule
executor. It never signals a process, moves a file or blocks an address.

**Linux can deny an exec without a Syte decision or audit.** If creating
the event descriptor or copying the event fails, the kernel can deny that
exec before `read` returns. Closing the group releases outstanding execs
but cannot undo that denial. The guards and timeout below apply only to
[delivered events](LINUX-SENSORS.md#file-sensor).

### Arming and opt-out

- Require configured `protect`, a positive timeout and `response.pre_exec_list`
  naming one loaded **local** SHA-256 list with at least one effective
  digest, **high** confidence and **high or critical** severity. Neither the
  bundled medium-confidence list nor a rule override qualifies. Require a
  loaded, verified pack, no compilation errors and no skipped local rules
  or IOC content. See [keys and defaults](OVERVIEW.md#configuration).
- Require real and effective root, initial user, PID and time namespaces,
  PID 1's mount namespace and working fanotify permission support. The
  process seed source must be present, not necessarily finished. At startup
  and reload, all registered sensors must be running, the consumer and alert
  service must not report failure, and `alerts.store_failed`,
  `alerts.update_failed`, `alerts.allowlist_invalid` and
  `alerts.allowlist_load_failed` must be zero. The invalid-row count is a
  gauge. The other three accumulate within an agent run, so earlier failures
  can prevent rearming even after a successful reload.
- Require `sensor.process.built_in`, live exec, fork, exit and TCP connect
  gauges and the original `sensor.file.` gauges `ld_so_preload.watched`,
  `cron_d.watched` and `systemd_system.watched` at 1. There is no separate
  gauge requirement for shell startup, `profile.d` or home watches. These
  are arming checks, not continuous proof of coverage or lossless delivery.
  Startup allows up to one second for attachment. If coverage arrives late,
  the agent does not arm automatically. Only a live [permission group](LINUX-SENSORS.md#file-sensor)
  indicates arming. Service readiness does not prove coverage.
- Empty `pre_exec_list` (default) disables the experiment even in `protect`.
  `audit`, `off` and a zero timeout install no permission mark.
- Reload first requests disarm. If shutdown cannot be confirmed, the
  agent refuses the change. Neither a timeout nor a status snapshot
  proves the old group closed. After confirmed disarm, a refused reload
  keeps the previous policy for reporting but leaves pre-exec unarmed.
  A managed policy edit that fails before reload also leaves it unarmed,
  as does any event read or reply error, including `EAGAIN` after readiness.
  A later successful reload is required to rearm, subject to all checks.
  Check `preexec.armed` in [live status](../../crates/ctl/README.md#rules-and-running-settings).

### Eligibility for a Syte denial

- Only a nonempty regular file directly in root-owned `01777` `/var/tmp`
  on the trusted root mount. The open descriptor and current directory
  entry must agree on mount and file identity. Require one link, owner and
  group equal to the caller's numeric UID, owner read and execute, no
  special bits, group/other write or extended attributes (including ACLs,
  capabilities and security labels). The name (1–255 bytes) must start
  with an ASCII letter or digit and contain only those, `.`, `_` or `-`.
  Protected names are excluded. These checks do not seal a mutable file.
- The daemon must be supervised directly by PID 1 with no controlling
  terminal. Both daemon and actor must be in the initial user, PID and
  time namespaces and share PID 1's mount, network, IPC, UTS and cgroup
  namespaces. The event pidfd must identify a live user task on a local
  virtual console (1–63), not a pseudo-terminal. Exclude session leaders.
  Require a session separate from the daemon, stable lifetime, image and layout,
  matching login UID, audit session and systemd user session scope.
- Require a single untraced thread with `NoNewPrivs`, all UID and GID fields
  equal to one UID in 1000–59999, no other groups and no effective,
  permitted, inheritable or ambient capabilities. Exclude the agent,
  critical services, helpers, SSH and protected ancestry.
- Verify up to 64 same-console, same-session parent links to the session
  leader. Require the same unprivileged UID except for a verified root
  `login` supervisor. The leader must be a direct child of PID 1, with
  one exception for util-linux: a detached root `login` (`tty_nr = 0`)
  under PID 1 may directly parent the unprivileged virtual-console session
  leader. Both must share the actor's login UID and audit session. No
  other session transition qualifies. Missing or changing evidence means
  the responder allows the request.
- The analyst checks the size cap even on a cache hit. On a miss it hashes
  the event descriptor, never a reopened path. Only a SHA-256 hit attributed
  to the selected list qualifies. The long-lived analysis worker has one
  rate limiter, separate from manual approvals: at most five attempts in
  any rolling 60 seconds. Reload does not reset it.
  **Any live allowlist entry prevents Syte from denying execution**, not
  just one matching this target. An unavailable allowlist does too.

### Deadline and audit

One analysis worker accepts one request without a backlog. The responder
allows other delivered requests immediately while the worker is busy.
Its budget starts at event read and includes suspend, guard checks,
hashing and audit. A cache hit does not renew it. On timeout the
responder allows execution and abandons the result,
not necessarily a blocked read. A stalled worker can leave subsequent
execs unchecked. The responder never waits for scanner or database I/O.
Only when no exec is held does the responder poll for up to 20 ms.
This idle wait is not a hold budget.
No kernel timeout bounds queueing or a stalled responder. On reload,
shutdown or responder failure, closing the permission group releases
any still-held exec. Closing the event file alone does not.

The store owner commits a private `pending` `block_exec` intent before
offering a single-use permit. Only one intent can be in flight. Allowlist
changes revoke unclaimed offers. After actor and file rechecks, the
responder checks the original descriptor, permit, deadline and stop state
before answering. Syte needs a permit to deny. Record `done` only for a
confirmed Syte denial and `failed` only for a confirmed non-denial. If the
kernel reply write has an indeterminate outcome, the intent must stay
`pending`. A missing outcome or failed finalization can prevent further
permits. Never infer success from intent or replay it.

`actions list` shows the redacted action with actor kind `rule`, no linked
alert and no recovery receipt. Only after a confirmed Syte denial does the
worker offer a separate best-effort IOC scan finding. This need not produce
a new alert. [Live scans](DETECTION.md#content-scanning-and-updates) do
not decide permission or guarantee follow-up after an allow.

## Outside the manual path

Automatic rule actions, cgroup freezing, host isolation and BPF LSM denial
are design work, not `respond` actions. Future automatic policy must retain
the mode, confidence, category, exemption, critical process, rate and audit
gates of ADR-0006. Future isolation must preserve
loopback, exemptions and operator access and expire safely. See
[remaining work](../status/REMAINING.md).
