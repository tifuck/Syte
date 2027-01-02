# crates/ctl

Local CLI for the Linux audit agent. `status`, `processes`,
`observations`, `network`, `rules list`, `config show`, `events tail`,
`actions list`, `allowlist list`, `incidents list` and `show`, and
`alerts list`, `show` and `tail` are read-only requests over a
[Unix socket](../../docs/architecture/OVERVIEW.md#local-ipc-ctl-to-agent).
The configured admin group has read access. `alerts ack`,
`allowlist add` and `remove`, `rules set` and `reset` and `mode` change
state and require root on the production agent; so does `scan`, which
reads files with the agent's privileges. `config check` reads a local
file without contacting the agent. `respond` requires local root even
for an audited preview. It is separate from rule evaluation.

This guide describes the **0.1.6 source** (pack v12). The `v0.1.5` tag
uses pack v10. For a signed install, check the installed `syte-ctl --help`
for exit codes and `syte-ctl rules list` for the running pack and rule modes.

**Read access is host-wide.** Event and alert evidence can include other
users' command lines, paths and network peers. Optional monitors can expose
DNS names in `observations` and `network`, matched answers in `network`,
and download or persistence paths in events and alerts. Treat output,
including JSON, as sensitive. Neither `mode off` nor the corresponding
tray indication stops collection.

## Usage

```text
syte-ctl [--socket <path>] status [--json]
syte-ctl [--socket <path>] processes [--json]
syte-ctl [--socket <path>] observations [--json]
syte-ctl [--socket <path>] network [--before <cursor>] [--limit <n>] [--json]
syte-ctl [--socket <path>] network [--before <cursor>] [--limit <n>] [--protocol <tcp|udp>] [--direction <inbound|outbound>] [--process <boot>/<pid>@<start_ns>]
syte-ctl [--socket <path>] rules list [--offset <n>] [--json]
syte-ctl [--socket <path>] config show [--json]
syte-ctl [--socket <path>] allowlist list [--before <id>] [--json]
syte-ctl [--socket <path>] actions list [--before <seq>] [--json]
syte-ctl [--socket <path>] respond <kill|kill-tree|suspend|suspend-tree|resume|quarantine|restore|block-ip|unblock> <alert-id> [--receipt <seq>] [--force] [--apply <agent-boot>/<preview-seq>] [--json]
syte-ctl [--socket <path>] events tail [--kind <kind>]... [--json] [--reconnect]
syte-ctl [--socket <path>] alerts list [--since <cursor>] [--limit <n>] [--unacked] [--json]
syte-ctl [--socket <path>] alerts show <boot id>/<event id> [--json]
syte-ctl [--socket <path>] alerts ack <boot id>/<event id> [--json]
syte-ctl [--socket <path>] alerts tail [--since <cursor>] [--json] [--reconnect]
syte-ctl [--socket <path>] incidents list [--since <cursor>] [--limit <n>] [--json]
syte-ctl [--socket <path>] incidents show <boot id>/<event id> [--json]
syte-ctl [--socket <path>] allowlist add --scope <scope> --value <value>... [--rule <id>] [--expires <when>] --reason <text> [--json]
syte-ctl [--socket <path>] allowlist remove <id> [--json]
syte-ctl [--socket <path>] rules set <rule id> [--mode <off|audit|protect>] [--severity <severity>] [--json]
syte-ctl [--socket <path>] rules reset <rule id> [--json]
syte-ctl [--socket <path>] mode <off|audit|protect> [--config <path>]
syte-ctl [--socket <path>] scan <path> [--json]
syte-ctl config check [--file <path>]
syte-ctl update check [--config <path>] [--json]
syte-ctl update status [--json]
syte-ctl update apply [--auto] [--config <path>] [--json]
syte-ctl --help | --version
```

`--socket` defaults to `/run/syte/ctl.sock`, the agent's default
(`SOCKET_PATH` of `syte-common`, which the agent's configuration
uses too).
`ctl` does not read `agent.toml` to discover the socket; give `--socket`
when the agent uses another path.

`config check` checks `agent.toml` (or `--file`) before a reload or a
start. It reads the file with the agent's own reader (`config_file` of
`crates/trusted-files`, which the agent uses too; `ctl` does not link
the agent), so the owner and mode checks, the parser and every message
are the agent's, and it works with the agent stopped. No child process:
std's process spawning would make the loader warn about glibc 2.39
symbols on every run on Ubuntu 22.04 and Rocky 9. Run it
as root: as an admin-group user it cannot read the `0600` file and says
so (exit 9). Without `--file` a missing default file means the defaults,
as at the agent's start; a running agent that read a file keeps its
configuration when the file is removed. It does not compare the file
with the running configuration (the journal lines of the reload do).

## Observed processes

`processes` prints the agent's last observed process tree. It
uses `processes.list` (read role), not a local process scan. Changes are
coalesced at one-second intervals. Missing events can leave stale records
or gaps: this is not proof of liveness. Check `status` for sensor and loss
counters. The command does not return arguments, environment or login data.

`processes --json` writes one document. Each row contains its own details:

```json
{
  "boot_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
  "seeding": false, "incomplete": false, "truncated": false,
  "processes": [{
    "key": {"pid": 42, "start_ns": "10000000"},
    "parent": {"pid": 1, "start_ns": "0"},
    "name": "worker", "exe": "/opt/example/worker", "uid": "1000",
    "tty": null, "has_tty": false, "observed_ns": "20000000"
  }]
}
```

- Match `key` and `parent` by both fields within `boot_id`, never by pid.
  `parent` is the bound live creator, or the live snapshot parent if no
  creator is known. Missing parents are roots. A parent can be outside the
  returned rows. Unknown details are `null`.
- `uid` is the effective uid. `observed_ns` is the image observation on
  the sensor clock (Linux BOOTTIME), the startup handoff upper bound for
  seeds, or first sighting without an image. Nanoseconds are decimal strings.
- `seeding` means startup collection is pending. `incomplete` flags an
  absent or incomplete startup walk, rejected tree seeds or tree pressure.
  `processes` is always an array, newest slots first, limited to 512;
  `truncated` means further rows were omitted.
- Name and tty are limited to 32 bytes each; exe to 192. These use common
  `Text`: a string, `{"str":"prefix","truncated":true}`, or for non-UTF-8
  `{"hex":"ff"}` with optional `"truncated":true`. Treat as untrusted text.

## Process observations

`observations` (request `observations`, read role like `processes`) prints
one sample of the agent's observed process list from its on-demand
sampler: state, CPU ticks, RSS, a service label, executable
metadata (file id, link text, size, mode, modification time) and the
TCP and UDP sockets each sampled process holds.
It also prints separate recent TCP and optional UDP activity. No arguments,
environment, executable contents or raw packets appear in the reply.

- The agent starts at most one sample per 5 s, shared by every client and
  only when asked; requests in between get the cached sample. A sample
  that is cancelled or misses its 2 s deadline is discarded: the cached
  one comes back with `stale: true` (also once it is older than 10 s).
  A stalled refresh can leave that older sample in use indefinitely.
  Check `age_ns`, `stale` and `incomplete` separately: even a fresh sample
  can have gaps, and its age does not date each network observation.
  Without a sample the agent answers `unavailable` (exit 1), not an
  empty sample. It samples only in the initial pid and time namespaces.
- `offered` keys out of `eligible` keys in the observed list (at most 512):
  one sample targets the whole list. A reply too long for one line sets
  `incomplete` and trims older network activity first. If processes still
  need cutting, it counts one `limited` gap; the next sample starts at
  the first process cut if the list has not changed. Match `key` and
  `owner` to `processes` by both fields within `boot_id`.
- Optional process fields: `session_leader` is the exact key of a kernel
  session leader in this sample, not a login. `net_namespace` identifies
  the holder’s network namespace (`device:inode`), not necessarily where
  a socket was created. The agent samples TCP/UDP tables across readable
  namespaces within shared limits. It cannot infer direction or activity.
  `executable.package` is a host dpkg path hint, not an integrity check.
  The host path must match the sampled device and inode without following
  links or crossing mounts.
  An omitted package does not establish that a file is unowned. With a
  package, `executable.package_checksum` is `true` if the sampled file
  matches the recorded checksum, `false` if it differs and omitted if
  unchecked or unknown. The incremental dpkg check covers files up to
  256 MiB, sharing 4 MiB and 50 ms per pass. No RPM comparison. Neither
  result establishes trust or raises an alert.
- A TCP holder can report `tcp_state` from the Linux table, for example
  `established`, `syn_sent` or `listen`. UDP never has this field. Unknown
  codes and older samples omit it, even for TCP listeners. Do not infer
  direction, bytes transferred or history from a holder. No holder is
  linked to `net.connect`, which records an attempt even if refused.
- `tcp_flows` and `udp_activity` are optional histories, newest first, up
  to 64 each. They can extend outside the sampled lifetimes and time window.
  Omission means not reported, not zero activity. Neither feeds rules or
  actions. Times are `CLOCK_BOOTTIME` nanoseconds as decimal strings.
  - TCP: original `process` key, `remote`, `started` and observed
    `established` and/or `closed` times. Only `SYN_SENT` to `CLOSE` sets
    `failed`. A missing establishment does not imply failure; a missing
    close does not mean still open. Optional `sent` and `received` are
    socket byte counters at close (decimal strings), not total wire traffic
    or proof that the connector transferred each byte.
  - UDP: `local`, `remote`, `outbound`, `at` and numeric payload length
    `bytes`. `query`, when present, is a lowercase outgoing UDP/53 question
    name without a trailing dot. This is a local observation, not a PID,
    delivery receipt or DNS answer. See [opt-ins](../agent/README.md#optional-monitors).
- `gaps` counts process and executable-metadata reads that did not count,
  `socket_gaps` descriptor and network table reads. Both count causes,
  not processes, and stay separate. A kernel thread has no executable
  (`null`, not a gap). `unmatched` counts socket holders in no TCP or
  UDP table (raw, packet and other unlisted sockets, or closed ones);
  unix and netlink sockets are local IPC and not counted: the kernel's
  protocol name (`system.sockprotoname`) says so. `incomplete` flags known
  gaps, fewer offered than eligible, a pending startup walk, an incomplete
  or cut process list, or a size cut to recent activity. Even `false` cannot
  rule out missed events or absent histories. A sample is not atomic or
  proof of inactivity.
- `observed_ns` is the sample start on BOOTTIME, as in `processes`;
  `age_ns` its age when answered. `u64` and `i64` values are decimal
  strings; `mode` (with the file type bits) and the counts are numbers.
  `path` is `Text` of at most 512 bytes, `service` at most 255. Paths,
  labels and addresses are untrusted and private.

```json
{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","observed_ns":"9000000000",
 "age_ns":"1200000000","stale":false,"incomplete":true,"eligible":2,"offered":2,
 "processes":[{"key":{"pid":42,"start_ns":"10000000"},"state":"S","cpu_ticks":"381",
   "session_leader":{"pid":42,"start_ns":"10000000"},"net_namespace":"4:1024",
   "rss_bytes":"4096000","service":"example.service","executable":{"id":"2049:1234",
   "path":"/opt/example/worker","size_bytes":"17","mode":33261,"mtime_secs":"1768000000",
   "package":"example-worker"}}],
 "sockets":[{"owner":{"pid":42,"start_ns":"10000000"},"inode":"41",
   "connection":{"protocol":"tcp","local":"192.0.2.1:8080"},"listening":true,"tcp_state":"listen"}],
 "gaps":{"missing":1,"denied":0,"failed":0,"malformed":0,"stale":0,"limited":0,
   "other_namespace":0,"unmatched":0},
 "socket_gaps":{"missing":0,"denied":0,"failed":0,"malformed":0,"stale":0,"limited":0,
   "other_namespace":0,"unmatched":3}}
```

The text form prints the counts, both gap groups in full, one line per
process and per socket, then `TCP flows` and `UDP packets`. A missing
TCP holder state prints as `tcp_state=unknown`;
`listening` can still be reported. `ctl` refuses cut lists, missing counts
and inconsistent holder states or recent activity (exit 5). A valid stale
or incomplete sample can still exit 0.

## Network evidence

`network` makes one read-only `network.list` request. For sampled socket
holders, TCP states and listeners, use `observations` separately. An older
agent's `unknown_request` exits 1; `ctl` never substitutes another view.
No command here enables collection. The network monitor, accounting,
detection, packet counters, per-image baselines, UDP and DNS are opt-ins.

```text
syte-ctl network --limit 12
syte-ctl network --protocol tcp --direction inbound
syte-ctl network --process 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/42@10000000
syte-ctl network --before 35 --json
```

- One [validated page](../common/README.md) per invocation, newest admissions
  first. `--limit` (1–64, default 64) bounds records only. For older records
  pass `next_before` unchanged to `--before` (exclusive). Never derive it
  from `seq`: `history_ms=0` means memory only; retained records can span
  runs and use a separate store cursor. Compare the page `boot_id` and
  `generation` before combining pages. Discard previous results on a change,
  pause, disable, access loss or `gaps.cursor_lost`; restart without a
  cursor. A lost cursor is a gap, not the end of history. The CLI keeps no
  cache or previous page. Repeated pages are not an atomic snapshot.
- `--json` prints the complete typed page on one line, not the IPC envelope.
  `u64` values are decimal strings. Times are `CLOCK_BOOTTIME` nanoseconds
  within a boot, except `wall` and context dates (Unix nanoseconds). Text
  shows UTC dates, linked durations and measured rates. The CLI rejects
  malformed, cut, out-of-scope or non-progressing pages before either form
  of output (exit 5). Exit 0 means a valid reply, **not** complete coverage.
  Check policy, pause, source states, reasons, last success ages and losses
  separately. A missing count is unknown, not zero.
- Text filters intersect **after** paging. Counts show visible / returned.
  `--process` matches the record actor, accounting caller or DNS requester
  by agent boot and full lifetime key, not PID alone. Compare both fields
  to `processes` within the same boot. `--direction` selects the TCP opener
  direction or UDP operation direction, not byte direction. Rows without
  a matching field are omitted. Protocol or direction filters omit DNS,
  which carries neither field. `--direction` also omits running totals:
  they have sent and received bytes but no connection or operation direction.
  Display filters cannot be used with `--json`.
- `records` show observed transitions, not current owners or liveness.
  A TCP attempt does not imply success, establishment is not accept, and
  missing outcomes stay unknown. A `udp_bind` is neither a listener nor
  inbound traffic. `peer=unknown` on a UDP send or receive means the
  peer is not available; its bytes count for the caller and socket, never a
  known peer. `peer_source` on a UDP peer is `message`, or the weaker
  `connected_socket` for the socket's destination: on a receive it does not
  establish the sender. `errno` is an observed Linux error number.
  A socket lifetime is opaque and scoped to the record boot and socket
  namespace inode. An originator is an earlier caller, not proof of who
  transferred bytes. An executable ID is a device and inode, not a path or
  verdict. A cgroup ID is not a container identity. `event` is a supplied
  event key, not an alert ID or authority to act.
- `traffic` and `dns` are **current-run windows independent of the cursor**.
  Do not sum pages. Record socket counters are cumulative; traffic buckets
  are deltas. The bars compare only measured syscall bytes shown for each
  caller, image and namespace; fractions count reporting buckets. Rates
  use the actual interval, grouped only for identical start and end times,
  rounded down to whole bytes/s (`<1` for a positive fraction). No socket
  counter is assigned to an application. Neither source gives wire totals.
- **Running totals** (`totals`) are a separate snapshot of measured bytes
  in the current accounting scope, independent of the record cursor and
  traffic window. They require `agent.network_accounting` and, for UDP,
  `agent.udp_monitor`. An absent list is unavailable, not zero. An empty list
  means no byte measurements reported yet. At most 64 groups cover the
  socket namespace (`netns`), protocol, source, caller and executable ID
  across peers. `since` starts the scope; `last` is the group's latest
  included observation, even in an unfinished second. `sent` and `received`
  (`up_bytes` and `down_bytes`) can be missing independently. `syscall`
  bytes without a verified caller and TCP `socket_counter` deltas stay
  **unassigned**, separate from each other and from callers. Never add
  sources, buckets or pages. Sampled syscall bytes are **lower bounds** on
  bytes accepted or copied by successful calls. `incomplete=true` flags
  possible earlier eviction, a saturated sum or a TCP close showing activity
  in a direction without a measured call. That gap affects participating
  groups, not necessarily any specific caller. Without a baseline (as on
  accept), socket activity alone can flag `gaps.traffic` but supplies no
  delta. One sequence byte can be FIN. Retransmissions, unread data and
  unobserved paths make the counts incomparable: a sampled direction can
  still miss calls. Check coverage and gaps even without that flag.
- **Host packets** (`packets`) is a separate, transient window with
  `agent.network_packets` and `agent.network_monitor`. UDP additionally
  requires `agent.udp_monitor`. Up to 64 groups count observed host copies
  by interface, unicast peer, packet direction, IP protocol and optional
  ICMP type/code. No payloads, ports, process attribution, wire totals or
  delivery inference. `--process` hides the groups. Never add across pages.
  The window expires at the earlier of 60 seconds from `since` and five
  seconds from `checked` (the last completed check, not a packet time).
  Check `partial` (`partial_topology` in text), `kernel_dropped`, `rejected`
  and `omitted`. An absent window is unavailable, not zero traffic.
- `activity` lists informational patterns of the audit detector, newest first
  and independent of the cursor: current run only, in memory up to 30
  minutes, at most 64 rows. These are never alerts, stored or a threat
  verdict. `first_peer` means the first outbound contact by this process and
  namespace in that memory, **not ever on this host**. `periodic` means
  similar intervals, as polling and keepalives also produce.
  `omitted_for_process` counts more entries of that process and kind; `>=`
  marks a minimum. The text says whether detection is off, the agent does
  not report activity, or nothing was seen. `--direction inbound` hides all
  rows, which are outbound.
- DNS endpoints follow the question even on a matched answer. Names,
  addresses, TTL and expiry are transient. A query does not prove a visit,
  a resolver does not identify its clients and encrypted DNS is not covered.
  Offline `context` is display only, by record peer address, with prefix,
  source, generation and dates. An ASN organization is not necessarily the
  service operator. Without approved local data context stays unknown. The
  CLI makes no lookups.

## Rules and running settings

`rules list` (`rules.list`, read role) prints one page of up to 64 rules
of the running generation in load order, with policy and effective
modes; `--offset` starts at an index and `next_offset` (`null` on the
last page) names the next one. Compare `boot_id` and `generation`
before joining pages: a reload can change the rules between them.
`config show` (`config.show`) prints public running settings only:
configured and effective mode, enforcement support, log level, queue and
buffer limits and capabilities; no paths, group names or secrets, and
not the file on disk. `--json` writes each typed response body.

For [experimental exec denial](../../docs/architecture/RESPONSE.md#experimental-pre-exec-denial)
read the separate `pre-exec` line in `status`. In `status --json`, the
`pipeline` counter `preexec.configured` is 1 when a list is selected,
even in `audit` or `off`. Only `preexec.armed` at 1 indicates a live
permission group at that instant. A complete snapshot without `preexec.*`
means no lab support, as in stock builds. Incomplete data is unknown.
Neither service health nor `config show` proves arming. After confirmed
disarm and a refused reload, a selected list stays configured but the
responder remains unarmed until a later successful reload. If disarm
failed, do not infer closure.

The other `preexec.` counters are totals: `seen`, `allowed`, `denied`,
`timed_out`, `saturated`, `missed`, `cached`, `protected`, `audit_failed`
and `errors`. These overlap: a saturated or timed-out request can also
count as allowed. A cached digest is not a denial. Arming checks the
original preload, cron and systemd watch gauges, not every monitored path
or subsequent loss. A kernel denial before event delivery appears in
neither `preexec.denied` nor `actions list`.

## Stored allowlist and action history

`allowlist list` and `actions list` each fetch one page. Start without
`--before`. Pass `next_before` unchanged to `--before` on the same command
for strictly older rows; stop at `null`. Order is descending by entry id or
by audit sequence, not by time. New writes do not shift later pages. Rows
can disappear between reads. A store failure is not an empty page.

`--json` writes one typed response body. Identifiers, cursors and wall
clock times (Unix nanoseconds) are decimal strings, except boot UUIDs.
`boot_id` names the serving agent; an alert can be from an earlier boot.

`allowlist list` shows up to 8 stored entries, not the engine's effective
set. Entries can be awaiting expiry removal or rejected by the engine.
`value`, `rule` and `reason` use `Text` as above; absent rule or expiry is
`null`. Read-only peers get the operator uid when stored, not the name,
and a redacted note. Full access includes the stored `User` and note.

```json
{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","next_before":null,
 "entries":[{"id":"7","scope":"path","value":"/opt/example/worker","rule":null,
             "expires":null,"added":"200","added_by":{"id":"0"},"reason":"[redacted]"}]}
```

`actions list` shows up to 32 records, including acknowledgements, reopens,
allowlist changes, `manual.*` requests (including previews) and lab
`block_exec` intents (`rule` actor, no alert link).
`actor` is a kind (`agent`, `operator`, `rule`), not
an identity. No notes, operator details, paths or raw targets. `alert` is
an event key (`boot_id`, `event_id`) or `null`; `allowlist` is the entry id
and scope or `null`. This history does not imply response is enabled.

```json
{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","next_before":null,
 "actions":[{"seq":"19","at":"200","action":"allowlist.add","actor":"operator",
             "outcome":"ok","dry_run":false,"alert":null,"allowlist":{"id":"7","scope":"path"}}]}
```

## Manual response

Stock builds include experimental `respond` for local root only. Rules never
invoke it. Even preview requires `SO_PEERPIDFD` (Linux 6.5+ or a working
backport) on x86_64 or aarch64. The CLI and agent must both be in the
initial PID and time namespaces. Admin-group read access is not enough.
See [live coverage](../../docs/status/README.md#experimental-manual-response).

A [portable upgrade](../../docs/architecture/UPDATES.md#transactional-upgrade) can make
`respond` unavailable, even for preview or recovery. Check the installation
and any unfinished backup before requesting a fresh preview. Do not reuse
an apply token.

Copy the complete `<boot-uuid>/<event-id>` from `alerts list` and inspect it with
`alerts show`. Do not supply a PID, path or address. A forward action
requires an unacknowledged behavior or malware alert from this agent boot,
originally raised less than five minutes ago, with high or critical severity
and evidence tied to a triggering event. A passive `scan` alert cannot
supply a target, even for quarantine. Reversible actions require medium
or high confidence; `kill` and `kill-tree` require high confidence. The
bundled behavior, hash and YARA detections do not reach high confidence.
Raising severity does not change that. See the
[eligibility and target limits](../../docs/architecture/RESPONSE.md).

Even for critical alerts, a possible exemption on one file or insufficient
evidence to rule one out can block preview and apply. The agent refuses
forward requests without a fully validated allowlist. Any live entry
blocks both forward tree actions.

1. **Preview.** Omit `--apply`. A successful preview is audited but takes
   no action. Review the summary. Only `simulated` gives a confirmation token.
   - Process actions require the subject's executable identity and a
     separate user session. The guard requires single-threaded, untraced
     tasks with `NoNewPrivs` and restricted credentials. A PID is not enough.
     A live `/proc/<pid>/exe` link ending in ` (deleted)` rules out process
     actions, including on an unchanged memfd or deleted executable from
     `LNX-C2-0003`.
     `kill` and `kill-tree` are irreversible. Check every member.
     The worker pins each reviewed task with a pidfd, but cannot distinguish
     every re-exec of the same inode with an identical image layout.
     `suspend-tree` and `resume` refuse more than one member.
   - Quarantine requires a single file record with path, device, inode and
     SHA-256. Both directions require a root:root regular file with one link,
     at most 64 MiB, active pre-existing fs-verity and an exact original
     path directly under `/tmp` or `/var/tmp`. Ordinary mutable files and
     older vault entries without that proof are unsupported.
     `--force` on both quarantine requests acknowledges possible package
     ownership only. It never overrides these checks.
   - `block-ip` needs one event with one outbound TCP attempt to a public
     address and a still-live subject. An attempt does not prove success.
     Sequences, socket samples and flow histories do not qualify. The
     single-event `LNX-C2-0001` needs an IP list; the pack supplies none.
     The worker requires trusted iproute2 `ip` JSON and `nft`. A block drops
     only `ct state new` traffic for the address on input, output and
     forward, including container transit. It does not drop related,
     established, invalid or untracked traffic. The timeout is ten minutes;
     Syte does not repair a ruleset flush.
2. **Confirm separately.** For a forward apply the running agent must
   already have `response.mode = "protect"` configured. The default is
   `audit`; changing mode never confirms a request. Preview again after reload.
   Repeat the same arguments with `--apply <agent-boot>/<preview-seq>`
   as printed. The single-use token expires after 60 seconds, including
   system suspend. It binds the action, arguments, configuration, forward
   alert revision and target.
   With `--json` read the one result body's `boot_id` and `seq` for a
   simulated preview, **not** the nested alert ID. Keep the result private:
   the summary can contain a path, process keys or an IP address.
3. **Recover separately.** Keep the original alert ID and the forward
   **apply** sequence, not the preview sequence. Only `resume` (after
   `suspend` or `suspend-tree`), `restore` (after `quarantine`) and
   `unblock` (before block expiry) take and require `--receipt <seq>`.
   A mode change does not disable recovery. Review the new preview and
   confirm with its own token; the recorded target must still match.
   A restore can schedule a best-effort [rescan](#scan) even if the final
   audit reply is lost. The scanner must be idle and skips files over
   **32 MiB**, below the vault limit. Scheduling returns no verdict;
   check the file independently.

For example, if suspension was recorded as `done` at sequence `42`, the
recovery review and confirmation are distinct requests:

```text
syte-ctl respond resume <original-alert-id> --receipt 42
syte-ctl respond resume <original-alert-id> --receipt 42 --apply <agent-boot>/<resume-preview-seq>
```

**Never retry automatically.** If the reply is missing, late or unclear,
check `actions list` and verify actual state. `pending` means intent only,
not proof of an effect. While the running agent cannot finalize a manual
audit record, it blocks all new `respond --apply` requests, including
recovery, even if a preview succeeds. It retries only the audit update,
never the action.

Only `done` authorizes review for `resume`, never `pending`, even if the
task is stopped. Pending quarantine or block records need independent
vault or live nft proof. A `failed` block can qualify only
for an indeterminate nft transaction with the matching live tag. Other
failures may leave partial effects but do not authorize recovery. A pending
recovery reserves the receipt; success retires it. Stop and investigate if
the state or receipt is uncertain.

## Inspect alerts

For an already running guest agent, set `sock` to its `control.socket_path`.
The [disposable VM run](../../tests/integration/README.md#live-alertsh)
uses root for ctl and a private socket. It performs these checks itself;
do not connect extra clients during that run.

```sh
syte-ctl --socket "${sock:?guest socket path}" status
syte-ctl --socket "$sock" alerts list
syte-ctl --socket "$sock" alerts list --json
```

Check [sensor, rule, store and loss counters](../agent/README.md#check-audit-coverage).
Storage is best effort: a match can be suppressed, merged, dropped before
writing or lost to a store error. `alerts.raised` is not `alerts.stored`;
compare write refusals and failures too. An empty list is not proof of
inactivity.

Set `id` to an **alert** id (`<boot id>/<event id>` from the first column),
not the cited exec id. Set `cursor` to the last processed JSON alert's
`body.cursor` from the same store. It marks a change position, not an id.
Run each tail separately; interrupt with Ctrl-C.

```sh
syte-ctl --socket "$sock" alerts show "${id:?alert id}"
syte-ctl --socket "$sock" alerts tail --since "${cursor:?change cursor}" --reconnect
syte-ctl --socket "$sock" events tail --json --reconnect
```

`show` includes the lineage and cited evidence. For `LNX-C2-0002`, `LNX-C2-0003` and
`LNX-PERSIST-0005`, compare the cited exec and follow-up event using the
process key, not just the PID. The key links observations to a lifetime,
not a known file writer. The events show neither TCP success nor job or
unit enablement. Alert replay gives the latest retained state per changed
alert, then live changes. The agent can prune acknowledged records, not
open ones, even under size pressure. New writes can fail instead. A valid
cursor cannot prove every finding reached storage. Omit `--since` to
start live. The event tap has no replay: after a restart, reconnect
reports a gap with both agent boot ids and an unknown count on stderr.

For `network:` alerts, inspect the operation, connection and match fields
of the first match. `net.endpoint` can group by local service instead of
peer; use the recorded remote endpoint when available. `net.resolver`
identifies a DNS resolver, not a listed site. `net.list` identifies a
matched indicator source at lookup time, not its current validity.
`net.support` gives the evidence behind a correlated pattern. Earlier
cited events provide context, not proof of cause. The stored alert can
outlast both its citations and the separate `network` windows.

`agent.network_baselines` requires detection and nonzero
`store.network_history_ms`. A profile comparison describes prior measured
activity for an image, not all host activity. A new peer or service is new
to that profile. A peak comparison uses observed bytes per minute, not
wire throughput. Neither a missing profile nor a familiar peer clears an
independent finding.

## Change local policy

All of these need root (the agent's change role; the admin group gets
`permission_denied`, exit 1). The agent takes the operator from the
connection's peer credentials and the time from its own clock.

`allowlist add` stores one exemption
([ALLOWLISTS.md](../../docs/architecture/ALLOWLISTS.md)): `--scope` is
`path`, `hash`, `lineage` (give `--value` 2 to 4 times, oldest
executable first), `user` (never uid 0) or `rule`; `--rule` narrows it to
one rule; `--expires` takes a duration (`90s`, `30m`, `12h`, `7d`) or a
UTC time (`2027-01-31T00:00:00Z`); `--reason` is required. The agent
checks the entry with the engine before writing it. Success confirms the
store change, not that the consumer has adopted the refreshed set. Check
`alerts.allowlist_invalid`, `alerts.allowlist_load_failed` and
`alerts.allowlist_expire_failed`. A matching entry never suppresses a
critical or agent health alert. [Manual checks](#manual-response) differ.
An invalid entry exits 1 with `invalid_request` and the reason (never the
value).
`allowlist remove <id>` removes one entry (`not_found` for an unknown
id). Both are in `actions list`.

`rules set <id> --mode <m> --severity <s>` writes the override file the
agent manages for that rule, `rules.d/ctl-<id>.rules.yaml` (RULES.md
9.5), and `rules reset <id>` removes it (nothing to remove is not an
error). The agent refuses, writing nothing: an unknown or deprecated
rule, a rule a hand-written file already overrides (named), a symbolic
link, a file without the managed header at that name, an unsafe
directory, and a change the rule loader would not load. Then it writes
through a temporary file and a rename and reloads. `ctl` prints the file
and whether the reload put it in force; a refused reload exits 12: the
file stays and applies at the next reload or start that accepts it.

`mode <off|audit|protect>` sets `response.mode` in `agent.toml` (or
`--config`), keeping comments and every other line: the file is checked
as `config check` does before and after the edit, written to a temporary
file with the old owner and mode and renamed into place. Then `ctl` asks
the agent to reload and prints the configured and effective mode.

`off` disables behavior rules that inherit the global mode. Explicit rule
mode overrides can stay active; check `rules list`. Sensors, event streams,
process observations, first-seen learning, content checks, health reports
and alert storage can continue. `off` prevents forward apply, not preview
or receipt-based recovery.

`protect` permits a separately confirmed [manual response](#manual-response).
Rules still only detect: effective mode and enforcement support describe
rule automation, not permission to use `respond`. In a `preexec-lab` build,
a successful reload into `protect` can arm a previously selected list.
With the agent stopped the file is saved and `ctl` exits 12 (in force
at the next start). A key set in a form `ctl` does not edit (an inline
table, twice) is refused: edit it by hand.

## Scan

`scan <path>` (request `scan`, root only, P3.3.8) asks the agent to scan
a file or directory with one snapshot of its loaded SHA-256 indicators
and YARA rules. The scanner runs on a thread in the privileged agent, not
in a sandbox. A relative path is made absolute first. The agent follows
symlinks when opening the requested path's parent, not when walking its
entries. Only one scan runs at a time; a running scan or an outstanding answer
can return `busy` (exit 10). `ctl` checks the reply before printing entries
in walk order (names sorted per directory), then a summary. For example:

```text
matched    /srv/drop/bad.bin  ioc:local-feed
  digest=read ioc=checked yara=unavailable
clean      /srv/drop/clean.txt
  digest=read ioc=checked yara=unavailable
skipped    /srv/drop/link  (symlink)
  digest=unknown ioc=skipped yara=skipped
3 entries: 1 matched, 1 no match reported, 1 skipped, 0 timed out; 4096 bytes read in 0.1 s
content: 1 IOC hashes, 0 YARA rules (generation 0)
scan complete=false  findings: queued=1 dropped=0 (queued does not mean committed)
Overall scan incomplete. Per-file verdicts apply only to completed checks.
```

- Outcomes: `matched` with the rule ids (`ioc:<list id>`,
  `yara:<namespace>:<rule>`), `clean`, `skipped` with a reason, and
  `timed_out`. **`clean` means no match from the checks applied, not safe.**
  Check `ioc_check` and `yara_check` per file: `checked`, `unavailable`,
  `not_target`, `timed_out`, `skipped` or `failed`. A digest is not a
  verdict. YARA targets ELF and scripts; other files need a SHA-256
  lookup for `clean`. No applicable detector gives `skipped` with reason
  `no_detector`. A private-only YARA set cannot clear a file. A verified
  digest can still match an IOC after a timeout.
- Skip reasons: `too_large` (over 32 MiB, not read), `symlink`,
  `special` (FIFO, socket or device, never opened), `not_regular`,
  `other_filesystem` (never entered), `excluded` (the path is on a
  virtual file system such as `/proc` or `/sys`), `unreadable`,
  `changed` (while read), `too_deep` and `error`.
- Budgets: 5 s per file and 120 s per scan. A blocked read can outlast
  these. Limits: 100 000 directory entries read, 10 000 entries reported,
  64 levels and 2 GiB of file sizes. Depth skips the subtree; a total
  limit or shutdown can produce `stopped early (<reason>)`.
- `ioc_hashes` and `yara_rules` count loaded content, including private
  YARA helpers. `findings_queued` counts findings accepted into the alert
  inbox, not committed alerts. Suppression, deduplication or storage failure
  can leave no new alert. `findings_dropped` includes inbox refusals and
  hits beyond the 16 public YARA hits retained per file.
- **Exit 13 takes precedence** once a match is reported, even with gaps or
  a later interruption. **Exit 0** requires a verified, nonempty, complete
  scan with no match. **Exit 16** means incomplete or unverified without
  a match, including skips, timeouts, an early stop or missing detector
  evidence. A valid per-file `clean` can coexist with `complete=false`.
  A dropped finding also makes the scan incomplete. A missing path still
  gives `not_found` (exit 1); connection and protocol errors have their own
  codes. The 150 s deadline covers the entire exchange, not each line.
- `--json` prints valid `scan_file` and `scan` lines as received. Check the
  exit code too. For inconsistent or interrupted replies `ctl` withholds
  unverified `clean` and `complete=true` claims. It preserves match IDs
  even if a row wrongly says `clean`. Missing fields on older replies are
  unknown, not zero. `status` shows the last manual summary, not file rows.

## Incidents

An incident groups the alerts of one process tree or login session
([INCIDENTS.md](../../docs/architecture/INCIDENTS.md)). Its id is the key
of the alert that opened it, so it looks like an alert id.

`incidents list` fetches one page of at most `--limit` incidents (1 to
100, the default), oldest change first: an incident moves to a later
position whenever an alert joins it, its severity rises or it closes. Start
without `--since`; when the page is full, `ctl` names the `--since` to
continue from on stderr. Cursors come from the same counter as
`alerts list`, so one cursor serves both lists. Each line shows the id,
severity, `open` or `closed:<reason>` (`idle`, `span`, `full`,
`overflow`, `restart`, `recovered`), the alert count, first and last seen and the
root process's pid.

`incidents show <id>` prints the incident with its root process and
session leader keys and the ids of its alerts (at most 64) in store
order; pass each to `alerts show`. An unknown id exits 1 with
`not_found`.

`--json` prints the typed body: `incidents` (`boot_id`, `cursor`,
`more`, `incidents`) or `incident` (`boot_id`, `incident`,
`alerts`). Event ids, times, `start_ns` and `alert_count` are decimal
strings.

```json
{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","cursor":"c9","more":false,
 "incidents":[{"id":{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"7"},
   "cursor":"c9","severity":"high","first_seen":"100","last_seen":"200",
   "root":{"pid":42,"start_ns":"9000"},"session":null,
   "closed":{"at":"300","reason":"idle"},"alert_count":"2"}]}
```

## Output

- `status`: aligned `name  value` lines (identity, uptime, health,
  sensors, counters, capabilities). `health` is `degraded` unless the
  required coverage checks are live and supported by the evidence. These
  include probes, process and TCP hooks, system watches, loss and queue
  counters, process tree, workers, configuration, pack, detectors, store
  and alert delivery. Missing coverage, truncated evidence, a refused
  reload or no effective detector cannot give `ok`. An active behavior
  rule, a SHA-256 indicator or a public YARA rule can supply detection;
  IP lists or private helpers alone cannot.
  In `status --json`, compare `coverage.requested` (last accepted settings)
  with `coverage.running` (startup settings) and `coverage.checks` (observed
  state, reason and whether required). Text `status` labels each reported
  `last_success_age_s` with the [operation](../../docs/architecture/OVERVIEW.md#last-successful-checks)
  it dates. Ages describe the snapshot, not event times or recovery.
  The tray reports health, not ages. Optional monitors can be
  off, paused or awaiting restart without degrading core health. Check
  `rules.active`, `rules.overrides` and `yara.public_rules` in `pipeline`
  when reported. Text output infers `active=0` from an omitted
  `rules.active` only for a known empty set (`rules.loaded` 0). It shows
  `active=unknown` for other missing or duplicate loaded or active counts,
  a truncated `pipeline` or an active count above the loaded count.
  `coverage.delivery` distinguishes an open store from a verified write.
  Check `degraded`, `over_budget`, `episodes`, `retries`, `losses` and
  `last_write_age_s`. Recovery does not erase losses. Gaps before this
  agent boot are unknown. Compare `coverage.last_scan` with the serving
  `boot_id` and `coverage.generation`; a previous generation is stale.
  The age of the last complete scan can predate a later partial result.
  Check `outbound TCP` for hook attachment, `IP indicators` for loaded
  entries and `local IP dates` for date concerns, not rule status.
  `TCP flows`, `UDP packets` and `DNS questions` report separate observation
  coverage. `system watches`, `home watches` and scan counters distinguish
  watched directories from digests read, not detector verdicts.
  When [UDP diagnostics](../../docs/architecture/LINUX-SENSORS.md#udp-gaps)
  are reported, `UDP drops` breaks down `dropped` only if the three
  counts agree with the total. `UDP stats` counts failed reads separately.
  Missing or inconsistent source counts mean unknown, not zero.
  `session losses` reports TCP attempt gaps and shared queue drops since
  agent startup. Compare reads in one run. `?` means unknown; zero
  does not rule out loss. Even with `ok`, check the
  [hook and file watch counters](../agent/README.md#check-audit-coverage).
  Each capability shows `available` or `unavailable` (also when not
  determined), `required` when a built-in sensor needs it, and the agent's
  reason. The exit code does not depend on health. `--json` prints the response body as one JSON
  document: the protocol's `Status` form, stable for scripts. If the agent
  supplies `rule_health`, `status` shows a separate `rule health` section.
  The four cumulative counts are decimal strings. `rule_health.content`
  adds active `ioc.lists`, `ioc.sha256`, `ioc.ip`, `ioc.local_skipped`
  and `yara.rules` counts when content is loaded or skipped, without
  taking any `pipeline` slots. Loaded rules are not a count of detections.
  `rule_health.ip_quality` counts loaded local IP lists, not addresses:
  `ioc.ip.local.lists` is the total, `.stale` means generated over 30 UTC
  days ago, `.future` after today and `.undated` no usable date comparison.
  Zero is reported explicitly; absence means unreported. Dates neither
  verify a source nor expire a list.
- `events tail`: one line per event: wall time (UTC, milliseconds), kind,
  pid, process name and the main payload fields. For people; it may
  change. `--json` prints each event line exactly as the agent sent it,
  which is the stable form: event lines only, one per line, nothing else
  on stdout. In `process.exec`, `requested_path` is an unverified filename
  hint when the resolved path is absent, never the executable identity.
  A `lost` line from the agent prints a notice on stderr with the count;
  the stream goes on.
- `alerts list`: one page of current alert states in increasing order
  of latest change (store, repeat or acknowledgement, not event time).
  `--since` selects changes strictly after the cursor. Each line gives
  the id (`<boot id>/<event id>`,
  what `alerts show` takes), severity, state (`open`, `acknowledged`, `reopened`, or `unknown`
  when the agent reports no state: never shown as open), count, first
  and last seen, rule id, title. `--limit` is 1 to 1000 (the agent's
  page of 1000 without it); `--unacked` asks the agent for
  unacknowledged alerts only (reopened ones included) and refuses an
  acknowledged one in the answer (exit 5). An empty page prints `no
  alerts`. A full page prints on stderr the command for the next page,
  with the cursor quoted for a shell. `--json` prints each `alert` line
  exactly as received (continue with the last line's `body.cursor` as
  `--since`); nothing else on stdout. An alert updated during paging
  can appear again at a later position. Keep the latest line per id.
  `ctl` checks opaque cursors for duplicates on this page only. No row
  may reuse `--since` or a previous row's cursor. The `end` cursor can
  be new or match the last row (`--since` on an empty page). If the
  agent omits it, the next-page hint uses the last row's cursor.
  An invalid repeat in a row or in an `end` with `reason=complete`
  exits 5 without a hint, even on a short page. For other end reasons,
  `ctl` exits 7 before checking the end cursor. Earlier rows remain
  on stdout.
- `alerts show`: `name  value` lines (rule, title, severity,
  confidence, category, ATT&CK ids, count, first and last seen, state
  with who acknowledged and when, process, user, login address), then
  the process chain, target, files, connections, the dedupe key, the
  audit history (the latest records in the order the store wrote them,
  never sorted by time, after `(earlier records left out)` when the
  agent left some out) and the cited events (one `events tail` line each; a
  cited event the store did not keep is named as such). The answer is
  read whole before anything is printed. `--json` prints the `alert`
  line and the `event` lines exactly as received. Only `alerts show --json`
  exits 17 on a request-scoped `not_found` before any alert, with empty
  stdout. Text mode keeps exit 1. A failed lookup does not prove absence.
- `alerts tail` (read role, as `alerts list`): every alert change
  (stored, repeated, acknowledged, reopened) as it happens, one line
  each in the `alerts list` form, until the agent ends the stream or
  `ctl` is interrupted. `--since` first sends what `alerts list --since`
  would list: the latest state of each alert changed after that cursor,
  not each change in between; then the live changes. As with `alerts
  list`, the same id comes again at each later change; the last line of
  an id is its current state. `--json` prints each `alert` and `lost`
  line exactly as received, so stdout mixes two record types: scripts
  tell them apart by `type`, and a `lost` record means changes were
  dropped between the lines around it. Notices stay on stderr. The
  agent's first line, `subscribed`, must come within 10 s and carry the
  stream's cursor (else exit 6 or 5); it is not printed.
- `alerts tail --since` with a cursor past the agent's last change (from
  another store, or one reset since) gets `invalid_request` before
  `subscribed`: exit 1 with the agent's message and no resume advice.
  Retrying that cursor cannot help: list from the start with `alerts
  list` and tail from a cursor it prints. Cursors are numeric change
  positions, so a cursor from a replaced store that is not past the new
  store's last change is accepted as a position of the new store; not
  every store replacement is detected.
- The resume checkpoint of `alerts tail`: the cursor of the last alert
  line printed, else `--since`, else the cursor of `subscribed` (the
  live boundary: without `--since` the stream starts there). The first
  `lost` freezes it: lines after a loss are past the gap, so `ctl` never
  moves the checkpoint past the first loss, also after more losses.
  `alerts tail` keeps opaque cursors without comparing them. A `lost` line
  (changes the agent dropped because `ctl` read too slowly) prints on
  stderr the count and `alerts list --since <checkpoint>`; the stream
  goes on. An `end` with `shutdown` exits 0, `too_slow` exits 7; both,
  and every failure after `subscribed` (connection closed, a line `ctl`
  cannot read, an unexpected line, an error), print on stderr `to
  resume: alerts tail --since <checkpoint>`. Resuming sends the latest
  state of each alert changed since: a change superseded by a later one
  of the same alert is not sent again. Without `--reconnect` `ctl`
  never reconnects on its own.
- `--reconnect` (`events tail`, `alerts tail`; P1.4.7, ADR-0016): an
  explicit mode, so the exits above stay as they are without it. Only
  these read-only streams reconnect; no request that changes something
  is ever sent again. The first connection behaves as without it: a
  stopped agent exits 3, a denied socket 4, `busy` 10, a timeout 6.
  Once a stream started, a shutdown `end`, a closed or reset
  connection, no socket or nothing listening, no acknowledgement in
  time and `busy` make `ctl` connect and subscribe again, waiting
  0.1 s, then twice as long each time up to 5 s (back to 0.1 s once a
  stream is live), with no limit on attempts; stderr says why, once per
  reason (`...; reconnecting (--reconnect)`). A denied socket, a
  version or protocol error, any other `error` line and an `end` with
  `too_slow` still exit with their codes (a client too slow once would
  be too slow again). Only that explicit `end` stops reconnecting: a
  connection that closes before an `end` (also a frozen client whose
  `too_slow` line the agent could not write before its write deadline)
  cannot be told from an agent that went away and is retried with the
  same backoff. SIGINT ends the wait at once; a reader of stdout that goes
  away ends it quietly with 0 (`ctl events tail --reconnect | head`
  with the agent stopped never waits forever).
- `events tail --reconnect` says on stderr what each new subscription
  may have missed, from the last event printed (or the previous
  acknowledgement) to the new acknowledgement's `next_event_id`: in the
  same agent run (same boot id) the exact id range; without `--kind`
  and without a `lost` after the last event also "at most" that many
  events, never an exact count (the agent's health alerts take ids from
  the same counter and never reach `events.tail`); with `--kind` or
  after a `lost`, the ids only; after a restart (a new
  boot id) both boot ids and the id ranges, never a number (event ids
  count per run). The tap cannot replay events. Cited events stored with
  an alert remain available through `alerts show`.
- `alerts tail --reconnect` subscribes again with the checkpoint as
  `--since`, so the agent replays the latest state of each alert
  changed after it, the changes stored while no client was connected
  included, then streams live ones. The checkpoint never passes a loss
  or a replay not yet received. After a `lost` the
  replay repeats the alerts printed past the loss in their latest
  state. stderr names the boot id and the cursor resumed from. A
  checkpoint the agent refuses (`invalid_request`: its store was
  replaced or reset) exits 1 with that said and no resume advice.
- A quiet stream checks every second that the reader of stdout is
  still there, so `ctl ... tail | head` ends once `head` exits, also
  when nothing more arrives.
- `alerts ack` (root only: the request needs the change role; the
  admin group gets `permission_denied`, exit 1) acknowledges one alert
  as the connection's user, whom the agent takes from the peer
  credentials; the request carries only the alert id (the key-only
  form, never the desktop's conditional one). It prints
  `<id> acknowledged by <user> at <time>`; acknowledging again succeeds
  and shows the first acknowledgement. The answer must be that alert,
  acknowledged, and nothing else (no cited events), else exit 5.
  `--json` prints the `alert` line as received.
- Alert answers wait 10 s per line, as `status`. An `end` other than
  `complete` (the agent shutting down) means the answer is incomplete:
  exit 7. Lines that do not belong to the answer (a second alert, an
  event before the alert, more alerts than `--limit`, an alert line
  without an `alert.raise` event, another alert than asked for) are
  protocol errors (exit 5), as is a line the decoder had to skip (an
  `alert` or `event` line that does not decode, an alert of another
  kind), so a corrupt answer never looks complete. Line types newer
  than `ctl` are skipped and fields newer than `ctl` are ignored (with
  `--json` they are printed as received); a cited event of a kind newer
  than `ctl` is named in the text form of `alerts show` and printed
  with `--json`.
- `events tail`: the subscription's acknowledgement (`subscribed`, the agent's first
  line since P1.2.6) is read and not printed, also with `--json`, so the
  first line a script reads is still the first event. `ctl` waits for it
  as long as for a `status` answer (10 s). An agent older than this `ctl`
  sends none: when the first line is an event, `lost` or `end`, `ctl`
  takes it as the start of the stream; when nothing arrives in time it
  says so on stderr and goes on waiting for events. A `subscribed` line
  after the first line, or a known line that does not belong to a stream
  (such as `status`) first, is a protocol error (exit 5); line types
  `ctl` does not know are skipped.
- `error` lines: `unavailable` (this agent cannot serve the request,
  for example a feature not wired in yet, or no alert store) exits 1
  with "this agent cannot serve the request"; `busy` (a transient limit
  such as too many clients, also sent without an id at connect time, or
  an alert store that did not answer in time) exits 10. See the
  [exit codes](#exit-codes) for command-specific exceptions.
- Every string from the agent (and through it from the monitored system)
  is escaped before printing: control characters and ESC as `\xNN`, C1,
  line-separator and bidi controls as `\u{NNNN}`, bytes that are not
  UTF-8 as `\xNN`. `--json` output follows the command's format above.
- No colours, no pager. Closing stdout on a tail (`ctl events tail | head`)
  ends `ctl` quietly with 0; SIGINT ends it silently. A broken pipe is
  not success for `scan` or a receipt for `respond`.

## Updates

`update check` verifies a signed release, `update apply` can install it,
and `update status` reads local records only. The flow, threat model and
key rotation are in
[docs/architecture/UPDATES.md](../../docs/architecture/UPDATES.md). The
agent never connects out; `ctl` runs `/usr/bin/curl` (posix_spawn, no
HTTP or TLS code linked, HTTPS only, or `file://` for a configured local
mirror) and `/usr/bin/tar`, then the bundle's own `install.sh`.

- `check` reads `[updates]` from `agent.toml` (root-only: run as root, or
  `--config` with an own file), verifies the manifest's signature before
  reading it, compares versions and tries to save the result in
  `/var/lib/syte-update/status.json` (`0644`). A refused release or failed
  fetch exits 1. Early errors or a failed save can leave stale status.
- `status` reads local records without privilege. A missing status record
  gives `checked_at: null` (text: “never”); an older one may be unreadable.
  A missing receipt normally gives the CLI version. Only a recorded
  installation failure **without** a complete receipt header changes the
  text label from `current version` to `last observed`. In that case the CLI
  keeps the saved `current_version` rather than substituting its own version.
- `apply` (root) requires a valid `/usr/lib/syte/portable.sha256` header
  before checking, including on retries and install-enabled timer runs.
  A missing or invalid initial receipt header causes exit 1 without replacing
  the saved result. For an eligible release, `apply` rechecks the receipt
  version, selects the bundle, verifies size and SHA-256 before unpacking,
  then checks `release.manifest` against the signed manifest. It reads desktop
  enrollment only then, before running `install.sh`. The new check may already
  have replaced the saved result.
  For an installation to succeed the installer must
  exit successfully and the portable receipt must match the target version
  and mode. The CLI's own version cannot replace that receipt. Rollback is
  best effort. On failure check the installed version and service separately.
  `--auto` (the daily timer) does nothing unless `updates.enabled`, only
  checks unless also `updates.auto_apply`, and prints nothing when up to date.
- `--root <dir>` and `--status-file <path>` exist for staged tests
  (`install.sh --stage`).

Output (`--json`): `current_version`, `latest_version` (verified only),
`update_available`, `verified`, `channel`, `checked_at` (RFC 3339 UTC,
seconds), `error` (null or a [fixed reason](../../docs/architecture/UPDATES.md#public-update-status)).
`verified` refers to the recorded manifest, even if installation failed.
A successful status read does not confirm service health or rewrite a
legacy record.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success; `scan` verified complete with no match; a stream ended by the agent's shutdown (notice on stderr) or as complete |
| 1 | the agent answered with an error (code and message printed), or output failed |
| 2 | usage error |
| 3 | the agent is not running: no socket, or nothing listens on it |
| 4 | permission denied on the socket (root or the agent's admin group) |
| 5 | protocol error: version mismatch (both versions printed), malformed or unexpected line, connection closed early |
| 6 | no answer in time (`status`: 10 s) |
| 7 | the agent ended a stream (`events tail`, `alerts tail`) because `ctl` read too slowly, or ended an alert answer early (shutdown) |
| 8 | `config check`: the agent would refuse the file (invalid or unsafe); the agent's message names file, line and key |
| 9 | `config check`: the file could not be read (missing, permission denied), so it was not checked |
| 10 | the agent is busy (`busy`); for `respond`, check history before any further action |
| 11 | `alerts ack` only: the request may have reached the agent and its outcome is unknown |
| 12 | a change was saved but is not in force; check the agent and reload result |
| 13 | `scan`: at least one match, even with gaps |
| 14 | `respond`: a guard refused the request |
| 15 | `respond`: failed; check for partial effects after apply |
| 16 | `scan`: incomplete or unverified, no reported match |
| 17 | `alerts show --json` only: the agent reported no stored alert with this ID |

`alerts ack` and exit 11: once the request may have reached the agent,
any failure but a definite refusal exits 11, whatever the reason (`busy`
with the request's id, which the agent also sends when its store did
not answer in time; `unavailable`; a timeout; a closed connection; an
unexpected, malformed or incomplete answer). The alert may be
acknowledged, and a repeat may have reopened it since. Do not
acknowledge again automatically: run `alerts show <id>` and review its
state and history first. stdout is empty, also with `--json`; stderr
has the reason and that advice. Definite refusals keep their codes: an
unknown alert, a denied or invalid request exit 1, a connection error
without an id (`busy` when the agent is at its client limit) exits 10;
the agent served no request then. `stale` (only a conditional
acknowledgement, which `ctl` does not send) is a definite refusal too:
exit 1. Read commands keep 1 for
`unavailable` and 10 for `busy`.

## Desktop notifications

`src/bin/syte-session.rs` builds a separate, unprivileged client.
`cargo run -p syte-ctl` still selects the CLI. The session binary
uses the default socket directly, not a CLI subprocess or journald. See
[desktop packaging](../../packaging/session/README.md) for launchers and
prerequisites. Closing the app does not stop the helper.

On login it lists the first 32 unacknowledged alerts and subscribes from
that page's end cursor, even on an empty page. Replay covers later changes.
Only known-open **high** and **critical** alerts qualify. After subscription,
the first qualifying alert starts a one-second window. Later changes do not
postpone delivery. At most once every ten seconds, `notify-send` gets fixed
text and the installed `syte` icon, the number of distinct pending alerts
and their highest severity. For a behavior alert with the exact, complete
ID `LNX-C2-0002`, `LNX-C2-0003` or `LNX-PERSIST-0005`, the batch can include
one fixed reason and the numeric PID when available. For `LNX-C2-0003`
the reason describes a memory-backed or deleted program launch and TCP
attempt, explicitly leaving success unknown.

Within `network:`, only corroborated anomalies with at least medium
confidence and the same high or critical severity threshold qualify:
`network:beacon`, `network:fan-out`, `network:unexpected-service`,
`network:exfiltration`, `network:download-surge`, `network:dns-tunnel`
and `network:generated-domains`. The helper matches complete IDs, not
words in a title or a score. A first peer, periodic Activity or a list
match alone does not interrupt. This does not change notifications for
`LNX-C2-0001`. A batch can show one fixed reason and
review suggestion, never a peer, DNS name or file path. Review the
stored evidence in Alerts, not a PID alone. A DNS question does not
establish a visit; measured bytes do not identify what was transferred.

Each batch includes `syte-ctl alerts show <boot-uuid>/<event-id>` for
the alert behind the reason, otherwise one at the highest severity.
Use the ID in the desktop's Ctrl+K search too. No rule title, path,
observed command line, address or other free-form agent text goes to
`notify-send`. Critical batches request
critical urgency. Before dispatch the helper processes complete lines
already buffered by the last 8 KiB read without waiting for more. An
acknowledgement removes that pending alert. It cannot
recall an already dispatched notification. The helper stops a child still
running after three seconds. A successful exit means submission, not proof
that the desktop displayed it.

A failed submission keeps its keys for retry. No resume checkpoint passes
pending alerts until submission succeeds or they are no longer eligible.
An unknown state holds the checkpoint without cancelling a pending notice.
Pending keys and active retries share 256 slots. The helper drains a full
batch or resumes before the extra row. It reconnects on loss, shutdown
(including during login), disconnect (including a partial last
line) or `busy` (1 s doubling to 30 s). It lists again without a checkpoint,
when the agent refuses one or when the serving boot changes, even if the
new agent accepts the cursor. The subscription boundary is not proof of
replay. Denial, `unavailable` or invalid replies, including repeated
cursors within the checked window, stop delivery. The indicator continues;
the helper reports the problem and tries a fresh list after five minutes.
Unknown additive response types for the current request are skipped.

After confirming the subscription, the helper retires absent retry keys
only if the fresh page of unacknowledged alerts was short and complete.
A full page, an unknown alert state or any other gap preserves retry
evidence for unseen keys without reserving active slots.
The helper need not scan the backlog first. If the same key reappears
with unknown state, its saved notice can be retried. An acknowledgement
clears it. Delivered marks and prior failures share an 8192-entry history.
The helper evicts the oldest delivered marks first and warns if it must
discard retry evidence. The history and checkpoint are in memory only.

Dedupe uses alert boot id, event id, severity and the `reopened` flag.
Seeing an acknowledgement clears the mark. Replay sends only the latest
state, not acknowledgement history. An initial offline reopen changes the
flag, but another offline acknowledge/reopen cycle with the flag already
set looks like a repeat and can be suppressed. Eviction or a fresh login
can notify again. The store, not the desktop, is the alert record.

The separate status reader can warn of delivery failure even without an
open store or alert stream. An unknown delivery sample alone signals
neither failure nor recovery. A warning based solely on the counters
`alerts.store_available` 0 or `alerts.failed` 1 covers only the first
numbered episode seen afterward in the same agent run. The helper
coalesces repeat warnings and retries failed submissions. If failure and
recovery happened between reads, one gap notice can cover both. Recovery
and gap notices, including retries, require a verified write in the same
agent run, a working store and no current delivery failure or budget
overrun. Recovery does not restore lost alerts.

### Status indicator

The same process shows the Watcher in the top bar as a
StatusNotifierItem (`org.kde.StatusNotifierWatcher`, as served by
Ubuntu's AppIndicator extension and KDE Plasma) with a `com.canonical.dbusmenu`
menu. `session/bus.rs` is a small blocking D-Bus client (EXTERNAL
authentication, no new crate, ADR-0020): messages over 64 KiB, nesting
deeper than 32, bad padding, booleans, text or lengths are rejected, and a
call waits at most 5 s. Bus peers can read properties and the menu; the
only action is **Open Syte**, which starts `/usr/bin/syte-desktop`
with no arguments from the bus, at most one child and one start per 2 s
(an `XDG_ACTIVATION_TOKEN` is passed on only if it is short printable
ASCII). Nothing changes protection or asks for authentication.

A second thread polls `status`, `config.show` and unacknowledged
`alerts.list` pages on its own short connection, normally every 30 s.
Alert changes, an accepted subscription and the end or disconnect of a
confirmed stream each request an earlier read. So does a resume reply
that shows a change from a known serving boot. These nonblocking requests
coalesce; reads start at least 2 s apart. The alert stream alone never
establishes health.

The indicator skips review for two kinds of activity, each requiring a
complete, exact rule ID:

- `LNX-EXEC-0009`: `anomaly`, `low` confidence and `info` or `low` severity.
- `fim:content-changed`: `integrity` and `info` severity.

This does not change stored records or the notification threshold.

The check follows each full page's end cursor until a page contains an
alert needing review or a short page confirms there are no more alerts.
It reads at most eight pages of 32 alerts under one 10 s read deadline.
Eight full pages of activity leave review status unknown. With saved
progress, the next probe resumes the capped scan after 2 s instead of
30 s, overlapping one activity row to verify the saved position. It
never advances past an alert needing review. A missing or
changed overlap invalidates the position, as do errors, agent restarts,
configuration generation changes and store unavailability. States:

| State | Shown when | Mark |
| --- | --- | --- |
| Watching | `status` health `ok`, matching generation, rule default not `off` and review complete with no alert needing attention | design mark |
| Alert | at least one unacknowledged alert needing review; label also reports limits | red eye, `NeedsAttention` |
| Limited | no review alert found but health degraded, generation changed or review incomplete, even with rules defaulting to `off` | eye without pupil |
| Default off | as Watching, but the effective global rule mode is `off` | whole mark at 40% |
| Stale | a read timed out, broke off or was `busy` within 2 min of a confirmed read | 40%, eye without pupil |
| Unavailable | no socket or refused, denied, unexpected reply, no confirmed read yet or for 2 min | 40% dots, closed eye |

**Watching** does not guarantee lossless capture. The label separates
optional monitor gaps, configured and effective
[rule mode](#change-local-policy), overrides and pre-exec arming.
**Default off** does not suspend monitoring, content checks or notifications.

State is never shown by colour alone: `IconAccessibleDesc`, the tooltip
and the first (disabled) menu item carry the label, and changes emit
`NewStatus`, `NewIcon`, `PropertiesChanged` and `LayoutUpdated`.
Icons are drawn at 16, 22, 24, 32 and 48 px from the 48-unit grid of
`docs/design/logo/` as ARGB pixmaps, light mark for dark panels.

Without a session bus the indicator retries (1 s doubling to 60 s) and
logs only changes. Without a host it waits for `NameOwnerChanged` of the
watcher name and registers when one appears; a host that goes away or
refuses leaves notifications untouched until the next one. Losing the bus
ends that connection and starts the retry.

### Tests

`cargo test --locked -p syte-ctl --bin syte-session` uses
socket pairs, fake delivery and a temporary runtime directory. It checks
the two launcher files without starting them and uses `/usr/bin/sleep` as
a hung notifier to verify termination and reaping. Wire-format, hostile
input, handshake and call-timeout tests use socket pairs; probe tests use
scripted agent replies. Add `-- --include-ignored` to also run, on a private
`/usr/bin/dbus-daemon` in a temporary directory (never the user's bus),
the item against a fake host with GLib's `/usr/bin/gdbus` as the independent
client: no host, registration, an alert update, host loss and replacement,
and bus loss. `SYTE_ICON_DUMP=<dir>` with `--include-ignored
dump_icon_states` writes each state's icon as PAM for review.
`tests/session.rs` runs the built binary: a second launcher exits 0 at the
lock, an open or missing runtime directory is refused, and (ignored, private
bus, no agent socket present) the helper shows "agent not running", then
SIGTERM, as at logout, removes its bus name and releases the lock.
Installed graphical login and logout checks belong to P10.3.6.

## Layout

- `main.rs`: commands, exit codes, help text.
- `args.rs`: argument parsing (no parser crate; a new command is a
  `Command` variant, a match arm and a help line).
- `conn.rs`: one connection: connect errors, request, decoded lines.
- `follow.rs`: `--reconnect`: backoff, the check for a reader of
  stdout that went away, the gap notice of `events tail`.
- `output.rs`: escaping and the human-readable forms; `output/network.rs`
  renders network evidence and bounded traffic summaries.
- `update.rs`: `update check`, `status`, `apply`: curl and tar through
  `spawn.rs` (shared with `syte-session`), status file, bundle
  checks, `install.sh`.

## Tests

Unit tests per module. `cargo test --locked -p syte-ctl --bin syte-ctl network`
uses synthetic pages and a local Unix socket fixture, not the agent.
`tests/cli.rs` runs the real `ctl` against the
real agent built next to it (`config check` compares its output with
the agent's `--check-config` on the same files) (with its `test-hooks` feature, enabled by
the agent's own tests: run `cargo test --workspace`) and against fake
agents for the error paths. `tests/update.rs` runs `update check`,
`status` and `apply` against a `file://` mirror of releases signed with
runtime-generated keys (`openssl` 3) and an installation staged by the
real `packaging/install.sh --stage` (ELF-header fixtures, never
executed): no configured key (the built-in release key refuses the
test release), tampered manifest, wrong key, rotation, timer modes,
store kept across an agent change, up to date, downgrade, wrong archive
digest. Debug builds read
`SYTE_CTL_TEST_TIMEOUT_MS` to shorten the `status` timeout for
the timeout test; release builds never read it.

`--reconnect` and client independence (P1.4.7) run against the real
agent: `events_tail_follows_a_restarted_agent` (kill and restart, gap
notice across boot ids),
`alerts_tail_catches_up_across_a_restart_then_follows_live_changes`
(an alert stored while `ctl` is stopped, replayed from the checkpoint
after a restart, then a live acknowledgement),
`a_frozen_tail_never_stalls_the_agent_and_gives_its_slot_back` (a
counted burst from the `burst` test sensor against a never-reading
socket and a SIGSTOPped `ctl`: exact event, `lost` and `too_slow`
accounting, slots freed, a fresh subscriber served) and
`abandoned_streams_give_their_slots_back`. Fake agents cover the exits
on first contact, the backoff reasons, the gap notice and the explicit
`too_slow` end against a bare close. Children the tests spawn are
killed and reaped on unwind (`support::KillOnDrop`).

## Dependencies

`syte-common` (protocol types), `syte-trusted-files` (the
agent's configuration reader, for `config check`; it brings `rustix`),
`serde_json` (`status --json`, `processes --json`) and `rustix` (`poll(2)` on stdout for
`--reconnect` and quiet streams; a dev-dependency before P1.4.7), `libc`
(posix_spawn), `serde` (the update status) and `sha2` (bundle digests),
all already in the workspace. Tests: `rustix` (signals) and the agent
binary that `cargo test --workspace` builds.
