# syte-desktop

Linux, one ordinary user, one resizable GTK 3 window (requests 1280 × 800).
The default GDK backend selects Wayland or X11. The WebKit view gets initial
keyboard focus; the document owns semantic controls, labels and tab order.
The window neither starts nor stops the agent. See [ADR-0021](../../docs/decisions/0021-linux-desktop-runtime.md).

This guide describes the 0.1.6 client in the pack v12 source tree.
The `v0.1.5` tag uses pack v10. Use matching client and CLI builds.

The bundled app is read-only. Use the sidebar for Overview,
Alerts, Processes, Network, Files, Quarantine, Allowlist, Response log,
Rules or Settings. **Respond** groups records, not actions. Mode buttons
explain policy; rule list preferences affect only this window. There is no
scan, response, policy change or update action. Settings shows the last
recorded update check, not a live check. The bundle does not install
the [acknowledgement helper](#acknowledgement-channel).

In record lists, use Previous, Next, Page Up/Down or type a page number and
press Enter. Lists fit rows to the available height and keep the current row
in view on resize. Rule preferences cap the row count. Open a row for details.
Escape or Back returns to the list.
Paging is local: **Load newer alerts**, **Load more** rules and **Older**
on the Respond screens fetch separate batches.

Overview and Alerts default to **Last 24 hours** by last seen. The range,
ordinary Ctrl+K search and bell use records retained in this window, not
a query of the whole store. The badge and bell count open and reopened
alerts in range, not Activity, unknown states or incidents.

Overview shows monitoring status and up to three open alerts. Choose an alert
or expand **Alert history** to investigate a time period. Open **Process map** for
observed programs grouped by parent, or **Monitoring details** for startup
checks, sensor totals and gaps. Use the plus and minus controls to show or
hide details. The status is not a guarantee that the device is safe.

In Alerts, choose **Activity** to inspect low-confidence first-seen paths
and informational `fim:content-changed` integrity records separately from
**All**, **Open** and **Acknowledged**. A first-seen path need not be a new
file. A changed digest means the observed bytes differ, not that the change
was malicious. Other integrity alerts still count for review. A refresh
makes up to four list requests, starting at 100 changes per page. It
continues past full Activity pages while time permits and retries oversized
pages with smaller limits. It retains up to 200 records, alerts first.
**Limited alert history** explains the window on Overview and Alerts.
Notifications also show limits and offer **Load newer alerts** when the
last page filled. This advances through changes, oldest first. An unreadable
record or broken cursor stops catch-up before that page. Retry explicitly;
for a blocked continuation, Ctrl+K → **Read alerts from start** replaces
the window from the earliest retained changes. **All loaded** removes the
time filter but cannot recover evicted records. There is no older-alert
browser.

Ctrl+K matches titles, rule IDs and alert IDs; type a query to include
Activity. To open a stored record outside the list or time range, paste
its full ID (lowercase boot UUID, slash, decimal event ID) and press Enter.
This does not move the list or widen the range. A record can predate the
current agent boot. **Not found** means no stored record for that ID;
it may have been pruned. A failed or oversized read does not mean absence.
Links from Processes, network history or action history also open individual records.
Use the CLI to [inspect stored alerts](../ctl/README.md#inspect-alerts)
(including Activity) or [look up incidents](../ctl/README.md#incidents).
See [coverage](../../docs/status/README.md#detect-and-investigate).

The separate [login helper](../ctl/README.md#desktop-notifications) sends
best-effort notifications for unacknowledged high or critical alerts,
even with the window closed. Each batch names one full alert ID for
`syte-ctl alerts show` or Ctrl+K. A separate delivery warning can appear
even when the alert store is unavailable.
Its tray indicator checks for open alerts needing review across severities,
not incidents. It excludes Activity, ignores the window's range and can
report an incomplete check. **Open Syte** launches the app, not a particular
alert.

`LNX-C2-0002`, `LNX-C2-0003` and `LNX-PERSIST-0005` stay in Alerts. With
complete citations, the timeline pairs verified execution with an outbound
TCP attempt or a watched file event under the same process key within 60
seconds. The interval is between observations; it does not date the file
change or identify the writer. Check the cited events and parent against
expected activity. These events do not prove connection success, enablement
or malware.

**Connected** describes reads, not health or complete coverage. Check
**This device** for the snapshot time. A failed status refresh hides the
snapshot; reconnect rather than treating it as an offline view. A failed
alert continuation can leave previous records visible with a warning.
Refresh stale or partial results; a missing count is not zero.

Open **Monitoring details** on Overview or **Monitoring → Coverage and alert delivery**
in Settings for required and optional **Coverage checks**.
**Last successful check** names the [operation](../../docs/architecture/OVERVIEW.md#last-successful-checks)
when its age is known. This is history at the snapshot, not current health
or proof that a notification appeared.
Compare requested and running settings with observed state. **Default: Off**
applies to behavior rules, not monitoring. Overrides and content checks
can remain active. Check Rules for effective modes and Settings for
pre-exec arming. **Alert delivery** shows verified writes, retries and
losses since startup; recovery cannot account for earlier gaps.
**Last manual scan** reports matches and gaps, not file names. A complete
scan can include matches. Queued findings do not confirm stored alerts.

**Network** highlights open and reopened `LNX-C2-*`, `network:*` and
`LNX-EXEC-0001` alerts from this host's loaded records, regardless of the
Overview time range. Open the leading alert or choose **Open network alerts**
for the list. Links use alert IDs, not similarities to socket holders. Unknown
states are excluded. Missing alerts do not imply safety.

Select the monitoring strip for source checks, reasons and agent health.
Detection, UDP, DNS and approved network indicators are separate from socket
sampling. Check sample age at read and the leading gap; expand sample details
next to **Filters** for all counters. Use **IP checks** for ordinary IP lists.
In **Recent activity**, choose **TCP outcomes** or
**UDP / DNS**. When reported, **Drop sources** and **Failed stats reads**
show [gaps since startup](../../docs/architecture/LINUX-SENSORS.md#udp-gaps),
not counts for the displayed packets. The **UDP** filter in the main list
selects socket holders instead.

Check Network for TCP gaps and IP list dates. For an
outbound `LNX-C2-0001` attempt or a reported inbound TCP accept, check
the process, peer, port and whether the listing is current. A listener
alone does not match. The outbound hook does not prove inbound coverage.
For `LNX-C2-0002` (shared-memory path) and
`LNX-C2-0003` (memfd or deleted executable), compare parent and destination
with expected builds or updates. Check each rule's effective mode separately.
Neither confirms when an executable was unlinked.

**Filters** reveals sorting and grouping on Processes, Network and Files
where available. On Rules it opens status and mode filters.

**Processes** lists observed lifetimes, not a complete inventory. Look for
a program name, then open **Technical details** for the process ID and
start key. Names alone cannot identify a process. Possible
alert links use all retained non-Activity alerts for this host and boot,
not just the selected range. **Files** lists sampled executable metadata per
process, not a disk inventory or a file-change log. Network and Files may
reuse a cached sample. Check its age and coverage separately from status.

**Quarantine** filters action history for quarantine and restore records;
it cannot list vault contents. **Allowlist** shows stored entries, not
necessarily effective policy.

Network groups the filtered sample by executable file ID or, without one,
exact PID and start time. Expand an application for individual holders.
Distinct sockets use inode, protocol and endpoints; peers are reported remote
endpoints, not unique hosts. Shared sockets can appear under several apps;
do not sum groups. The pager includes expanded rows. **All holders** switches
to the raw list with sort and service controls. Select a holder for full
addresses, process identity and other details. **Established** and **Pending (SYN)**
filter TCP states, not event outcomes. UDP has no TCP state. A peer does
not establish direction, data transfer or history. Samples trigger no
alerts or actions. Holders are not joined to `net.connect` attempts.

Open **Recent activity** for independent **TCP outcomes** and **UDP / DNS**
observations (up to 64 each). A TCP close can be missed. Byte counts at
close belong to the socket, not necessarily the original connector. UDP
packets identify neither a process nor successful delivery. DNS names are
questions, not answers. Disabled [optional workers](../agent/README.md#optional-monitors)
publish no worker counters at startup. **Unknown** or **Not reported** does
not establish whether monitoring is active.

### Network → Traffic & history

**Rates**, **Activity**, **History** and **DNS** open a separate, read-only
`network.list` snapshot directly on the relevant tab. Refresh keeps the
selected tab until you leave Traffic & history. Network does not
request this snapshot on the initial holder view. **Network sample**
returns to the sampled connections and listeners even when an older agent
or CLI cannot serve this request. No holder or legacy packet count is
used to fill in missing evidence. **Settings → Monitoring → Network monitoring → Check network scope** shows
only the policy, checks, reasons, ages and losses from a fresh network read.
No option changes collection. An administrator controls `agent.network_monitor`,
`agent.network_accounting`, `agent.network_detection`, `agent.udp_monitor`,
`agent.dns_queries` and `store.network_history_ms`. New collection requires
a restart. Opt-ins do not prove a working sensor.

- **Applications → Running totals** shows the agent's current accounting
  scope, up to 64 groups across peers. Each group keeps its namespace,
  protocol, source, PID@start and verified image ID when available.
  Missing callers remain unassigned. An absent list means unavailable;
  an empty list means no byte measurements yet. Incomplete groups may
  have lost earlier counts to eviction or saturation. Filter by caller
  or protocol. Direction filters omit running totals, since the groups
  have no connection or operation direction. The traffic window does
  not affect them. Never add these numbers across pages, sources or
  intervals. **History for caller** filters by the exact process lifetime.
- **Applications → Host packets** requires `agent.network_packets` and
  `agent.network_monitor`. The window expires 5 s after its last check or
  60 s after its start, whichever comes first. UDP packets require
  `agent.udp_monitor`. Counts describe observed host copies by peer,
  interface, direction and protocol, not callers or wire totals.
  Application and socket filters do not apply.
- **Recent traffic** groups the measured deltas by verified caller image ID, or
  exact PID@start when the image is unknown. Unattributed deltas stay
  separate. Socket counters are never assigned to the original connector.
  Sent and received here are window subtotals for whole reported intervals
  matching the filters (up to 64 entries ending in the last 60 seconds).
  The application summary shows rates for a latest-ending measured interval,
  not instantaneous throughput. Rates use the actual duration; each group has
  its own bar scale. No
  interpolation, wire totals or zero for missing observations. A sampled
  executable name requires the same run, PID@start and file ID, not just
  the same PID. It is a path label, not proof of a program's origin.
  Open **Intervals and peers** for exact values. **Follow traffic** requests
  the newest page every five seconds while in the foreground, renewing
  the shell snapshot before expiry. It stops for inspection, a view change,
  failed read, scope change or expiry. It does not accumulate pages.
- **Activity** lists informational patterns from the audit detector, which
  needs `agent.network_detection`. Filter by kind, protocol, image ID,
  PID@start or peer. **First seen** means the first outbound contact by this
  process and namespace while the detector remembers it (since the agent
  started, up to 30 minutes), not ever on this host. **Similar intervals**
  also come from polling and keepalives. Neither is an alert, a score or a
  threat verdict, and neither notifies nor is stored. A process with many
  peers shows its newest few and how many more are not listed. An empty view
  says whether detection is off, the agent does not report activity or
  nothing was seen.
- **History** shows recorded transitions, not the current connection set.
  **UDP Bound** is neither a listener nor inbound traffic. **Unknown peer**
  means that neither the message nor a connected socket gave an address.
  Applications counts its bytes for the caller, never under a known peer.
  A UDP peer is **named by message** or **from connected socket**. The second
  can be out of date and does not establish who sent a received datagram.
  The two are listed separately in **Intervals and peers**.
  **Filter history** in Applications carries the image ID (or PID@start)
  to History. Exact identities match this run only. You can also filter
  by sampled name, protocol, direction or endpoint. The graph counts
  matching transitions on this page by wall time, not connections or bytes.
  **Older records** replaces the page; **Find older matches** checks up to
  four more pages, stopping at the first match. **Newest** starts over.
  Memory-only history uses this run (up to 1024 records). Persistent
  retention is an upper bound: the configured age, 1024 records or 512 KiB
  of record data, whichever comes first. TCP transfer samples are transient;
  repeated UDP operations may be sampled. This is not a packet ledger.
  Losses can shorten the window. Expired rows disappear individually.
  Address context is display-only, from the current
  local snapshot if reported. Without an approved source it stays unknown.
- Expand a record with a related event for citations in loaded alerts.
  **Check retained alerts** searches from the first retained change, up to
  32 at a time. **Check retained incidents** checks four incident details
  at a time for that alert. Continue with **Check more** (up to 64 batches
  and 16 citations per event). Only exact event references and retained
  incident membership count. Open an incident to see its member alert links.
  The reads are not atomic; gaps, pruning and incomplete searches can hide
  links. They do not advance the Alerts screen's cursor.
- **DNS** shows transient questions and matched answers with TTL and
  requester when reported. These are not destination visits. Encrypted
  DNS names are not visible. Names and address context are not stored
  in this history. Paging history never pages the traffic or DNS windows.

Expand **Coverage** above the results before comparing totals. On a reported pause,
disable, scope change, lost cursor or failed read the previous results are
cleared. Hiding the window or reaching the one-minute snapshot limit also
clears this view. Refresh to check current access. Pausing does not mean
previously retained records were deleted.

## Build and install boundary

`cargo build --locked -p syte-desktop` links the GTK 3, GLib, GObject,
GIO, WebKitGTK 4.1 and JavaScriptCoreGTK 4.1 **runtime SONAMEs**, not development
symlinks. WebKit must provide the 2.40+ async JavaScript function API, its
matching subprocess helpers and sandbox. Keep the system engine patched.
A plain workspace-root `cargo build` omits the GUI; `--workspace` includes it.
Install the binary in `/usr/bin` alongside `syte-ctl`. Install
`packaging/desktop/syte.desktop` under `/usr/share/applications` and
`packaging/desktop/syte.svg` under `/usr/share/icons/hicolor/scalable/apps`.
The SVG is the [Watcher app icon](../../docs/design/logo/watcher-app-icon.svg)
with the product name. No web server or installed UI directory is needed.

`build.rs` requires `ui/index.html` with a literal `<head>` and standalone
`<!--STYLE-->` then `<!--SCRIPTS-->` slots. It inserts complete style and
script elements, each containing all matching top-level `.css` or `.js` files
in filename order, separated by newlines. Put test data outside `ui/`.
Missing resources fail the build. The policy comes first in the head and
permits only those exact style and script hashes. Use inline SVG markup,
system fonts, classes and text nodes. No inline handlers or external assets.

## Read channel

The bundled document installs `window.agentReply` before posting:

```js
window.webkit.messageHandlers.agent.postMessage(JSON.stringify({id, op, args}));
```

Use a unique positive JavaScript safe integer for `id` and an object for
`args`. Only these requests run `/usr/bin/syte-ctl` with `--json`,
an empty environment and the system default socket:

- `status`, `{}`: one status document. The bridge adds `health_problems`
  from the validated status, replacing any field by that name. This is the
  same ordered list used by `syte-ctl status`: empty means `ok`, otherwise
  `degraded`. It does not change the CLI JSON or the connection indicator.
  Optional `coverage` must match the bounded public projection exactly;
  the last manual scan is a summary only. Missing coverage is not healthy.
- `processes`, `{}`: one observed process document, including `seeding`,
  `incomplete` and `truncated`. An older CLI can report unsupported.
- `rules.list`, `{offset}`: `rules list --offset <u32> --json`. One page in
  load order with at most 64 public rule records (8192 total). The requested
  index, row count and next index must agree. Past the end returns no rows.
- `config.show`, `{}`: `config show --json`. One public running configuration,
  not a file read. No path, key, mode change or reload request is accepted.
- `alerts.list`, `{since?, limit?, unacked?}`: zero or more alert envelopes.
  `since` is an opaque returned cursor (pass it unchanged); `limit` is
  an integer from 1 to 1000; `unacked` is boolean. Omit unused fields.
- `incidents.list`, `{since?}`: `incidents list --limit 4 [--since <cursor>] --json`.
  One typed body. Pass its opaque cursor unchanged if `more` is true.
- `incidents.show`, `{id}`: `incidents show <id> --json`. Use only a list
  result's ID. The bridge verifies the requested key and complete list of
  up to 64 distinct alert keys. An opening alert can have been pruned.
- `actions.list`, `{before?}`: `actions list --json`. One page of up
  to 32 public action records (metadata only; `actor` is a kind, never an
  identity). `before` is a positive signed 64-bit canonical decimal sequence,
  exclusive; `next_before` is the last returned sequence or `null`. The store
  reads one lookahead row, so a non-null continuation is present only when an
  older row exists. Response log and Quarantine read this redacted history,
  not current process, firewall or vault state. `pending` records intent
  only. The bridge exposes no `respond`, recovery or vault access.
- `allowlist.list`, `{before?}`: `allowlist list --json`. One page of up
  to 8 stored entries, same cursor rules with entry ids. Stored entries are
  not the effective engine allowlist; read-only access redacts names/notes.
- `update.status`, `{}`: `update status --json`. The [seven
  fields](../../docs/architecture/UPDATES.md#public-update-status) separate
  `current_version` from the recorded manifest. They do not say whether
  the receipt confirmed the version. On any recorded installation failure,
  Settings shows **Last observed version**. Availability requires
  verification, a manifest version and a check time.
  The bridge validates the record before replacing unrecognized error text
  from older CLIs with a fixed reason.
- `network.list`, `{before?, limit?}`: `syte-ctl network [--before <cursor>]
  --limit <1..64> --json`. The CLI prints one [NetworkPage](../common/README.md)
  body per line, without the IPC envelope. The default limit is 64. Use
  the returned positive decimal `next_before` unchanged; it is not
  necessarily a record sequence. Display filters are local. An older
  agent's `unknown_request` shares CLI exit 1 with other refusals; the
  bridge cannot distinguish them. Exit 2 indicates unsupported CLI usage.
  Both leave the separate `observations` read available.
- `network.images`, `{}`: `observations --json`, validated as below. Only
  `boot_id`, `stale` and `images` (process `key`, file `id` and `path`)
  cross the bridge. Never imports sampled DNS or socket rows into history.
- `observations`, `{}`: `observations --json`. One sample of at most 512
  processes and 4096 socket holders with both gap groups, `eligible`,
  `offered`, `stale` and `age_ns`. A cut list, a missing counter or more
  offered than eligible is refused; `unavailable` is an error, never empty.
  The [observation fields](../ctl/README.md#process-observations) for
  session leader, network namespace, package, checksum comparison and
  `tcp_state` are optional, as are `tcp_flows` and `udp_activity`. The
  bridge rejects malformed or out-of-order histories. Use matching CLI and
  desktop versions: an older strict reader can reject newer fields.
- `alerts.show`, `{id}`: a canonical `boot-uuid/decimal-event-id` string
  (lowercase hyphenated UUID, unsigned decimal without padding); the alert
  envelope followed by up to 32 cited event envelopes. CLI exit 17 maps
  to `Not found`; exit 1 is a refused or unavailable read.

`window.agentReply({id, ok, data, error})` receives an object. `data` is the
array of [CLI JSON lines](../ctl/README.md), never partial output. `error`
is null on success, otherwise a message with `ok: false` and `data: []`.
The native script body is constant; WebKit receives UTF-8 chunks and first/last
flags as separate arguments. Only the final chunk triggers parsing and dispatch.
Treat all returned fields as untrusted text, never markup.

The worker uses `syte-common` for cursor validation, status and control
line decoding, lifetime keys and bounded image fields. The CLI projects process
truncation into a separate boolean and always emits the three status lists.
An alert detail must match the requested key. Cited events may be absent;
new event kinds still need a valid envelope. Rule, configuration, update
status and observation replies must round trip through typed projections
without adding, dropping or truncating fields.
Generations and pack versions are canonical unsigned decimal strings.
`enforcement_supported` refers to rule automation: `protect` rules run
as `audit`. Local root confirms manual actions outside the desktop.
Settings reads [experimental pre-exec status](../ctl/README.md#rules-and-running-settings)
separately; it cannot select a list or arm the agent. An older CLI may not
provide these reads. The two public record projections (action history
and allowlist) must also match bounded types with no added, missing or
truncated field. Action and allowlist keys and cursors are exact decimal
strings; wall times and event ids keep the full unsigned range.

Only primitive strings enter the channel. Check their immutable length before
UTF-8 conversion, then reject embedded NULs and requests over 1024 bytes.
Reads are serial, with a 10-second deadline including queue time, a 1 MiB line
limit and a 4 MiB output and reply limit. There are eight queued requests and
four queued replies. Neither channel waits for space. Delivery has a separate
three-second budget including queue time. GTK submits at most one 256 KiB
chunk per 25 ms tick and waits asynchronously for completion. Expiry cancels
an outstanding call; no new call starts until WebKit releases the old one.
Malformed messages, full queues and failed or expired deliveries can yield no
callback. Expire pending ids in the UI and ignore late replies. Closing drops
the channels, cancels delivery and signals the worker to kill and reap any
outstanding child. Access denial never elevates.

## Acknowledgement channel

This separate protocol requires a helper outside the desktop bundle. Without
it, **Acknowledge** stays disabled. With the helper, the only change the
window can request is one alert acknowledgement under
[DESKTOP-ACK](../../docs/architecture/DESKTOP-ACK.md) (P10.1.7). The page posts
to a second handler, `window.webkit.messageHandlers.ack`, one of:

- `{"op":"probe"}`: is `org.syte.AlertAck1` owned by UID 0 on the
  system bus? Answered as generation `"0"` with `available`, `missing` or
  `busy`.
- `{"op":"start","gen":n,"id":"<alert key>","cursor":"<shown line cursor>"}`.
- `{"op":"cancel","gen":n}`: ignored once `Commit` was handed to the bus.

`src/ack.rs` serves one action at a time, no queue, never a retry. A private
second reader runs `status`, `alerts show`, `status` serially within 10 s and
freezes the key, the alert line's own cursor (it must equal the shown one) and
the serving agent's boot ID (equal before and after), for an open or reopened
alert only. A native GTK dialog shows the full ID, state, match count and the
effect, with Cancel focused and default; Escape and closing cancel; only
**Acknowledge and authenticate** proceeds. Then a fresh private connection to
`unix:path=/run/dbus/system_bus_socket` (never the environment) pins the
helper's unique owner and checks its UID is 0, all with `NO_AUTO_START`, and
calls `Prepare` then `Commit` on that unique name within 75 s. Cancelling
before `Commit` closes the connection. The page gets `window.ackReply(gen,
state)` with two strings: progress `checking`, `confirming`, `authorizing`,
`committing`, then one outcome `acknowledged`, `cancelled`, `denied`,
`unavailable`, `refused`, `stale`, `rejected` or `unknown`. A bus error before
`Commit` is `unavailable`; after it, or an unknown byte, is `unknown`. No token
or helper data reaches the page. The helper itself is not installed or
activated by this crate.

The window asks GTK for its dark theme variant and names its icon
`syte`, matching the installed SVG.
