# syte-desktop

Linux, one ordinary user, one resizable GTK 3 window (initially 1280 × 800).
The default GDK backend selects Wayland or X11. The WebKit view gets initial
keyboard focus; the document owns semantic controls, labels and tab order.
The window neither starts nor stops the agent. See [ADR-0021](../../docs/decisions/0021-linux-desktop-runtime.md).

The Groups sidebar opens the Atlas overview. In record lists, use Previous,
Next, Page Up/Down or type a page number and press Enter. Rows fit the
remaining window height; resize keeps the current row in view. Open a row
for details. Escape or Back returns to the list. Paging is local: **Load
newer alerts**, **Load more** rules and **Older** history fetch separate
batches. Rule page preferences cap the number of visible rows.

In Alerts, choose **Activity** to inspect low-confidence first-seen paths
and informational `fim:content-changed` integrity records separately from
**All**, **Open** and **Acknowledged**. A first-seen path need not be a new
file. A changed digest means the observed bytes differ, not that the change
was malicious. Other integrity alerts still count for review. A refresh
reads up to four pages of 100 changes, continuing only after a full page
of Activity while time permits. It retains up to 200 records, alerts first.
If history is partial, choose **Load newer alerts** to continue.

Search with Ctrl+K and a title or
rule ID to find activity in the selected range. The CLI still lists those
records as alerts. See [coverage](../../docs/status/README.md#detect-and-investigate).

`LNX-C2-0002` and `LNX-PERSIST-0005` stay in Alerts. Their timeline pairs
verified execution with an outbound TCP attempt or a watched file event
observed under the same process key within 60 seconds. The interval is
between observations; it does not date the file change or identify the
writer. Check the cited events and parent against expected activity.
These events do not prove connection success, enablement or malware.

Overview separates agent health from the TCP attempt hook, three file
watches and losses since startup. Refresh stale results. Check Network
for TCP gaps and IP list dates, and Rules for effective modes. For an
outbound `LNX-C2-0001` match, check the process, destination, port and
whether the listing is current. For `LNX-C2-0002`, compare the parent and
destination with expected builds or tests. This sequence excludes listed
IPs even if `LNX-C2-0001` is off.

Network shows sampled holders. **Established** and **Pending (SYN)**
filter TCP states, not event outcomes. UDP has no TCP state. A peer does
not establish direction, data transfer or history. Samples trigger no
alerts or actions. They are not linked to `net.connect` events, which
include refused attempts.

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
- `update.status`, `{}`: `update status --json`. The recorded result of the
  last `update check` (docs/architecture/UPDATES.md), never a live check or
  an install. Exactly seven fields; an available update requires a verified
  signature and a check time.
- `observations`, `{}`: `observations --json`. One sample of at most 512
  processes and 4096 socket holders with both gap groups, `eligible`,
  `offered`, `stale` and `age_ns`. A cut list, a missing counter or more
  offered than eligible is refused; `unavailable` is an error, never empty.
  The [observation fields](../ctl/README.md#process-observations) for
  session leader, network namespace, package, checksum comparison and
  `tcp_state` are optional. Use matching CLI and desktop versions. An older
  desktop's strict native bridge can reject a newer CLI sample containing
  `tcp_state`.
- `alerts.show`, `{id}`: a canonical `boot-uuid/decimal-event-id` string
  (lowercase hyphenated UUID, unsigned decimal without padding); the alert
  envelope followed by up to 32 cited event envelopes.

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
new event kinds still need a valid envelope. Additive fields survive validation
except in the two public rule and configuration projections. These must round
trip through bounded types without adding, dropping or truncating fields.
Generations and pack versions are canonical unsigned decimal strings.
`enforcement_supported` refers to rule automation: `protect` rules run
as `audit`. Local root confirms manual actions outside the desktop.
Settings reads [experimental pre-exec status](../ctl/README.md#rules-and-running-settings)
separately; it cannot select a list or arm the agent. An older CLI may not
provide these reads. The two public record projections (action history
and allowlist) must also match bounded types with no added, missing or
truncated field. Store
keys and cursors are exact decimal strings; wall times and event ids keep the
full unsigned range.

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

The only change the window can ask for is one alert acknowledgement, under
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
