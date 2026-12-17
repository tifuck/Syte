# antimalware-desktop

Linux, one ordinary user, one resizable GTK 3 window (initially 1280 × 800).
The default GDK backend selects Wayland or X11. The WebKit view gets initial
keyboard focus; the document owns semantic controls, labels and tab order.
The window neither starts nor stops the agent. See [ADR-0021](../../docs/decisions/0021-linux-desktop-runtime.md).

## Build and install boundary

`cargo build --locked -p antimalware-desktop` links the GTK 3, GLib, GObject,
GIO, WebKitGTK 4.1 and JavaScriptCoreGTK 4.1 **runtime SONAMEs**, not development
symlinks. WebKit must provide the 2.40+ async JavaScript function API, its
matching subprocess helpers and sandbox. Keep the system engine patched.
A plain workspace-root `cargo build` omits the GUI; `--workspace` includes it.
Install the binary in `/usr/bin` alongside `antimalware-ctl`. Install
`packaging/desktop/antimalware.desktop` under `/usr/share/applications` and
`packaging/desktop/antimalware.svg` under `/usr/share/icons/hicolor/scalable/apps`.
The SVG is the [Watcher app icon](../../docs/design/logo/watcher-app-icon.svg)
with the working name. No web server or installed UI directory is needed.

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
`args`. Only these requests run `/usr/bin/antimalware-ctl` with `--json`,
an empty environment and the system default socket:

- `status`, `{}`: one status document.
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
  older row exists.
- `allowlist.list`, `{before?}`: `allowlist list --json`. One page of up
  to 8 stored entries, same cursor rules with entry ids. Stored entries are
  not the effective engine allowlist; read-only access redacts names/notes.
- `observations`, `{}`: `observations --json`. One sample of at most 128
  processes and 1024 socket holders with both gap groups, `eligible`,
  `offered`, `stale` and `age_ns`. A cut list, a missing counter or more
  offered than eligible is refused; `unavailable` is an error, never empty.
- `alerts.show`, `{id}`: a canonical `boot-uuid/decimal-event-id` string
  (lowercase hyphenated UUID, unsigned decimal without padding); the alert
  envelope followed by up to 32 cited event envelopes.

`window.agentReply({id, ok, data, error})` receives an object. `data` is the
array of [CLI JSON lines](../ctl/README.md), never partial output. `error`
is null on success, otherwise a message with `ok: false` and `data: []`.
The native script body is constant; WebKit receives UTF-8 chunks and first/last
flags as separate arguments. Only the final chunk triggers parsing and dispatch.
Treat all returned fields as untrusted text, never markup.

The worker uses `antimalware-common` for cursor validation, status and control
line decoding, lifetime keys and bounded image fields. The CLI projects process
truncation into a separate boolean and always emits the three status lists.
An alert detail must match the requested key. Cited events may be absent;
new event kinds still need a valid envelope. Additive fields survive validation
except in the two public rule and configuration projections. These must round
trip through bounded types without adding, dropping or truncating fields.
Generations and pack versions are canonical unsigned decimal strings. This
agent reports no automatic enforcement; a `protect` policy runs as `audit`.
An older CLI may not provide these reads; do not infer settings from counters.
except in the two public record projections (action history and allowlist),
which must match bounded types with no added, missing or truncated field. Store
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
