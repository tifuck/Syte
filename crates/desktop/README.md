# antimalware-desktop

Linux, one ordinary user, one resizable GTK 3 window (initially 1280 × 800).
The default GDK backend selects Wayland or X11. The WebKit view gets initial
keyboard focus; the document owns semantic controls, labels and tab order.
The window neither starts nor stops the agent. See [ADR-0021](../../docs/decisions/0021-linux-desktop-runtime.md).

## Build and install boundary

`cargo build --locked -p antimalware-desktop` links the GTK 3, GLib, GObject,
WebKitGTK 4.1 and JavaScriptCoreGTK 4.1 **runtime SONAMEs**, not development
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
- `alerts.list`, `{since?, limit?, unacked?}`: zero or more alert envelopes.
  `since` is a returned cursor string (`c` and decimal digits); `limit` is
  an integer from 1 to 1000; `unacked` is boolean. Omit unused fields.
- `alerts.show`, `{id}`: a string `boot-uuid/decimal-event-id`; the alert
  envelope followed by up to 32 cited event envelopes.

`window.agentReply({id, ok, data, error})` receives an object. `data` is the
array of [CLI JSON lines](../ctl/README.md), never partial output. `error`
is null on success, otherwise a message with `ok: false` and `data: []`.
The only native script body is constant; WebKit receives JSON as a separate
string argument. Treat all returned fields as untrusted text, never markup.

The worker serializes reads, with a 10-second deadline including queue time,
a 1 MiB line limit and a 4 MiB output and reply limit. There are eight queued
requests, two queued replies and at most one reply in flight. A missing or
invalid id, a non-string or malformed message, a request over 1024 UTF-8
bytes, or a full input queue can yield no callback. Expire pending ids in
the UI and ignore late replies. Closing drops the channels and cancels and
reaps any outstanding child on the worker. Access denial never elevates.
