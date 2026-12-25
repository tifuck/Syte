# Desktop UI

Local presentation assets for the unprivileged client. The [design](../../../docs/design/DESKTOP-APP.md)
and [ADR-0021](../../../docs/decisions/0021-linux-desktop-runtime.md) apply. No package
manager, server, runtime downloads, remote fonts, plugins or external resources.
`index.html` is a template, not the finished document. The native build concatenates
top-level CSS and JS separately in bytewise filename order, appending a newline
after every file. It inserts one style and one script element at
`<!--STYLE-->` and `<!--SCRIPTS-->`. The hash-only CSP immediately follows
`<head>` and covers the exact bytes inside each element. Use LF; avoid literal closing tags inside scripts/styles.
Never include `tests/desktop-ui` in the native build.

## Adding a screen

Use `<number>-<name>.js` and `.css`, numbered 10 or above. Scope styles under
one route-specific class. Register synchronously during script evaluation, once
per route, before the shell's `DOMContentLoaded` handler. Example:

```js
(() => {
  'use strict';
  const { register, el, text } = window.Desktop;
  register('overview', (root, ctx) => {
    root.append(el('h2', 'overview-title', text(ctx.status.agent_version)));
  });
})();
```

Names: `overview`, `alerts`, `processes`, `network`, `files`, `quarantine`,
`allowlist`, `response` (Response log), `rules`, `settings`. Without modules,
Overview, Alerts and Processes provide basic reads; the other entries
explicitly explain missing views. Never register a dummy render function.

`render(root, ctx)` may return a promise. The shell owns loading, failed status,
retry, stale and partial notices. Each successful refresh, route change and range
change **replaces** the contents of `root` and `ctx.tools` (top bar slot) and
aborts the previous `ctx.signal`. Treat inputs as read-only. Check
`ctx.signal.aborted` after every await **before** touching the shared nodes;
remove timers/listeners on abort. Uncaught render errors become a retry view.
Handle failures of individual optional reads locally so working regions remain
usable. No background polling, command execution or mutations in screens.

- `ctx.status`: validated status body. `Desktop.health(ctx.status)` shows
  the verdict and reasons from the bridge; absent `health_problems` means
  unavailable, not healthy. `Desktop.capabilityRows(list)` shows the reported
  requirements and probe details. Only `required: true` gets a marker.
  `ctx.now`: snapshot epoch ms.
  `ctx.hours`: 1, 24, 168 or 0 (all loaded); `ctx.from`: epoch ms or null.
  Range applies to alert last-seen **only**, not cumulative counters or uptime.
- `ctx.allAlerts`: up to 200 records in reverse change order. Alerts take
  priority over activity when the window fills. `ctx.alerts`: all retained
  records in range, including activity. `ctx.findings`: those in range without
  activity, for alert counts and review. Each refresh takes **one** page (up to 100)
  after the last opaque cursor. Later rows replace earlier ones by alert ID.
  A host or boot change, a lower uptime or a failed read resets this window.
  `ctx.partial` means the page filled and newer records might be missing;
  the shell offers Load newer alerts. `ctx.truncated` means rows were
  evicted. `ctx.alertError` is null or an Error with `title`
  and `message`; on error the arrays are empty, **not** evidence of zero alerts.
  No timestamp is passed as `--since`: it accepts opaque change cursors only.
- Each row is `{id, title, rule, severity, activity, state, lastSeen, body}`.
  `activity` is a boolean computed from the original payload, not display text.
  Only exact `LNX-EXEC-0009`, `anomaly`, `low` confidence and `low` or `info`
  severity qualify. Missing, unknown or truncated values do not. `id` is
  `boot_id/event_id`; `state` is `open`, `reopened`, `acknowledged` or `unknown`.
  `lastSeen` is epoch ms. `body` is the original `AlertItem` (`body.alert` is
  the event, `body.alert.payload` is the finding). Do not equate unknown to open.
- `ctx.selected`: null, or the selection passed to `Desktop.go(name, selection)`;
  use the full alert id for Alerts. Range changes clear selection. Navigation
  and command search work with the same route names. `Desktop.refresh()` rereads
  status, alerts and running settings. It refreshes after a minute when visible,
  deferring while a screen control or another dialog is in use. Keep screen
  filters in module state across renders. The shell preserves the route, range,
  selection and active search. `Desktop.announce(message)` updates the polite
  status region.
- `await Desktop.show(id)` returns `{alert, events}`: normalized row and raw
  `type: 'event'` lines (the event is in `.body`). `await Desktop.processes()`
  returns a one-element array containing the CLI snapshot. Compare its boot
  id before joining records and display seeding, incomplete and truncated flags. Both reject with `title` and `message`.
  A missing process API is not an empty inventory. Only `00-agent.js` talks to
  the native channel. The UI keeps four reads outstanding at most, ignores late
  replies and times out after 15 seconds per request.
- `await Desktop.rules({offset})` returns one rule page. Use zero then the
  returned `next_offset` until null. `await Desktop.config()` returns the
  same public configuration body used by the sidebar for this refresh. Both
  reject with `title` and `message` on failure, boot mismatch or a different
  `config.reloads` value. Compare generation strings without converting to
  numbers, including across pages if the status counter is absent. The sidebar
  shows effective and configured modes only with a matching status counter.
  A stale rule or configuration publication clears the cached configuration
  and both routes until refresh; stale is not replaced by unrelated read
  failures, and a deferred refresh keeps it. Buttons explain modes; rule order
  and page size affect this window only.
- `await Desktop.observations()` returns one validated sample body: arrays of
  `processes` and `sockets` (each socket has `connection` with `protocol`,
  `local` and optional `remote`), `gaps`, `socket_gaps`, `eligible`,
  `offered`, `stale`, `incomplete`, `observed_ns` and `age_ns`. Compare
  its `boot_id` with `ctx.status`; it rejects like other reads. Fewer offered
  than eligible, unread offered keys and either gap group mean partial
  coverage, never an empty result. A missing method means unavailable.
- `await Desktop.updateStatus()` returns the recorded result of the last
  `syte-ctl update check` (seven fields; `checked_at` null when never
  checked). Not an agent read: a failure does not mark the view. Settings
  shows it with the root commands that check and install; the page never
  checks for or installs a release.
- `Desktop.ackSupport()` resolves `available`, `missing`, `busy` or `absent`
  (no native channel). `Desktop.acknowledge(id, cursor, onState)` starts one
  native acknowledgement of the shown alert line and returns `{cancel, detach}`;
  `onState` gets the progress and outcome names of the [native channel](../README.md#acknowledgement-channel).
  Only Alerts uses it, for a current open or reopened detail. Never retry;
  detach on abort so a late outcome cannot reach the next detail.
- Call `Desktop.markStale()` only when a reply you actually read has a
  different `boot_id` from `ctx.status` (the agent restarted between reads).
  It records **Stale snapshot** as the last read error: the notice asks for a
  refresh, the connection label shows it and connected indicators go off. It
  does not refresh or retry. A requested selection that is incomplete or names
  another boot is not a snapshot mismatch: reject it in the screen without
  substituting a row, and leave the shell state alone. The next completed
  refresh clears the mark, as it clears any last read error. A refresh deferred
  while a screen control is in use keeps it. A later failed read replaces it.
  A lost connection or an alerts failure in the current snapshot takes
  precedence in the connection label. The mark does not promise that a refresh
  will succeed or that the boot has settled.

- `Desktop.text(value)` formats wire Text (including hex/truncation),
  `items(list)` reads wire arrays or `{items,truncated}` (surface truncation),
  `uptime(ns)` formats decimal ns. `el(tag, className, content)` sets textContent,
  `button(label, onClick, className)` creates a native button, `icon(name, size=16)`
  returns decorative SVG. Icons: all route names plus `search`, `bell`, `refresh`,
  `host`, `shield`, `down`, `right`, `menu`, `close`, `info`. Supply accessible names on controls.
- `#screen` fills the scrolling main region without padding. Use `--gutter`
  horizontally, `--gap` between cards, `.panel`, `.muted`, `.mono`, `.sr-only`,
  and the Monochrome variables in `00-shell.css`. Text tones are adjusted for
  contrast; `--dim` is decorative only. Never put wire values into CSS, markup,
  attributes controlling resources, icon names or executable code. Use local SVG
  geometry with validated numeric inputs and keyboard alternatives.

## List pages

Give the route root class `paged-route`. Inside a height-constrained column,
create `Desktop.pager(list, ctx.signal, { label, limit, render, onTurn })`
once. Append `pages.footer` after the list. Use `--page-row` in CSS pixels on
the list; keep every direct row button that tall, with no margins or gaps.
Truncate only summaries, not the full text in details. The list owns the
remaining space after controls, banners and footer.

Call `pages.reset(count, index)` after filtering or replacing the result set.
With the default renderer append all bounded row buttons before reset. For
large sets such as Rules, `render(start, end)` builds only the visible slice
(end exclusive). Zero rows hides the footer; supply an empty state instead.
Use `pages.reveal(index)` before keyboard focus and on selection. The
observer keeps that anchor visible through resize and disconnects on abort.
`onTurn(start, end)` handles explicit page navigation only. Read cursors and
selection identity belong to the route, never the local page number. The
optional Rules limit is a maximum, not a guarantee of that many rows.

[Isolated visual QA](../../../tests/desktop-ui/README.md) is separate from
installed-window acceptance.
