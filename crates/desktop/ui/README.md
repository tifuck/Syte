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
`allowlist`, `response` (Response log), `rules`, `settings`. The bundled
modules register all ten. Only a shell without screen modules uses the
basic Overview, Alerts and Processes reads and missing-view explanations.
Never register a dummy render function.

`render(root, ctx)` may return a promise. The shell owns loading, failed status,
retry, stale and partial notices. Normal alert history limits belong with
Overview, Alerts and notifications. Read failures stay visible across routes.
Each successful refresh, route change and range
change **replaces** the contents of `root` and `ctx.tools` (top bar slot) and
aborts the previous `ctx.signal`. Treat inputs as read-only. Check
`ctx.signal.aborted` after every await **before** touching the shared nodes;
remove timers/listeners on abort. Uncaught render errors become a retry view.
Handle failures of individual optional reads locally so working regions remain
usable. No background polling, command execution or mutations in screens.
Network permits an explicit foreground-only **Follow traffic** read, one
at a time. Before the one-minute limit `Desktop.renewNetwork(ctx)` refreshes
the shell in place; a failed renewal or changed run stops Follow.

- `ctx.status`: validated status body. `Desktop.health(ctx.status)` shows
  the verdict and reasons from the bridge; absent `health_problems` means
  unavailable, not healthy. `Desktop.capabilityRows(list)` shows the reported
  requirements and probe details. Only `required: true` gets a marker.
  Overview and Settings use `agentCoverage` to show required and optional
  checks, requested versus running monitor settings and observed reasons.
  `last_success_age_s` dates a successful check, not an event. Missing ages
  are unknown. Distinguish the last verified write from store availability
  and cumulative losses. Show the last manual scan as complete only with
  consistent evidence for this boot and generation. A match can coexist with
  partial coverage, and a queued finding is not a committed alert. Disabled
  home and UDP workers have no counters at startup. Treat absence as unknown;
  Overview labels missing home counters **not reported (off by default)**.
  Cumulative TCP losses, shared queue drops and missed live checks are
  not current coverage. Stale or truncated summaries are unknown.
  `ctx.now`: snapshot epoch ms.
  `ctx.hours`: 1, 24 (default), 168 or 0 (all loaded); `ctx.from`: epoch ms
  or null. The Overview and Alerts selector filters retained records by
  last seen (fallback: event wall time), not counters or uptime. It also
  scopes text search, the badge and bell, but not exact ID lookups or the tray.
- `ctx.allAlerts`: up to 200 records in reverse change order. Alerts take
  priority over activity when the window fills. `ctx.alerts`: all retained
  records in range, including activity. `ctx.findings`: those in range without
  activity, for alert counts and review. Read changes oldest first using
  the last accepted opaque cursor, not a timestamp. Later rows replace
  earlier ones by alert ID. A host or boot change or lower uptime resets
  the window. Confirm the serving run after the list via `config.show` or
  another status read before accepting progress.
  Each refresh makes up to four attempts, continuing past full Activity-only
  pages while the 1.5 s catch-up budget lasts. An oversized page shrinks at
  the same cursor (100, 25, 6, 1); keep the reduced size until a short page.
  `ctx.partial` means the last page filled or a continuation failed. On
  `ctx.newerError`, keep the last good cursor and records. Stop automatic
  retries on an oversized single record, invalid page, refused cursor or
  cursor cycle. **Load newer alerts** retries the page. Ctrl+K →
  **Read alerts from start** resets a blocked continuation. `ctx.truncated`
  means rows were evicted.
  An initial read failure sets `ctx.alertError`; empty arrays do **not**
  mean zero alerts. There is no incident read on the
  [native bridge](../README.md#read-channel).
- Each row is `{id, title, rule, severity, activity, state, lastSeen, body}`.
  `activity` is a boolean computed from the original payload, not display text.
  It requires an exact, untruncated rule ID: `LNX-EXEC-0009` with `anomaly`,
  `low` confidence and `low` or `info` severity, or `fim:content-changed`
  with `integrity` and `info` severity. No other integrity record qualifies.
  `id` is `boot_id/event_id`; `state` is `open`, `reopened`, `acknowledged`
  or `unknown`.
  `lastSeen` is epoch ms. `body` is the original `AlertItem` (`body.alert` is
  the event, `body.alert.payload` is the finding). Do not equate unknown to open.
- For `LNX-C2-0002`, `LNX-C2-0003` and `LNX-PERSIST-0005`, Alerts leads
  with the timeline.
  Resolve citations in evidence order by host, boot and event ID, not by
  response order. The summary checks both process keys and the 60-second
  monotonic window. Missing or inconsistent steps warrant a warning, not
  reconstruction from a PID or filename.
- `ctx.selected`: null, or the selection passed to `Desktop.go(name, selection)`;
  use the full alert id for Alerts. Range changes clear selection. Navigation
  and command search work with the same route names. `Desktop.refresh()` rereads
  status, alerts and running settings. It refreshes after a minute when visible,
  deferring while a screen control or another dialog is in use. A failed
  status read hides the snapshot and shows Reconnect. The shell keeps the
  alert window in memory for recovery only on the same host and boot with
  nondecreasing uptime. Keep screen filters in module state across renders.
  `Desktop.announce(message)` updates the polite status region.
- `await Desktop.show(id)` returns `{alert, events}`: normalized row and raw
  `type: 'event'` lines (the event is in `.body`). Ctrl+K accepts an exact
  lowercase boot UUID and unpadded decimal event ID separated by `/`.
  Look up the ID even outside the loaded range without moving the window.
  A stored alert may be from an earlier boot. Recheck the serving run
  before showing the detail or `Not found`; a failed or oversized read
  is not a missing record. Do not offer acknowledgement outside the list.
  `await Desktop.processes()` returns a one-element array containing the
  CLI snapshot. Compare its boot id before joining records and display
  seeding, incomplete and truncated flags.
  Processes matches non-Activity rows in `ctx.allAlerts` on this host and boot,
  regardless of range. Suppress those joins on `ctx.newerError`. Both reads
  reject with `title` and `message`.
  A missing process API is not an empty inventory. Only `00-agent.js` talks to
  the native channel. The UI keeps four reads outstanding at most, ignores late
  replies and times out after 15 seconds per request.
- `await Desktop.rules({offset})` returns one rule page. Use zero then the
  returned `next_offset` until null. `await Desktop.config()` returns the
  same public configuration body used by the sidebar for this refresh. Both
  reject with `title` and `message` on failure, boot mismatch or a different
  `config.reloads` or `coverage.generation` value. Compare generation strings
  without converting to numbers, including across pages if the status counter
  is absent. The sidebar shows the effective mode and its dialog shows the
  configured mode only with a matching status counter.
  A stale rule or configuration publication clears the cached configuration
  and both routes until refresh; stale is not replaced by unrelated read
  failures, and a deferred refresh keeps it. Buttons explain modes; rule order
  and page size affect this window only.
  **Default: Off** describes inherited rule mode, not a pause in collection.
  Settings shows active rules, loaded overrides and the `preexec.configured`
  and `preexec.armed` flags separately. It shows Armed only for a complete
  pipeline with both flags at 1 and configured `protect`. No lab counters
  in a complete snapshot means unsupported, not disabled. Inconsistent flags
  give unknown.
  Rules shows `rule_health.ip_quality` separately from skipped local IOC
  files of all types. Missing counts mean not reported. The generation
  dates of loaded local IP lists are advisory, not an expiry policy.
- `await Desktop.network(args, previous)` reads a bounded `NetworkPage`.
  The `network.list` bridge operation runs `syte-ctl network` with
  `--json`, not a subcommand. It receives one bare body. Keep protocol,
  direction and process filters local: the CLI rejects them with `--json`.
  Pass `{}` for newest, or `{before: previous.next_before}` with the
  previous page's boot, generation, clock, scope, cursor and record keys.
  `limit` is optional (1–64). A failed continuation never commits a prefix.
  Validate scope independently of the sampled holder view. Use only the
  current page, expire names and address context locally and clear on abort,
  hidden document, errors, access loss or snapshot expiry. Empty and absent
  fields differ. Measurements are deltas in the current-run traffic window,
  not the raw counters in history. Expire traffic by interval end plus 60 s,
  records by their own retention and transient fields by their own clocks.
  Never aggregate history pages into the traffic window. Display optional
  `totals` as received, independent of `traffic`, the interval selector
  and history cursors. Keep unknown directions, callers and images distinct;
  omit totals when filtering on connection or operation direction.
- `await Desktop.networkImages()` returns sampled executable labels, keyed
  by PID@start and file ID within the verified boot. The native bridge
  projects `network.images` from observations without legacy traffic. Do
  not use a PID, image path or file ID alone as evidence of the caller.
- `await Desktop.citations(event, since, active)` searches one `alerts.list`
  batch for a citation; `await Desktop.incidents(alert, since, active)` reads
  one `incidents.list` batch and checks the `incidents.show` members. Pass
  the respective `next` cursor unchanged and check `active()` before another
  read. An event key is not an alert key. An incident ID is not proof of
  retained membership. Keep matches in their originating record, not the
  shell's Alerts window. See [Traffic & history](../README.md#network--traffic--history).
- `await Desktop.observations()` returns one validated sample body: arrays of
  `processes` and `sockets` (each socket has `connection` with `protocol`,
  `local` and optional `remote`), `gaps`, `socket_gaps`, `eligible`,
  `offered`, `stale`, `incomplete`, `observed_ns` and `age_ns`. Compare
  its `boot_id` with `ctx.status`; it rejects like other reads. Fewer offered
  than eligible, unread offered keys and either gap group mean partial
  coverage, never proof of absence. A missing method means unavailable.
  A refresh can return a cached sample. Show sample age, gaps and staleness
  separately from status. Files lists executable metadata per sampled process,
  so several rows can refer to one file. It is not a file event stream.
  Optional socket `tcp_state` requires TCP and `listen` exactly when
  `listening` is true. **Established** matches `established`; **Pending
  (SYN)** matches `syn_sent`, `syn_recv` and `new_syn_recv`. Neither
  includes UDP or unknown states. Older TCP listeners can still match
  **TCP listeners**. Never join holder states to alert evidence.
  Network → sample details → **Recent activity** reads `tcp_flows` and `udp_activity`
  independently of those holders. Each optional list is newest first,
  limited to 64. Omitted is not empty. Reject invalid state or time order,
  unpaired socket counters and malformed DNS names. Show status gaps and
  stale or partial results separately. A UDP pause can hide packets even
  with zero reported drops. No history row triggers an action.
  Network and Files details can show `session_leader`, `net_namespace`
  and `executable.package`. Join by full process key. These are a kernel
  session leader, the holder’s namespace and a path owner, not a login,
  the socket’s origin or proof of file integrity. The bridge accepts an
  optional boolean `executable.package_checksum` only with a package.
  Both views show `Matches`, `Differs` or `Unknown` for the dpkg checksum.
  An absent comparison means unknown, not a mismatch. A large executable
  may take several samples to check.
- `await Desktop.updateStatus()` reads [local update status](../../../docs/architecture/UPDATES.md#public-update-status),
  not the agent. Settings labels `current_version` **Last observed version**
  for every installation failure and **Installed version** otherwise.
  The recorded manifest and check time are separate. Only fixed download
  and installation reasons or a generic failure appear. Invalid or failed
  reads hide the fields, not the administrator commands. The page never
  checks for or installs a release.
- `Desktop.ackSupport()` resolves `available`, `missing`, `busy` or `absent`
  (no native channel). `Desktop.acknowledge(id, cursor, onState)` starts one
  native acknowledgement of the shown alert line and returns `{cancel, detach}`;
  `onState` gets the progress and outcome names of the [native channel](../README.md#acknowledgement-channel).
  Only Alerts uses it, for a current open or reopened non-Activity detail.
  The bundle does not install the helper. Keep the button disabled without
  `available`. Never retry; detach on abort to ignore late outcomes.
- Call `Desktop.markStale()` only when a reply you actually read has a
  different `boot_id` from `ctx.status` (the agent restarted between reads).
  It clears cached configuration, sets **Stale snapshot** on Settings and
  turns off connected indicators without retrying. A later failed read can
  add a **Last read** error but cannot clear that mark. A disconnect or
  alerts read failure takes precedence in the connection label. Refresh to
  replace the snapshot. A requested selection naming another boot or missing
  part of its key is not a snapshot mismatch: reject it in the screen without
  substituting a row, and leave the shell state alone.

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

## Response history

Response log and Quarantine read `actions.list` via `Desktop.actions`.
Quarantine filters each batch for quarantine and restore records, not
vault contents. A batch with no matches can still have an older batch.
Show the dry-run flag and outcome separately. `pending` means intent only;
`done` records a past result, not current state. The data excludes operator
identities, reasons and raw targets. Neither screen can preview, apply or
undo an action. A `block_exec` intent belongs in Response log, not
Quarantine; it has neither an alert link nor a recovery action.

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
