# Desktop app design

The unprivileged Rust client uses GTK 3 and WebKitGTK 4.1 with a local,
packaged UI. See [ADR-0021](../decisions/0021-linux-desktop-runtime.md) for
the bridge, runtime and installer. The window and agent run independently
(ADR-0016).
One desktop install brings the app, `ctl`, agent service and session helper;
CLI-only installs need none of the GUI components. Removing the app offers
to keep the agent running; unattended desktop removal keeps it unless
explicitly told otherwise (Q16, ADR-0017).

Design references only: [mockup](mockups/desktop-app.html) and its screenshots
([Overview](screenshots/overview.png),
[Alert detail](screenshots/alert-detail.png),
[Processes](screenshots/processes.png)). These three views use fictional
data. For the installed client, see the [desktop guide](../../crates/desktop/README.md)
and [coverage](../status/README.md#install-and-use-the-desktop).

## Identity

- Name: Syte (ADR-0015); binary `syte-desktop` (ADR-0023).
- Logo: Watcher. Six outer dots (the sensors) on a hexagon around an open
  eye (the core): a ring with a pupil. 48 unit grid: outer dots r 4 at
  distance 14 from the center; eye ring r 6.6, stroke 2.4; pupil r 2.6. Files
  in [logo/](logo/).
- Status icon: the eye carries the state. Watching: same color as the dots.
  Alert: the eye turns red. Limited: no pupil. Rule default off: the
  whole mark at 40% opacity, not a pause in monitoring. An alert or
  limited coverage takes precedence. See the
  [tray states](../../crates/ctl/README.md#status-indicator).
- Minimum size: 16 px. Below 24 px use the mark without the app icon tile.

## Tokens (Graphite)

A rounded graphite workspace floats on a near-black canvas. Primary buttons
are white; active filters use a neutral fill. Reserve red, amber and mint for status. Program
tiles derive their hue from the name; the hue carries no meaning.

| Token | Value | Use |
| --- | --- | --- |
| `bg` | `#131417` | window background |
| `side` | `#08090A` | sidebar |
| `panel` | `#1B1C20` | surfaces |
| `raise` | `#25262B` | hover surfaces |
| `picked` | `#303138` | selected records |
| `line` | `#2A2B31` | surface borders |
| `line2` | `#232429` | dividers |
| `edge` | `#3A3B43` | fields and dialogs |
| `text` | `#F6F6F8` | primary text and actions |
| `muted` | `#A3A4AE` | secondary text |
| `dim` | `#77849E` | decoration only |
| `accent` | `#8FB8FF` | links, active controls and focus |
| `tint` | `#2A2B31` | selected navigation and filters |
| `hi` | `#FF8A80` | high severity, attention |
| `mid` | `#FFC46B` | medium severity, warnings |
| `ok` | `#5FE3B0` | connected, not a protection guarantee |

Soft fills for the Overview banner and tags mix the state color at 10 to 16% into the
background. A light theme can be added later from the same token names.

## Type and spacing

- Geist or Inter for text; Geist Mono for paths, hashes, addresses, process IDs and
  command lines. All three use SIL Open Font License 1.1. Use local fonts only,
  with system sans-serif and monospace fallbacks. No Google Fonts requests.
- Sizes: 14 px body, 13 px controls and secondary text, 12 px column labels,
  16 px detail titles, 18 px route title and Overview heading. Use tabular
  figures for numbers.
- One density for every screen, set by tokens in `00-shell.css`: 32 px
  controls (`--control`), 36 px list rows (`--row`), 40 px expandable rows,
  30 px navigation rows and a 48 px toolbar. Coarse pointers get 44 px
  controls, list rows and navigation. Change the token, not one screen.
- A list row is one line with a hairline below it. It takes a second line
  (50 px) only where a narrow list would otherwise hide a field. Show a value
  in the row when it differs between records; leave the usual one to the title
  and details.
- Keep native select behavior but draw the same box and chevron across engines.
- Spacing: 12 to 24 px gutters, 12 px between panels, 12 px panel radius,
  8 px control radius. Icon buttons and page numbers have no resting fill.
  Select with neutral fill, not an edge stripe.
- Use short transitions for navigation, disclosures and dialogs; no transition
  delays input. Respect `prefers-reduced-motion` including while refreshing.

## Layout

**Sidebar and workspace.** Group Monitor (Overview, Alerts, Processes,
Network, Files), Respond (Quarantine, Allowlist, Response log) and Configure
(Rules, Settings) above device and response status. Mode explanations are not
switches (ADR-0006). The 208 px sidebar becomes 192 px below 1060 px, and a
drawer at 760 px or less or below 500 px tall. The toolbar holds the title,
command search (Ctrl K), applicable alert range, refresh and notifications.

Overview opens with a compact status banner tinted by alert and monitoring state.
Mint requires active monitoring, complete history and no open alerts. Up to
three open alerts follow as rows. Keep the last-seen chart, parent map and monitoring details one expansion
away. Settings shows a single line per group until opened. Show routine
history limits beside alerts, not as device-wide errors.

Lead with the program, finding, file or requested action. Keep exact IDs
and diagnostics available in details. Use plus and minus marks for
expandable sections, with visible labels and native keyboard behavior.

Alerts, Processes (List), Network, Files, Quarantine, Allowlist, Response log
and Rules reserve space for page controls outside the list. Fit complete rows
to the remaining height after toolbar, notices, filters and pager. Reflow
around the current row when resized. Previous, Next, direct page entry and
Page Up/Down move locally; agent cursors, load limits and batch navigation
are separate. Narrow inspectors replace the list; long evidence, identifiers
and diagnostic text remain available in a scrollable detail view.

## Screens and the data they need

The tables describe **design targets**, not the contents of the ten
sidebar screens. Bind each field to a supported
[CLI JSON response](../../crates/ctl/README.md) through the bounded
[read channel](../../crates/desktop/README.md#read-channel). The desktop
reads snapshots and pages, not CLI tails.

- Keep the scope visible. Overview groups observed processes by parent and
  plots retained alerts by last seen, not events per hour. The default
  24-hour range filters loaded records; it does not fetch a day's history.
  Alert detail follows one alert and its citations, not an incident.
  Ctrl K with a full alert ID opens that stored record even outside the
  loaded range. Keep the list position. Distinguish a missing ID from a
  failed or oversized read; do not skip records to get past a broken page.
- Overview and Settings separate required health checks, optional monitor
  settings and actual coverage. Show rule overrides and pre-exec arming
  separately. Distinguish a digest, a completed check, a queued finding
  and a committed alert. Keep losses visible after delivery recovers.
- Distinguish cached, stale, partial and failed reads from empty results.
  Do not infer health from connection state, invent scores or rates, or
  substitute mockup data. Files shows sampled process executables, not disk
  contents. Quarantine shows action history, not a vault inventory.
- The bundled client is read-only. **Respond** is a navigation group, not
  authorization. The actions in the tables are not controls in the bundle.
  Acknowledging an alert from the window requires a
  [separate helper](../../crates/desktop/README.md#acknowledgement-channel).

### Overview

| Element | Data | Tasks |
| --- | --- | --- |
| Status strip: host state, open alerts, uptime | agent status, alert counts | P1.4.4, P3.2.1 |
| Events rate, CPU, memory, dropped events, sparklines | pipeline counters, self-overhead samples | P1.4.2, P1.5.1 |
| Process map: running processes grouped by service, busy cells brighter, alert cells red | process table with cgroup or systemd unit, per-process activity, alert links | P1.3.4, P2.5.2, P3.2.1 |
| Needs review: score ring, title, process chain chips, actions | alert severity and score, lineage summary, remote address | P3.2.1, P6.6.1, P1.3.4 |
| Activity: events per hour by sensor, alert markers | hourly counts per sensor | P1.4.5 |
| Sensors: state, rate against normal, CPU budget | per-sensor state and rates, capability probe result | P1.4.3, P1.4.4 |

### Alert detail

| Element | Data | Tasks |
| --- | --- | --- |
| Alert list with filters (open, acknowledged, all) | alerts with state and score | P3.2.1, P5.1.1 |
| Header tags: severity and score, state, mode note, id | alert record, current mode | P3.2.1, P4.1.1 |
| Actions: stop process tree, block address, allow, resolve | response requests through the guards; dry run in audit | P4.1.2, P4.2.1, P4.3.1, P3.2.3 |
| Attack chain: ancestors, flagged processes, children, network peer | lineage including exited processes, connections per process | P1.3.4, P2.2.1 |
| Timeline with millisecond times | incident events in order | P3.2.2 |
| Why it scored: contributions with points | score contributions per alert | P3.2.1, P6.6.1 |
| Facts: user, hash, technique | evidence fields, ATT&CK id | P3.2.1, P3.3.1 |

### Processes

| Element | Data | Tasks |
| --- | --- | --- |
| Live map grouped by service, filters (internet, new today, alerts) | process snapshot with unit, connections, first-seen | P5.1.3, P1.3.4, P2.2.1, P3.6.1 |
| Inspector: user, parent, unit, binary, CPU and memory | process details | P1.3.1, P1.3.4 |
| Connections, children, files written | per-process connections, children, file events | P2.2.1, P2.1.2 |
| Actions: stop, open alert, allow | response requests | P4.2.1, P3.2.3 |

## Rules for the build (P10)

- Every action goes through the agent and its guards (ADR-0006); the app
  never signals processes or edits files itself.
- Any proposed action controls must explain that `audit` does not stop
  anything automatically; manual actions follow the response design in
  `docs/architecture/RESPONSE.md`.
- The app shows the same names as `ctl` for alerts, modes and states.
- Keyboard: every screen works without a mouse; Ctrl K opens search.
- Accessibility: state is never shown by color alone (labels, icons, text);
  contrast at least WCAG AA for text. Use readable text tones instead of
  `dim` where needed. Provide keyboard-operable list equivalents for graphs,
  visible focus, accessible names and announced status changes.

## Visual acceptance

This is a **plan**, not a record of passing screenshots. Separate
[synthetic UI checks](../../tests/desktop-ui/README.md) from
[installed-window checks](../../tests/desktop/README.md#installed-ubuntu-desktop-acceptance-p1036).
Keep a manifest of view, tab, overlay, state, input source and capture.
Mark missing cases unverified, not passed.

| Surface | Required coverage |
| --- | --- |
| Window and shell | Launch, local host details, each selected navigation item, command search (Ctrl K), results and no matches, notification ID lookup, mode definitions for off, audit and protect, Watcher watching, alert, limited, default off, stale and unavailable |
| Overview | Status, counters, map legend and cell selection, review cards, time range, activity markers, sensor detail and degraded coverage |
| Alerts | List filters, open, acknowledged, reopened and unknown states; detail header, Summary, Process tree, Timeline, Raw event, graph selections, evidence, missing events, score and actions |
| Processes | Search, grouping and each filter; map and accessible list, selection, inspector, connections, children, files, exited or vanished process and linked alert |
| Network and Files | Each list, source and coverage, filter, selected record, detail and partial results |
| Quarantine, Allowlist and Response log | Each list and detail, available action forms, validation, confirmation, refusal and recorded outcome |
| Rules and Settings | Active generation, errors, preferences, changed, saved, rejected and read-only settings |
| Overlays and integration | Each menu, popover, tooltip, dialog, drawer, banner and toast; authentication request, cancellation and denial; launcher, tray, notifications, install and uninstall choices |

- Exercise initial loading, populated, empty, filtered, stale, truncated,
  permission denied, agent stopped, incompatible, busy, timed out, reconnect
  and recovery states wherever applicable. Check hover, focus, selected,
  disabled, pending, success and failure, including keyboard dismissal and
  focus return. Label isolated fixtures; **live** requires a matching agent
  and CLI observation. Never capture secrets or authentication input.
- On a clean disposable **Ubuntu Desktop** guest, install and launch the
  real client from its desktop entry as an ordinary user. Capture actual
  GTK/WebKit windows on native Wayland and X11 sessions, recording the GDK
  backend, release, runtime versions, build, scale and dimensions. XWayland
  is not native Wayland. A virtual X11 run alone is not desktop acceptance.
  Repeat on Arch and CentOS Stream before claiming desktop support there.
- Compare at 1280x800, the smallest supported window and enlarged text/HiDPI.
  Inspect every string, long paths, IDs and non-ASCII text for clipping,
  overlap, unreadable truncation and broken wrapping. Check scroll reach,
  contrast, reduced motion, screen-reader order and keyboard-only operation.
  Fix defects and recapture the same cases. Store sanitized evidence outside
  the reference PNGs; note untested combinations explicitly.
- At 450 × 300, wheel over the Overview toolbar, then over the content.
  Only the latter should scroll `#main`. Keep navigation visible and the
  document fixed. Check End reaches the last panel and Home returns to
  the top without taking keys from the range selector.
- Close and reopen the app, verify service continuity and catch-up, and
  check notifications after login. Validate the CLI-only installer separately
  without a display or GUI packages; it needs no screenshot.
