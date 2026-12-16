# Desktop app design

P10 starts before v1 by owner request (2026-12-16). The unprivileged Rust
client uses GTK 3 and WebKitGTK 4.1 with a local, packaged UI. See
[ADR-0021](../decisions/0021-linux-desktop-runtime.md) for the bridge, runtime
and installer. The agent runs independently of the window (ADR-0016).
One desktop install brings the app, `ctl`, agent service and session helper;
CLI-only installs need none of the GUI components. Removing the app offers
to keep protection running; non-interactive removal keeps it (Q16, ADR-0017).

Reference: [mockup](mockups/desktop-app.html) and screenshots
([Overview](screenshots/overview.png),
[Alert detail](screenshots/alert-detail.png),
[Processes](screenshots/processes.png)).

## Identity

- Use `antimalware` and `antimalware-desktop` pending Q18. The name in
  ADR-0015 and the mockup is a design reference, not a release name.
- Logo: Watcher. Six outer dots (the sensors) on a hexagon around an open
  eye (the core): a ring with a pupil. 48 unit grid: outer dots r 4 at
  distance 14 from the center; eye ring r 6.6, stroke 2.4; pupil r 2.6. Files
  in [logo/](logo/).
- Status icon: the eye carries the state. Watching: same color as the dots.
  Alert: the eye turns red. Paused: the whole mark at 40% opacity.
- Minimum size: 16 px. Below 24 px use the mark without the app icon tile.

## Tokens (Monochrome)

Greys and white carry the interface. Color only marks state.

| Token | Value | Use |
| --- | --- | --- |
| `bg` | `#0D0D0E` | window background |
| `side` | `#0A0A0B` | sidebar |
| `panel` | `#141415` | cards |
| `raise` | `#1C1C1E` | selected rows, chips, bar tracks |
| `line` | `#28282B` | card borders, control borders |
| `line2` | `#1E1E20` | dividers inside cards |
| `text` | `#EDEDEE` | primary text, primary buttons, busy map cells |
| `muted` | `#8E8E93` | secondary text |
| `dim` | `#5F5F64` | tertiary text, idle states |
| `hi` | `#FF4F4F` | threats, high severity, destructive actions |
| `mid` | `#F2B33D` | medium severity, audit mode |
| `ok` | `#4ADE80` | healthy sensors and host status |

Soft fills for chips and tags mix the state color at 10 to 16% into the
background. A light theme can be added later from the same token names.

## Type and spacing

- Geist for text; Geist Mono for paths, hashes, addresses, process IDs and
  command lines. Both SIL Open Font License 1.1. Use local fonts only,
  with system sans-serif and monospace fallbacks. No Google Fonts requests.
- Sizes: 13 px body, 12 to 11.5 px secondary, 14 px top bar title, 20 to
  22 px screen headings. Tabular figures for numbers.
- Radius: 14 px cards, 8 to 10 px controls, full round for chips.
- Spacing: 4 px base; 16 px card padding; 20 to 24 px page padding.
- Motion only for live state: the host pulse and the pulse around alerting
  map cells. Both stop under `prefers-reduced-motion`.

## Layout

A three-pane console: a fixed 236 px sidebar, a top bar with the screen title,
command search (Ctrl K) and notifications, and the main view. The sidebar
shows the local host only, navigation (Monitor: Overview, Alerts, Processes,
Network, Files; Respond: Quarantine, Allowlist, Response log; Configure:
Rules, Settings) and the response mode control (`off`, `audit`, `protect`;
ADR-0006). Reference size 1280x800.

Two elements come from the Hive concept: the hex process map and the attack
chain drawn as linked hex nodes.

## Screens and the data they need

The tables are requirements, **not a list of live features**. Bind each
field to a supported [CLI JSON response](../../crates/ctl/README.md) through
the bounded Rust bridge. P10.1.2 covers gaps in the read API.

- Available reads at this decision: `status --json` for agent uptime, capabilities,
  sensor and pipeline counters; `alerts list`, `alerts show` and `alerts tail`
  with `--json` for records, available evidence and changes;
  `events tail --json` for observed events. A stream is not a historical
  query. Mark loss and coverage gaps.
- Process snapshots depend on P5.1.3. Do not infer a full process inventory
  from event tails or invent scores, rates, time series, groups or health.
  Show unavailable fields as such, not as zero, empty, healthy or protected.
  Distinguish an empty successful response from a failed or partial read.
- Network, Files, Quarantine, Allowlist, Response log, Rules and Settings
  need their own verified sources (P10.2.5 to P10.2.7). Label unavailable
  views and explain disabled actions. Never substitute the mockup's data.
  `alerts ack` is a change, not a read; even an existing CLI write needs the
  separate authorized mechanism before the GUI can offer it.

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
- In `audit` mode, action buttons explain that nothing is stopped
  automatically; manual actions follow the response design in
  `docs/architecture/RESPONSE.md`.
- The app shows the same names as `ctl` for alerts, modes and states.
- Keyboard: every screen works without a mouse; Ctrl K opens search.
- Accessibility: state is never shown by color alone (labels, icons, text);
  contrast at least WCAG AA for text. Use readable text tones instead of
  `dim` where needed. Provide keyboard-operable list equivalents for graphs,
  visible focus, accessible names and announced status changes.

## Visual acceptance

This is a **plan**, not a record of passing screenshots. P10.1.3 prepares
isolated capture; P10.2.8 reviews every reachable surface. Keep a manifest
of view, tab, overlay, state, input source and capture. Include new surfaces
as they appear. Mark missing cases unverified, not passed.

| Surface | Required coverage |
| --- | --- |
| Window and shell | Launch, local host details, each selected navigation item, command search (Ctrl K), results and no matches, notifications, mode selector and explanation for off, audit and protect, Watcher watching, alert and paused |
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
- Close and reopen the app, verify service continuity and catch-up, and
  check notifications after login. Validate the CLI-only installer separately
  without a display or GUI packages; it needs no screenshot.
