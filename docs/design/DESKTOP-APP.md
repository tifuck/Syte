# Desktop app design

Design spec for the Syte desktop app (ADR-0015). The app is built in phase
P10, after v1 (Q6). It is an unprivileged client of the agent's control
socket, like `ctl`: it reads state and sends the same requests, under the same
peer-credential roles (P1.4.4, P10.1.2). It holds no detection logic, and
closing it never affects protection (ADR-0016, P10.3.3). Desktop users
install one download that brings the app, the agent service and the session
helper and starts the service during install; opening the app only connects
to it (ADR-0017, P10.3.4). Uninstalling the app asks whether to also remove
the service or keep protection running (Q16, P10.3.5).

Reference: [mockup](mockups/desktop-app.html) and screenshots
([Overview](screenshots/overview.png),
[Alert detail](screenshots/alert-detail.png),
[Processes](screenshots/processes.png)).

## Identity

- Name: Syte, read as "sight". Lowercase `syte` for binaries, packages and
  paths (renamed in P0.1.3; name check in P0.1.12).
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
  command lines. Both SIL Open Font License 1.1.
- Sizes: 13 px body, 12 to 11.5 px secondary, 14 px top bar title, 20 to
  22 px screen headings. Tabular figures for numbers.
- Radius: 14 px cards, 8 to 10 px controls, full round for chips.
- Spacing: 4 px base; 16 px card padding; 20 to 24 px page padding.
- Motion only for live state: the host pulse and the pulse around alerting
  map cells. Both stop under `prefers-reduced-motion`.

## Layout

A three-pane console: a fixed 236 px sidebar, a top bar with the screen title,
command search (Ctrl K) and notifications, and the main view. The sidebar
holds the host switcher, navigation (Monitor: Overview, Alerts, Processes,
Network, Files; Respond: Quarantine, Allowlist, Response log; Configure:
Rules, Settings) and the response mode control (`off`, `audit`, `protect`;
ADR-0006). Reference size 1280x800.

Two elements come from the Hive concept: the hex process map and the attack
chain drawn as linked hex nodes.

## Screens and the data they need

Each element lists the core data it needs and the tasks that produce it. The
control-socket API for the app is P10.1.2.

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
| Alert list with filters (open, seen, all) | alerts with state and score | P3.2.1, P5.1.1 |
| Header tags: severity and score, state, mode note, id | alert record, current mode | P3.2.1, P4.1.1 |
| Actions: stop process tree, block address, allow, resolve | response requests through the guards; dry run in audit | P4.1.2, P4.2.1, P4.3.1, P3.2.3 |
| Attack chain: ancestors, flagged processes, children, network peer | lineage including exited processes, connections per process | P1.3.4, P2.2.1 |
| Timeline with millisecond times | incident events in order | P3.2.2 |
| Why it scored: contributions with points | score contributions per alert | P3.2.1, P6.6.1 |
| Facts: user, hash, technique | evidence fields, ATT&CK id | P3.2.1, P3.3.1 |

### Processes

| Element | Data | Tasks |
| --- | --- | --- |
| Live map grouped by service, filters (internet, new today, alerts) | process snapshot with unit, connections, first-seen | P1.3.4, P2.2.1, P3.6.1 |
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
  contrast at least WCAG AA for text.
