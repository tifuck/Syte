# 0015. Product name, logo and desktop app design

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.11 (answers Q1)

## Context

The project ran under the working name `antimalware` (Q1). On 2026-12-12 the
owner reviewed several rounds of name, logo and interface proposals and chose
one direction. Q6 already decided that no GUI or tray app ships before v1, so
the design is recorded now and built later; recording it early lets the data
model and control API carry what the screens need.

## Decision

- **Name: Syte**, read as "sight". Lowercase `syte` for binaries, packages
  and paths once P0.1.3 renames the project. A quick web search on
  2026-12-12 found no security product with this name; Syte is also the name
  of a visual-search company (https://www.syte.ai/), so a trademark and
  availability check (P0.1.12) must pass before publishing.
- **Logo: Watcher.** Seven lights on a hexagon: six outer dots (the sensors)
  around an open eye (the core): a ring with a pupil. Drawn on a 48 unit grid;
  source files in `docs/design/logo/`. The tray icon shows state through the
  eye's color: watching, alert, paused.
- **Palette: Monochrome.** Greys and white only; color is reserved for state:
  red for threats and high severity, amber for medium and audit mode, green
  for healthy. Tokens in `docs/design/DESKTOP-APP.md`.
- **Type:** Geist for text, Geist Mono for paths, hashes, addresses and
  process IDs (both SIL Open Font License 1.1).
- **Layout: Console with Hive.** A three-pane console (sidebar, main view,
  detail) with two visual elements from the Hive concept: a live hex map of
  running processes grouped by service, and the attack chain drawn as linked
  hex nodes. Three reference screens: Overview, Alert detail, Processes.
- **Reference:** `docs/design/mockups/desktop-app.html` (a static design
  mockup, not product code) and PNG screenshots of each screen.

## Alternatives considered

- **Names:** the owner rejected Ocelli, Vigil, Hale, Picket, Pleiad, Umbel,
  Hexis, Eyrie, Eyeward, Eyx and Eyas. Many shorter "eye" names were already
  used by security products (for example Eyewall, Eyon, Eyelet, Eyry, Kai,
  Gaze, Lyte) and were not offered.
- **Logos:** seven variations of the seven-light mark (original dots, rings,
  honeycomb, orbit, linked, badge, cell); the owner chose Watcher.
- **Palettes:** graphite with blue, carbon with mint, and a light theme; the
  owner chose Monochrome. A light theme can follow later from the same
  tokens.
- **Layouts:** a light summary-first layout, a GNOME-native (libadwaita)
  layout and a full "Hive" map layout; the owner chose the console with Hive
  elements mixed in.

## Consequences

- P0.1.3 can rename the project; P0.1.12 checks the name before publishing
  (P0.1.10 needs it). If the check fails, a new ADR supersedes the name part
  of this one.
- The desktop app is planned as phase P10, after v1, as an unprivileged
  client of the control socket (P10.1.2), like `ctl`.
- The screens need data the core must produce: process lineage and exited
  process retention (P1.3.4), alert evidence and score contributions
  (P3.2.1, P6.6.1), incident timelines (P3.2.2), sensor rates and overhead
  (P1.4.4), response modes and guards (P4.1.1, P4.1.2).
  `docs/design/DESKTOP-APP.md` maps each screen element to its tasks.
- The GUI toolkit is chosen in P10.1.1. ADR-0001 (Rust) and ADR-0007 (no
  TypeScript) apply, so a web-frontend toolkit needs its own ADR.
- The app and the CLI use the same names for screens, states and the response
  modes `off`, `audit` and `protect` (ADR-0006, P4.1.1).
