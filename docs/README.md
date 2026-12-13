# Documentation index

Start with [../AGENTS.md](../AGENTS.md) for workflow rules and the repository map.

## Plan and progress

- [PLAN.md](PLAN.md): vision, scope, features, platforms, budgets, roadmap.
- [progress/TRACKER.md](progress/TRACKER.md): index of phases, sub-phases and tasks with status.
- [progress/tasks/](progress/tasks/): one live file per started task (state, steps, log, handoff); [template](progress/tasks/_TEMPLATE.md).
- [progress/OPEN-QUESTIONS.md](progress/OPEN-QUESTIONS.md): decisions the owner must make.

Progress files change only on `main` (AGENTS.md section 5). Read them in the
main checkout, not in a worktree.

## Architecture (how it works)

- [architecture/OVERVIEW.md](architecture/OVERVIEW.md): components, data flow, event model, IPC, storage.
- [architecture/LINUX-SENSORS.md](architecture/LINUX-SENSORS.md): Linux telemetry sources and fallbacks.
- [architecture/DETECTION.md](architecture/DETECTION.md): rules, FIM, scanning, detection catalog.
- [architecture/RULES.md](architecture/RULES.md): behavior rule format v1 specification (fields, operators, sequences, limits).
- [architecture/FIM-WATCHLISTS.md](architecture/FIM-WATCHLISTS.md): FIM watchlist format v1 (entries, classes, path patterns, writers, watch roots, overrides, limits).
- [architecture/IOC-LISTS.md](architecture/IOC-LISTS.md): IOC list format v1 (SHA-256 and IP lists, header, licences, limits, matching).
- [architecture/PACKS.md](architecture/PACKS.md): detection content pack format v1 (manifest, inventory, pack versions, replace or refuse, loading sequence).
- [architecture/ALLOWLISTS.md](architecture/ALLOWLISTS.md): allowlist entries (scopes, encoding, matching, expiry, limits, audit).
- [architecture/INCIDENTS.md](architecture/INCIDENTS.md): incidents (grouping keys, lifecycle, severity, limits, storage).
- [architecture/RESPONSE.md](architecture/RESPONSE.md): modes, actions, safety guards.
- [architecture/THREAT-MODEL.md](architecture/THREAT-MODEL.md): attacks on the agent itself.

## Design (how it looks)

- [design/README.md](design/README.md): name, logo, palette and the desktop app design (ADR-0015).
- [design/DESKTOP-APP.md](design/DESKTOP-APP.md): design spec and the data each screen needs.

## Decisions (why it works that way)

- [decisions/README.md](decisions/README.md): ADR index and template.

## Research (what we learned, with sources)

- [research/README.md](research/README.md): research index and template.
