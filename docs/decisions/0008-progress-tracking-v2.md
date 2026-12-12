# 0008. Progress tracking v2: live progress on main, per-task files

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.2
- Supersedes: 0005

## Context

ADR-0005 kept TRACKER.md and LOG.md inside branches. With several agents in
parallel, that fails in three ways:

1. A claim or a finished step is invisible to other agents until the branch
   merges, so two agents can start the same task.
2. A single `[~]` marker says nothing about how far a task is (30% or 99%),
   who has it, or where its work lives, so a second agent cannot continue it.
3. One shared LOG.md collects edits from every agent and conflicts.

The owner asked for progress that is recorded instantly, never deferred, and
broken down finely enough for clean pickup.

## Decision

- Hierarchy: phase (`P3`), sub-phase (`P3.2`), task (`P3.2.1`), steps inside
  the task file. Tasks are sized to one agent session and 3 to 8 steps.
- `docs/progress/TRACKER.md` is the index; `docs/progress/tasks/<ID>.md` is the
  live record of each started task (state, owner, branch, steps with commit
  hashes, where things live, log, handoff). LOG.md is removed.
- Progress files change **only on main**, in the main checkout, each update
  committed right away with `git commit -- <paths>` and a `progress:` subject.
  Branches never touch `docs/progress/`.
- Claim before work; one writer per task file; states `active`, `paused`,
  `blocked`, `done`, `dropped`; paused tasks are open for pickup on the same
  branch; `active` tasks without an update for 24 hours may be taken over.
- Subagents update their own task file directly on main after each step. The
  orchestrator merges each subagent branch straight into main as soon as it
  reports, and marks it done right away. No integration branch.
- One-time renumbering of all tracker IDs to the new scheme (mapping in
  `docs/progress/tasks/P0.1.2.md`). From here on IDs are permanent.

Procedures: [AGENTS.md](../../AGENTS.md) sections 5 to 7.

## Alternatives considered

- **Tracker inside branches (ADR-0005)**: claims and progress invisible until
  merge.
- **External issue tracker**: not available offline to every agent, not
  versioned with the code.
- **Lock files outside git**: invisible in history, lost on reboot.

## Consequences

- Any agent sees claims and step progress within seconds of them happening.
- `main` gets many small `progress:` commits; filter them with
  `git log --invert-grep --grep='^progress:'`.
- The main checkout is shared by all agents, so destructive git commands
  there are forbidden (AGENTS.md 5.3).
- A rare lost update between two agents editing TRACKER.md at the same moment
  is caught by re-reading before committing and checking after.
- A helper script (P0.2.6) and the hygiene check (P0.2.2) will automate the
  procedure and reject progress edits on branches.

## Notes

- 2026-12-12: ADR-0014 adds the path for outside contributors once the
  repository is public.
- 2026-12-12: ADR-0018 makes `scripts/progress.sh` the required path for
  every main-checkout write, serialized by one lock.
