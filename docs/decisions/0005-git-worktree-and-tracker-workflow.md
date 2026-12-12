# 0005. Git worktrees in temp per agent; tracker as single status source

- Status: Superseded by 0008
- Date: 2026-12-12
- Task: P0.1.1

## Context

Many sessions, often several AI agents in parallel (one orchestrator with
subagents), will work on this repository over a long time. They must not
overwrite each other's work, and every session must know exactly what is
done, in progress and blocked. The repository will be published, so nothing
private may enter history.

## Decision

- Git for everything. `main` is the default branch.
- The main checkout stays clean; only merges happen there.
- Every agent, orchestrator or subagent, works in its own git worktree under
  a temp directory, on its own branch `<type>/<task-id>-<slug>`.
- Subagent worktrees branch from the orchestrator's integration branch. The
  orchestrator reviews and merges each subagent branch, then immediately marks
  the task done in `docs/progress/TRACKER.md`.
- Subagents never edit TRACKER.md or LOG.md (avoids conflicts).
- `docs/progress/TRACKER.md` is the only place for task status; agents update
  it by hand as soon as each step is verified.
- `docs/progress/LOG.md` holds per-session handoff notes.
- Hygiene check before every commit (AGENTS.md section 8).

Full procedure: [../../AGENTS.md](../../AGENTS.md) sections 5 to 8.

## Alternatives considered

- **Branches in one shared checkout**: agents switching branches in one
  directory clobber each other's working trees.
- **Issue tracker only**: not available offline to every agent and not
  versioned with the code.

## Consequences

- Parallel agents are isolated; merges are explicit and reviewed.
- Temp worktrees are lost on reboot if uncommitted, so agents commit often.
- The orchestrator carries the merge and tracker workload.
