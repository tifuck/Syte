# 0018. Progress helper script with one lock on the main checkout

- Status: Accepted
- Date: 2026-12-12
- Task: P0.2.6
- Amends: 0008

## Context

ADR-0008 has every agent write progress commits and merges in one shared
main checkout. Done by hand, these writes race:

1. Progress commits and merges share one index. "git pull and git merge will
   also abort if there are any changes registered in the index relative to
   the HEAD commit" ([research note](../research/2026-12-12-plan-review.md),
   "git merge and a staged index"). A claim that stages a new task file while
   a merge starts makes the merge abort.
2. Two agents editing TRACKER.md at the same moment can lose an update, or
   one commit takes the other's edit along. ADR-0008 only catches this by
   re-reading before committing and checking after.
3. Two `git commit` runs at once fail on `index.lock`, and the manual retry
   rules in AGENTS.md 5.3 leave the outcome to each agent.

PLAN.md section 10 names this risk and asks for one lock that serializes
every main-checkout write before agents work in parallel.

## Decision

- **One script is the required path.** `scripts/progress.sh` (POSIX sh, git,
  coreutils, awk, sed, grep and `flock(1)` from util-linux) performs every
  write in the main checkout: progress commits and merges. The manual
  procedure in AGENTS.md stays only as the documented fallback when the
  script cannot run.
- **Where it works.** It may be called from any worktree or the main
  checkout. It finds the main checkout as the first entry of
  `git worktree list --porcelain` and does all its work there, and only while
  the main checkout is on `main` with no merge in progress.
- **One lock.** An exclusive `flock` on `progress.lock` in the main
  checkout's git directory (`git rev-parse --git-common-dir`). Every command
  takes it before reading any progress file and holds it until it exits,
  including the whole of `merge` and the `done` that follows it. The wait is
  bounded (`PROGRESS_LOCK_TIMEOUT` seconds, default 120); on timeout the
  script fails with a clear message and changes nothing. Git commands that
  may start background work run with the lock descriptor closed, so no
  child keeps the lock after the script exits.
- **Commands.**
  - `claim <ID>`: open task (`[ ]`, every `Needs` task `[x]`, no task file
    yet): tracker marker to `[~]` with the task link, task file from
    `_TEMPLATE.md` with title, branch, owner, needs, timestamps, the goal
    from stdin and 2 to 7 `--step` options; `Merged to main` is added as the
    last step. Paused task (`[~]` and state `paused`): pick-up, state
    `active`, new owner, log "picked up". Subjects `progress: <ID> claim` and
    `progress: <ID> picked up`.
  - `step <ID> <n> <commit>`: the commit must be on the task branch and not
    yet on `main`; ticks step n with its short hash, marks the next open step
    `[~]`. Refuses a ticked step and the last step.
  - `pause <ID>`: handoff text from stdin, state `paused`, owner `none`.
  - `merge <ID>`: checks that every step but the last is ticked, the branch
    does not change `docs/progress/`, and the main checkout has nothing
    staged; runs `git merge --no-ff`; on conflict runs `git merge --abort`
    and fails with the AGENTS.md 5.4 instruction; on success runs `done`.
  - `done <ID> [<merge-commit>]`: ticks the last step with the merge commit,
    state `done`, tracker `[x]` in the documented done format (the `Needs`
    clause is dropped). Used by `merge`; alone it is the recovery path.
  - `log <ID> <text>` and `commit <message> <path>...`: the escape hatch for
    everything else (log-only notes, "ready for merge", blocked, new tracker
    tasks, open questions). `commit` takes only paths under
    `docs/progress/` and a `progress:` subject, and commits edits the caller
    made just before.
- **Edits.** Inside the lock the script re-reads each file and makes
  exact-line edits; a line that is missing or changed shape fails the
  command before anything is committed. A file it is about to edit must
  have no uncommitted changes, so a commit never takes another writer's
  edit along. Timestamps are `date -u +%Y-%m-%dT%H:%MZ`. The agent label
  comes from `--agent` or `PROGRESS_AGENT`; there is no default, so no
  username or hostname leaks.
- **Commit and verification.** Each commit is
  `git commit -m <subject> -- <paths>` naming only the files changed, after
  `git add` for new files (AGENTS.md 5.3), preceded by
  `sh scripts/check-hygiene.sh --progress` from the main checkout. A failed
  check or commit restores the files from copies taken before editing and
  unstages and removes files the run created; the script never runs
  `stash`, `reset`, `checkout` or `clean`. After the commit it checks that
  HEAD's subject matches, that the commit changes exactly the named files,
  and that each intended line is in HEAD's version of its file.
- **Roles.** Subagents use `step`, `pause`, `log` and `commit` on their own
  task file only. `claim`, `merge`, `done` and tracker edits are
  orchestrator actions (AGENTS.md section 7). The script cannot tell callers
  apart; the rule is documented, not enforced.

## Alternatives considered

- **Manual procedure with retry rules (ADR-0008 as is)**: leaves the races
  above to each agent's care; a merge can still start against a staged
  index.
- **A lock file created with `mkdir` or `set -o noclobber`, without
  `flock`**: a crashed holder leaves a stale lock that needs a manual
  cleanup rule; `flock` is released by the kernel when the process exits.
- **Progress in a separate bare repository or an orphan branch**: removes
  index sharing with merges, but progress would no longer live on `main`
  next to the code, which ADR-0008 chose, and every agent would need a
  second checkout.

## Consequences

- Parallel agents no longer lose tracker updates or hit `index.lock` in the
  main checkout, and a merge never runs while a progress commit is in
  flight.
- Every main-checkout write waits for the lock; a hung run blocks the others
  until the timeout, which then fails loudly.
- The scripts need `flock(1)` from util-linux, standard on supported Linux
  distributions (ADR-0011).
- AGENTS.md sections 5.3, 5.4 and 7, CONTRIBUTING.md and `scripts/README.md`
  show the script per procedure. Steps the script does not cover (creating
  and removing worktrees, the phase line) stay manual.
- Tests: `scripts/tests/progress-test.sh` in throwaway repositories,
  including parallel writers.
