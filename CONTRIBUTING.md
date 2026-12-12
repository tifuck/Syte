# Contributing

The project is in the planning phase. The workflow below applies to humans and
AI agents alike; [AGENTS.md](AGENTS.md) sections 5 to 8 are the full reference.

## Workflow

1. Pick an available task in [docs/progress/TRACKER.md](docs/progress/TRACKER.md)
   and claim it on `main` before starting: marker `[~]`, a task file in
   `docs/progress/tasks/`, and a `progress:` commit.
2. Work in a git worktree on a branch named `<type>/<task-id>-<slug>`.
3. Commit each finished step on the branch, with the task ID first:
   `P1.3.1: emit exec events`. Right after each step, tick it in your task
   file on `main` with a `progress:` commit.
4. When done: merge with `--no-ff` (or open a pull request once the repository
   is public), then mark the task `[x]` right away.
5. Stopping early: commit everything, write the Handoff section, set the task
   to `paused` so someone else can continue it.

## Rules that matter most

- Progress files (`docs/progress/`) change only on `main`, never in a branch.
- No secrets, private keys, local paths, hostnames or internal IPs in any
  commit (AGENTS.md section 8).
- No malware samples in the repository, ever.
- Detection is on by default; automatic enforcement is not (ADR-0006).
- Privileged and enforcement tests run in disposable VMs.
- New technology or workflow choices need an ADR in `docs/decisions/`.

## Reporting security issues

Do not open public issues for vulnerabilities. A private reporting channel
will be set up before the repository is published (TRACKER P0.1.5).
