# Contributing

The project is in the planning phase. The workflow below applies to humans and
AI agents alike; [AGENTS.md](AGENTS.md) is the full reference.

## Workflow

1. Pick a task from [docs/progress/TRACKER.md](docs/progress/TRACKER.md) and
   mark it `[~]`.
2. Work in a git worktree on a branch named `<type>/<task-id>-<slug>`
   (AGENTS.md section 6).
3. Commit small steps with the task ID first: `P1-03: emit exec events`.
4. Mark the task `[x]` in TRACKER.md as soon as it is done and verified.
5. Open a pull request (once the repository is public) or merge with
   `--no-ff` locally.

## Rules that matter most

- No secrets, private keys, local paths, hostnames or internal IPs in any
  commit (AGENTS.md section 8).
- No malware samples in the repository, ever.
- Detection is on by default; automatic enforcement is not (ADR-0006).
- Privileged and enforcement tests run in disposable VMs.
- New technology or workflow choices need an ADR in `docs/decisions/`.

## Reporting security issues

Do not open public issues for vulnerabilities. A private reporting channel
will be set up before the repository is published (TRACKER P0-08).
