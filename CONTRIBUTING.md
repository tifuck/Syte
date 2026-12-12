# Contributing

The project is in early development. The workflow below applies to humans and
AI agents alike; [AGENTS.md](AGENTS.md) sections 5 to 8 are the full reference,
and section 10 lists the build, test, lint and run commands.
Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Workflow

1. Pick an available task in [docs/progress/TRACKER.md](docs/progress/TRACKER.md)
   and claim it on `main` before starting with `sh scripts/progress.sh claim`:
   marker `[~]`, a task file in `docs/progress/tasks/`, and a `progress:`
   commit.
2. Work in a git worktree on a branch named `<type>/<task-id>-<slug>`.
3. Commit each finished step on the branch, with the task ID first:
   `P1.3.1: emit exec events`. Right after each step, tick it in your task
   file on `main` with `sh scripts/progress.sh step`.
4. When done: `sh scripts/progress.sh merge` merges with `--no-ff` and marks
   the task `[x]` (or open a pull request once the repository is public).
5. Stopping early: commit everything, then `sh scripts/progress.sh pause`
   writes the Handoff and sets the task to `paused` so someone else can
   continue it.

## Outside contributors

Once the repository is public, open a pull request (or an issue first) that
names the task ID from the tracker. Do not edit `docs/progress/`: a
maintainer claims the task for you and keeps its progress current
([ADR-0014](docs/decisions/0014-tracking-with-outside-contributors.md)).

## Rules that matter most

- Progress files (`docs/progress/`) change only on `main`, never in a branch,
  and only through `scripts/progress.sh` (ADR-0018).
- No secrets, private keys, local paths, hostnames or internal IPs in any
  commit (AGENTS.md section 8). Run `sh scripts/check-hygiene.sh` before
  every commit.
- No malware samples in the repository, ever.
- Detection is on by default; automatic enforcement is not (ADR-0006).
- Privileged and enforcement tests run in disposable VMs.
- New technology or workflow choices need an ADR in `docs/decisions/`.

## License

Contributions are accepted under the project licenses: `MIT OR Apache-2.0`,
and `MIT OR GPL-2.0-only` for `crates/sensor-linux-ebpf`
([ADR-0009](docs/decisions/0009-licensing.md)).

## Reporting security issues

Do not open public issues for vulnerabilities. Use GitHub private
vulnerability reporting ("Report a vulnerability" on the repository's
Security tab), as described in [SECURITY.md](SECURITY.md).
