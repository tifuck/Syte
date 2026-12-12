# 0014. Progress tracking once the repository is public

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.9 (answers Q10)
- Amends: 0008

## Context

ADR-0008 records progress through commits on `main` in the main checkout.
Outside contributors cannot push to `main`, and a public repository should
require pull requests. The live tracker also produces many `progress:`
commits.

## Decision

- Maintainers and their agents keep tracking exactly as ADR-0008 and
  AGENTS.md section 5 describe.
- Outside contributors never edit `docs/progress/`. They open a pull request
  (or an issue first) that names a task ID. A maintainer claims the task for
  them, with owner `contributor:<handle> via PR #<n>`, keeps the task file
  current, and merges the pull request.
- `main` gets a ruleset that requires pull requests, with maintainers as
  bypass actors so their progress commits and reviewed local merges can
  still be pushed. GitHub repository rulesets support individual users as
  bypass actors
  (https://github.blog/changelog/2026-05-07-repository-rulesets-user-bypass-and-branch-renaming/).
- The volume of `progress:` commits is accepted;
  `git log --invert-grep --grep='^progress:'` hides them.

## Alternatives considered

- **Task status in GitHub issues**: not available offline to agents, not
  versioned with the code, and a second source of truth.
- **Squashing progress commits**: loses the live, timestamped record.

## Consequences

- AGENTS.md section 5 and CONTRIBUTING.md describe the outside-contributor
  path.
- The publishing task (P0.1.10) configures the ruleset and private
  vulnerability reporting.
