# 0024. Keep implementation status in two files reviewed with the code

- Status: Accepted
- Date: 2026-12-18
- Supersedes: ADR-0008, ADR-0014 and ADR-0018 for progress tracking and handoff

## Context

Separate progress commits stopped tracking changes once work moved to pull
requests. Task logs described branches as well as shipped behavior, and
some completed tasks covered only the underlying API or a read-only view.

## Decision

Use one directory, [docs/status](../status/README.md):

- `README.md` describes what works on `main`, including the limits of what
  users can actually do. A release tag names a separate snapshot.
- `REMAINING.md` lists the unfinished work in implementation order. Keep
  the existing task IDs so design references and Git history stay useful.
  For a partial feature, describe only the missing part here.

Change these files with the implementation in the same pull request. Review
and merge through GitHub; do not write task logs on `main`. The plan records
intent, ADRs record decisions, and tests and PRs record verification. Neither
branch names nor an open question list are a source of feature status.

## Consequences

The old tracker, questions and task handoffs remain in Git history (for
example `git show v0.1.2:docs/progress/TRACKER.md`). The legacy helper and
template are test fixtures, not a second workflow. Hygiene still scans new
status text, permits removal of the obsolete tree as a whole and rejects
reintroducing it on a branch. Existing review and security policies stand.
