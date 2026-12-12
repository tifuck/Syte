# Session log

Newest entry first. One entry per session, written before the session ends.
Keep entries short; details belong in commits, research notes and ADRs.
When this file passes about 400 lines, move older entries to
`LOG-ARCHIVE-YYYY.md` in this directory.

Template:

```markdown
## YYYY-MM-DD: <task IDs> <short title>

- Branch(es): <branch> (merged | open)
- Done: what changed, in a few bullets
- Verified: commands run and results
- Not done / risks: what remains, what might break
- Next: the concrete next step for the following session
```

## 2026-12-12: P0-01 repository scaffold

- Branch(es): chore/P0-01-repo-scaffold (merged)
- Done: initialized git; wrote AGENTS.md (map, tracker rules, worktree
  workflow, multi-agent orchestration, open-source hygiene), README,
  CONTRIBUTING, CLAUDE.md pointer, .gitignore; PLAN.md; architecture drafts
  (overview, Linux sensors, detection, response, fleet, threat model);
  research notes (competitor survey, OS telemetry APIs); ADRs 0001 to 0006;
  tracker P0 to P10; open questions; README in every planned directory.
- Verified: hygiene pattern from AGENTS.md section 8 run on the staged diff,
  no hits; no code to build or test yet.
- Not done / risks: name and license undecided; aya CO-RE maturity not yet
  proven (P1-01 gate).
- Next: owner answers Q1 to Q5; then P0-04 (Cargo workspace) and P0-05
  (hygiene script), then the P1-01 spike.
