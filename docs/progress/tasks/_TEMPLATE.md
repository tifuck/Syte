# <ID> <title>

<!-- Copy to tasks/<ID>.md when claiming (AGENTS.md 5.4). Only the owner edits
this file, and only in the main checkout, with a progress commit after every
change. Timestamps: date -u +%Y-%m-%dT%H:%MZ -->

- State: active
- Owner: <agent label>
- Branch: <type>/<ID>-<slug>
- Needs: <task IDs, or none>
- Claimed: YYYY-MM-DDTHH:MMZ
- Last update: YYYY-MM-DDTHH:MMZ

<!-- State: active | paused | blocked | done | dropped. Owner is "none" while paused. -->

## Goal

What done means for this task, with acceptance criteria.

## Steps

- [~] 1. <first step>
- [ ] 2. <next step>
- [ ] 3. Merged to main (merge commit <hash>)

<!-- 3 to 8 steps. Tick a step only when it is verified and committed on the
branch, and name the commit: "- [x] 1. <step> (abc1234)". The step being
worked on is [~]. More than 8 steps: split the task in TRACKER.md. -->

## Where things live

- Code:
- Tests:
- Docs:

## Log

- YYYY-MM-DDTHH:MMZ <owner>: claimed; step plan written.

## Handoff

<!-- Fill in when pausing: exact state, the next action, known traps. -->
