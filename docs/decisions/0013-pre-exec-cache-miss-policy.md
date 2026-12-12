# 0013. Pre-execution decision on a verdict cache miss

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.9 (answers Q13)

## Context

Pre-execution blocking uses fanotify `FAN_OPEN_EXEC_PERM`. The kernel holds
the exec until the agent answers and has no timeout of its own (research
note 2026-12-12-plan-review.md). A cached verdict answers within the 5 ms
budget (PLAN.md section 8). A file never seen before has no verdict: allowing
it at once never blocks the first run of a dropped payload; scanning it fully
first makes exec latency unbounded.

## Decision

- `audit` mode: never hold an exec. Allow at once and scan in the background.
- `protect` mode with pre-exec blocking enabled, on a cache miss: hold the
  exec while the responder computes SHA-256 and looks it up in the IOC set,
  for files up to a size cap (default 64 MiB), within a budget (default
  100 ms, configurable from 0 to 250 ms).
  - Known bad: deny.
  - Clean hash, timeout or larger file: allow (fail open), finish the full
    scan in the background, then act after the fact (alert, and kill or
    quarantine as the rule says).
- YARA-X never runs in the exec path; only the hash lookup does.
- Most execs hit the cache: write-close scans (P3.3.3) and the startup scan
  of running binaries (P3.3.5) warm it.

## Alternatives considered

- **Always allow on a miss**: zero added latency, but the first run of a new
  payload is never blocked, which defeats pre-execution blocking.
- **Full scan before allowing**: unbounded latency; a large or crafted file
  could stall execs.

## Consequences

- PLAN.md budget: a cache-miss exec in `protect` mode waits at most the
  configured budget.
- P2.1.7 and P4.2.3 implement it; P1.5.1 and P6.4.1 measure it.
