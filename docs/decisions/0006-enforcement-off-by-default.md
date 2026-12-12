# 0006. Audit mode by default; automatic actions only for high confidence

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.1

## Context

Killing a process or quarantining a file by mistake can take down a
production server. Commercial products offer an audit level (detect without
remediation) and recommend a clean scan before real-time protection. Design:
[../architecture/RESPONSE.md](../architecture/RESPONSE.md).

## Decision

- Default mode is `audit` globally and for every rule.
- Automatic actions run only in `protect` mode, for alerts with `high`
  confidence (unless an operator lowers a rule's threshold explicitly), after
  allowlist, critical-process guard and rate-limit checks.
- No rule in the built-in pack ships with an automatic kill enabled.
- Every action is audited and, where possible, reversible.

## Alternatives considered

- **Protect by default** (consumer antivirus style): best protection on day
  one, but too risky on servers with unknown workloads.

## Consequences

- Safer rollout; operators tune allowlists in audit first.
- Out of the box the agent stops less; documentation must explain how and
  when to turn on `protect`.
