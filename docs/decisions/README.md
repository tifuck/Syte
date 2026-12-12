# Architecture decision records (ADRs)

One file per decision: `NNNN-<title>.md`, numbered in order. An accepted ADR's
decision is never edited; a later ADR supersedes it, and the old one's status
changes to `Superseded by NNNN`. Small clarifications may be appended under
a `Notes` heading with a date.

## Index

- [0001](0001-language-rust.md) Rust for agent, CLI and server. Accepted.
- [0002](0002-linux-telemetry-ebpf-aya-fanotify.md) Linux telemetry: eBPF with aya, plus fanotify; no kernel modules. Accepted, gated by P1-01.
- [0003](0003-fleet-grpc-mtls-sqlite.md) Fleet: single server binary, gRPC over mutual TLS, SQLite, outbound agents, no remote shell. Accepted.
- [0004](0004-detection-content-formats.md) Detection content: YAML behavior rules, YARA-X, SHA-256 IOC lists, signed packs. Accepted.
- [0005](0005-git-worktree-and-tracker-workflow.md) Git worktrees in temp per agent; tracker as single status source. Accepted.
- [0006](0006-enforcement-off-by-default.md) Audit mode by default; automatic actions only for high confidence. Accepted.

## Template

```markdown
# NNNN. <Title>

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD
- Task: <tracker ID>

## Context

The problem and the forces at play. Link research notes.

## Decision

What we will do.

## Alternatives considered

Each option and why it lost.

## Consequences

What gets easier, what gets harder, follow-up tasks.
```
