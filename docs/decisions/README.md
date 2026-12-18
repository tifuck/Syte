# Architecture decision records (ADRs)

One file per decision: `NNNN-<title>.md`, numbered in order. An accepted ADR's
decision is never changed; a later ADR supersedes it, and the old one's status
changes to `Superseded by NNNN`. Small clarifications and updated task-ID
pointers may be added under a dated `Notes` heading.

## Index

- [0001](0001-language-rust.md) Rust for agent and CLI. Accepted (see its notes).
- [0002](0002-linux-telemetry-ebpf-aya-fanotify.md) Linux telemetry: eBPF with aya, plus fanotify; no kernel modules. Accepted, gated by P1.1.2.
- [0003](0003-fleet-grpc-mtls-sqlite.md) Fleet server with gRPC over mutual TLS. Superseded by 0007.
- [0004](0004-detection-content-formats.md) Detection content: YAML behavior rules, YARA-X, SHA-256 IOC lists, signed packs. Accepted.
- [0005](0005-git-worktree-and-tracker-workflow.md) Git worktrees per agent; tracker in branches. Superseded by 0008.
- [0006](0006-enforcement-off-by-default.md) Audit mode by default; automatic actions only for high confidence. Accepted.
- [0007](0007-client-only-scope.md) Scope: endpoint client only; local IPC as JSON lines. Accepted.
- [0008](0008-progress-tracking-v2.md) Progress tracking v2: live progress on main, per-task files. Superseded for tracking by 0024.
- [0009](0009-licensing.md) Licensing: `MIT OR Apache-2.0`; eBPF crate `MIT OR GPL-2.0-only`; detection content policy. Accepted.
- [0010](0010-ebpf-core-c-shims.md) eBPF CO-RE reads through small C shims. Accepted, gated by P1.1.2.
- [0011](0011-linux-support-floor-and-systemd.md) Linux support floor (kernel 5.14+ with BTF) and systemd requirement. Accepted.
- [0012](0012-rule-pack-distribution-and-signing.md) Rule-pack distribution (release assets) and Ed25519 signing. Accepted.
- [0013](0013-pre-exec-cache-miss-policy.md) Pre-execution decision on a verdict cache miss. Accepted.
- [0014](0014-tracking-with-outside-contributors.md) Progress tracking once the repository is public. Superseded for tracking by 0024.
- [0015](0015-brand-and-desktop-app-design.md) Product name Syte, Watcher logo, Monochrome palette, desktop app design. Accepted.
- [0016](0016-always-on-service-and-clients.md) Always-on agent service; CLI, desktop app and session helper are clients. Accepted.
- [0017](0017-one-install-for-desktop-users.md) One install for desktop users: app, service and session helper together. Accepted.
- [0018](0018-progress-helper-script-and-lock.md) Progress helper script with one lock on the main checkout. Superseded for tracking by 0024.
- [0019](0019-vm-test-runner-sh-qemu-cloud-init.md) VM test runner: a POSIX sh script around QEMU and cloud-init. Accepted.
- [0020](0020-agent-io-model-poll-reactor.md) Agent I/O model: one poll-based thread for the control socket, no async runtime. Accepted.
- [0021](0021-linux-desktop-runtime.md) Linux GUI before v1: GTK 3, WebKitGTK 4.1 and the unprivileged local CLI bridge. Accepted.
- [0022](0022-desktop-ack-helper.md) Separately supervised desktop-only helper for one authorized alert acknowledgement. Proposed.
- [0023](0023-rename-to-syte.md) Rename from the working name `antimalware` to Syte: crates, binaries, paths, units, bus names. Accepted.
- [0024](0024-implementation-status.md) Implementation status in two reviewed documents. Accepted.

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
