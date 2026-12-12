# 0007. Scope: endpoint client only

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.2
- Supersedes: 0003

## Context

The first plan included a self-hosted fleet server, a web dashboard and
protobuf contracts so several machines could report to one place
(ADR-0003). On 2026-12-12 the owner clarified that this repository is the
client that runs on a desktop or in a CLI-only environment, and that the
central server was only an idea, not part of this project for now.

## Decision

- This repository builds the endpoint client only: agent daemon, sensors,
  engine, response, local store, `ctl` CLI, rules, packaging.
- Removed: `crates/server`, `web/`, `proto/`, `docs/architecture/FLEET.md`
  and the fleet phase of the tracker. The removed design stays readable in
  git history (commit `30368c9`).
- Local IPC between `ctl` and the agent: JSON lines over a unix socket.
  Message types live in `crates/common` with a schema version. No protobuf,
  no code generation.
- Alerts leave the host only through local outputs the operator configures:
  journald, a JSON lines file, webhooks, email, desktop notifications. These
  are also the integration points for any future central server or SIEM.
- No TypeScript in this repository.

## Alternatives considered

- **Keep the server as a later phase in this repository**: declined by the
  owner.
- **Protobuf for local IPC**: code generation and tooling cost without a
  network peer; JSON lines are easy to debug and to consume from scripts.

## Consequences

- Smaller scope; the MVP and v1 are single-host releases.
- Host isolation and tamper handling must work without a server: undo is local
  (`ctl`) or by timer, and last-gasp alerts go to remote outputs.
- A future server would be a separate project consuming the agent's outputs.
