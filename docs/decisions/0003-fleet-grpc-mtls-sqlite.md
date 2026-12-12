# 0003. Fleet: single server binary, gRPC over mutual TLS, SQLite

- Status: Superseded by 0007
- Date: 2026-12-12
- Task: P0.1.1

## Context

Owners want several machines (starting around five) to report to one place
and to act on alerts from there. Existing open-source options either have
heavy server stacks or cover only one area. Design: `docs/architecture/FLEET.md` (removed by ADR-0007; see git history at commit `30368c9`).

## Decision

- One Rust server binary (`crates/server`) serving gRPC for agents and HTTPS
  for the API and web dashboard.
- Agents connect outbound over a long-lived bidirectional gRPC stream
  (tonic) with mutual TLS 1.3 (rustls) and an internal CA owned by the server.
- Enrollment with one-time tokens; agent-generated keys; CA pinning.
- SQLite by default; PostgreSQL later behind the same storage trait.
- Agent buffers to a local outbox and resumes by sequence number.
- **No remote shell or arbitrary command execution**, ever.

## Alternatives considered

- **HTTP/JSON polling**: simpler, but worse latency for commands and more
  overhead at scale.
- **Message broker (NATS, MQTT)**: another service to run for small fleets.
- **Reuse an existing manager (Wazuh, Fleet)**: ties us to their agent model
  and stack.

## Consequences

- Easy self-hosting: one binary plus one file database.
- Schema evolution through protobuf.
- The server is a high-value target; see THREAT-MODEL.md.
