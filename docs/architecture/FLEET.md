# Fleet server

Status: design draft (P0). Decision: ADR-0003.

## Goal

Install the agent on several machines (5 or 500), point them at one
self-hosted server, and see every alert, host health issue and report in one
place, from a web dashboard or the CLI. Agents keep full protection when the
server is down.

## Shape

- One server binary (`crates/server`): gRPC endpoint for agents, HTTPS API
  and web dashboard for people, background jobs for notifications and
  retention.
- Storage: SQLite by default (enough for small fleets); PostgreSQL later.
- Deployment: systemd unit or container. Can sit behind a reverse proxy only
  if TLS passthrough keeps mutual TLS intact.

## Connections

- Agents connect **outbound** to the server; the server never connects to
  agents. Works through NAT.
- One long-lived bidirectional gRPC stream per agent over HTTP/2 + TLS 1.3:
  agent sends events, alerts, health; server sends commands and config.
- Mutual TLS with an internal CA owned by the server. Agent identity = its
  client certificate.

## Enrollment

1. Admin creates a one-time enrollment token (expiry, optional labels).
2. Install: `ctl enroll --server https://fleet.example.com --token <token>`.
3. Agent generates its key pair locally, sends a CSR with the token, pins the
   server CA fingerprint shown to the admin.
4. Server validates the token, issues a client certificate, records the host.
5. Certificates rotate automatically before expiry; revocation blocks a host.

The private key never leaves the agent host.

## What goes up

Upload level per host or group:

- `alerts` (default): alerts with their evidence and process trees.
- `alerts+context`: plus surrounding events of the affected process trees.
- `full`: all events (higher bandwidth and storage).

Plus health: version, rule pack version, sensor backends, drop counters,
CPU and memory use, last scan results.

## Reliability

- Agent writes everything bound for the server to its local `outbox` first.
- Messages carry sequence numbers; the server acknowledges; the agent resumes
  from the last acknowledged sequence after reconnect (at-least-once, server
  dedupes by event id).
- Exponential backoff with jitter on reconnect.

## Remote actions

Scan path, kill process, quarantine and restore file, block and unblock IP,
isolate and unisolate host, fetch a file (size-limited) for analysis, push
config, push rule packs, change mode.

**No remote shell and no arbitrary command execution**, by design. A
compromised server must not become a remote root shell on every host. Each
agent can also restrict which remote actions it accepts.

Every remote action is audited on the server and on the agent.

## Dashboard and CLI

- Hosts: online state, last seen, version, health, mode, coverage gaps.
- Alerts across hosts: filter, acknowledge, assign, comment, export.
- Host timeline: alerts and events with process trees.
- Rule packs and allowlists: view, edit, assign to hosts or groups.
- `ctl --server <url>` gives the same data in a terminal for headless use.

## Notifications

Email, webhooks (Discord, Slack, ntfy, generic JSON), daily digest. Severity
thresholds and quiet hours per channel.

## Security

See [THREAT-MODEL.md](THREAT-MODEL.md). Admin login with strong password and
TOTP; API tokens scoped and revocable; all admin actions audited.
