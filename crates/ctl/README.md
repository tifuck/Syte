# crates/ctl

Admin CLI. Talks to the local agent over its unix control socket (JSON lines): status, alerts, scan profiles, reports, quarantine, rules, updates, allowlist, mode, resume, unblock, config check, event tail, process tree. Read-only commands for an admin group; changes need root.

Status: `status` and `events tail` (P1.4.4). Later commands: P1.4.6 (`config check`), P5.1.x. See docs/progress/TRACKER.md.
Design: docs/architecture/OVERVIEW.md (local IPC), ADR-0020.

## Usage

```sh
antimalware-ctl [--socket <path>] status [--json]
antimalware-ctl [--socket <path>] events tail [--kind <kind>]... [--json]
antimalware-ctl --help | --version
```

`--socket` defaults to `/run/antimalware/ctl.sock`, the agent's default.
`ctl` does not read `agent.toml` (root-only, `0600`); give `--socket`
when the agent uses another path.

## Output

- `status`: aligned `name  value` lines (identity, uptime, sensors,
  counters, capabilities). `--json` prints the response body as one JSON
  document: the protocol's `Status` form, stable for scripts.
- `events tail`: one line per event: wall time (UTC, milliseconds), kind,
  pid, process name and the main payload fields. For people; it may
  change. `--json` prints each event line exactly as the agent sent it,
  which is the stable form. A `lost` line from the agent prints a notice
  on stderr with the count; the stream goes on.
- Every string from the agent (and through it from the monitored system)
  is escaped before printing: control characters and ESC as `\xNN`, C1,
  line-separator and bidi controls as `\u{NNNN}`, bytes that are not
  UTF-8 as `\xNN`. `--json` output is JSON as received.
- No colours, no pager. Closing stdout (`ctl events tail | head`) ends
  `ctl` quietly with 0; SIGINT ends it silently.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success; a stream ended by the agent's shutdown (notice on stderr) or as complete |
| 1 | the agent answered with an error (code and message printed), or output failed |
| 2 | usage error |
| 3 | the agent is not running: no socket, or nothing listens on it |
| 4 | permission denied on the socket (root or the agent's admin group) |
| 5 | protocol error: version mismatch (both versions printed), malformed or unexpected line, connection closed early |
| 6 | no answer in time (`status`: 10 s) |
| 7 | the agent ended the stream because `ctl` read too slowly |

## Layout

- `main.rs`: commands, exit codes, help text.
- `args.rs`: argument parsing (no parser crate; a new command is a
  `Command` variant, a match arm and a help line).
- `conn.rs`: one connection: connect errors, request, decoded lines.
- `output.rs`: escaping and the human-readable forms.

## Tests

Unit tests per module. `tests/cli.rs` runs the real `ctl` against the
real agent built next to it (with its `test-hooks` feature, enabled by
the agent's own tests: run `cargo test --workspace`) and against fake
agents for the error paths. Debug builds read
`ANTIMALWARE_CTL_TEST_TIMEOUT_MS` to shorten the `status` timeout for
the timeout test; release builds never read it.

## Dependencies

`antimalware-common` (protocol types) and `serde_json` (`status --json`),
both already in the workspace. Tests: `rustix` (signals).
