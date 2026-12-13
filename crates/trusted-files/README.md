# crates/trusted-files

Library: files on the host that the agent trusts, read with the checks
that make trusting them safe (open without following a symlink, then check
the opened file's type, owner and mode). Unix only. Used by the agent and
by `ctl`, so `ctl` does not link the daemon.

What exists (P1.4.9):

- `config_file.rs`: `load` reads `agent.toml` (owner, mode, type and size
  checks, then `Config::from_toml_str` of `crates/common`), `LoadError`
  (the refusal, with the path escaped) and `Origin` (the file, or the
  defaults when the default path has no file). The agent uses it at start,
  on reload and with `--check-config`; `ctl config check` uses the same
  function, so the checks and messages are the agent's. Moved unchanged
  from `crates/agent` (P1.4.2, P1.4.6).
- `escape.rs`: the escape rule for log lines and error messages, used
  for the paths in this crate's messages and by the agent's logger (one
  implementation, P1.5.5).

Why not `crates/common`: that crate does no I/O and stays
platform-neutral for later Windows and macOS sensors; this reader is
Unix-specific (owner uid, mode bits, `O_NOFOLLOW`). Scope: Unix files the
agent trusts. The similar owner and mode checks of the host id file
(`crates/agent`, `identity.rs`) and the store (`crates/store`, `open.rs`)
may move here later.

Dependencies: `antimalware-common` (the configuration types and limits),
`rustix` (already in the workspace) with `std` and `fs`: `O_NOFOLLOW`
opens and the effective uid.

Status: the configuration reader (P1.4.9).
Design: docs/architecture/OVERVIEW.md (configuration); the module docs
give the rules.
