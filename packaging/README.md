# packaging

systemd unit, deb and rpm packaging, tarball layout, install script, default `agent.toml`.

What exists:

- `agent.toml`: the default configuration the packages install as
  `/etc/<name>/agent.toml` (root-owned, mode `0600`). Every key is
  commented out and shows its default. A test in `crates/common`
  (`config.rs`) checks that the file, and the file with every key
  uncommented, parse to the defaults, and that it lists exactly the keys
  of the configuration type, in order. A task that adds a key adds it
  here. The paths use the working name `antimalware`; the rename
  (P0.1.3) changes them with the name in `crates/common`.

Status: default configuration (P1.4.1). Unit and packages not started; see
docs/progress/TRACKER.md (P5.3.1, P5.3.2).
Design: docs/architecture/OVERVIEW.md
