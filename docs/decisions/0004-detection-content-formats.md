# 0004. Detection content formats

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.1

## Context

Detection content must be readable, reviewable in pull requests, testable,
and updatable without rebuilding the agent. Design: [../architecture/DETECTION.md](../architecture/DETECTION.md).

## Decision

- **Behavior rules**: our own YAML schema, Sigma-inspired, evaluated on our
  event schema, with process-lineage and time-window sequence conditions.
  Files under `rules/behavior/`.
- **File content**: YARA-X (`yara-x` crate). Files under `rules/yara/`.
- **IOCs**: SHA-256 hashes, IPs, CIDRs and domains as plain text or CSV with
  a header naming the source and license. Files under `rules/ioc/`.
- **FIM watchlists**: YAML under `rules/fim/`.
- **Packs**: content is shipped as a versioned rule pack, signed (P6.2.2);
  the agent verifies the signature before loading.

## Alternatives considered

- **Sigma directly**: great ecosystem, but its log-oriented model lacks
  process-lineage and sequence semantics we need. A Sigma import converter
  can come later.
- **Falco rule language**: tied to Falco's field model.
- **Embedded scripting (Lua, Rego)**: flexible, but harder to bound
  performance and to validate statically.
- **Classic libyara**: C library; YARA-X is the Rust successor.

## Consequences

- We own a rule spec and must document and version it (P3.1.1).
- Every rule needs a scenario test (`tests/scenarios/`).

## Notes

- 2026-12-12: Pack signing and verification ship with automatic updates
  (P6.7.3, which replaces P3.5.7); P6.2.2 covers signing key rotation. Until
  then, packs ship with the package (P0.1.7).
- 2026-12-12: Distribution and signing (release assets, Ed25519) are in
  ADR-0012; the content license policy is in ADR-0009.
