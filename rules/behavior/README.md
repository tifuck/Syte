# rules/behavior

YAML behavior rules, one rule per file: `<tactic-dir>/<ID>.yaml`, for example `persistence/LNX-PERSIST-0004.yaml`. Rule ids: `LNX-<TACTIC>-NNNN`, permanent. Every rule needs a scenario in `tests/scenarios/` and a test.

Format specification: docs/architecture/RULES.md (rule format v1, P3.1.1).

The default pack contains one original rule, [LNX-EXEC-0004](execution/README.md)
(T1059.004), experimental and audit only. The repository pack test verifies
the manifest, parses the verified bytes and checks the resulting alerts:
`cargo test --locked -p antimalware-engine --test pack_repository`.
Design: docs/architecture/DETECTION.md
