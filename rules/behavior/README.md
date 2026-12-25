# rules/behavior

YAML behavior rules, one rule per file: `<tactic-dir>/<ID>.yaml`, for example `persistence/LNX-PERSIST-0004.yaml`. Rule ids: `LNX-<TACTIC>-NNNN`, permanent. Every rule needs a scenario in `tests/scenarios/` and a test.

Format specification: docs/architecture/RULES.md (rule format v1, P3.1.1).

The default pack contains eight original rules, four for
[execution](execution/README.md), three for [persistence](persistence/README.md)
and one for [command and control](command-and-control/README.md),
all experimental and audit only. `LNX-C2-0001` and `LNX-EXEC-0009` read fields
that agents before 0.1.4 do not have, so those refuse this pack. Never install
the pack without the agent it is released with. The repository pack test verifies
the manifest, parses the verified bytes and checks the resulting alerts:
`cargo test --locked -p syte-engine --test pack_repository`.
Design: docs/architecture/DETECTION.md
