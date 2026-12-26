# rules/behavior

YAML behavior rules, one rule per file: `<tactic-dir>/<ID>.yaml`, for example `persistence/LNX-PERSIST-0001.yaml`. Rule ids: `LNX-<TACTIC>-NNNN`, permanent. Every rule needs a scenario in `tests/scenarios/` and a test.

Format specification: docs/architecture/RULES.md (rule format v1, P3.1.1).

The [source pack](../pack.manifest) contains 13 original rules, four for
[execution](execution/README.md), six for [persistence](persistence/README.md)
and three for [command and control](command-and-control/README.md),
all experimental with no response actions. `LNX-C2-0002`, `LNX-C2-0003`
and `LNX-PERSIST-0005` each link two observations under the same process
key within 60 seconds. An isolated event or a new path is not enough.
The key identifies a process lifetime, not an image. An observed re-exec
or exit clears the previous partial match.

`LNX-C2-0001` needs a [local IP list](command-and-control/README.md#setup);
the pack has none. Both C2 sequences exclude attempts to listed IPs
even when `LNX-C2-0001` is off. The live input is an outbound TCP
attempt, not proof of a connection. DNS questions and UDP observations do
not feed these rules.

Use the pack with the agent it was released with. `syte-ctl rules list`
shows the loaded behavior rules, policy and effective modes. See
[local overrides](../../docs/architecture/RULES.md#95-enable-and-disable-with-ctl)
for `syte-ctl rules set` and `syte-ctl rules reset`.

The repository pack test verifies the manifest, parses the verified bytes
and checks the resulting alerts:
`cargo test --locked -p syte-engine --test pack_repository`.
Design: docs/architecture/DETECTION.md
