# rules/yara

YARA rules compiled by YARA-X. Each file states author, source and license in its header. Third-party rule sets only after a license check against ADR-0009.

Format: one file per namespace, `<namespace>.yar`, YARA-X rule syntax with the
content format 1 restrictions of docs/architecture/YARA.md (section 2.1): no
`include`, no slow patterns or loops, modules `elf`, `hash`, `math`, `string`
and `time` only. A pack that lists these files declares `format_yara: 1`.

The agent compiles verified pack sources with the behavior rules and
IOC lists. This directory ships no default signatures. See
[YARA-X](../../docs/architecture/YARA.md) for limits and verdicts.
