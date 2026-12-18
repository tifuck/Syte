# rules/yara

YARA rules compiled by YARA-X. Each file states author, source and license in its header. Third-party rule sets only after a license check against ADR-0009.

Format: one file per namespace, `<namespace>.yar`, YARA-X rule syntax with the
content format 1 restrictions of docs/architecture/YARA.md (section 2.1): no
`include`, no slow patterns or loops, modules `elf`, `hash`, `math`, `string`
and `time` only. A pack that lists these files declares `format_yara: 1`.

The agent compiles verified pack sources with the behavior rules and
IOC lists. See [YARA-X](../../docs/architecture/YARA.md) for limits and
verdicts.

## Sources

Starter rules (P3.5.9). Every third-party source is recorded here with
its URL and licence before it is added (ADR-0009). Selection, licence
check and false-positive scan:
[research note](../../docs/research/2026-12-18-starter-scan-content.md).

- `eset-linux.yar`: 44 rules for Linux threats from
  https://github.com/eset/malware-ioc (commit
  `b32ec0c4fba9c45421d72749fe09ae8b703d318f`): Kobalos, Moose, Mozi,
  Rakos, SSH backdoors, Ebury, Helimod, Onimiki. Licence BSD-2-Clause,
  copyright ESET spol. s r.o.
- `reversinglabs-linux.yar`: the 22 `Linux.*` rules of
  https://github.com/reversinglabs/reversinglabs-yara-rules (commit
  `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84`). Licence MIT, copyright
  ReversingLabs.
- `syte-test.yar`: in-house (`MIT OR Apache-2.0`), rule
  `eicar_test_file` for the EICAR anti-malware test file. The scanner
  reads scripts and ELF files only, so name a test file `eicar.sh`.

Both third-party files keep the upstream licence text in their header and
are generated, never edited by hand: refresh them with
`sh scripts/refresh-scan-content.sh` (by hand only, never in CI or a
build), check the licences again, review the diff and update the pack
manifest as [../README.md](../README.md) says.
