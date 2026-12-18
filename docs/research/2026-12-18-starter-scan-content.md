# Starter scan content: licensed SHA-256 IOCs and YARA rules

- Date: 2026-12-18 (all sources retrieved on this date)
- Task: P3.5.9
- Status: complete

## Question

Which public SHA-256 indicator lists and YARA rules may ship in the
default pack under the ADR-0009 content policy (MIT, BSD, Apache-2.0,
ISC, CC0-1.0, CC-BY-4.0; never non-commercial, source-available or
unlicensed content), load within the existing IOC and YARA format 1
limits, and stay small enough to review?

## Summary

- Shipped: 311 SHA-256 digests of Linux malware samples and 44 YARA rules
  from ESET's `malware-ioc` repository (BSD-2-Clause), 22 Linux YARA rules
  from ReversingLabs' rule repository (MIT) and one in-house EICAR test
  rule. Files: `rules/ioc/eset-linux.ioc.txt`,
  `rules/yara/eset-linux.yar`, `rules/yara/reversinglabs-linux.yar`,
  `rules/yara/syte-test.yar`.
- Not shipped: MalwareBazaar and ThreatFox data (free use is limited to
  not-for-profit purposes), Neo23x0 `signature-base` (Detection Rule
  License 1.1), `Yara-Rules/rules` (GPL-2.0, only allowed in a separate
  optional pack) and Elastic `protections-artifacts` (Elastic License
  2.0).
- All 67 rules compile with the format 1 restrictions (no includes, slow
  patterns and loops are errors, modules `elf`, `hash`, `math`, `string`,
  `time`). The same rules matched none of 7152 ELF files and scripts of an
  Ubuntu 26.04 workstation.
- Refresh: `sh scripts/refresh-scan-content.sh [--eset COMMIT] [--rl
  COMMIT]`, by hand only, then the pack manifest procedure of
  `rules/README.md`.

## Sources considered

### ESET malware-ioc (used: digests and YARA rules)

- Repository: https://github.com/eset/malware-ioc, commit
  `b32ec0c4fba9c45421d72749fe09ae8b703d318f` (the `master` tree from
  https://api.github.com/repos/eset/malware-ioc/git/trees/master).
- Licence: BSD-2-Clause, "Copyright (c) 2014-2018 ESET spol. s r.o."
  (https://raw.githubusercontent.com/eset/malware-ioc/b32ec0c4fba9c45421d72749fe09ae8b703d318f/LICENSE).
  The README says the IOCs "are licensed under the permissive BSD
  two-clause license"
  (https://raw.githubusercontent.com/eset/malware-ioc/b32ec0c4fba9c45421d72749fe09ae8b703d318f/README.adoc).
  Several rule files repeat the BSD-2-Clause text in their header
  (for example `kobalos/kobalos.yar`, "Copyright (c) 2020, ESET").
- Licence check: BSD-2-Clause is on the ADR-0009 content allowlist. Its
  conditions are met by keeping the copyright notice and licence text in
  each shipped file (the list's comment lines, the YARA file header).
- The repository holds one directory per report, most with a
  `samples.sha256` file. Chosen: the directories about Linux threats,
  `kobalos` (10 digests), `windigo` (140; Ebury and related), `sshdoor`
  (90), `moose` (28), `mozi` (21), `rakos` (8), `bootkitty` (3) and
  `sprysocks` (11): 311 digests, no duplicates between them. Directories
  about mostly Windows threats were left out to keep the list small and
  relevant to a Linux monitor.
- YARA files chosen: `kobalos/kobalos.yar`, `moose/linux-moose.yar`,
  `mozi/mozi.yar`, `rakos/rakos.yar`, `sshdoor/sshdoor.yar`,
  `windigo/ebury.yar`, `windigo/helimod.yar`,
  `windigo/windigo-onimiki.yar`: 44 rules by the compiler's count (11 of
  them private helpers). Rule names are unique across the files, so they share one
  namespace (`eset-linux`).

### ReversingLabs YARA rules (used: Linux rules)

- Repository: https://github.com/reversinglabs/reversinglabs-yara-rules,
  commit `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84` (branch `develop`).
- Licence: MIT, "Copyright (c) 2020 ReversingLabs"
  (https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/e0a0be54aa1e11ccfd6854e4f19e9476f328fd84/LICENSE);
  the README states "This project is licensed under the MIT License"
  (https://github.com/reversinglabs/reversinglabs-yara-rules).
- Licence check: MIT is on the allowlist; the notice and permission text
  are kept in the header of `rules/yara/reversinglabs-linux.yar`.
- Chosen: every `yara/*/Linux.*.yara` file at that commit, 22 rules (for
  example BPFDoor, Pumakit, AcidRain, GTPDOOR, WolfsBane). Only
  `Linux.Virus.Vit` imports a module (`elf`).

### abuse.ch MalwareBazaar and ThreatFox (not used)

- The abuse.ch terms (https://abuse.ch/terms-of-use/, effective
  2025-11-04, updated 2026-10-21) grant authenticated users access "for
  not-for-profit purposes" and say commercial use of MalwareBazaar,
  URLhaus and ThreatFox "may require a paid subscription". Only Feodo
  Tracker, SSL Blacklist and YARAify are "free to use without limitations
  according to Creative Commons principles (CC0)". The MalwareBazaar FAQ
  says the same (https://bazaar.abuse.ch/faq/).
- A pack that anyone may redistribute and use commercially cannot carry
  data under a not-for-profit restriction (ADR-0009: never non-commercial
  terms). Feodo Tracker and SSL Blacklist hold IP addresses and
  certificate fingerprints, not file digests; YARAify was not evaluated.

### Rejected rule sets

- Neo23x0 `signature-base`: "Detection Rule License (DRL) 1.1"
  (https://raw.githubusercontent.com/Neo23x0/signature-base/master/LICENSE),
  not on the allowlist.
- `Yara-Rules/rules`: GNU GPL version 2
  (https://raw.githubusercontent.com/Yara-Rules/rules/master/LICENSE);
  ADR-0009 allows GPL content only in a separate optional pack, which does
  not exist yet.
- Elastic `protections-artifacts`: "Elastic License 2.0"
  (https://raw.githubusercontent.com/elastic/protections-artifacts/main/LICENSE.txt),
  source-available, never shipped.
- `bartblaze/Yara-rules` is MIT
  (https://raw.githubusercontent.com/bartblaze/Yara-rules/master/LICENSE),
  but its `rules/generic/` set at commit
  `53d575275173d1beba460e4d7bd911cd1daf27ea` targets Windows, documents
  and installers; nothing Linux-specific was added.

### EICAR test file (in-house rule)

- EICAR defines the test file as the 68-character string, optionally
  followed by whitespace "with the total file length not exceeding 128
  characters" (https://www.eicar.org/download-anti-malware-testfile/).
- `rules/yara/syte-test.yar` is written here (`MIT OR Apache-2.0`): the
  string is split into two patterns (`$head at 0`, `$tail at 28`,
  `filesize <= 128`), so no file in the repository is a test file. Tests
  assemble the string at run time.
- The scanner only reads ELF files and scripts (YARA.md 4), so a test
  file needs a script name such as `eicar.sh`.

## Checks

- Format: the list parses without findings as a pack list (`id`
  `eset-linux`, `license` `BSD-2-Clause`, `source` the commit URL); the
  pack verifies with `format_ioc: 1` and `format_yara: 1` and
  `min_agent: 0.1.3`, the first release whose agent compiles pack YARA
  sources (`git tag --contains` of the loader commit).
- Limits: 311 of 1048576 SHA-256 entries; 4 YARA files of 1024, 300 KiB of
  16 MiB, 67 rules of 16384. The largest file
  (`reversinglabs-linux.yar`, 260 KiB) is under the 1 MiB rule file limit.
- False positives: a throwaway test compiled all candidate rules with
  `syte_engine::yara::compile` and scanned `/usr/bin`, `/usr/sbin`,
  `/usr/lib/x86_64-linux-gnu`, `/usr/libexec`, `/usr/lib/systemd`,
  `/usr/lib/openssh`, `/usr/local/bin` and `/opt` (four levels deep) on an
  Ubuntu 26.04 workstation: 10653 files, 7152 scanned, 3496 skipped as
  non-targets, no match and no other verdict.
- Hygiene: the content has no IPv4 addresses, home or temp paths
  (`scripts/check-hygiene.sh`).

## Confidence and severity

The list keeps the format defaults, severity `high` and confidence
`medium`: the digests name samples a vendor analysed, but the samples
lists can include companion files, and automatic response needs `high`
(RESPONSE.md). The agent runs in audit mode by default either way
(ADR-0006).

## Refresh

`scripts/refresh-scan-content.sh` fetches the files listed in it from the
two pinned commits (or the commits given with `--eset`, `--rl`), checks
that every digest line is 64 hex digits, lowercases and deduplicates
digests, strips CR, moves YARA imports to the top and rewrites the three
third-party files with their headers. It never runs in CI or at build
time. Before committing a refresh: check both licences again, review the
diff, run the scan above if rules changed, update `rules/pack.manifest`
and the pinned digests as `rules/README.md` says, and run
`cargo test -p syte-engine --test pack_repository`.
