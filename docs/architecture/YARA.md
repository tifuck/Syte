# YARA-X scanning

- Content format: 1 (P3.3.2)
- Code: `crates/engine/src/yara/`
- Related: [DETECTION.md](DETECTION.md) (content scanning),
  [IOC-LISTS.md](IOC-LISTS.md) (hashing and the verdict cache),
  [PACKS.md](PACKS.md) (the `yara` kind), [THREAT-MODEL.md](THREAT-MODEL.md)

## 1. Scope

The engine compiles YARA rule files into one rule set and scans one open
file with it, within size, time and memory limits. It returns a verdict;
a retained hit can become an alert through the alert builder (section 8).

The agent uses a separate `scan` worker on demand. One `live-scan` worker
serves pinned executables **after** exec, fixed system watches and opt-in
Downloads checks. See
[triggers and bounds](DETECTION.md#content-scanning-and-updates).
Startup scans (P3.3.5), schedules (P3.3.6), archives (P6.5.1) and the
scanner sandbox (P6.3.2) are planned. The starter rules of the
default pack (P3.5.9) are listed in
[rules/yara/](../../rules/yara/README.md). YARA-X never runs on the exec path (ADR-0013).

The engine is the `yara-x` crate (ADR-0004), version 1.25.0, without its
default features. Footprint, licenses and measurements:
[research note 2026-12-13-yara-x](../research/2026-12-13-yara-x.md).

## 2. Rule files and compilation

A rule set is compiled from a list of rule files, each a name and its
bytes. The caller reads the files; for a pack they are the files of
`VerifiedPack::files_of(ContentKind::Yara)`, whose names are relative to
`yara/` (PACKS.md 2.2).

- A file's name is `<namespace>.yar`. The namespace is 1 to 64 bytes of
  `A-Z`, `a-z`, `0-9`, `_`, `-`. Each file compiles in its own namespace,
  so two files may use the same rule name.
- YARA content comes only from packs. A compilation error refuses the
  whole pack. A refused reload keeps the active pack; without an active
  pack, local behavior and IOC files can load without YARA (PACKS.md 7.4).
- Compilation never panics toward the caller: a panic inside YARA-X is
  caught and reported as Y010. Rule sources are hostile input
  (THREAT-MODEL.md); the limits of section 5 are checked before any byte
  is parsed, the rule count, pattern count and compiled size after.
- YARA-X parses with a nesting limit, so deeply nested conditions are a
  syntax error, not a stack overflow (measured in the research note).

### 2.1 Content format 1

`format_yara: 1` in a pack manifest declares this format: YARA-X rule
syntax with these restrictions, enforced by the compiler.

- `include` is refused (`enable_includes(false)`): a rule file never
  names another file.
- Patterns YARA-X considers slow and loops over the file size are
  errors, not warnings (`error_on_slow_pattern`, `error_on_slow_loop`).
- Modules: `elf`, `hash`, `math`, `string` and `time`. Importing any
  other module (`pe`, `dotnet`, `macho`, `console`, `vt`, ...) is an
  unknown-module error. `elf` covers the files this agent scans first;
  the others need no file format parser. More modules are an owner
  choice; adding one is backward compatible and needs no new version.
- No external variables are defined: a rule that uses one fails with an
  unknown identifier.
- Rule metadata is free; this format gives no key a meaning. Private
  rules count toward `yara.rules` in `syte-ctl status` and `yara_rules`
  in a scan summary, but never appear in a verdict.
  `YaraRules::public_rule_count()` excludes those helpers; `status` reports
  it as `yara.public_rules` when a set is loaded. Neither count establishes
  that a file was checked. The
  [source inventory](../../rules/README.md) distinguishes public rules,
  private helpers and the public test rule.

A change that would refuse a file this agent accepts today is a new
format version (PACKS.md 4.2).

### 2.2 Diagnostics

Each finding has a code, the file name, the 1-based line and column
(in characters) where YARA-X places it, and a message that quotes at
most 256 bytes of YARA-X's label text, escaped to printable ASCII. Only
the first 100 YARA-X errors are copied and located; at most 100 findings
are kept in all, and the rest are counted (`dropped_findings`).

| Code | Condition |
|---|---|
| Y001 | rule file over the size limit |
| Y002 | more rule files than the limit |
| Y003 | rule files over the total size limit |
| Y004 | file name is not `<namespace>.yar` with a valid namespace |
| Y005 | namespace given twice |
| Y006 | YARA-X compile error (its code, title and label in the message) |
| Y007 | more rules than the limit |
| Y008 | more patterns than the limit |
| Y009 | compiled rule set over the size limit |
| Y010 | internal error: YARA-X panicked or could not serialize the set |
| Y011 | alert rule id `yara:<namespace>:<rule>` over the name length limit |

## 3. Rule set

The compiled set is immutable and shared between scanning threads
(`Arc`). It has a generation, unique and increasing within the process,
like the IOC set: a cached YARA verdict must name the generation it was
made with, so that a new rule set never reuses an old verdict. The engine
itself caches nothing. The live worker reuses only completed `Clean` exec
scans by SHA-256 and active rule set. A skip, failure or timeout never
populates that cache.

Compiled rules are never read from bytes: the agent compiles from
verified source (THREAT-MODEL.md, GHSA-2jx3-ff3v-j7jj), and the
serialized form is computed only to measure the compiled size.

## 4. Target selection

The scanner reads the first 16 bytes of the file and looks at its name.
In this order:

1. ELF magic (`7F 45 4C 46`): executable, shared library, object or
   kernel module. Scanned.
2. Media magic: JPEG, PNG, GIF, RIFF (WAV, AVI, WebP), ISO base media
   (`ftyp` at offset 4: MP4, MOV, HEIC), Matroska and WebM, MP3 with ID3,
   Ogg, FLAC. Skipped, whatever the name.
3. `#!` at offset 0: a script. Scanned.
4. A script or script-library name suffix, compared without ASCII case:
   `.sh`, `.bash`, `.zsh`, `.ksh`, `.csh`, `.fish`, `.py`, `.pyw`, `.pl`,
   `.pm`, `.rb`, `.php`, `.phtml`, `.js`, `.mjs`, `.cjs`, `.lua`, `.tcl`,
   `.awk`, `.ps1`. Scanned.
5. Anything else: skipped.

Then the size: a target larger than the size limit is skipped. Skips are
verdicts (section 6), never "clean". Archives, documents and other
content are left to later tasks (P6.5.1, on-demand profiles).

## 5. Limits

Every limit is a named constant in `yara/limits.rs`; the scan limits are
defaults the caller may change per scan (`ScanLimits`).

| Limit | Value | Why |
|---|---|---|
| Rule file size | 1 MiB | the rule file size limit of RULES.md |
| Rule files | 1024 | an eighth of the pack inventory limit |
| Rule files in total | 16 MiB | bounds parse time and memory |
| Rules | 16384 | bounds compile time (research note) |
| Patterns | 16384 | with the match cap, bounds scan memory |
| Compiled size | 64 MiB | serialized form of the set |
| Scanned file size | 32 MiB | one buffer per scanner |
| Scan time | 5 s | default and on demand; 2 s for live scans, including hashing and matching |
| Matches kept per pattern | 64 | with the pattern limit, bounds scan memory |
| Matched rules per verdict | 16 | further matches are counted |
| Metadata entries per rule | 16 | further entries are dropped |
| Metadata text | 128 bytes | escaped and cut |
| Findings | 100 | further findings are counted |

- YARA-X checks its timeout against a counter a background thread
  increments once per second, so a scan may run up to about one second
  past its deadline; the deadline of hashing and reading is checked
  between chunks of 256 KiB.
- `#a` counts stop at 64 per pattern: a condition such as `#a > 64`
  never holds. Patterns used only for presence stop at their first match
  (fast scan mode).

## 6. Scanning and verdicts

The caller passes an open descriptor and its path as a target selection
hint, not as authority to reopen it. One `YaraScanner` per worker
thread holds the YARA-X scanner, a `FileHasher` and the read buffer. A
scan:

1. Starts the clock: the deadline is the start plus the scan time.
2. Reads the head and selects the target (section 4); `fstat` gives the
   size, checked against the limit.
3. Hashes the file with `FileHasher` within the size limit and the
   deadline, keeping each hashed chunk in the buffer: one read, and the
   scanned bytes are exactly the hashed bytes. `FileHasher` refuses a
   file that changed while it was read. The digest is the alert's
   evidence and the cache key.
4. Matches the buffer with the time left; a panic inside YARA-X is
   caught. No match but the deadline passed meanwhile (YARA-X checks
   its timeout once per second) is `TimedOut`, not `Clean`.

| Verdict | Meaning |
|---|---|
| `Matched` | rules matched: digest, identity, generation, up to 16 rules with namespace, name and metadata, the count of further matched rules |
| `Clean` | no rule matched: digest, identity, generation |
| `TimedOut` | the deadline passed while hashing or matching: the digest if hashing finished, the generation |
| `Skipped` | not a target (with its content type) or too large (size and limit) |
| `NotChecked` | the file changed while it was read, is not a regular file, or an I/O error (`NotChecked` of the IOC check) |
| `Failed` | YARA-X returned another error or panicked; a short message |

Only `Clean` means YARA-X completed without a hit. The agent's
[on-demand results](../../crates/ctl/README.md#scan) combine this verdict
with SHA-256 lookup but keep `yara_check` separate from `ioc_check`:

- A non-target (`not_target`) needs a completed IOC lookup for `clean`.
  A digest alone gives `skipped` with reason `no_detector`. A set of
  private helpers alone makes YARA `unavailable` and the scan incomplete,
  even with a hash list. An IOC hit still counts.
- An IOC hit on a verified digest can yield `matched` despite a YARA
  timeout; without a hit that timeout yields `timed_out`. Neither is a
  complete scan. A YARA failure gives `skipped` with reason `error` on
  demand. The live file worker can still try hashing within its budget;
  it never caches a failed scan as clean.

## 7. Memory

What one scanner can hold, at most:

- The read buffer: the scanned file size limit (32 MiB), reused between
  scans. Files are read, never memory-mapped: the crate has no `unsafe`
  code, and a mapping of a file another process truncates raises
  `SIGBUS`.
- Pattern matches: patterns (16384) times matches kept per pattern (64),
  about 24 bytes each, so at most about 24 MiB, and far less in practice
  because presence-only patterns keep one match.
- The YARA-X scan context: the WebAssembly instance of the set's
  conditions and its bitmaps, proportional to the rule and pattern counts.

Shared by all scanners: the compiled set, bounded by the compiled size
limit (64 MiB). Measured (research note): a process that compiled 16384
rules and scanned 32 MiB files peaked at 115 MB RSS, 56 MB with 1024
rules; the read buffer is 32 MiB of that. The agent's unit file caps the
service at `MemoryHigh=320M` and `MemoryMax=512M`, so the number of
scanning workers (P3.3.3) times the buffer is the main lever.

## 8. Alerts

A `Matched` verdict supplies up to 16 public hits. On demand, further hits
count toward `findings_dropped`, not additional matched files. Each retained
hit is eligible for a separate alert through `build_yara_alert` (or
`Alerter::yara`), subject to delivery, allowlisting and deduplication:

- Rule id: `yara:<namespace>:<rule>`, for example
  `yara:syte-test:eicar_test_file`.
  Allowlist entries of the rule scope use this id. The whole id must fit
  the 256-byte name limit of the alert (`NAME_MAX_BYTES`), so it is never
  cut: a public rule whose id is longer refuses the set (Y011).
- Title: `YARA rule matched: <rule>`; the rule name is pack content, not
  text from the monitored system.
- Category `malware`, severity `high`, confidence `medium`. No ATT&CK ids.
  A hit does not trigger automatic response.
- Evidence: the file with path, id and digest; for an event trigger the
  event and its process when known, as for an IOC hash match. Rule metadata
  and the count of further hits stay in the engine verdict, not the alert.
- Dedupe key: the rule id, the trigger's process and the file, as for an
  IOC hash match.
