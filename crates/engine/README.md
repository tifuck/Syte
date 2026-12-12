# crates/engine

Detection engine: process tree state, event-indexed behavior rule evaluation (lineage, sequences), first-seen tracking, binary provenance, command-line obfuscation analysis, SHA-256 IOC matching, YARA-X and archive scanning, optional ClamAV client, FIM baseline diffing, process-tree risk scoring, alert dedupe and incident grouping.

Status: behavior rule parser (P3.1.2, module `rules`); the rest is not started. See docs/progress/TRACKER.md (P3, P6.5, P6.6).
Design: docs/architecture/DETECTION.md, docs/architecture/RULES.md

## Rule parser (`src/rules/`)

Reads behavior rule files (RULES.md, format v1) as hostile input and
returns validated, typed rules and overrides with findings. Pure: no file
I/O; the agent reads the directories.

- `parse_file(source, path, bytes)`: one file into documents and
  diagnostics. Every finding has the RULES.md 11.2 code, the path, line and
  column, the rule id when known, the key path and a bounded, escaped
  message. At most 100 findings per file are kept.
- `load_rule_set(files)`: the files of the active pack and of `rules.d`
  under the 11.3 failure policy: the pack loads all or nothing, a local file
  with an error is skipped. Checks ids across files, one override per id,
  overrides against their rules (W003, W004, R033) and the totals (R037).
- The model (`Rule`, `Form`, `Condition`, `Op`, `Action`, `Override`)
  has private fields and no public constructor. Fields are the `Field`
  enum (one variant per name of RULES.md section 4, with class, kinds and
  absence); literals are typed; globs are tokens of the 5.5 dialect;
  regexes are kept as source, validated by compiling them.
- Left to the evaluator (P3.1.3): `~` expansion from `/etc/passwd`,
  matcher compilation, the literal byte total after expansion, the home
  directory limit. Sequence and threshold state bounds are P3.1.4.

Files: `limits.rs` (every section 10 limit), `diag.rs` (codes and
diagnostics), `yaml.rs` (YAML subset), `fields.rs` (field table),
`literal.rs`, `glob.rs`, `pattern.rs` (operands), `model.rs`,
`parse.rs` (document schema), `set.rs` (rule set and failure policy).
Tests in `tests/` extract every YAML example from RULES.md and
DETECTION.md, cover each code at its position, each limit at its boundary
and a set of hostile files, and compare the code, field and limit tables
with RULES.md.

### Dependencies

- `saphyr-parser` 0.4.1 (MIT OR Apache-2.0): YAML 1.2 pull parser with a
  line and column per event. Chosen because it is pure Rust, maintained,
  never expands aliases (it reports them as events), parses with an
  explicit state stack rather than recursion and caps flow nesting itself.
  `serde_yaml` is archived. The reader stops at nesting 17 and the file
  size limit (1 MiB) bounds the rest; the hostile-input test parses each
  adversarial 1 MiB file in well under a second in release builds.
- `regex` 1.13 (byte API, Unicode on), `regex-syntax` 0.8 (end-anchor
  analysis, 5.9) and `regex-automata` 0.4 (compiled NFA size for the
  totals), all MIT OR Apache-2.0 and one family.
