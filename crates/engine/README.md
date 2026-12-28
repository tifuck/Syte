# crates/engine

The engine maintains process lineage, evaluates single events and bounded
sequences, verifies content packs and supports SHA-256/IP lists and YARA-X.
It builds and deduplicates alerts, applies allowlists and groups incidents.
See [detection design](../../docs/architecture/DETECTION.md) and
[implementation status](../../docs/status/README.md).

## Process tree (`src/process_tree.rs`)

One `ProcessTree` per boot, with no clock, I/O or sensor dependency.
See OVERVIEW.md and RULES.md 6.2–6.4.

- Call `observe(&Event)` in queue order before evaluation. Interleave
  `seed(MonoTime, ProcessKey, ProcessSnapshot, Exec)` during startup, then
  call `finish_seeding()`. Supply one observation upper bound on the event
  clock for the entire walk. It limits reads, not live updates: an earlier
  queued exec or exit still wins. Both fork keys enter the live-key guard
  before stale checks. Live keys block stale seeds even after eviction,
  expiry or refusal. The guard holds up to `max_processes` extra keys
  outside the byte budget; overflow closes seeding early.
- `live_processes()` projects only active lifetimes, newest slot first,
  from an index of live ids instead of walking retained exits. A record
  occupies either that index or the larger exit index already charged to
  its byte budget. Only a bound, still-live parent is reported.
- `get(key)` returns the latest lifetime. A snapshot newer than an incoming
  exit stays separate from the exited record and its descendants. For a
  key-only exit the tree recovers the latest retained snapshot at or before
  exit. Up to two older snapshots per record count against the byte cap.
  A fork keeps only facts at or after birth and identifies the creator
  lifetime even when a snapshot names a previous holder of the same key.
  `ancestors(key)` follows creators across exec, using the snapshot parent
  only without a known creator. A live snapshot can identify a seeded parent
  by full key before handoff without backdating the image in timed lookups.
  The untimed walk yields the latest images of up to 16 ancestors,
  stopping at pid 1 (included), a missing record or a cycle.
- `expire(MonoTime)` advances time when idle. Exits remain visible through
  the one-hour maximum rule window unless evicted. `new(max_processes,
  max_bytes)` bounds live and exited records by count and estimated bytes
  including heap and index entries, not allocator or collection overhead.
  Seeds never evict. Live updates evict earliest exits then oldest live
  records. `counters()` reports expiry, eviction, oversized updates,
  rejected seeds and guard overflow.

## Rule parser (`src/rules/`)

Reads behavior rule files (RULES.md, format v1) as hostile input and
returns validated, typed rules and overrides with findings. Pure: no file
I/O; the agent reads the directories.

- `parse_file(source, path, bytes)`: one file into documents and
  diagnostics. Every finding has the RULES.md 11.2 code, the path, line and
  column, the rule id when known, the key path and a bounded, escaped
  message. At most 100 findings per file are kept. If warnings fill all
  slots, the first error replaces the last warning. `dropped_findings()`
  counts discarded findings, including that warning.
- `load_rule_set(files)`: the files of the active pack and of `rules.d`
  under the 11.3 failure policy: the pack loads all or nothing, a local file
  with an error is skipped. Checks ids across files, one override per id,
  overrides against their rules (W003, W004, R033) and the totals (R037).
- `load_compiled_rules(files, global, homes)` applies the source policy
  with expansion checks and builds one shared matcher set on healthy input.
  `CompiledRules::set()` retains diagnostics and skipped paths. A failed
  pack yields a local-only generation (`PackStatus::Failed`); a local
  activation failure skips its owning file, including an enabling override.
  All builds, isolation probes and retries share 16 attempts. `Err` rejects
  the whole candidate; never publish a partial result. Its
  `CompileFailure::failed_pack` keeps the findings of a pack that failed
  before the local fallback was refused.
- `RuleSet::effective_mode(rule, global)` and `effective_mode(override
  mode, status, global)`: the 9.3 mode of a rule (deprecated stays off,
  then the override's mode, then the status); `RuleSet::override_for`.
  This is `policy_mode` in `syte-ctl rules list --json`. The agent's live
  `effective_mode` is `off` or `audit`; `protect` does not run actions.
- The model (`Rule`, `Form`, `Condition`, `Op`, `Action`, `Override`)
  has private fields and no public constructor. Fields are the `Field`
  enum (one variant per name of RULES.md section 4, with class, kinds and
  absence); literals are typed; globs are tokens of the 5.5 dialect;
  regexes are kept as source, validated by compiling them.
- `CompilationPlan::new(&set, global, homes)` indexes enabled rules and
  steps by kind with effective modes and override severities. The caller
  supplies canonical home bytes (at most 65,536 inputs, 4,096 distinct);
  the engine never reads `/etc/passwd`. Even `off` rules count toward
  the 16 MiB expanded literal and glob total and the 1,048,576 matcher
  links (expanded text patterns times applicable kinds). Sequences support
  2–8 steps with scalar `by` keys. Only two-step sequences allow direct
  top-level `ref` equality in step two. Other references, asynchronous
  first-seen checks in sequences and thresholds fail preflight.
- `TextMatchers::new(&plan)` groups enabled operators by kind and field
  separately for single-event and sequence passes. Before copying expanded
  keys it charges replicated inputs from both passes against one
  64 MiB construction budget, including up to 32 MiB of byte `RegexSet`
  reservations for regexes and globs. Aho-Corasick suffix fanout is charged
  before each build. These are accounting limits, not a peak RSS bound.
  Over-budget or failed builds return `CompileError`, never partial sets.
  `matches(kind, field, &value, &mut budget)` covers single-event rules
  only. It returns `Result<TextHits<'_>, WorkExhausted>` for one candidate,
  keyed by rule, field test and operator indices. See RULES.md sections
  9.3, 10 and 12.
- `CompiledRules::new(Arc<RuleSet>, global, homes)` builds a generation's
  rules, dispatch buckets, effective settings and shared matchers together
  or returns `CompileError`. The caller can drop the home slices afterward.
  Direct conditions can decide nested groups before tree reads. Text hits
  are cached by field and ancestor depth for this event only.
- Reuse one `EvaluationScratch::default()` per consumer. After
  `tree.observe(&event)`, call `rule_matches(&event, &tree, &mut scratch)`
  once. On success `EventMatches::iter()` yields `(Mode, RuleMatch)` in
  load order. Pass each `RuleMatch` by reference to `Alerter::rule_match`.
  It carries the severity override, stamped event and shared lineage and
  target evidence.
  For matches without evidence use `evaluate` **instead**; it returns
  `Result<Vec<PlannedRule<'_>>, WorkExhausted>`. Neither API runs actions.
- `rule_matches` leaves `process.first_seen.exe` absent;
  `rule_matches_with` takes its value. `first_seen_matches` returns, owned,
  what a true value would add, evaluated against the same tree. The caller
  raises it through `confirmed` once its store has recorded the path as new.
- Separately, keep one `rules::SequenceState::default()` per consumer.
  Call `CompiledRules::correlate(&event, &tree, &mut scratch, &mut state)`
  once per stamped input, not on first-seen retries. On success,
  `SequenceMatches::visit` passes `(Mode, RuleMatch)` to the callback.
  `Matched::Sequence` cites original earlier steps as `Cited::Event` and
  the last event with its lineage and the rule's severity override.
  Every `process.key` chain respects exec and exit, even on exhaustion.
  An explicit step can advance across exec or finish at exit. Otherwise
  stale evidence is discarded. Let event time drive expiry during backlog;
  use `expire(now)` with boot time only when idle and `clear()` on publication.
  The longest enabled sequence window grouped by `process.key` sets the
  lifetime of exec and exit barriers. `len()` and `is_empty()` describe
  live partials. `evicted()` counts partial evictions and `barrier_evicted()`
  counts barrier evictions separately across clears.
- On `EventMatches` and `SequenceMatches`, `evaluated()` distinguishes
  an enabled rule or step that ran from an empty dispatch. `ip_checked()`
  requires a lookup against a nonempty IP set with a nonzero port and a
  specified, non-multicast address. Misses and grouping lookups count.
  Sequence replay, barrier maintenance alone and passes that evict
  partials set neither flag. Replaying held first-seen hits does not count.
- Each pass has 67,108,864 ordinary work units and a separate 276,824,064
  units for regex and glob scans. Each such scan charges the group
  reservation times the input length in bytes plus one end position,
  even on a miss or empty argument. Either overrun returns
  `Err(WorkExhausted)`, never a nonmatch or earlier partial hits. Reuse the
  scratch on the next event. See [RULES.md](../../docs/architecture/RULES.md)
  section 12 for calibration and scoped measurements. The daemon publishes
  compiled generations (P3.1.9) and counts exhaustion once per input
  across passes (P1.6.4, [agent](../agent/README.md)).

Files: `limits.rs` (every section 10 limit), `diag.rs` (codes and
diagnostics), `yaml.rs` (YAML subset), `fields.rs` (field table),
`literal.rs`, `glob.rs`, `pattern.rs` (operands), `model.rs`,
`parse.rs` (document schema), `set.rs` (rule set and failure policy),
`set/compiled.rs` (generation assembly and failure isolation).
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
- `aho-corasick` 1.1 (MIT OR Unlicense, already used by `regex`):
  overlapping prefix, suffix and substring matches.
- `regex` 1.13 (byte API, Unicode on; its `RegexSet` builder also measures
  each pattern's compiled size) and `regex-syntax` 0.8 (end-anchor
  analysis, 5.9), both MIT OR Apache-2.0 and one family.

## Rule fields (`src/rules/resolve.rs`)

After `tree.observe(&event)`, `EventFields::new(&event, &tree)` borrows
both inputs. It rejects `alert.raise`. This is field resolution only:
no I/O, operator evaluation or live rule publication (P3.1.9).

- `values(Field)` yields one `Option<FieldValue>` per candidate: one for
  ordinary fields, one per ancestor nearest first, or one `None` if the
  chain is unknown. Start a new walk for each independent ancestor entry.
  `None` means a supported field is absent, not zero, false or empty.
  Reserved names fail parsing (R019), even with `exists: false`.
- Text and paths keep raw bytes and truncation. `Args` borrows `Argv`,
  preserving argument boundaries and both argument and list cut flags.
  Only `cmdline` joins arguments with spaces, keeping the list's cut flag.
- Actor snapshots and `process.exec` payloads come from the event. Other
  actor exec facts, lineage and target details use retained lifetimes at
  the event's monotonic time, not `get(key)` on the latest lifetime.
  A fork can prove an earlier creator identity, but only images observed
  by event time supply fields. A gap or shared exit and restart instant
  leaves tree reads absent even after a refused restart. The payload's
  `target.key` and `target.pid` need no tree record.

See [RULES.md](../../docs/architecture/RULES.md) sections 4–6 for sources,
creator precedence and startup snapshot limits. Boundary cases are in
`src/rules/resolve/tests.rs` and `src/process_tree/tests.rs`.

## Content packs (`src/pack/`)

Verifies a detection content pack against its manifest (PACKS.md) before
any content is parsed, and decides whether a pack may replace the active
one. Pure: the loader reads the manifest and the entries; no clock.

- `verify_pack(manifest bytes, entries, AgentVersion)`: the line-format
  manifest (header, content format versions, `min_agent`, inventory with
  SHA-256 and size, path rules) checked against the entries the loader
  read: missing, extra, changed and irregular files. Returns a
  `VerifiedPack` (manifest, manifest digest, content files in inventory
  order with their kind) or a `PackError` with every finding (codes P001
  to P018, at most 100, quoting at most 64 escaped bytes). Each listed
  file is hashed once, only when its size matches; unlisted files never.
- Glue: `VerifiedPack::rule_files(source)` gives `RuleFile`s for
  `load_compiled_rules`; `files_of(kind)` selects files relative to their
  kind directory. The agent parses IOC lists and compiles YARA sources
  from these bytes. FIM inventory verification does not configure watches.
- `decide(active, candidate, Request)`: replace, same, or refuse (other
  pack, older, conflict, not the previous pack). Older packs pass only as
  `Request::Rollback { previous }` with the stored record of the
  previous pack. The agent uses `Install` against the running pack on
  reload, not automatic rollback.
- `AgentVersion`: the agent's `CARGO_PKG_VERSION` against `min_agent`
  (a pre-release is older than its release).

Files: `limits.rs`, `diag.rs` (codes, `PackError`), `manifest.rs`
(parser, `ContentKind` with the supported format versions),
`verify.rs`, `version.rs`. Tests in `tests/pack_*.rs`: each code at
its position, inventory checks, hostile manifests, version boundaries and
every row of `decide`, drift against PACKS.md and the content parsers,
and `pack_repository`, which verifies the repository's `rules/`.
`tests/modes.rs` covers the effective modes.

## Alerts (`src/alert/`)

How a match becomes an `alert.raise` event (DETECTION.md, alert model;
RULES.md section 8), and how repeats merge into it. Pure: no clock, no
I/O, no lookups; no dependency on the store.

- Builders: `build_rule_alert(&RuleMatch)` for a behavior rule match
  (`Matched::Single`, `Sequence` or `Threshold` with the cited events,
  the rule, the override's severity and a `Context` of facts the caller
  resolved: lineage chain, target process, account name, digests);
  `build_yara_alert(&YaraMatch)` for one matched YARA rule (rule id
  `yara:<namespace>:<rule>`, never cut: Y011);
  `build_known_bad_alert(&KnownBad)` for an IOC hash match (rule id
  `ioc:<list id>`); `build_agent_alert(AgentAlert, ..)` for health alerts
  (`agent:queue-loss`, `agent:pack-refused`,
  `agent:local-rules-skipped`, `agent:sensor-failed`,
  `agent:rule-homes-dropped`, `agent:rule-homes-read-failed`,
  `agent:rule-evaluation-exhausted`, `agent:store-capped`;
  `AgentAlert::ALL`). Each returns
  a `SensorEvent` the pipeline stamps.
- `Alerter`: the builders behind a bounded dedupe table (`Deduper`):
  key = rule id, process key, object (RULES.md 8.3); window 10 minutes
  fixed from the first match; at most 1024 keys, expired first evicted, a
  full table raises full alerts and counts them. Returns `Raise` (stamp,
  `bind` the ticket to the stamped key, store), `Update` (apply to the
  stored alert), `Merged` (`bind` returns the update) or `Suppressed`
  (an allowlist entry exempts the match; checked before dedupe, see
  below). `forget` after a failed insert or a missing original, not a
  transient failure to update it. `abandon` if the alert was never emitted.
  A repeat updates count and last seen, not the original severity, evidence
  or cited events.
  Process evidence keeps the newest 16 entries including the actor.
  Counters: raised, merged, evicted, table full.
- `Alerter::integrity` builds `fim:content-changed` from a watched event.
  `evidence.files[0]` holds the current path, ID and SHA-256. Only this file
  qualifies for hash allowlisting. `evidence.dedupe.object` holds `file.path`,
  `file.id`, `fim.previous_sha256` and `fim.current_sha256` in that order.
  The previous file's identity is unknown.
- The live evaluator passes single-event or sequence matches with the
  effective severity and lineage. The builder can represent a threshold,
  but compilation rejects threshold rules. Content checks use `KnownBad`
  for the selected hash entry or `YaraMatch` per retained public hit.

Files: `mod.rs` (`Alerter`, outcomes), `build.rs` (inputs and
builders), `object.rs` (the dedupe object per kind), `dedupe.rs` (the
table). Tests: `src/alert/tests.rs` (pinned wire forms, each object kind,
window edges, bounds, identity) and `tests/alert_flow.rs` (stamping out
of order, a failed store, a full table).

## Allowlists (`src/allowlist/`)

Entries that exempt an alert by path, hash, lineage, user or rule, each
optionally narrowed to one rule and with an optional expiry
(ALLOWLISTS.md). Pure: the agent reads the store.

- `Entry::parse(id, scope, value, rule, expires)`: validates the stored
  parts as hostile input (`EntryError`): absolute normal paths, no `/`
  and no directory of one component, lowercase SHA-256 hex, 2 to 4 lineage
  paths, no superuser, printable rule ids, no `agent:` ids.
- `Allowlist::new(entries)`: at most 4096, ordered by id.
  `Allowlist::check(&Alert, now)` returns the lowest live matching entry;
  `None` for `agent:` and `critical` alerts. An entry with expiry `E`
  matches while `now < E`.
- `Alerter::set_allowlist(Arc<Allowlist>)`: every match is built and
  checked before dedupe, by the alert's wall time; a suppressed match
  takes no dedupe entry.
- For manual forward actions the agent checks expiry at operation time.
  It uses `Entry::blocks_manual` even for `critical` alerts. A match on
  one file or incomplete evidence can block the action. Any live entry
  blocks a forward tree action: descendants lack independent evidence.
  An unavailable or invalid allowlist blocks all forward actions.

Files: `mod.rs` (limits, `Allowlist`), `entry.rs` (scopes, values,
matching). Tests: `tests/allowlist.rs` (each scope at its bounds, near
misses, the expiry instant, never-exempt alerts, the set) and
`tests/allowlist_flow.rs` (the alerter: before dedupe, an entry added
while an alert is open, expiry by event time, critical, health and
known-bad alerts).

## Incidents (`src/incident/`)

Groups raised alerts of one activity (INCIDENTS.md): the same process
tree, else the same login session. Pure: no clock, no I/O, no store.

- `Incidents::raised(&Event)`: the stamped, stored `alert.raise`
  event. Tree first (the nearest alerted ancestor in the alert's
  `evidence.processes`, by process key), then the login session leader
  (by process key, only with a tty or login address), else a new
  incident. Health alerts (`agent:`) join none. The desktop's Activity
  label does not exclude stored alerts from grouping.
- `Incidents::repeated(&AlertUpdate)`: a dedupe repeat moves its
  open incident's last seen and activity time, without adding a rule
  or changing severity. `AlertUpdate` carries the newest match's `last_mono`.
- `Incidents::expire(mono, wall)`: closes idle (30 min) and old (24 h)
  incidents; the other calls do it first too.
- Each call returns `IncidentChange`s (the whole `Incident` state and
  the alert to link) for `Store::record_incident`. Id: the opening
  alert's key. Severity: the highest alert, one level up (to `high` at
  most) with 3 distinct rules of at least `low`. A `low` first-seen
  alert counts; an `info` integrity alert does not.
- Bounds: 256 open incidents (an alert past them opens one closed at once,
  `overflow`), 64 alerts each (then `full`: closed, a new one opens).
  Counters: opened, joined, closed, overflow.

Files: `mod.rs` (tracker, limits), `keys.rs` (tree and session keys).
Tests: `tests/incident.rs` (keys and precedence, pid reuse, sessions,
missing evidence, severity, closing, limits) and `tests/incident_flow.rs`
(the alerter, the allowlist and the tracker together).

## IOC matching (`src/ioc/`)

Known-bad indicators (IOC-LISTS.md): SHA-256 lists for files, IP lists for
the rule field `net.remote.ioc` (`CompiledRules::with_ioc` binds the set of
the same generation). Pure except for hashing, which reads an
open file; no threads, events or directory walks.

- `parse_list(source, path, bytes)`: one list file into its header,
  entries and findings (codes I001 to I104, at most 100 per file, quoting
  at most 64 escaped bytes). Streams over lines without copying them; the
  size limit is checked first.
- `IocSetBuilder`: takes files one at a time, applies the failure policy
  (the pack all or nothing, local files one by one, ids and totals across
  lists) and builds an immutable `IocSet` with a process-unique
  generation. The agent swaps sets whole (`Arc`). If a pack is active,
  refusing its replacement leaves the running generation unchanged.
- `IocSet::lookup_sha256`: binary search in one sorted array of digests,
  metadata in a side table (36 bytes per entry). `IocSet::lookup_ip`: one
  sorted array per prefix length, longest prefix first, IPv4-mapped
  addresses as IPv4; the most specific network wins. No allocation.
  `net.remote.ioc` exposes membership only, not the list, network or
  label. The behavior rule supplies the alert id and severity. Only hash
  hits use `ioc:<list id>`. Source and licence stay in the list header.
- `open_regular(path)`: `O_PATH | O_NOFOLLOW`, `fstat`, regular files only,
  reopened by `/proc/self/fd`; `FileIdentity::of(&File)` for descriptors
  from fanotify.
- `FileHasher::hash(&File, &HashLimits)`: SHA-256 by `pread` in 256 KiB
  chunks, size cap, deadline checked between chunks, identity checked
  after the read; typed outcomes (`NotChecked`).
- `VerdictCache`: digests by identity (device, inode, size, mtime,
  ctime), bounded, CLOCK eviction, one mutex around the map, refuses files
  changed in the last 2 seconds.
- `check_file(&File, &IocSet, &VerdictCache, &mut FileHasher, &HashLimits)`:
  identity, cache, hash, lookup; `FileVerdict::Clean`, `KnownBad` or
  `NotChecked`.

Files: `limits.rs` (every limit and default), `diag.rs` (codes),
`parse.rs`, `set.rs`, `hash.rs`, `cache.rs`, `check.rs`. Tests in
`tests/ioc_*.rs`: each code at its position, each limit at its boundary,
hostile files, lookups, NIST vectors, the safe open, the cache and an end
to end check with the EICAR test file (assembled at run time), plus the
drift test against IOC-LISTS.md. `tests/ioc_scale.rs` has an ignored
`measurements` test (run it in release with `--ignored --nocapture`).

Sample measurements (release build):

- Parsing 10^6 SHA-256 lines (65 MB): 0.35 s; building the set: 0.04 s.
- Hash set: 36 bytes per entry at 10^4, 10^5 and 10^6 entries; lookups
  about 100, 175 and 480 ns. A `HashSet<[u8; 32]>` costs 54, 43 and 69
  bytes per entry for 20 to 110 ns lookups: the sorted array halves the
  memory at a million entries, and lookups run per scanned file.
- IP set of 10^5 networks: about 25 ns per lookup, 1.4 MB.
- SHA-256: 1.8 GB/s with the CPU's SHA extensions (64 MiB in 37 ms from
  the page cache), 445 MB/s with the portable code (64 MiB in 151 ms).

### Dependencies

- `sha2` 0.11 (RustCrypto, MIT OR Apache-2.0), without default features:
  SHA-256 with run-time detection of the x86 SHA and ARMv8 extensions
  (`cpufeatures`); the `unsafe` stays inside that crate.
- `rustix` (already in the workspace) with `fs` and `std`: `O_PATH`
  opens and `fstatfs`.

## YARA-X scanning (`src/yara/`)

Compiles YARA rule files into one rule set and scans one open file with
it, within size, time and memory limits (docs/architecture/YARA.md). Rule
files and scanned files are hostile; a panic inside YARA-X never reaches
the caller. The agent compiles verified pack sources when loading a
generation. On-demand scans use a separate worker. Post-exec YARA,
system watches and opt-in Downloads share the `live-scan` worker
([triggers and budgets](../../docs/architecture/DETECTION.md#content-scanning-and-updates)).

- `compile(&[RuleSource])`: files named `<namespace>.yar`, each in its
  own namespace, all or nothing. Counts, sizes and names are checked
  before parsing; rule count, pattern count, compiled size and alert id
  length after. Content format 1 (YARA.md 2.1): no `include`, slow
  patterns and loops are errors, modules `elf`, `hash`, `math`,
  `string`, `time`. Findings Y001 to Y011 with file, line and column
  (`YaraError`); only the first 100 YARA-X errors are copied, the rest
  counted. `YaraRules` has a process-unique generation. `rule_count()`
  includes private helpers; `public_rule_count()` counts only rules that
  can report a hit. Private helpers alone are not a detector.
- `YaraScanner::new(&YaraRules, ScanLimits)`, one per worker;
  `scan(path, &File)`: target by content type (ELF; scripts by `#!` or
  name suffix; media and anything else skipped) and size, then
  `FileHasher` under the deadline, keeping each hashed chunk as the scan
  buffer (one read; the scanned bytes are the digest's), then the YARA-X
  match with the time left. `YaraVerdict`: `Matched` (up to 16 rules
  with escaped metadata), `Clean`, `TimedOut` (including a no-hit scan
  that ended past the deadline), `Skipped`, `NotChecked`, `Failed`.
  The agent's [on-demand result](../ctl/README.md#scan) separates IOC and
  YARA checks. A non-target needs a SHA-256 lookup to report `clean`;
  hashing alone is not a verdict. A verified digest can still match an IOC
  after a YARA timeout without making the scan complete.
- `content_type(path, head)`: the target selection alone.

Files: `limits.rs`, `diag.rs` (codes), `compile.rs`, `target.rs`,
`scan.rs`. Tests: `tests/yara_compile.rs` (each code, format 1
restrictions, hostile rule files, alert id bounds, a verified pack's
files, the code table against YARA.md), `tests/yara_scan.rs` (match, no
match, skips, timeout, caps, threads); `tests/yara_scale.rs` holds an
ignored `measurements` test (docs/research/2026-12-13-yara-x.md).

### Dependencies

- `yara-x` 1.25.0 (BSD-3-Clause), without default features:
  `constant-folding`, `exact-atoms`, `fast-regexp` and the `elf`,
  `hash`, `math`, `string`, `time` modules. It brings Wasmtime and
  Cranelift: footprint in docs/research/2026-12-13-yara-x.md.
