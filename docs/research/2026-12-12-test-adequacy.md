# Test adequacy of common, store and sensor-linux

- Date: 2026-12-12
- Task: P1.5.2
- Status: complete
- Appendix: [2026-12-12-test-adequacy-mutants.md](2026-12-12-test-adequacy-mutants.md)
  (every missed mutant and its class)

## Question

About 20 tasks were merged in one day, each by a worker that wrote its own
code and its own tests. The tests pass. Would they fail if the code were
wrong? The owner asked for this to be checked (2026-12-12) for the merged
crates `common`, `store` and `sensor-linux`, and for the method to be
written down so later crates get the same pass before their phase ends.

## Summary

- Mutation testing with cargo-mutants 27.1.0 over every mutant it
  generates in the three crates (1187), before and after this task:

  | Crate | Mutants | Caught | Missed | Unviable | Timeout | Score | Wall |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | common, before | 620 | 442 | 30 | 136 | 12 | 93.6 % | 270 s |
  | common, after | 620 | 455 | 18 | 136 | 11 | 96.2 % | 286 s |
  | store, before | 113 | 81 | 19 | 13 | 0 | 81.0 % | 37 s |
  | store, after | 113 | 98 | 2 | 13 | 0 | 98.0 % | 31 s |
  | sensor-linux, before | 454 | 363 | 61 | 30 | 0 | 85.6 % | 71 s |
  | sensor-linux, after | 454 | 406 | 16 | 30 | 2 | 96.2 % | 152 s |

  Score is caught / (caught + missed). Timeouts are mutants under which a
  test hung: detected, but not in the score.
- Of the 110 mutants missed before, 72 were real behaviour no test checked
  (class a), 20 equivalent (b), 4 unreachable in a unit test (c) and 14
  display text only (d). After: 0 a, 20 b, 4 c, 12 d. Every class a
  mutant now has a test that the final run shows catching it.
- No product bug was found. Every new test passed against the code as it
  is; the gaps were in the tests, not in the code.
- `common` was already well tested: wire forms pinned as literal JSON,
  limits tested at and one past the boundary, exact error variants. The
  weak spots were `store`'s open path (`SQLITE_OPEN_NOFOLLOW`, side files,
  error causes, the process key columns) and `sensor-linux`'s walk: 8 of
  its 22 counters and several read limits were never checked.
- 29 tests added: common 147 to 152, store 37 to 45, sensor-linux 50 to
  66. No test was weakened, ignored or removed; no exclusion was added.
- Mutation testing only checks that tests notice changes to code that
  exists. It cannot find a missing check, a wrong rule or a wrong
  specification, and it does not replace integration or privileged tests.
  None of those exist yet for the agent as a whole.

## Method

Tool: [cargo-mutants](https://mutants.rs/) 27.1.0, MIT
([crates.io](https://crates.io/crates/cargo-mutants),
[source](https://github.com/sourcefrog/cargo-mutants)). A developer tool,
installed with `cargo install --locked` into a throwaway root in the temp
area; it is not a dependency of any crate, so the ADR-0009 allowlist does
not apply. It copies the source tree to a scratch directory, applies one
mutation at a time (replace a function body with a value, swap a binary
operator, delete a match arm or a `!`, replace a match guard with
`true` or `false`), builds and runs the crate's tests, and records
whether a test failed (caught), none did (missed), the mutant did not
compile (unviable) or the tests hung (timeout)
([mutation patterns](https://mutants.rs/mutants.html),
[output files](https://mutants.rs/mutants-out.html),
[timeouts](https://mutants.rs/timeouts.html)). Functions under
`#[cfg(test)]` are never mutated. It does not mutate code that derives
generate (serde), so the derived `deny_unknown_fields` rules and field
names are covered only by the review below.

Commands (repeatable from [tests/README.md](../../tests/README.md#test-adequacy)):

```sh
cargo install --locked cargo-mutants --root "$TOOLS"
export TMPDIR=<scratch dir>    # the per-job tree copies go here
unset CARGO_TARGET_DIR         # one target dir per copy
ulimit -v 4194304              # see "Memory" below
cargo mutants -p antimalware-store -j 4 --no-shuffle --timeout 20 -o "$OUT/store"
cargo mutants -p antimalware-sensor-linux -j 4 --no-shuffle --timeout 20 -o "$OUT/sensor"
cargo mutants -p antimalware-common -j 4 --no-shuffle --timeout 20 -o "$OUT/common"
```

- Every generated mutant of the three crates was tested, before and after;
  nothing was sampled and nothing excluded. No configuration file is
  needed: `-o` keeps `mutants.out` out of the tree.
- `-p` mutates one package and runs only its tests: unit tests, its
  `tests/` directory and `sensor-linux`'s live `/proc` tests (stable
  across all runs; they caused no flaky result).
- Host: 16 cores, shared with other workers (load 15 to 23 during the
  runs), `/tmp` on tmpfs. The baseline ran with `-j 5` and the automatic
  timeout (20 s); later runs with `-j 4 --timeout 20`. Wall times vary
  with the load and with timeouts (each costs 20 s).
- Memory: some mutants make a test loop while allocating (`LineSplitter::pop`
  always returning a line feeds an ever-growing `Vec` in a test helper).
  With several such mutants running at once, one run of `common` was
  interrupted part-way while they ran, most likely by the host's
  out-of-memory handling (not confirmed: the kernel log was not readable).
  Capping each process's address space at 4 GiB (`ulimit -v`) makes such
  a test die alone; the cap did not change any unviable count.
- Each missed mutant was classified by reading the code (appendix), as
  a (missing test), b (equivalent: one sentence says why no input can tell
  it apart), c (unreachable in a unit test, or defensive) or d (display or
  debug text). Then a test was written for every class a mutant and the
  crate re-run until none was left.

## Findings

### Mutation results

Class a mutants, grouped (full list in the appendix):

- **store, opening** (3): `SQLITE_OPEN_NOFOLLOW` could be dropped from the
  open flags without a test noticing; it guards against a symlink swapped
  in after `prepare` checked the file. Creation errors other than "exists"
  (a read-only parent or state directory) were not checked for their path
  and cause.
- **store, alerts and errors** (13): the `pid` and `proc_start_ns` columns
  of `alerts` and `events` were written but never read back by a test;
  `Error::source` was unchecked.
- **sensor-linux, walk** (28): `failed`, `mappings_cut`, `fds_cut`,
  `sockets_cut`, `maps_lines_skipped`, `net_lines_skipped`,
  `net_tables_cut`, and `files_failed` and `files_denied` for the
  `/proc/net` tables, were never asserted; `ESRCH` as "process gone" was
  untested; a cut descriptor listing could report a missing standard
  stream as closed; `read_bounded` was never tested at its limit.
- **sensor-linux, parsers and limits** (17): the `maps` line cap never had
  to apply; a line split over several reader chunks could escape
  `Lines`' limit; interrupted reads; four read limits (`CMDLINE`,
  `CGROUP`, `MOUNTINFO` line, `MAPS` line) could shrink without a test
  failing; the fd generated-name limit was only tested 11 bytes past it;
  terminal majors above `0xfff`; a socket peer with only an address or
  only a port; the cgroup v2 line rule.
- **common** (11): a `LineSplitter` that never frees popped lines (memory
  per control client grows without bound) passed every test; error key
  paths inside lists and at the 256-byte cut; bounded error text cut inside
  a multi-byte character could exceed its limit; `PageSize::get` and
  `RequestId::get` were never checked beyond trivial values.

The 4 class c mutants are counters for situations a temp-dir tree cannot
produce: `read_dir` failing mid-listing and more than 4,194,304 processes
(`walk.rs:183`, `walk.rs:195`). The 20 class b mutants are `|` against
`^` on disjoint bit fields (14), comparisons that cannot be equal or have
equal outcomes at equality (4), a serde field-count hint, and one match arm
that falls through to the same value.

### Review of what the tests assert

Beyond the mutants, the tests of the security-relevant modules were read
for assertions that cannot fail or check too little.

- `common`: no finding of weight. Round trips are pinned against literal
  JSON, never against a value built with the code under test; hostile
  input checks the exact `LineError` or `ParseError`; limits are tested
  at and one past the boundary (`Ident`, `Cursor`, `PageSize`,
  `KindFilter`, config size, line length).
- `sensor-linux` hostile-input tests (`stat_rejects_hostile_input`,
  `status_rejects_malformed_used_lines`,
  `cgroup_rejects_forged_and_malformed_lines`, `malformed_lines_are_errors`
  in `maps.rs`, `malformed_rows_are_errors` in `net.rs`) assert only
  `is_err()`, not which `Malformed` kind. Fixed for `parse_stat`
  (`stat_errors_name_what_is_wrong`), where a mutant showed it matters;
  accepted for the others, whose callers count every kind the same way.
- `sensor-linux` boundary tests were well past the limit, not at it
  (`text_the_kernel_never_writes_is_rejected` used 266 bytes for a 255-byte
  limit; the stat size test used limit + 1 only through a full walk).
  Fixed (`generated_names_are_limited_to_name_max`,
  `bounded_reads_flag_only_longer_files`).
- `store`: `refuses_a_missing_parent` accepted any `Error::Io`; fixed by
  checking the cause (`errors_say_what_is_wrong_and_keep_their_cause`).
- Root-dependent tests return early as root and then pass without testing
  anything: `unreadable_files_are_counted_not_fatal`,
  `unreadable_standard_streams_are_counted`, the denied part of
  `net_table_problems_are_counted` and `creation_errors_keep_their_path_and_cause`.
  If CI runs tests as root they test nothing; the mutants they kill
  (`open.rs:48`, `open.rs:67`, `walk.rs:285`) would survive there.

Behaviour with no test that mutation cannot see (missing code would have
no mutant), compared with the module docs:

- `store` decoding of damaged or tampered rows (`Error::Malformed` for
  `alerts.event`, `alerts.acked_by`, `events.event`): documented, never
  tested. Added `tampered_rows_are_errors_that_name_the_column` (it also
  bypasses the schema's `CHECK` as someone editing the file could); a
  manual mutation of each decode check makes it fail.
- `store` atomicity of `acknowledge_alert`: only `store_alert` was tested
  for rollback. Added `a_failed_audit_write_leaves_the_alert_unacknowledged`.
- `store` side files: a symlinked `-wal`, `-shm` or `-journal` and a
  wider `-journal` were documented refusals with no test. Added.
- `store` opening follows a symlink for the state directory itself
  (`fs::metadata`); only the files are checked with `symlink_metadata`.
  The docs do not promise otherwise and the target must still be owned by
  the effective uid with mode `0700`; noted, not changed.

### Bugs

None. No product code was changed.

## Implications

- The same pass for `engine` and `agent` is P1.5.3. Run it on the full
  crate, classify every missed mutant in a table like the appendix, and
  write the tests before the phase ends; use the memory cap.
- New code should come with tests that assert values: counters by exact
  number, errors by variant, limits at and one past the boundary. Most
  class a mutants here were counters and limits that a test exercised
  without asserting.
- CI (proposal only; the workflow is not changed here): a full run of the
  three crates took about 8 minutes of wall time with 4 to 5 jobs on 16
  shared cores, so roughly 20 to 30 minutes on a 4-core runner; too slow
  for every pull request. Options: a weekly job over all crates that fails
  on a new missed mutant not in a checked-in list, and `--in-diff` on
  pull requests to test only mutants in changed code
  ([in-diff](https://mutants.rs/in-diff.html)), which costs minutes. Either
  needs the memory cap.

## Follow-up

- P1.5.3: the same pass for `crates/engine` and `crates/agent`.
- Owner decision: whether CI gets a mutation job (above), and whether
  tests that skip as root should fail or print a notice instead of passing.
- Raw reports (baseline and final `missed.txt`, `caught.txt`,
  `timeout.txt`, `unviable.txt`, `outcomes.json`) were kept in the
  worker's temp area, not in the repository.

## Update 2026-12-13: engine (P1.5.3)

The same pass for `crates/engine`: the rule parser (`src/rules/`,
P3.1.2) and the IOC lists, hashing and verdict cache (`src/ioc/`,
P3.3.1). Both read hostile input; the IOC code also opens and hashes
attacker-controlled files and caches by file identity. Appendix:
[2026-12-13-test-adequacy-mutants-engine.md](2026-12-13-test-adequacy-mutants-engine.md)
(every missed mutant and its class).

### Method and commands

As above, per crate, cargo-mutants 27.1.0, every generated mutant
(1494), nothing sampled or excluded, `--in-place` not used:

```sh
export TMPDIR=<scratch dir>    # the per-job tree copies go here
unset CARGO_TARGET_DIR
ulimit -v 4194304
cargo mutants -p antimalware-engine -j 4 --no-shuffle --timeout 150 -o "$OUT/baseline"
```

- Timeout: the unmutated tree built in 6 s and tested in 34 s (debug
  build; `tests/hostile.rs` takes 14 s and `tests/ioc_scale.rs` 11 s of
  it). 150 s is about 4.4 times that, enough under a load of 15 to 28 on
  16 shared cores.
- Memory cap: the 4 GiB cap of `tests/README.md` was kept. The largest
  unmutated test binary peaks at 471 MB resident (`ioc_hostile`;
  `ioc_scale` 328 MB, `hostile` 302 MB), so the cap never touched a
  legitimate test. The ignored `measurements` test is not run by
  cargo-mutants.
- Disk: each job copies the tree and builds its own target directory,
  about 1.1 GB per job. `/tmp` is a tmpfs with a per-user quota shared
  with other workers. The quota ran out twice during the baseline run
  (once while another build wrote to it, once at the very end). The
  affected mutants were found by searching every mutant log for
  `os error 122`, `Disk quota exceeded`, `No space left`, `failed to
  write` and linker failures: three logs, all of `trim_bytes` in
  `ioc/parse.rs` (two recorded as unviable, one not recorded at all).
  All six `trim_bytes` mutants were re-run on an unchanged copy of the
  baseline tree with `-f crates/engine/src/ioc/parse.rs --re trim_bytes`;
  the table below uses the re-run's outcomes for them.

### Baseline

Code as on `main` at the start of P1.5.3. Wall time 6041 s with
`-j 4` (plus 97 s for the re-run). Score is caught / (caught + missed);
`check.rs` has two mutants, both unviable.

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| config_file.rs | 29 | 20 | 6 | 2 | 1 | 76.9 % |
| control.rs | 2 | 0 | 0 | 0 | 2 | n/a |
| control/access.rs | 63 | 54 | 5 | 4 | 0 | 91.5 % |
| control/server.rs | 206 | 74 | 64 | 28 | 40 | 53.6 % |
| control/socket.rs | 46 | 31 | 11 | 4 | 0 | 73.8 % |
| control/tap.rs | 85 | 63 | 4 | 17 | 1 | 94.0 % |
| daemon.rs | 34 | 16 | 5 | 5 | 8 | 76.2 % |
| identity.rs | 53 | 31 | 16 | 5 | 1 | 66.0 % |
| lib.rs | 3 | 0 | 3 | 0 | 0 | 0.0 % |
| logger.rs | 18 | 10 | 2 | 1 | 5 | 83.3 % |
| main.rs | 1 | 1 | 0 | 0 | 0 | 100.0 % |
| pipeline.rs | 19 | 8 | 2 | 8 | 1 | 80.0 % |
| queue.rs | 108 | 53 | 10 | 13 | 32 | 84.1 % |
| reload.rs | 22 | 14 | 0 | 8 | 0 | 100.0 % |
| runner.rs | 33 | 10 | 8 | 11 | 4 | 55.6 % |
| service/notify.rs | 24 | 14 | 3 | 3 | 4 | 82.4 % |
| service/watchdog.rs | 29 | 18 | 3 | 3 | 5 | 85.7 % |
| stage.rs | 18 | 10 | 3 | 4 | 1 | 76.9 % |
| test_hooks.rs | 31 | 7 | 7 | 4 | 13 | 50.0 % |
| agent | 824 | 434 | 152 | 120 | 118 | 74.1 % |

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| args.rs | 18 | 11 | 2 | 5 | 0 | 84.6 % |
| conn.rs | 23 | 6 | 3 | 10 | 4 | 66.7 % |
| main.rs | 20 | 18 | 1 | 0 | 1 | 94.7 % |
| output.rs | 43 | 41 | 2 | 0 | 0 | 95.3 % |
| ctl | 104 | 76 | 8 | 15 | 5 | 90.5 % |

### Classes of the missed mutants

Of the 154 mutants missed in the baseline, 128 were real behaviour no
test checked (class a), 22 equivalent (b), 2 unreachable in a unit test
(c) and 2 display text only (d). Class a per file: rules `parse.rs` 31,
`model.rs` 22, `yaml.rs` 7, `glob.rs` 4, `set.rs` 3, `pattern.rs` 2,
`diag.rs`, `fields.rs` and `literal.rs` 1 each; ioc `set.rs` 19,
`parse.rs` 17, `cache.rs` 11, `hash.rs` 8, `limits.rs` 1. Grouped by
what was untested (full list in the appendix):

- **rules, the parsed model**: most accessors of the model were
  never read by a test, and several parser branches only fed them:
  `lt`, `le` and `gt` could all become `ge`, `all` could become
  `none`, `nocase` could be always on, the `ref` step index could be
  always 0, `kill` could be `tree: true` by default, explicit action
  targets could be dropped, `block_ip`'s default expiry of 1 h could be
  missing or given to every action, and `false` for a bool field could
  be refused. The evaluator (P3.1.3) will read exactly these values.
- **rules, validation**: pack ids with 5 digits or a letter
  (`LNX-EXEC-12a4`) passed; escape, BEL and other control characters
  were allowed in a multi-line description; a reference of just
  `https://` passed; steps of the same kind cancelled out in the kind set
  of a sequence, so a `by` field missing on one step escaped R030; an
  `int` field could `ref` a `uid`; regexes did not count as text
  patterns; the per-file regex budget and the global regex and literal
  totals were never tested at their limit; a CIDR literal whose lowest
  network bit is set was refused under a mutant; escapes inside a glob
  set and one-byte ranges (`[a-a]`) were untested; override step aliases
  had no test; R001 columns after non-ASCII text, directives after the
  first line, and the messages of R011, R012, R025 and R033 (`isolate`).
- **ioc, hashing and open**: `O_NONBLOCK` and `O_CLOEXEC` on the
  reopened descriptor could be dropped; a read error (not `EINTR`) was
  never produced, so a hasher that retries every error forever passed;
  the 256 KiB chunk size; `OpenError::source`.
- **ioc, cache**: a wall clock before 1970 turned into one after it
  (the racy-timestamp guard then accepts files changed "in the future");
  `memory_bytes` was never checked against its layout.
- **ioc, lists and set**: `memory_bytes` of the set; the I015
  message naming the total; the I104 warning at exactly /8 and /16;
  indented header lines (IOC-LISTS.md 2.1); the order of a control
  character and bad UTF-8 on one line; versions like `1a`; the CSV hint,
  the parentheses and `WITH` message and the GPL message for `LGPL-` and
  `AGPL-` ids; `path`, `is_empty`, `dropped_findings` and
  `ListType::as_str`.

The 22 class b mutants are `|` against `^` on bits that never overlap
(7), `ok &= ...` flags whose error is already reported (4), counters of
a list the set builder no longer reads (2), comparisons whose operands
cannot be equal or agree at equality (4), the CLOCK sweep bound and hand
arithmetic (2), a match arm whose fallback gives the same value, an
empty root already reported as R006, and a read past the expected end
that ends as `Changed` either way.
The 2 class c mutants are the `EINTR` retries of `pread`, which a test
cannot provoke on a regular file; the 2 class d mutants are `Display`
of `OpenError` and `NotChecked`.

### Review of what the tests assert

- Hostile-input tests (`tests/hostile.rs`, `tests/ioc_hostile.rs`)
  checked bounds (time, findings, message length) and "is an error" but
  not which error. Several inputs do not test what their names say: the
  IOC inputs `nuls` and `lone crs` are each one 1 MiB line, so only
  I002 is reached (NUL and lone CR are covered at their position in
  `ioc_codes.rs`); `aliases` fails as a YAML syntax error (undefined
  alias, R002), not as R003; `long scalars` fails on its duplicate keys
  (R004). Added `hostile_inputs_fail_with_the_expected_first_code` to
  both files, which pins the first code of every input.
- Forbidden YAML features were tested on scalars in block maps only.
  Added `forbidden_features_are_found_in_every_position`: anchors and
  tags on flow and block collections, keys and list items, aliases as
  keys, nulls in lists and flow maps, merge keys in nested maps; each
  with code and position.
- Tests that accept any error: `open_regular` of a missing path matched
  any `OpenError::Io`; now the cause (`NotFound`) is checked. The I015
  totals test checked only which file was skipped; now the finding and
  the limit it names.
- Boundary tests not at the boundary: I104 used /7 and /15, never /8 and
  /16; the regex and literal totals stop one rule past a total that the
  rule sizes do not divide, so equality was never reached. Fixed with
  direct tests at the limit.
- The cache's racy-timestamp guard is tested at the edge of its window
  (`now - 2 s` stored, one nanosecond later refused) with an injected
  `now`: no gap. CLOCK eviction is tested to keep its bound and spare
  referenced entries: no gap.
- Non-local file systems bypass the cache (`check_file`), but no test
  checked it (the condition is a variable, which cargo-mutants does not
  mutate). Added `files_on_non_local_file_systems_bypass_the_cache`
  with `/sys/kernel/btf/vmlinux` (sysfs, a real size, old times; ADR-0011
  requires BTF). It prints a notice and passes when that file is not
  readable, as in a container without `/sys`; it then tests nothing.
- Timing: `a_rewrite_between_chunks_is_a_change`,
  `the_budget_stops_between_chunks` and
  `the_budget_stops_a_large_file_mid_way` sleep or use a 1 ms budget,
  and `end_to_end` waits 2.2 s for the racy window. They passed in every
  run here; the new tests use injected deadlines and times only.
- Drift tests: one entry of each table was changed by hand in a scratch
  copy (RULES.md section 10 limit value, an 11.2 condition, a field's
  class and a field's name in section 4; IOC-LISTS.md section 6 limit and
  a 7.2 condition; the constants `REGEXES_MAX` and `LABEL_MAX_BYTES`).
  Every one of the six drift tests failed on its change. They compare the
  whole tables, so they catch a drift in either direction.

Requirements with no test that mutation cannot see:

- The list of local file systems (`LOCAL_TIMESTAMP_FS`) is tested only
  for tmpfs (in) and procfs and sysfs (out). A wrong magic number for
  ext4, xfs or btrfs would only make those files uncached (slower, not
  wrong); a non-local file system added by mistake would trust a
  server's timestamps. A test needs those file systems mounted.
- `open_regular`'s check that the reopened descriptor names the same
  inode cannot be reached without a kernel race.

### Final run

On the final tree: wall time 4442 s with `-j 4`, plus 110 s for a
re-run of the 7 mutants of `Parser::action_kind` after one assertion
was added (the final run showed `text == "isolate"` replaced with
`true` missed; the re-run shows it caught). No log of either run shows
a disk or quota error.

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| ioc/cache.rs | 50 | 42 | 2 | 6 | 0 | 95.5 % |
| ioc/check.rs | 2 | 0 | 0 | 2 | 0 | n/a |
| ioc/diag.rs | 33 | 25 | 0 | 8 | 0 | 100.0 % |
| ioc/hash.rs | 67 | 39 | 10 | 12 | 6 | 79.6 % |
| ioc/limits.rs | 12 | 11 | 0 | 1 | 0 | 100.0 % |
| ioc/parse.rs | 295 | 268 | 8 | 19 | 0 | 97.1 % |
| ioc/set.rs | 126 | 103 | 0 | 23 | 0 | 100.0 % |
| rules/diag.rs | 50 | 44 | 0 | 5 | 1 | 100.0 % |
| rules/fields.rs | 35 | 34 | 1 | 0 | 0 | 97.1 % |
| rules/glob.rs | 79 | 75 | 0 | 4 | 0 | 100.0 % |
| rules/limits.rs | 12 | 11 | 0 | 1 | 0 | 100.0 % |
| rules/literal.rs | 33 | 30 | 0 | 3 | 0 | 100.0 % |
| rules/mod.rs | 12 | 9 | 0 | 3 | 0 | 100.0 % |
| rules/model.rs | 165 | 108 | 1 | 56 | 0 | 99.1 % |
| rules/parse.rs | 370 | 319 | 1 | 50 | 0 | 99.7 % |
| rules/pattern.rs | 8 | 6 | 0 | 2 | 0 | 100.0 % |
| rules/set.rs | 56 | 48 | 0 | 8 | 0 | 100.0 % |
| rules/yaml.rs | 89 | 81 | 3 | 5 | 0 | 96.4 % |
| rules (all) | 909 | 765 | 6 | 137 | 1 | 99.2 % |
| ioc (all) | 585 | 488 | 20 | 71 | 6 | 96.1 % |
| engine | 1494 | 1253 | 26 | 208 | 7 | 98.0 % |

Before and after:

| Part | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| rules, before | 909 | 693 | 78 | 137 | 1 | 89.9 % |
| rules, after | 909 | 765 | 6 | 137 | 1 | 99.2 % |
| ioc, before | 585 | 436 | 76 | 71 | 2 | 85.2 % |
| ioc, after | 585 | 488 | 20 | 71 | 6 | 96.1 % |
| engine, before | 1494 | 1129 | 154 | 208 | 3 | 88.0 % |
| engine, after | 1494 | 1253 | 26 | 208 | 7 | 98.0 % |

- Classes after: 0 a, 22 b, 2 c, 2 d. Every class a mutant now has a
  test: 124 are caught and 4 time out (`ioc/hash.rs:433` and `:443`,
  where the new test turns a hasher that retries every read error into
  an endless loop).
- 30 tests added (146 to 176, the ignored `measurements` test included
  in both), and six existing tests given more assertions
  (`escape_bounds_and_escapes`, `networks_reject_host_bits`,
  `accepts_the_dialect`, `positions_count_characters`,
  `per_rule_condition_limits`, `totals_at_the_boundary_and_one_past`).
  New file `tests/model.rs` for the values of the parsed model. No test
  was weakened, ignored or removed; no exclusion or configuration was
  added. The new tests use injected times and deadlines, create files
  only under the temp dir and need no root.
- The hostile-input test that pins first codes adds about 6 s to the
  unmutated debug test time.

### Bugs

No product code was changed. Every new test passed against the code as
it was. One deviation from RULES.md 11.3 was found and is reported, not
fixed:

- `rules/set.rs`, `load_rule_set`: a local file is accepted, its ids
  reserved and its documents counted against the totals before the
  overrides of all accepted files are checked against their rules
  (R033). A file rejected by that late check is skipped, but its ids and
  counts stay. So a later local file that defines one of its ids is
  skipped with R014 ("duplicate id"), although the first file is not
  loaded and 11.3 says other files still load; reproduced with a pack
  rule, `a.rules.yaml` (`LOCAL-X` and an override with a `file` target
  on the exec rule) and `b.rules.yaml` (`LOCAL-X`): neither loads. The
  same leftover counts can make a later file cross the local totals.
  Impact: a valid local file is not loaded (the agent detects less) when
  two local files share an id and the first has a bad override, both
  operator errors. A fix needs the override check before the file is
  accepted, which depends on rules of later files: a design change, not a
  minimal fix. Proposed as a task.
  Update 2026-12-13: fixed in P3.1.7 (local files checked in passes).
- `R014` for a duplicate local id is placed at the rule's document start
  (line 1, column 1), not at its `id` key; 11.1 asks for a line and
  column, which this satisfies, but the `id` key would be more useful.
  Noted only.

### Implications

- The engine's tests were good where they were written per code and per
  limit (codes, limits, drift, NIST vectors), and weak where the parser
  produces values for later code: nothing read the parsed model back.
  The evaluator (P3.1.3) should keep `tests/model.rs` up to date as it
  starts to use more of the model.
- A full engine run takes about 75 to 100 minutes with `-j 4` and needs
  about 5 GB of scratch; `tests/README.md` now says so. The CI proposal
  above (weekly run, `--in-diff` on pull requests) applies unchanged.
- Raw reports (baseline, re-run and final `missed.txt`, `caught.txt`,
  `timeout.txt`, `unviable.txt`, `outcomes.json`) were kept in the
  worker's temp area, not in the repository.

## Update 2026-12-13: agent and ctl (P1.5.4)

The same pass for `crates/agent` (the daemon: queue, sensor runner,
consumer stage, identity, configuration reader, reload, logger, systemd
notifications and watchdog, and the control socket with its access
decision, server and event tap) and `crates/ctl` (arguments,
connection, output escaping, exit codes, `config check`). Appendix:
[2026-12-13-test-adequacy-mutants-agent-ctl.md](2026-12-13-test-adequacy-mutants-agent-ctl.md)
(every missed mutant and its class).

### Method and commands

As above, per crate, cargo-mutants 27.1.0, every generated mutant (agent
824, ctl 104), nothing sampled or excluded, `--in-place` not used:

```sh
export TMPDIR=<scratch dir on disk>   # job copies and the tests' temp dirs
unset CARGO_TARGET_DIR
ulimit -v 4194304
cargo mutants -p antimalware-agent --cargo-arg=--package=antimalware-ctl \
  -j 3 --no-shuffle --timeout 30 -o "$OUT/agent"
cargo mutants -p antimalware-ctl --cargo-arg=--package=antimalware-agent \
  -j 3 --no-shuffle --timeout 30 -o "$OUT/ctl"
```

- Both crates need the other's binary: `tests/reload.rs` of the agent
  runs `antimalware-ctl`, and `tests/cli.rs` of ctl runs the agent
  built with its test hooks. With `-p` alone the unmutated baseline
  fails (the binary is missing), and `--test-package` was ignored by
  27.1.0 next to `-p` (same failure). `--cargo-arg=--package=...`
  adds the other package to both the build and the test command, so
  every mutant runs the tests of both crates (`cargo test` stops at
  the first failing test binary). Checked in the ctl run: the `cli`
  test binary ran in all 90 logs that reached the tests (the baseline
  and every viable mutant), and 17 mutants failed inside `tests/cli.rs`.
- Timeout: the unmutated test binaries of both crates take 3.2 to 3.5 s,
  also with 8 copies running at once; the build adds 5 to 7 s. 30 s is
  about 9 times the test time. The integration tests wait up to 60 s
  for a state, so a mutant that keeps the agent from becoming ready, or
  turns a wait into a loop, shows as a timeout (detected, not scored).
- Memory cap: the 4 GiB cap was kept; no unmutated test needed more
  (child agents inherit the cap).
- Flaky tests: the unmutated binaries were run 3 copies at a time 6
  times (no failure) and 8 copies at a time 5 times: one failure of
  `connections_over_the_limit_are_told_and_closed` (`tests/control.rs`):
  its status probe after freeing a slot can reach the agent before the
  agent has seen the slot free; the agent writes its refusal and closes,
  and the probe's write failed with a broken pipe before it read the
  refusal. Fixed in the test (the probe ignores the write error and
  reads the refusal); 200 runs, 8 at a time, then passed. In the
  baseline one ctl mutant (`args.rs:205`, `unknown` returning
  `"xyzzy"`) was caught only by that test; re-run alone (`-j 1`) on
  an unchanged copy of the baseline tree it is caught by
  `bad_command_lines_are_errors`. Three more flaky tests showed up in
  the comparison with the final run (section "Final run"); the baseline
  below is corrected for the four catches they caused.
- Interrupted run: the agent baseline was stopped at 538 of 824 mutants
  by the worker's own 30-minute limit on background commands, not by
  the tool or the host. The files whose mutants were all done kept their
  outcomes; `logger.rs` (one outcome missing), `control/server.rs`,
  `control/socket.rs`, `control/tap.rs`, `service/notify.rs` and
  `service/watchdog.rs` were re-run in full (408 mutants, one `-f`
  per file) on the same tree. Later runs were started detached.
- Leftovers: mutants that break the agent's SIGTERM handling or make a
  test time out leave the agents those tests started running (the test
  process is killed before its cleanup) and their temp directories. After
  each pass the processes started from the scratch directory were
  listed and killed (ctl baseline 0, agent first part 6, second part 0)
  and the leftover `antimalware-agent-*` and `antimalware-ctl-*`
  directories removed (361 after the baseline).
- Disk: no mutant log shows a quota, space or linker error. The
  baseline ran in the RAM-backed `/tmp`; later passes used a scratch
  directory on disk.

### Baseline

Code as on `main` at the start of P1.5.4. Wall time: ctl 160 s with
`-j 3`; agent 1800 s for the first 538 mutants plus 905 s for the
re-run part, `-j 3`. Paths relative to each crate's `src/`. Four
mutants recorded as caught only through a flaky test are counted as
missed here, as they are when run alone (`config_file.rs`, `tap.rs`,
`args.rs`, `conn.rs`; one each).

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| config_file.rs | 29 | 21 | 5 | 2 | 1 | 80.8 % |
| control.rs | 2 | 0 | 0 | 0 | 2 | n/a |
| control/access.rs | 63 | 54 | 5 | 4 | 0 | 91.5 % |
| control/server.rs | 206 | 74 | 64 | 28 | 40 | 53.6 % |
| control/socket.rs | 46 | 31 | 11 | 4 | 0 | 73.8 % |
| control/tap.rs | 85 | 64 | 3 | 17 | 1 | 95.5 % |
| daemon.rs | 34 | 16 | 5 | 5 | 8 | 76.2 % |
| identity.rs | 53 | 31 | 16 | 5 | 1 | 66.0 % |
| lib.rs | 3 | 0 | 3 | 0 | 0 | 0.0 % |
| logger.rs | 18 | 10 | 2 | 1 | 5 | 83.3 % |
| main.rs | 1 | 1 | 0 | 0 | 0 | 100.0 % |
| pipeline.rs | 19 | 8 | 2 | 8 | 1 | 80.0 % |
| queue.rs | 108 | 53 | 10 | 13 | 32 | 84.1 % |
| reload.rs | 22 | 14 | 0 | 8 | 0 | 100.0 % |
| runner.rs | 33 | 10 | 8 | 11 | 4 | 55.6 % |
| service/notify.rs | 24 | 14 | 3 | 3 | 4 | 82.4 % |
| service/watchdog.rs | 29 | 18 | 3 | 3 | 5 | 85.7 % |
| stage.rs | 18 | 10 | 3 | 4 | 1 | 76.9 % |
| test_hooks.rs | 31 | 7 | 7 | 4 | 13 | 50.0 % |
| agent | 824 | 436 | 150 | 120 | 118 | 74.4 % |

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| args.rs | 18 | 12 | 1 | 5 | 0 | 92.3 % |
| conn.rs | 23 | 7 | 2 | 10 | 4 | 77.8 % |
| main.rs | 20 | 18 | 1 | 0 | 1 | 94.7 % |
| output.rs | 43 | 41 | 2 | 0 | 0 | 95.3 % |
| ctl | 104 | 78 | 6 | 15 | 5 | 92.9 % |

### Classes of the missed mutants

Of the 160 mutants missed in the baseline, 78 were real behaviour no
test checked (class a: agent 73, ctl 5), 21 equivalent (b: 19, 2), 36
unreachable in a test or defensive (c: 35, 1) and 25 display or log text
only (d: all agent). Class a per file: agent `control/server.rs` 45,
`identity.rs` 5, `control/socket.rs` 5, `queue.rs` 4,
`control/access.rs` 4, `service/notify.rs` 3, `daemon.rs` 2,
`control/tap.rs` 2, `test_hooks.rs` 2, `config_file.rs` 1; ctl
`output.rs` 2, `conn.rs` 2, `main.rs` 1. Grouped by what was
untested (full list in the appendix):

- **control server, the loop**: the request-rate bound
  (`MAX_REQUESTS_PER_SECOND`) had no test at all: `rate_paused`
  could always say no. When the loop comes back at once (`busy`), what
  it polls for (`interest`), each client deadline, the bookkeeping of
  partially written answers, `POLLERR` and `POLLNVAL`, a reset or
  broken connection, reading on while lines wait, and the rate limit of
  the "denied" and "refused" warnings were not checked. Several of these
  mutants make the control thread spin (a zero poll timeout, an
  `eventfd` never cleared, "nothing to accept" taken for an error),
  which no test noticed: the existing idle test had no client attached.
- **control server, admission and shutdown**: the slots reserved for root
  were tested only in `admits`; the server's count of unprivileged
  clients could count the wrong ones. Shutdown could cut off pending
  answers or spin until its deadline.
- **control socket**: another agent's socket at the path could be
  removed on stop; a live socket that refuses the probe for another
  reason than "refused" (here permission) could be taken for stale and
  removed; `is_in_use` was only ever asserted true, so "every socket
  problem stops the start" passed (and so did the daemon's guard, against
  ADR-0016); a failed `mkdir` was reported as the later `stat`.
- **identity**: `IdentityError::source`; a variant-bit mask checked on
  one random id (it passes half the time); the causes of a failed
  `mkdir` and of a leftover `host-id.tmp` that cannot be removed.
- **queue**: one event sent to an idle consumer (the test raced the
  consumer's start, so a missing notification passed); a ring
  reallocated on every pop instead of once empty; `queue.losing` that
  never clears (the clock is not injectable; the new test builds the
  health state with an earlier start); `capacity()`.
- **access, configuration, daemon, notify, tap**: user and group ids of
  11 digits with leading zeros were accepted; `is_member_on_host` was
  never called; a missing default configuration file was never tested at
  the real default path; a second `--config` gave the wrong message;
  `MONOTONIC_USEC` was compared with the same function; a `lost`
  line with count 0 before `end`.
- **ctl**: an output error other than a closed pipe (exit 1); `EINTR`
  after SIGSTOP and SIGCONT while `status` waits (signal(7): a socket
  with a receive timeout) ended `ctl` with exit 5 under the mutant;
  a connection reset by the agent was reported as a timeout (6, not 5);
  the child pid of `process.fork` in the text form.
- **test hooks**: the `request` and `write` overrides could be ignored
  (the integration tests only checked a lower bound); fixed with an upper
  bound well below the 10 s defaults.

The 21 class b mutants are `|` against `^` on disjoint bits (open and
poll flags, UUID bits, 14), two branches with equal outcomes
(`Chunk::slices` at the head's end, `lines_pending` outside request
mode), `shrink_to` at the capacity it already has, the `log` facade's
own level check, std's unbuffered stderr, a refused `--kind` count that
deduplication makes unreachable (two mutants), and two error paths that end in the
same error. The 36 class c mutants are races (another writer linking
`host-id`, a file swapped after `bind(2)`, the last turn of the
watchdog), errors a test cannot cause (`EINTR` from non-blocking calls,
`accept(2)` running out of descriptors, a sensor thread that cannot be
spawned, a send that fills the socket buffer), the build without test
hooks, nanosecond boundaries of the queue's health clock, a hung sensor
in the binary, `O_CLOEXEC` and `O_NOCTTY` on descriptors closed at
once, an event within 2 bytes of the 1 MiB line limit, and debug-only
test data. The 25 class d mutants are `Debug` and `Display` output,
the text of one message and log lines, among them the P5.3.1
predictions: the procfs-unreadable warning, the stall line and the
recovery line.

### Review of what the tests assert

- Watchdog (P5.3.1 predictions): cargo-mutants does not mutate method
  calls, so the predicted mutants of the sensor progress count (one
  counter term left out, `wrapping_add`) were not generated. Made by
  hand: leaving out any one of `seen`, `filtered`, `sent` or
  `dropped` passed every test (the busy sensors of the tests move two
  counters at once). Added `each_event_counter_alone_shows_a_busy_sensor_alive`
  (one spinning sensor per counter, each moving only that counter); each
  of the four hand mutants now fails it. `wrapping_add` against `+`
  differs only past 2^64. The three predicted log mutants survived
  (class d); the unit tests do not capture log records.
- `permission_denied`: every request type is `Role::Read`, and a
  second user cannot connect without root. What a unit test can pin was
  already there (the server answers `permission_denied` to an
  `Access::None` peer for `status` and `events.tail`, serves an
  `Access::ReadOnly` peer, and `Access::ReadOnly` does not allow
  `Role::Change`); the message text is now asserted as well. The
  admission count is now tested at the server with the server's agent uid
  set to another uid and this process's group as the admin group, so the
  test process is an admin-group peer (skipped as root).
- Exit codes of ctl: codes 0 to 9 each have a test now. A line for
  another request id, a line cut off by the end of the connection, a
  stream closed without `end`, and an `end` reason this ctl does not
  know had none (no mutant showed it: deleting a whole check is not a
  mutation); added as cases of
  `protocol_errors_from_the_agent_have_their_own_exit_codes`.
- Escaping: ctl's tests cover every class (C0, DEL, C1, U+2028 and
  U+2029, the bidi controls, bytes that are not UTF-8). The logger test
  lacked U+2029 and DEL; added.
- Timeouts at their boundary: the server's unit tests check each timeout
  1 ms after its deadline and the new test checks each deadline's exact
  value with distinct limits; the integration tests now also bound the
  shortened timeouts from above.
- Tests that cannot fail in some environments: the new tests for the
  admin-group reserve, an unreadable parent directory and a socket that
  refuses the probe return early as root, like the earlier ones;
  `only_a_missing_default_file_without_config_means_the_defaults` prints
  a notice and passes when `/etc/antimalware/agent.toml` exists, and
  `membership_on_the_host_reads_the_system_files` when the user is not
  in `/etc/passwd`. Both ran here.
- Timing: the new tests wait on states with deadlines; three compare a
  count over 100 ms to show that a thread sleeps (as the existing idle
  tests do) and two check an upper bound far above the expected time.
  The suites passed five times in a row (below).

Requirements with no test that mutation cannot see:

- The bind sequence (mode `0600` or `0660` before `listen(2)`): no
  test can observe the socket between `bind` and `listen` without a
  hook in that code. The module's argument (a connect fails before
  `listen` whatever the mode) holds; not tested.
- `is_member_on_host` failing closed for an unreadable or oversized
  `/etc/passwd` or `/etc/group`: `read_db` is tested on temp files;
  the system files cannot be made unreadable without root.
- Exit code 1 for a sensor that does not stop at shutdown, and the
  rate-limited log lines (warn once, at most once per interval) where no
  state records them: no hook makes a sensor hang in the binary, and the
  tests do not capture logs.

### Final run

On the final tree, both crates, `-j 4`, `--timeout 30`, same commands
(scratch on disk; `TMPDIR` a short path to it, below). Wall time: ctl
about 3 minutes, agent 23 minutes. Both runs started after the incident
below and ended with the tool's normal summary line. No mutant log shows
a quota, space or linker error. Leftovers: 0 processes after the ctl run,
3 agents after the agent run (killed), 201 temp directories removed.

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| config_file.rs | 29 | 21 | 5 | 2 | 1 | 80.8 % |
| control.rs | 2 | 0 | 0 | 1 | 1 | n/a |
| control/access.rs | 63 | 56 | 1 | 4 | 2 | 98.2 % |
| control/server.rs | 206 | 127 | 17 | 28 | 34 | 88.2 % |
| control/socket.rs | 46 | 36 | 6 | 4 | 0 | 85.7 % |
| control/tap.rs | 85 | 65 | 2 | 17 | 1 | 97.0 % |
| daemon.rs | 34 | 18 | 3 | 5 | 8 | 85.7 % |
| identity.rs | 53 | 36 | 11 | 5 | 1 | 76.6 % |
| lib.rs | 3 | 0 | 3 | 0 | 0 | 0.0 % |
| logger.rs | 18 | 10 | 2 | 1 | 5 | 83.3 % |
| main.rs | 1 | 1 | 0 | 0 | 0 | 100.0 % |
| pipeline.rs | 19 | 8 | 2 | 8 | 1 | 80.0 % |
| queue.rs | 108 | 57 | 6 | 13 | 32 | 90.5 % |
| reload.rs | 22 | 14 | 0 | 8 | 0 | 100.0 % |
| runner.rs | 33 | 10 | 8 | 11 | 4 | 55.6 % |
| service/notify.rs | 24 | 17 | 0 | 3 | 4 | 100.0 % |
| service/watchdog.rs | 29 | 18 | 3 | 3 | 5 | 85.7 % |
| stage.rs | 18 | 10 | 3 | 4 | 1 | 76.9 % |
| test_hooks.rs | 31 | 9 | 5 | 4 | 13 | 64.3 % |
| agent | 824 | 513 | 77 | 121 | 113 | 86.9 % |

| Module | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| args.rs | 18 | 11 | 2 | 5 | 0 | 84.6 % |
| conn.rs | 23 | 8 | 1 | 10 | 4 | 88.9 % |
| main.rs | 20 | 17 | 0 | 0 | 3 | 100.0 % |
| output.rs | 43 | 43 | 0 | 0 | 0 | 100.0 % |
| ctl | 104 | 79 | 3 | 15 | 7 | 96.3 % |

Before and after:

| Part | Mutants | Caught | Missed | Unviable | Timeout | Score |
| --- | --- | --- | --- | --- | --- | --- |
| agent, before | 824 | 434 | 152 | 120 | 118 | 74.1 % |
| agent, after | 824 | 513 | 77 | 121 | 113 | 86.9 % |
| ctl, before | 104 | 76 | 8 | 15 | 5 | 90.5 % |
| ctl, after | 104 | 79 | 3 | 15 | 7 | 96.3 % |

- Classes after: agent 0 a, 19 b, 35 c, 23 d; ctl 0 a, 2 b, 1 c. Every
  class a mutant now has a test that the final run shows catching it, or
  timing out where the new test turns the mutant into an endless loop
  (`control/server.rs:559:27` and `:559:36`, a write error retried
  forever; the spinning-thread mutants that the idle test sees fail
  within 10 s). The two `role_text` mutants (d) are caught now too.
  One mutant became unviable: `control.rs:98:42` (`OUT_SOFT_MAX_BYTES`
  as `64 >> 10`, 0) makes a new test's `OUT_SOFT_MAX_BYTES - 1` overflow
  at compile time.
- `runner.rs` and `stage.rs` keep scores near 56 % and 77 %: all their
  missed mutants are log lines, `Debug` and error paths of thread spawning
  (classes c and d), as listed in the appendix.
- More flaky tests: comparing the two runs showed four mutants caught in
  the baseline but missed in the final run on unchanged code. Each had
  been "caught" only by one integration test that failed for another
  reason; run alone on an unchanged copy of the baseline tree, all four
  are missed. Stress runs (the integration test binaries, 8 copies at a
  time, 10 to 15 rounds) reproduced three races, all in the tests:
  `a_burst_of_signals_is_merged_and_nothing_stops` (`tests/reload.rs`,
  5 % of runs under that load) could take an earlier reload's log line
  for its marker; `a_client_that_never_reads_its_answers_is_closed`
  counted a probe connection the agent had not yet seen close (it failed
  an unmutated baseline once); `no_agent_is_reported_with_the_path`
  (`tests/cli.rs`) could reach a closed listener whose descriptor a
  process spawned by another test still held until its exec. Fixed in
  the tests; 120 runs, 8 at a time, then passed. In the final run one
  more mutant (`logger.rs:49:9`, class b) was caught only by
  `another_processs_watchdog_sends_no_keep_alives`; run alone it is
  missed, and the table above counts it as missed. That failure did not
  reproduce in 120 runs under the same load; its cause is unknown.
- Incident: the first final run was killed part-way, and its scratch
  directory deleted, by another worker's clean-up of the shared scratch
  area. Its results were discarded; the runs above were started
  afterwards. A scratch path on disk under the home directory was too
  long for the tests' unix sockets (107 bytes at most): the unmutated
  baseline failed with "File name too long". A short symlink to the disk
  directory as `TMPDIR` fixed it; `tests/README.md` now says to keep
  `TMPDIR` short for these crates.
- 31 tests added (agent 155 to 183 with 3 ignored measurements not
  counted, ctl 19 to 22), and existing tests given more assertions
  (`arguments_parse`, `boot_ids_are_random_uuids`,
  `sinks_exist_only_for_known_sources`,
  `group_names_resolve_to_the_first_entry`, `never_removes_other_files`,
  `every_request_is_checked_against_the_role`,
  `hostile_text_stays_on_one_line`, `events_print_on_one_line_per_kind`,
  `protocol_errors_from_the_agent_have_their_own_exit_codes`, and two
  integration tests of the shortened timeouts). No test was weakened,
  ignored or removed; no exclusion or configuration was added. The new
  tests need no root (those that need a second user skip as root, like
  the earlier ones), create files only under the temp dir, and stop every
  process and thread they start.

### Bugs

No product code was changed. Every new test passed against the code as
it was; the agent and ctl did what their docs say in every case the
mutants pointed at. The defects found were in the tests: four races in
the integration tests (one reproduced in the flake check before the
baseline, three found by comparing the baseline with the final run) and
tests that could not fail for whole areas (the request-rate bound, the
loop's deadlines, a control thread that spins, the procfs progress
counters one at a time).

### Implications

- The control server's poll loop was the weakest part (54 % in the
  baseline): its integration tests exercise the happy paths with real
  sockets, but the loop's bookkeeping (rate window, deadlines, `busy`,
  partial writes) was only ever run, never asserted. Its unit tests now
  drive `Client` and `Server` with injected times, which is the way to
  test the next request types (P5.1.x).
- Integration tests under parallel load are where flakes appear; a
  mutation run is such a load. A mutant "caught" only by an integration
  test that fails for an unrelated reason looks like a catch. Keep the
  per-mutant failing test names (`---- <name> stdout ----` in each log)
  and compare runs; this audit found four such false catches that way.
- A full run of both crates takes about 25 minutes with `-j 4`
  (timeouts dominate: about 115 agent mutants hang a test until the
  30 s limit). The CI proposal above applies; these two crates need the
  `--cargo-arg` form and a short scratch path.
- Raw reports (baseline, re-run and final `missed.txt`, `caught.txt`,
  `timeout.txt`, `unviable.txt`, `outcomes.json` and the failing test
  names per mutant) were kept in the worker's scratch area, not in the
  repository.

## Update 2026-12-13: fail-fast tests (P1.5.5)

The P1.5.4 runs recorded about 115 agent mutants as timeouts: a test
waited until the mutation tool's 30 s limit instead of failing. Such a
catch tells a developer nothing; in a plain `cargo test` the same bug
hangs the suite without a message. This update gives every wait in the
agent and ctl tests a deadline with a message, and measures the effect.

### Method

Same commands as P1.5.4, `-j 4`, `--timeout 30`, `TMPDIR` a short
symlink to a scratch directory on disk, run from a snapshot of the tree
(`git archive`) so edits in the worktree could not leak into a run:

```sh
cargo mutants -p antimalware-agent --cargo-arg=--package=antimalware-ctl \
  --no-shuffle --timeout 30 -j 4 -o "$OUT/agent"
cargo mutants -p antimalware-ctl --cargo-arg=--package=antimalware-agent \
  --no-shuffle --timeout 30 -j 4 -o "$OUT/ctl"
```

- Which test waited: a timed-out mutant's log ends inside one test
  binary. libtest starts tests in name order, at most one per CPU (16
  here), so the tests of that binary with no result line, in name order,
  the first 16, were the ones running. A script compared them with
  `--list` of the unmutated binaries.
- After each pass the agents left running by killed test processes were
  stopped (3 after the agent baseline, which ignored SIGTERM under their
  mutant and needed SIGKILL) and the leftover `antimalware-*-it-*` and
  `antimalware-agent-test-*` directories removed. No mutant log shows a
  quota or space error.
- The agent has 796 mutants now, not 824: the configuration reader moved
  to `crates/trusted-files` in P1.4.9; ctl has 110 (`config check`).

### Baseline

Code as on `main` at the start of P1.5.5. Wall time: agent 1411 s, ctl
144 s.

| Module | Mutants | Caught | Missed | Unviable | Timeout |
| --- | --- | --- | --- | --- | --- |
| control.rs | 2 | 0 | 0 | 1 | 1 |
| control/access.rs | 63 | 56 | 1 | 4 | 2 |
| control/server.rs | 206 | 127 | 17 | 28 | 34 |
| control/socket.rs | 46 | 36 | 6 | 4 | 0 |
| control/tap.rs | 86 | 72 | 0 | 13 | 1 |
| daemon.rs | 34 | 18 | 3 | 5 | 8 |
| identity.rs | 53 | 36 | 11 | 5 | 1 |
| lib.rs | 3 | 0 | 3 | 0 | 0 |
| logger.rs | 18 | 10 | 2 | 1 | 5 |
| main.rs | 1 | 1 | 0 | 0 | 0 |
| pipeline.rs | 19 | 8 | 2 | 8 | 1 |
| queue.rs | 108 | 57 | 6 | 13 | 32 |
| reload.rs | 22 | 14 | 0 | 8 | 0 |
| runner.rs | 33 | 10 | 8 | 11 | 4 |
| service/notify.rs | 24 | 17 | 0 | 3 | 4 |
| service/watchdog.rs | 29 | 18 | 3 | 3 | 5 |
| stage.rs | 18 | 10 | 3 | 4 | 1 |
| test_hooks.rs | 31 | 8 | 5 | 4 | 14 |
| agent | 796 | 498 | 70 | 115 | 113 |

| Module | Mutants | Caught | Missed | Unviable | Timeout |
| --- | --- | --- | --- | --- | --- |
| args.rs | 18 | 11 | 2 | 5 | 0 |
| conn.rs | 24 | 8 | 1 | 11 | 4 |
| main.rs | 25 | 22 | 0 | 0 | 3 |
| output.rs | 43 | 43 | 0 | 0 | 0 |
| ctl | 110 | 84 | 3 | 16 | 7 |

Where the 120 timeouts waited (binary of the hanging test): agent unit
tests 79, `tests/control.rs` 29, `tests/daemon.rs` 5, ctl
`tests/cli.rs` 5, `tests/reload.rs` 2. By construct:

- Deadlines of 30 s or 60 s, at or above the tool's limit (class i):
  `support::LONG` (60 s) for log lines, `status` polls, socket reads
  and exits in the agent's integration tests and ctl's; 30 s loops,
  `recv_timeout`, `wait_until` and socket timeouts in the unit tests.
  Seven agent mutants were failed by an assertion, but only when such a
  loop ended at 30 s, too late.
- No deadline at all (class i and iii): `Command::output` and
  `read_line` on a child's pipe in `tests/cli.rs` and
  `tests/reload.rs` (a `ctl` that never exits or never prints),
  `join` of threads, `recv` of a thread id, loops over response lines
  that end only on an `end` line, and a test loop over all 2^32 group
  ids (`membership_on_the_host_reads_the_system_files`), which a
  membership check that is always true (`is_member` replaced with
  `true`, the access-control mutant of the P1.5.4 spot run) turned
  into a loop of hours.
- Product code that loops or blocks inside the test thread (class ii):
  queue evictions that free nothing (`pop_oldest` returning `None`,
  the byte arithmetic of `make_room`), a `pop` that waits on an
  empty queue, a write error retried as `EINTR`, a runner that joins a
  hung sensor thread, the fill loop of `random_uuid`.

### Fix

- One constant per support module, `WAIT` = 10 s (agent
  `src/test_support.rs`, agent `tests/support/mod.rs`, ctl
  `tests/support/mod.rs`): a healthy agent needs milliseconds for any
  of these waits, also with 8 copies of every test binary running at
  once; 10 s leaves room for a loaded host and is well below the 30 s a
  mutation run gives the whole test command (which runs every test
  binary of both crates in turn). An exit after SIGTERM is awaited for
  the agent's `SHUTDOWN_DEADLINE` (5 s) plus `WAIT`. No product
  timeout was changed; no sleep was turned into an assertion.
- Helpers, each failing with what it waited for: `wait_until` (a
  condition), `recv_within`, `join_within` and `within` (code under
  test on its own thread) for unit tests; `output` and `finish` (run a
  child for at most `WAIT`, then kill it and show its stderr),
  `lines_of` and `next_line` (a child's output through a channel),
  `poll` (a `status` poll with the last counters seen),
  `Agent::wait_for` and `Agent::wait_exit` (kills the agent and shows
  its log when it does not exit) for the integration tests. Socket reads
  have `WAIT` as their timeout and name what was expected.
- Class ii, decided per case: the queue tests run on their own thread
  (`within`), since a queue that loops while evicting or blocks in
  `pop` breaks the agent's bound on memory and events; likewise the
  runner's stop of a hung sensor (the shutdown deadline), the control
  server's shutdown and a connection's end on a socket error (a control
  thread that spins on a dead client). Left as inherent:
  `identity.rs:146` (`random_uuid` filling 16 random bytes in a loop
  that never advances under `*=`): not a security decision, and four
  tests would need a thread each for one mutant.
- Loops that drain `Hub::pop` in the tap tests are bounded at 100 items
  (no baseline mutant hung there; added in the search for unbounded
  waits, after the final run).
- No assertion was removed or relaxed and nothing was ignored. Searched
  in every agent and ctl test file for `loop`, `while`, `recv(`,
  `read_line(`, `read_to_end(`, `read_to_string(`, `.wait()`,
  `wait_with_output`, `.join()`, `Condvar`, `.accept()`,
  `.output()` and `set_read_timeout` (138 matches reviewed). What is
  left without a deadline never blocks a test: the fake agents' threads
  in `tests/cli.rs` that nobody joins, a test sensor blocked on purpose
  until the test releases it, `child.wait()` after `kill`, and the
  mock sensors' loops that end when the runner asks them to stop.

### Flaky tests

- `another_processs_watchdog_sends_no_keep_alives` (one unexplained
  failure in the P1.5.4 final run): not reproduced. 680 runs of the
  unmutated daemon test binary (240 whole-binary runs 8 at a time and
  120 more 8 at a time with the control binary, 320 runs of that test
  alone 16 at a time), each with 8 busy loops at `nice 10`, load 20 to
  48 on 16 cores: no failure. Candidates ruled out: environment races
  (no test calls `set_var` or `remove_var`; every variable reaches
  the agent through `Command::envs`, and the test sets all three of
  `NOTIFY_SOCKET`, `WATCHDOG_USEC` and `WATCHDOG_PID`); a shared
  notify socket (each test binds `notify.sock` in its own directory,
  named by pid and a label no other test uses); datagrams from a
  leftover agent of an earlier test process with the same pid (pids
  had not wrapped: `pid_max` is 4194304 and about 650,000 were used
  per hour); a log line containing `watchdog` (with `WATCHDOG_PID` of
  another process the agent logs none, and no path or id in its lines
  can contain the word); the mutant itself (`enabled` returning
  `true` is equivalent: the `log` macros check the level first).
  What remains is load: with 60 s waits the test could only fail on an
  assertion, most likely an unclean exit when the shutdown passed its
  5 s deadline on a host loaded as in that run. The READY=1 and
  STOPPING=1 checks now print the message received, so a repeat says
  which assertion failed.
- Found instead, in the same stress runs:
  `an_idle_connection_is_closed_after_the_timeout` failed 2 times in
  540 runs of the control binary (`opened.elapsed() >= 500ms`). The
  test took its start time after the connect returned, but the agent
  starts the idle timeout when it accepts, which can come first when the
  test thread is not scheduled at once. Fixed in the test (start taken
  before the connect): 0 failures in 360 runs under the same load. The
  agent measured correctly.

### Final run

On the final tree (before the tap bound above), `-j 4`, from a
snapshot. Wall time: agent 1080 s, ctl 120 s. No mutant log shows a
quota or space error; no agent was left running; 25 leftover test
directories removed.

| Module | Mutants | Caught | Missed | Unviable | Timeout |
| --- | --- | --- | --- | --- | --- |
| control.rs | 2 | 1 | 0 | 1 | 0 |
| control/access.rs | 63 | 58 | 1 | 4 | 0 |
| control/server.rs | 206 | 161 | 17 | 28 | 0 |
| control/socket.rs | 46 | 36 | 6 | 4 | 0 |
| control/tap.rs | 86 | 73 | 0 | 13 | 0 |
| daemon.rs | 34 | 26 | 3 | 5 | 0 |
| identity.rs | 53 | 36 | 11 | 5 | 1 |
| lib.rs | 3 | 0 | 3 | 0 | 0 |
| logger.rs | 13 | 10 | 2 | 1 | 0 |
| main.rs | 1 | 1 | 0 | 0 | 0 |
| pipeline.rs | 19 | 9 | 2 | 8 | 0 |
| queue.rs | 108 | 90 | 4 | 13 | 1 |
| reload.rs | 22 | 14 | 0 | 8 | 0 |
| runner.rs | 33 | 17 | 3 | 11 | 2 |
| service/notify.rs | 24 | 21 | 0 | 3 | 0 |
| service/watchdog.rs | 29 | 23 | 3 | 3 | 0 |
| stage.rs | 18 | 11 | 3 | 4 | 0 |
| test_hooks.rs | 31 | 22 | 5 | 4 | 0 |
| agent | 791 | 609 | 63 | 115 | 4 |

| Module | Mutants | Caught | Missed | Unviable | Timeout |
| --- | --- | --- | --- | --- | --- |
| args.rs | 18 | 11 | 2 | 5 | 0 |
| conn.rs | 24 | 12 | 1 | 11 | 0 |
| main.rs | 25 | 25 | 0 | 0 | 0 |
| output.rs | 43 | 43 | 0 | 0 | 0 |
| ctl | 110 | 91 | 3 | 16 | 0 |

The host was heavily loaded during part of the agent run (missed
mutants took 10 to 22 s of tests instead of 3 s; the unmutated unit
tests 5.8 s instead of 1.1 s). Seven outcomes of that window differ
from the baseline and were re-run alone (`-j 1`, `-f`, `--re`) on
the same snapshot: all seven are missed, as in the baseline. Three
showed as timeouts (`queue.rs:567:16`, `runner.rs:360:33` twice: the
whole command passed 30 s, `tests/daemon.rs` alone took 12 s) and four
as caught (`queue.rs:580:54`, a time-window assertion;
`runner.rs:152:9`, `:188:63` and `:324:28`, where the agent was not
ready within 10 s). The module tables above are the raw outcomes; the
table below counts the seven as missed.

| Crate | Mutants | Caught | Missed | Unviable | Timeout |
| --- | --- | --- | --- | --- | --- |
| agent, before | 796 | 498 | 70 | 115 | 113 |
| agent, after | 791 | 605 | 70 | 115 | 1 |
| ctl, before | 110 | 84 | 3 | 16 | 7 |
| ctl, after | 110 | 91 | 3 | 16 | 0 |

- 119 mutants moved from timeout to caught by an assertion: agent 112
  (107 by name, and 5 `logger.rs` mutants whose lines moved when the
  escape rule left the file), ctl 7, among them the access-control
  mutant `is_member` returning `true` and every mutant that keeps
  the agent from becoming ready, from stopping on SIGTERM or from
  sending its notifications.
- No mutant moved from caught to missed or to timeout. The 5 mutants of
  the logger's escape copy left the agent with it; the 6 mutants of the
  one rule in `trusted-files/src/escape.rs` are all caught.
- The one timeout left is `identity.rs:146:29`, class ii, inherent
  (above). None of class i or iii is left.
- Stability on the final tree: the agent, ctl and trusted-files suites
  10 times in a row, and every test binary 8 copies at a time in 3
  rounds (216 binary runs): no failure. `cargo test -p
  antimalware-agent -p antimalware-ctl` took 3.33, 3.37 and 3.48 s
  before and 3.55, 3.50 and 3.49 s after (load 16 and 22): the
  deadlines cost nothing while tests pass.
- Raw reports (outcomes, lists, the waiting test per timeout, the
  moves between runs and the re-runs) were kept in the worker's scratch
  area, not in the repository.

### Guideline for new tests

Every wait in a test has a deadline and says what it waited for. Use
the support helpers and their `WAIT`, never a bare `recv`, `join`,
`wait`, `read_line`, `output` or loop on a socket or pipe; set a
read timeout on every socket a test reads. When the code under test can
itself loop or block in the test thread and guards a limit, a timeout
or an access decision, run it with `within`. Take a start time before
the action whose timing the agent measures, not after it.
