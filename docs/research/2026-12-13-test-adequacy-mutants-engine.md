# Test adequacy of engine: classification of every missed mutant

- Date: 2026-12-13
- Task: P1.5.3
- Status: complete
- Part of: [2026-12-12-test-adequacy.md](2026-12-12-test-adequacy.md),
  section "Update 2026-12-13: engine (P1.5.3)"

Every mutant of `crates/engine` that survived the baseline run
(cargo-mutants 27.1.0, code as on `main` at the start of P1.5.3), with
its class, as in the P1.5.2 appendix:

- **a** missing test: real behaviour nothing checked. Each one now has a
  test; the final run shows it caught (or timed out, where the new test
  turns the mutant into an endless loop).
- **b** equivalent: no input can tell the mutant from the original, for
  the reason given.
- **c** unreachable in a unit test or defensive, for the reason given.
- **d** display or debug text only.

Totals (154): rules 72 a, 6 b, 0 c, 0 d; ioc 56 a, 16 b, 2 c, 2 d. Paths
are relative to `crates/engine/src/`.

| Mutant (file:line:col: change) | Class | Reason, or the test that now catches it |
| --- | --- | --- |
| `ioc/cache.rs:139:23: delete - in VerdictCache::insert` | a | fixed: a_clock_before_the_epoch_still_refuses_recent_files (a wall clock before 1970 turned into a time after it) |
| `ioc/cache.rs:184:17: replace * with + in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:38: replace + with * in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:38: replace + with - in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:76: replace + with * in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:76: replace + with - in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:81: replace * with + in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:81: replace * with / in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:85: replace / with % in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:85: replace / with * in VerdictCache::memory_bytes` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:184:9: replace VerdictCache::memory_bytes -> usize with 1` | a | fixed: memory_is_a_slot_and_an_index_bucket_per_entry |
| `ioc/cache.rs:192:23: replace * with + in Inner::victim` | b | one sweep clears every mark, so CLOCK needs at most len + 1 steps, and 2 + len is never less |
| `ioc/cache.rs:194:33: replace % with + in Inner::victim` | b | the hand is only used modulo len, and (i + 1 + len) and (i + 1) agree modulo len |
| `ioc/hash.rs:192:9: replace <impl fmt::Display for OpenError>::fmt -> fmt::Result with Ok(Default::default())` | d | Display of an error |
| `ioc/hash.rs:201:9: replace <impl std::error::Error for OpenError>::source -> Option<&(dyn std::error::Error +'static)> with None` | a | fixed: open_errors_keep_their_cause |
| `ioc/hash.rs:255:26: replace \| with ^ in open_regular` | b | open flags are distinct bits, so or and xor agree |
| `ioc/hash.rs:255:45: replace \| with ^ in open_regular` | b | open flags are distinct bits, so or and xor agree |
| `ioc/hash.rs:267:28: replace \| with & in open_regular` | a | fixed: the_opened_descriptor_is_read_only_non_blocking_and_close_on_exec (O_NONBLOCK was untested; it keeps a file lease from blocking the open) |
| `ioc/hash.rs:267:28: replace \| with ^ in open_regular` | b | O_RDONLY is 0, so or and xor with it agree |
| `ioc/hash.rs:267:47: replace \| with & in open_regular` | a | fixed: the_opened_descriptor_is_read_only_non_blocking_and_close_on_exec (O_CLOEXEC and O_NONBLOCK were untested) |
| `ioc/hash.rs:267:47: replace \| with ^ in open_regular` | b | open flags are distinct bits, so or and xor agree |
| `ioc/hash.rs:267:65: replace \| with & in open_regular` | a | fixed: the_opened_descriptor_is_read_only_non_blocking_and_close_on_exec (O_CLOEXEC was untested) |
| `ioc/hash.rs:267:65: replace \| with ^ in open_regular` | b | open flags are distinct bits, so or and xor agree |
| `ioc/hash.rs:333:9: replace <impl fmt::Display for NotChecked>::fmt -> fmt::Result with Ok(Default::default())` | d | Display |
| `ioc/hash.rs:423:45: replace - with + in FileHasher::hash_with` | b | a read past the expected end returns only the bytes that exist; a file that grew is Changed either way (the probe after the loop) |
| `ioc/hash.rs:433:29: replace match guard err.kind() == io::ErrorKind::Interrupted with false in FileHasher::hash_with` | c | pread of a regular file never fails with EINTR in a test |
| `ioc/hash.rs:433:29: replace match guard err.kind() == io::ErrorKind::Interrupted with true in FileHasher::hash_with` | a | fixed: read_errors_are_io_outcomes (now an endless loop: timeout) |
| `ioc/hash.rs:433:40: replace == with != in FileHasher::hash_with` | a | fixed: read_errors_are_io_outcomes (now an endless loop: timeout) |
| `ioc/hash.rs:443:29: replace match guard err.kind() == io::ErrorKind::Interrupted with false in FileHasher::hash_with` | c | pread of a regular file never fails with EINTR in a test |
| `ioc/hash.rs:443:29: replace match guard err.kind() == io::ErrorKind::Interrupted with true in FileHasher::hash_with` | a | fixed: read_errors_are_io_outcomes (now an endless loop: timeout) |
| `ioc/hash.rs:443:40: replace == with != in FileHasher::hash_with` | a | fixed: read_errors_are_io_outcomes (now an endless loop: timeout) |
| `ioc/limits.rs:55:41: replace << with >>` | a | fixed: hashers_read_256_kib_chunks_by_default |
| `ioc/parse.rs:1002:29: replace match guard prefix >= 96 with true in parse_net` | b | an IPv4-mapped address has bits 80 to 95 set, so a network with zero host bits that maps has a prefix of at least 96 |
| `ioc/parse.rs:1118:44: replace < with <= in Body::entry` | a | fixed: broad_networks_warn_below_8_and_16_bits_only (tests used /7, never /8) |
| `ioc/parse.rs:1119:44: replace < with <= in Body::entry` | a | fixed: broad_networks_warn_below_8_and_16_bits_only (tests used /15, never /16) |
| `ioc/parse.rs:1223:14: replace match guard indicator.contains(',') with false in sha256_message` | a | fixed: messages_name_the_unsupported_form (the CSV hint IOC-LISTS.md 4.1 requires) |
| `ioc/parse.rs:203:9: replace ParsedList::path -> &str with ""` | a | fixed: list_accessors_report_what_was_parsed |
| `ioc/parse.rs:203:9: replace ParsedList::path -> &str with "xyzzy"` | a | fixed: list_accessors_report_what_was_parsed |
| `ioc/parse.rs:213:9: replace ParsedList::is_empty -> bool with true` | a | fixed: list_accessors_report_what_was_parsed |
| `ioc/parse.rs:230:9: replace ParsedList::dropped_findings -> usize with 0` | a | fixed: list_accessors_report_what_was_parsed |
| `ioc/parse.rs:230:9: replace ParsedList::dropped_findings -> usize with 1` | a | fixed: list_accessors_report_what_was_parsed |
| `ioc/parse.rs:235:31: replace == with != in ParsedList::push` | b | the set builder reads has_errors before it pushes I014 or I015 and never after; the count is not observable |
| `ioc/parse.rs:236:25: replace += with *= in ParsedList::push` | b | the set builder reads has_errors before it pushes I014 or I015 and never after; the count is not observable |
| `ioc/parse.rs:353:37: replace > with < in check_line` | a | fixed: the_first_of_a_control_character_and_bad_utf8_is_reported |
| `ioc/parse.rs:353:37: replace > with == in check_line` | a | fixed: the_first_of_a_control_character_and_bad_utf8_is_reported |
| `ioc/parse.rs:353:37: replace > with >= in check_line` | b | the control character is valid UTF-8, so its offset never equals the first invalid offset |
| `ioc/parse.rs:525:30: replace match guard !version.is_empty() && version.bytes().all(\|b\| b.is_ascii_digit()) with true in parse` | a | fixed: only_digits_make_a_format_version |
| `ioc/parse.rs:525:50: replace && with \|\| in parse` | a | fixed: only_digits_make_a_format_version |
| `ioc/parse.rs:52:9: replace ListType::as_str -> &'static str with ""` | a | fixed: header_lines_may_be_indented |
| `ioc/parse.rs:52:9: replace ListType::as_str -> &'static str with "xyzzy"` | a | fixed: header_lines_may_be_indented |
| `ioc/parse.rs:604:34: replace && with \|\| in trim_bytes` | a | fixed: header_lines_may_be_indented (indented header lines were never tested; 2.1 says leading spaces and tabs are ignored) |
| `ioc/parse.rs:655:8: replace &= with \|= in check_header` | b | ok is false only when an error was reported, and parse_list drops the info of a file with errors |
| `ioc/parse.rs:672:8: replace &= with \|= in check_header` | b | ok is false only when an error was reported, and parse_list drops the info of a file with errors |
| `ioc/parse.rs:684:8: replace &= with \|= in check_header` | b | ok is false only when an error was reported, and parse_list drops the info of a file with errors |
| `ioc/parse.rs:841:34: replace \|\| with && in check_license` | a | fixed: messages_name_the_unsupported_form (I010 then names the wrong reason) |
| `ioc/parse.rs:875:66: replace \|\| with && in check_license` | a | fixed: messages_name_the_unsupported_form (the GPL message IOC-LISTS.md 5 requires was untested for LGPL and AGPL) |
| `ioc/parse.rs:932:33: replace \| with ^ in decode_sha256` | b | hi << 4 and lo < 16 share no bits |
| `ioc/set.rs:150:66: replace * with + in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:150:66: replace * with / in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:150:9: replace IocSet::memory_bytes -> usize with 0` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:151:66: replace * with + in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:151:66: replace * with / in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:152:64: replace + with * in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:152:64: replace + with - in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:28: replace * with / in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:33: replace + with * in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:33: replace + with - in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:52: replace * with / in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:72: replace + with * in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:72: replace + with - in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:82: replace + with * in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:82: replace + with - in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:92: replace + with * in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:153:92: replace + with - in IocSet::memory_bytes` | a | fixed: memory_counts_each_entry_and_label |
| `ioc/set.rs:321:5: replace limit_message -> String with "xyzzy".into()` | a | fixed: totals_at_the_boundary_and_one_past now checks the I015 message names the limit |
| `ioc/set.rs:321:5: replace limit_message -> String with String::new()` | a | fixed: totals_at_the_boundary_and_one_past now checks the I015 message names the limit |
| `rules/diag.rs:245:26: replace match guard c != '\\' && c != '"' with false in escape` | a | fixed: escape_bounds_and_escapes (a quote ' became \') |
| `rules/fields.rs:136:24: replace && with \|\| in ValueClass::same_class` | a | fixed: sequences_keep_by_fields_kinds_and_step_references (int against uid in a ref was untested) |
| `rules/fields.rs:158:13: delete match arm Self::Path \| Self::Args in ValueClass::by_allowed` | b | the fallback arm gives false for path and args too (neither is ref_allowed nor bool) |
| `rules/glob.rs:158:19: replace < with <= in parse_set` | a | fixed: accepts_the_dialect (a range of one byte, [a-a]) |
| `rules/glob.rs:180:13: delete match arm Some(&c @(b'*' \| b'?' \| b'[' \| b']' \| b'\\')) in set_char` | a | fixed: accepts_the_dialect (escapes inside a set were untested) |
| `rules/glob.rs:180:72: replace + with * in set_char` | a | fixed: accepts_the_dialect |
| `rules/glob.rs:180:72: replace + with - in set_char` | a | fixed: accepts_the_dialect |
| `rules/literal.rs:67:74: replace - with + in parse_cidr` | a | fixed: networks_reject_host_bits (a network whose lowest network bit is set was refused) |
| `rules/model.rs:119:9: replace RuleId::is_pack -> bool with false` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:119:9: replace RuleId::is_pack -> bool with true` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:178:9: replace Rule::title -> &str with ""` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:178:9: replace Rule::title -> &str with "xyzzy"` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:188:9: replace Rule::false_positives -> &[Box<str>] with Vec::leak(Vec::new())` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:244:9: replace Rule::path -> &str with ""` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:244:9: replace Rule::path -> &str with "xyzzy"` | a | fixed: metadata_is_kept_as_written |
| `rules/model.rs:325:9: replace Sequence::by -> &[Field] with Vec::leak(Vec::new())` | a | fixed: sequences_keep_by_fields_kinds_and_step_references |
| `rules/model.rs:48:21: replace \| with ^ in KindSet::with` | b | the parser never adds a kind that is already in the set (R017 first) |
| `rules/model.rs:526:9: replace TextOp::nocase -> bool with true` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:52:21: replace \| with ^ in KindSet::union` | a | fixed: sequences_keep_by_fields_kinds_and_step_references (steps with the same kind cancelled out; by fields escaped R030) |
| `rules/model.rs:569:9: replace GlobOp::nocase -> bool with true` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:589:9: replace Glob::source -> &str with ""` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:589:9: replace Glob::source -> &str with "xyzzy"` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:606:9: replace Glob::ends_with_any_below -> bool with true` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:651:9: replace RegexPattern::source -> &str with ""` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:651:9: replace RegexPattern::source -> &str with "xyzzy"` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:662:9: replace RegexPattern::compiled_bytes -> usize with 1` | a | fixed: operators_carry_their_operands |
| `rules/model.rs:744:9: replace StepRef::step -> usize with 0` | a | fixed: sequences_keep_by_fields_kinds_and_step_references (only refs to step 0 were tested) |
| `rules/model.rs:805:9: replace Action::tree -> bool with true` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/model.rs:847:9: replace Override::severity -> Option<Severity> with None` | a | fixed: overrides_keep_their_values |
| `rules/model.rs:867:9: replace Override::path -> &str with ""` | a | fixed: overrides_keep_their_values |
| `rules/model.rs:867:9: replace Override::path -> &str with "xyzzy"` | a | fixed: overrides_keep_their_values |
| `rules/parse.rs:1286:25: delete match arm "all" in Parser<'_>::condition` | a | fixed: booleans_and_combinators_keep_their_meaning (all became none) |
| `rules/parse.rs:1510:21: delete match arm "lt" in Parser<'_>::operator` | a | fixed: operators_carry_their_operands (lt became ge) |
| `rules/parse.rs:1511:21: delete match arm "le" in Parser<'_>::operator` | a | fixed: operators_carry_their_operands |
| `rules/parse.rs:1512:21: delete match arm "gt" in Parser<'_>::operator` | a | fixed: operators_carry_their_operands |
| `rules/parse.rs:1579:25: delete match arm ("false", true) in Parser<'_>::eq` | a | fixed: booleans_and_combinators_keep_their_meaning (false was untested for a bool field) |
| `rules/parse.rs:157:24: replace && with \|\| in pack_id_dir` | a | fixed: pack_ids_end_in_exactly_four_digits (LNX-EXEC-12a4 and LNX-EXEC-12345 passed as pack ids) |
| `rules/parse.rs:1728:31: replace += with *= in Parser<'_>::regexes` | a | fixed: per_rule_condition_limits (regexes count as text patterns) |
| `rules/parse.rs:1729:34: replace > with == in Parser<'_>::regexes` | a | fixed: per_rule_condition_limits |
| `rules/parse.rs:1729:34: replace > with >= in Parser<'_>::regexes` | a | fixed: per_rule_condition_limits |
| `rules/parse.rs:1738:38: replace > with == in Parser<'_>::regexes` | a | fixed: the_regex_budget_stops_compiling_only_once_exceeded |
| `rules/parse.rs:1738:38: replace > with >= in Parser<'_>::regexes` | a | fixed: the_regex_budget_stops_compiling_only_once_exceeded |
| `rules/parse.rs:1987:20: replace &= with \|= in Parser<'_>::action` | b | a bad expiry is reported as R031, so the document is invalid whatever the action returns |
| `rules/parse.rs:1991:17: replace == with != in Parser<'_>::action` | a | fixed: actions_keep_their_target_tree_and_expiry (the 1 h default expiry of block_ip) |
| `rules/parse.rs:1991:40: replace && with \|\| in Parser<'_>::action` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2044:23: replace match guard text == "isolate" with false in Parser<'_>::action_kind` | a | fixed: actions_keep_their_target_tree_and_expiry (the R033 message for isolate) |
| `rules/parse.rs:2044:23: replace match guard text == "isolate" with true in Parser<'_>::action_kind` | a | fixed: actions_keep_their_target_tree_and_expiry (the unknown-action message; added after the final run showed this mutant missed, then caught in the re-run of `action_kind`) |
| `rules/parse.rs:2044:28: replace == with != in Parser<'_>::action_kind` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2072:51: replace <= with > in Parser<'_>::action_step` | a | fixed: overrides_keep_their_values (step aliases in overrides were untested) |
| `rules/parse.rs:2072:57: replace && with \|\| in Parser<'_>::action_step` | a | fixed: overrides_keep_their_values |
| `rules/parse.rs:2072:60: delete ! in Parser<'_>::action_step` | a | fixed: overrides_keep_their_values |
| `rules/parse.rs:2089:13: delete match arm (ActionKind::Kill \| ActionKind::Suspend, "process") in Parser<'_>::target_name` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2091:13: delete match arm (ActionKind::Quarantine \| ActionKind::BlockExec, "exe") in Parser<'_>::target_name` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2092:13: delete match arm (ActionKind::BlockIp, "net.remote.ip") in Parser<'_>::target_name` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2094:13: delete match arm (ActionKind::BlockIp, "process.login_ip") in Parser<'_>::target_name` | a | fixed: actions_keep_their_target_tree_and_expiry |
| `rules/parse.rs:2193:5: replace names -> Vec<&'static str> with vec![""]` | a | fixed: messages_name_what_is_allowed (R012 lists the allowed names) |
| `rules/parse.rs:2193:5: replace names -> Vec<&'static str> with vec!["xyzzy"]` | a | fixed: messages_name_what_is_allowed |
| `rules/parse.rs:2193:5: replace names -> Vec<&'static str> with vec![]` | a | fixed: messages_name_what_is_allowed |
| `rules/parse.rs:414:71: replace == with != in Parser<'_>::prose` | a | fixed: prose_rejects_control_characters_but_lf_and_tab (ESC and BEL were allowed in a description) |
| `rules/parse.rs:670:17: delete match arm "standard" in Parser<'_>::rule` | a | fixed: metadata_is_kept_as_written |
| `rules/parse.rs:681:21: delete match arm "stable" in Parser<'_>::rule` | a | fixed: metadata_is_kept_as_written |
| `rules/parse.rs:683:21: delete match arm "disabled" in Parser<'_>::rule` | a | fixed: metadata_is_kept_as_written |
| `rules/parse.rs:811:29: replace > with >= in Parser<'_>::reference` | a | fixed: references_need_more_than_the_scheme |
| `rules/pattern.rs:47:17: delete match arm regex_syntax::Error::Parse(err) in compile_regex` | a | fixed: messages_name_what_is_allowed (R025 names the syntax problem) |
| `rules/pattern.rs:48:17: delete match arm regex_syntax::Error::Translate(err) in compile_regex` | a | fixed: messages_name_what_is_allowed |
| `rules/set.rs:117:36: replace > with == in Totals::exceeded` | a | fixed: totals_fail_only_over_their_limits |
| `rules/set.rs:117:36: replace > with >= in Totals::exceeded` | a | fixed: totals_fail_only_over_their_limits |
| `rules/set.rs:119:38: replace > with >= in Totals::exceeded` | a | fixed: totals_fail_only_over_their_limits |
| `rules/yaml.rs:145:25: replace & with ^ in position_of` | a | fixed: positions_count_characters (R001 positions after non-ASCII text) |
| `rules/yaml.rs:145:25: replace & with \| in position_of` | a | fixed: positions_count_characters |
| `rules/yaml.rs:227:33: replace > with >= in Reader<'a>::run` | b | equal indexes are the same marker: the assignment changes nothing |
| `rules/yaml.rs:412:62: replace match guard plain && text.is_empty() with false in Reader<'a>::complete` | b | an empty plain root was already reported as R006, and a document with an error is dropped |
| `rules/yaml.rs:473:25: replace + with - in Reader<'a>::gap_lines` | a | fixed: directives_are_found_on_any_line_before_a_document |
| `rules/yaml.rs:473:32: replace > with < in Reader<'a>::gap_lines` | a | fixed: directives_are_found_on_any_line_before_a_document |
| `rules/yaml.rs:473:32: replace > with == in Reader<'a>::gap_lines` | a | fixed: directives_are_found_on_any_line_before_a_document |
| `rules/yaml.rs:473:32: replace > with >= in Reader<'a>::gap_lines` | b | the first gap line starts mid-line only after a node, where nothing but spaces or a comment can follow before a document start, so it never starts with % |
| `rules/yaml.rs:55:9: replace Node::kind_name -> &'static str with ""` | a | fixed: messages_name_what_is_allowed (R011 names the type found) |
| `rules/yaml.rs:55:9: replace Node::kind_name -> &'static str with "xyzzy"` | a | fixed: messages_name_what_is_allowed |

## Mutants left after the final run

Final run on the final tree (all 1494 mutants), plus a re-run of the 7
mutants of `Parser::action_kind` after one more assertion was added
(see the row above): 26 missed, every one of class b, c or d above. No
class a mutant is left: of the 128, 124 are caught and 4 time out.

Timeouts (a test hung and was killed after 150 s: the mutant was
detected but is not counted as caught): `ioc/hash.rs:433` and
`ioc/hash.rs:443`, where `read_errors_are_io_outcomes` turns a hasher
that retries every read error into an endless loop (4, class a above);
`ioc/hash.rs:255:26` (`|` to `&`: a plain open blocks on the test's
FIFO); `ioc/hash.rs:431:28` (the offset never advances); and
`rules/diag.rs:239:13` (`-=` to `/=`: the cut never moves off a
character boundary). The last three timed out in the baseline as well.
