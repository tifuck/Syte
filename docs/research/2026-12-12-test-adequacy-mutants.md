# Test adequacy: classification of every missed mutant

- Date: 2026-12-12
- Task: P1.5.2
- Status: complete
- Part of: [2026-12-12-test-adequacy.md](2026-12-12-test-adequacy.md)

Every mutant that survived the baseline run (cargo-mutants 27.1.0, code as
merged on `main` at the start of P1.5.2), with its class:

- **a** missing test: real behaviour nothing checked. Each one now has a
  test; the final run shows it caught.
- **b** equivalent: no input can tell the mutant from the original, for
  the reason given.
- **c** unreachable in a unit test or defensive, for the reason given.
- **d** display or debug text only.

Totals: common 11 a, 7 b, 0 c, 12 d; store 16 a, 2 b, 0 c, 1 d;
sensor-linux 45 a, 11 b, 4 c, 1 d. Paths are relative to
`crates/<crate>/src/`.

| Crate | Mutant (file:line:col: change) | Class | Reason, or the test that now catches it |
| --- | --- | --- | --- |
| common | `bounded.rs:177:34: replace \| with ^ in Text<MAX>::from_hex` | b | `hi << 4` and `lo < 16` share no bits: `\|` and `^` agree |
| common | `bounded.rs:240:9: replace <impl Visitor<'de> for TextVisitor<MAX>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `bounded.rs:291:9: replace <impl Visitor<'_> for StrVisitor<MAX>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `bounded.rs:404:9: replace <impl Visitor<'de> for ListVisitor<T, MAX>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `bounded.rs:456:9: replace <impl Visitor<'de> for ItemsVisitor<T, MAX>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `bounded.rs:532:36: replace > with >= in Argv::within_budget` | b | `cut(left)` of an argument exactly `left` bytes long returns the same bytes and flag |
| common | `config.rs:814:9: delete match arm DeValue::Array(items) in locate_value` | a | fixed: `errors_inside_lists_name_the_index` |
| common | `config.rs:817:16: delete ! in locate_value` | a | fixed: `errors_inside_lists_name_the_index` |
| common | `config.rs:828:30: replace < with <= in covers` | b | TOML puts a separator byte after every key and value, so no error position equals the end of another span (argued, not proven) |
| common | `config.rs:872:22: replace > with == in render_path` | a | fixed: `a_key_path_cut_at_the_limit_is_marked` (a path of exactly 256 bytes lost its cut marker) |
| common | `config.rs:872:22: replace > with >= in render_path` | a | fixed: `a_key_path_cut_at_the_limit_is_marked` (a path of exactly 256 bytes lost its cut marker) |
| common | `config.rs:894:17: replace -= with += in bounded` | a | fixed: `error_text_is_bounded` (cut inside a character overran the limit) |
| common | `config.rs:894:17: replace -= with /= in bounded` | a | fixed: `error_text_is_bounded` (now an endless loop: timeout) |
| common | `control.rs:339:9: replace PageSize::get -> u32 with 1` | a | fixed: `page_sizes_keep_their_value` |
| common | `control.rs:458:9: replace <impl fmt::Display for RequestError>::fmt -> fmt::Result with Ok(Default::default())` | d | Display; `response()` formats the inner `LineError`, which is pinned |
| common | `error.rs:41:9: replace <impl fmt::Display for ParseError>::fmt -> fmt::Result with Ok(Default::default())` | d | Display of an error |
| common | `event.rs:185:9: replace <impl Visitor<'de> for EnvelopeVisitor<P>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `ids.rs:112:27: replace \| with ^ in parse_uuid` | b | `hi << 4` and `lo < 16` share no bits |
| common | `ids.rs:256:9: replace RequestId::get -> u64 with 1` | a | fixed: `request_ids_keep_their_value` |
| common | `ids.rs:256:9: replace RequestId::get -> u64 with 0` | a | fixed: `request_ids_keep_their_value` |
| common | `ids.rs:262:9: replace <impl fmt::Display for RequestId>::fmt -> fmt::Result with Ok(Default::default())` | d | Display; test added anyway (`request_ids_keep_their_value`) |
| common | `line.rs:134:51: replace + with - in <impl Serialize for Line<'_, B>>::serialize` | b | a field-count hint serde_json ignores; `Line` is only encoded with serde_json |
| common | `line.rs:199:13: replace object::<impl Visitor<'de> for ObjectVisitor<B>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `line.rs:386:23: replace > with < in LineSplitter::push` | a | fixed: `splitter_memory_stays_bounded_with_many_short_lines` (popped lines were never freed: unbounded memory per client) |
| common | `line.rs:386:23: replace > with == in LineSplitter::push` | a | fixed: `splitter_memory_stays_bounded_with_many_short_lines` (popped lines were never freed: unbounded memory per client) |
| common | `line.rs:386:23: replace > with >= in LineSplitter::push` | b | draining 0 bytes when `start` is 0 changes nothing |
| common | `payload/mod.rs:314:9: replace <impl fmt::Display for OtherName>::fmt -> fmt::Result with Ok(Default::default())` | d | Display |
| common | `sensor.rs:222:9: replace <impl fmt::Debug for SensorContext<'_>>::fmt -> fmt::Result with Ok(Default::default())` | d | Debug |
| common | `wire.rs:102:9: replace <impl Visitor<'_> for ParseVisitor<T>>::expecting -> fmt::Result with Ok(Default::default())` | d | serde "expecting" text; line errors drop serde messages |
| common | `payload/file.rs:140:31: replace \| with ^ in <impl FromStr for Sha256>::from_str` | b | `hi << 4` and `lo < 16` share no bits |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (None, None)` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(0), Some(0))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(0), Some(-1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(0), Some(1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(1), Some(0))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(1), Some(1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(1), Some(-1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(-1), Some(0))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(-1), Some(1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `alerts.rs:209:5: replace process_columns -> (Option<i64>, Option<i64>) with (Some(-1), Some(-1))` | a | fixed: `process_key_columns_hold_the_pid_and_start_time` (pid and start columns were never read back) |
| store | `error.rs:152:9: replace <impl std::error::Error for Error>::source -> Option<&(dyn std::error::Error +'static)> with None` | a | fixed: `errors_say_what_is_wrong_and_keep_their_cause`, `a_failed_audit_write_leaves_the_alert_unacknowledged` |
| store | `error.rs:108:9: replace <impl fmt::Display for Error>::fmt -> fmt::Result with Ok(Default::default())` | d | Display; test added anyway (`errors_say_what_is_wrong_and_keep_their_cause`) |
| store | `error.rs:153:13: delete match arm Self::Io{source, ..} in <impl std::error::Error for Error>::source` | a | fixed: `errors_say_what_is_wrong_and_keep_their_cause` |
| store | `error.rs:154:13: delete match arm Self::Migration{source, ..} \| Self::Database(source) in <impl std::error::Error for Error>::source` | a | fixed: `a_failed_audit_write_leaves_the_alert_unacknowledged` |
| store | `open.rs:48:19: replace match guard e.kind() == ErrorKind::AlreadyExists with true in prepare` | a | fixed: `creation_errors_keep_their_path_and_cause` (skipped as root) |
| store | `open.rs:67:19: replace match guard e.kind() == ErrorKind::AlreadyExists with true in prepare` | a | fixed: `creation_errors_keep_their_path_and_cause` (skipped as root) |
| store | `open.rs:140:9: replace \| with & in connect` | a | fixed: `connect_does_not_follow_a_symlink` (`SQLITE_OPEN_NOFOLLOW` was untested) |
| store | `open.rs:140:9: replace \| with ^ in connect` | b | open flags are distinct bits: `\|` and `^` agree |
| store | `open.rs:139:9: replace \| with ^ in connect` | b | open flags are distinct bits: `\|` and `^` agree |
| sensor-linux | `procfs/limits.rs:28:53: replace + with -` | a | fixed: `content_at_the_read_limits_is_complete` |
| sensor-linux | `procfs/limits.rs:28:53: replace + with *` | a | fixed: `content_at_the_read_limits_is_complete` pins the documented sum |
| sensor-linux | `procfs/limits.rs:32:40: replace * with +` | a | fixed: `content_at_the_read_limits_is_complete` |
| sensor-linux | `procfs/limits.rs:36:41: replace * with +` | a | fixed: `mountinfo_keeps_a_long_escaped_mount_point` |
| sensor-linux | `procfs/limits.rs:43:42: replace * with +` | a | fixed: `a_path_of_escaped_newlines_fits_the_line_limit` |
| sensor-linux | `procfs/limits.rs:43:42: replace * with /` | a | fixed: `a_path_of_escaped_newlines_fits_the_line_limit` |
| sensor-linux | `procfs/maps.rs:80:15: replace += with *= in parse_maps` | a | fixed: `reading_stops_at_the_line_cap` (the line cap never applied) |
| sensor-linux | `procfs/net.rs:67:57: replace && with \|\| in NetEntry::record` | a | fixed: `a_peer_needs_only_an_address_or_a_port` |
| sensor-linux | `procfs/net.rs:69:13: delete match arm Protocol::Tcp in NetEntry::record` | a | fixed: `a_peer_needs_only_an_address_or_a_port` |
| sensor-linux | `procfs/parse.rs:34:9: replace <impl fmt::Display for Malformed>::fmt -> fmt::Result with Ok(Default::default())` | d | Display |
| sensor-linux | `procfs/parse.rs:104:14: replace < with == in parse_stat` | a | fixed: `stat_errors_name_what_is_wrong` (the error kind changes) |
| sensor-linux | `procfs/parse.rs:104:14: replace < with <= in parse_stat` | b | the last `)` and the first `(` are never the same byte |
| sensor-linux | `procfs/parse.rs:329:23: replace && with \|\| in parse_cgroup` | a | fixed: `cgroup_v2_needs_id_0_and_no_controllers` |
| sensor-linux | `procfs/parse.rs:392:42: replace \| with ^ in unescape_octal` | b | the three octal digits occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:392:31: replace \| with ^ in unescape_octal` | b | the three octal digits occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:418:33: replace \| with ^ in tty_name` | b | the two minor parts occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:420:9: delete match arm (0, 0) in tty_name` | b | `(0, 0)` falls through to `_ => None`, the same result |
| sensor-linux | `procfs/parse.rs:437:9: replace \| with ^ in encode_dev` | b | the four device-number parts occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:435:9: replace \| with ^ in encode_dev` | b | the four device-number parts occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:436:9: replace \| with ^ in encode_dev` | b | the four device-number parts occupy disjoint bits |
| sensor-linux | `procfs/parse.rs:475:27: replace match guard e.kind() == io::ErrorKind::Interrupted with true in Lines<R>::next_line` | a | fixed: `lines_retry_interrupted_reads_and_report_other_errors` |
| sensor-linux | `procfs/parse.rs:475:27: replace match guard e.kind() == io::ErrorKind::Interrupted with false in Lines<R>::next_line` | a | fixed: `lines_retry_interrupted_reads_and_report_other_errors` |
| sensor-linux | `procfs/parse.rs:475:36: replace == with != in Lines<R>::next_line` | a | fixed: `lines_retry_interrupted_reads_and_report_other_errors` |
| sensor-linux | `procfs/parse.rs:488:42: replace - with + in Lines<R>::next_line` | a | fixed: `lines_count_the_limit_across_reader_chunks` (a line split over reader chunks escaped the limit) |
| sensor-linux | `procfs/parse.rs:560:23: replace \| with ^ in parse_hex_u64` | b | `acc << 4` and a digit below 16 share no bits |
| sensor-linux | `procfs/stdio.rs:57:21: replace > with >= in parse_fd_link` | a | fixed: `generated_names_are_limited_to_name_max` (only tested 11 bytes past the limit) |
| sensor-linux | `procfs/stdio.rs:126:39: replace \| with ^ in tty_device` | b | the two major (minor) parts occupy disjoint bits |
| sensor-linux | `procfs/stdio.rs:126:48: replace >> with << in tty_device` | a | fixed: `terminal_majors_use_all_bits_of_the_major` |
| sensor-linux | `procfs/stdio.rs:127:31: replace \| with ^ in tty_device` | b | the two major (minor) parts occupy disjoint bits |
| sensor-linux | `procfs/walk.rs:183:29: replace += with *= in walk_with` | c | `read_dir` failing mid-listing; a temp-dir tree cannot produce it |
| sensor-linux | `procfs/walk.rs:183:29: replace += with -= in walk_with` | c | `read_dir` failing mid-listing; a temp-dir tree cannot produce it |
| sensor-linux | `procfs/walk.rs:195:36: replace += with -= in walk_with` | c | needs 4,194,304 process directories (`PROCESSES_MAX`) |
| sensor-linux | `procfs/walk.rs:195:36: replace += with *= in walk_with` | c | needs 4,194,304 process directories (`PROCESSES_MAX`) |
| sensor-linux | `procfs/walk.rs:204:39: replace += with -= in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:203:25: replace match guard read.record.mappings_truncated with true in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:203:25: replace match guard read.record.mappings_truncated with false in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:204:39: replace += with *= in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:212:50: replace += with -= in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:212:50: replace += with *= in walk_with` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:285:62: replace += with -= in net_tables` | a | fixed: `net_table_problems_are_counted` (skipped as root) |
| sensor-linux | `procfs/walk.rs:286:61: replace += with -= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:285:62: replace += with *= in net_tables` | a | fixed: `net_table_problems_are_counted` (skipped as root) |
| sensor-linux | `procfs/walk.rs:286:61: replace += with *= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:292:36: replace += with -= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:292:36: replace += with *= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:293:33: replace += with -= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:293:33: replace += with *= in net_tables` | a | fixed: `net_table_problems_are_counted` |
| sensor-linux | `procfs/walk.rs:363:14: replace match guard error.raw_os_error() == Some(ESRCH) with true in failure` | a | fixed: `failures_are_classified_by_errno` (ESRCH was untested) |
| sensor-linux | `procfs/walk.rs:363:14: replace match guard error.raw_os_error() == Some(ESRCH) with false in failure` | a | fixed: `failures_are_classified_by_errno` (ESRCH was untested) |
| sensor-linux | `procfs/walk.rs:363:35: replace == with != in failure` | a | fixed: `failures_are_classified_by_errno` (ESRCH was untested) |
| sensor-linux | `procfs/walk.rs:501:58: replace += with -= in Reader<'_>::note` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:501:58: replace += with *= in Reader<'_>::note` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:550:42: replace += with -= in Reader<'_>::maps` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:550:42: replace += with *= in Reader<'_>::maps` | a | fixed: `other_failures_and_cut_mappings_are_counted` |
| sensor-linux | `procfs/walk.rs:581:39: replace += with -= in Reader<'_>::fds` | a | fixed: `descriptor_and_socket_caps_are_counted` |
| sensor-linux | `procfs/walk.rs:581:39: replace += with *= in Reader<'_>::fds` | a | fixed: `descriptor_and_socket_caps_are_counted` |
| sensor-linux | `procfs/walk.rs:620:43: replace += with -= in Reader<'_>::fds` | a | fixed: `descriptor_and_socket_caps_are_counted` |
| sensor-linux | `procfs/walk.rs:620:43: replace += with *= in Reader<'_>::fds` | a | fixed: `descriptor_and_socket_caps_are_counted` |
| sensor-linux | `procfs/walk.rs:670:35: replace match guard complete with true in Reader<'_>::standard_kind` | a | fixed: `descriptor_and_socket_caps_are_counted` |
| sensor-linux | `procfs/walk.rs:729:27: replace > with == in read_bounded` | a | fixed: `bounded_reads_flag_only_longer_files` |
| sensor-linux | `procfs/walk.rs:729:27: replace > with >= in read_bounded` | a | fixed: `bounded_reads_flag_only_longer_files` |

## Mutants left after the final run

All class b, c and d mutants above except two display mutants that the new
tests catch as a side effect (`RequestId` `Display` and the store
`Error` `Display`). No class a mutant is left.

Timeouts (a test hung and was killed after 20 s: the mutant was detected
but is not counted as caught) are not fully deterministic between runs.
Final run: common 11 (`LineSplitter::pop` mutants that loop forever, the
`sensor.rs` mutants under which a test waits for a sensor thread that never
stops, and `config.rs:894` `-=` to `/=`, which the new test turns from
missed into an endless loop); sensor-linux 2 (`parse.rs:475`, where a
persistent read error now loops forever in the walk tests); store 0.
