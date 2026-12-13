# Test adequacy of agent and ctl: classification of every missed mutant

- Date: 2026-12-13
- Task: P1.5.4
- Status: complete
- Part of: [2026-12-12-test-adequacy.md](2026-12-12-test-adequacy.md),
  section "Update 2026-12-13: agent and ctl (P1.5.4)"

Every mutant of `crates/agent` and `crates/ctl` that survived the
baseline run (cargo-mutants 27.1.0, code as on `main` at the start of
P1.5.4), with its class, as in the P1.5.2 appendix:

- **a** missing test: real behaviour nothing checked. Each one now has a
  test; the final run shows it caught (or timed out, where the new test
  turns the mutant into an endless loop).
- **b** equivalent: no input can tell the mutant from the original, for
  the reason given.
- **c** unreachable in a unit test or defensive, for the reason given.
- **d** display, log or debug text only.

Totals (160): agent 73 a, 19 b, 35 c, 25 d; ctl 5 a, 2 b, 1 c, 0 d.
Four of them were recorded as caught in the baseline only because a
flaky test failed (section "Final run" of the note); they are listed
here with their outcome when run alone: `agent/src/config_file.rs:124:62`
(`^`), `agent/src/control/tap.rs:323:72` (`*`),
`ctl/src/args.rs:177:32` (`==`) and `ctl/src/conn.rs:138:27`. `test_hooks.rs`
is debug-only test support, not product code; its mutants are listed
too. Paths are relative to `crates/`.

| Mutant (file:line:col: change) | Class | Reason, or the test that now catches it |
| --- | --- | --- |
| `agent/src/config_file.rs:113:34: delete ! in load` | a | fixed: only_a_missing_default_file_without_config_means_the_defaults |
| `agent/src/config_file.rs:124:24: replace \| with ^ in load_as` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/config_file.rs:124:43: replace \| with ^ in load_as` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/config_file.rs:124:62: replace \| with ^ in load_as` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/config_file.rs:124:80: replace \| with & in load_as` | c | `&` binds before `\|`: drops `O_CLOEXEC` and `O_NOCTTY` from a descriptor that is closed before `load` returns; only a concurrent exec or a terminal device (refused as not a regular file) could tell |
| `agent/src/config_file.rs:124:80: replace \| with ^ in load_as` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/control/access.rs:148:9: replace <impl std::fmt::Display for DbError>::fmt -> std::fmt::Result with Ok(Default::default())` | d | `Display` of `DbError` (log text) |
| `agent/src/control/access.rs:183:25: replace \|\| with && in parse_id` | a | fixed: group_names_resolve_to_the_first_entry (an id of 11 digits with leading zeros was accepted) |
| `agent/src/control/access.rs:229:5: replace is_member_on_host -> bool with false` | a | fixed: membership_on_the_host_reads_the_system_files |
| `agent/src/control/access.rs:229:5: replace is_member_on_host -> bool with true` | a | fixed: membership_on_the_host_reads_the_system_files |
| `agent/src/control/access.rs:235:9: delete match arm (Some(passwd), Some(group)) in is_member_on_host` | a | fixed: membership_on_the_host_reads_the_system_files |
| `agent/src/control/server.rs:1043:71: replace + with - in ControlServer::shutdown` | c | waits 100 ms less than the deadline: differs only for a control thread that ends in the last 200 ms of the shutdown deadline (or panics if the pipeline used up the deadline, which needs a hung sensor) |
| `agent/src/control/server.rs:203:45: replace < with <= in Chunk::slices` | b | at `off == head.len()` both arms give the whole body (the first with an empty head slice) |
| `agent/src/control/server.rs:311:9: replace Client::rate_paused -> bool with false` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the request-rate bound was never tested) |
| `agent/src/control/server.rs:312:20: replace < with <= in Client::rate_paused` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the window boundary, one nanosecond before and at one second) |
| `agent/src/control/server.rs:312:20: replace < with == in Client::rate_paused` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the window boundary, one nanosecond before and at one second) |
| `agent/src/control/server.rs:312:20: replace < with > in Client::rate_paused` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the window boundary, one nanosecond before and at one second) |
| `agent/src/control/server.rs:312:40: replace + with - in Client::rate_paused` | a | fixed: requests_over_the_rate_wait_for_the_next_second |
| `agent/src/control/server.rs:317:9: replace Client::busy -> bool with true` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:36: replace && with \|\| in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:54: replace < with <= in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:54: replace < with == in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:54: replace < with > in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:75: replace && with \|\| in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:319:78: delete ! in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:321:53: replace && with \|\| in Client::busy` | a | fixed: the_loop_comes_back_at_once_only_for_work_it_can_do (a wrong `busy` spins the loop or stalls a client) |
| `agent/src/control/server.rs:333:24: replace && with \|\| in Client::interest` | a | fixed: poll_interest_follows_the_state |
| `agent/src/control/server.rs:344:76: replace + with - in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:347:60: replace + with - in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:348:49: replace && with \|\| in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:351:21: replace && with \|\| in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:351:45: replace >= with < in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:352:48: replace + with - in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:357:36: replace + with - in Client::deadline` | a | fixed: each_deadline_is_its_own_timeout_after_its_start (each deadline checked against distinct timeouts) |
| `agent/src/control/server.rs:363:46: replace \| with & in Client::service` | a | fixed: socket_errors_end_the_connection (`POLLERR` and `POLLNVAL` were ignored) |
| `agent/src/control/server.rs:363:46: replace \| with ^ in Client::service` | b | poll flags are distinct bits, so or and xor agree |
| `agent/src/control/server.rs:367:45: replace \| with ^ in Client::service` | b | poll flags are distinct bits, so or and xor agree |
| `agent/src/control/server.rs:379:29: replace \|\| with && in Client::read` | a | fixed: reading_stops_while_lines_wait (the mutant read on while lines waited, so the splitter could grow past one line plus one read) |
| `agent/src/control/server.rs:395:23: replace match guard matches!(e.kind(), ErrorKind::WouldBlock \| ErrorKind::Interrupted) with true in Client::read` | a | fixed: socket_errors_end_the_connection (a connection reset by the client was kept) |
| `agent/src/control/server.rs:401:16: replace >= with < in Client::process` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the rate window never restarted or restarted every turn) |
| `agent/src/control/server.rs:401:37: replace + with - in Client::process` | a | fixed: requests_over_the_rate_wait_for_the_next_second |
| `agent/src/control/server.rs:407:17: replace \|\| with && in Client::process` | b | outside `Mode::Requests` `lines_pending` is always false (the subscription and the closing paths clear it and `read` fills the splitter only in request mode), so `&&` and `\|\|` agree |
| `agent/src/control/server.rs:423:34: replace += with *= in Client::process` | a | fixed: requests_over_the_rate_wait_for_the_next_second (the count stayed 0) |
| `agent/src/control/server.rs:489:53: replace >= with < in Client::note_denied` | a | fixed: denied_requests_are_logged_at_most_once_per_interval (a client could flood the journal) |
| `agent/src/control/server.rs:558:27: replace match guard e.kind() == ErrorKind::WouldBlock with true in Client::flush` | a | fixed: socket_errors_end_the_connection (a broken pipe was taken for a full buffer) |
| `agent/src/control/server.rs:559:27: replace match guard e.kind() == ErrorKind::Interrupted with false in Client::flush` | c | `EINTR` from a non-blocking `writev` cannot be provoked by a test |
| `agent/src/control/server.rs:559:27: replace match guard e.kind() == ErrorKind::Interrupted with true in Client::flush` | a | fixed: socket_errors_end_the_connection (a write error looped forever; times out) |
| `agent/src/control/server.rs:559:36: replace == with != in Client::flush` | a | fixed: socket_errors_end_the_connection (with `!=` a broken pipe loops forever; times out) |
| `agent/src/control/server.rs:570:36: replace - with + in Client::advance` | a | fixed: written_bytes_are_taken_off_the_buffer_exactly (partial writes were only exercised by a real socket) |
| `agent/src/control/server.rs:572:30: replace += with *= in Client::advance` | a | fixed: written_bytes_are_taken_off_the_buffer_exactly (partial writes were only exercised by a real socket) |
| `agent/src/control/server.rs:572:30: replace += with -= in Client::advance` | a | fixed: written_bytes_are_taken_off_the_buffer_exactly (partial writes were only exercised by a real socket) |
| `agent/src/control/server.rs:576:28: replace -= with += in Client::advance` | a | fixed: written_bytes_are_taken_off_the_buffer_exactly (partial writes were only exercised by a real socket) |
| `agent/src/control/server.rs:576:28: replace -= with /= in Client::advance` | a | fixed: written_bytes_are_taken_off_the_buffer_exactly (partial writes were only exercised by a real socket) |
| `agent/src/control/server.rs:655:5: replace role_text -> &'static str with ""` | d | text of the `permission_denied` message; now asserted anyway in every_request_is_checked_against_the_role |
| `agent/src/control/server.rs:655:5: replace role_text -> &'static str with "xyzzy"` | d | text of the `permission_denied` message; now asserted anyway in every_request_is_checked_against_the_role |
| `agent/src/control/server.rs:698:5: replace timespec -> Timespec with Default::default()` | a | fixed: poll_timeouts_keep_seconds_and_nanoseconds and an_idle_control_thread_sleeps_with_a_client_and_after_a_wake (a zero poll timeout spun the control thread while a client was connected) |
| `agent/src/control/server.rs:731:39: replace && with \|\| in Server::run` | c | the accept pause starts only after `accept(2)` fails for another reason than "nothing pending" (descriptor exhaustion), which a test cannot cause without lowering the limit of the whole test process |
| `agent/src/control/server.rs:731:90: replace >= with < in Server::run` | c | the accept pause starts only after `accept(2)` fails for another reason than "nothing pending" (descriptor exhaustion), which a test cannot cause without lowering the limit of the whole test process |
| `agent/src/control/server.rs:758:65: replace >= with < in Server::run` | c | the accept pause starts only after `accept(2)` fails for another reason than "nothing pending" (descriptor exhaustion), which a test cannot cause without lowering the limit of the whole test process |
| `agent/src/control/server.rs:790:52: delete ! in Server::wait` | a | fixed: an_idle_control_thread_sleeps_with_a_client_and_after_a_wake (the `eventfd` was never cleared, so the thread spun) |
| `agent/src/control/server.rs:840:27: replace match guard e.kind() == ErrorKind::WouldBlock with false in Server::accept` | a | fixed: accepting_with_nothing_pending_is_no_failure ("nothing pending" paused accepting for 1 s after every turn) |
| `agent/src/control/server.rs:840:27: replace match guard e.kind() == ErrorKind::WouldBlock with true in Server::accept` | c | differs only when `accept(2)` fails with another error (descriptor exhaustion): no pause then; not causable in a test |
| `agent/src/control/server.rs:840:36: replace == with != in Server::accept` | a | fixed: accepting_with_nothing_pending_is_no_failure |
| `agent/src/control/server.rs:841:27: replace match guard e.kind() == ErrorKind::Interrupted with false in Server::accept` | c | differs only for `EINTR` from a non-blocking `accept(2)` or another accept error (descriptor exhaustion), neither causable in a test |
| `agent/src/control/server.rs:841:27: replace match guard e.kind() == ErrorKind::Interrupted with true in Server::accept` | c | differs only for `EINTR` from a non-blocking `accept(2)` or another accept error (descriptor exhaustion), neither causable in a test |
| `agent/src/control/server.rs:841:36: replace == with != in Server::accept` | c | differs only for `EINTR` from a non-blocking `accept(2)` or another accept error (descriptor exhaustion), neither causable in a test |
| `agent/src/control/server.rs:844:57: replace + with - in Server::accept` | c | the length of the accept pause after an accept error (descriptor exhaustion), not causable in a test |
| `agent/src/control/server.rs:871:25: delete ! in Server::admit` | a | fixed: the_admin_group_cannot_take_the_slots_reserved_for_root (the reserve counted root's connections instead) |
| `agent/src/control/server.rs:880:57: replace >= with < in Server::admit` | a | fixed: the_admin_group_cannot_take_the_slots_reserved_for_root (refusals were logged every time) |
| `agent/src/control/server.rs:925:37: delete ! in Server::shutdown` | a | fixed: shutdown_flushes_pending_answers_and_ends_when_done (pending answers cut off, or the loop spun until the deadline) |
| `agent/src/control/server.rs:925:45: replace && with \|\| in Server::shutdown` | a | fixed: shutdown_flushes_pending_answers_and_ends_when_done (pending answers cut off, or the loop spun until the deadline) |
| `agent/src/control/server.rs:925:48: delete ! in Server::shutdown` | a | fixed: shutdown_flushes_pending_answers_and_ends_when_done (pending answers cut off, or the loop spun until the deadline) |
| `agent/src/control/server.rs:947:9: replace Server::abandon with ()` | c | `abandon` does work only after a panic of the loop or a failed `poll(2)`; after a normal shutdown it finds nothing left |
| `agent/src/control/server.rs:957:9: replace <impl fmt::Debug for Server>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/control/server.rs:974:9: replace <impl fmt::Debug for ControlServer>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/control/socket.rs:100:9: replace SocketError::is_in_use -> bool with true` | a | fixed: never_removes_other_files and a_socket_it_cannot_probe_is_not_taken_for_stale check `is_in_use` is false for other errors (a true here refuses the start, ADR-0016) |
| `agent/src/control/socket.rs:190:25: replace match guard meta.file_type().is_socket() && meta.uid() == euid with true in ControlSocket::bind` | c | the file `bind(2)` just made is a socket owned by this uid unless it is swapped in between, a race no test can schedule |
| `agent/src/control/socket.rs:190:54: replace && with \|\| in ControlSocket::bind` | c | the file `bind(2)` just made is a socket owned by this uid unless it is swapped in between, a race no test can schedule |
| `agent/src/control/socket.rs:258:21: replace && with \|\| in ControlSocket::remove` | a | fixed: removal_spares_another_socket_at_the_path (another agent's socket at the path was removed) |
| `agent/src/control/socket.rs:259:21: replace && with \|\| in ControlSocket::remove` | a | fixed: removal_spares_another_socket_at_the_path |
| `agent/src/control/socket.rs:272:23: replace match guard e.kind() == ErrorKind::NotFound with false in ControlSocket::remove` | d | which warning `remove` logs when the file is already gone |
| `agent/src/control/socket.rs:272:23: replace match guard e.kind() == ErrorKind::NotFound with true in ControlSocket::remove` | d | which warning `remove` logs when the file is already gone |
| `agent/src/control/socket.rs:272:32: replace == with != in ControlSocket::remove` | d | which warning `remove` logs when the file is already gone |
| `agent/src/control/socket.rs:289:19: replace match guard e.kind() == ErrorKind::AlreadyExists with true in prepare_parent` | a | fixed: a_directory_that_cannot_be_made_names_the_cause |
| `agent/src/control/socket.rs:322:19: replace match guard e.kind() == ErrorKind::NotFound with true in clear_stale` | b | an `lstat` error other than "not found" comes from resolving the same parent path that `bind(2)` resolves next, which then fails with the same error |
| `agent/src/control/socket.rs:333:19: replace match guard e.kind() == ErrorKind::ConnectionRefused with true in clear_stale` | a | fixed: a_socket_it_cannot_probe_is_not_taken_for_stale (a live socket that refused the probe for another reason, here permission, was removed) |
| `agent/src/control/tap.rs:242:23: replace > with >= in Hub::take_all` | a | fixed: taking_everything_adds_lost_only_after_a_loss (a `lost` line with count 0 before `end`) |
| `agent/src/control/tap.rs:323:72: replace + with * in Hub::push` | c | differs only for an event whose line is within 2 bytes of LINE_MAX_BYTES (1 MiB); the common limits keep events far below (largest about 40 KiB) |
| `agent/src/control/tap.rs:323:72: replace + with - in Hub::push` | c | differs only for an event whose line is within 2 bytes of LINE_MAX_BYTES (1 MiB); the common limits keep events far below (largest about 40 KiB) |
| `agent/src/control/tap.rs:75:9: replace Waker::reset with ()` | a | fixed: an_idle_control_thread_sleeps_with_a_client_and_after_a_wake (an `eventfd` never cleared spins the control thread) |
| `agent/src/daemon.rs:133:13: delete match arm Some("--config") in parse_args` | a | fixed: arguments_parse checks the message of a second `--config` (it fell through to "unknown argument") |
| `agent/src/daemon.rs:268:23: replace == with != in run` | d | log line only ("no configuration file ...") |
| `agent/src/daemon.rs:284:8: delete ! in serve` | d | log line only ("not running as root") |
| `agent/src/daemon.rs:398:19: replace match guard e.is_in_use() with true in run_pipeline` | a | fixed: a_socket_problem_other_than_another_agent_leaves_the_agent_running (ADR-0016) |
| `agent/src/daemon.rs:510:26: replace && with \|\| in run_pipeline` | c | needs an unclean pipeline with a clean control thread in the binary: a hung sensor or a failed consumer, which no test hook can make; `ShutdownReport::is_clean` itself is tested |
| `agent/src/identity.rs:126:9: replace <impl std::error::Error for IdentityError>::source -> Option<&(dyn std::error::Error +'static)> with None` | a | fixed: errors_keep_their_cause |
| `agent/src/identity.rs:127:13: delete match arm Self::Io{source, ..} \| Self::Random(source) in <impl std::error::Error for IdentityError>::source` | a | fixed: errors_keep_their_cause |
| `agent/src/identity.rs:151:34: replace \| with ^ in random_uuid` | b | `(b & 0x0f)` has no bit of `0x40`, so or and xor agree |
| `agent/src/identity.rs:152:26: replace & with ^ in random_uuid` | a | fixed: boot_ids_are_random_uuids checks the variant bits of 64 ids (one id passes this mutant half the time) |
| `agent/src/identity.rs:152:34: replace \| with ^ in random_uuid` | b | `(b & 0x3f)` has no bit of `0x80`, so or and xor agree |
| `agent/src/identity.rs:168:19: replace match guard e.kind() == ErrorKind::AlreadyExists with true in prepare_state_dir` | a | fixed: a_state_directory_that_cannot_be_made_names_the_cause (the error named the later `stat`, not the failed `mkdir`) |
| `agent/src/identity.rs:202:50: replace match guard source.kind() == ErrorKind::NotFound with true in load_or_create_host_id` | b | an existing host id file that cannot be read sends the mutant to creation, where `link` fails with "exists" and the same read error is returned; the file is never replaced either way |
| `agent/src/identity.rs:208:19: replace match guard e.kind() != ErrorKind::NotFound with false in load_or_create_host_id` | a | fixed: a_leftover_that_cannot_be_removed_stops_the_start (error named the later create, not the failed removal) |
| `agent/src/identity.rs:233:19: replace match guard e.kind() == ErrorKind::AlreadyExists with false in load_or_create_host_id` | c | only reachable when another writer links `host-id` between this start's read and its link: a race no unit test can schedule |
| `agent/src/identity.rs:233:19: replace match guard e.kind() == ErrorKind::AlreadyExists with true in load_or_create_host_id` | c | only reachable when another writer links `host-id` between this start's read and its link: a race no unit test can schedule |
| `agent/src/identity.rs:233:28: replace == with != in load_or_create_host_id` | c | only reachable when another writer links `host-id` between this start's read and its link: a race no unit test can schedule |
| `agent/src/identity.rs:241:32: replace \| with ^ in read_host_id` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/identity.rs:241:51: replace \| with ^ in read_host_id` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/identity.rs:241:69: replace \| with & in read_host_id` | c | drops `O_CLOEXEC` and `O_NOCTTY` from a descriptor closed before the function returns; as config_file.rs:124:80 |
| `agent/src/identity.rs:241:69: replace \| with ^ in read_host_id` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/identity.rs:242:43: replace \| with ^ in read_host_id` | b | open flags are distinct bits, so or and xor agree |
| `agent/src/lib.rs:68:9: replace test_hooks::sensors -> Vec<Box<dyn Sensor>> with vec![Box::new(Default::default())]` | c | the stub replaces the test hooks only in builds without them; the tests always run with them |
| `agent/src/lib.rs:68:9: replace test_hooks::sensors -> Vec<Box<dyn Sensor>> with vec![]` | c | the stub replaces the test hooks only in builds without them; the tests always run with them |
| `agent/src/lib.rs:72:9: replace test_hooks::control_limits -> Limits with Default::default()` | c | the stub replaces the test hooks only in builds without them; the tests always run with them |
| `agent/src/logger.rs:49:9: replace <impl Log for StderrLogger>::enabled -> bool with true` | b | the `log` macros compare the level with `max_level()` before they call the logger, so `enabled` never decides |
| `agent/src/logger.rs:60:9: replace <impl Log for StderrLogger>::flush with ()` | b | std's stderr is unbuffered: each record is written by `write_all` before `flush` could matter |
| `agent/src/pipeline.rs:52:9: replace <impl fmt::Debug for Pipeline>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/pipeline.rs:96:43: replace + with - in Pipeline::start_with_budget` | c | the deadline of the error path when a sensor thread cannot be spawned, which a test cannot cause |
| `agent/src/queue.rs:187:28: replace && with \|\| in Inner::pop_front` | a | fixed: a_ring_shrinks_only_once_empty (the mutant reallocated a large ring on every pop) |
| `agent/src/queue.rs:187:47: replace > with >= in Inner::pop_front` | b | `shrink_to(SHRINK_ABOVE)` of a ring with exactly that capacity changes nothing |
| `agent/src/queue.rs:268:9: replace <impl fmt::Debug for Queue>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/queue.rs:389:16: replace == with != in Queue::try_send` | a | fixed: one_event_wakes_a_consumer_waiting_on_an_empty_queue (one event sent to an idle consumer was never taken) |
| `agent/src/queue.rs:466:9: replace Queue::capacity -> usize with 1` | a | fixed: sinks_exist_only_for_known_sources checks `capacity()` above the floor |
| `agent/src/queue.rs:520:60: replace + with * in Queue::note_loss` | d | the total in the loss warning text |
| `agent/src/queue.rs:552:9: replace Health::now -> u64 with 1` | a | fixed: the_losing_state_ends_a_window_after_the_last_loss (`queue.losing` never cleared) |
| `agent/src/queue.rs:567:16: replace < with <= in Health::loss` | c | differs only when the clock reads exactly the due nanosecond; the health clock is not injectable |
| `agent/src/queue.rs:580:54: replace < with <= in Health::losing` | c | differs only when the clock reads exactly one window after the loss, to the nanosecond; the health clock is not injectable |
| `agent/src/queue.rs:594:9: replace <impl fmt::Debug for QueueSink>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/runner.rs:152:9: replace <impl fmt::Debug for SensorRunner>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/runner.rs:188:44: replace + with - in SensorRunner::start` | c | the stop deadline of the error path when a sensor thread cannot be spawned, which a test cannot cause |
| `agent/src/runner.rs:188:63: replace * with / in SensorRunner::start` | c | the stop deadline of the error path when a sensor thread cannot be spawned, which a test cannot cause |
| `agent/src/runner.rs:284:9: replace <impl fmt::Debug for SensorStats>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/runner.rs:324:28: delete ! in SensorStats::sample` | d | the procfs-unreadable warning is logged on every sample instead of once (P5.3.1 prediction); the sample itself (`Unknown`) is unchanged and tested |
| `agent/src/runner.rs:355:5: replace report_end with ()` | d | log lines only (how a sensor ended); the state is recorded separately and tested |
| `agent/src/runner.rs:360:33: replace match guard stop_requested with false in report_end` | d | log level and text only (stopped on request or not) |
| `agent/src/runner.rs:360:33: replace match guard stop_requested with true in report_end` | d | log level and text only (stopped on request or not) |
| `agent/src/service/notify.rs:175:5: replace monotonic_usec -> u64 with 0` | a | fixed: the_monotonic_time_is_the_kernel_clock_in_microseconds (the old test compared the function with itself) |
| `agent/src/service/notify.rs:175:5: replace monotonic_usec -> u64 with 1` | a | fixed: the_monotonic_time_is_the_kernel_clock_in_microseconds (the old test compared the function with itself) |
| `agent/src/service/notify.rs:177:58: replace / with * in monotonic_usec` | a | fixed: the_monotonic_time_is_the_kernel_clock_in_microseconds |
| `agent/src/service/watchdog.rs:306:31: delete ! in Watchdog::start` | d | the stall line is logged on every stalled turn instead of once (P5.3.1 prediction); keep-alives unchanged |
| `agent/src/service/watchdog.rs:313:35: delete ! in Watchdog::start` | d | `was_stalled` inverted: stall and recovery lines at the wrong turns (P5.3.1 prediction); keep-alives unchanged |
| `agent/src/service/watchdog.rs:328:9: replace Watchdog::stop with ()` | c | without `stop` the dropped sender still ends the thread at its next wait; only a turn already in progress when the agent stops could send one more keep-alive, a race no test can schedule |
| `agent/src/stage.rs:163:9: replace <impl fmt::Debug for ConsumerStage>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/stage.rs:189:85: replace == with != in ConsumerStage::start` | d | the "event ids exhausted" error is logged on every discarded event instead of once; the count is unchanged |
| `agent/src/stage.rs:85:9: replace <impl fmt::Debug for Observed<C>>::fmt -> fmt::Result with Ok(Default::default())` | d | `Debug` output |
| `agent/src/test_hooks.rs:107:20: replace + with * in event` | c | test hook mock data (the mock pid), which no test reads |
| `agent/src/test_hooks.rs:107:38: replace % with + in event` | c | test hook mock data (the mock pid), which no test reads |
| `agent/src/test_hooks.rs:107:38: replace % with / in event` | c | test hook mock data (the mock pid), which no test reads |
| `agent/src/test_hooks.rs:110:9: delete field exe from struct ProcessSnapshot expression in event` | c | test hook mock data (the mock `exe`), which no test reads |
| `agent/src/test_hooks.rs:179:9: replace <impl Sensor for MockSensor>::kinds -> &[EventKind] with Vec::leak(Vec::new())` | c | test hook: the mock sensor's kind list, which no test reads |
| `agent/src/test_hooks.rs:88:13: delete match arm "request" in control_limits` | a | test hook, not product code; fixed anyway: a_half_written_request_is_closed_after_the_timeout now checks that the 500 ms limit applies (under 8 s) |
| `agent/src/test_hooks.rs:90:13: delete match arm "write" in control_limits` | a | test hook, not product code; fixed anyway: a_client_that_never_reads_its_answers_is_closed now checks that the 300 ms limit applies (under 8 s) |
| `ctl/src/args.rs:177:32: replace > with == in parse_tail` | b | `--kind` values are deduplicated and there are fewer event kinds (29) than KIND_FILTER_MAX (64), so neither `>` nor `>=` can hold |
| `ctl/src/args.rs:177:32: replace > with >= in parse_tail` | b | `--kind` values are deduplicated and there are fewer event kinds (29) than KIND_FILTER_MAX (64), so neither `>` nor `>=` can hold |
| `ctl/src/conn.rs:103:13: delete match arm ErrorKind::WouldBlock \| ErrorKind::TimedOut in Conn::send` | c | a send times out only if the socket buffer is full; one request line (under 2 KiB) never fills it |
| `ctl/src/conn.rs:137:27: replace match guard e.kind() == ErrorKind::Interrupted with false in Conn::next` | a | fixed: a_status_wait_survives_a_stop_and_continue (EINTR after SIGSTOP and SIGCONT, signal(7), ended `status` with exit 5) |
| `ctl/src/conn.rs:138:27: replace match guard matches!(e.kind(), ErrorKind::WouldBlock \| ErrorKind::TimedOut) with true in Conn::next` | a | fixed: a_connection_reset_is_a_protocol_error_not_a_timeout (a reset connection was reported as a timeout, exit 6 instead of 5) |
| `ctl/src/main.rs:149:19: replace match guard e.kind() == ErrorKind::BrokenPipe with true in write_out` | a | fixed: output_that_cannot_be_written_is_an_error (a write error other than a closed pipe must exit 1 with the reason) |
| `ctl/src/output.rs:207:5: replace pid -> u32 with 0` | a | fixed: events_print_on_one_line_per_kind now prints a `process.fork` child pid |
| `ctl/src/output.rs:207:5: replace pid -> u32 with 1` | a | fixed: events_print_on_one_line_per_kind now prints a `process.fork` child pid |
