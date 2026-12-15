# Kernel-skipped runs of the exec tracepoint program

- Date: 2026-12-15
- Task: P1.3.1
- Status: complete (source review only; no guest or host run)

## Question

The exec sensor counts its own losses: ring refusals and assembly failures
(`EXEC_RECORD_DROPS`). Runs of the program that the kernel skips before the
program starts are not in that counter. Can the agent read a count of those
skips for its own program, safely and without profiling, and what does the
value prove? The program is a perf-event tracepoint (`#[tracepoint]`,
attached with aya 0.16 `TracePoint` to `sched/sched_process_exec`).

## Summary

- `/proc/<pid>/fdinfo/<fd>` of a BPF program descriptor prints
  `recursion_misses`, the program's per-CPU `misses` summed, with no
  dependency on `bpf_stats_enabled` (v5.14 and v6.12 sources).
- Upstream v5.14 to v6.6: a tracepoint run skipped because another BPF
  program is active on the CPU (`bpf_prog_active`) does **not** increment it.
  From v6.7 (checked v6.7 to v6.12) the same skip increments it for every
  program in the event's array.
- On every checked version an earlier skip in the perf tracepoint path
  (`perf_trace_buf_alloc` returning NULL on perf recursion) returns before
  any BPF code and is never counted.
- So the field present, or 0, proves nothing. A nonzero value is a lower
  bound of skipped runs. Vendor kernels can differ: CentOS Stream 9 `main`
  carries the v6.7 increment, but the exact Rocky 9 and Fedora builds were
  not checked.
- aya 0.16 `ProgramInfo` has no `recursion_misses` accessor; reading fdinfo
  of the descriptor the agent already holds needs no FFI and no new crate.

## Findings

- fdinfo output. v5.14 `bpf_prog_show_fdinfo` prints `run_time_ns`,
  `run_cnt` and `recursion_misses` from `bpf_prog_get_stats`, which sums the
  per-CPU `nsecs`, `cnt` and `misses` unconditionally; v6.12 adds
  `verified_insns` after it. The same sums fill `bpf_prog_info`
  (`BPF_OBJ_GET_INFO_BY_FD`). Sources:
  https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/bpf/syscall.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.12/kernel/bpf/syscall.c
- The per-CPU stats exist for every program: v5.14 `bpf_prog_alloc`
  allocates `prog->stats` always.
  https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/bpf/core.c
- No profiling needed for misses. v6.12 `bpf_prog_inc_misses_counter` does
  `u64_stats_inc(&stats->misses)` with no stats gate (v6.12 syscall.c above);
  `bpf_prog_inc_misses_counters` walks a program array and calls it for each
  program. https://raw.githubusercontent.com/torvalds/linux/v6.12/include/linux/bpf.h
  By contrast aya documents `run_time` and `run_count` as updated only while
  `enable_stats` is on, and lists no misses accessor:
  https://docs.rs/aya/0.16.0/aya/programs/struct.ProgramInfo.html
- Tracepoint path. The perf tracepoint probe calls `perf_trace_buf_alloc`
  and returns when it gives NULL; that function returns NULL when
  `perf_swevent_get_recursion_context()` fails, in v5.14 and v6.12.
  https://raw.githubusercontent.com/torvalds/linux/v6.12/include/trace/perf.h,
  https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/trace/trace_event_perf.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.12/kernel/trace/trace_event_perf.c
  Only after that, `perf_trace_run_bpf_submit` calls `trace_call_bpf`
  (v5.14): https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/events/core.c
- `trace_call_bpf` skip. v5.14 and v6.6: when `bpf_prog_active` is already
  set on the CPU it returns 0 without touching any counter.
  https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/trace/bpf_trace.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.6/kernel/trace/bpf_trace.c
  v6.7 and v6.12 call `bpf_prog_inc_misses_counters(call->prog_array)`
  there. https://raw.githubusercontent.com/torvalds/linux/v6.7/kernel/trace/bpf_trace.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.12/kernel/trace/bpf_trace.c
  (v6.8 to v6.11 were checked too and match v6.7.)
- Vendor kernel (secondary for our builds): CentOS Stream 9 `main` has the
  v6.7 form of `trace_call_bpf`.
  https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-9/-/raw/main/kernel/trace/bpf_trace.c
  This does not show which Rocky 9 build received it; a kernel version
  string cannot tell.
- The agent holds the program descriptor: aya 0.16 `TracePoint::fd()`
  returns `&ProgramFd`, which implements `AsFd`.
  https://docs.rs/aya/0.16.0/aya/programs/trace_point/struct.TracePoint.html,
  https://docs.rs/aya/0.16.0/aya/programs/struct.ProgramFd.html
- Not verified: the value on a real Rocky 9 or Fedora guest (no VM slot in
  this leg), and how often `bpf_prog_active` or perf recursion skips
  `sched_process_exec` in practice.

## Implications

- Losses stay three separate classes: ring refusals and assembly failures
  (counted by the program, exact), and kernel-skipped runs (not counted by
  the program; at best a lower bound from fdinfo).
- Total exec loss is never reported as verified 0. Missing, malformed,
  zero or unreadable `recursion_misses` means "unmeasured", not "none".
- Suggested minimal implementation (not done; needs a build and test slot
  and a lead decision on the status name):
  1. After attach, keep the raw number of the program descriptor
     (`fd()?.as_fd().as_raw_fd()`).
  2. At the existing drop-counter cadence (about once a second and at stop),
     read `/proc/self/fdinfo/<fd>` with std, at most 4096 bytes.
  3. A pure parser takes exactly one `recursion_misses:\t<decimal u64>`
     line; a missing, repeated, non-decimal or overflowing value, or a value
     lower than the last good one, is a failed read that keeps the last good
     value (same rule as the drop counters).
  4. Report it only as a lower bound and only when nonzero; never emit 0.
     Whether a new `sensor.process.*` counter name is acceptable under the
     unchanged IPC shape is for the lead to decide.
  5. Fixture tests: v5.14 and v6.12 fdinfo text, missing line, duplicate,
     garbage, overflow, decrease, zero.
- No eBPF record or map change is needed.

## Follow-up

- Guest check (when authorized): read the fdinfo of the agent's program on
  Rocky 9 and Fedora and record only presence and value; a 0 there still
  proves nothing.
- Perf-recursion skips (`perf_trace_buf_alloc`) have no counter on any
  checked kernel; they stay unmeasured.
