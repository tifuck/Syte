# crates/sensor-linux-ebpf

Kernel-side eBPF programs written with `aya-ebpf` (no_std), with small C shims for CO-RE kernel-struct reads (ADR-0010). Tracepoints first, kprobes or fentry only where needed. License `MIT OR GPL-2.0-only` (LICENSE-MIT and LICENSE-GPL-2.0 in this directory); programs declare `Dual MIT/GPL` (ADR-0009).

What exists:

- `src/lib.rs`: `ExecEvent`, the ring buffer record layout, and its
  decoder for the host. No dependencies; host unit tests.
- `src/main.rs`: the `exec-spike` program on `sched/sched_process_exec`.
  Read-only, audit-only: writes one `ExecEvent` per exec to the
  `EXEC_EVENTS` ring buffer (256 KiB) and counts records it could not
  reserve in `EXEC_DROPS`. On the host it compiles to an empty stub.
- `src/exec.rs` (P1.3.1): the production exec record layout (`ExecHeader`
  plus file name and argument bytes, ABI version 2: exe filesystem magic
  and, on btrfs, the subvolume device) and its decoder, with
  host unit tests.
- `src/exec_sensor.rs` (P1.3.1, binary `exec-sensor`): the production
  program on `sched/sched_process_exec`. Read-only, audit-only: assembles
  one record per exec in a per-CPU scratch buffer and copies only its used
  bytes to the `EXEC_RECORDS` ring buffer (4 MiB). Records not sent count
  in `EXEC_RECORD_DROPS`: index 0 the ring refused them, index 1 the
  program could not assemble them. Flags are written into the header in
  the per-CPU map value, and the sent length is the header's stored
  lengths checked in `exec::record_size`, so the 5.15 verifier (Ubuntu
  22.04) accepts the object without losing its bounds (P1.3.7). The file
  name's `__data_loc` word is
  read through the tracepoint record's BTF type
  (`trace_event_raw_sched_process_exec`), so its offset is relocated, not
  assumed. Never reads the environment.
- `src/lifecycle.rs` (P1.3.2): the fork and exit record
  layout (`LifecycleRecord`, 88 bytes, first word `LIFECYCLE_ABI`), the
  `LIFECYCLE_COUNTS` indexes (`counts`) and its decoder, with host unit
  tests.
- `src/exec_sensor.rs` also holds the P1.3.2 programs
  `sched_process_fork` (raw tracepoint) and `sched_process_exit`
  (tracepoint `sched/sched_process_exit`): one `LifecycleRecord` each to
  the shared `EXEC_RECORDS` ring. `LIFECYCLE_COUNTS` tracks known thread
  creations and non-final exits filtered before output, and records the
  ring refused per program. The object of that change passed verification and
  attached its three programs on Rocky 9.9, Fedora 45 and Ubuntu 22.04.5
  (stock 5.15.0-208, P1.3.7).
  [Guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15).
- `src/connect.rs` (P2.2.1): the connect record layout (`ConnectRecord`,
  48 bytes, first word `CONNECT_ABI`), the `CONNECT_COUNTS` indexes and its
  decoder, with host unit tests. The program `inet_sock_set_state` (raw
  tracepoint, in `src/exec_sensor.rs`) writes one per TCP socket that enters
  `SYN_SENT` to the same ring, and none while more than half of it is unread.
- `shim/exec_record.c`: its CO-RE C shim, one read function per path
  (start, parent, `real_cred` ids and capabilities, exe inode, argument
  range, session, terminal, descriptor table, open file, socket family),
  plus the fork and exit reads (`am_fork_ids`, `am_exit_live`,
  `am_exit_status`, `am_exit_leader`) and the connect reads.
- `shim/exec_task.c`: the CO-RE C shim. Reads
  `task->group_leader->start_boottime` and `task->real_parent->tgid`
  with `BPF_CORE_READ_INTO`.

Host builds (`cargo build --workspace`) compile only the library and the
stub; `aya-ebpf` is a dependency for `target_arch = "bpf"` only.

## Building the BPF object

`sh scripts/ebpf-build.sh` builds both objects (`exec-spike` and
`exec-sensor`), or only the one named (`sh scripts/ebpf-build.sh
exec-sensor`); for each it generates `vmlinux.h` from kernel BTF, compiles
its shim to LLVM bitcode, links it into the Rust program with
`bpf-linker --btf`, writes `llvm-objdump -dr` output and fails when the
object lacks a required CO-RE record or contains a local build path
(debug info paths are remapped). For `exec-sensor` it also runs
`sh scripts/ebpf-object-check.sh <object>`, which fails unless the object is
a BPF ELF with the programs, sections, maps and map types the loader
(`crates/sensor-linux/src/exec/sensor.rs`) takes, the `Dual MIT/GPL`
license, `.BTF` and CO-RE relocation records in `.BTF.ext`; it reads the
file with GNU `readelf` and `od` and loads nothing. `CARGO_TARGET_DIR` must be outside
the repository; the default is the per-worktree directory of AGENTS.md
section 10; it is resolved (`.`, `..`, symlinks) before anything is created.

Check a saved listing without building or loading anything:

- `sh scripts/ebpf-build.sh --check-listing <listing>`: spike reads
  (`group_leader`, `start_boottime`, `real_parent`, `tgid`) in
  `sched_process_exec` in section `tracepoint`.
- `sh scripts/ebpf-build.sh --check-sensor-listing <listing>`:
  `SENSOR_FIELDS` in `sched_process_exec`, `FORK_FIELDS` in
  `sched_process_fork`, `EXIT_FIELDS` in `sched_process_exit` and
  `CONNECT_FIELDS` in `inet_sock_set_state`. Each
  read must appear in its own program and section. The check requires
  inlined reads: an out-of-line shim alone does not prove who calls it.
  `sh scripts/tests/ebpf-build-test.sh` tests that boundary.

Build requirements (none at runtime):

- `nightly-2026-11-01` (rustc 1.101.0-nightly f9ceb4a4d, LLVM 23.1.4) with
  the `rust-src` component (`rustup toolchain install nightly-2026-11-01
  --profile minimal --component rust-src`): `-Z build-std=core` needs
  nightly. `EBPF_TOOLCHAIN` overrides it. The workspace toolchain in
  `rust-toolchain.toml` stays stable and is not used for this build.
- `bpf-linker` 0.13.0 on `PATH` (LLVM 23.1.4, the nightly's LLVM): the
  official release asset `bpf-linker-x86_64-unknown-linux-musl.tar.zst`,
  SHA-256 `0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410`
  ([release v0.13.0](https://github.com/aya-rs/bpf-linker/releases/tag/v0.13.0);
  its notes list nightly-2026-11-01 as the last toolchain tested).
  The LLVM major versions of the nightly and bpf-linker must match
  ([bpf-linker BUILDING.md](https://github.com/aya-rs/bpf-linker/blob/main/BUILDING.md)).
- clang with the BPF target; its bitcode must be readable by bpf-linker's
  LLVM (same or older major version). Built with clang 21.1.8.
- `llvm-objdump` from LLVM 18 or later (21.1.8 used).
- `bpftool` (v7.7.0 with libbpf 1.7 used) and a BTF file
  (`/sys/kernel/btf/vmlinux` by default). `ebpf-shim/tools.txt` records the
  versions and the SHA-256 of the BTF file used.
- libbpf headers `bpf/bpf_helpers.h` and `bpf/bpf_core_read.h`, directory in
  `LIBBPF_INCLUDE`.

Method: [aya book, Rust with C shims](https://aya-rs.dev/book/aya/co-re/rust-with-c-shims).

In the linked `exec-spike` object the shim is inlined into `sched_process_exec` (no
`am_read_exec_task` symbol; the CO-RE records sit in that program). The
only other functions are the `memcpy`, `memmove`, `memset`, `memcmp` and
`bcmp` that bpf-linker exports, with global BTF linkage;
`sched_process_exec` calls `memset` three times as a BPF-to-BPF call.
The verifier accepted them on Rocky 9 (kernel 5.14.0-741.22.1.el9_9) in
the P1.1.1 VM run (`tests/integration/README.md`, exec-spike.sh).

The production `exec-sensor` object covers exec, fork, exit and outbound
TCP connects. The CI
`ebpf` job and the release workflow build it with the same pinned tools
and both checks above (P0.2.11).

Historical spike: P1.1.1 done on the oldest matrix kernel: the object builds,
carries the four CO-RE records, loads and delivers correct exec records on
Rocky 9. Object identity for P1.1.2: SHA-256
`e0d24baee9c15b46ae5f91a4c413fa13b125ca5d79fd1aec40b037a092c51bd9`, built
from commit 7134e90 with the tools above. P1.1.2 loads that same file on
the newest kernel; a rebuild would not test relocation (aya book).
Design: docs/architecture/LINUX-SENSORS.md, docs/decisions/0002-linux-telemetry-ebpf-aya-fanotify.md, docs/decisions/0010-ebpf-core-c-shims.md
