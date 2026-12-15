# crates/sensor-linux-ebpf

Kernel-side eBPF programs written with `aya-ebpf` (no_std), with small C shims for CO-RE kernel-struct reads (ADR-0010). Tracepoints first, kprobes or fentry only where needed. License `MIT OR GPL-2.0-only` (LICENSE-MIT and LICENSE-GPL-2.0 in this directory); programs declare `Dual MIT/GPL` (ADR-0009).

What exists (P1.1.1 spike, work in progress):

- `src/lib.rs`: `ExecEvent`, the ring buffer record layout, and its
  decoder for the host. No dependencies; host unit tests.
- `src/main.rs`: the `exec-spike` program on `sched/sched_process_exec`.
  Read-only, audit-only: writes one `ExecEvent` per exec to the
  `EXEC_EVENTS` ring buffer (256 KiB) and counts records it could not
  reserve in `EXEC_DROPS`. On the host it compiles to an empty stub.
- `shim/exec_task.c`: the CO-RE C shim. Reads
  `task->group_leader->start_boottime` and `task->real_parent->tgid`
  with `BPF_CORE_READ_INTO`.

Host builds (`cargo build --workspace`) compile only the library and the
stub; `aya-ebpf` is a dependency for `target_arch = "bpf"` only.

## Building the BPF object

`sh scripts/ebpf-build.sh` generates `vmlinux.h` from kernel BTF, compiles
the shim to LLVM bitcode, links it into the Rust program with
`bpf-linker --btf`, writes `llvm-objdump -dr` output and fails unless the
object carries CO-RE records for all four shim fields. It loads nothing.

Build requirements (none at runtime):

- A rustup toolchain with the `rust-src` component, named in
  `EBPF_TOOLCHAIN`: `-Z build-std=core` needs nightly. Not pinned yet: pick a
  nightly whose LLVM major version (`rustc +<toolchain> -vV`) matches
  `bpf-linker`'s, then pin it here. The workspace toolchain in
  `rust-toolchain.toml` stays stable and is not used for this build.
- `bpf-linker` on `PATH`, built against the same LLVM major version as that
  nightly ([bpf-linker BUILDING.md](https://github.com/aya-rs/bpf-linker/blob/main/BUILDING.md)).
- clang with the BPF target; its bitcode must be readable by bpf-linker's
  LLVM (same or older major version).
- `llvm-objdump` from LLVM 18 or later.
- `bpftool` and a BTF file (`/sys/kernel/btf/vmlinux` by default).
- libbpf headers `bpf/bpf_helpers.h` and `bpf/bpf_core_read.h`, directory in
  `LIBBPF_INCLUDE`.

Method: [aya book, Rust with C shims](https://aya-rs.dev/book/aya/co-re/rust-with-c-shims).

Status: P1.1.1 in progress. The BPF object has not been built or loaded
yet: the userspace reader, the VM run and the object identity for P1.1.2
follow. See docs/progress/TRACKER.md.
Design: docs/architecture/LINUX-SENSORS.md, docs/decisions/0002-linux-telemetry-ebpf-aya-fanotify.md, docs/decisions/0010-ebpf-core-c-shims.md
