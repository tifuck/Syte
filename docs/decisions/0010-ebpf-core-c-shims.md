# 0010. eBPF CO-RE reads through small C shims

- Status: Accepted, gated by spikes P1.1.1 and P1.1.2
- Date: 2026-12-12
- Task: P0.1.9 (answers Q11)

## Context

ADR-0002 chose aya so eBPF programs could be written in Rust. The aya book
(status checked by its authors on 2026-10-19) says the aya loader applies
CO-RE relocations, but the Rust compiler does not yet emit CO-RE relocation
records: ordinary Rust field accesses compile to fixed offsets and break when
a kernel's struct layout differs. The documented workaround is small C shims
for kernel-struct reads. Research:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md)
(update section). AGENTS.md section 9 requires an ADR for another language.

## Decision

- Keep aya: userspace loader in Rust, eBPF program logic (filtering, maps,
  events) in Rust with `aya-ebpf`.
- Kernel-struct field reads go through small C shim functions that use
  `BPF_CORE_READ`, compiled by clang at build time and linked into the eBPF
  object, as the aya book describes. Shims only read fields and return
  scalars or plain structs; no logic, no maps, no helpers beyond reads.
- Prefer BPF helpers and tracepoint arguments over struct reads where they
  give the same data.
- Build dependencies of `crates/sensor-linux-ebpf` only: clang, libbpf
  headers and a `vmlinux.h` generated at build time (ADR-0009). Nothing C is
  needed at runtime.
- When Rust emits CO-RE relocations natively, replace the shims (a tracker
  task at that time).
- If the spike (P1.1.2) shows the shim path fails on a supported kernel,
  write an ADR superseding this one and ADR-0002 with C eBPF and libbpf-rs.

## Alternatives considered

- **C eBPF with libbpf-rs now**: the reference CO-RE path, but all kernel-side
  code in C and two loader stacks to learn. Kept as the fallback.
- **Rust without CO-RE**: fixed offsets; breaks across the supported kernels.
- **Wait for native Rust CO-RE**: blocks P1 on upstream work with no date.

## Consequences

- AGENTS.md section 9 allows C for CO-RE shims only.
- CI (P0.2.3) needs clang for the eBPF crate.
- The spike must prove relocations: P1.1.1 checks the object with
  `llvm-objdump -dr`; P1.1.2 loads the same object on the oldest and newest
  supported kernels (ADR-0011).

## Notes

- 2026-12-15: P1.1.2 gate passed. The unchanged P1.1.1 object read correct
  relocated fields on Rocky 9.9 (kernel 5.14) and Fedora 45 (kernel 7.2),
  where the fields sit 72 bytes from their build-time offsets. Research:
  [../research/2026-12-15-ebpf-core-kernel-matrix.md](../research/2026-12-15-ebpf-core-kernel-matrix.md).
