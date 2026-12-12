# 0002. Linux telemetry: eBPF with aya, plus fanotify

- Status: Accepted, gated by spikes P1.1.1 and P1.1.2
- Date: 2026-12-12
- Task: P0.1.1

## Context

We need process, syscall, file and network visibility with full context, low
overhead, and the ability to block. Research:
[../research/2026-12-12-os-telemetry-apis.md](../research/2026-12-12-os-telemetry-apis.md).
Commercial Linux EDRs moved from kernel modules to eBPF. BPF LSM is disabled
by default on most distributions. fanotify offers blocking permission events.

## Decision

- **No kernel modules.**
- **eBPF** as the primary sensor, written in Rust with **aya** (`aya` in
  userspace, `aya-ebpf` for kernel programs), using CO-RE and the ring buffer.
  Tracepoints first; kprobes or fentry only where needed.
- **fanotify** for file events and for pre-execution blocking
  (`FAN_OPEN_EXEC_PERM`).
- **BPF LSM** as an optional enforcement backend when the kernel enables it.
- **Fallback backends** (netlink proc connector, procfs, sock_diag, journald,
  optional audit) for kernels without usable eBPF.
- Kernel-side programs declare a GPL-compatible license and live in their own
  crate (`crates/sensor-linux-ebpf`) so licensing stays clear.

## Alternatives considered

- **C eBPF + libbpf-rs**: reference CO-RE implementation, most mature. Kept
  as the fallback if the P1.1 spike shows aya CO-RE gaps on target kernels.
- **Audit subsystem only**: no blocking, overhead at high event rates,
  conflicts with auditd.
- **Kernel module**: full power, but stability and security risk, rebuilds
  per kernel, and against current industry direction.

## Consequences

- One language end to end; no clang or libbpf needed at runtime.
- The eBPF crate likely needs a nightly toolchain and `bpf-linker` to build
  (verify in P1.1.1; pin versions in `rust-toolchain.toml`).
- Minimum kernel for full features is about 5.10 with BTF; older kernels get
  degraded mode.
- P1.1.2 go/no-go: load a tracepoint program with CO-RE on the oldest and newest
  target kernels; on failure, write ADR superseding this one with libbpf-rs.

## Notes

- 2026-12-12: Rust does not yet emit CO-RE relocation records. aya loads
  CO-RE objects, but kernel-struct reads need C shims (clang at build time)
  or C eBPF with libbpf-rs, so "one language end to end" does not hold today.
  The P1.1 spike tests real relocations (research note update, P0.1.8).
  ADR-0010 settles the path: aya with small C shims for CO-RE reads.
- 2026-12-12: fanotify runs as two groups, a notification group with file
  identifiers and a permission group, because the kernel rejects permission
  classes on groups that report file identifiers (P0.1.8).
- 2026-12-12: The support floor is kernel 5.14 with BTF on supported
  distributions (ADR-0011), replacing "about 5.10" above.
