# 0001. Rust for agent, CLI and server

- Status: Accepted
- Date: 2026-12-12
- Task: P0-01

## Context

The agent runs as root on every host, parses hostile input (scanned files,
packets, `/proc`, rule files, network messages) and must be fast with a small,
predictable memory footprint. It must ship as a single binary across many
Linux distributions and later run on macOS and Windows. The fleet server and
CLI share the event schema with the agent.

## Decision

Rust (stable toolchain) for all userspace components: agent, sensors, engine,
response, store, CLI, server. Protobuf for wire contracts. TypeScript for the
web dashboard. Swift only for the macOS system extension (P9). Kernel-side
eBPF in Rust per ADR-0002.

## Alternatives considered

- **Go**: good tooling (Tetragon, Tracee, OpenSnitch use it), but garbage
  collection pauses and higher memory use matter for an always-on agent; cgo
  for libbpf complicates static builds.
- **C or C++**: maximum control and libbpf native, but memory-unsafe code
  running as root over hostile input is the main risk we want to remove.
- **Zig**: promising, but young ecosystem for TLS, gRPC, SQLite and YARA.

## Consequences

- Memory safety for parsers and the daemon; no GC pauses.
- Native YARA-X (Rust) and a Rust eBPF stack (aya) keep one language end to end.
- Mature libraries: tokio, tonic, rustls, rusqlite, serde.
- Precedent: Kunai (Rust + eBPF security monitor), YARA-X.
- Steeper learning curve and longer compile times.
