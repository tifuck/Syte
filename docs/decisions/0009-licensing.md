# 0009. Licensing of code and detection content

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.9 (answers Q2 and Q15)

## Context

The owner asked for a free license (2026-12-12). The project will be
published. Kernel-side eBPF programs must declare a GPL-compatible license
string to use GPL-only helpers; the kernel accepts, among others, `GPL`,
`Dual BSD/GPL` and `Dual MIT/GPL`
(https://github.com/torvalds/linux/blob/master/include/linux/license.h).
The Rust crates we plan to use are mostly under permissive licenses (checked
per crate with `cargo deny` in P0.2.3). Public YARA and IOC sets come under
many licenses, some GPL and some non-commercial.

## Decision

- Userspace code, scripts and docs: `MIT OR Apache-2.0` (dual license, the
  Rust ecosystem convention). Root files `LICENSE-MIT` and `LICENSE-APACHE`.
- `crates/sensor-linux-ebpf` (kernel-side programs and their C shims,
  ADR-0010): `MIT OR GPL-2.0-only`. The eBPF objects declare `Dual MIT/GPL`.
  The crate carries `LICENSE-GPL-2.0` next to the MIT text.
- `vmlinux.h` is generated from kernel BTF at build time and never committed.
- Contributions are accepted under the same licenses (inbound equals
  outbound). No contributor license agreement.
- Detection content in `rules/`:
  - In-house content: `MIT OR Apache-2.0`, like the code.
  - Third-party content in the default pack: only permissive or public-domain
    licenses (MIT, BSD, Apache-2.0, ISC, CC0-1.0, CC-BY-4.0 with attribution).
  - GPL-licensed third-party content: only in a separate, optional pack that
    carries its own license file.
  - Never shipped: content under non-commercial, no-derivatives or
    source-available terms, or with no license.
  - Every third-party source is recorded with its URL and license in the
    directory README before it is added (AGENTS.md section 8).
- Dependency allowlist for `cargo deny`: MIT, Apache-2.0 (with or without the
  LLVM exception), BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0,
  CC0-1.0, MPL-2.0; GPL-2.0 only inside the eBPF crate. Anything else needs a
  note in this ADR first.

## Alternatives considered

- **GPL-3.0 for everything** (as Kunai and OpenSnitch do): keeps forks open,
  but blocks reuse of the engine and rule tooling in permissive projects. The
  owner only asked for free.
- **Apache-2.0 only**: fine, but `MIT OR Apache-2.0` matches the Rust crates
  we depend on and lets users pick.
- **GPL-2.0-only for the eBPF crate**: works for the kernel, but the dual
  license lets the shims and program code be reused under MIT.

## Consequences

- P0.1.4 adds the license files and README section; P0.2.1 sets the SPDX
  `license` field in every crate manifest.
- P0.2.3 enforces the allowlist; P3.5.9 selects content under the content
  policy.
- A GPL third-party content pack, if ever needed, is a separate download.
