# Open questions for the owner

Agents do not decide these. When one is answered: record the answer and date
here, write an ADR if it is a technical decision, unblock the tracker task,
and move the entry to "Answered". Question numbers are permanent.

## Open

- **Q1 Project name.** Working name is `antimalware`. Owner confirmed on
  2026-12-12 to keep the placeholder for now until a final name is chosen.
  Needed later for crate names, binary names, paths (`/etc/<name>`),
  packages. Blocks P0.1.3.
- **Q2 License.** Options: Apache-2.0 or MIT for userspace with GPL-2.0
  (or dual MIT/GPL-2.0) for the eBPF crate; or GPL-3.0 for the whole project
  (as Kunai and OpenSnitch do). Blocks P0.1.4 and P0.2.1: decide before
  the first code.
- **Q5 Support floor.** Proposed: full features on kernel 5.10+ with BTF;
  degraded mode below. Distros: Ubuntu 22.04+, Debian 11+, RHEL-family 9+,
  Fedora, Arch, openSUSE. Is RHEL 8 (kernel 4.18) needed?
  Blocks P1.1.2 (oldest kernel for the spike). With a 5.10+ BTF floor, the
  degraded backends stay in v1 (P6.7.7); if older kernels matter for the
  MVP, P6.7.7 moves back.
- **Q6 Desktop GUI.** Is a desktop app or tray icon needed before v1, or are
  the CLI and desktop notifications (P6.7.6) enough? (Note: per-app
  interactive outbound firewall prompts were explicitly excluded on
  2026-12-12.)
- **Q7 Packet payloads.** Should payload capture and TLS plaintext inspection
  exist at all (opt-in, P7.1.2, P7.4.1), or only metadata?
- **Q8 Security contact.** Contact for vulnerability reports in SECURITY.md
  (needed before publishing). Blocks P0.1.5.
- **Q9 Rule-pack updates.** Where are signed rule and signature packs
  published (for example release assets of this repository), and who holds
  the signing key? Needed for P6.7.3.
- **Q10 Tracking once public.** Outside contributors cannot push progress
  commits to `main`. Options: maintainers keep the tracker and contributors
  work through pull requests that name a task; or contributor task status
  moves to the issue tracker. Also weigh the volume of `progress:` commits
  on `main` and branch protection that blocks direct pushes. The answer
  changes AGENTS.md section 5 and needs an ADR.
- **Q11 C in the eBPF build.** Rust does not yet emit CO-RE relocations, so
  reading kernel structs portably needs C: small C shims compiled by clang
  inside the aya build, or eBPF programs written in C with libbpf-rs. Either
  breaks the "Rust only" rule (AGENTS.md section 9). Accept C for this, and
  in which form? The spike (P1.1.1, P1.1.2) reports on the C-shim path.
  Blocks the P1.1.2 go/no-go ADR.
- **Q12 systemd requirement.** The watchdog, journald auth events and memory
  limits assume systemd. Are non-systemd distributions (Alpine, Devuan,
  OpenRC hosts) out of scope, or do they need file-based auth logs and
  another watchdog?
- **Q13 Pre-exec block on a cache miss.** In `protect` mode, a file executed
  for the first time has no verdict yet. (a) Allow at once and scan in the
  background (no exec delay, misses the first run), or (b) hold the exec for
  a short budget (for example 50 to 200 ms) for a hash and IOC check, failing
  open on timeout? Needed for P2.1.7 and P4.2.3.
- **Q14 Secret redaction in remote alerts.** Command lines can contain
  passwords and tokens. Should webhooks and email redact likely secrets or
  drop raw arguments by default? Needed for P5.2.2.
- **Q15 Third-party detection content licenses.** Many public YARA and IOC
  sets are GPL or non-commercial. Bundle only permissive or in-house content,
  or ship third-party content as a separate pack with its own license?
  Depends on Q2; needed for P3.5.9.

## Answered

- **Q3 Platform order.** Answered 2026-12-12: Linux and Linux CLI first
  (P0 to P7), then Windows (P8), then macOS (P9).
- **Q4 Fleet upload default.** Withdrawn 2026-12-12: the owner put the
  central server out of scope for this repository (ADR-0007).
