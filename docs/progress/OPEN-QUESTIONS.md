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
  (as Kunai and OpenSnitch do). Blocks P0.1.4.
- **Q5 Support floor.** Proposed: full features on kernel 5.10+ with BTF;
  degraded mode below. Distros: Ubuntu 22.04+, Debian 11+, RHEL-family 9+,
  Fedora, Arch, openSUSE. Is RHEL 8 (kernel 4.18) needed?
- **Q6 Desktop GUI.** Is a desktop app or tray icon needed before v1, or are
  the CLI and desktop notifications (P5.2.3) enough? (Note: per-app
  interactive outbound firewall prompts were explicitly excluded on
  2026-12-12.)
- **Q7 Packet payloads.** Should payload capture and TLS plaintext inspection
  exist at all (opt-in, P7.1.2, P7.4.1), or only metadata?
- **Q8 Security contact.** Contact for vulnerability reports in SECURITY.md
  (needed before publishing). Blocks P0.1.5.

## Answered

- **Q3 Platform order.** Answered 2026-12-12: Linux and Linux CLI first
  (P0 to P7), then Windows (P8), then macOS (P9).
- **Q4 Fleet upload default.** Withdrawn 2026-12-12: the owner put the
  central server out of scope for this repository (ADR-0007).
