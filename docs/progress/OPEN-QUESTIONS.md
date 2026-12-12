# Open questions for the owner

Agents do not decide these. When answered, record the answer and date here,
create an ADR if it is a technical decision, unblock the tracker task, and
move the entry to "Answered".

## Open

- **Q1 Project name.** Working name is `antimalware`. Needed for crate names,
  binary names, paths (`/etc/<name>`), packages. Blocks P0-02.
- **Q2 License.** Options: Apache-2.0 or MIT for userspace with GPL-2.0
  (or dual MIT/GPL-2.0) for the eBPF crate; or GPL-3.0 for the whole project
  (as Kunai and OpenSnitch do). Blocks P0-03.
- **Q3 Platform order.** Plan assumes Linux first, then macOS, then Windows.
  Confirm, or move macOS earlier.
- **Q4 Upload default.** Fleet upload level default: `alerts` (proposed),
  `alerts+context`, or `full`.
- **Q5 Support floor.** Proposed: full features on kernel 5.10+ with BTF;
  degraded mode below. Distros: Ubuntu 22.04+, Debian 11+, RHEL-family 9+,
  Fedora, Arch, openSUSE. Is RHEL 8 (kernel 4.18) needed?
- **Q6 Desktop GUI.** Is a desktop app or tray icon needed before v1, or are
  CLI, web dashboard and desktop notifications enough?
- **Q7 Packet payloads.** Should payload capture and TLS plaintext inspection
  exist at all (opt-in), or only metadata?
- **Q8 Security contact.** Contact for vulnerability reports in SECURITY.md
  (needed before publishing). Blocks P0-08.

## Answered

None yet.
