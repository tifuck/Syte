# Open questions for the owner

Agents do not decide these unless the owner delegates them (as on 2026-12-12
for Q2 and Q5 to Q15). When one is answered: record the answer and date here,
write an ADR if it is a technical decision, unblock the tracker task, and move
the entry to "Answered". Question numbers are permanent.

## Open

- **Q25 Rule loading policy.** Raised 2026-12-13 (P3.1.6,
  `docs/architecture/OVERVIEW.md` "Loading detection content"). Implemented
  as stated; confirm or change:
  1. When the packaged pack is refused at start, the agent starts with
     local rules only and logs an error (RULES.md 11.3). The alternative:
     refuse to start.
  2. When the pack is refused at reload while a pack is active, the whole
     reload is refused, configuration changes included.
  3. Rule directories and files must be owned by root or the agent's user
     and not writable by group or others; a violation refuses the pack or
     skips the local file.
  4. `rules.d` bounds: 8192 entries and 64 MiB in all.

- **Q24 Incident grouping defaults.** Raised 2026-12-13 (P3.2.2,
  `docs/architecture/INCIDENTS.md` section 9). Implemented as named
  constants; confirm or change:
  1. An incident closes after 30 minutes without an alert, or 24 hours
     after it opened.
  2. At most 256 open incidents and 64 alerts per incident; past a limit an
     alert opens an incident of its own (no alert is dropped).
  3. Severity rises one level, at most to `high`, once 3 distinct rules of
     at least `low` fired in the incident. The alternative: no escalation.
  4. Agent health alerts join no incident.
  5. Graphical sessions with no tty and no login address group by process
     tree only.

- **Q23 Allowlist policy.** Raised 2026-12-13 (P3.2.3,
  `docs/architecture/ALLOWLISTS.md`). Implemented with the safest default
  for each; confirm or change:
  1. Default expiry for `ctl allowlist add` (P5.1.5): the store allows an
     entry with no expiry. Suggested default: 30 days.
  2. An entry never suppresses a `critical` alert, so a false positive on a
     critical IOC list is handled only by a rule override.
  3. A `user` entry cannot name uid 0.
  4. Entries live only in the store; there are no allowlist files in
     `rules.d` for configuration management.

- **Q22 Rule modes and pack versions.** Raised 2026-12-13 (P3.5.6,
  `docs/architecture/PACKS.md`, RULES.md 9.3). Implemented with these
  defaults; confirm or change:
  1. A local override that names a mode wins over the global mode, so a
     global `off` does not switch off a rule with such an override, and an
     `experimental` rule with an override `protect` runs in `protect`.
     The alternative: the global mode is an upper bound for every rule.
  2. Every change to the pack inventory raises the pack `version` in the
     same commit. Parallel content tasks will then conflict on that line
     (resolved by taking the higher number plus one). The alternative: raise
     the version only at release.

- **Q21 Alert model choices.** Raised 2026-12-13 (P3.2.1). Implemented with
  these defaults; confirm or change:
  1. Dedupe window: 10 minutes, fixed from the first match, one constant for
     every rule (a continuing condition raises a new alert at most every
     10 minutes per rule, process and object). A per-rule knob would need a
     new rule key.
  2. An acknowledged alert that receives a repeat becomes unacknowledged
     again, with an audit record.
  3. Health alerts from the agent itself (for example lost events) use the
     category `anomaly`; a dedicated `health` category is possible.
  4. Repeats change only the count and last-seen time; they add nothing to
     the evidence.

- **Q20 Follow-ups from the test adequacy audit.** Raised 2026-12-12
  (P1.5.2, research note `2026-12-12-test-adequacy.md`). Three choices:
  1. Four tests return early when run as root and still pass, so their
     checks do not run in a root CI job. Make them fail or print a notice
     when skipped, or keep them silent.
  2. A mutation-testing job in CI: a full run of three crates took about
     8 minutes locally, an estimated 20 to 30 minutes on a hosted runner.
     Weekly full run, changed-lines-only on pull requests, both, or none.
  3. The store's state directory may itself be a symbolic link (only the
     files inside are checked without following links). Refuse a linked
     state directory, or keep allowing it.

- **Q19 Operator control over packaged sensitive FIM entries.** Raised
  2026-12-12 (P2.1.3). LINUX-SENSORS.md says sensitive paths are always
  watched. The watchlist format (FIM-WATCHLISTS.md) lets a local override
  disable or downgrade a packaged `sensitive` entry, explicitly and visibly
  (`ctl status`, a warning on load), on the grounds that it is the
  operator's host. Confirm that rule, or forbid disabling sensitive entries
  (downgrade only, or neither). P3.4.1 implements whichever is chosen.

- **Q18 Product name after the failed availability check.** Raised
  2026-12-12 (P0.1.12). The check of the name Syte (ADR-0015) ended with
  result "fail": research note
  `docs/research/2026-12-12-name-availability.md` reports a live US
  registration of the identical word mark SYTE (Reg. No. 6494414, class 42,
  IT security services including malware detection), owned by Arctic Wolf
  Networks, an endpoint-security vendor. The orchestrator could not reach
  the register to re-check the record independently, and the EU, WIPO and UK
  registers were not queried. The note is not legal advice. Choose one:
  1. Pick a different name: a new ADR supersedes the name part of ADR-0015
     and the same check runs on the new name.
  2. Keep Syte after the owner's own legal advice.
  Blocks P0.1.3 (rename) and, through it, P0.1.10 (publish) and P5.3.2
  (packages). Until answered, code keeps the working name `antimalware`.

- **Q17 Security policy and code of conduct defaults.** Raised 2026-12-12
  (P0.1.5). `SECURITY.md` and `CODE_OF_CONDUCT.md` are merged with these
  defaults, which need the owner's confirmation before publishing (P0.1.10):
  1. Response targets: acknowledge within 3 working days, first assessment
     within 10 working days, fix or dated mitigation plan within 30 days of
     the assessment, coordinated disclosure at most 90 days after the report.
  2. Code of conduct contact: GitHub "Report content" then "Report to
     repository admins" (no email, no named person).
  3. Contributor Covenant 2.1 (CC BY 4.0, on the ADR-0009 allowlist). The
     current upstream version 3.0 is CC BY-SA 4.0, which is not on the
     allowlist; moving to it needs an ADR.

## Answered

- **Q16 Desktop app uninstall.** Answered 2026-12-12 (owner): uninstalling
  the desktop app asks the user whether to also remove the agent service or
  keep protection running. When the removal cannot ask (non-interactive),
  the service stays and the user is told how to remove it. Note on ADR-0017;
  task P10.3.5.
- **Q1 Project name.** Answered 2026-12-12 (owner): **Syte**, read as
  "sight". Recorded in ADR-0015 with the logo and desktop app design.
  A quick web search found no security product of that name, but Syte is
  also a visual-search company; a trademark and availability check (P0.1.12)
  runs before publishing. Unblocks P0.1.3.

- **Q2 License.** Answered 2026-12-12 (owner: "whatever is free"):
  `MIT OR Apache-2.0`; the eBPF crate `MIT OR GPL-2.0-only`, its programs
  declaring `Dual MIT/GPL`. ADR-0009. Unblocks P0.1.4.
- **Q5 Support floor.** Answered 2026-12-12 (decided by the agent under the owner's delegation): kernel 5.14+ with BTF on distributions in free
  vendor support (RHEL family 9+, Ubuntu 22.04+, Debian 12+, Fedora, Arch,
  openSUSE Leap 16+ and Tumbleweed); RHEL 8, Debian 11 and Leap 15 are not
  supported in the MVP; degraded backends stay in v1 (P6.7.7). ADR-0011.
- **Q6 Desktop GUI.** Answered 2026-12-12 (decided by the agent under the owner's delegation): no GUI or tray app before v1; the CLI and
  desktop notifications (P6.7.6) cover desktops. Update 2026-12-12: the
  owner chose the desktop app design (ADR-0015); the app is planned as P10,
  after v1. Update 2026-12-16: the owner explicitly requested the Linux
  desktop and CLI together now. ADR-0021 supersedes the earlier timing.
- **Q7 Packet payloads.** Answered 2026-12-12 (decided by the agent under the owner's delegation): packet metadata (P7.1.1) and an opt-in,
  local, size-capped pcap of flagged flows (P7.1.2) that is never sent to
  remote outputs. No TLS plaintext inspection (P7.4.1 dropped).
- **Q8 Security contact.** Answered 2026-12-12 (decided by the agent under the owner's delegation): GitHub private vulnerability reporting on
  the public repository, so no personal address goes into the repository;
  code of conduct: Contributor Covenant. Unblocks P0.1.5; the setting is
  switched on when publishing (P0.1.10).
- **Q9 Rule-pack updates.** Answered 2026-12-12 (decided by the agent under the owner's delegation): release assets of the project repository
  with a signed manifest; Ed25519 signatures in minisign format; the
  maintainer holds the signing key offline; the public key ships in the
  packages. ADR-0012.
- **Q10 Tracking once public.** Answered 2026-12-12 (decided by the agent under the owner's delegation): maintainers keep the tracker as
  before; outside contributors open pull requests that name a task and never
  edit `docs/progress/`; a `main` ruleset requires pull requests with
  maintainers as bypass actors. ADR-0014.
- **Q11 C in the eBPF build.** Answered 2026-12-12 (decided by the agent under the owner's delegation): aya with small C shims for CO-RE
  kernel-struct reads only; clang at build time; C eBPF with libbpf-rs if the
  spike fails. ADR-0010.
- **Q12 systemd requirement.** Answered 2026-12-12 (decided by the agent under the owner's delegation): required; non-systemd distributions are
  out of scope. ADR-0011.
- **Q13 Pre-exec block on a cache miss.** Answered 2026-12-12 (decided by the agent under the owner's delegation): in `protect` mode, hold the
  exec up to 100 ms (configurable, at most 250 ms) for a SHA-256 and IOC
  lookup on files up to 64 MiB, then fail open; `audit` mode never holds an
  exec. ADR-0013.
- **Q14 Secret redaction in remote alerts.** Answered 2026-12-12 (decided by the agent under the owner's delegation): webhooks and email redact
  likely secrets in command lines by default, configurable per output; local
  outputs keep full data (root-only store, alert file readable by the admin
  group).
- **Q15 Third-party detection content licenses.** Answered 2026-12-12 (owner:
  "whatever is free"): the default pack holds only in-house or permissively
  licensed content (MIT, BSD, Apache-2.0, ISC, CC0, CC-BY-4.0); GPL content
  only in a separate optional pack; non-commercial, no-derivatives and
  source-available content is never shipped. ADR-0009.
- **Q3 Platform order.** Answered 2026-12-12: Linux and Linux CLI first
  (P0 to P7), then Windows (P8), then macOS (P9).
- **Q4 Fleet upload default.** Withdrawn 2026-12-12: the owner put the
  central server out of scope for this repository (ADR-0007).
