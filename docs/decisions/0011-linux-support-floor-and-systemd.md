# 0011. Linux support floor and systemd requirement

- Status: Accepted
- Date: 2026-12-12
- Task: P0.1.9 (answers Q5 and Q12)

## Context

The plan proposed kernel 5.10+ with BTF, which meant Debian 11. Distribution
status on 2026-12-12:

- Debian 11 LTS ended on 2026-08-31; Debian 12 has LTS until 2028-06-30
  (https://www.debian.org/News/2026/20260831).
- Debian 13 was released on 2025-08-09
  (https://www.debian.org/News/2025/20250809).
- openSUSE Leap 15.6 reached end of life on 2026-04-30; Leap 16.0 was
  released on 2025-10-01 (secondary source:
  https://tecadmin.net/software/opensuse/15-6/).
- RHEL 9 and its rebuilds ship a 5.14-based kernel with backports; Ubuntu
  22.04 ships 5.15.

The watchdog, journald auth events and memory limits in the design assume
systemd.

## Decision

- Supported: distributions in free vendor support with kernel 5.14 or later
  and BTF (`CONFIG_DEBUG_INFO_BTF=y`): RHEL, Rocky and Alma 9 and later,
  Ubuntu 22.04 LTS and later, Debian 12 and later, current Fedora, Arch,
  openSUSE Leap 16 and later, and Tumbleweed. CPU: x86_64 and aarch64.
- Oldest test kernel: Rocky 9. Newest: current Fedora.
- Not supported in the MVP: RHEL 8, Debian 11, openSUSE Leap 15. Kernels
  without usable eBPF get the degraded backends in v1 (P6.7.7).
- systemd is required. All supported distributions use it. Non-systemd
  distributions (Alpine, Devuan, OpenRC or runit hosts) are out of scope
  until there is demand.
- Because RHEL backports vary, the capability probe (P1.4.3) checks features
  instead of trusting the kernel version.

## Alternatives considered

- **5.10 floor with Debian 11**: Debian 11 is out of free support.
- **Include RHEL 8 (4.18 with heavy backports)**: large test burden for an
  older platform; the v1 degraded mode covers it partly.
- **Support non-systemd hosts**: needs file-based auth logs, another
  watchdog and other resource limits for a small share of hosts.

## Consequences

- P0.2.4 VM matrix: Rocky 9, Ubuntu 22.04, Ubuntu 24.04, Debian 12,
  Debian 13, current Fedora.
- P1.1.2 runs on Rocky 9 and current Fedora.
- Review this ADR when a supported distribution reaches end of life.
