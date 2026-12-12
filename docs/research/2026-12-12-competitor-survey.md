# Competitor survey: Linux anti-malware, EDR and HIDS

- Date: 2026-12-12
- Task: P0.1.1
- Status: complete for planning; deepen per area when its phase starts.
- Method: web search and vendor or project documentation. Third-party
  summaries are marked as secondary. Commercial claims are vendor claims and
  were not tested.

## Question

What do existing Linux security tools do? Which features are table stakes,
which are differentiators, and what should we borrow or avoid?

## Summary

- The open-source landscape is fragmented. File scanners (ClamAV, LMD),
  host intrusion detection (Wazuh, AIDE, rkhunter), eBPF runtime detection
  (Falco, Tetragon, Tracee, Kunai, Sysmon for Linux), visibility (osquery),
  per-app firewalls (OpenSnitch) and log-based blocking (CrowdSec) each cover
  a slice.
- Commercial EDRs on Linux (Microsoft Defender for Endpoint, CrowdStrike,
  SentinelOne, Elastic Defend, Sophos, ESET) combine on-access scanning,
  behavior monitoring, response and central management. They have moved to
  eBPF instead of kernel modules.
- Table stakes: on-access and on-demand scanning, behavior monitoring,
  quarantine and restore, kill and isolate, exclusions, enforcement levels
  (including audit), central management, signed updates, tamper protection.
- Our gap: one light open-source agent that does all of the above with a
  simple self-hosted server for small fleets.

## Open-source tools

### ClamAV

- Signature scanner (`clamd`). On-access scanning by `clamonacc`, which uses
  fanotify to intercept file access and inotify for dynamic directory
  watching, and submits files to `clamd` for a verdict. On-access is Linux only.
- Take: on-access design via fanotify; separation of watcher and scanner.
- Sources: https://docs.clamav.net/manual/OnAccess.html ,
  https://man.archlinux.org/man/extra/clamav/clamonacc.8.en ,
  https://blog.clamav.net/2016/03/configuring-on-access-scanning-in-clamav.html

### Linux Malware Detect (LMD, maldet)

- GPLv2 scanner aimed at shared hosting threats (PHP shells, injectors,
  base64 backdoors). Stages: MD5 and SHA-256 hashes, hex patterns, compound
  signatures, YARA, statistical analysis for obfuscation, ClamAV integration.
  Real-time monitoring via inotify. Quarantine with zero-permission storage
  and full restore (content, owner, permissions, mtime). Alerts by email,
  Slack, Telegram, Discord.
- Take: quarantine and exact restore; statistical obfuscation checks for web
  shells; simple alert channels.
- Source: https://github.com/rfxn/linux-malware-detect

### Wazuh

- Agent plus central manager. File integrity monitoring with a checksum
  baseline, real-time and scheduled scans, permission change detection.
  Active response can delete files whose hash is in a list, or block SSH
  brute force. Also log analysis, rootkit checks and configuration assessment.
- Take: FIM baseline model; active response tied to rules; CDB-style IOC lists.
- Avoid: a heavy multi-component server stack for small fleets.
- Sources: https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html ,
  https://documentation.wazuh.com/current/getting-started/use-cases/file-integrity.html ,
  https://wazuh.com/blog/detecting-and-responding-to-malicious-files-using-cdb-lists-and-active-response/

### Falco

- eBPF-based syscall detection, strong in containers and Kubernetes. YAML
  rules with reusable macros and lists; local overrides instead of editing
  upstream rules.
- Take: rule ergonomics (macros, lists, overrides).
- Source (secondary): https://coderssecret.com/cheatsheets/runtime-security

### Tetragon (Cilium)

- eBPF observability of process execution, syscalls, file and network
  activity, with in-kernel enforcement. Two enforcement methods: override a
  function's return value, or send a signal such as SIGKILL. A signal does not
  guarantee the current operation did not complete; combine with override.
- Take: enforcement semantics; prefer deny over kill where the operation
  itself must not happen.
- Source: https://tetragon.io/docs/concepts/enforcement/

### Tracee (Aqua Security)

- eBPF tracing plus behavioral signatures that match sequences of events to
  attack techniques; forensics capture.
- Take: sequence-based signatures over a raw event stream.
- Sources: https://www.aquasec.com/products/tracee/ ,
  https://www.stephane-robert.info/en/docs/devsecops/runtime/tracee/ (secondary)

### Kunai

- GPL-3.0, written in Rust, eBPF probes, Sysmon-like events. Collects events,
  then reorders, enriches and correlates them in userland. JSON output.
  Reported compatible with LTS kernels 5.4 to 6.6 (2024).
- Take: closest technical precedent for our stack (Rust + eBPF); event
  reordering and enrichment in userland.
- Sources: https://why.kunai.rocks/ , https://isc.sans.edu/diary/31054

### Sysmon for Linux (Microsoft)

- eBPF-based port of Sysmon's event model to Linux.
- Take: reference for a well-known event schema.
- Source: https://github.com/microsoft/Sysmon-Linux/

### osquery and Fleet

- osquery exposes system state as SQL tables, including evented tables for
  process, socket and file events. Fleet is an open-source manager for
  enrollment, configuration and scheduled or live queries across hosts.
- Take: live queries across the fleet (later phase); enrollment UX.
- Sources: https://www.redhat.com/en/blog/fleetdm-get-started ,
  https://fleetdm.com/guides/osquery-evented-tables-overview

### Velociraptor

- DFIR tool: hunts and artifact collection across many endpoints.
- Take: remote file fetch and forensic collection as fleet actions.
- Source (secondary): https://nhimg.org/velociraptor-guide

### AIDE and rkhunter

- AIDE: file integrity database and periodic checks.
- rkhunter: rootkit checks (known rootkit files, hidden processes, file
  property changes, suspicious kernel modules).
- Take: baseline-and-verify FIM; rootkit cross-checks as a later layer.
- Sources: https://aide.github.io/ , https://www.rkhunter.dev/

### OpenSnitch

- Interactive per-application outbound firewall for Linux (GPL-3.0); prompts
  when a process first connects.
- Take: per-process network attribution; optional desktop prompts later.
- Source: https://github.com/evilsocket/opensnitch

### CrowdSec

- Log-based behavior detection. Agents push alerts to a Local API; remediation
  components ("bouncers") apply decisions; machines must be validated by an
  admin; community blocklists from a central API.
- Take: multi-machine pattern with central decisions; admin-validated enrollment.
- Sources: https://docs.crowdsec.net/u/user_guides/lapi_mgmt/ ,
  https://docs.crowdsec.net/docs/central_api/intro/

### Sigma and YARA-X (content ecosystems)

- Sigma: generic detection rule format with a large Linux rule set
  (for example `process_creation`).
- YARA-X: VirusTotal's Rust rewrite of YARA, described by its authors as
  mature and used in production at VirusTotal; pre-built binaries for Linux,
  macOS, Windows.
- Take: YARA-X as our content scanner (native Rust); Sigma as inspiration and
  a future import path.
- Sources: https://github.com/SigmaHQ/sigma , https://github.com/VirusTotal/yara-x ,
  https://lib.rs/crates/yara-x-cli

## Commercial products on Linux

### Microsoft Defender for Endpoint on Linux

- Antivirus, anti-malware and EDR. Enforcement levels: `real_time`, `audit`
  (detect without remediation), `on_demand`, `passive`. Behavior monitoring
  and blocking (ransomware, data collection, crypto mining). Memory scanning.
  Raw and packet socket event monitoring. Configurable unmonitored
  filesystems (network filesystems excluded by default).
- Take: the enforcement level model (we use `off`, `audit`, `protect`);
  filesystem-type exclusions; full scan before enabling real-time protection.
- Sources: https://learn.microsoft.com/en-us/defender-endpoint/linux-preferences ,
  https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/boost-protection-of-your-linux-estate-with-behavior-monitoring-extended-distro-c/2909320

### CrowdStrike Falcon (Linux)

- Sensor can run in kernel mode or "user mode" (eBPF); reported move of the
  default to user mode.
- Take: eBPF-only, no kernel module.
- Sources (secondary): https://github.com/finalfantasyliu/cross-toolchain/blob/main/docs/crowdstrike-ebpf-research.md ,
  https://news.ycombinator.com/item?id=41007073

### Elastic Defend

- Prevention, detection and response on Windows, macOS and Linux. On Linux,
  eBPF for event sourcing and host isolation; eBPF events on kernels 5.11+,
  tracefs on older kernels. Kernel code lives in a `GPL/` tree, userspace
  library in `non-GPL/`.
- Take: fallback backend for old kernels; eBPF-based host isolation; license
  split between kernel-side and userspace code.
- Sources: https://www.elastic.co/docs/reference/integrations/endpoint ,
  https://github.com/elastic/ebpf , https://github.com/elastic/ebpf/blob/main/docs/events.md

### SentinelOne (Linux)

- eBPF agent; actions kill, quarantine, remediate, network isolate; no
  rollback on Linux (rollback on Windows relies on VSS); anti-tamper with a
  passphrase via its CLI.
- Take: tamper passphrase; Linux rollback is an open opportunity (snapshots).
- Source (secondary, unverified): https://linuxvox.com/blog/sentinelone-linux/

### Sophos Protection for Linux

- Linux Runtime Detection policies monitor running processes; vendor default
  detections or versioned profiles with per-rule toggles and allow and block lists.
- Take: versioned rule packs with per-rule enable and disable.
- Source: https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/ServerProtection/ServerConfigureLinuxRTD/

### ESET Server Security for Linux

- Real-time file system protection: files scanned when opened, created or run;
  starts at boot.
- Take: scan triggers (open, create, exec).
- Source: https://help.eset.com/essl/11.0/en-US/idh_config_amon.html

## Feature baseline derived from the survey

Table stakes (most commercial products, several open-source tools):

1. On-access scanning (open, create, write-close, exec).
2. On-demand and scheduled scans.
3. Behavior monitoring with blocking.
4. Quarantine and restore.
5. Kill process, network-isolate host.
6. Exclusions and allowlists.
7. Enforcement levels including audit.
8. Central management, alert view, policy push.
9. Tamper protection.
10. Signed signature and rule updates.
11. Low overhead and filesystem-type exclusions.

Common extras: FIM, rootkit checks, memory scanning, per-process network
visibility, live queries, forensic collection, configuration assessment,
alert channels (email, chat webhooks).

## Lessons

- eBPF has replaced kernel modules for Linux EDR; we start there.
- Old kernels need a fallback path; plan degraded mode from day one.
- Audit mode is standard and lowers the risk of turning protection on.
- Deny beats kill when the operation itself must not happen.
- Small fleets are underserved by open-source tools with heavy servers.

## Follow-up research

- Detailed Falco, Tracee and Sigma rule sets for Linux: which detections to
  port first (P3.5).
- Exact aya CO-RE coverage and build requirements (P1.1.1).
- License compatibility of public IOC feeds (P7.4.3).

## Update 2026-12-12

The owner put the central fleet server out of scope for this repository
(ADR-0007). The summary's "simple self-hosted server for small fleets" and the
fleet-related "Take" items (Wazuh manager, osquery Fleet, Velociraptor,
CrowdSec multi-machine) are no longer planned here. The gap we target is now a
local-first client; see PLAN.md section 11. Task IDs in this note were updated
to the tracking v2 scheme (ADR-0008).
