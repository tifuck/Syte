# Threat model

Status: draft (P0). The agent runs as root on every protected host, so its
own weaknesses become the host's weaknesses. Review this file whenever a
component gains a new input, privilege or network surface.

## Assets

- Integrity of the protected host (the agent has root and can kill,
  quarantine and block).
- Accuracy of alerts (an attacker wants silence or noise).
- Alert data: contains command lines, paths and IPs; may include secrets typed
  on command lines. Stored root-only (P1.4.5); the alert file is `0640`;
  remote outputs redact likely secrets by default.
- Output credentials: webhook URLs and mail credentials in the config.

## Adversaries and mitigations

**Unprivileged local attacker**
- Floods events to cause drops: bounded queues, priority drop policy, drop
  counters raise a health alert.
- Crafts files or archives to crash, OOM or exploit scanners (zip bombs,
  malformed ELF/YARA inputs): Rust, strict file-size, archive-depth,
  compression-ratio and scan-time limits (P6.5.1), fuzzing (P6.3.1),
  sandboxed scanner process (P6.3.2).
- Tricks the agent into acting on the wrong object (path races): act on file
  descriptors and file identities, not re-resolved paths.
- Poisons the clean-file cache: it is a fanotify ignore mark on the inode,
  cleared by the kernel when the file content is modified (P2.1.6); a rule
  update flushes all marks.
- Poisons first-seen or baseline learning: `sensitive` FIM paths and
  high-severity rules are never auto-suppressed by learning; first-run
  learning has a finite window and records what was learned for review.
- Abuses the control socket: root and admin group only, peer credential check
  per request; the admin group is read-only and changes need uid 0; messages
  parsed as untrusted input.
- Hides a malicious change inside a package transaction (a trojanized local
  package or maintainer script): only transactions run by an unmodified
  packaged package manager are downgraded, and paths packages never write
  keep full severity (DETECTION.md, FIM classes).

**Attacker who gained root**
- Can ultimately disable any userspace agent. Goals: detect the attempt and
  report it before losing visibility. Signals: agent stop, binary or config
  change, eBPF detach, module load, `ptrace` of the agent.
- Last-gasp alert to the configured remote outputs (webhook, email) on stop or
  tamper (P6.1.2).
- Self-protection (P6.1.1): fanotify cannot deny writes, unlinks or renames,
  so file protection uses BPF LSM hooks where the kernel enables them, with
  FIM tamper alerts and MAC policy guidance elsewhere; passphrase to disable
  protection.
- Flushes the firewall ruleset to lift blocks: the agent watches nftables
  changes, re-applies its table and alerts (P4.3.1).
- Stopping the agent (`SIGSTOP`) stalls access to permission-marked files
  until the systemd watchdog kills it (P2.1.7); the stall and the restart are
  themselves tamper signals.

**Network observer or tampered update mirror**
- Webhooks, email and update fetches use TLS with strict certificate
  validation.
- Automatic rule and signature updates (v1, P6.7.3) verify cryptographic
  signatures before parsing or loading, enforce monotonic pack versions
  against downgrade attacks, and swap atomically. Signing: Ed25519 with an
  offline maintainer key (ADR-0012); key rotation: P6.2.2.

**External scanner integration (optional ClamAV, P6.5.2)**
- Talks to a local `clamd` unix socket with strict timeouts; a dead or
  unresponsive `clamd` never stalls the agent or disables native detection.

**Supply chain**
- Signed releases (P6.2.1) and signed rule packs (P6.7.3, P6.2.2); verify
  before load.
- Dependency review and advisory checks (`cargo deny`, P0.2.3).
- Reproducible build goal for release artifacts.

**Malicious rule content**
- Rule files are parsed as untrusted input with limits on size, regex
  complexity and evaluation cost.
- Compiled YARA-X rules are deserialized only after signature verification,
  with yara-x 1.19.0 or later (advisory GHSA-2jx3-ff3v-j7jj; research note
  2026-12-12-plan-review.md).

## Privacy

The agent sees command lines, file paths and network peers of every user on
the host. All data stays on the host by default. Remote outputs send alerts
only, never the raw event stream. Packet capture of flagged flows is
opt-in, local and size-capped; TLS plaintext inspection is out of scope
(decided 2026-12-12). Remote outputs redact likely secrets in command lines
by default.
