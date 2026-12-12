# Threat model

Status: draft (P0). The agent runs as root on every protected host, so its
own weaknesses become the host's weaknesses. Review this file whenever a
component gains a new input, privilege or network surface.

## Assets

- Integrity of the protected host (the agent has root and can kill,
  quarantine and block).
- Accuracy of alerts (an attacker wants silence or noise).
- Alert data: contains command lines, paths and IPs; may include secrets typed
  on command lines.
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
- Poisons the clean-file skip cache: cache entries are keyed by file identity
  and evicted in the kernel on write, truncate, rename or attribute change
  (P2.1.5).
- Poisons first-seen or baseline learning: `sensitive` FIM paths and
  high-severity rules are never auto-suppressed by learning; first-run
  learning has a finite window and records what was learned for review.
- Abuses the control socket: root and admin group only, peer credential check,
  messages parsed as untrusted input.

**Attacker who gained root**
- Can ultimately disable any userspace agent. Goals: detect the attempt and
  report it before losing visibility. Signals: agent stop, binary or config
  change, eBPF detach, module load, `ptrace` of the agent.
- Last-gasp alert to the configured remote outputs (webhook, email) on stop or
  tamper (P6.1.2).
- Self-protection (P6.1.1): deny writes to agent files via fanotify or BPF
  LSM where available; passphrase to disable protection.

**Network observer or tampered update mirror**
- Webhooks, email and update fetches use TLS with strict certificate
  validation.
- Automatic rule and signature updates (P3.5.7) verify cryptographic
  signatures before parsing or loading, swap atomically, and enforce
  monotonic pack versions against downgrade attacks (P6.2.2).

**External scanner integration (optional ClamAV, P6.5.2)**
- Talks to a local `clamd` unix socket with strict timeouts; a dead or
  unresponsive `clamd` never stalls the agent or disables native detection.

**Supply chain**
- Signed releases (P6.2.1) and signed rule packs (P3.5.7, P6.2.2); verify
  before load.
- Dependency review and advisory checks (`cargo deny`, P0.2.3).
- Reproducible build goal for release artifacts.

**Malicious rule content**
- Rule files are parsed as untrusted input with limits on size, regex
  complexity and evaluation cost.

## Privacy

The agent sees command lines, file paths and network peers of every user on
the host. All data stays on the host by default. Remote outputs send alerts
only, never the raw event stream. Payload capture and TLS plaintext
inspection are opt-in only and documented (OPEN-QUESTIONS Q7).
