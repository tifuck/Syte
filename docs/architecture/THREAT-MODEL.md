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
- Crafts files to crash or exploit scanners: Rust, size and time limits,
  fuzzing (P6.3.1), sandboxed scanner process (P6.3.2).
- Tricks the agent into acting on the wrong object (path races): act on file
  descriptors and file identities, not re-resolved paths.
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

**Network observer of outputs**
- Webhooks and email use TLS; certificate validation is never disabled.

**Supply chain**
- Signed releases (P6.2.1) and signed rule packs (P6.2.2); verify before load.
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
