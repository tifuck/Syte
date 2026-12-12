# Threat model

Status: draft (P0). The agent runs as root on every protected host, so its
own weaknesses become the hosts' weaknesses. Review this file whenever a
component gains a new input, privilege or network surface.

## Assets

- Integrity of every protected host (the agent has root and can kill,
  quarantine and block).
- Accuracy of alerts (an attacker wants silence or noise).
- Fleet server: commands, enrollment CA, alert data (contains command lines,
  paths, IPs; may include secrets typed on command lines).

## Adversaries and mitigations

**Unprivileged local attacker**
- Floods events to cause drops: bounded queues, priority drop policy, drop
  counters raise a health alert.
- Crafts files to crash or exploit scanners: Rust, size and time limits, fuzzing
  (P7-03), sandboxed scanner process (P7-04).
- Tricks the agent into acting on the wrong object (path races): act on file
  descriptors and file identities, not re-resolved paths.
- Abuses the control socket: root and admin group only, peer credential check.

**Attacker who gained root**
- Can ultimately disable any userspace agent. Goals: detect the attempt and
  report it before losing visibility. Signals: agent stop, binary or config
  change, eBPF detach, module load, `ptrace` of the agent.
- Last-gasp alert to the server on stop or tamper; the server flags hosts that
  go silent.
- Self-protection (P7-01): deny writes to agent files via fanotify or BPF
  LSM where available; passphrase to disable protection.

**Network attacker between agent and server**
- Mutual TLS 1.3, CA pinning at enrollment, no plaintext fallback.

**Compromised fleet server**
- No remote shell or arbitrary command execution in the protocol.
- Agents can restrict accepted remote actions locally.
- Rule and config pushes are validated by the agent like local files.
- Later: require signed rule packs from an offline signing key, independent
  of the server.

**Supply chain**
- Signed releases and signed rule packs (P7-02); verify before load.
- Dependency review and advisory checks (`cargo deny`, P0-06).
- Reproducible build goal for release artifacts.

**Malicious rule content**
- Rule files are parsed as untrusted input with limits on size, regex
  complexity and evaluation cost.

## Privacy

The agent sees command lines, file paths and network peers of every user.
Defaults minimize what leaves the host (`alerts` upload level). Payload
capture and TLS plaintext inspection are opt-in only and documented.
