# Threat model

The production agent runs as root. Review this model whenever a component
gains a new input, privilege or network surface. Design goals below are not
security guarantees. See [coverage and limits](../status/README.md).

## Assets

- Host integrity. Rules do not act. Even a [guarded manual action](RESPONSE.md)
  by root can have irreversible or partial effects.
- Alert accuracy and availability: missing evidence and noise both matter.
- Confidentiality of host-wide events, observations, alerts and audit data.
  Root-only state storage does not make the control socket root-only.

## Adversaries and mitigations

**Unprivileged local attacker**
- Floods events: bounded queues and priority eviction limit resource use,
  not loss. Check drop and write counters. Health alerts also depend on
  queue space and a working store.
- Supplies hostile files: the agent scans on worker threads **inside the
  privileged process**. Size limits and time budgets do not isolate a
  scanner or interrupt blocked kernel I/O. A separate sandbox and limits
  on archive expansion are design goals, not protections to rely on.
- Changes the file behind a path: bind checks to descriptors and file
  identities. A path alone is not a stable target.
- Poisons cached results: the IOC cache holds digests by file identity,
  not verdicts. Live exec YARA reuse requires the same digest and rule set.
  The [fanotify ignore mark](LINUX-SENSORS.md#file-sensor) is a design,
  not the cache used by these checks.
- Poisons learning: a learned executable path or an initial file digest
  records an observation, not a trusted baseline. A package path or checksum
  hint is not authorization to suppress an alert.
- Abuses the control socket: the agent assigns access from peer credentials
  at connection time and checks the role on each request. The configured
  admin group has read access; changes and on-demand scans require uid 0.
  Treat all messages as untrusted input.

**Attacker who gained root**
- Can ultimately disable any userspace agent. The goal is to report signs
  of tampering, such as a binary change or sensor detachment, before losing
  visibility.
- [Self-protection](../PLAN.md#55-self-protection-v1) and a final remote
  tamper alert are design goals. Do not assume protected files or delivery.
- A firewall ruleset flush can remove a [manual block](RESPONSE.md#ip-block-and-firewall-coexistence)
  before its timeout. The agent does not monitor or repair a flush. An audit
  receipt is not evidence that the block is still live.
- Stock builds install no exec permission mark. In the [lab experiment](RESPONSE.md#experimental-pre-exec-denial),
  an unanswered permission event can stall execution. The service watchdog
  checks progress of selected threads, not each permission decision. There
  is no kernel deadline or guarantee of fail-open behavior.

**Network observer or tampered update mirror**
- [Release updates](UPDATES.md#threat-model) use `syte-ctl`, not the agent.
  Remote fetches use HTTPS. The CLI verifies the signed release manifest
  before parsing it and checks the bundle's size and SHA-256 before unpacking.
  A mirror can still withhold updates.

**External scanner integration (optional ClamAV, P6.5.2)**
- Design requirement: bound local `clamd` socket waits and keep native
  detection independent of the external scanner.

**Supply chain**
- Distinguish signed whole releases from pack loading. The agent checks
  the local pack inventory, sizes and SHA-256 digests against `pack.manifest`.
  This checks consistency, not an independent signature on the pack.
- Dependency review and advisory checks (`cargo deny`, P0.2.3).
- Reproducible build goal for release artifacts.

**Malicious rule content**
- Rule files are parsed as untrusted input with limits on size, regex
  complexity and evaluation cost.
- The agent compiles [YARA source](YARA.md#2-rule-files-and-compilation)
  from the verified inventory. Serialization measures compiled size; the
  loader does not deserialize externally compiled YARA-X rules.

## Privacy

Read access is host-wide, not limited to the requester's account. Event and
alert evidence can contain command-line secrets, paths and network peers.
[Optional monitors](../../crates/agent/README.md#optional-monitors) can expose
DNS questions in `observations` and other users' download and persistence
paths in events or alerts. A UDP packet identifies no process. The separate
[socket monitor](LINUX-SENSORS.md#socket-monitor) can expose caller, image,
namespace, peers, timing, usage and transient DNS questions and answers to
any control-socket reader. Treat all as private and untrusted. Shared sockets,
resolver services, clock changes, overload and incomplete hooks can mislead.
Never infer a visit, container identity, login or current owner from them.

`agent.network_auth` requires separate consent. [Selected PAM reports](LINUX-SENSORS.md#auth-sensor)
can expose the reporting process, service, outcome and timing in live events
and retained alert citations even with socket history off. The reader does
not collect credentials, account names or journal messages. A kernel audit
envelope and a verified reporter image do not prove the reporter's claims,
a session or who used a socket. Revocation cannot retract earlier reports.

No raw payload storage, decryption, remote lookups or geography-based risk.
[Local inputs](../../crates/agent/NETWORK-SOURCES.md) need independent pins;
file checks cannot validate authorship, accuracy or the host clock. Replace
or remove approvals and reload. Monitor opt-out revokes queued network pages,
not delivered data or alerts. Optional SQLite history can outlive a restart;
pruning does not guarantee physical erasure. Existing connections retain
their role. Grant host-wide read access accordingly.

`off` and the tray's **Paused** label describe global rule mode, not a
privacy switch. Collection, content checks and explicit rule overrides can
continue. Do not assume sensitive fields are redacted. Remote alert delivery
with default redaction is a design goal; TLS plaintext inspection is out of scope.
