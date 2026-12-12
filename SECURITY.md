# Security policy

The agent runs as root on every host it protects and parses hostile input:
files, events, packets, rule packs and control-socket messages. A flaw in it
can weaken the host it is meant to protect, so reports are welcome.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting: open the
Security tab of this repository ("Security and quality" in newer GitHub
layouts) and click "Report a vulnerability". Only the maintainers can see
the report.

Never report a vulnerability in a public issue, pull request or discussion.
If the "Report a vulnerability" button is missing, open a public issue that
asks for a private security contact, without any details of the problem.

Please include:

- the affected version or commit;
- distribution, kernel version and how the agent is configured (audit or
  enforcement mode, enabled sensors and outputs);
- the steps to reproduce, or a proof of concept;
- the impact: what an attacker gains and what access they need first;
- a suggested fix, if you have one.

Never attach live malware. Use a benign reproducer, or describe the sample
by its hash and ask before sending anything.

## Scope

In scope: the agent daemon, the `ctl` CLI and its control socket, the eBPF
programs, rule and update handling (rule files, rule packs, signatures),
and the packaging (systemd unit, packages, installer, default config and
file permissions).

The classes that matter most
([threat model](docs/architecture/THREAT-MODEL.md)):

- privilege escalation through the agent or the control socket, for example
  an unprivileged user or the read-only admin group changing settings or
  triggering actions;
- detection bypass or blinding: making the agent miss events it is designed
  to see, flooding it without the drop counters raising a health alert,
  poisoning its caches or learned baselines;
- crashes, memory exhaustion or stalls caused by crafted files, archives,
  events, packets or rules;
- signature or downgrade bypass for updates and rule packs: loading an
  unsigned, forged or older pack;
- the agent acting on the wrong object, for example quarantining or killing
  something other than what it detected;
- leaks of alert data or output credentials to users who should not read
  them.

Out of scope:

- Attacks that need root first. A user with root can always stop or
  disable a userspace agent; the agent can only try to report the attempt
  before it loses visibility. A way to stop or tamper with the agent
  without any tamper alert is still worth a private report, but it is a
  hardening gap, not a privilege issue.
- A single malicious file or behavior that the rules miss, without a
  general bypass technique. Open a normal issue for that, with no sample
  attached.
- Vulnerabilities in third-party dependencies or in the kernel. Report them
  upstream; tell us privately if the agent's use of them is exploitable.
- Effects of settings the administrator chose, such as enforcement actions
  on a process that matched a rule.

## Supported versions

There is no release yet.

| Version | Supported |
| --- | --- |
| `main` branch | yes |

After the first release, security fixes go to the latest release line and
to `main`; older release lines are not supported.

## Response targets

These are targets, not guarantees.

- Acknowledgement of the report: within 3 working days.
- First assessment (valid or not, severity): within 10 working days.
- A fix, or a mitigation plan with a date: within 30 days of the
  assessment for confirmed issues.
- Coordinated disclosure: we publish a GitHub security advisory once a fix
  is available, at most 90 days after the report unless we agree otherwise
  with you. Reporters are credited unless they prefer not to be.
