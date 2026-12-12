# Detection

Status: design draft (P0). Decisions: ADR-0004 (content formats), ADR-0006
(enforcement gating).

## Layers

1. **Known bad content**: SHA-256 IOC lists and YARA-X rules on files at
   write-close, at exec, on demand and on schedule.
2. **Behavior rules**: conditions on the live event stream with process
   lineage and time-window sequences.
3. **Integrity**: file integrity monitoring (FIM) against a hashed baseline;
   package-manager verification of system binaries.
4. **Anomaly** (later): per-host baselines of process-to-network and
   parent-to-child pairs; rare events scored higher.
5. **Cross-view checks** (later): processes, modules and sockets seen by eBPF
   compared with `/proc`, sysfs and netlink to find hidden objects.

## Alert model

- `rule_id`, title, severity (`info`, `low`, `medium`, `high`, `critical`),
  confidence (`low`, `medium`, `high`), ATT&CK technique ids.
- Evidence: event ids, the process tree from the session leader down, the
  user and login origin, files, connections.
- Dedupe: same rule + same process key + same object within a window is one
  alert with a count.
- Incidents: several alerts on the same process tree or session within a
  window are grouped, and the group severity can escalate.

## Behavior rule format (draft, finalized in P3-01)

YAML, one rule per document. Sigma-inspired but evaluated on our event
schema, with lineage and sequences. Example:

```yaml
id: LNX-PERSIST-0004
title: SSH authorized_keys modified
description: >
  A process changed an authorized_keys file. Rare on most hosts and a common
  persistence technique. Alerts even when the owner made the change.
attack: [T1098.004]
severity: high
confidence: medium
class: sensitive          # never auto-suppressed by learning
event: [file.write_close, file.create, file.rename_to]
match:
  file.path:
    glob: ["/root/.ssh/authorized_keys*", "/home/*/.ssh/authorized_keys*"]
response: []              # detect only
```

Sequence example:

```yaml
id: LNX-EXEC-0007
title: Downloaded file executed within 60 seconds
attack: [T1105, T1059.004]
severity: medium
confidence: medium
sequence:
  window: 60s
  steps:
    - as: download
      event: file.write_close
      match:
        process.name: [curl, wget, python3, perl]
    - event: process.exec
      match:
        process.exe_inode: "{download.file.inode}"
response: []
```

Rules live in `rules/behavior/`, grouped by tactic. Every rule needs a
benign trigger scenario in `tests/scenarios/` and an expected-alert test.

## File integrity monitoring

- Baseline: path, SHA-256, size, mode, owner, group, xattrs (including
  security labels and capabilities), mtime, owning package if known.
- Real time: file events on watched paths are diffed against the baseline.
- Scheduled: full verification (default daily, low I/O priority).
- Classes:
  - `sensitive`: always alert on any change, with who, from where, and a diff
    summary for text files. Acknowledging accepts the new baseline.
  - `system`: alert unless the change happened inside a package-manager
    transaction (then log as `info` with the package name).
  - `custom`: user-defined paths and severities.
- Default sensitive watchlist (`rules/fim/`, per distro where needed):
  - SSH: `~/.ssh/authorized_keys*`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`
  - Accounts: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`,
    `/etc/sudoers`, `/etc/sudoers.d/`
  - Auth stack: `/etc/pam.d/`, PAM module directories
  - Loader: `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`
  - Scheduled jobs: `/etc/crontab`, `/etc/cron.*/`, `/var/spool/cron/`,
    `/etc/anacrontab`, at spool
  - Services: `/etc/systemd/system/`, `/usr/lib/systemd/system/`,
    `~/.config/systemd/user/`, `/etc/init.d/`, `/etc/rc.local`
  - Shell startup: `/etc/profile`, `/etc/profile.d/`, `/etc/bash.bashrc`,
    `~/.bashrc`, `~/.profile`, `~/.bash_profile`, `~/.zshrc`
  - Desktop autostart: `~/.config/autostart/`, `/etc/xdg/autostart/`
  - Kernel: `/etc/modules`, `/etc/modules-load.d/`, `/etc/modprobe.d/`,
    `/lib/modules/`, `/boot/`, `/etc/default/grub`
  - Devices: `/etc/udev/rules.d/`
  - Name resolution: `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`
  - Package sources: `/etc/apt/sources.list*`, `/etc/yum.repos.d/`
  - System binaries (`system` class): `/usr/bin`, `/usr/sbin`, `/usr/lib`
  - The agent's own binary, config, rules and state

## Content scanning

- YARA-X compiled rule sets, loaded once, shared across scan workers.
- Triggers: write-close of executables and scripts, exec, on demand
  (`ctl scan <path>`), scheduled, and files fetched by the server.
- Limits: max file size, max scan time, archive depth (if archives are
  scanned at all), worker count, I/O priority idle.
- Results cached by file identity until the file changes or rules update.

## Default detection catalog (target for rule pack v1, P3-04)

ATT&CK technique ids in brackets.

Execution

- Shell whose stdin/stdout is a network socket: reverse shell [T1059.004]
- Interpreter one-liners opening sockets (`bash -i` with `/dev/tcp`,
  python/perl/nc variants) [T1059.004]
- Download piped into a shell (`curl ... | sh`) [T1105, T1059.004]
- Exec from `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory [T1059]
- Fileless exec: `memfd_create` then exec, or exec of a deleted file [T1620]
- Web server or app runtime (nginx, apache, php-fpm, node, java) spawning a
  shell or recon tools [T1505.003]

Persistence

- Cron and at changes [T1053.003]; systemd services and timers [T1543.002, T1053.006]
- Shell startup files [T1546.004]; SSH authorized keys [T1098.004]
- `ld.so.preload` or `LD_PRELOAD` in service environments [T1574.006]
- Kernel module load [T1547.006]; PAM changes [T1556.003]
- rc scripts [T1037.004]; XDG autostart [T1547.013]; udev rules
- New local user or group, sudoers changes [T1136.001, T1548.003]

Privilege escalation

- New SUID/SGID binary or file capability [T1548.001]
- Unexpected uid change to 0 outside sudo, su, login, sshd [T1548]
- Writes to `/etc/passwd` or `/etc/shadow` by unusual processes [T1003.008]

Defense evasion

- Log deletion or truncation under `/var/log`, journal vacuum by non-admin
  tooling [T1070.002]
- Shell history cleared or disabled [T1070.003]
- Timestomping of binaries or configs [T1070.006]
- Process name does not match its exe (masquerading) [T1036.005]
- ptrace attach or `process_vm_writev` into another process [T1055.008]
- Stopping security tooling: this agent, auditd, SELinux `setenforce 0`,
  AppArmor unload, firewall flush [T1562.001, T1562.004]
- eBPF program loaded by an unexpected process [T1014]

Credential access

- Reads of `/etc/shadow`, SSH private keys, cloud and Kubernetes credential
  files, browser credential stores by unusual processes [T1003.008, T1552.004]
- Reading another process's memory (`/proc/<pid>/mem`) [T1003]

Discovery and lateral movement

- Burst of recon commands from a non-interactive parent [T1082, T1033]
- Port scanning: many connection attempts to many ports or hosts [T1046]
- Outbound SSH from processes that are not SSH clients [T1021.004]
- SSH brute force against this host (auth failures) [T1110]

Command and control, exfiltration

- Connections to IOC IPs or domains [T1071]
- Beaconing: regular-interval connections to a rare destination (later) [T1071]
- DNS tunneling: long, high-entropy subdomains, high query rate (later) [T1071.004, T1572]
- Large uploads to rare destinations [T1048]
- Raw or packet sockets, promiscuous interfaces [T1040]

Impact

- Cryptominer: stratum protocol, known pool domains, sustained high CPU by an
  unknown binary [T1496]
- Ransomware: mass rename or rewrite with high-entropy output, canary file
  touched (later) [T1486]
- Mass deletion in data directories [T1485]

## False-positive management

- Allowlists by path, hash, process lineage, user, rule id, with expiry and
  an audit trail of who added them.
- Per-rule enable and disable; rule packs are versioned so changes can be
  rolled back.
- Every rule records known benign triggers in its description.
