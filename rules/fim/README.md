# rules/fim

Default file integrity monitoring (FIM) watchlists, in the YAML format of
[FIM-WATCHLISTS.md](../../docs/architecture/FIM-WATCHLISTS.md). What each
class does when a path changes: [DETECTION.md](../../docs/architecture/DETECTION.md),
section "File integrity monitoring".

Status: default lists v1 (P2.1.3). The loader and baseline are P3.4.1.
Design: docs/architecture/FIM-WATCHLISTS.md

## Files

| File | List id | Entries | Holds |
|---|---|---|---|
| `sensitive.yaml` | `sensitive` | 41 | persistence, privilege, authentication, loader, boot configuration and package-manager hooks; `/etc/resolv.conf` and `/etc/ld.so.cache` with expected writers |
| `system.yaml` | `system` | 8 | package-managed trees: `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/boot`, `/efi`, and `/bin`, `/sbin`, `/lib`, `/lib64` (symlinks on merged-`/usr` hosts) |

One watchlist per file, file stem equal to the list id. Entries are
grouped by family in a stable order; entry ids are permanent
(FIM-WATCHLISTS.md 2.4). The agent's own binary, configuration, rules and
state are not in these files: the agent adds them itself (FIM-WATCHLISTS.md
section 10).

## How the lists were made

In-house content. Each path comes from the documentation of the software
that reads it (man pages, systemd, polkit, sudo, OpenSSH, APT, DNF, GRUB,
UAPI boot loader specification), and its existence was checked in the six
images of the support matrix. Sources, dates and per-distribution results:
[2026-12-12-fim-paths-by-distribution.md](../../docs/research/2026-12-12-fim-paths-by-distribution.md).
No third-party FIM, auditd or HIDS rule set was consulted or copied.

All families of DETECTION.md's default lists are covered. Families added,
each read by documented software as code or security configuration:

| Entry | Added paths | Why | ATT&CK |
|---|---|---|---|
| `ssh-user-login-files` | `~/.ssh/rc`, `~/.ssh/environment` | run or read by sshd at login (`PermitUserRC` is on by default) | |
| `ssh-system` | all of `/etc/ssh/` | client config (`ProxyCommand`), `sshrc`, host keys besides `sshd_config` | |
| `sudo` | `/etc/sudo.conf` | loads sudo plugins as shared objects | T1548.003 |
| `polkit` | `/usr/share/polkit-1/` (actions), `/var/lib/polkit-1/` | action defaults grant privileges; older `localauthority` files (Ubuntu 22.04) | |
| `pam-config` | `/etc/security/`, `/etc/authselect/`, `/usr/lib/pam.d/`, `/usr/share/pam/`, `/etc/pam.conf` | module configuration including `pam_env.conf`; Fedora's `pam.d` files link into `authselect` | T1556.003 |
| `nss` | NSS modules `libnss_*` | loaded into every process that resolves users or hosts | |
| `environment` | `environment.d` (system and `~`) | environment of systemd user managers, can set `PATH` | T1546.004, T1574.007 |
| `ld-so-cache` | `/etc/ld.so.cache` | the loader's compiled search list; ldconfig is the expected writer | T1574.006 |
| `user-bin` | `~/bin/` | put in `PATH` by the default skeleton files | T1574.007 |
| `systemd-config` | all of `/etc/systemd/`, `/etc/xdg/systemd/` | generators, global user units and `DefaultEnvironment` besides units | T1543.002, T1053.006 |
| `systemd-local-units`, `systemd-generators` | `/usr/local/lib/systemd/`, generator directories in `/run` and `/usr/lib` | admin-installed units; generators run at boot and reload | T1543.002 |
| `systemd-user-units` | `~/.config/systemd/`, `~/.local/share/systemd/user/` | user units and `user.conf` in every documented user location | T1543.002, T1053.006 |
| `sysv-init` | `/etc/rc.d/`, `/etc/rc?.d/` | RHEL's real `rc.local` and `init.d` location; Debian run levels | T1037.004 |
| `shell-startup-system`, `shell-startup-user` | `/etc/bashrc`, logout files, `~/.bash_login`, zsh files | RHEL's bash name, bash and zsh startup and logout files | T1546.004 |
| `kernel-modules-config`, `sysctl`, `udev-rules` | `/run` and `/usr/local/lib` variants | documented search directories besides `/etc` | T1547.006 (modules) |
| `grub-config` | `/etc/grub.d/` | scripts `grub-mkconfig` runs as root | |
| `kernel-install-hooks` | `/etc/kernel/`, `/etc/initramfs-tools/`, `/etc/dracut.conf(.d)` | kernel command line and hooks run on kernel and initramfs builds | |
| `apt`, `dpkg-config` | all of `/etc/apt/`, `/usr/share/keyrings/`, `/etc/dpkg/` | keyrings, preferences, dpkg invoke hooks | |
| `dnf-yum` | all of `/etc/dnf/`, `/etc/yum/`, `/etc/yum.conf`, `/etc/pki/rpm-gpg/` | action plugins (DNF 4 and 5), signing keys | |
| `pacman`, `zypper` | `/etc/pacman.conf`, `/etc/pacman.d/`, `/etc/zypp/` | Arch and openSUSE (ADR-0011) sources and hooks | |
| `at-spool` | `/var/spool/at/`, `/etc/at.allow`, `/etc/at.deny` | RHEL family at spool and at access control | |

ATT&CK ids are only those DETECTION.md already cites.

## Licence

In-house content under `MIT OR Apache-2.0`, like the code (ADR-0009).
Third-party content: none. A third-party source added later is recorded
here with its URL and licence before it is added.

## Validation

There is no content test harness in the repository yet. P3.4.1 adds the
parser and should turn these checks into tests over this directory. They
were run for P2.1.3 with a throwaway script (results in the task report):

1. Encoding and YAML subset (RULES.md 2.1): UTF-8, no BOM or control
   characters; no anchor, alias, tag, merge key, directive, complex key,
   null value or duplicate key; nesting and scalar length limits.
2. Schema: only allowed keys, required keys present, types by schema
   (booleans exactly `true` or `false`), `format: 1`, one document per
   file, file stem equal to the list id, list and entry id syntax, entry
   ids unique, no `custom` entries, valid classes, severities, change
   types and ATT&CK ids, `recurse` only with a directory pattern.
3. Path patterns: start with `/` or `~/`, no empty or dot components,
   RULES.md 5.5 glob dialect (`**` only as a whole component, no braces,
   valid sets and escapes), length.
4. Writers: absolute, canonical, no globs, no interpreters.
5. Limits of FIM-WATCHLISTS.md section 11.
6. No pattern twice; overlaps only as allowed by the pack content rule
   (FIM-WATCHLISTS.md 4.6): sample paths generated from every pattern are
   matched against all entries, and two entries may both match only if the
   more specific one has the higher class rank.
7. Coverage: every path of DETECTION.md's default lists (as of P2.1.3) and
   the tracker's additions is owned, under the ownership rule, by an entry
   of the expected class.

## Customizing

Operators do not edit these files. They add local watchlists and override
entries (disable, re-class, change severity or writers) in
`/etc/<name>/rules.d/*.fim.yaml`: FIM-WATCHLISTS.md section 9.
