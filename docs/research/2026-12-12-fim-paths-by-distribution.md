# FIM paths by distribution

- Date: 2026-12-12
- Task: P2.1.3
- Status: complete

## Question

The default FIM watchlists (`rules/fim/`) must name the paths that matter
for persistence, privilege and authentication on every distribution of the
support matrix (ADR-0011): Rocky Linux 9 (RHEL 9 family), Ubuntu 22.04 and
24.04, Debian 12 and 13, current Fedora (45), and where cheap Arch and
openSUSE. For each path family in DETECTION.md's default lists and the
tracker's additions: which paths does the software that defines them read,
and which exist on each distribution?

## Method

- Paths come from the documentation of the software that reads them:
  man pages (man7.org, manpages.debian.org, manpages.ubuntu.com,
  man.openbsd.org for OpenSSH, man.archlinux.org), the systemd, polkit,
  NetworkManager, sudo, DNF and GRUB manuals and the UAPI Boot Loader
  Specification. Every URL below was fetched on 2026-12-12 unless it is
  marked otherwise.
- Existence was checked in the six matrix images with
  `scripts/vm-test.sh` (one disposable VM per image, a throwaway shell
  script that tests each non-glob, non-home candidate path with `-L`,
  `-f`, `-d`). Images, all fetched and verified by the runner on
  2026-12-12: Rocky 9.9 (kernel 5.14.0-741.22.1.el9_9), Ubuntu 22.04.5
  (5.15.0-203), Ubuntu 24.04.5 (6.8.0-147), Debian 12 (6.1.0-58), Debian 13
  (6.12.121), Fedora 45 Cloud (7.2.11-300). These are minimal cloud images:
  a missing path can mean "package not installed" (cron, at, zsh), not
  "never used on this family".
- No third-party FIM, auditd or HIDS rule set was consulted or copied. The
  lists are in-house, derived from the sources below.

## Summary

- All six images are merged-`/usr`: `/bin`, `/sbin`, `/lib`, `/lib64` are
  symlinks into `/usr`. Fedora 45 also links `/usr/sbin` to `bin` and
  `/usr/local/sbin` to `bin`, so canonical executable paths there are
  `/usr/bin/...` (observed).
- The families differ by path, never by meaning of the same path: PAM
  modules in `/usr/lib64/security/` (RHEL, Fedora) or
  `/usr/lib/<multiarch>/security/` (Debian, Ubuntu); `/etc/bashrc` versus
  `/etc/bash.bashrc`; `/etc/apt/` versus `/etc/dnf/` and `/etc/yum.repos.d/`;
  `/boot/grub2/` versus `/boot/grub/`; BLS entries in `/boot/loader/entries/`
  on Rocky and Fedora only. A missing path is harmless for a watchlist, so
  one list with every variant serves all families.
- Indirections matter: on Fedora `/etc/nsswitch.conf` and several
  `/etc/pam.d/*` files are symlinks into `/etc/authselect/`; on five of six
  images `/etc/resolv.conf` is a symlink to
  `/run/systemd/resolve/stub-resolv.conf` (Rocky: regular file written by
  NetworkManager); on Rocky `/etc/rc.local` links to `rc.d/rc.local`.
- Expected writers can only be executables: DHCP clients change
  `/etc/resolv.conf` through shell hook scripts, and Ubuntu's
  `/usr/sbin/ldconfig` is a shell script that execs `ldconfig.real`.
- Families added beyond DETECTION.md, each read by documented software as
  code or security configuration: `/etc/ssh/ssh_config(.d)`, `~/.ssh/rc`,
  `~/.ssh/environment`, `/etc/sudo.conf`, `/etc/security/`,
  `/etc/authselect/`, vendor PAM directories, NSS modules, `environment.d`,
  `/etc/ld.so.cache`, `~/bin/`, systemd manager configuration and the
  `/run`, `/usr/local/lib` and `/usr/lib` generator and drop-in directories,
  user units in `~/.local/share/systemd/user/`, zsh startup files,
  `/run` and `/usr/local/lib` variants of modprobe, modules-load, sysctl and
  udev directories, `/etc/grub.d/`, `/etc/kernel/`, initramfs builders'
  configuration, dpkg configuration, `/usr/share/keyrings/`, rpm GPG keys,
  pacman and zypper configuration.

## Findings

Legend for the image columns: R Rocky 9, U22 Ubuntu 22.04, U24 Ubuntu 24.04,
D12 Debian 12, D13 Debian 13, F Fedora 45. `y` exists, `-` missing,
`l` symlink. "all" means present on all six.

### SSH

- sshd reads `~/.ssh/authorized_keys` (format in sshd(8));
  `AuthorizedKeysFile` defaults to `.ssh/authorized_keys
  .ssh/authorized_keys2` and may be changed to other paths
  (https://man.openbsd.org/sshd_config.5). Effective values from `sshd -T`:
  both files on U22, U24, D12, D13; only `.ssh/authorized_keys` on R and F.
  The glob `~/.ssh/authorized_keys*` covers both defaults; a site that
  moves the file elsewhere needs a local entry.
- At login sshd reads `~/.ssh/environment` if `PermitUserEnvironment` is
  set, then runs `~/.ssh/rc` if `PermitUserRC` is set, else
  `/etc/ssh/sshrc` (https://man.openbsd.org/sshd.8). `sshd -T`:
  `permituserrc yes` and `permituserenvironment no` on all six.
  `/etc/ssh/sshrc` is missing on all six (watched for creation).
- The client reads `~/.ssh/config` then `/etc/ssh/ssh_config`, with
  `Include` (https://man.openbsd.org/ssh_config.5); options such as
  `ProxyCommand` run commands. All six `sshd_config` files have
  `Include /etc/ssh/sshd_config.d/*.conf`; `sshd_config.d` and
  `ssh_config.d` exist on all six.

### Accounts and privileges

- `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`: all six.
  NSS reads them for the `files` source
  (https://man7.org/linux/man-pages/man5/nsswitch.conf.5.html).
- sudoers: `@includedir /etc/sudoers.d` (or the older `#includedir`) reads
  every file in the directory except names ending in `~` or containing a
  `.` (https://www.sudo.ws/docs/man/sudoers.man/). `/etc/sudoers` uses
  `#includedir` on R and F, `@includedir` on U22, U24, D12, D13.
- `/etc/sudo.conf` loads policy, audit and I/O plugins as shared objects
  (https://www.sudo.ws/docs/man/sudo.conf.man/). Present on all six.
- polkit reads `.rules` (JavaScript) from `/etc/polkit-1/rules.d` and
  `/usr/share/polkit-1/rules.d`; actions with their default authorizations
  are XML in `/usr/share/polkit-1/actions`
  (https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html).
  `/etc/polkit-1/rules.d`: R, U24, D12, D13. U22 has no `rules.d` but
  `/etc/polkit-1/localauthority` and `/var/lib/polkit-1/localauthority`;
  F has no `/etc/polkit-1` at all in the cloud image. The `localauthority`
  directories hold the older `.pkla` format (pklocalauthority(8) at
  https://manpages.ubuntu.com/manpages/jammy/man8/pklocalauthority.8.html,
  not fetched: page budget; existence observed on R, U22, U24).

### Authentication stack

- PAM reads `/etc/pam.d/`, falls back to vendor files in `/usr/lib/pam.d/`
  and `/usr/share/pam/pam.d/`, and uses `/etc/pam.conf` only without
  `/etc/pam.d` (https://man7.org/linux/man-pages/man8/pam.8.html).
  `/usr/lib/pam.d`: all six; `/usr/share/pam`: U22, U24, D12, D13;
  `/etc/pam.conf`: U22, U24, D12, D13.
- `pam_env` reads `/etc/security/pam_env.conf` and `/etc/environment`,
  with fallbacks in `/usr/share/pam/`; the per-user `~/.pam_environment` is
  off by default and deprecated since Linux-PAM 1.5.0
  (https://man7.org/linux/man-pages/man8/pam_env.8.html). `/etc/security/`
  holds the configuration of several modules; present on all six.
- PAM module directory, found by locating `pam_unix.so`:
  `/usr/lib64/security` on R and F, `/usr/lib/x86_64-linux-gnu/security` on
  U22, U24, D12, D13 (aarch64 hosts use `aarch64-linux-gnu`). Arch uses
  `/usr/lib/security` (not checked: no image).
- authselect: on F, `/etc/pam.d/{fingerprint,password,smartcard,switchable}-auth`,
  `postlogin` and `/etc/nsswitch.conf` are symlinks into `/etc/authselect/`;
  `/etc/authselect/` exists on R and F (observed; authselect(8) not fetched).
  A watch on the link alone misses edits of the target, so `/etc/authselect/`
  is listed.

### Name service switch and resolver

- NSS services are shared objects `libnss_SERVICE.so.X` (the man page says
  `/lib`; https://man7.org/linux/man-pages/man5/nsswitch.conf.5.html).
  Observed: `/usr/lib64/libnss_files.so.2` on R and F,
  `/usr/lib/x86_64-linux-gnu/libnss_files.so.2` on the Debian family.
- `/etc/resolv.conf`: regular file on R; symlink to
  `../run/systemd/resolve/stub-resolv.conf` on U22, U24, D13, F and to
  `/run/systemd/resolve/stub-resolv.conf` on D12. systemd-resolved maintains
  `stub-resolv.conf` and `resolv.conf` in `/run/systemd/resolve/` and
  provides the static `/usr/lib/systemd/resolv.conf`
  (https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html).
  NetworkManager writes `/etc/resolv.conf` and `/run/NetworkManager/resolv.conf`
  depending on `rc-manager`
  (https://networkmanager.dev/docs/api/latest/NetworkManager.conf.html).
- Writer executables, canonical paths observed with `readlink -f`:
  NetworkManager `/usr/sbin/NetworkManager` (R), `/usr/bin/NetworkManager`
  (F); systemd-resolved `/usr/lib/systemd/systemd-resolved` (U22, U24, D12,
  D13, F; not installed on R). DHCP clients: `dhclient` (R) changes
  `resolv.conf` through `/usr/sbin/dhclient-script`, a shell script, and
  `dhcpcd` (U24, D13, F) through its hook scripts (observed:
  `dhclient-script` present on R; hook mechanism not re-checked in the
  dhcpcd manual today). They cannot be identified by executable path.

### Environment and dynamic loader

- `ld.so` reads `/etc/ld.so.preload` (system-wide preload) and
  `/etc/ld.so.cache` (compiled search list built by ldconfig)
  (https://man7.org/linux/man-pages/man8/ld.so.8.html).
  `/etc/ld.so.preload`: missing on all six (its creation is the signal);
  `/etc/ld.so.conf`, `/etc/ld.so.conf.d`, `/etc/ld.so.cache`: all six. No
  package owns `/etc/ld.so.preload` (`dpkg -S` and `rpm -qf` found none).
- `/usr/sbin/ldconfig`: ELF on R, D12, D13, F (canonical `/usr/bin/ldconfig`
  on F); a shell script with `exec /sbin/ldconfig.real` on U22 and U24, so
  the writing process there is `/usr/sbin/ldconfig.real`.
- Default library directories in `ld.so.conf.d` on the Debian family
  include `/usr/local/lib` (observed); the RHEL family adds none.
- `/etc/environment`: all six; owned by package `setup` on R and F,
  by no package on the Debian family (observed with `rpm -qf`, `dpkg -S`).
  systemd's user manager reads `environment.d` from `~/.config/environment.d/`,
  `/etc/environment.d/`, `/run/environment.d/`, `/usr/local/lib/environment.d/`
  and `/usr/lib/environment.d/`, and `/etc/environment` through a
  compatibility symlink
  (https://www.freedesktop.org/software/systemd/man/latest/environment.d.html).
  `/etc/environment.d`: missing on all six.
- The system manager's `DefaultEnvironment=` and `ManagerEnvironment=` are
  set in `system.conf`, `user.conf` and their `.conf.d` drop-ins under
  `/etc/systemd/`, `/run/systemd/`, `/usr/local/lib/systemd/` and
  `/usr/lib/systemd/`, and `~/.config/systemd/user.conf`
  (https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html).

### PATH and user binaries

- The skeleton files put `~/.local/bin` and `~/bin` in `PATH`:
  `/etc/skel/.profile` on the Debian family, `/etc/skel/.bashrc` or
  `.bash_profile` on R and F (observed with grep over the three files). `/usr/local/bin`: all six; `/usr/local/sbin`: a
  directory on five, a symlink to `bin` on F.

### Scheduled jobs and maintenance

- Debian cron reads `/etc/crontab`, `/etc/cron.d/`, the run-parts
  directories `/etc/cron.{hourly,daily,weekly,monthly}` and user crontabs
  in `/var/spool/cron/crontabs`
  (https://manpages.debian.org/bookworm/cron/cron.8.en.html). cronie (RHEL,
  Fedora) reads `/etc/crontab`, `/etc/cron.d/`, `/etc/anacrontab` and user
  crontabs in `/var/spool/cron`
  (https://man7.org/linux/man-pages/man8/cron.8.html); anacron's jobs are
  in `/etc/anacrontab`
  (https://man7.org/linux/man-pages/man5/anacrontab.5.html).
  Observed: cron is installed on R, U22, U24 (`/etc/crontab` present),
  absent on D12, D13 and F (only `/etc/cron.d` and some run-parts
  directories exist there).
- at: Debian's spool is `/var/spool/cron/atjobs` and
  `/var/spool/cron/atspool`, access control in `/etc/at.allow` and
  `/etc/at.deny` (https://manpages.debian.org/bookworm/at/at.1.en.html).
  RHEL and Fedora use `/var/spool/at` (unverified: no page fetched, at not
  installed in the images).
- logrotate reads `/etc/logrotate.conf` (https://man7.org/linux/man-pages/man8/logrotate.8.html);
  the distributions' default file includes `/etc/logrotate.d` (present on
  all six; `/etc/logrotate.conf` missing on D12 and D13 cloud images).
  Postrotate scripts run as root.

### Services and login

- systemd system unit search path: `/etc/systemd/system.control`,
  `/run/systemd/system.control`, `/run/systemd/transient`,
  `/run/systemd/generator.early`, `/etc/systemd/system`,
  `/run/systemd/system`, `/run/systemd/generator`,
  `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`,
  `/run/systemd/generator.late`. User units: `~/.config/systemd/user`,
  `/etc/xdg/systemd/user`, `/etc/systemd/user`, `/run/systemd/user`,
  `~/.local/share/systemd/user`, `/usr/local/lib/systemd/user`,
  `/usr/lib/systemd/user` and runtime directories
  (https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html).
  The `/run` directories are runtime state rebuilt at boot and by
  generators; they are not listed (noise, no persistence across reboot).
- Generators run at boot and at every reload, from
  `/run/systemd/system-generators/`, `/etc/systemd/system-generators/`,
  `/usr/local/lib/systemd/system-generators/`,
  `/usr/lib/systemd/system-generators/` and the `user-generators`
  equivalents
  (https://www.freedesktop.org/software/systemd/man/latest/systemd.generator.html);
  environment generators from `system-environment-generators/` and
  `user-environment-generators/` directories, for example
  `/usr/lib/systemd/system-environment-generators/`
  (https://www.freedesktop.org/software/systemd/man/latest/systemd.environment-generator.html).
  Observed: `/usr/lib/systemd/system-generators` and `user-generators` on
  all six; `/etc/systemd/system-generators` only on U24.
- SysV compatibility: `systemd-sysv-generator` wraps scripts in
  `/etc/init.d/` (https://man7.org/linux/man-pages/man8/systemd-sysv-generator.8.html).
  `systemd-rc-local-generator` (present on R, U24, D13 among the generators
  listed) runs `/etc/rc.local`; its manual returned 404 on freedesktop.org
  and timed out on man7.org today (unverified detail).
  Observed: `/etc/init.d` and `/etc/rc?.d` on the Debian family;
  `/etc/rc.d/` with `rc.local` and `init.d` on R, where `/etc/rc.local` is
  a symlink to `rc.d/rc.local`.
- motd: on Ubuntu, executable scripts in `/etc/update-motd.d/` are run by
  `pam_motd` as root at each login
  (https://manpages.ubuntu.com/manpages/noble/man5/update-motd.5.html);
  the directory exists on U22, U24, D12, D13. `pam_motd` itself only
  displays text from `/etc/motd`, `/run/motd`, `/usr/lib/motd` and the
  `motd.d` directories (https://man7.org/linux/man-pages/man8/pam_motd.8.html);
  RHEL and Fedora use static `/etc/motd` and `/etc/motd.d/` (observed), which
  run nothing and are not listed.

### Shell startup

- bash: login shells read `/etc/profile`, then the first of
  `~/.bash_profile`, `~/.bash_login`, `~/.profile`; interactive shells read
  `~/.bashrc`; `~/.bash_logout` at logout
  (https://man7.org/linux/man-pages/man1/bash.1.html). Debian's build also
  reads `/etc/bash.bashrc`
  (https://manpages.debian.org/bookworm/bash/bash.1.en.html). Observed:
  `/etc/bash.bashrc` on the Debian family, `/etc/bashrc` (sourced from the
  skeleton `.bashrc`) on R and F. `/etc/profile.d/` on all six.
- dash and `sh`: `/etc/profile` and `~/.profile` for login shells, then
  `$ENV` (https://manpages.debian.org/bookworm/dash/dash.1.en.html).
- zsh: Debian builds read `/etc/zsh/zshenv`, `zprofile`, `zshrc`, `zlogin`,
  `zlogout` and `$ZDOTDIR/.zshenv` and friends (`ZDOTDIR` defaults to the
  home directory); the manual notes the `/etc` location is
  installation-specific (https://manpages.debian.org/bookworm/zsh-common/zsh.1.en.html).
  The upstream default `/etc/zshenv` and friends, used by Fedora and RHEL,
  is unverified today (zsh.sourceforge.io refused the fetch); zsh is not
  installed in any image.

### Desktop autostart

- `/etc/xdg/autostart` exists on R, U22, U24, F (observed). The XDG
  Autostart specification defines `$XDG_CONFIG_DIRS/autostart` and
  `$XDG_CONFIG_HOME/autostart` (`~/.config/autostart`); the specification
  page refused the fetch today (redirect), so this is from DETECTION.md and
  unverified here.

### Kernel, boot and devices

- modprobe configuration: `/etc/modprobe.d`, `/run/modprobe.d`,
  `/usr/local/lib/modprobe.d`, `/lib/modprobe.d`
  (https://man7.org/linux/man-pages/man5/modprobe.d.5.html).
  modules-load.d and sysctl.d: `/etc/`, `/run/`, `/usr/local/lib/`,
  `/usr/lib/` (https://www.freedesktop.org/software/systemd/man/latest/modules-load.d.html,
  https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html).
  `/etc/modules` (Debian's module list): U22, U24, D12, D13.
  `/etc/sysctl.conf`: missing on D13 only.
- udev rules: `/usr/lib/udev/rules.d`, `/usr/local/lib/udev/rules.d`,
  `/run/udev/rules.d`, `/etc/udev/rules.d`; rules can run programs
  (https://www.freedesktop.org/software/systemd/man/latest/udev.html).
- GRUB: `grub-mkconfig` sources `/etc/default/grub` and runs the scripts in
  `/etc/grub.d/`
  (https://www.gnu.org/software/grub/manual/grub/html_node/Simple-configuration.html).
  Both exist on all six. Generated `grub.cfg`: `/boot/grub/` on the Debian
  family, `/boot/grub2/` on R and F, plus stubs under
  `/boot/efi/EFI/<vendor>/` on all six. `/boot/efi` is a separate `vfat`
  mount on all six.
- kernel-install runs plugins from `/usr/lib/kernel/install.d/` and
  `/etc/kernel/install.d/` and installs to `$BOOT`, usually `/boot/`,
  `/efi/` or `/boot/efi/`
  (https://www.freedesktop.org/software/systemd/man/latest/kernel-install.html).
  `/etc/kernel/cmdline` exists on F only. Debian kernel packages run hook
  scripts in `/etc/kernel/postinst.d/` and the other `/etc/kernel/*.d`
  directories (https://kernel-team.pages.debian.net/kernel-handbook/ch-update-hooks.html);
  present on the Debian family. `/efi` exists on R.
- BLS Type #1 entries live in `/loader/entries/` on `$BOOT`
  (https://uapi-group.org/specifications/specs/boot_loader_specification/);
  `/boot/loader/entries` exists on R and F.
- initramfs builders: initramfs-tools runs hook scripts from
  `/etc/initramfs-tools/hooks` (and `/usr/share/initramfs-tools/hooks`)
  while building the image
  (https://manpages.debian.org/bookworm/initramfs-tools-core/initramfs-tools.7.en.html);
  present on the Debian family. dracut's `/etc/dracut.conf` and
  `/etc/dracut.conf.d` exist on R and F (dracut.conf(5) not fetched: page
  budget).

### Package sources and hooks

- APT reads `/etc/apt/apt.conf` and the parts in `/etc/apt/apt.conf.d/`;
  `DPkg::Pre-Invoke`, `Post-Invoke` and `Pre-Install-Pkgs` run shell
  commands (https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html).
  Sources are `/etc/apt/sources.list` and `.list` or deb822 `.sources` files
  in `/etc/apt/sources.list.d/`; keyrings belong in `/usr/share/keyrings`
  (packages) and `/etc/apt/keyrings` (operator)
  (https://manpages.debian.org/bookworm/apt/sources.list.5.en.html). All on
  the Debian family.
- dpkg reads options, including `--pre-invoke` and `--post-invoke` hook
  commands, from `/etc/dpkg/dpkg.cfg` and `/etc/dpkg/dpkg.cfg.d/`
  (https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html).
- DNF reads `/etc/dnf/dnf.conf` and `*.repo` files in `/etc/yum.repos.d`
  (https://dnf.readthedocs.io/en/latest/conf_ref.html). The DNF 4
  post-transaction-actions plugin runs commands from
  `/etc/dnf/plugins/post-transaction-actions.d/`
  (https://dnf-plugins-core.readthedocs.io/en/latest/post-transaction-actions.html);
  the DNF 5 actions plugin reads `.actions` files from its plugin
  configuration directory's `actions.d/`
  (https://dnf5.readthedocs.io/en/latest/libdnf5_plugins/actions.8.html).
  Observed on R and F: `/etc/dnf/`, `/etc/dnf/plugins`, `/etc/yum.repos.d`,
  `/etc/pki/rpm-gpg`; on R also `/etc/yum/` and `/etc/yum.conf` (a symlink
  to `dnf/dnf.conf`).
- pacman hooks: `/usr/share/libalpm/hooks` and the `HookDir` of
  `pacman.conf`, default `/etc/pacman.d/hooks`
  (https://man.archlinux.org/man/alpm-hooks.5).
- zypper keeps repositories under `/etc/zypp/` (unverified today: no page
  fetched).

### Merged /usr and system trees

- All six images: `/bin -> usr/bin`, `/sbin -> usr/sbin`, `/lib -> usr/lib`,
  `/lib64 -> usr/lib64` (observed). F: `/usr/sbin -> bin`. Kernel modules
  are in `/usr/lib/modules` (reached as `/lib/modules` through the link).
- `/usr/libexec` and `/usr/lib64` exist on all six; `/usr/lib32` only on U22.

### Homes

- `/etc/passwd` homes in the images include `/`, `/bin`, `/sbin`,
  `/usr/sbin`, `/dev`, `/run/...`, `/nonexistent` and `/var/...` service
  directories besides `/root` and `/home/*` (observed). With the `~`
  expansion of RULES.md 5.6, home patterns land in system trees, on
  excluded filesystems (`/dev`, `/proc` on some hosts) or behind symlinks
  (`/bin`, `/sbin` on merged-`/usr`), where they never match.

## Implications

- The format has no distribution condition (FIM-WATCHLISTS.md, section 7).
- Lists name canonical `/usr` paths, list the `bin` form of `sbin`
  executables for Fedora, and name the targets of known symlinks
  (`/etc/authselect/`, `/run/systemd/resolve/*.conf`, `/etc/rc.d/`).
- Expected writers for `/etc/resolv.conf`: NetworkManager and
  systemd-resolved only; for `/etc/ld.so.cache`: ldconfig.

## Follow-up

Sources that failed today and should be re-checked: XDG Autostart
specification, upstream zsh startup files, `systemd-rc-local-generator(8)`,
`pklocalauthority(8)`, `authselect(8)`, `dracut.conf(5)`, the RHEL `at`
spool, zypper's configuration directory, the FHS 3.0 (bot wall), and
`fanotify_mark(2)` and `fanotify_init(2)` for the mark facts in
FIM-WATCHLISTS.md 8.3. ATT&CK technique ids were not fetched; the lists
use only ids DETECTION.md already cites.

## Update 2026-12-12: listed paths in the matrix images

After the lists were written, every non-glob, non-home path of
`rules/fim/sensitive.yaml` and `system.yaml` (trailing `/` removed) was
tested in the same six images (same image checksums as above). `y` exists
(file or directory), `l` symlink, `-` missing. Columns: R, U22, U24, D12,
D13, F.

| Path | R | U22 | U24 | D12 | D13 | F |
|---|---|---|---|---|---|---|
| `/etc/ssh` | y | y | y | y | y | y |
| `/etc/passwd` | y | y | y | y | y | y |
| `/etc/shadow` | y | y | y | y | y | y |
| `/etc/group` | y | y | y | y | y | y |
| `/etc/gshadow` | y | y | y | y | y | y |
| `/etc/sudoers` | y | y | y | y | y | y |
| `/etc/sudoers.d` | y | y | y | y | y | y |
| `/etc/sudo.conf` | y | y | y | y | y | y |
| `/etc/polkit-1` | y | y | y | y | y | - |
| `/usr/share/polkit-1` | y | y | y | y | y | y |
| `/var/lib/polkit-1` | y | y | y | y | - | - |
| `/etc/pam.d` | y | y | y | y | y | y |
| `/etc/pam.conf` | - | y | y | y | y | - |
| `/etc/security` | y | y | y | y | y | y |
| `/etc/authselect` | y | - | - | - | - | y |
| `/usr/lib/pam.d` | y | y | y | y | y | y |
| `/usr/share/pam` | - | y | y | y | y | - |
| `/usr/lib64/security` | y | - | - | - | - | y |
| `/usr/lib/security` | - | - | - | - | - | - |
| `/etc/nsswitch.conf` | y | y | y | y | y | l |
| `/etc/hosts` | y | y | y | y | y | y |
| `/etc/resolv.conf` | y | l | l | l | l | l |
| `/run/systemd/resolve/stub-resolv.conf` | - | y | y | y | y | y |
| `/run/systemd/resolve/resolv.conf` | - | y | y | y | y | y |
| `/etc/environment` | y | y | y | y | y | y |
| `/etc/environment.d` | - | - | - | - | - | - |
| `/etc/ld.so.preload` | - | - | - | - | - | - |
| `/etc/ld.so.conf` | y | y | y | y | y | y |
| `/etc/ld.so.conf.d` | y | y | y | y | y | y |
| `/etc/ld.so.cache` | y | y | y | y | y | y |
| `/usr/local/bin` | y | y | y | y | y | y |
| `/usr/local/sbin` | y | y | y | y | y | l |
| `/etc/crontab` | y | y | y | - | - | - |
| `/etc/anacrontab` | y | - | - | - | - | - |
| `/var/spool/cron` | y | y | y | - | - | - |
| `/var/spool/at` | - | - | - | - | - | - |
| `/etc/at.allow` | - | - | - | - | - | - |
| `/etc/at.deny` | - | - | - | - | - | - |
| `/etc/logrotate.conf` | y | y | y | - | - | y |
| `/etc/logrotate.d` | y | y | y | y | y | y |
| `/etc/systemd` | y | y | y | y | y | y |
| `/etc/xdg/systemd` | y | y | y | y | y | y |
| `/usr/local/lib/systemd` | - | - | - | - | - | - |
| `/run/systemd/system-generators` | - | - | - | - | - | - |
| `/run/systemd/user-generators` | - | - | - | - | - | - |
| `/usr/lib/systemd/system-generators` | y | y | y | y | y | y |
| `/usr/lib/systemd/user-generators` | y | y | y | y | y | y |
| `/usr/lib/systemd/system-environment-generators` | - | y | y | y | - | y |
| `/usr/lib/systemd/user-environment-generators` | y | y | y | y | y | y |
| `/etc/init.d` | - | y | y | y | y | - |
| `/etc/rc.local` | l | - | - | - | - | - |
| `/etc/rc.d` | y | - | - | - | - | - |
| `/etc/update-motd.d` | - | y | y | y | y | - |
| `/etc/profile` | y | y | y | y | y | y |
| `/etc/profile.d` | y | y | y | y | y | y |
| `/etc/bash.bashrc` | - | y | y | y | y | - |
| `/etc/bashrc` | y | - | - | - | - | y |
| `/etc/bash.bash_logout` | - | - | - | - | - | - |
| `/etc/zsh` | - | - | - | - | - | - |
| `/etc/zshenv` | - | - | - | - | - | - |
| `/etc/zprofile` | - | - | - | - | - | - |
| `/etc/zshrc` | - | - | - | - | - | - |
| `/etc/zlogin` | - | - | - | - | - | - |
| `/etc/zlogout` | - | - | - | - | - | - |
| `/etc/xdg/autostart` | y | y | y | - | - | y |
| `/etc/modules` | - | y | y | y | y | - |
| `/etc/modules-load.d` | y | y | y | y | y | y |
| `/etc/modprobe.d` | y | y | y | y | y | y |
| `/run/modules-load.d` | - | - | - | - | - | - |
| `/run/modprobe.d` | - | - | - | - | - | y |
| `/usr/local/lib/modules-load.d` | - | - | - | - | - | - |
| `/usr/local/lib/modprobe.d` | - | - | - | - | - | - |
| `/etc/sysctl.conf` | y | y | y | y | - | y |
| `/etc/sysctl.d` | y | y | y | y | y | y |
| `/run/sysctl.d` | - | - | - | - | - | - |
| `/usr/local/lib/sysctl.d` | - | - | - | - | - | - |
| `/etc/default/grub` | y | y | y | y | y | y |
| `/etc/grub.d` | y | y | y | y | y | y |
| `/etc/kernel` | y | y | y | y | y | y |
| `/etc/initramfs-tools` | - | y | y | y | y | - |
| `/etc/dracut.conf` | y | - | - | - | - | y |
| `/etc/dracut.conf.d` | y | - | - | - | - | y |
| `/etc/udev/rules.d` | y | y | y | y | y | y |
| `/run/udev/rules.d` | - | y | y | y | y | - |
| `/usr/local/lib/udev/rules.d` | - | - | - | - | - | - |
| `/etc/apt` | - | y | y | y | y | - |
| `/usr/share/keyrings` | - | y | y | y | y | - |
| `/etc/dpkg` | - | y | y | y | y | - |
| `/etc/dnf` | y | - | - | - | - | y |
| `/etc/yum.repos.d` | y | - | - | - | - | y |
| `/etc/yum.conf` | l | - | - | - | - | - |
| `/etc/yum` | y | - | - | - | - | - |
| `/etc/pki/rpm-gpg` | y | - | - | - | - | y |
| `/etc/pacman.conf` | - | - | - | - | - | - |
| `/etc/pacman.d` | - | - | - | - | - | - |
| `/etc/zypp` | - | - | - | - | - | - |
| `/usr/bin` | y | y | y | y | y | y |
| `/usr/sbin` | y | y | y | y | y | l |
| `/usr/lib` | y | y | y | y | y | y |
| `/usr/lib64` | y | y | y | y | y | y |
| `/usr/libexec` | y | y | y | y | y | y |
| `/boot` | y | y | y | y | y | y |
| `/efi` | y | - | - | - | - | - |
| `/bin` | l | l | l | l | l | l |
| `/sbin` | l | l | l | l | l | l |
| `/lib` | l | l | l | l | l | l |
| `/lib64` | l | l | l | l | l | l |

Directories below the `tree` roots, counted with `find -type d`, are
small except `/usr/lib` (R 1614, U22 1609, U24 2530, D12 833, D13 817,
F 2028), `/usr/lib64` (R 207, F 223) and `/etc/systemd` (12 to 30).
