# packaging

Systemd units, portable release bundles, installer, updater and default `agent.toml`.

What exists:

- `agent.toml`: the default configuration the packages install as
  `/etc/syte/agent.toml` (root-owned, mode `0600`). Unless you opt into the
  [recommended network profile](#recommended-network-profile), every key is
  commented out and shows its default. A test in `crates/common`
  (`config.rs`) checks that the file, and the file with every key
  uncommented, parse to the defaults, and that it lists exactly the keys
  of the configuration type, in order. A task that adds a key adds it
  here. The paths derive from the product name `syte` in
  `crates/common` (ADR-0023).
- `syte-agent.service`: the systemd unit of the agent (P5.3.1),
  named after the binary. Every directive has its reason in a comment
  above it; the sections below summarise them.
- `bundle.sh`: builds the guarded agent and matching CLI and assembles a
  portable tarball for offline testing. `install.sh` installs, updates and
  removes it. `desktop-access.conf` and `desktop-access.sh` provide a
  desktop-only socket ACL after startup. `install-test.sh` exercises staging
  with non-running fixtures.
- `alert-ack/`: proposed desktop acknowledgement helper unit, bus policy
  and polkit action (ADR-0022). Not bundled, installed or enabled.
- `get-syte.sh` and `sign-release.sh`: the end-user installer of a signed
  GitHub release and the maintainer's offline signing step (below, "GitHub
  Releases and offline signing").
- `syte-update.service` and `syte-update.timer`: the daily
  `syte-ctl update apply --auto` of an installed portable bundle
  (below, "Release updates"; docs/architecture/UPDATES.md).

The portable bundle supports CLI and desktop installs. Native deb and rpm
packages are [planned](../docs/status/REMAINING.md) (P5.3.2).
Design: docs/architecture/OVERVIEW.md, ADR-0011, ADR-0016, ADR-0017.

## The unit

Every directive exists in systemd 249 (Ubuntu 22.04, the oldest systemd
in the test matrix) and 252 (Rocky 9, ADR-0011) with the meaning it has in
current systemd; `systemd-analyze verify` accepts the unit on all six
matrix entries (systemd 249 to 262, `tests/integration/systemd-unit.sh`).

- Start: `Type=notify`. The agent sends `READY=1` after starting its
  pipeline and attempting to start the control service. It can run
  without the socket or alert store. Readiness does not wait for all
  hooks to attach or for the startup process walk to finish.
  `NotifyAccess=main`: child processes that inherit `NOTIFY_SOCKET`
  cannot report readiness or feed the watchdog. Default dependencies
  (after `basic.target`: local file systems, `/run`, `/var`, journald),
  no network dependency, and `Before=systemd-user-sessions.service`:
  logins are allowed only after the agent is ready (ADR-0016). That is
  ordering only; a failed agent does not block logins, a hung start
  delays them by at most `TimeoutStartSec=30s`.
- eBPF programs: built into the agent binary at build time (the exec
  sensor's object, checked against its recorded SHA-256 by
  `crates/agent/build.rs`); the packages install no separate object and
  the agent reads none from disk. Package builds enable the agent's
  `require-exec-sensor` feature, which fails the build without the
  verified object or with `test-hooks` (`crates/agent` README, "Process
  sensor").
- Binary: `/usr/bin/syte-agent`, no arguments, so it reads
  `/etc/syte/agent.toml` or runs on the defaults when the file is
  missing. `/usr/bin` rather than `/usr/sbin` or `/usr/libexec`: one path
  on every supported distribution (Fedora merged sbin into bin), and
  admins run `--check-config` and `--version` by hand. `ctl` goes to
  `/usr/bin` as well.
- Reload: `ExecReload=/bin/kill -HUP $MAINPID`; the agent re-reads
  `agent.toml` and sends `RELOADING=1` and `READY=1` around it
  (below, "Changing the configuration"). `Type=notify-reload`, which
  sends the signal itself and waits for `READY=1`, needs systemd 253;
  the matrix starts at 249. `/bin/kill` exists on every matrix system
  (a link into `/usr/bin` on merged `/usr`; Debian's procps installs it
  in `/bin`).
- Restarts: `Restart=always` (ADR-0016), also after exit 0, with
  `RestartSec=2s`. Exit codes 2 (usage) and 3 (configuration refused) are
  excluded (`RestartPreventExitStatus=2 3`): the unit shows
  `failed (Result: exit-code)` with status 3, and the journal line names
  the file, line and key. A start limit of 10 starts in 300 s
  (`StartLimitIntervalSec`, `StartLimitBurst` in `[Unit]`) stops only a
  tight crash loop, which protects nothing anyway; a single crash comes
  back in about 2 s. When the limit is hit the unit is failed ("start
  request repeated too quickly") until an admin runs
  `systemctl reset-failed syte-agent` and starts it. systemd 252
  has no restart backoff (`RestartSteps=` arrived in 254).
- Watchdog: `WatchdogSec=10s`, `WatchdogSignal=SIGKILL`. Every 2.5 s
  the agent checks progress of monitored consumer, control and sensor
  threads (`crates/agent`, `service::watchdog`). Ended threads do not
  block keep-alives. This is not a check of coverage or alert writes. Stock
  bundles install no fanotify permission marks. In a lab build, closing
  the permission group releases outstanding execs but cannot reverse a
  [kernel denial during delivery](../docs/architecture/LINUX-SENSORS.md#file-sensor).
  The watchdog is not a per-event timeout or proof of responder progress.
  SIGKILL instead of the default SIGABRT: no core dump holding the events
  for longer or holding scanned data on disk.
- Timeouts: `TimeoutStartSec=30s`; `TimeoutStopSec=15s`, above the
  agent's 5 s shutdown deadline. `KillMode` stays `control-group`, so stop
  and kill reach helper processes too.
- Resources: `MemoryHigh=320M` throttles and reclaims, `MemoryMax=512M`
  is the hard cap (an OOM kill inside the unit, then a restart). The
  budget is 150 MB RSS typical including the scanner child and YARA-X
  rules (PLAN.md section 8); the cgroup is also charged for page cache
  of files the agent reads. `TasksMax=512`, `LimitNOFILE=65536`
  (fanotify event descriptors, eBPF objects, client sockets),
  `OOMScoreAdjust=-900` (a memory-exhaustion attack should not take
  protection down first; not -1000, so `MemoryMax` can still kill it).
  No CPU or IO weights: background scans lower their own priority.
- Directories: `StateDirectory=syte` (`/var/lib/syte`,
  `0700`) and `RuntimeDirectory=syte` (`/run/syte`,
  `0711`), owned by root: the modes the agent itself creates and accepts
  (it refuses a group- or world-writable directory). The runtime
  directory is removed on every stop and restart
  (`RuntimeDirectoryPreserve=no`), so no stale socket survives. No
  `ConfigurationDirectory=` (the packages own `/etc/syte`) and no
  `LogsDirectory=` yet (the alert file, P5.2.1, decides its mode).
- Sandboxing: only what holds for the whole planned feature set:
  `NoNewPrivileges=yes`, `LockPersonality=yes`,
  `SystemCallArchitectures=native`. Note for P6.1.1 and P6.3.2:
  `NoNewPrivileges` also stops SELinux domain transitions on exec unless
  the target domain is bounded, and AppArmor profile transitions; a MAC
  policy with a separate scanner domain must account for it.

Deliberately not set, each with the reason in the unit:

- `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
  `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`,
  `ProtectControlGroups`, `ProtectProc`, `ReadWritePaths` and the like:
  each gives the agent its own mount namespace. fanotify mount marks
  would then watch the agent's copies of the mounts instead of the
  host's and event paths would be the agent's view. Manual quarantine
  and restore require the original host staging directory (`/tmp` or
  `/var/tmp`) and the private state directory on the same supported root
  mount. State-directory write access alone is insufficient.
- `PrivateNetwork`, `ProtectHostname`: nftables, netlink and the
  hostname must be the host's.
- `CapabilityBoundingSet`: needs the capability list of every planned
  sensor and action (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` for
  fanotify, `CAP_KILL`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`,
  `CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE` and more). The manual vault checks
  for `CAP_DAC_OVERRIDE` and `CAP_SYS_ADMIN`; it does not change ownership.
  A full capability review remains open.
- `SystemCallFilter`: left to the sandboxed scanner (P6.3.2).
- `RestrictAddressFamilies`: in addition to unix, netlink and inet, the
  optional UDP monitor uses a passive `AF_PACKET` socket. Restricting it
  can leave UDP and DNS observations unavailable.
- `RestrictNamespaces` (the scanner sandbox may unshare),
  `RestrictSUIDSGID` (the manual vault rejects setuid and setgid files),
  `RestrictRealtime` (the permission responder, P2.1.7, may need it),
  `MemoryDenyWriteExecute` (YARA-X runs a JIT), `ProtectClock` (implies
  a device policy), `UMask` (would silently narrow files a later task
  means to share).

`systemd-analyze security` rates the unit 9.0 ("UNSAFE"); for a root
security agent with this feature set that is expected, and the score is
information, not a target.

## Portable Linux test bundle

**Private testing only.** These artifacts are unsigned. A SHA-256 printed by
an untrusted source authenticates nothing. Use a trusted build and deliver
both digests independently of the archive over an authenticated channel.
Do not publish this output. Release signing covers the whole bundle,
including the packaged rules, not independent rule downloads. The
assembler handles no signing keys.

### Build offline

Start unprivileged at a clean, trusted checkout on native x86_64 or aarch64
Linux. Preinstall the pinned Rust toolchain and locked dependencies, GNU
coreutils, grep, findutils, tar, gzip, binutils, Git, awk, cmp and a C
compiler supporting `-ffile-prefix-map`. Use private build paths outside the
repository without spaces or `=`. Use a controlled toolchain and Cargo
configuration; Cargo offline mode is not a sandbox for build scripts.

First follow the [production object recipe](../crates/sensor-linux-ebpf/README.md#building-the-bpf-object)
for **this same commit** (`CARGO_NET_OFFLINE=true sh scripts/ebpf-build.sh exec-sensor`).
Keep its checked CO-RE listing, tool and BTF identities and recorded digest.
`OBJ` is the absolute path of `bpfel-unknown-none/release/exec-sensor`
under that target. `SHA` is its recorded lowercase SHA-256, not a digest
recomputed from the file at packaging time. A digest alone cannot establish
provenance or the record ABI.

```sh
set -eu
# BPF_TARGET is the absolute CARGO_TARGET_DIR of the successful sensor build.
OBJ=${BPF_TARGET:?verified production build}/bpfel-unknown-none/release/exec-sensor
read -r SHA sensor < "$BPF_TARGET/ebpf-shim/exec-sensor.sha256"
[ "$sensor" = exec-sensor ] || exit 1
export OBJ SHA
base="${XDG_CACHE_HOME:-$HOME/.cache}/syte/target/$(basename "$(pwd -P)")"
mkdir -p "$base"
CARGO_TARGET_DIR=$(mktemp -d "$base/portable.XXXXXXXX")
export CARGO_TARGET_DIR
sh packaging/bundle.sh --cli
```

Each run needs a fresh, empty host target (0700). The script uses the
[release guard](../crates/agent/README.md#process-sensor) with
`--locked --offline`, `require-exec-sensor` and no `test-hooks`; there is
no option to supply an ordinary agent. It checks the three lifecycle
program symbols, the digest string and the complete embedded ELF byte range.
It remaps build paths (including Cargo registry sources), scans the staged
files for local paths and test hooks and checks the pinned default
inventory, sizes and hashes. The inventory below is pack v12 in this
source tree, not pack v10 in the `v0.1.5` release. No loose BPF object
is installed.

The generic home-path check makes two exceptions: the literal `?*`, `.` and
`..` components in the pinned `LNX-PERSIST-0007` rule and the `c0 01` format
marker in the agent's `/home/{}/` template. Known build paths and test hooks
are checked against the original bytes of every file. Run
`sh scripts/tests/bundle-privacy-test.sh` to exercise the scan without a build.

Outputs under `CARGO_TARGET_DIR`: `syte-VERSION-linux-ARCH-MODE.tar.gz`,
the same-named directory without `.tar.gz` and inspection files outside it.
The script prints archive and manifest SHA-256 values. `release.manifest`
starts with `portable-v1 VERSION ARCH OFFSET SIZE SENSOR_SHA256` followed by
sorted `sha256sum` lines for `install.sh` and all installed inputs. The
archive uses sorted paths, fixed modes, numeric uid/gid 0, epoch timestamps
and `gzip -n`. To check reproducibility repeat in a second empty target with
the same sources, object, environment, tools and optional assets; compare
both hashes. No cross-toolchain reproducibility is assumed. Reuse the
recorded object: two `ebpf-build.sh exec-sensor` runs of one commit with the
same tools gave identical code and sections but different `.BTF` type order,
so different object digests.

### Compatibility and optional desktop

The GNU target prefers static Rust libraries, not a fully static libc. The
installer requires systemd, Linux 5.14+ with kernel BTF and glibc 2.34+
(ADR-0011). Build against the oldest glibc baseline. For each executable
`bundle.sh` prints direct shared libraries, the highest strong GLIBC symbol
version and weak references separately. It rejects any GLIBC reference above
2.34, strong or weak, dynamic Rust std and runtime search paths. A weak
reference matters too: glibc older than its version prints
``weak version `GLIBC_2.39' not found`` on every start of the binary and in
`ldd`, which `portable-cli.sh` treats as a failure. Rust std's
`Command::spawn` links two such references (`pidfd_spawnp`,
`pidfd_getpid`), so `syte-desktop` and `syte-session` start
their children with `posix_spawn` (glibc 2.15) instead
(`crates/ctl/src/bin/session/spawn.rs`, P5.3.8). Check startup and stderr on
the oldest guest before accepting a build; ELF inspection does not verify
transitive dependencies or guest support.

`--cli` builds only the agent and `syte-ctl`. It needs no GUI inputs.
For desktop, repeat the recipe with a fresh host target and replace the last
command with `sh packaging/bundle.sh --desktop`. The integrated checkout
must include `crates/desktop/ui/`, `packaging/desktop/` and `packaging/session/`.
The app embeds its UI and links the runtime SONAMEs of GTK 3, GLib, GObject,
GIO, WebKitGTK 4.1 (2.40+) and JavaScriptCoreGTK 4.1. The session helper is
an additional binary of `syte-ctl`, not a separate Cargo package.

The portable bundle uses the XDG login entry. The optional
`syte-session.service` is for native packages with graphical systemd
**user** sessions, not a system service or a portable payload file. The
following files are added only in desktop mode:

```text
usr/bin/syte-desktop
usr/bin/syte-session
usr/share/applications/syte.desktop
etc/xdg/autostart/syte-session.desktop
usr/share/icons/hicolor/scalable/apps/syte.svg
usr/lib/syte/desktop-access.sh
usr/lib/systemd/system/syte-agent.service.d/50-portable-desktop.conf
```

Embed local UI resources in the client. Additional loose files require a
coordinated change to the installer, receipt, removal and tests. The system
provides the runtime; verify graphical support separately on each target.
Both modes include `/usr/bin/syte-agent`,
`/usr/bin/syte-ctl`, `/usr/lib/systemd/system/syte-agent.service`,
`syte-update.service` and `syte-update.timer` next to it,
`/etc/syte/agent.toml` and `/usr/share/syte/rules/` (manifest,
`behavior/command-and-control/LNX-C2-0001.yaml`, `LNX-C2-0002.yaml` and
`LNX-C2-0003.yaml`,
`behavior/execution/LNX-EXEC-0001.yaml`, `LNX-EXEC-0004.yaml`,
`LNX-EXEC-0008.yaml` and `LNX-EXEC-0009.yaml` next to it,
`behavior/persistence/LNX-PERSIST-0001.yaml`, `LNX-PERSIST-0002.yaml`,
`LNX-PERSIST-0003.yaml`, `LNX-PERSIST-0005.yaml`, `LNX-PERSIST-0006.yaml`
and `LNX-PERSIST-0007.yaml`,
`fim/sensitive.yaml`, `fim/system.yaml`,
`ioc/eset-linux.ioc.txt`, `yara/eset-linux.yar`, `yara/reversinglabs-linux.yar`,
`yara/syte-test.yar`). A receipt from before the update units owns the
other files only, and one from 0.1.3 or earlier, before the starter scan content,
does not own the `ioc/` and `yara/` files. A receipt of pack v4 or older owns
no behavior rule but `LNX-EXEC-0004.yaml`. Receipts through pack v7 do not own
`LNX-PERSIST-0003.yaml`. Receipts through pack v8 do not own `LNX-C2-0002.yaml`
or `LNX-PERSIST-0005.yaml`. Receipts through pack v10 do not own
`LNX-C2-0003.yaml`, `LNX-PERSIST-0006.yaml` or `LNX-PERSIST-0007.yaml`.
The next update adds the missing files but refuses to replace foreign files.

### Verified support matrix

Evidence of 2026-12-17 for the x86_64 CLI bundle of commit 10c8230, built
twice from fresh targets with identical archive and manifest digests, and
`tests/integration/portable-cli.sh` in fresh KVM guests (details:
[tests/integration/README.md](../tests/integration/README.md#portable-clish)):

- Ubuntu 24.04.5 Server (kernel 6.8.0, systemd 255): all checks pass.
- Arch Linux cloud image 20261215 (kernel 7.3.8, systemd 262): all checks
  pass.
- CentOS Stream 9 GenericCloud 20261215.0 (kernel 5.14.0-775.el9, systemd 252,
  glibc 2.34), tested as an additional RHEL-family target: all checks pass.
- Ubuntu 22.04.5 Server, stock kernel 5.15.0-208 (systemd 249, glibc 2.35):
  all checks pass after P1.3.7 (object
  `fce3f6846a883694619b7c5d0350e234a61616bf58bb1ad8b88fab02e89c9fc1`; the
  earlier failure of the 10c8230 object is kept in
  [tests/integration/README.md](../tests/integration/README.md#portable-clish)).
  The HWE kernel was not tested.

Other evidence:

- The CLI binaries reference no symbol version above 2.34, strong or weak.
  On CentOS Stream 9 (glibc 2.34), `ldd` reported no missing version.
- Until P5.3.8, `syte-desktop` and `syte-session` carried
  weak `GLIBC_2.39` references (`pidfd_spawnp`, `pidfd_getpid`) from
  std's `Command::spawn`, and `syte-session` printed the loader
  warning on Ubuntu 22.04 and CentOS Stream 9. Since P5.3.8 (release build
  of both binaries, 2026-12-17) they reference nothing above 2.34 (strong
  max 2.34, weak max 2.30). In fresh KVM guests `ldd` of both and a start
  of `syte-session` printed no version warning on CentOS Stream 9
  (glibc 2.34) and Ubuntu 22.04.5 (glibc 2.35). On Ubuntu 22.04, with
  `libwebkit2gtk-4.1-0` installed, `syte-desktop` loaded and
  reached its own "Cannot open the graphical session" error (no display);
  CentOS Stream 9 lacks the GTK runtime, so only `ldd` ran there.
- Desktop installation is verified on Ubuntu 24.04.5 GNOME only, in X11
  and native Wayland sessions, with the installed-desktop harness
  `tests/desktop/installation.sh` (details:
  [tests/desktop/README.md](../tests/desktop/README.md)). Other
  distributions are not verified for desktop mode.

Recommendations and requirements (not guest evidence):

- systemd as PID 1 and kernel BTF (`/sys/kernel/btf/vmlinux`) are required.
  The kernel floor is 5.14 (ADR-0011). A kernel at or above it must still
  pass the exec program's verifier, so check each new distribution kernel in
  a guest.
- glibc 2.34 is the floor for CLI mode.
- glibc 2.34 is also the floor for the desktop binaries; the system must
  still provide WebKitGTK 4.1 2.40+.
- CentOS Stream 9 desktop mode is not a target. Research found WebKitGTK
  only with the 4.0 API there (`webkit2gtk3`). It did not prove that no
  other 4.1 provider exists.

### Install and remove in a disposable guest only

Run `sh packaging/install-test.sh` unprivileged for the full fixture lifecycle.
To check desktop removal, enrollment rollback and retained state alone, run
`sh packaging/install-test.sh --desktop-removal`; for the AppArmor profile
and cache refresh paths alone, `--desktop-userns`; for network opt-ins,
configuration preservation and profile rollback, `--network-profile`.
All use a fresh private directory under `/tmp` (or set `TMPDIR` to a
private directory under `/tmp`).

For real verification use a disposable guest, never a workstation. As root,
place the archive in a private directory and set `ARCHIVE_SHA` and
`MANIFEST_SHA` from the trusted builder, **not** from the received files.
Authenticate before extracting or running anything. For an x86_64 CLI
bundle, set `VERSION` to the trusted build's version, then run from that
directory:

```sh
set -eu
name=syte-${VERSION:?}-linux-x86_64-cli
printf '%s  %s.tar.gz\n' "${ARCHIVE_SHA:?}" "$name" | sha256sum --strict -c -
dest=$(mktemp -d /tmp/portable.XXXXXXXX)
tar -xzf "$name.tar.gz" -C "$dest"
cd "$dest/$name"
sh ./install.sh --cli --sha256 "${MANIFEST_SHA:?}"
syte-ctl status
```

For a desktop install or update, authenticate the **desktop** archive and
manifest instead. A desktop manifest cannot be used for a CLI install,
even by omission of the mode flag. As root explicitly name the installing login:

```sh
sh ./install.sh --desktop --user "${INSTALLING_LOGIN:?}" --sha256 "${MANIFEST_SHA:?}"
```

No environment or session discovery selects the recipient. Require one
local interactive user (uid ≥ 1000, not nobody), unique uid, primary gid
and dedicated `syte` gid. Require matching NSS lookups by name and
number for both groups, and matching membership from local files, the NSS
group record and `id -G`. The default
`syte` group is reserved for this product; do not repurpose another
group. Install creates it if absent. No other group is modified. Only the
named user's missing membership is added. A root-only, receipted
`/usr/lib/syte/desktop-user` records the name, ids and whether
membership was added. Updates cannot transfer it or re-enroll a revoked
member. Remove the desktop first to make a new enrollment decision.

**Ubuntu user namespace restriction.** Ubuntu 23.10 and later (24.04 by
default) set `kernel.apparmor_restrict_unprivileged_userns=1`: an
unprivileged process may create a user namespace only under an AppArmor
profile that allows it. WebKitGTK starts its web process through
`/usr/bin/bwrap`, which a stock 24.04 install leaves without a profile, so
the window dies at start (`bwrap: setting up uid map: Permission denied`
or `bwrap: loopback: Failed RTM_NEWADDR`). The installer never relaxes the
sysctl. In `--desktop` mode, when the sysctl is `1`, AppArmor is enabled,
`/usr/bin/bwrap` exists and no loaded profile named `bwrap` confines it, it
copies Ubuntu's own `bwrap-userns-restrict` from
`/usr/share/apparmor/extra-profiles/` (package `apparmor-profiles`) to
`/etc/apparmor.d/bwrap-userns-restrict` and loads it with
`apparmor_parser -r`. That profile lets bwrap create the namespace, and
stacks everything bwrap starts under `unpriv_bwrap`, which denies all
capabilities, so bwrap cannot be used to bypass the restriction for
anything else ([profile source](https://gitlab.com/apparmor/apparmor/-/raw/master/profiles/apparmor/profiles/extras/bwrap-userns-restrict),
[Ubuntu announcement](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces)).
No profile is written by this product. Without `apparmor-profiles` or
`apparmor_parser` the install stops with an instruction; an unloaded
`/etc/apparmor.d/bwrap-userns-restrict` that the installer does not own
stops it too. The receipt mode `desktop-userns` records ownership of that
file: updates keep it, `remove.sh --desktop` and `--all` unload it
(`apparmor_parser -R`) and delete it. On failure, rollback attempts to
restore the previous profile state. The profile applies to
every user's `bwrap`, not only to this app, the same as installing it by
hand. Checked 2026-12-17 in an Ubuntu 24.04.5 guest (kernel 6.8.0-155):
without the profile the window exited at start, with it the window stayed
up, and `apparmor_parser -R` removed both profiles while the sysctl stayed
`1`. The full installer was not run in that guest; staging covers its
decisions (`sh packaging/install-test.sh --desktop-userns`).

**Launcher and icon.** `syte.desktop` sets
`StartupWMClass=syte`, the instance part of the window's `WM_CLASS`
(`"syte", "Syte"`, from `g_set_prgname`, checked with
`xprop` in the same guest), so GNOME ties the window to the launcher. After
a live desktop install or removal the installer runs
`gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor` and
`update-desktop-database -q /usr/share/applications` when present, so GNOME
search and the dock show the Watcher icon instead of a fallback. A failure
there only prints a warning. Staging never runs them.

Desktop preflight requires `gpasswd`, `setpriv`, `timeout`, `getfacl`,
`setfacl`, `readelf`, the native package database, GTK 3, WebKitGTK 4.1
≥ 2.40 with its async JavaScript API, JavaScriptCoreGTK 4.1,
`/usr/bin/notify-send` and a responding polkit authority (`pkaction`).
There is no GUI fallback. The loader and package checks do not establish
that display, sandbox, polkit prompts or session notifications work.

The agent still authorizes read requests from local group records, not
ACLs. The desktop-only, time-limited `ExecStartPost` rechecks local ids and
membership on each start. It adds a numeric user ACL only on the root-owned
`0660` socket, without recalculating the mask. This lets an existing session
connect without refreshed groups. A later ACL failure does not fail the
service. Installation requires the ACL and successful `ctl status` and
`ctl alerts list` as that uid with no supplementary groups or elevated
capabilities.

**Activation gate.** Both modes check the running executable, an active
service and an unchanged main PID. One `syte-ctl status` sample must show
the expected agent and default pack versions, no pack refusal, a positive
`rules.loaded` count, the built-in process sensor with exec, fork and exit
attached, and `alerts.store_available` set. This is not a test of alert
writes, individual rules, TCP, file or optional monitor coverage. It does
not run an initial malware scan or build a persistent file baseline.

Also test from the actual **already logged-in** desktop session without
sudo, `newgrp` or relogin: check `syte-ctl status --json` and
`syte-ctl alerts list --limit 1 --json`, then open the menu entry.
Repeat after an agent restart. Verify an unrelated user cannot read, a
revoked or reassigned account gets no new ACL, and a failing hook leaves
protection active. Check notifications on the next login with the UI closed.
Use disposable guests for these checks, failure rollback and SELinux.
Staging uses local fixtures and private recorders for NSS, missing group
creation, membership, failed starts and stops. It does not run host account
writers, the hook, binaries or the graphical runtime.

**Portable preflight limits.** Before upgrading, check `syte-ctl actions list`
and review any unresolved actions against actual host state. Do not perform
manual actions during an upgrade. The installer does not reconcile pending
intents. Reinstall with independently trusted digests only within these
boundaries:

- Before stopping an installed agent, the installer takes a nonblocking
  exclusive lock on the existing private state directory. If manual
  response holds it, the upgrade stops. With no state directory there is
  no store to back up. See [upgrade ordering](../docs/architecture/UPDATES.md#transactional-upgrade).
- `portable-v1` cannot prove store compatibility. For a changed agent
  (even at the same version) and existing SQLite files, the installer
  stops the old unit, reserves `/var/lib/syte.portable-old/` (`0700`), then
  marks `/var/lib/syte/.portable-transition`. The backup starts empty.
  Only after the guarded executable is durable does the installer hard-link
  the originals (`store.db`, `-wal`, `-shm` and `-journal`) into the backup
  and switch to verified copies.
- The transition marker blocks store open during the switch or restoration.
  On rollback it stays until the SQLite originals and old executable are
  durable. The separate backup stays until commit or restoration. It allows
  store and health checks during activation but blocks guarded manual
  response. Recover leftovers manually; never remove a marker just to retry.
  Do not assume older agents honor these interlocks.
- A retained `store.db` or SQLite side file without a portable receipt
  still blocks install, except for the verified first-start retry described
  below. Do not remove the receipt or database to bypass this check.
- The installer accepts a missing, empty or default `agent.toml`, ASCII
  comments, the packaged section headers (unindented), `[updates]` settings
  and one optional `mode = "off"`, `mode = "audit"` or `mode = "protect"`
  line under `[response]`, as written by `syte-ctl mode`. Under `[agent]`
  it accepts only the literal monitor booleans described below. Under
  `[store]` it accepts only `network_history_ms`, a TOML integer from 0 to
  604800000 inclusive. It checks monitor dependencies in either table order.
  Spaces, tabs and inline ASCII comments are allowed. Dotted equivalents,
  duplicate monitor, history or mode keys, and other response or store
  settings are refused. Multi-line `public_keys` arrays are allowed. After
  triple quotes in an `[updates]` setting, later mode, history and monitor
  lines are ambiguous and refused. The installer preserves an existing
  file byte for byte, including opt-ins, explicit opt-outs and `protect`;
  it does not merge new defaults into it. Its preflight is narrower than
  `syte-ctl config check`: it requires the default state directory, admin
  group and socket. It checks `/run/syte/ctl.sock` explicitly.
- The receipt records the inode and birth time of the installer-created
  `multi-user.target.wants` symlink. Both are required: without birth time
  the installer refuses to create or claim the link. Only that exact
  relative link can be removed. Older receipts without ownership data,
  replaced links, foreign units, other drop-ins, activation triggers and
  aliases are unsupported. Other administrator links are not removed. Do
  not edit accounts, the unit, configuration, ACLs or links concurrently.
- systemd deletes `/run/syte` on stop. An existing directory is
  accepted only for the active managed service, root-owned at `0711`, with
  no contents except its optional root-owned control socket. An existing
  `/var/lib/syte` must already be root-owned at `0700`; the installer
  refuses to have systemd change its ownership or permissions.

After staging, the installer stops the old unit before replacing managed
files. On a failed start or health check it tries to stop the replacement,
undo enrollment changes and restore any saved SQLite originals before the
old executable, receipt and boot link. A failed store restore stops rollback.
It reloads systemd and restarts a previously active unit only as recovery
allows. Restoring the originals discards writes made to the copies.
With unchanged agent bytes there is no SQLite backup. Recovery does not
undo group creation, new directories, vault changes or host actions.
Verify service and store state after failure; rollback can be incomplete.
If the first start fails but the replacement stops, a newly created store
stays in place. A root-only `/usr/lib/syte/portable-retry.sha256`
records the agent digest and stopped SQLite file set and hashes. Retry the
same authenticated install after fixing the activation problem. A changed
agent or store is refused. A successful retry removes the recovery receipt;
normal removal does not create one.

If the replacement cannot be stopped, recovery leaves `.portable-old`
backups for manual intervention. For desktop installs it attempts to
withdraw provisional enrollment and revoke the matching socket ACL.
Check the hook, ACL and group after a blocked rollback. A
power loss or `SIGKILL` also needs manual recovery. Test these paths in a guest;
the unprivileged fixtures exercise file transactions and a service recorder,
not systemd, SELinux or a running agent.

`/usr/lib/syte/remove.sh` is the installed copy of `install.sh`.
`sh /usr/lib/syte/remove.sh --desktop` asks whether to remove the
service too (noninteractive default: keep it). Keeping the service removes
only the matching socket ACL and desktop files, then reloads systemd without
restarting the agent. `--all` removes the whole portable install, retaining
configuration (`agent.toml` and the `rules.d` directory, which a successful
install creates `0755` for `ctl rules set` when it is absent), group and state
(`/var/lib/syte`). It also removes the update status
(`/var/lib/syte-update/status.json`, and the directory when empty), the
timer's `/var/lib/systemd/timers/stamp-syte-update.timer` and the package
directories `/usr/lib/syte` and `/usr/share/syte` when empty. Both withdraw only installer-added membership;
pre-existing membership survives. Existing connections retain their roles
until they close. A missing or modified managed file requires investigation,
not a forced overwrite.

## Release updates

`syte-ctl update status` reads local records without root, network access
or `agent.toml`. A missing status record means no recorded check. For a
recorded installation failure, Settings shows **Last observed version**.
In that case CLI text says `last observed` only without a complete receipt
header. Check actual state separately: `verified` refers to the manifest.

`syte-ctl update check` and `syte-ctl update apply` read `agent.toml`
afresh. Run them as root for the default installation. If installation
is enabled, `apply` requires a valid portable receipt before checking,
even on retry. Both commands fetch `release-manifest.txt` and its `.minisig`
from GitHub Releases or `updates.base_url` (an `https://` mirror or `file:///`
directory), verify the signature before parsing and refuse downgrades and
other architectures or channels. They try to save
`/var/lib/syte-update/status.json` (`0644`).
Use credential-free URLs and paths only. The [fixed public
reasons](../docs/architecture/UPDATES.md#public-update-status) do not sanitize old
files or logs. The installer can repair restrictive permissions on upgrade
only for a trusted, empty, single-link status file alone in its directory.
The CLI replaces the record before considering wider directory access.

For an eligible update, `apply` downloads the whole archive for the
installed mode, checks its size, SHA-256 and internal `release.manifest`
against the signed manifest, then runs the bundle's `install.sh` under
the activation and rollback limits above. A successful installer exit alone
is insufficient: the CLI also requires a matching version and mode in the
portable receipt. It uses a Rust verifier, `/usr/bin/curl` and `/usr/bin/tar`,
not the `minisign` binary.

`syte-update.timer` (daily, `RandomizedDelaySec=1h`,
`Persistent=true`) starts `syte-update.service`, a oneshot of
`syte-ctl update apply --auto`. It has no enablement link of its
own: the agent unit `Wants=` it and the timer is `PartOf=` the agent, so it
runs and stops with the agent, including on `remove.sh --all`, which also
removes both units, the timer's stamp and the update status. `--auto` reads
configuration but does not fetch unless `updates.enabled = true`. It only
checks unless `updates.auto_apply = true` too. Both default to `false`.
Without configured `public_keys`, only releases signed by the
built-in release key are accepted (`docs/architecture/UPDATES.md`).

## GitHub Releases and offline signing

To prepare an optional draft, run `sh scripts/release.sh` from the repository
root. See the [release workflow](../scripts/README.md#optional-release) for
version-only PRs, dry runs, recovery and the separate publication step.

CI builds the bundles. The maintainer signs `release-manifest.txt`
offline (ADR-0012); keep signing keys out of CI and the repository.
The signed archive digests cover the installer and rules inside each
bundle, not the separate `get-syte.sh` or `SHA256SUMS` files. Obtain the
bootstrap script and trusted public key independently of an untrusted
mirror. Offline tests:
`sh scripts/tests/release-scripts-test.sh` (fake `gh` and `minisign`,
`file://` fixtures, Ed25519 keys generated at runtime with `openssl`;
`SYTE_TEST_MINISIGN=/path/to/minisign` adds a cross-check with Minisign
2.0.1 using `-G -E -W` for a temporary Ed25519 test key).

- `.github/workflows/release.yml` runs on a pushed `v*` tag or by hand
  (`workflow_dispatch` with `tag`). The tag must be `v` plus the workspace
  version. On `ubuntu-24.04` x86_64 it builds the exec sensor
  (`scripts/ebpf-build.sh exec-sensor`), runs `bundle.sh --cli` and
  `bundle.sh --desktop` in fresh private targets and creates or updates a
  **draft** release with both archives, `release-manifest.txt`,
  `SHA256SUMS` (archives, manifest, `get-syte.sh`), `get-syte.sh` and
  `exec-sensor.sha256`. A rebuild deletes an earlier
  `release-manifest.txt.minisig`; a published release is never changed.
- `sh packaging/sign-release.sh [--publish] TAG` (maintainer, offline
  key; options `--repo`, `--key` default `~/.minisign/minisign.key`,
  `--pubkey-file` default the key path with `.pub`). It refuses a release
  that is not a draft, downloads the assets with `gh`, checks both archives'
  sizes and SHA-256 against the manifest and `SHA256SUMS`, and
  `exec-sensor.sha256`, before signing. `minisign` asks for the passphrase
  on the terminal; the script never takes one from arguments or the
  environment. The new signature is verified with the public key, then
  uploaded; `--publish` takes the release out of draft.
- `sh get-syte.sh (--cli | --desktop --user LOGIN) [--network-profile recommended] [--version TAG]
  [--pubkey KEY] [--repo OWNER/REPO] [--base-url URL] [--dry-run]`
  (default repository `tifuck/Syte`, latest release). It verifies the
  minisign signature of `release-manifest.txt` before reading it, then the
  selected archive's exact size and SHA-256 before unpacking it into a
  private `mktemp -d`, then runs the bundle's `install.sh` with the digest
  of the authenticated `release.manifest` (as root, see above).
  It verifies with `minisign` when it is on `PATH`, otherwise with the
  `openssl` command (OpenSSL 3.0 or later: `dgst -blake2b512`,
  `pkeyutl -verify -rawin`), which repeats the checks of `minisign -V`
  (layout, algorithm `ED` only, key id, signature, global signature over
  the trusted comment); without either it stops. It prints the verifier
  used. The script embeds the release public key
  (key id `5BA7CA55BA4FDB96`); `--pubkey` or `SYTE_PUBKEY` replaces it.
  Use signature verification for releases. A digest-only option exists
  for private fixtures. Use a credential-free HTTPS mirror or a trusted
  offline directory for `--base-url`.

`release-manifest.txt` v1: the header line, then each key exactly once as
`key: value`, values limited to `[A-Za-z0-9._+-]`, no other lines.
Unknown or repeated keys, and archive names with a path, a leading dot or
dash, or the wrong mode or architecture suffix, are refused. Example only:

```text
#syte-release-manifest 1
version: 0.1.0
tag: v0.1.0
channel: stable
arch: x86_64
min_agent: 0.0.0
cli_archive: syte-0.1.0-linux-x86_64-cli.tar.gz
cli_sha256: <64 lowercase hex>
cli_size: <bytes>
desktop_archive: syte-0.1.0-linux-x86_64-desktop.tar.gz
desktop_sha256: <64 lowercase hex>
desktop_size: <bytes>
exec_sensor_sha256: <64 lowercase hex>
```

## Recommended network profile

**Optional, audit only.** Without this choice all settings below stay off
on a fresh install. The profile lets authorized local readers see TCP and
UDP endpoints, process identities where known, traffic counts, packet
metadata, raw socket events and supported plaintext DNS names. Names can
reveal browsing activity. The network view expires DNS evidence within
five minutes and matched answers by TTL. No encrypted DNS inspection or
payload storage. Local socket history and separate per-image baselines
have a **24-hour age limit**; capacity and sampling can shorten coverage.
Neither stores DNS names. Alerts have separate retention and can outlive
that limit. The profile does not enable authentication correlation,
file monitors or enforcement. Local context and indicator lists still
require [separate approval](../crates/agent/NETWORK-SOURCES.md).

**Fresh install.** Use a trusted [release installer](#github-releases-and-offline-signing)
and matching bundle that support the option. Choose one command in a
disposable guest; add `--dry-run` to preview the request without installing:

```sh
sudo sh ./get-syte.sh --cli --network-profile recommended
sudo sh ./get-syte.sh --desktop --user "$USER" --network-profile recommended
```

For a verified offline bundle, insert `--network-profile recommended`
immediately before `--sha256` in the [install command](#install-and-remove-in-a-disposable-guest-only).
The option refuses upgrades, store recovery and any existing `agent.toml`,
even an empty one. It edits only a staged copy of the authenticated
configuration. The installed file stays outside the portable receipt;
normal upgrades preserve it and removal leaves it in place.

**Existing install.** Upgrade agent and CLI together **without** the flag.
Older binaries can reject new keys even when set to `false`. Use
`sudoedit /etc/syte/agent.toml` and set the following keys **in their
respective sections**. Replace existing values, don't duplicate keys or
headers. Leave other settings intact. Omit any unwanted opt-ins and their
dependents; see [individual controls](#changing-the-configuration) below.

```toml
[agent]
udp_monitor = true
dns_queries = true
network_monitor = true
network_accounting = true
network_detection = true
network_packets = true
network_baselines = true

[store]
network_history_ms = 86_400_000
```

Validate before restarting. Check coverage and gaps rather than assuming
that a requested source is working or an empty view means no traffic:

```sh
sudo syte-ctl config check && sudo systemctl restart syte-agent
sudo syte-ctl status
sudo syte-ctl network --limit 12
```

To withdraw all these opt-ins, set the booleans to `false` and history
to `0` together. Disable `network_auth` too if separately enabled.
Validate again. While the socket monitor runs, reload can restrict scope
immediately. New access or longer retention always needs a restart.

## Changing the configuration

`/etc/syte/agent.toml` must stay owned by root and not writable by
group or others (the packages install it `0600`); the agent refuses it
otherwise. Do not put credentials in this file. After a reloadable edit,
as root:

```sh
syte-ctl config check          # exit 0: valid; 8: refused; 9: unreadable
systemctl reload syte-agent
journalctl -u syte-agent -n 20 # what changed, what needs a restart
```

`ctl config check` uses the CLI build's configuration reader. It does
not verify the pack, sensor coverage or portable installer compatibility.
`systemctl reload` only sends SIGHUP. It can succeed even when the
agent refuses the file. A refusal preserves the running configuration;
the journal reports the reason with the key and line where available. The
status text (`systemctl status`) says the reload failed, and
`syte-ctl status` counts it (`config.reload_failures`,
`config.last_reload_failed` 1 until a reload succeeds).

**Optional monitors.** Upgrade the agent and CLI together before adding
these `[agent]` keys. The `v0.1.5` release rejects them as unknown even
when set to `false`. Older commented configurations remain valid and may
not list the keys. Each defaults to `false`; use a single literal `true`
or `false` per key. Validate with `syte-ctl config check`, then run
`systemctl restart syte-agent` to enable. Outside the running socket
monitor's [scope cuts](../docs/architecture/OVERVIEW.md#configuration),
opt-outs also require restart. Compare
`requested` and `running` in `syte-ctl status`; neither proves coverage.
Authorized readers can see endpoints and DNS names in `observations` and
home paths and file metadata in `events.tail`.

- `udp_monitor`: bounded local and remote UDP endpoint and payload length
  observations via `AF_PACKET`, not process attribution or proof of delivery.
- `dns_queries`: include supported outgoing UDP/53 question names.
  Requires `udp_monitor = true`. Names can reveal private activity.
  With `network_monitor`, matched answers expire by TTL. The network
  view keeps DNS evidence for at most five minutes. No encrypted DNS.
- `network_monitor`: socket metadata for TCP and, with `udp_monitor`,
  UDP operations. A packet alone does not identify the calling process.
- `network_accounting`: traffic counts by peer and, when verified,
  application. Requires `network_monitor = true`. Not wire totals.
- `network_detection`: audit live evidence without blocking. Requires
  `network_monitor = true`. Does not enable accounting, UDP or DNS.
- `network_auth`: **separate opt-in**, requires `network_detection = true`.
  Correlate selected local journal PAM outcomes with a verified reporting
  process, not a user or session. Service, outcome and time can enter alerts.
- `network_packets`: host packet header counts by peer and raw socket
  events. Requires `network_monitor = true`; UDP counts additionally need
  `udp_monitor = true`. No process or delivery inference from a packet.
- `network_baselines`: store bounded local summaries of verified caller
  images, peer addresses, service ports and enabled traffic counts.
  Retain up to 64 active UTC minute rows per image across all lanes,
  512 per host, subject to the history time limit.
  Requires `network_detection = true` and positive `store.network_history_ms`.
  Does not turn on accounting, packets, UDP, DNS or authentication.
- `scan_downloads`: check eligible direct entries in watched `Downloads`
  directories after a write closes or a file moves in, not a directory
  sweep. This can read private file contents.
- `watch_user_persistence`: observe selected shell startup, SSH authorization,
  desktop autostart and user unit changes. Home watches cover eligible
  local accounts only and do not identify the writer.

**Network history.** `store.network_history_ms` defaults to `0` (no disk
history). Nonzero values require `agent.network_monitor = true`. Set an
integer number of milliseconds up to `604_800_000` (seven days) and
restart. Capacity limits can shorten retention. History may include peers,
process identities and enabled traffic counts, not DNS names or payloads.
Alerts have independent retention even when disk history is disabled.

The default `response.mode` is `audit`. Global `off` sets the behavior
rule default; a mode override can still enable a non-deprecated rule.
It does not stop collection, SHA-256 IOC checks or YARA scans.

Setting `protect` permits a separately confirmed
[manual forward action](../docs/architecture/RESPONSE.md)
by local root. It does not activate rule enforcement or grant desktop
access. Recovery requires the original receipt and fresh confirmation in
any mode. Even preview requires working Linux `SO_PEERPIDFD` on x86_64
or aarch64. Meeting the sensor kernel baseline alone is insufficient.
Vault moves require active fs-verity on the file in both directions;
earlier entries without it cannot be restored through the CLI. IP actions
need trusted `nft` and access to host nftables. Blocking also needs
iproute2 `ip` with JSON output. The worker checks `/usr/sbin` and
`/usr/bin` for these tools. The installer does not relax these guards.

Stock bundles omit the non-default `preexec-lab` Cargo feature. The
[experimental settings](../docs/architecture/RESPONSE.md#experimental-pre-exec-denial)
are parsed but cannot enable exec denial in those builds.

A reload applies `agent.log_level`, `response.*`, the `rules.*`
directories and `control.client_buffer_bytes` (for clients that attach
later). It reads the rule pack and `rules.d` again: their files and
directories must be owned by root and not writable by group or others,
and symlinks are not followed. A rule pack that fails while one is
active refuses the whole reload (the journal names the reason); see
`crates/agent/README.md`, "Rules". `agent.state_dir`, `store.*`, `pipeline.*`, `control.socket_path` and
`control.admin_group` need `systemctl restart syte-agent`; a
reload logs a warning for each one that differs and keeps the old value.
The table in docs/architecture/OVERVIEW.md, section "Configuration",
lists every key. Deleting the file does not reset to the defaults: the
running agent keeps its configuration (write an empty file for the
defaults). Sensors and connected clients keep running during a reload.

## Reading its status

- `systemctl status syte-agent`: state, main pid, the status text
  the agent sends (`running, N sensors`), memory and tasks.
- `journalctl -u syte-agent`: the agent's log at the right
  priorities (`-p warning` for problems only); restarts and watchdog
  kills appear as systemd lines (`Watchdog timeout (limit 10s)!`,
  `Scheduled restart job, restart counter is at N`).
- `systemctl show -p NRestarts -p ExecMainStatus -p Result syte-agent`:
  automatic restarts since the last manual start, the last exit status
  and why it ended.
- `syte-ctl status`: after first start or restart, check the agent and
  pack versions, process hooks, store and the individual network, file,
  home and scan counters. Missing telemetry is unknown, not zero.
  `alerts.store_available 1` means the store opened. In 0.1.6, `health ok`
  requires live core checks, including `delivery`:
  a new alert or changed repeat must have committed this run. Check
  `delivery_history` and `losses` even after recovery. A failed attempt
  can succeed on retry; a capacity refusal can occur below `max_bytes`
  because inserts and repeats must leave 64 KiB for acknowledgements. Check
  `alerts.store_refused`, `alerts.store_failed`, `alerts.update_refused`
  and `alerts.update_failed` separately.
- `syte-ctl alerts list --limit 1`: check read access. An empty result
  is not evidence that every event was captured or stored.
