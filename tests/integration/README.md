# tests/integration

Privileged integration tests for Linux sensors, the daemon and CLI.
Run only in a disposable VM, never on a workstation. The separate
[offline verifier tests](#network-acceptance) do not run Syte.

How to create, use and destroy the VM, the distribution matrix and the safety rules: [../README.md#test-vm-guide](../README.md#test-vm-guide).

Unless the harness says otherwise, use the VM runner:
`sh scripts/vm-test.sh <entry> <artifacts> -- <command>`
([../../scripts/README.md](../../scripts/README.md#vm-test-runner)).
[CI](../README.md#automated-runner) runs [live-alert.sh](#live-alertsh)
on Fedora, not the other guest tests below. Dated results apply only to
those builds, images and cases, not to later source or release bundles.

Match the harness, binaries, sensor and rules to one revision except for
explicit mismatch checks. These fixtures expect the source version of the
default [pack](../../rules/pack.manifest), v12
(13 experimental behavior rules, including three sequences). The `v0.1.5`
tag has pack v10 (ten experimental behavior rules, two sequences). The agent
version alone does not identify the pack.

## Live sensors

By default a release agent registers the file sensor, plus the process
sensor when the eBPF object is embedded and the guest can run it. Home
monitoring adds an opt-in sensor; UDP packets use a separate worker. The
four default process sensor hooks are exec, fork, exit and connect. "All
three hooks" below means exec, fork and exit. Legacy TCP flow checks also
require the connect hook and flow maps. Check the additional socket hooks
individually with `network.list` when monitoring is enabled.

The file sensor makes `fanotify` a required capability: the guest kernel
needs `fanotify_init(2)` and the agent runs as root, else `ctl status`
reports `health degraded`. Ordinary builds use no fanotify permission
marks. The separate `preexec-lab` acceptance test below requires them.

Unless a section says otherwise, `B` is the absolute release directory of the
[agent and ctl](../../crates/agent/README.md#process-sensor) and `SHA` the
SHA-256 of the embedded object. Run the commands from the repository root.

## wave10.py

**Real CLI installation in a fresh disposable Debian 13 x86_64 KVM guest
only.** Use `vm-test.sh` without `--keep`. The stock guest needs BTF,
systemd, Python 3, `unshare` and GNU `timeout`, with no existing Syte or
`tester` Downloads directory. Only the controller uses the separate network
namespace. PID 1 starts the installed service.

Set `BUNDLE` to the directory (not the archive) from the matching
[portable CLI build](../../packaging/README.md#build-offline). Use the
independently authenticated SHA-256 digests of its `release.manifest`
(`MANIFEST_SHA`) and embedded production object (`SHA`). The third digest
covers the helper from the same trusted host checkout.

```sh
lib=tests/integration/exec-sensor-lib.sh
sh scripts/vm-test.sh --accel kvm --check --timeout 300 debian13 \
    "$BUNDLE/install.sh" "$BUNDLE/release.manifest" "$BUNDLE/usr" "$BUNDLE/etc" \
    "$lib" tests/integration/wave10.py -- timeout -k 35 240 unshare --net \
    python3 -I -B wave10.py --in-disposable-vm "$MANIFEST_SHA" "$SHA" "$(sha256sum <"$lib" | cut -d' ' -f1)"
```

The harness verifies private copies before installing. Check the running
object, all four process hooks, system watches, audit mode, pack v12,
311 IOC hashes and 67 YARA definitions (56 public). An open store alone
leaves delivery unknown and health degraded until a verified write on this
agent boot. Compare `scan_file` rows with the final `scan` summary and
path-free last scan in `status`. Queued findings are not proof of storage.

- **Pristine config:** expect exit 0 for complete clean checks, 16 for skips
  without a match, 1 for a missing path and 13 for the inert YARA control.
  Never execute the fixture. Require one stored alert, full-ID readback and
  no duplicate after restart. The retained alert is not a new write.
- **Separate state:** a refused pack must raise `agent:pack-refused`;
  scanning without detectors must skip with `no_detector` (16). A rejected
  reload leaves the generation unchanged. A valid reload makes the old scan
  stale and requests Downloads monitoring; only restart activates it.
  A match alongside a skipped symlink still returns 13 with a partial scan.
  Write two test downloads without an alert reader. Require each to replay
  once from its saved cursor, one across restart, with the original boot and
  `file.write_close` citation. Expect four stored alerts including the refusal.

Require both phases and a successful runner exit. Discard the overlay,
installation and store even on failure. This is not a desktop, notification
or forced-pruning test.

## Network acceptance

**Offline, unprivileged** from the repository root. Only the `-test.py`
files exercise the verifiers on synthetic input, without starting an agent,
attaching hooks or sending traffic:

```sh
python3 -I -B tests/integration/network-visibility-test.py
python3 -I -B tests/integration/network-evidence-test.py
python3 -I -B tests/integration/network-detection-test.py
```

**Live, guest only.** For each fixture use a fresh disposable Debian 13
x86_64 KVM guest, stock release build with `require-exec-sensor`, no lab
features or test hooks. Match scripts, binaries, embedded object and pack
to one revision. Use only synthetic peers and names. Require IPv6, free
loopback UDP/53, BTF, iproute2 and Python 3.13 with SQLite. Detection also
requires dummy links, network namespaces, an ext/XFS/Btrfs root and no
existing installation. Discard the guest and store even on failure.

**Isolation prerequisite:** use a restricted QEMU user NIC (`restrict=on`,
only the loopback SSH forward). The [stock runner](../../scripts/README.md#vm-test-runner)
does not set this. Do not run the socket or detection commands without
verified isolation. The runner also fetches vendor checksums on the host,
even with `--pin`; under offline-only constraints stop at the verifiers.

Use the commands in the fixture headers with `--accel kvm --check`, the
trusted Debian image SHA-512 as `IMAGE_PIN`, and `B` and `SHA` as above.
Preserve timeouts, guest guards, digest checks and `--in-disposable-vm`;
never use `--keep`.

- [network-evidence.py](network-evidence.py) stages the agent and
  `network-visibility.py`. Require all 15 stages. For enabled starts, wait
  for live requested socket hooks and measured zero gaps across a full
  one-second feed interval within the startup deadline. Do not subtract
  startup losses. Check disabled pages, both IP families, listen, accept,
  refusal, close, UDP lifetimes and peers. Verify caller bytes in operations,
  intervals and running totals separately from cumulative TCP counters.
  The child connects; only the parent transfers data after the child exits.
  Check DNS off, matched answers and TTL, deliberate two-caller ambiguity,
  paging, reload, opt-out and restart. Only count a late send return as
  exercised if the fixture reports the independent measured receive.
  Detector scope is not a positive match.
- [network-detection.py](network-detection.py) additionally stages the CLI,
  rules and `network-evidence.py`. Pass the binary and pack digests exactly
  as shown. Check ordinary versus approved lists, bad approvals, accept
  versus handshake, connected UDP, failures, periodic and first contacts,
  bind change, DNS, restart, withdrawal, CLI agreement and no actions.
  Require all 14 subcases, counting the three approval variants, both
  stage 6 cases and the final audit check separately. Its defaults stage
  includes a local list, not a pristine install. Check alerts, incidents
  and the notification **input** separately. The test stages files at
  installed paths; it is not a package, service or desktop test.

Require every stage and runner exit 0. Fixture exit 1 is a contradiction or
harness failure; 2 is unavailable evidence, not a pass. Neither fixture
checks the optional [journal reader](../../docs/architecture/LINUX-SENSORS.md#auth-sensor)
or establishes compatibility on other kernels. Run the [isolated dashboard](../desktop-ui/observations/README.md#traffic--history)
with synthetic replies at 1280×800, 900×600 and 450×300. Verify interval
rates separately from running totals and check exact alert and incident
links. This is not a test of the native bridge, installed GNOME or tray.

## network-visibility.py and visibility-files.py

Use a fresh disposable Debian 13 KVM guest for **each** command. Build this
source in release mode with `require-exec-sensor`, not test hooks or a lab
feature. These are manual checks.

```sh
sh scripts/vm-test.sh --accel kvm --check --pin "$IMAGE_PIN" --timeout 240 debian13 "$B/syte-agent" \
    tests/integration/network-visibility.py -- setsid --fork --wait timeout -k 20 200 \
    python3 -I network-visibility.py --in-disposable-vm "$SHA"

sh scripts/vm-test.sh --accel kvm --timeout 180 debian13 "$B/syte-agent" "$B/syte-ctl" \
    rules tests/integration/visibility-files.py -- timeout -k 20 150 unshare --net \
    python3 -I -B visibility-files.py --in-disposable-vm "$SHA"
```

- `network-visibility.py` exercises loopback TCP establishment, close, socket
  byte counts and refusal. It compares UDP off, header-only and DNS-enabled
  runs, checking bounded histories, loss counters and absence of the test
  payload markers in responses and logs. It needs the guest's initial network
  namespace. It reads the agent socket directly, not the CLI or desktop.
  Use the [network prerequisites](#network-acceptance) above. Append
  `--topology` only in a separate fresh guest for the loopback address
  change; recovery with reported loss is not a zero-loss pass. Report
  sample completeness for each configuration separately. The traffic
  checks can pass with `observations` success unknown.
- `visibility-files.py` runs in a separate network namespace. It requires
  pack v12 (19 members, 13 behavior rules) and the literal manifest header
  `#min_agent: 0.1.6`. Recheck this fixture whenever the minimum changes.
  It enables download scanning and user persistence watches, adds benign
  local digests and checks closes, moves, system and user startup evidence,
  excluded names, wrong ownership and watch expiry. User persistence
  observations must carry no guessed process or content digest.
  The linked `sleep` control checks that an argument alone produces no
  fileless marker. Checking `LNX-C2-0003` metadata is not a positive
  [fileless sequence test](../scenarios/README.md#lnx-c2-0003-t1071).

## trustworthy-inputs.py

Use matching agent and ctl binaries without test hooks. No pack, installation,
external traffic or eBPF object is needed for the IOC and probe checks. The
disposable runner guest `testvm` needs Python 3, `setsid`, GNU `timeout`
and `systemd-detect-virt`. The live check writes only comments to a fresh
non-unit name directly under `/etc/systemd/system` and removes it.

```sh
sh scripts/vm-test.sh --accel kvm --timeout 120 debian13 "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/trustworthy-inputs.py -- setsid --fork --wait timeout -k 10 90 \
    python3 -I trustworthy-inputs.py --in-disposable-vm
```

The stock Debian 13 guest with full root privileges must report the kernel
version floor, base fanotify and all four optional fanotify features as
available. Other guests may report unavailable features with a reason.
The private audit agent counts local IP lists by declared UTC date, not file
modification time or number of entries. Two SIGHUPs check repair of a
malformed list, removal and explicit zero counts with no lists.

With the process sensor embedded, the script checks sockets opened before
agent startup. The first fresh seeded sample must show `listen` for the
loopback TCP listener, `established` for both ends of a loopback pair and
no `tcp_state` for unconnected UDP. It checks listener flags, inodes,
addresses without direction, holder lifetime, network namespace and the
distinct live session leader from `setsid`. On Debian 13 the executable must
also match the unique owner reported by `dpkg-query` for the system Python
interpreter. Only stale or unavailable samples get up to two retries, five
seconds apart. Without the embedded sensor the script skips these socket
and holder checks and reports the gap.

A third reload adds a local SHA-256 list for the first comment. Its stored
`ioc:local-file` match proves the first observation completed before a second
comment is appended. Only then should `fim:content-changed` appear, with
category `integrity`, severity `info` and the previous and current digests.
Both alerts must cite the exact writable close, writer lifetime and file
identity and metadata. Rewriting the same non-IOC bytes must neither raise
nor merge a FIM alert. The test waits for a completed live check and a later
stored IOC match on a separate comment-only file before comparing alerts.
This check needs no process sensor or rule pack.
It is required on Debian 13; older guests without the modern fanotify
interfaces report the gap.

## preexec.py

**Real exec denial, offline disposable guest only. Not runnable with the
current `vm-test.sh` transport.** The runner provisions a locked `tester`
account, forwards SSH over a network device and has no interactive VT.
`unshare --net` alone does not isolate PID 1's services. The harness refuses
that setup. It needs offline staging and genuine local console access in a
fresh project KVM guest before it can be run. Do not substitute a PTY,
fabricate login metadata, weaken guards or enable network access.

One earlier offline `preexec.py` comparison passed on stock Debian 13 KVM
(`6.12.122+deb13-cloud-amd64`) after the real VT login shell dropped an
inherited capability. See [coverage and limits](../../docs/status/README.md#experimental-pre-exec-denial-lab-only).
Verified agent SHA-256 digests for that run, not the final release:

- Stock: `2d5b090cd18b719b221f288d6f5ea3376734beab51f2fa5a1a96d01b03a4dc4c`
- Lab: `b010d309c8da03e2c26b6e57f81cca7358438a072bc0601bd48bfa8b8accb565`

Hard prerequisites:

- Verified `vm-test.sh` Debian 13 x86_64 image, new `testvm` NoCloud instance
  under 15 minutes old, systemd PID 1, **only loopback in the guest itself**,
  no installed Syte, other workloads or shared host directories. Start the
  root controller in a separate loopback-only net namespace. The root
  controller and console communicate over a pathname Unix socket.
- In `/var/lib/artifacts`, root-owned and protected against other writers:
  `preexec.py`, `syte-ctl`, `syte-agent-ordinary` (default build) and
  `syte-agent` (nondefault `preexec-lab`), verified matching release builds
  without test hooks. Require the production embedded process sensor with
  live exec, fork, exit and connect hooks, preload, cron.d and systemd watches, a healthy
  store, `nogroup`, Python 3, `systemd-run`, `systemctl`, `systemd-detect-virt`,
  `unshare`, `setpriv`, `pidfd_open`, `SO_PEERPIDFD` and working `FAN_REPORT_PIDFD` with
  `FAN_OPEN_EXEC_PERM`. Require executable, root-owned sticky `/var/tmp`
  on the same ext-family, XFS or Btrfs root mount, without inherited xattrs.
- Separate real `tester` login on tty1–63, UID = GID in 1000–59999, no
  extra groups or capabilities. Require matching loginuid, valid audit
  session and numeric logind session scope. Start the console directly from
  the unprivileged tester login shell, not via a wrapper or nested shell.
  The controller checks the VT and ancestry before starting any probes.
  The shell may lead a PID 1 supervised VT session or share a VT session
  with a PID 1 supervised root `login` leader. For util-linux `fork_session`,
  the shell itself must lead the VT session directly under the PID 1
  supervised root `login` session leader, which must have no controlling
  terminal (tty 0). All three must share loginuid and audit session in
  this layout. Both actor and agent need initial guest namespaces.

Guest entry points only, both from `/var/lib/artifacts` under an independent
VM destruction deadline. Do not rely on guest timeouts to destroy the VM.
First, as root:

```sh
unshare --net python3 -I -B preexec.py --in-disposable-vm
```

At the waiting message, within 60 seconds, from the genuine tester VT:

```sh
setpriv --no-new-privs python3 -I -B preexec.py --in-disposable-vm --console
```

Only the root controller prepares fixtures and config. The console checks
root peer credentials, fixture metadata, bytes and digest before asking a
forked child to exec. It blocks on the child's pidfd for at most three
seconds before reaping. Each fixture is a new single-link `0700` copy of the
guest's `true` plus a runtime nonce, owned by the tester. The synthetic pack
contains an inert behavior rule and a medium-confidence control hash. Only
the selected local high-confidence hash can qualify for denial.

Before even the first negative lab case, the harness waits up to eight
seconds for all eight live coverage gauges: embedded sensor, exec, fork,
exit, connect and the preload, cron and systemd file watches. Missing or
lost coverage fails the check. Each agent runs under PID 1 in its own
transient unit, with 10-second start and 90-second runtime limits. Cleanup
covers startup failures too. PID 1 can force-stop that unit after five
seconds; forced shutdown fails acceptance. No unit file is installed.

The checks compare kernel mark snapshots, `status`, serving generation,
actual exec outcome and `actions list`. Expect no marks for ordinary
builds, audit, off, missing or unset selection, medium confidence or zero
budget. Require a cold denial on a new inode and a finalized public
`block_exec` row (`rule`, `done`, not dry-run, no alert or target details).
Check the control, protected basename, live hash exemption, size cap,
replacement of the selected IOC contents, disarming on reload and successful
exec after armed shutdown. Generic rule enforcement stays unsupported.

The zero-budget case tests immediate allow, not a nonzero deadline expiring
mid-hash. No reliable fault injection covers stalled I/O, queue saturation,
audit failures, in-flight reload or shutdown races. Mark snapshots cannot
exclude transient registrations between samples. A timeout, missing
prerequisite or guard refusal on the positive path is **not** a pass.
Discard the entire overlay even on failure.

## manual-response.py

**Real file quarantine and restore, only in a fresh disposable guest.** Use
`vm-test.sh` without `--keep`, never a workstation or an existing installation.
Use verified matching release binaries with the production exec sensor and
no test hooks. Live manual response requires `SO_PEERPIDFD` (Linux 6.5 or
later, or a working backport). Before creating fixtures the harness probes
this option on a local Unix socket pair; failure aborts the test.
The x86_64 Debian 13 guest needs Python 3, `unshare`, GNU `timeout`,
`systemd-detect-virt`, group `nogroup` (65534), 100 Hz process ticks, and
executable `/var/tmp` on the same local root mount as `/var/lib`. Both the
kernel and this mount must already support fs-verity with SHA-256 and 4096-byte
blocks. The stock image may lack this feature. The fixture and private state
must be free of extended attributes. Do not install tools, change filesystem
features or relax protections to run the test.

```sh
sh scripts/vm-test.sh --accel kvm --check --timeout 120 debian13 \
    "$B/syte-agent" "$B/syte-ctl" tests/integration/manual-response.py \
    -- timeout -k 15 90 unshare --net python3 -I -B manual-response.py --in-disposable-vm
```

The harness checks the runner's `testvm` hostname, NoCloud instance ID,
virtualization, guest root, initial PID and time namespaces, and a separate
loopback-only network namespace before setup. It creates a fresh private
root-owned copy of the guest's `sleep` with a random suffix. After closing
the writer it verifies identity and content, then enables and measures
fs-verity only on the pinned read-only descriptor of that new inode. Failure
aborts before agent startup; the original executable is never modified.
The harness starts a private audit agent, not a service. The fixture runs as
uid/gid 65534. A local SHA-256 list identifies only these bytes. Before
asking for any response, the harness matches the alert and cited exec to
its own child, pinned inode, path and digest. Only this fixture is eligible
for the package-ownership acknowledgement (`--force`).

A read-only peer must be able to read status but get an agent denial for
`respond`. Root must get a preview without moving the file and a refusal
when applying in audit mode. At startup and after each reload, `config show
--json` must report the alert's agent boot ID, configured mode and generation
(`audit` 0, `protect` 1, `audit` 2). The effective rule mode stays `audit`
with automatic enforcement disabled. Switching the private config to `protect`
invalidates the old preview. Only a fresh confirmed quarantine may seal the
inode. Replay must fail. Back in audit mode, restore requires both the
original effect receipt and a new preview. Check permissions, content,
identity, child liveness and the ordered action log, including refusals.
A timeout, missing prerequisite or failed assertion is not a pass. Discard
the overlay even on failure.

The runner child shares the operator login, so the suspension preview must
be refused. This does not exercise live suspend/resume, tree signals, kills,
IP blocks, firewall changes or wall-clock preview expiry. No other login,
service changes, external traffic or pre-existing target is needed.

A separate supplemental Debian 13 KVM check with a distinct console login
passed suspend and receipt-bound resume. This was not a `manual-response.py`
pass: the guest root filesystem lacked fs-verity support. See
[manual coverage and limits](../../docs/status/README.md#experimental-manual-response).

## portable-cli.sh

P5.3.5: **real install and removal in a fresh disposable VM only**. This is
not a staged-root test. Use `scripts/vm-test.sh` without `--keep`; the
explicit opt-in, root, VM detection, systemd PID 1, runner NoCloud instance
ID (`run.XXXXXX`) and clean product paths are all required. Never run it
on the builder, a persistent VM or a machine with existing product data.

Start with a trusted, inspected [portable CLI build](../../packaging/README.md#build-offline).
Use `ARCHIVE` (absolute `.tar.gz` path), the builder's separately authenticated
`ARCHIVE_SHA` and `MANIFEST_SHA`, and `SHA` from the same revision's
production sensor record. These unsigned artifacts are for private tests.
Build **only the assertion helper** `live-alert-json` as in [live-alert.sh](#live-alertsh)
using the `rustc` step of `scripts/vm-live-alert.sh`, with `B` the CLI target's
`x86_64-unknown-linux-gnu/release` directory. Set `JSON_HELPER` to its
absolute path. Keep the helper outside the bundle. It must run on the guest's
glibc too. Use the same trusted source revision for all files.

Supply a private `VM_TEST_CACHE`, `ENTRY` (e.g. `ubuntu2404`, `ubuntu2204`,
`arch` or `centos9`) and the corresponding verified image checksum
`IMAGE_PIN` in the runner table's algorithm. See [image notes](../../docs/research/2026-12-16-installer-vm-images.md).
Use only with permission for the runner, including any image downloads.
The guest needs the installer prerequisites, journal access, `ldd`, `tar`,
`gzip`, executable `/tmp` for the helper, and the live-alert fixture
prerequisites below. No guest package installation or desktop session.
From the repository root, one entry per run:

```sh
(
set -eu
: "${ARCHIVE:?}" "${ARCHIVE_SHA:?}" "${MANIFEST_SHA:?}" "${SHA:?}" "${JSON_HELPER:?}"
: "${VM_TEST_CACHE:?}" "${ENTRY:?}" "${IMAGE_PIN:?}"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$ARCHIVE" "$stage/bundle.tar.gz"
cp "$JSON_HELPER" "$stage/live-alert-json"
cp tests/integration/portable-cli.sh tests/integration/exec-sensor-lib.sh \
    tests/scenarios/LNX-EXEC-0004.sh rules/pack.manifest "$stage/"
(
    cd "$stage"
    printf '%s  bundle.tar.gz\n' "$ARCHIVE_SHA" | sha256sum --strict -c -
    sha256sum portable-cli.sh exec-sensor-lib.sh live-alert-json LNX-EXEC-0004.sh \
        pack.manifest bundle.tar.gz >stage.sha256
    cat stage.sha256
)
stage_sha=$(sha256sum <"$stage/stage.sha256" | cut -d' ' -f1)
driver_sha=$(sha256sum <"$stage/portable-cli.sh" | cut -d' ' -f1)
sh scripts/vm-test.sh --cache "$VM_TEST_CACHE" --accel kvm --check --pin "$IMAGE_PIN" \
    --boot-timeout 240 --timeout 400 "$ENTRY" "$stage"/*.sh "$stage/live-alert-json" \
    "$stage/pack.manifest" "$stage/bundle.tar.gz" -- timeout -k 15 360 sh -ec '
        driver=$(mktemp /tmp/portable-driver.XXXXXXXX)
        trap "rm -f $driver" EXIT
        cp portable-cli.sh "$driver"
        printf "%s  %s\n" "$1" "$driver" | sha256sum --strict -c -
        shift
        sh "$driver" --in-disposable-vm "$@"
    ' sh "$driver_sha" "$stage_sha" "$ARCHIVE_SHA" "$MANIFEST_SHA" "$SHA"
)
```

The guest checks the driver before execution, then the six private copies,
archive before extraction, release manifest, payload and reference pack.
Each start must show the installed bytes, enabled system unit, current
invocation's embedded object and default v12 pack digests, exec, fork and
exit hooks without observed loss, 13 behavior rules and a healthy store.
Both installed binaries' loader reports are checked for GUI libraries and missing
dependencies. Only the [existing EOF-only fixture](../scenarios/README.md) runs
as uid/gid 65534. No client stays connected during it. Two status snapshots
bracket the scenario; the only additional connection must be the second
status. `alerts list` and `show` must match the observed Bash process,
rule and cited event. Restart and reinstall of the **identical** bundle
must preserve this evidence. Full removal must leave the original config,
group and nonempty database but no managed payload, unit, boot link or socket.

Save hashes, guest checks, loader and journal output, PASS lines, exit code
and runner summary. A timeout or missing prerequisite is not a pass. On
failure do not attempt another install or forced cleanup; discard the
overlay and confirm runner teardown. This does not test reboot, a changed
agent, desktop login or failure rollback.

### Portable CLI results (2026-12-17)

One x86_64 CLI bundle from commit 10c8230, built twice in fresh targets with
identical digests: archive
`4338bdd267ff9d4c263ee9f10688f2ed2044df103e62d3639aff8d21992994d6`, manifest
`0674eb0ac7fe4705c33a51017b202d42f364f2e99ee9e040b0320dea28f006af`,
embedded object
`d2a741891fa4fc001a424ff27579ef241e542a4a6214e90691a7250456b412fc` (same
commit, `ebpf-build.sh exec-sensor`, 90 CO-RE check lines). Both binaries:
highest strong GLIBC 2.34, weak references up to 2.30. The recipe above ran
once per entry, one VM at a time, with `--accel kvm`. Images were verified
against the vendor signature (Ubuntu, Arch) or the repository pin (CentOS),
plus `--pin`.

- `ubuntu2404` (6.8.0-155-generic, systemd 255): exit 0, all six PASS lines
  (install, alert A, stored, restart, reinstall, removal), 25 s.
- `arch` (7.3.8-arch1-1, systemd 262): exit 0, all six PASS lines, 66 s.
- `centos9` (5.14.0-775.el9, systemd 252): exit 0, all six PASS lines, 41 s.
- `ubuntu2204` (5.15.0-208-generic, systemd 249): exit 1. The installer
  refused the start: `agent version, rule pack, process hooks or store not
  healthy`, `retained store recorded; retry with the same agent`. The
  journal shows `sched_process_exec verifier: ... Permission denied`.
  A separate guest loaded the same object with aya 0.16 and a full verbose
  verifier log. `sched_process_exec` fails at `call bpf_ringbuf_output` with
  `R3 min value is negative, either use unsigned or 'var &= const'`: the
  5.15 verifier loses the bounds of the record length. `sched_process_fork`
  and `sched_process_exit` loaded. The sensor needs a fix before Ubuntu
  22.04 with its GA kernel is supported.

Every runner summary reported teardown; no run directory or QEMU process
remained. In separate guests, the desktop bundle's `syte-session`
(weak `GLIBC_2.39` references) made the loader print
``weak version `GLIBC_2.39' not found`` in `ldd` and at every start on
Ubuntu 22.04 (glibc 2.35) and CentOS Stream 9 (glibc 2.34).

### Portable CLI update with the P1.3.7 sensor (2026-12-17)

After P1.3.7 (3ff66e8, branch `fix/P1.3.7-ubuntu-exec` merged with main),
the same recipe ran once per entry, one VM at a time, with `--accel kvm`:

- Sensor object `fce3f6846a883694619b7c5d0350e234a61616bf58bb1ad8b88fab02e89c9fc1`
  (`ebpf-build.sh exec-sensor`, 90 CO-RE check lines), guarded CLI bundle
  archive `b33e5c3ec10e5c76943a161d2208a1c2ee1d0fb1aaa39cab5ba5cd87b4b2db2f`,
  manifest `2ac3c2a0f18161061f99c0f10159972349fdf83850b61de3eb3cf9bc3e93ff52`,
  built once in a fresh target from the merged branch.
- `ubuntu2204` (5.15.0-208-generic, systemd 249, glibc 2.35): exit 0, all
  six PASS lines, 24 s. The shipped installer gate and the alert readback,
  restart, same-bundle reinstall and removal all passed.
- `centos9` (5.14.0-775.el9, systemd 252, glibc 2.34): exit 0, all six
  PASS lines.
- `ubuntu2404` (6.8.0-155-generic, systemd 255): exit 0, all six PASS
  lines.

A separate guest load of the same object (aya 0.16 verbose log) and the
`exec-sensor.sh` production run on Ubuntu 22.04.5 (5.15.0-208) also passed:
all 30 checks, 0 failed, 0 gaps, 0 drops and 0 malformed records; the
9000-byte argument line was cut and flagged with its marker kept.

Every runner summary reported teardown; no run directory or QEMU process
remained.

## live-alert.sh

P1.6.1: one disposable x86_64 guest, one private audit configuration and
state directory, four agent runs. No system installation, test hooks,
response actions or generated traffic load. Requires VM recognition by
`systemd-detect-virt --vm`, BTF, `setpriv`, GNU `timeout`, 100 Hz process
ticks and `/usr/bin/bash`. The unprivileged guest user needs writable
`/dev/shm` for the FIFO and permission to execute files there for
`LNX-EXEC-0008` in the fourth run. A `noexec` mount fails this prerequisite;
do not remount it.

Use the [locked release agent and ctl](../../crates/agent/README.md#process-sensor)
from the same revision, with the production object (`require-exec-sensor`).
The run requires **all three hooks** to attach.
Set `B` to that build's absolute release directory, `SHA` to the previously
verified embedded object SHA-256. Check both binaries against the recorded
build hashes before staging. `live-alert-json.rs` is a standalone guest
assertion helper, not a workspace binary. Build it with the same pinned
Rust and release `serde_json` as ctl, from a clean target directory with
one matching rlib. No guest compiler, JSON package or network install.

CI runs this scenario on Fedora with the object from the same run's
`ebpf` job. To reproduce it from the repository root, with a private
VM cache and the release build above:

```sh
B="$B" SHA="$SHA" VM_TEST_CACHE="$VM_TEST_CACHE" sh scripts/vm-live-alert.sh
```

`vm-test.sh` transfers each file by basename as the guest login user.
After checking hashes, the harness reconstructs the root-owned default
pack v12 (behavior, FIM, IOC and YARA) and an empty `rules.d`. At **each**
start it checks the object and verified manifest digests, loaded rule
count, hooks, store and loss counters. The agent and all ctl calls run as
root. Only the scenario runs as uid/gid 65534 with supplementary groups
cleared. It can read the copied fixture but not the private state. The
[fixture](../scenarios/README.md) checks the VM and non-root uid again.
No bytes go into the FIFO. While Bash is held, the helper checks the
FIFO, argv, credentials, `/proc` executable path and device/inode and
records actor and parent pid/start-time pairs.

1. Start 160 idle sleepers and wait for the seeded live list to hold
   more than 128 processes. Require one `observations` sample that offers
   all of them (`offered` equals `eligible`, more than 128 with details),
   print its gaps and reap the sleepers. Register both
   `--json --reconnect` tails, require a marked exec canary
   and stop the actual events ctl with SIGSTOP. A must reach the live
   alert tail within 3 s of launching the fixture. List and show A before
   continuing the event client. Require exactly one exec with the marker
   argv on the drained tap regardless of PID, then match its entire body
   against the cited exec.
2. Cleanly restart. Require the same host id, a new agent boot id, a gap
   naming both boots and **unknown** event count, alert resume from A,
   another canary, and unchanged `show` evidence. Stop the events ctl and
   verify it releases its slot.
3. Stop the agent again and freeze alerts ctl after it reports disconnect.
   Start on the same state with a third boot id. Run B with no clients:
   the two bracketing status calls count themselves, with no intervening
   connection and one store but no publication. Check `list --since` A
   and `show`, then resume and require B once from A's checkpoint. Run C
   after replay; require one new live publication, list and show. The final
   stream and complete list must agree in order: three different process
   keys, alert ids and cited exec ids, each count one. Require canonical
   `c<decimal>` cursors in numeric order `0 < A < B < C`.
4. Restart once more and run the `LNX-EXEC-0001` and `LNX-EXEC-0008`
   scenarios. Require exactly one stored alert each, from the scenario's
   shell and program. No `LNX-C2`, `LNX-PERSIST` or first-seen scenario runs
   here. Loading the pack is not evidence that every rule fired.

The A, B and C checks require the packaged rule metadata, non-root Bash, parent
immediately before actor in lineage and one exact citation. Audit mode,
empty rule response, empty operator history and successful fixture exit
are checked; this is not a test of an enforcement backend. Kernel loss
counters are sampled live, not proof of complete capture. The shutdown
log must report a drained queue. Calls have a 3 s timeout, handshakes
10 s. The harness gets 80 s plus 32 s kill grace inside the runner's
120 s command limit. The initial sample also tracks 160 sleepers; a timeout
is not a successful cleanup check. Save the build and image
identities, signature result, PASS lines, counters and runner summary;
verify the run directory and VM are gone. No load or drop test here.

### live-alert.sh results (2026-12-16)

Both x86_64 KVM runs passed with the same locked release binaries
(`1d22aca`, code `e7ed495`, Rust 1.100.0, `require-exec-sensor`, no
test hooks) and harness `f67d1da`. The embedded object matched the
verified sensor byte for byte. Both guests checked `live.sha256` and
all ten staged files. SHA-256 values for this run:

- `syte-agent`: `cd692fd7dc5ca50b95f4575b88f06804dc01fbfb9c6ff15049fc30057484a070`
- `syte-ctl`: `efb4fe847906a9ad171ebf3dff60bb588558a912c6e1b828106ce373e515a93d`
- `exec-sensor`: `c5a94fde1e8314da5cc2f5988d0f3af5b8ffb31f464c017bd7f3b534f090a23b`
- `pack.manifest`: `c545050fb6b30aada245b31024834acea8953f917a5b9ab7b4984bb9e61a8647`
- `live-alert-json`: `2ae45244558bf0d22555797f36b46e8cd5ef32c6aaaeda999e49f2ccabeb1ff1`
- `live.sha256`: `b025f84be6d1fe23ca57e427b2349538599042f7589d5e0aeb047dbe19b74387`

The v3 inventory used then, distinct from the [source manifest](../../rules/pack.manifest),
matched in size and digest: `LNX-EXEC-0004.yaml`, `sensitive.yaml` and `system.yaml`.
Each start loaded one behavior rule, no local rules or overrides, with
all three hooks attached and the store available. The FIM files were
verified as pack content, not exercised as sensors.

The runner verified both signed vendor checksum files and pinned image
digests. Runner and wrapper exited 0 on each:

- Fedora Linux 45 Cloud, `7.2.11-300.fc45.x86_64`, 32 s; image SHA-256
  `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`.
- Rocky Linux 9.9, `5.14.0-741.22.1.el9_9.x86_64`, 30 s; image SHA-256
  `4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`.

Each guest produced three distinct count-one alerts. List, show and
alert tail agreed on the process keys, alert ids and cited execs. Each
lineage ended with the observed parent and Bash actor, matched by PID
and start time. The observed cursors below are positions, not alert ids
or a promise of consecutive numbers.

- **A (`c1`):** With the events client frozen, the alert arrived live
  and was listed and shown. Once resumed, the tap yielded exactly one
  matching exec; its whole event body equalled the stored citation.
  Fixture launch to observed alert took 210 ms on Fedora and 170 ms on
  Rocky. These times include fixture startup and polling. Neither is a
  p99 latency measurement.
- **Clean restart:** `alerts show` for A returned byte-identical JSON. Alert tail resumed
  from `c1`; event tail reported both boot ids and an unknown gap count,
  then received a fresh canary. Across both restarts the host id stayed
  fixed and each agent run had a new boot id.
- **B (`c4`):** After the second restart, B was stored with no connected
  client and zero live publications. Alert tail reconnected from `c1`
  and replayed B once. **C (`c6`)** arrived live after replay.

No sampled loss or store failure was observed. All six shutdowns drained
the queue with zero evicted, refused or left. Children were reaped,
guest state removed and no runner VM or private scratch remained.
The agent and ctl ran as root; only the benign empty-FIFO trigger ran
as a non-root user. This did not test admin-group access, high load,
desktop deployment or enforcement. A match is not a malware verdict.

## ioc-first-seen.sh

The pack rules `LNX-C2-0001` and `LNX-EXEC-0009` from kernel event to stored
alert, in one disposable guest with three agent runs. Kept apart from
`live-alert.sh`, whose fresh store is always learning and has no IP list, so
its exact alert counts stay valid. Needs `python3` with SQLite 3.37 or later in
the guest (`fedora`, `ubuntu2204`; not `rocky9`). Build the agent with `require-exec-sensor` as for `live-alert.sh`,
then, from the repository root:

```sh
sh scripts/vm-test.sh --accel kvm --check --boot-timeout 240 --timeout 240 fedora \
    "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/ioc-first-seen.sh tests/integration/exec-sensor-lib.sh \
    tests/scenarios/LNX-C2-0001.sh tests/scenarios/LNX-EXEC-0009.sh \
    rules/pack.manifest rules/behavior/*/*.yaml rules/fim/*.yaml \
    rules/ioc/*.ioc.txt rules/yara/*.yar \
    -- timeout --foreground -k 32 200 sh ioc-first-seen.sh --in-disposable-vm "$SHA"
```

1. Learning, no IP list: the connects raise nothing. With a temporary local
   list of `127.0.0.2` and a reload, a refused connect raises exactly one
   stored alert with the client's pid; `127.0.0.1` raises none. With the list
   removed, no more. New program paths raise nothing.
2. The agent is stopped and its own `first_seen` rows are moved 25 hours back
   in the database. The guest clock is not set and the agent has no hook for
   this. A new path then raises one alert for two runs, a learned path none.
3. After another restart the reported paths stay silent and a further new
   path raises one alert.

Limits: this shows the end of learning at a start, not while the agent runs
(agent unit tests). This fixture leaves the `net.accept` opt-in off; see
[network acceptance](#network-acceptance) for inbound connections.
The guest's own programs can raise `LNX-EXEC-0009` too; the
script counts them without failing.

## tcp-connect.sh

P2.2.1: outbound TCP connects as `net.connect` events, over loopback only.
Needs an agent built with `require-exec-sensor`, and in the guest kernel BTF,
100 Hz process ticks and `python3`.

```sh
sh scripts/vm-test.sh --timeout 180 rocky9 "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/tcp-connect.sh tests/integration/exec-sensor-lib.sh \
    -- sh tcp-connect.sh --in-disposable-vm "$SHA"
```

1. One client connects over IPv4, IPv6 and a mapped address, from a second
   thread, without blocking and to a closed port. Each attempt must give
   exactly one event, in order, with the client's process key and the peer.
   UDP and the accepting side give none.
2. With the agent stopped by SIGSTOP, 45000 connects overflow the connect
   share of the ring. The excess must be counted and no process record lost.

An event means an attempt, not a success.

## exec-ioc.sh

P3.3.3: executables of new processes against SHA-256 IOC lists. Needs an
agent with the embedded sensor, and in the guest overlayfs and executable
`/tmp` and `/var/tmp`. The listed files are copies of the guest's `sleep`
with random trailing bytes; no malware and no public indicator is used.

```sh
sh scripts/vm-test.sh --accel kvm fedora "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/exec-ioc.sh tests/integration/exec-sensor-lib.sh \
    -- timeout --foreground -k 32 120 sh exec-ioc.sh --in-disposable-vm
```

Listed files must raise a stored alert that cites their exec, and keep
running; an unlisted file raises nothing. An oversized file and one on
overlayfs are counted as not checked. 2000 short execs must all be accounted
for, a reload must swap the indicators, and the agent must stop cleanly.

## file-notify.sh

P2.1.1: the file sensor's events for direct children of `/etc/cron.d` and
`/etc/systemd/system`. Changes both directories and the fanotify queue limit
as guest root. Needs the disposable runner guest `testvm`, Python 3 and the
`fanotify` capability, but no eBPF object: a plain release build is enough.
`ENTRY` is a runner table entry.

```sh
sh scripts/vm-test.sh "$ENTRY" "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/exec-sensor-lib.sh tests/integration/file-notify.sh \
    -- sh file-notify.sh --in-disposable-vm
```

It checks writes, atomic replacement, moves in and out, deletion, a missing,
replaced and symlinked directory, and a queue overflow (`agent:queue-loss`).
On modern guests (kernel 5.17 or newer) the live shell's writable close
must carry its PID and start time, plus the direct child's device, inode and
full metadata. On legacy kernels the script reports the fallback and checks
available evidence. A symlink and deletes must never carry target identity.
Kernels without `FAN_RENAME` (before 5.17, unless backported) report a
rename's two ends instead of a pair; the script prints `rename_pairs` and
accepts both. No rule pack is loaded:
[file-alerts.sh](#file-alertssh) tests the `LNX-PERSIST` alerts.

## file-alerts.sh

P2.1.1: from file sensor events to stored `LNX-PERSIST-0001`,
`LNX-PERSIST-0002` and `LNX-PERSIST-0003` alerts, with the default v12 pack.
Changes `/etc` as guest root. Requires the disposable runner guest `testvm`,
no existing `/etc/ld.so.preload` (including dangling symlinks), `fanotify`
and the guest's `python3`, but no eBPF object: a release build is enough.
`ENTRY` is a runner table entry.

```sh
sh scripts/vm-test.sh "$ENTRY" "$B/syte-agent" "$B/syte-ctl" rules \
    tests/scenarios/LNX-PERSIST-0001.sh tests/scenarios/LNX-PERSIST-0002.sh \
    tests/scenarios/LNX-PERSIST-0003.sh \
    tests/integration/exec-sensor-lib.sh tests/integration/file-alerts.sh \
    -- sh file-alerts.sh --in-disposable-vm
```

It runs all three [scenarios](../scenarios/README.md), then creates, writes,
atomically replaces and deletes files in both directories. Each behavior
alert must cite the first event for its rule, actor lifetime (when proven)
and file ID (path if unknown). Counts and timestamps must match the event
stream for that key. Two writers kept alive through delivery must yield
separate alerts for the same inode on modern guests. Unknown actors remain
unattributed. The high severity preload alerts together cover create,
attribute change, writable close, delete, rename into the vacant path
(create without `FAN_RENAME`) and final delete. On modern guests the test
compares the preload and staging events to the scenario's live process key
and independent file metadata samples. Only the final unlink can race the
writer's exit. A similar sibling name must produce neither an event nor an
alert.
Existing files, reads, mode changes in the two directories and nested files
must raise none. After a clean stop and a restart on the same store, every
alert and cited event must be unchanged. Earlier pack v6 results on `rocky9`
and `fedora` cover only the original two scenarios, not this three-rule check.

## systemd-unit.sh

Installs the release `syte-agent` and `syte-ctl`, the unit
and the default `agent.toml` by hand (not via the installer), then checks as
root:

- `systemd-analyze verify` accepts the unit;
- (a) `systemctl start` returns after `READY=1` and the unit is active;
- (b) the ready line is in the journal at priority info;
- (c) state directory, host id, runtime directory and control socket
  with their owners and modes;
- (d) `syte-ctl status` as root prints the host id;
- (e) memory, tasks, watchdog, restart, descriptor and OOM settings are
  applied;
- (r) `systemctl reload` (P1.4.6): with a valid file it applies the new
  log level, the main pid and `NRestarts` stay, the unit stays active,
  the journal has the reload lines and `ctl status` counts the reload;
  with an invalid file `ctl config check` exits 8, `systemctl reload`
  still exits 0 (`ExecReload` only sends SIGHUP, so systemd cannot know
  the agent refused the file), the journal names the key and line, the
  status text says the reload failed, `ctl status` counts the failure
  and the agent keeps running on the old configuration; then the
  original file reloads;
- (f) after `kill -9` systemd restarts the agent and the new socket
  answers;
- (g) after `kill -STOP` the watchdog kills and restarts it;
- (h) an unknown config key: exit status 3, the unit is failed and not
  restarted, the journal names the key and line;
- (i) `systemctl stop`: exit status 0 in time, socket gone, and systemd's
  debug log shows `WATCHDOG=1` keep-alives and `STOPPING=1`;
- (j) `systemctl enable` creates the `multi-user.target` wants link; the
  unit is ordered after `basic.target`, before
  `systemd-user-sessions.service`, with no network ordering;
- (k) a minute idle with the watchdog active: no restart; CPU and memory
  from the cgroup.

Each check prints PASS or FAIL with its evidence; the script exits 1 if
any failed and always ends with the last 50 journal lines of the unit.
It does not reboot (the runner has one SSH session): a boot with nobody
logged in is P5.3.6's acceptance.

From the repository root, after a release build without the eBPF object
(check (a) expects the status text `running, 1 sensors`, the file sensor):

```sh
cargo build --release --locked -p syte-agent -p syte-ctl
B="${CARGO_TARGET_DIR:-target}/release"
sh scripts/vm-test.sh rocky9 "$B/syte-agent" "$B/syte-ctl" \
    packaging/syte-agent.service packaging/agent.toml \
    tests/integration/systemd-unit.sh -- sh systemd-unit.sh
```

About 110 s per entry with KVM, boot included. The binary needs glibc
2.34, so it runs on every matrix entry. Results of the first run
(2026-12-13): 13 PASS on all six entries, systemd 249 (Ubuntu 22.04) to
262 (Fedora 45); the watchdog restarted a stopped agent after 12 to 13 s
(10 s timeout plus the 2 s restart delay). With the reload checks
(P1.4.6, 2026-12-13): 16 PASS on rocky9 (systemd 252), ubuntu2204
(systemd 249) and fedora (systemd 262).

## exec-spike.sh

P1.1.1: checks that the object's SHA-256 equals the one passed from the
host and that `/sys/kernel/btf/vmlinux` is readable, then runs the
`exec_spike` example of `crates/sensor-linux`. It loads the `exec-spike`
eBPF object (`scripts/ebpf-build.sh`), attaches it to
`sched/sched_process_exec`, starts one `/usr/bin/sleep 2` as uid and gid
65534 (no shell) and checks that exec's record: shim read status, pid,
parent pid, real uid against the `Uid:` line of `/proc/<pid>/status`
(nonzero, no privilege), start time as the 10 ms process key against
`/proc/<pid>/stat`, and `comm`. A missing record, missing `/proc` data, a
malformed record or any ring drop fails. Read-only.

The object and the reader come from two different target directories on
disk, never from the repository: the eBPF build's (`CARGO_TARGET_DIR` of
`ebpf-build.sh`) and the host build's (AGENTS.md, Build and test). From the
repository root:

```sh
EBPF_DIR=<CARGO_TARGET_DIR used by scripts/ebpf-build.sh>
HOST_DIR="${CARGO_TARGET_DIR:?see AGENTS.md, Build and test}"
cargo build --release --locked -p syte-sensor-linux --features exec-spike --example exec_spike
OBJ="$EBPF_DIR/bpfel-unknown-none/release/exec-spike"
SHA=$(sha256sum "$OBJ" | cut -d' ' -f1)
sh scripts/vm-test.sh rocky9 "$OBJ" "$HOST_DIR/release/examples/exec_spike" \
    tests/integration/exec-spike.sh -- sh exec-spike.sh "$SHA"
```

P1.1.2 loads the same object, not a rebuild: compute `SHA` once and keep it
with the results.

Result of the first run (2026-12-15, branch commit 9be9925): rocky9, kernel
5.14.0-741.22.1.el9_9 (Rocky Linux 9.9), image sha256
`4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`
(`--pin`, signature good), KVM, `--check`, 17 s. Object
`e0d24baee9c15b46ae5f91a4c413fa13b125ca5d79fd1aec40b037a092c51bd9` (built
from 7134e90 with nightly-2026-11-01 and bpf-linker 0.13.0; four CO-RE
records in `sched_process_exec`), debug reader. The verifier accepted the
program, including the bpf-linker `memset` subprograms. One record read, no
malformed records, no drops; every check passed: read status 0, pid, parent
pid, uid 65534 (real uid of the child), start time 1261 ticks from
`start_boottime` 12614331133 ns, `comm` `sleep`. The loader warned
`weak version 'GLIBC_2.39' not found` (binary built on a newer glibc,
P5.3.5); harmless. Run it with `--cache` pointing at a task-only directory
holding a link to the verified image, so a checksum mismatch cannot replace
the shared cache.

Limits of this result: one kernel (the oldest of the matrix), one benign
exec, a debug reader; the drop counter was only seen at zero; uid is the
real uid, not the effective one. Correct values on a kernel whose
`task_struct` layout differs are P1.1.2's acceptance, with the same object.

P1.1.2 (2026-12-15): the same object and reader (SHA-256 checked before the
run) on fedora, kernel 7.2.11-300.fc45 (Fedora Linux 45), image sha256
`50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`
(`--pin`, signature good), KVM, `--check`, 18 s: one record, no malformed
records, no drops, all six checks passed. The four relocated
`task_struct` fields sit 72 bytes later in the Fedora kernel's BTF than in
the object's build-time BTF, so the reads were relocated. Details and
limits: [../../docs/research/2026-12-15-ebpf-core-kernel-matrix.md](../../docs/research/2026-12-15-ebpf-core-kernel-matrix.md).

## exec-sensor.sh

P1.3.1: the production process sensor end to end. Refuses to start
without `--in-disposable-vm` (before any side effect), then checks root
and kernel BTF. Runs the release agent (built with the
`require-exec-sensor` feature, `crates/agent` README, "Process sensor")
on a private configuration in a temp directory (state directory, control
socket, empty rule directories), checks that its startup line names the
expected object digest and that `sensor.process.attached` becomes 1,
starts `syte-ctl events tail --kind process.exec --json` and
proves the stream live before measuring: `control.subscribers` reaches
1 and a canary exec with a per-run marker shows up (both bounded). Then
it starts benign commands; every event is matched by its subject's
process key (the key that directly follows the event kind, never a bare
pid elsewhere in the line), plus the known parent and the per-run marker
where the process is gone:

- `/bin/sleep 57` (stdin `/dev/null`, stdout and stderr a file): key,
  parent key, the four uids, name, session id, has-terminal value, argv
  and stdio `other`/`file`/`file` against `/proc`. The exe's path,
  `stat` device and inode and backing filesystem (`findmnt`) are
  printed; the event's `exe_id` and `exe` are compared with them: equal
  is PASS, an exe path left out or a device number that differs from
  `st_dev` with the same inode is GAP (documented limits), any other
  value is FAIL (wrong attribution).
- `/bin/true <marker>`, which exits at once: an event with this script
  as parent, its argv and name; an exe path, if any, must be
  `/bin/true`'s (absent is expected).
- `/bin/sleep` with stdin from a pipe: stdin `pipe`.
- `sh -c 'exec /bin/sleep 59'`: exactly two events with one key, the
  first the shell (argv, name, exe path the resolved shell or absent),
  the second sleep (argv, name, exe path the running exe or absent).
- `/bin/true <marker> <9000 bytes>`: argv cut and flagged, the marker
  kept.

Then `sensor.process.records.malformed`, `records.no_key`,
`lost.ring`, `lost.assembly` and `shutdown.backlog_unknown` must be
0 (all counters are printed). Every wait is bounded; every background
process is recorded as it starts and stopped and reaped on every path,
and the temp directory is removed. Only children not yet reaped are
ever signalled (an unreaped child keeps its pid), and a child leaves the
list in the step that reaps it, so no signal can reach a reused pid. Exit status: 0 all PASS, 3 only GAPs,
1 any FAIL or failed precondition, 2 usage. A GAP is not a pass.

The matching helpers are in `exec-sensor-lib.sh`;
`sh tests/integration/exec-sensor-lib-test.sh` checks them on
hand-written lines (a pid that is only a parent, another kind, a reused
pid, a wrong parent start, a wrong exe, a missing exe, cut argument
lists) and needs no agent, root or kernel.

`exec-sensor-mismatch.sh` (same disposable guest, before or after the run
above) is the negative check of the object/reader match: an agent built
with the current reader and an exec-sensor object of record layout
version 1 must start, refuse the object before attaching (the log names
both record sizes), show `sensor.process.attached` 0 with `built_in` 1,
record the process sensor as failed and store exactly one
`agent:sensor-failed` alert (`ctl alerts list --json`). A startup that
fails for any other reason is a FAIL. The agent is a test-only build,
never shipped, in its own target directory:

```sh
SYTE_EXEC_SENSOR_OBJECT=<version-1 object> \
SYTE_EXEC_SENSOR_SHA256=<its SHA-256> \
CARGO_TARGET_DIR=<separate target> \
    cargo build --release --locked -p syte-agent --features require-exec-sensor
cp <separate target>/release/syte-agent <dir>/syte-agent-mismatch
sh scripts/vm-test.sh rocky9 <dir>/syte-agent-mismatch "$B/syte-ctl" \
    tests/integration/exec-sensor-mismatch.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-mismatch.sh --in-disposable-vm <version-1 object SHA-256>
```

Not covered here: sockets on stdio and a non-root exec
(`exec-sensor-context.sh` below),
btrfs or overlayfs layouts the guest image does not have (no disk or
mount is changed), drops under load (P1.5.1).

From the repository root, with the object built and its SHA-256 recorded
(`crates/sensor-linux-ebpf` README):

```sh
OBJ=<exec-sensor object from scripts/ebpf-build.sh exec-sensor>
SHA=$(sha256sum "$OBJ" | cut -d' ' -f1)
SYTE_EXEC_SENSOR_OBJECT="$OBJ" SYTE_EXEC_SENSOR_SHA256="$SHA" \
    cargo build --release --locked -p syte-agent --features require-exec-sensor
cargo build --release --locked -p syte-ctl
B="${CARGO_TARGET_DIR:?see AGENTS.md, Build and test}/release"
sh scripts/vm-test.sh rocky9 "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/exec-sensor.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor.sh --in-disposable-vm "$SHA"
```

Repeat on `fedora` with the same binaries. Record with the results the
git revision and working diff the binaries were built from, the object
and binary SHA-256 values and the image identities.

### exec-sensor.sh results (2026-12-15)

Production sensor: the exec-sensor object embedded in the release agent,
not the P1.1.1 spike object or its example reader (`exec-spike.sh`
above). Record layout version 2, binaries built from clean branch commit
03b7a03 (`--locked --offline`, rustc 1.100.0), harness from f7b86fc
(`exec-sensor.sh` sha256 `5ebd481b…3d341`, `exec-sensor-lib.sh`
`ac44b1c4…a8a4a`): object `d1ab906d6cf7c0f247461dda5080ab30f998bc510c9dfad9080549d107766540`,
agent (`require-exec-sensor`) `896b53c49bec1ff22c929489224195f801ca5d26f7309a3af555a4411950ef82`,
ctl `8c46eb7e5613211507c547add78af11dadfdc07ef8fe72908bffc905654e772d`.
One run per entry, KVM, `--check`, `--pin` (signature good), task-only
image cache, 19 to 21 s each, no leftover run directory or QEMU process.

- fedora, kernel 7.2.11-300.fc45, image `50bdc5e7…2ad0`, root btrfs
  `/dev/vda3[/root]` (the image's default subvolume layout): exit 0, 0
  FAIL, 0 GAP. `exe_id` 35:3573 equals `stat` of the running
  `/usr/bin/sleep`; exe path present; the re-exec's paths are
  `/usr/bin/bash` then `/usr/bin/sleep`. Process sensor 119 seen, 119
  sent, 0 dropped; `records.malformed`, `records.no_key`, `lost.ring`,
  `lost.assembly`, `shutdown.detach_failed`, `shutdown.backlog_unknown`
  all 0; `exe.enriched` 114, `exe.gone` 5, `exe.id_unverified` and
  `exe.volume_unverified` 0. Shutdown: 135 events accepted and consumed,
  0 evicted.
- rocky9, kernel 5.14.0-741.22.1.el9_9, image `4f88f420…d50e` (hash
  unchanged after the run), root xfs `/dev/vda4`: exit 0, 0 FAIL, 0 GAP.
  `exe_id` 64516:8529043 equals `stat`; exe path present. 238 seen and
  sent, the same loss counters 0; `exe.enriched` 235, `exe.gone` 3,
  `exe.id_unverified` 0. Shutdown: 252 accepted and consumed. In the same
  guest `exec-sensor-mismatch.sh` exited 0: a test-only agent
  (`3036e62c…666e`, never shipped) with the layout version 1 object
  `97216ffd…982f` refused it before attaching (largest record 12736
  bytes, version 2 needs 12744), `attached` 0, `built_in` 1, one stored
  `agent:sensor-failed` alert.

Earlier reference, layout version 1 (agent `4fca59f9…579f` from
c1ce4e6, object `97216ffd…982f`, harness 6a317dd): rocky9 exit 0;
fedora exit 3 (0 FAIL, 4 GAP). On that btrfs root the record carried the
superblock device (`exe_id` 33:3573, `stat` 35:3573), so the reader
added no exe path to any event (`exe.enriched` 0,
`exe.volume_unverified` 115, `exe.gone` 5). Kernel facts and loss
counters were already right. Version 2 reads the subvolume's device and
closes that gap for this layout only.

Limits of these results: one run per entry, two kernels, only the
images' own filesystems (Fedora btrfs root subvolume, Rocky xfs); the
loss counters were only seen at 0 (no load or drop test, P1.5.1); no
socket on a standard stream, no overlayfs, network, FUSE or modular
btrfs filesystem, no same-inode different-volume case; the verifier log
was not kept and the event was not compared with the startup snapshot's
file id; whether Rocky's BTF lacks the btrfs types (the guarded read
unused) was not checked, only that the object loaded and attached; the
mismatch check ran on rocky9 only. Idle cost, a non-root exec and a
unix socket on stdin: "exec-sensor-idle.sh and exec-sensor-context.sh
results" below. The release binaries hold cargo registry paths
in panic locations: VM test artifacts, not release candidates. This is
audit-only exec telemetry: no fork or exit events (P1.3.2), no rule
evaluated on these events here, nothing blocked; it is not full
protection.

## namespace-readiness.sh

P1.4.10: use the same release binaries and embedded object digest as
`exec-sensor.sh` above (`B` and `SHA`). Run only in a disposable guest
as root. Requires `systemd-detect-virt --vm` to recognize the VM, kernel
BTF and permission to attach the sensor, GNU `timeout`, and kernel and
`unshare` support for PID and time namespaces, `--fork`, `--kill-child`
and `--mount-proc`. Missing support fails the run; no case is skipped.

```sh
sh scripts/vm-test.sh --check --timeout 120 fedora "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/namespace-readiness.sh tests/integration/exec-sensor-lib.sh \
    -- sh namespace-readiness.sh --in-disposable-vm "$SHA"
```

The initial guest start must log the expected object digest, report
`namespace.pid.initial` and `namespace.time.initial` available and attach
the process sensor. Two independent starts change one namespace each:
PID (with private `/proc`) or time (no clock offset needed). Each must
report only the changed capability missing, log the matching namespace
inode as the reason for not starting the sensor, store an
`agent:sensor-failed` alert and show `sensor.process.attached` 0. All
three require `sensor.process.built_in` 1, a working `ctl status` from
the same namespaces, private state and socket, and a clean SIGTERM exit
with the socket removed. Control calls and polling are bounded; the
runner limits the whole command. This does not test a peer outside the
agent's PID namespace.

### namespace-readiness.sh results (2026-12-15)

Clean ed153d1, release (`--locked --offline`, rustc 1.100.0), agent
(`require-exec-sensor`) `c2b0d2ac…f2cc`, ctl `7506f23d…4068`. Both
SHA-256 values matched in the guest. The agent embedded the same v2
object `d1ab906d…6540` byte for byte. One Fedora 45 KVM guest, kernel
`7.2.11-300.fc45.x86_64`, `--check --boot-timeout 60 --timeout 45`,
`--pin 50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`:
signature good, cached image unchanged, runner exit 0 in 18 s. No QEMU
process or run directory remained.

- Initial: both capabilities available, `attached` 1, 9 events accepted
  and consumed, none evicted or refused.
- Child PID: only `namespace.pid.initial` missing, `attached` 0.
- Child time: only `namespace.time.initial` missing, `attached` 0.

Both degraded starts logged the matching namespace inode and stored
`agent:sensor-failed`. All three reported `built_in` 1, answered
same-namespace `ctl status` as root and exited 0 on SIGTERM with the
socket removed. No test of a peer outside the PID namespace.

## capability-probe.sh

P1.4.3: use the same release binaries and embedded object digest as
`exec-sensor.sh` above (`B` and `SHA`). Run only in a disposable guest
as root. Requires `systemd-detect-virt --vm` to recognize the VM, kernel
BTF, permission to attach the sensor, GNU `find` and `timeout`, `sha256sum`
and `unshare --mount`. Transfer the matching `rules` directory. Pass the
SHA-256 of `rules/pack.manifest` separately from the trusted host checkout,
not from the guest copy or the portable bundle's `release.manifest`.

```sh
PACK_SHA=$(sha256sum <rules/pack.manifest | cut -d' ' -f1)
sh scripts/vm-test.sh --check --timeout 120 fedora "$B/syte-agent" "$B/syte-ctl" \
    rules tests/integration/capability-probe.sh tests/integration/exec-sensor-lib.sh \
    -- sh capability-probe.sh --in-disposable-vm "$SHA" "$PACK_SHA"
```

Both starts check the private pack copy against `PACK_SHA` and require
pack v12, 13 behavior rules, 311 IOC hashes and 67 YARA definitions, of
which 56 are public. The first start must log the capability probe and the
expected object digest and attach the process sensor. A scan of a generated,
never-executed test file must return 13 and `alerts list` must show the stored
`yara:syte-test:eicar_test_file` match. Expect `health ok` after the write,
with `namespace.pid.initial`, `namespace.time.initial`, `kernel.btf` and
`bpf.ring_buffer` available and required. The second start runs in a
private mount namespace with a tmpfs over `/sys/kernel/btf`, so only BTF
is missing. It must not start the sensor, log `kernel.btf` as the reason,
store `agent:sensor-failed`, and show `kernel.btf unavailable required`,
`health degraded` and `required capability kernel.btf unavailable`. Both
report `fanotify` available and required, and `bpf.lsm`, `cgroup.v2` and
`systemd` in either state, never required. Both need `sensor.process.built_in` 1 and stop cleanly on
SIGTERM. A missing ring buffer is not reproduced.

### capability-probe.sh results (2026-12-18)

Release agent (`require-exec-sensor`) and ctl built from the P1.4.3
branch with embedded object `649efc27…7a87`. One Fedora 45 KVM guest,
kernel `7.2.11-300.fc45.x86_64`, `--check --boot-timeout 120 --timeout
120`, pinned image `50bdc5e7…2ad0`: runner exit 0 in 18 s.

- With BTF: all six host capabilities available, `health ok`,
  `attached` 1, clean stop.
- BTF hidden: `kernel.btf unavailable required` (`no
  /sys/kernel/btf/vmlinux`), the sensor not started, `agent:sensor-failed`
  stored, `health degraded` with `process.exec not covered
  (sensor.process.attached 0)` and `required capability kernel.btf
  unavailable`, clean stop.

## core-performance.sh

P1.5.1, P1.5.8: [method, results and limits](../../docs/research/2026-12-18-core-performance.md).
Manual measurement, not a CI timing gate. Start on the host in a clean
worktree. Follow [the VM guide](../README.md#automated-runner) and the
[eBPF build prerequisites](../../crates/sensor-linux-ebpf/README.md).
Use a dedicated absolute `CARGO_TARGET_DIR` on disk as in `AGENTS.md`.
Allow several minutes per entry. Run one at a time on an otherwise quiet
host, with network access for verified images and guest packages.

```sh
set -eu
: "${CARGO_TARGET_DIR:?}" "${LIBBPF_INCLUDE:?}"
sh scripts/ebpf-build.sh exec-sensor
obj="$CARGO_TARGET_DIR/bpfel-unknown-none/release/exec-sensor"
sha=$(sha256sum <"$obj" | cut -d' ' -f1)
SYTE_EXEC_SENSOR_OBJECT="$obj" SYTE_EXEC_SENSOR_SHA256="$sha" \
    cargo build --release --locked -p syte-agent --features require-exec-sensor
cargo build --release --locked -p syte-ctl --bin syte-ctl
(
    VM_TEST_CACHE=$(mktemp -d)
    export VM_TEST_CACHE
    trap 'rm -rf "$VM_TEST_CACHE"' EXIT
    sh tests/integration/core-performance.sh rocky9
    sh tests/integration/core-performance.sh fedora
)
```

The wrapper pins both images by digest and forces KVM. If an image changes,
verify it independently before updating the pin. Only **inside the disposable
guest**, it installs the distribution's Rust compiler and Make, then runs
`core-performance.py` with the guest's Python 3.9+ standard library. The
harness checks root, VM, BTF, object digest, pack, store and three hook
attachments. It expects pack v12. Do not run the Python file directly.

Both `scan` and `padded` require exactly one clean `scan_file` for the
32 MiB `zeros.sh` with IOC and YARA both `checked`, then a complete `scan`
summary: one clean file, 311 hashes, 67 YARA definitions, no matches, skips,
timeouts, queued or dropped findings, and no stop reason.

Keep the runner summary, versions, hashes, `window` markers and JSON lines
outside the repository. Use only complete runs (`result=exit:0`); check the
reported `loss`, refresh errors, stale and repeated samples, and gaps even
on success. `off` is the no-daemon build baseline; `alone` and `refresh`
differ by the extra five-second status and observations requests. The final
`padded` probe uses a temporary enlarged pack, not the shipping rules alone.

## exec-sensor-idle.sh

P1.3.1: idle CPU and memory of the same release agent with the process
sensor attached, by the method of `systemd-unit.sh` check (k) (P5.3.1):
settle 5 s, one window (default 60 s, 10 to 120), memory after it. No
load or exec flood. Like `exec-sensor.sh` it refuses to start without
`--in-disposable-vm` (before any side effect), checks root, kernel BTF
and `/proc/<pid>/schedstat`, runs the agent on a private configuration
in a temp directory (state, socket, empty rule directories), checks the
embedded object's digest and waits (bounded) for
all three process hooks through `ctl status` (P1.3.2). Inside the window the
script runs only `sleep`: no ctl request and no events subscriber; its
samples use shell builtins only, so they start no process.

It prints two CPU measures over wall time from `/proc/uptime`: the sum
of the live agent threads' on-CPU time (`/proc/<pid>/task/*/schedstat`,
ns) and the process-wide utime plus stime of `/proc/<pid>/stat` (clock
ticks, threads that exited included), with the tick length from the
kernel's `AT_CLKTCK` (must equal `getconf CLK_TCK`); the thread list
(tid and start time) at both ends; `VmRSS`, `VmHWM`, `RssAnon`,
`RssFile`, `RssShmem` (KiB), thread count and load averages. The
process sensor's seen count and rate between status reads now include
fork and exit as well as exec, including the script's own activity.
Checks: numeric counters, wall above 0 and neither CPU delta negative;
the same threads (tid and start time) before and after; both measures
agree within 3 clock ticks (utime and stime truncated to whole ticks at
both samples, and a running thread's schedstat up to one tick stale); CPU
under 1 % of one core by both measures and `VmRSS` under 150 MB
(150 000 000 bytes, 146 484 KiB) (docs/PLAN.md section 8),
`control.requests.served` grows by at most 2 and `control.subscribers`
stays 0. The shared coverage and loss checks below run on both status
reads and again after two seconds for kernel counter sampling. Exit
status 0 all passed, 1 any failed or a failed precondition, 2 usage.
The agent is stopped and reaped and the temp directory removed on every
path.

```sh
sh scripts/vm-test.sh --timeout 150 rocky9 "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/exec-sensor-idle.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-idle.sh --in-disposable-vm "$SHA"
```

Not covered: cost under exec load and drops (P1.5.1), the agent under
its systemd unit (cgroup accounting, watchdog), desktop guests with
more background activity. One window on an idle cloud guest is one
sample, not a budget proof.

## exec-sensor-lifecycle.sh

P1.3.2: use the release agent, ctl and embedded object digest (`B` and
`SHA`) from `exec-sensor.sh` above, with all three hooks. Run on `rocky9`
and `fedora` with the same binaries. Both the lifecycle and idle scripts
require `--in-disposable-vm` and `systemd-detect-virt --vm`.

```sh
cargo build --release --locked -p syte-sensor-linux --example exec_lifecycle &&
sh scripts/vm-test.sh --check --timeout 120 rocky9 "$B/syte-agent" "$B/syte-ctl" \
    "$B/examples/exec_lifecycle" \
    tests/integration/exec-sensor-lifecycle.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-lifecycle.sh --in-disposable-vm "$SHA"
```

The private audit agent must report the expected digest. One unfiltered
`events tail --json` subscription must receive a marked canary. The
std-only helper joins one worker, runs a marked `/bin/true`, reads the
child's start ticks **before** reaping it and reports the worker tid,
child pid, ticks and wait code. It waits up to 30 s for release. On that
same stream the harness requires, in order:

1. Fork and marked exec of the helper, then fork, marked exec and exit
   of the child (wait code 0). Both fork creators, children, exec
   subjects and parents must match full `/proc` keys. No worker fork
   or death and no helper death while the helper is still alive.
2. After release, exactly one helper exit matching the shell's wait
   code (37), then another marked exec as a drain barrier. Stream stderr
   must be empty. The guest-wide deltas must show at least two accepted
   forks and exits and one filtered thread creation and exit. Counts
   alone cannot attribute these to the helper. Kernel counters are sampled
   once per second.

Both harnesses check all three attachment gauges and require no reported
attach errors, malformed, unknown, missing-key or undecidable last-thread
records, assembly or ring loss, counter read failures, process drops,
queue refusals or evictions, or stream loss. These are live checks, not a
measurement of shutdown losses or kernel-skipped hook invocations.
`sh tests/integration/exec-sensor-lib-test.sh` exercises the trace and
counter comparisons without a guest, including wrong order, pid reuse,
worker events, early or duplicate exits and stale thread counts.

## exec-sensor-partial.sh

P1.3.2: build a separate test agent with the **current reader** and the
archived exec-only v2 object from the P1.3.1 results above. Its exec
layout matches, unlike the v1 object in `exec-sensor-mismatch.sh`. Do not
ship this build. Use the normal current release ctl (`B` above), a
separate target directory and the pinned object digest:

```sh
PARTIAL_SHA=d1ab906d6cf7c0f247461dda5080ab30f998bc510c9dfad9080549d107766540
SYTE_EXEC_SENSOR_OBJECT="${V2_OBJ:?path to archived exec-only object}" \
SYTE_EXEC_SENSOR_SHA256="$PARTIAL_SHA" \
CARGO_TARGET_DIR="${PARTIAL_DIR:?separate target directory}" \
    cargo build --release --locked -p syte-agent --features require-exec-sensor &&
cp "$PARTIAL_DIR/release/syte-agent" "$PARTIAL_DIR/syte-agent-partial" &&
sh scripts/vm-test.sh --check --timeout 120 rocky9 "$PARTIAL_DIR/syte-agent-partial" \
    "$B/syte-ctl" tests/integration/exec-sensor-partial.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-partial.sh --in-disposable-vm "$PARTIAL_SHA"
```

The disposable guest must report the pinned digest and the missing
`LIFECYCLE_COUNTS` map for both hooks. The private audit agent must store
`agent:sensor-failed` (`ctl alerts list --json`). After `ctl status` shows
one subscriber, the exec stream must deliver a marked `/bin/true` with
the child's subject pid, the script's key as parent and the expected argv.
Before and after, `sensor.process.built_in` and `sensor.process.attached`
must be 1; fork and exit must each show `attached` 0 and `attach_failed` 1.
This checks both hooks missing together, not a verifier rejection or an
isolated hook failure. Single-hook failures have reader unit coverage.

### Process lifecycle and exec regression results (2026-12-15)

P1.3.2: same release agent and ctl from 5981057 on both distributions.
The guests verified the artifact manifests and hashed the embedded
objects. SHA-256:

- Agent `145cc0301e8b4659dbc81610aac90ee57c9e3fdf6547fe57fcf1a55b08b568d4`,
  object `c5a94fde1e8314da5cc2f5988d0f3af5b8ffb31f464c017bd7f3b534f090a23b`.
- Partial agent `086eb6726972c571a12ccd05c643a6c58bdb61109903a2c29f17aae0823cd625`,
  exec-only object `d1ab906d…6540` (`PARTIAL_SHA` above).
- ctl `7506f23dc66d910f9d471c5f32470e0019f95fa199c2cea164d4d9466fe44068`,
  `exec_context` `e420c59793c777b4c1f62d8b811e12183355c322d4bc4cac4ad5777e5ba3f480`,
  `exec_lifecycle` `deb576f57f31cbb416855e518fb7d6c43df5072401d223c4f0f1567b437eaea1`.

Three x86_64 KVM guests (2 vCPUs, `--check --pin`, signed checksums
verified); every script and runner exited 0. One 30 s idle sample per
image after settling, CPU by live-thread schedstat as a share of one
core, `VmRSS` after the window:

- Fedora 45, `7.2.11-300.fc45`, image
  `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`:
  exec and context at 5981057 (22 s); idle, lifecycle and partial at
  55180ac (61 s). Idle 6.728 ms (0.0224 %), 1 process tick, 22332 KiB.
- Rocky 9.9, `5.14.0-741.22.1.el9_9`, image
  `4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`:
  all five at 55180ac (67 s). Idle 7.160 ms (0.0239 %), 0 process
  ticks, 21180 KiB. The loader warned that weak version `GLIBC_2.39`
  was missing for `exec_lifecycle`; the helper ran and returned 37.

Both: all three hooks attached with the normal agent. Exec had 0 GAPs;
non-root, Unix socket and `/dev/fd/3` context checks passed. The ordered
stream matched the helper and short-lived child keys and wait codes
(37 and 0), with no worker event or early helper death. Both filtered
thread counts rose by one guest-wide. With the partial agent both hooks
reported missing `LIFECYCLE_COUNTS`, health was stored and the marked
exec arrived. No isolated hook failure, verifier rejection or v1 mismatch
was exercised in these runs.

Idle activity grew for all three kinds across both sampling intervals.
No loss showed in the idle or lifecycle samples. Process ticks are 10 ms;
zero ticks does not mean zero CPU. These are short whole-agent idle
samples, not incremental hook costs, stress or drop tests (P1.5.1).
The trace did not test racing final exits or a non-leader dying last.

## exec-sensor-context.sh

P1.3.1: execution context `exec-sensor.sh` does not cover, with the
same release agent and the same opt-in, preconditions, private
configuration, digest and attach checks, live-stream canary and bounded
cleanup. Two benign `sleep` processes are started through the std-only
test helper `exec_context` (`crates/sensor-linux/examples/exec_context.rs`),
which execs in place, so each has exactly two events under the subject
key from `/proc` (the helper's, then sleep's), both with the script as
parent:

- `exec_context --uid 65534 --gid 65534 -- /bin/sleep 61`: `/proc`
  must show all eight ids 65534 (else the setup failed); the sleep
  event's full `creds` (four uids, four gids) must equal `/proc`, the
  helper's event the script's own (root) ids; stdio
  `other`/`file`/`file`. `Groups:` is printed.
- `exec_context --stdin-unix-socket -- /bin/sleep 62`: stdin is one end
  of a fresh socketpair (the other end closes at the exec; no network,
  no remote endpoint, no shell on the socket, nothing read or written).
  `/proc/<pid>/fd/0` must be a socket inode listed in `/proc/net/unix`;
  the sleep event's stdio must be `unix_socket`/`file`/`file`, the
  helper's event must not show a socket on stdin, and credentials must
  equal `/proc`.
- `exec_context --exec-fd -- /usr/bin/sleep 63`: the helper opens the
  installed `/usr/bin/sleep` (the only program `--exec-fd` accepts,
  fixed in the helper) and execs the open file through its descriptor
  link `/dev/fd/<n>`, `argv[0]` `/usr/bin/sleep`. `/proc/<pid>/comm`
  must be a number `<n>` (the kernel names the task after the last part
  of the exec'd path); else the helper's output (first 2 KiB) is printed.
  Separate checks: `/proc/<pid>/exe` is `readlink -f /usr/bin/sleep`;
  its `stat` `st_dev:st_ino` equals that file's; descriptor `<n>` is
  closed (close-on-exec); the descriptor set equals the control's (the
  non-root sleep, same redirections, no `--exec-fd`), so nothing beyond
  the inherited set leaked; and, as before, only 0 to 2 are open. The
  process's start time is read before and after the `/proc` readings; a
  change fails. The sleep event's `exe_id` must equal
  `stat -L -c %d:%i /usr/bin/sleep`, its argv `/usr/bin/sleep 63`, its
  name `<n>`, credentials `/proc`, stdio `other`/`file`/`file`. A
  wrong exe path fails; an absent one is printed as `NOTE` (enrichment
  may skip it). The exec'd file name `/dev/fd/<n>` is decoded by the
  sensor (`ExecFacts::filename`) but not in the wire event, so the
  harness checks only its last part, through the name. This is the path
  form of `fexecve` (the `execve` system call), not
  `execveat(AT_EMPTY_PATH)`, which this case does not test.

Then the same loss counters as `exec-sensor.sh`, plus
`shutdown.detach_failed`, must be 0. Exit status
0 all PASS, 1 any FAIL or failed precondition, 2 usage. Not covered: a
TCP socket on stdio (needs a network peer), set-user-id executables,
capabilities, user namespaces, `execveat(AT_EMPTY_PATH)` and fileless
(memory file) executables (P2.3.2), and the startup snapshot's file id
(`ctl` has no view of the startup snapshot).

```sh
cargo build --release --locked -p syte-sensor-linux --example exec_context
sh scripts/vm-test.sh rocky9 "$B/syte-agent" "$B/syte-ctl" \
    "$B/examples/exec_context" \
    tests/integration/exec-sensor-context.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-context.sh --in-disposable-vm "$SHA"
```

### exec-sensor-idle.sh and exec-sensor-context.sh results (2026-12-15)

Same release binaries as "exec-sensor.sh results" (clean 03b7a03,
object `d1ab906d…6540`, agent `896b53c4…ef82`, ctl `8c46eb7e…772d`),
plus the `exec_context` example (release, `--locked --offline`, sha256
`7c40d2b593e8cb2c25ca95a4bf16039c0ba10365c60ec9a776fffafc47a91e87`,
source unchanged since e297d77). Scripts taken from branch commit
9bc8feb by `git show` and compared byte for byte (`exec-sensor-idle.sh`
`5be9c309…cc37`, `exec-sensor-context.sh` `82642478…ef0f`,
`exec-sensor-lib.sh` `ac44b1c4…a8a4a`); every hash checked before the
run. One run per entry, one guest each: a temporary wrapper (not
committed) required `getconf CLK_TCK` 100, ran
`exec-sensor-idle.sh --in-disposable-vm <object sha256> 30`, then
`exec-sensor-context.sh`, and recorded each exit status. Runner:
`scripts/vm-test.sh --accel kvm --check --pin <image sha256>
--boot-timeout 60 --timeout 110`, under `nice -n 15`, `ionice -c 3`
and an outer 270 s timeout; signature good, the cached image's hash the
same before and after, no download, 54 and 55 s, no leftover run
directory or QEMU process. Guests: 2 vCPUs, idle cloud images, agent
started by the scripts as root (not under its systemd unit).

Idle window, 30 s each (wall from `/proc/uptime`), after 5 s settle:

- rocky9, kernel 5.14.0-741.22.1.el9_9: exit 0, 0 FAIL. CPU 7.280 ms
  schedstat (0.0243 % of one core), 1 tick (10 ms) utime+stime
  (0.0333 %); `VmRSS` 20984 KiB, `VmHWM` 28412 KiB (`RssAnon` 4704,
  `RssFile` 16280); 6 threads, same tid and start time at both ends;
  3 execs in the window (0.10 per second), `control.requests.served` 2
  to 3, no subscriber; malformed, no-key, ring and assembly losses 0.
- fedora, kernel 7.2.11-300.fc45: exit 0, 0 FAIL. CPU 7.418 ms
  schedstat (0.0247 %), 1 tick utime+stime (0.0333 %); `VmRSS`
  22296 KiB, `VmHWM` 34792 KiB (`RssAnon` 5372, `RssFile` 16892);
  6 threads, same at both ends; 3 execs in the window; the same counters
  0.

Context, both entries exit 0, 0 FAIL: `exec_context --uid 65534 --gid
65534` gave two events under the `/proc` key, the `sleep` event's
eight ids 65534 equal to `/proc`, the helper's the script's root ids,
stdio `other`/`file`/`file`; `--stdin-unix-socket` gave
`unix_socket` on stdin for `sleep` (`/proc/<pid>/fd/0` listed in
`/proc/net/unix`) and no socket on the helper's event. Malformed,
no-key, ring, assembly, `shutdown.detach_failed` and
`shutdown.backlog_unknown` 0. On fedora the non-root helper's event
(pid 1409, `exe_id` 53:266) had no exe path, while the unix-socket
helper's had one; the run's counters showed `exe.changed` 1,
`exe.gone` 2, `superseded` 0, `busy` 0. A plausible cause: the
helper had already exec'd `sleep` when the reader read
`/proc/1409/exe`, so the identity differed and the path was dropped.
Not proven: the counters are totals over the run and the reason is not
recorded per event, so the one `exe.changed` cannot be tied to that
event. The event kept its kernel facts and the check does not require
the path.

Limits: two 30 s samples on idle 2-vCPU KVM guests are a sanity check
against the docs/PLAN.md section 8 idle budgets, not a budget proof and
not load validation: no exec flood, no drop or backpressure test, no
desktop guest, no systemd cgroup accounting (P1.5.1 and later). At
`CLK_TCK` 100 one tick is 0.033 % of one core over 30 s, so the
utime+stime figure is at its resolution limit; schedstat covers live
threads only (the thread set did not change). `VmRSS` is read once,
after the window. The non-root case is the exec'd subject; `ctl` ran as
root (control socket 0600 without the `syte` group). The unix
socket is one end of a local socketpair; a TCP socket on stdio, set-uid
files, capabilities and user namespaces were not covered. On rocky9 the
idle run's stderr had one `grep: …/agent.log: No such file or
directory`: the ready poll ran before the background job's redirect
created the log (the poll retried and passed). The scripts now create
the log before starting the agent; that change was checked with
`sh -n`, `dash -n` and `bash --posix -n` only, not rerun in a guest.
The `--exec-fd` case was added after these runs; see the rerun below.

### exec-sensor-context.sh rerun with --exec-fd (2026-12-15)

Clean 8995562, no code change since the build: release agent
(`--features require-exec-sensor`, `--locked --offline`, rustc 1.100.0)
`266b0538…6b96` embedding object `d1ab906d…6540` byte-exact (no
test-hook strings, max `GLIBC_2.34`), ctl `22f3e0c5…7d93`,
`exec_context` `e420c597…f480`; `exec-sensor-context.sh`
`947662be…49eb` and `exec-sensor-lib.sh` `ac44b1c4…a8a4a` equal to
HEAD. One run per entry: `scripts/vm-test.sh --accel kvm --check --pin
<image sha256> --boot-timeout 60 --timeout 45` under `nice -n 15`,
`ionice -c 3` and an outer 180 s timeout; signature good, cached image
hash the same before and after, no download, 20 s each, no leftover run
directory or QEMU process, runner stderr without the earlier `agent.log`
race line.

- rocky9, kernel 5.14.0-741.22.1.el9_9: exit 0, 0 FAIL.
- fedora, kernel 7.2.11-300.fc45: exit 0, 0 FAIL.

Both: the non-root and unix-socket cases passed as before. `--exec-fd`:
`/proc/<pid>/comm` `3`, descriptor 3 closed at the exec, descriptors
0 1 2 equal to the control's, `/proc/<pid>/exe` `/usr/bin/sleep` with
stat id equal to the file's (rocky9 `64516:8529043` on xfs, fedora
`35:3573` on btrfs). The sleep event's `exe_id` equalled that stat id,
its exe path was `/usr/bin/sleep`, its name `3` (the last part of the
exec'd path `/dev/fd/3`, not the program's name), credentials equal to
`/proc`, stdio `other`/`file`/`file`. The helper's own events carry
the name `exec_context`; name and exe path are separate facts and the
checks keep them apart. Counters: malformed, no-key, ring, assembly,
`shutdown.detach_failed` and `shutdown.backlog_unknown` 0 in the printed
status of both runs; `exe.enriched` 260 of 260 (rocky9) and 137 of 138
with `exe.gone` 1 (fedora), `exe.changed` 0. The scripted check of
`shutdown.detach_failed` was added after these runs (it was printed,
not checked); it has run only through `sh -n`. The counters are read
while the agent runs, so the shutdown counters cover no stop.

Limits: this is the path form of `fexecve` (an `execve` of
`/dev/fd/<n>`), not `execveat(AT_EMPTY_PATH)`, which stays untested.
The wire event has no exec'd file name, so `/dev/fd/<n>` is seen only
through the name. Zero loss counters mean no loss the agent observed;
runs the kernel skips before the program runs are not counted
(docs/architecture/LINUX-SENSORS.md), so 0 does not prove no exec was
missed. No machine was suspended in any run.
