# Native desktop capture (Ubuntu)

Use the unprivileged GTK 3 / WebKitGTK 4.1 **client executable**, not a
browser, the design mockup, a launcher that forks, or the agent. These are
X11 layout checks, not Wayland, compositor, installer or accessibility tests.

## Prepare without starting a display

Use an Ubuntu test environment with the GTK and WebKit runtimes, Xvfb and
`xvfb-run`, matching `xserver-common`, `xauth`, `mcookie`, `xkbcomp`,
`dbus-run-session`, `xdotool`, `setsid`, `pgrep`, `pkill`, GNU `timeout`
and FFmpeg with `x11grab`.
The client must already be built; this script needs no development headers.

If Xvfb is missing, use a private directory outside the repository. Check
`apt-cache policy xvfb xserver-common` and `apt-cache show xvfb` first.
Use only the matching Ubuntu version from a trusted, signed Ubuntu archive
index for this machine. Check the version, architecture, dependencies,
`Filename` and `SHA256` against that index. Do not proceed with untrusted
metadata, missing libraries or a checksum mismatch. Example staging in a
subshell, with `filename` and `digest` set from **that same record**:

```sh
(
    set -eu
    umask 077
    cache=$(mktemp -d /tmp/desktop-xvfb.XXXXXXXX)
    cd "$cache"
    curl -q -fsS --max-time 60 "https://archive.ubuntu.com/ubuntu/${filename:?}" -o xvfb.deb
    printf '%s  xvfb.deb\n' "${digest:?}" | sha256sum -c -
    dpkg-deb -x xvfb.deb root
    ldd root/usr/bin/Xvfb
    printf 'XVFB_BIN=%s/root/usr/bin\n' "$cache"
)
```

Set `XVFB_BIN` to the printed absolute directory and export it for the
following commands. Omit it for the system pair in `/usr/bin`. No package
installation or change to the login session is needed.

```sh
dash -n tests/desktop/capture.sh
sh tests/desktop/capture.sh --check
```

`--check` checks tools, `x11grab` and runtime library presence only. It does
not execute the server, start D-Bus, launch the client or capture anything.

## Capture and inspect

Run in a disposable environment with no real agent socket, personal data or
credentials. Session isolation is not a filesystem or network sandbox. Any
agent, privileged operation or enforcement test belongs in a disposable VM
(see [test policy](../README.md)). Keep the WebKit sandbox enabled.

```sh
client=/path/to/antimalware-desktop
sh tests/desktop/capture.sh 1280x800 "$client" search Tab Escape
sh tests/desktop/capture.sh 1024x768 "$client" search Tab Escape
```

Use a trusted native binary named `antimalware-desktop` with command search
implemented. Arguments after the path are **actions**, not shell commands or
client arguments. Supply up to 12: `search` (Ctrl+K), `Escape`, `Tab`, `Return`,
`Up`, `Down`, `Left`, `Right` or `click:X:Y` (decimal coordinates inside the
window). Choose actions with visible effects. All input runs inside the
private display; never send `xdotool` input from the login session.

The session starts with an empty environment, private home, temporary and XDG
directories and a fresh `dbus-run-session` bus. The script redirects standard
streams and rejects extra inherited sockets. Ubuntu `xvfb-run` uses a private
cookie and disables TCP. A collision fails the run. The X lock must identify
this session's Xvfb. The client must map a visible top-level window with its
PID within 20 seconds. `xdotool` positions, sizes and focuses it without a
window manager. Every frame requires screen 0, origin (0,0) and exact size.
FFmpeg captures the screen including popovers. Up to 30 attempts per state
check a 128x80 interior grayscale sample for Monochrome contrast and changes
from the previous state. The default search and dismissal exercise repaint:
a static splash cannot pass. The `dismissed` sample must also be closer to
`initial` than to `search` by changed pixel count. A fading scrollbar alone
can otherwise look like dismissal. Check each image manually: the overlay
must be gone after Escape, including when the search field has focus.
In the numbered sequence, Tab should focus the first result before Escape.

With `/usr/bin/antimalware-ctl` absent, expect **CLI unavailable**. This
exercises the native error callback, not an installed CLI reporting an
unreachable agent. Do not label that capture **Disconnected**.

The session times out after 60 seconds (5 seconds to escalate). On exit,
HUP, INT or TERM, the wrapper checks its private session, including helper
process groups, escalating TERM to KILL after 20 of 40 checks 100 ms apart.
Failure to confirm cleanup fails the run and leaves `state/` for inspection.
This cannot contain helpers that detach into a new session or handle SIGKILL
of the wrapper. Use a disposable environment with no daemonizing launchers.

1. Inspect `client.log`, `xvfb.log` and `session.log` in the printed private
   `/tmp/desktop-capture.XXXXXXXX` directory. A failed run may leave partial
   output. On success check that `state/` is gone. Also test interrupting a
   run. Check the logged session ID with `pgrep -s ID` (expect exit 1), and
   verify no capture processes remain before reusing the environment.
2. Each state produces a `.geometry` and `.png` pair. Expect `initial`,
   `search` and `dismissed` on every successful run, then numbered actions
   (`01-search`, `02-Tab`, `03-Escape` in the example; `01-click` for a
   first click). Reject blank, partial or stale frames. Include keyboard
   and pointer paths.
3. At both sizes review every screen, tab, menu, dialog, filter and state
   (including empty, offline, loading and error). Check focus, long strings,
   contrast, clipping, overlap and scrolling against the
   [design](../../docs/design/DESKTOP-APP.md). Record client revision,
   runtime versions, inputs, dimensions and observed defects. Repeat after
   fixes. A screenshot alone is not acceptance evidence.
4. Keep output private and outside git. Remove the run directories and any
   temporary package cache when review is complete.

# Installed Ubuntu desktop acceptance (P10.3.6)

`installation.sh` is the installed-app check: a real GNOME session in a
disposable Ubuntu 24.04 KVM guest, the guarded `--desktop` bundle installed
by its own `install.sh` as guest root, and the window opened from the GNOME
application search. Unlike `capture.sh` above it uses no Xvfb, no fixture in
the product and no host display, bus or session.

| File | Runs | Role |
| --- | --- | --- |
| `installation.sh` | host, unprivileged | verify image, boot, stage, drive input and captures, collect, destroy |
| `guest.sh` | guest root, via `sudo -n` | `provision`, `install`, `confirm`, `trigger`, `close`, `collect` |
| `qmp.sh` | host | fixed QMP actions: `screendump`, `key`, `type`, `click` |

## Isolation

Same transport as [ADR-0019](../../docs/decisions/0019-vm-test-runner-sh-qemu-cloud-init.md)
and `scripts/vm-test.sh`:

- Base image: Ubuntu `noble-server-cloudimg-amd64.img`, pinned by SHA-256
  and checked against `SHA256SUMS` signed by key
  `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81` on every run. The base is
  read-only; each run boots a fresh qcow2 overlay.
- KVM, 2 vCPUs, 4 GiB, `virtio-vga` at 1280x800, `virtio-tablet`. User-mode
  networking; SSH forwarded on `127.0.0.1` only. `-display none`: no host
  window, VNC or SPICE. No host directory is shared.
- NoCloud seed with a per-run test-only account (`tester`, password
  locked) and a per-run ed25519 key; both are deleted with the run dir.
- Input and screenshots go only through the private QMP socket in the run
  directory. The run directory is removed on exit unless `--keep`.

Inside the guest, `provision` installs from the signed Ubuntu archive only:
`ubuntu-desktop-minimal`, the GTK 3 / WebKitGTK 4.1 runtimes, `acl`,
`polkitd`/`pkexec`, `binutils` (the installer checks the WebKit symbol
with `readelf`), `xdotool`/`x11-utils` (read-only window checks) and
`apparmor-profiles`. GDM auto-logs `tester` into **GNOME on Xorg**
(`WaylandEnable=false`); first-login tour, initial setup and update
notifier are hidden; the screen never blanks.

### Ubuntu 24.04 and the WebKit sandbox

Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`.
WebKitGTK starts its sandboxed processes through `/usr/bin/bwrap`, which
has no AppArmor profile on a stock install, so the window fails with
`bwrap: setting up uid map: Permission denied` and the app exits. The
harness enables Ubuntu's own `bwrap-userns-restrict` profile from
`apparmor-profiles` and keeps the system-wide restriction on. Whether the
product installer or packages should do this on real machines is an open
packaging question, not something this test proves.

## Run

Build the same-revision production sensor and the guarded desktop bundle
first (`scripts/ebpf-build.sh`, `packaging/bundle.sh --desktop`) and take
the archive, `release.manifest` and sensor SHA-256 values from that build,
not from the archive. Hold the shared heavy-work lock and keep load low:

```sh
nice -n 15 ionice -c 3 timeout -k 5s 710s sh tests/desktop/installation.sh \
  --cache "$HOME/.cache/antimalware/target/<task>/vm-cache" --pin <image-sha256> \
  --bundle <bundle.tar.gz> --archive-sha <sha> --manifest-sha <sha> \
  --sensor-sha <sha> --boot-timeout 180 --timeout 560 <private-evidence-dir>
```

Exit status: 0 pass, 1 test failure, 2 usage, 90 image verification, 91
boot, 92 time budget, 93 runner error. One pass takes about 2.5 minutes
including about 1 minute of package download.

## What a pass verifies

1. Signed image and pinned checksum; signed archive origins of the desktop
   packages; logind session `Type=x11`, `State=active`.
2. `install.sh --desktop --user tester --sha256 <manifest>` from the
   authenticated bundle: binaries, enabled and active service, embedded
   sensor object hash and the v3 default pack in the journal, all three
   process hooks attached, no restart, enrollment receipt
   `tester <uid> <gid> <antimalware-gid> added`.
3. First access without relogin: numeric `user:<uid>:rw-` ACL on the
   socket; `status`, `alerts list` and `processes` (`--json`) as
   `tester` with no supplementary groups, capabilities or new privileges;
   `nobody` refused; the desktop binary refuses root.
4. Menu launch: Super, type `antimalware`, click the launcher tile. The
   process must be `/usr/bin/antimalware-desktop` (comm `antimalware-des`)
   of `tester`, with a visible window titled `antimalware`, GTK 3 and
   WebKitGTK 4.1 mapped and a `WebKitWebProcess` child. GDK backend is
   GTK's default X11 (`GDK_BACKEND` unset, `DISPLAY=:0`).
5. Real data: the existing benign `LNX-EXEC-0004` scenario, run as
   `nobody`, raises and stores one alert; `tester` reads it with
   `alerts show`. The window is then driven only by keyboard through its
   own command search (Ctrl K): Refresh, Alerts, Processes, Overview.
6. Alt+F4 closes the window through GNOME; the client exits by itself and
   the agent keeps the same PID and invocation, still readable by `tester`.

Screenshots (`screens/`): `session-desktop`, `menu-search`,
`overview-initial`, `overview-stale` (after the alert, before refresh),
`overview-refreshed`, `alerts-view`, `processes-view`,
`overview-return`, `after-close`. They show only the disposable guest:
generated IDs, the test account and benign scenario processes. Guest
state (`desktop-acceptance/`) and logs are copied to the evidence
directory; keep it private and outside git.

Not covered here: native Wayland, relogin, the login notification helper,
tray, authorization prompts, the remaining routes and accessibility. GNOME
sizes and may maximize the window differently per run (910x539 to
1214x731 were observed); screens are not pixel-stable.
