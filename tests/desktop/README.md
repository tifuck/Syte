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

`installation.sh` is the installed-app check: real GNOME sessions (Xorg,
then native Wayland after a relogin) in a disposable Ubuntu 24.04 KVM
guest, the guarded `--desktop` bundle installed by its own `install.sh` as
guest root, the login helper started by XDG autostart and the window opened
from the GNOME application search. Unlike `capture.sh` above it uses no
Xvfb, no fixture in the product and no host display, bus or session.

| File | Runs | Role |
| --- | --- | --- |
| `installation.sh` | host, unprivileged | verify image, boot, stage, drive input and captures, collect, destroy |
| `guest.sh` | guest root, via `sudo -n` | one operation per step (see its header) |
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
- NoCloud seed with two per-run test-only accounts, both with locked
  passwords: `tester`, the desktop user, with no SSH key and no sudo, and
  `driver`, which holds the per-run ed25519 key and passwordless sudo for
  the runner. Keeping SSH off the desktop account matters: logout ends the
  desktop user's systemd user manager only when no other session of that
  user is open (see Logout below).
- Input and screenshots go only through the private QMP socket in the run
  directory. The run directory is removed on exit unless `--keep`.

Inside the guest, `provision` installs from the signed Ubuntu archive only:
`ubuntu-desktop-minimal`, the GTK 3 / WebKitGTK 4.1 runtimes, `bubblewrap`,
`acl`, `polkitd`/`pkexec`, `binutils` (the installer checks the WebKit
symbol with `readelf`), `xdotool`/`x11-utils` (read-only window checks),
`apparmor-profiles` (the installer's source for Ubuntu's bwrap profile),
`libnotify-bin` (`notify-send`), the AppIndicator and Ubuntu Dock shell
extensions and `dbus-bin` (`dbus-monitor`, `dbus-run-session`). GDM
auto-logs `tester` in; first-login tour, initial setup and update notifier
are hidden; the screen never blanks.

The harness changes nothing in AppArmor. It checks the stock state
(`kernel.apparmor_restrict_unprivileged_userns=1`, `/usr/bin/bwrap`
unconfined, no `/etc/apparmor.d/bwrap-userns-restrict`) and leaves the
profile to `install.sh --desktop`.

## Run

Build the same-revision production sensor and the guarded desktop bundle
first (`scripts/ebpf-build.sh exec-sensor`, `packaging/bundle.sh --desktop`)
and take the archive, `release.manifest` and sensor SHA-256 values from that
build's output, not from the archive. Hold the shared heavy-work lock and
keep load low:

```sh
nice -n 15 ionice -c 3 timeout -k 5s 715s sh tests/desktop/installation.sh \
  --cache "$HOME/.cache/antimalware/target/<task>/vm-cache" --pin <image-sha256> \
  --bundle <bundle.tar.gz> --archive-sha <sha> --manifest-sha <sha> \
  --sensor-sha <sha> --boot-timeout 180 --timeout 600 <private-evidence-dir>
```

Exit status: 0 pass, 1 test failure (including no native Wayland session
after the relogin), 2 usage, 90 image verification, 91 boot, 92 time
budget, 93 runner error. One pass takes about 5 minutes including about
1 minute of package download.

## What a pass verifies

In this order; each guest step prints `PASS` lines into its log.

1. Signed image and pinned checksum; signed archive origins of the desktop
   packages; stock AppArmor state as above.
2. Install, with the desktop user not logged in:
   `install.sh --desktop --user tester --sha256 <manifest>` from the
   authenticated bundle. Binaries, launcher, autostart entry and icon;
   enabled and active service; embedded sensor object hash and the v3
   default pack in the journal; all three process hooks attached; no
   restart; enrollment receipt `tester <uid> <gid> <antimalware-gid> added`.
   AppArmor: the installer installed Ubuntu's `bwrap-userns-restrict`
   (byte-identical to the `apparmor-profiles` copy), `bwrap` and
   `unpriv_bwrap` are loaded, the sysctl is still `1` and the receipt mode
   is `desktop-userns`. The hicolor icon cache contains `antimalware`.
   Numeric socket ACL; `status`, `alerts list`, `processes` as `tester`
   with no supplementary groups or capabilities; `nobody` refused; the
   desktop binary refuses root.
3. `rules set LNX-EXEC-0004 --severity high` (the login helper notifies
   only high and critical alerts), then the benign `LNX-EXEC-0004`
   scenario as `nobody` while `tester` is logged out: one stored high,
   open alert. See the limits for `rules.d`.
4. First login (GNOME on Xorg, logind `Type=x11`): exactly one
   `antimalware-session` (from XDG autostart, an
   `app-gnome-antimalware\x2dsession-<pid>.scope`), in the x11 session; a
   second launch exits 0 at the runtime lock; journal line
   `status indicator shown`; no delivery failure. The GNOME message tray
   holds the catch-up notification for the alert stored while logged out.
5. Real CLI as root: `status`, `processes`, `observations`, `rules list`,
   `config show`, `incidents list`, `allowlist add --scope path --value
   /opt/example/demo --reason "installed acceptance test"`, `allowlist
   list`, `mode audit`, `actions list`, `alerts list`. The read commands
   also as `tester`; `allowlist add` as `tester` is refused
   (`permission_denied`). The allowlist entry and its action record stay
   for the GUI.
6. Menu launch: Super, type `antimalware`, click the Watcher launcher
   tile. `/usr/bin/antimalware-desktop` of `tester`, `GDK_BACKEND` unset,
   one X11 display connection and no Wayland one (socket peers), GTK 3 and
   WebKitGTK 4.1 mapped, a `WebKitWebProcess` under the bwrap profile,
   `WM_CLASS` `antimalware`, `_GTK_THEME_VARIANT` `dark`. Captures as
   launched, restored and maximized, then all ten screens through the
   app's own command search (Ctrl K, type the title, Return), the command
   search itself and the screen after Escape (compared with the screen
   before: under 1% of pixels changed).
7. Alt+F4: the client exits by itself; agent PID and invocation and the
   helper PID are unchanged. Then every open alert is acknowledged, the
   scenario runs again and `dbus-monitor` on the user's bus sees the
   helper's `Notify` (`1 alert. Highest severity: high. ...`) with the app
   closed.
8. Logout and native Wayland: GDM is set to the `ubuntu` Wayland session,
   `gnome-session-quit --logout --no-prompt` runs as `tester`, the helper
   ends (about 10 s, when the user manager stops) and the agent keeps its
   PID. GDM restarts and auto-logs in on Wayland (`Type=wayland`): one
   fresh helper, indicator shown. The window is launched from the search
   (Return on the result) with `WAYLAND_DISPLAY` set, `GDK_BACKEND` unset,
   `libwayland-client` mapped and exactly one connection to the Wayland
   socket and none to an X11 (Xwayland) socket. Overview and Alerts
   captures, Alt+F4, agent and helper keep running.
9. Agent restart: the same helper logs `reconnecting` and keeps running.
   Denial: `nobody` runs the helper on a private bus; it says `read access
   to the agent denied` and stays up until stopped. `rules reset`.
10. `remove.sh --desktop`: desktop files, enrollment and
    `/etc/apparmor.d/bwrap-userns-restrict` gone, both bwrap profiles
    unloaded, sysctl still `1`, receipt mode `cli`; agent active with the
    same PID; alerts and the allowlist entry retained. The GNOME search no
    longer lists the launcher.

Screenshots (`screens/`, one line each in `index.tsv`: file, session,
what it shows): `x11-login-desktop`, `x11-login-catchup`,
`x11-menu-search`, `x11-00-window`, `x11-00-restored`, `x11-01-overview`
to `x11-10-settings`, `x11-ctrlk-search`, `x11-ctrlk-dismissed`,
`x11-after-close`, `x11-live-notification`, `wayland-login-desktop`,
`wayland-menu-search`, `wayland-00-window`, `wayland-overview`,
`wayland-alerts`, `wayland-after-close`, `after-remove-search`. They show
only the disposable guest: generated IDs, the test accounts and benign
scenario processes. Guest state (`desktop-acceptance/`, including every
CLI output under `cli/`) and logs are copied to the evidence directory;
keep it private and outside git.

## Logout

The helper is one process per user runtime directory, not per display
(`packaging/session/README.md`). GNOME 46 starts it from XDG autostart in
an app scope of the user's systemd manager, and logout does not stop that
scope. It ends when the user manager stops, which happens at logout only
if the user has no other session (SSH, a TTY) and no lingering. With
another session open it survives the graphical logout, loses its session
bus and keeps retrying; the next login's helper then exits at the runtime
lock. Earlier runs of this harness, with SSH as the desktop user, showed
exactly that.

## Limits

- `ctl rules set` fails on a fresh portable install: `/etc/antimalware/rules.d`
  does not exist and the installer does not create it. The harness creates
  it (`root`, `0755`) as the agent's error message tells the operator, and
  records the refused first attempt (`cli/rules-set-before-dir.txt`).
- GNOME on Wayland did not activate the launcher tile on a `virtio-tablet`
  click; the Wayland launch uses Return on the same search result.
- GNOME maximizes the window at launch on this 1280x800 display; Ubuntu's
  tiling assistant makes Super+Up a toggle. Window sizes and placement are
  GNOME's and not pixel-stable.
- Not covered: the polkit acknowledgement helper (not installed by the
  bundle; the Alerts view shows that acknowledgement is not set up),
  authorization prompts, the indicator menu with a screen reader,
  disabling the AppIndicator extension, the systemd user unit launcher,
  accessibility, HiDPI and other distributions.
