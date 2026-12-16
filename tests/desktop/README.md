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
