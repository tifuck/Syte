# Native desktop capture (Ubuntu)

Use the unprivileged GTK 3 / WebKitGTK 4.1 **client executable**, not a
browser, the design mockup, a launcher that forks, or the agent. These are
X11 layout checks, not Wayland, compositor, installer or accessibility tests.

## Prepare without starting a display

Use an Ubuntu test environment with the GTK and WebKit runtimes, Xvfb and
`xvfb-run`, matching `xserver-common`, `xauth`, `mcookie`, `xkbcomp`,
`dbus-run-session`, `xdotool`, GNU `timeout` and FFmpeg with `x11grab`.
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
client=/path/to/native-client
sh tests/desktop/capture.sh 1280x800 "$client"
sh tests/desktop/capture.sh 1024x768 "$client"
```

The script starts with an empty environment for the session, a private
home, temporary and XDG directories, and a fresh `dbus-run-session` bus.
Ubuntu `xvfb-run` generates a new cookie in the private authority file and
disables TCP by default. A display collision fails the run. The client must
map a visible window carrying its PID within 20 seconds. With no window
manager, `xdotool` positions, resizes and focuses that window. FFmpeg captures
the entire virtual screen so separate popovers and dialogs remain visible.
The session has a 60-second limit. The script removes temporary state on
exit and prints the private output directory for each run.

1. Inspect `client.log`, `xvfb.log`, `initial.geometry` and `initial.png`.
   Check the origin and dimensions. A successful capture or a mapped window
   does not prove WebKit has painted. Reject blank, partial or stale frames.
2. For each surface, add the reproducible input sequence **inside** the
   script just before the final `SESSION` line. Never run these commands in
   a login shell. For example, once command search is available:

   ```sh
   xdotool key ctrl+k
   capture search
   xdotool key Escape
   capture dismissed
   ```

   Use `xdotool mousemove --window "$window" X Y click 1` for pointer input,
   substituting coordinates from the corresponding layout. Use distinct
   capture names and short runs. Include both keyboard and pointer paths.
3. At both sizes review every screen, tab, menu, dialog, filter and state
   (including empty, offline, loading and error). Check focus, long strings,
   contrast, clipping, overlap and scrolling against the
   [design](../../docs/design/DESKTOP-APP.md). Record client revision,
   runtime versions, inputs, dimensions and observed defects. Repeat after
   fixes. A screenshot alone is not acceptance evidence.
4. Keep output private and outside git. Remove the run directories and any
   temporary package cache when review is complete.
