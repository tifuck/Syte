# tests/scenarios

Benign fixtures named for experimental behavior rules. Each case describes
its expected alert or non-match and the ATT&CK technique where applicable.
No real payloads; network targets use documentation IP ranges or localhost.

Run every scenario **only inside a disposable Linux VM**, offline. Each
requires `systemd-detect-virt` to recognize the VM and the flag
`--in-disposable-vm`. Exit zero means the scenario finished, not that
detection ran. Use audit mode and the matching source pack. Verify the
agent's coverage, stored alerts and cited events separately. The Fedora
[CI harness](../integration/README.md#live-alertsh) exercises `LNX-EXEC-0004`,
`LNX-EXEC-0001` and `LNX-EXEC-0008`, not the whole directory.

## LNX-EXEC-0001 (T1059.004)

As an unprivileged user with `/usr/bin/bash` and GNU `timeout`:
`sh LNX-EXEC-0001.sh --in-disposable-vm`. Bash connects one UDP socket to
loopback port 9, which sends no packet, and replaces itself with `/bin/sh`
with that socket as stdin and stdout. The shell runs a fixed two-second
sleep from its argument list; it reads nothing from the socket and writes
nothing to it. Prints `pid=<pid>` of the shell. Nothing to clean up.
Expected: one high severity, medium confidence `LNX-EXEC-0001` alert.

## LNX-EXEC-0008 (T1059)

As an unprivileged user, with `/dev/shm` writable and not mounted
`noexec`: `sh LNX-EXEC-0008.sh --in-disposable-vm`. Copies the guest's own
`sleep` into a private directory below `/dev/shm`, runs it for two seconds
and removes it. Prints `program=<path>`. Expected: one medium severity, low
confidence `LNX-EXEC-0008` alert.

## LNX-EXEC-0009

As an unprivileged user with writable `/var/tmp` not mounted `noexec`:
`sh LNX-EXEC-0009.sh --in-disposable-vm`. Copies the guest's own `sleep` into
a new private directory, runs it for two seconds and again for one, and
removes it. Prints `program=<path>`. Expected after the 24-hour learning
period: one low severity, low confidence anomaly alert `LNX-EXEC-0009` for
both runs. During it, none.

## LNX-C2-0001 (T1071)

As an unprivileged user with `/usr/bin/bash`:
`sh LNX-C2-0001.sh --in-disposable-vm`. Bash tries to connect to TCP port 9 on
`127.0.0.1` and then on `127.0.0.2`, sends nothing and sleeps two seconds.
Prints `pid=<pid>`. Nothing to clean up. The rule needs a local list with
`127.0.0.2` (`rules/behavior/command-and-control/README.md`), made for the
test and removed after it. Expected: one high severity, medium confidence
`LNX-C2-0001` alert for `127.0.0.2`, also if the port is closed, and none for
`127.0.0.1`. Without the list, none.

[ioc-first-seen.sh](../integration/README.md#ioc-first-seensh) runs both
scenarios with their fixtures.

## LNX-C2-0002 (T1071)

As guest root in a fresh `testvm` NoCloud runner guest with `unshare`,
`ip`, `setpriv`, GNU `timeout`, Python 3 and executable `/dev/shm`:
`sh LNX-C2-0002.sh --in-disposable-vm`. A new network namespace has only
loopback, no outside route and `192.0.2.1/32` assigned to `lo`. After dropping
to uid/gid 65534, the fixture copies Python into a private `/dev/shm`
directory. That interpreter checks isolation and attempts TCP port 9 on
`127.0.0.1` and `192.0.2.1`. Both must be refused. No application data is
sent. It prints `pid=<pid> program=<path>`. The copy and directory are
removed; the namespace disappears on exit. Never remount a `noexec` path.

With pack v12, the exec and connect hooks, verified executable identity and
no local IP list, expect one high severity, medium confidence `LNX-C2-0002`
alert citing the exec and only the `192.0.2.1` attempt under the same process
key within 60 seconds. A listed destination should yield `LNX-C2-0001`
instead. The separate `LNX-EXEC-0008` alert is expected. This proves neither
connection success nor malware.

`LNX-C2-0002`, `LNX-C2-0003` and `LNX-PERSIST-0005` require a stable
process key (PID and start time). A fast exit can prevent executable
verification or leave a file notification without a process key.

## LNX-C2-0003 (T1071)

As guest root in a fresh `testvm` NoCloud runner guest with `unshare`,
`ip`, `setpriv`, GNU `timeout` and Python 3:
`sh LNX-C2-0003.sh --in-disposable-vm`. This is a **negative control**.
The guest's linked Python interpreter runs unprivileged with a memfd-like
argument. It attempts TCP port 9 on `192.0.2.1` in a new loopback-only
network namespace. The port must refuse the connection. No application
data is sent. The fixture prints `pid=<pid> program=<path>` and the namespace
expires on exit. Expect no `LNX-C2-0003` alert: an argument is not fileless
execution. The script does not query the agent. The separate
[guest file checks](../integration/README.md#network-visibilitypy-and-visibility-filespy)
also use a linked executable as a negative control.

The positive cases use synthetic events in
[pack_repository.rs](../../crates/engine/tests/pack_repository.rs), test
`fileless_exec_then_unlisted_outbound_tcp_attempt`, not a live fileless
program. With pack v12, a verified memfd or deleted executable followed
within 60 seconds by an unlisted outbound TCP attempt outside the excluded
ranges should yield one high severity, medium confidence `LNX-C2-0003`
alert. A complete executable path under `/dev/shm` belongs to `LNX-C2-0002`
instead. The process key must match across both events. It identifies a
process lifetime, not necessarily one executable image. The attempt proves
neither success nor malware.

The live sensor requires a verified executable identity and proof of zero
links both at exec and during `/proc` verification. It recognizes a memfd
only on the kernel's private shared-memory device. It classifies deleted
files only on ext4, XFS or Btrfs. Unlinked files on ordinary tmpfs or
overlayfs and events missing the required proof do not qualify, even if
the path ends in ` (deleted)`.

## LNX-PERSIST-0001 (T1053.003) and LNX-PERSIST-0002 (T1543.002)

As guest root: `sh LNX-PERSIST-0001.sh --in-disposable-vm`, and the same for
`LNX-PERSIST-0002.sh`. Each creates one uniquely named file, directly in
`/etc/cron.d` or `/etc/systemd/system`, writes it, renames another file over
it and deletes it. The files hold a comment only: no job, no unit, no
`systemctl` call. Prints `path=<path>`. Expected with the pack rules and the
directory watched (`sensor.file.cron_d.watched` or
`sensor.file.systemd_system.watched` is 1): medium severity, low confidence
alerts of the rule for that path, at least one.
[file-alerts.sh](../integration/README.md#file-alertssh) runs both scenarios
and checks their stored alerts.
[file-notify.sh](../integration/README.md#file-notifysh) checks the events
only and does not run these scenarios.

## LNX-PERSIST-0003 (T1574.006)

As guest root in the disposable `testvm` runner guest with Python 3 and
`/etc/cron.d`: `sh LNX-PERSIST-0003.sh --in-disposable-vm`. It refuses any
existing fixture path (including symlinks). All fixtures stay empty. It
creates `/etc/ld.so.preload`, changes its mode, closes and deletes it,
then moves `/etc/cron.d/syte-preload-stage` to the vacant path without
replacement. It checks fixture identity before removal and prints
`path=/etc/ld.so.preload` after cleanup. No library is named or loaded
by the fixture.

With `sensor.file.ld_so_preload.watched` and `sensor.file.cron_d.watched`
both 1, expect one high severity, low confidence `LNX-PERSIST-0003` alert
and a separate `LNX-PERSIST-0001` alert for the watched staging file.
The empty sibling `/etc/ld.so.preload.syte-test` must produce neither an
event nor an alert. [file-alerts.sh](../integration/README.md#file-alertssh)
checks both rename reporting modes and the stored evidence.

## LNX-PERSIST-0005 (T1543.002, systemd branch)

As guest root in a fresh `testvm` NoCloud runner guest with Python 3,
`/usr/bin/bash` and executable `/var/tmp`:
`sh LNX-PERSIST-0005.sh --in-disposable-vm`. Python exclusively creates a
non-unit name directly under `/etc/systemd/system`. A private copy of Bash
in `/var/tmp` writes one comment to that file and closes it, then stays
alive for attribution. Python prints `pid=<pid> program=<path> path=<path>`,
checks file identity before unlinking and removes the temporary program.
No unit, job, `systemctl` call or mount change is involved.

With pack v12, the exec hook and `sensor.file.systemd_system.watched` set to
1, expect one high severity, medium confidence `LNX-PERSIST-0005` alert
citing the verified exec and identified `file.write_close` under the same
process key within 60 seconds. Missing actor or file identity must not
match. Separate `LNX-PERSIST-0002` alerts are expected. The sequence proves
neither enablement nor malware.

The 60-second window uses the time the sensor reads the fanotify notification,
not the exact time of the file operation. Delayed delivery can affect a match
near the cutoff. Unpaired moves into a watched directory appear as
`file.create`, not `file.rename_to`, and cannot complete this sequence.

## LNX-PERSIST-0006 (T1546.004) and LNX-PERSIST-0007 (T1547.013)

Run as guest root in a fresh `testvm` NoCloud runner guest with GNU `timeout`
and Python 3. Both fixtures use empty, non-executable files, print
`path=<path>` and check identity before removal. Neither activates a job,
unit or desktop entry. With pack v12 and the relevant watch active, expect
at least one medium severity, low confidence alert for each final path.
These observations do not identify a writer or establish malicious intent.

- `sh LNX-PERSIST-0006.sh --in-disposable-vm`: with `/etc/profile.d` present
  and `sensor.file.profile_d.watched` at 1, exclusively create and close a
  unique `.sh` file there, then remove it. Expect `LNX-PERSIST-0006`.
- `sh LNX-PERSIST-0007.sh --in-disposable-vm`: requires `setpriv` and the
  runner's unprivileged `tester` account. Start the agent with
  `agent.watch_user_persistence = true` (off by default). As that user,
  create missing `~/.config/autostart` directories, allow one watch refresh,
  and move an empty `.tmp` file to a unique `.desktop` name without
  replacement. Expect `LNX-PERSIST-0007` for the destination (`file.create`),
  not for staging. Remove the file and only directories the fixture created.

## LNX-EXEC-0004 (T1059.004)

Run [LNX-EXEC-0004.sh](LNX-EXEC-0004.sh) **only inside a disposable Linux VM**
as an unprivileged guest user, offline. It requires `systemd-detect-virt`
to recognize the VM, GNU `timeout`, `/usr/bin/bash` and writable `/dev/shm`.
From the guest directory containing the fixture:

```sh
sh LNX-EXEC-0004.sh --in-disposable-vm
```

The fixture creates a private directory (0700) and FIFO (0600). Bash starts
with an empty environment and the FIFO as its only script argument. After
checking the executable path, the fixture prints `pid=<pid> fifo=<path>`
and holds Bash for two seconds waiting for a writer, allowing exec enrichment.
The writer opens and closes without sending bytes. The fixture waits for
Bash and removes the FIFO and directory. The process group has a ten-second
deadline with a one-second kill grace period. No network or script content
is involved. Exit zero means the fixture finished, not that detection ran.

Expected with the default pack, complete argv and verified exe: one low
severity, low confidence behavior alert, `LNX-EXEC-0004`, “Bash invocation
with a script path under /dev/shm”, citing the exec and its actor. No
response. See the [rule limits](../../rules/behavior/execution/README.md).
The engine test checks the built alert; [live-alert.sh](../integration/README.md#live-alertsh)
checks live delivery, storage and replay.
