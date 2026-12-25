# tests/scenarios

Benign emulations of attacker behavior, one per detection rule, named after the rule id. Each states the ATT&CK technique, what it does, how it cleans up, and the expected alert. No real payloads; network targets use documentation IP ranges or localhost.

Run every scenario **only inside a disposable Linux VM**, offline. Each
requires `systemd-detect-virt` to recognize the VM and the flag
`--in-disposable-vm`. Exit zero means the scenario finished, not that
detection ran. All rules are audit only: no response.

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
The engine test checks the built alert; live agent acceptance is P1.6.1.
