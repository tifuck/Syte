# tests/scenarios

Benign emulations of attacker behavior, one per detection rule, named after the rule id. Each states the ATT&CK technique, what it does, how it cleans up, and the expected alert. No real payloads; network targets use documentation IP ranges or localhost.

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
