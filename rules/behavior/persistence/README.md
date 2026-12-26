# Linux persistence rules

These rules are experimental and audit only, with no response actions.
System events come from the agent's fanotify
[file sensor](../../../crates/agent/README.md#file-sensor-p211).
`LNX-PERSIST-0007` instead needs the [optional inotify home watches](../../../docs/architecture/FIM-WATCHLISTS.md#home-notifications).
Only on builds from this source, set `agent.watch_user_persistence = true`
and restart. Omit this key on v0.1.5: it is rejected even when set to `false`.
The watch exposes selected user paths and metadata to event readers, not
file contents. Loading a rule does not install a watch or replay missed
changes. The five single-event rules have low confidence and can match
without process attribution.

## Cron and systemd (medium severity)

- [LNX-PERSIST-0001](LNX-PERSIST-0001.yaml) (T1053.003): `/etc/cron.d/?*`
- [LNX-PERSIST-0002](LNX-PERSIST-0002.yaml) (T1543.002, T1053.006):
  `/etc/systemd/system/?*`

A match is a `file.create`, `file.write_close`, `file.rename_to` or
`file.delete` of a direct child, hidden and temporary names included.
`file.rename_to` matches the destination. A paired move from either
watched directory onto an exact watched name under `/etc` also emits
`file.delete` for the source, which can match the source directory's rule.
Moving out of scope gives `file.delete`. Without pairing the sensor reports
in-scope ends separately.
Subdirectories (`*.wants/`, `*.service.d/`), other cron and unit directories,
and attribute changes are outside these rules. A writable close does not
prove that bytes changed. An alert does not show that a job or unit is
active or malicious. Package managers and administrators cause the same
events. One change can produce several events, which share an alert only
when the deduplication key is the same.

The [guest scenarios](../../../tests/scenarios/README.md) for these two rules
write files that hold only a comment and remove them.

## Temporary directory execution and a cron or systemd file event (high severity)

[LNX-PERSIST-0005](LNX-PERSIST-0005.yaml) correlates two observations under
one process key: execution with a complete resolved path below `/tmp`,
`/var/tmp` or `/dev/shm` and an executable file identity, then within 60
seconds a `file.write_close` or paired `file.rename_to` with a file identity
at a direct child path above. For a rename only the destination counts.

A fanotify process key requires the initial PID and time namespaces and a
live event pidfd around the `/proc` lookup. The key combines PID and start
tick, not an executable identity. Re-exec keeps the key; observed exec and
exit events invalidate old sequence evidence. The window uses the fanotify
read time, not the exact time of the change. Neither event proves who
wrote the bytes.
A delayed read after exec can report an earlier change. If the process has
already exited, the sensor may lack the key needed for a match. An unpaired
move reported as `file.create` can match a single-event rule but does not
complete this sequence.

This medium-confidence sequence can occur during installation. It proves
neither that a job or unit was enabled nor that it is malicious.

## System-wide preload file (high severity)

[LNX-PERSIST-0003](LNX-PERSIST-0003.yaml) (T1574.006) matches `file.create`,
`file.write_close`, `file.rename_to`, `file.delete` and `file.attr_change`
only at `/etc/ld.so.preload`. `file.rename_to` matches the destination;
moving this name away can match as `file.delete`.
Reads, backups and other files in `/etc` do not match. Installing monitoring
software or restoring permissions can trigger the same alert. It does not
show that a library was loaded.

## Shell startup, crontab and user login paths (medium severity)

- [LNX-PERSIST-0006](LNX-PERSIST-0006.yaml): `/etc/profile`, `/etc/bash.bashrc`,
  `/etc/crontab` and direct `?*.sh` children of `/etc/profile.d/`.
- [LNX-PERSIST-0007](LNX-PERSIST-0007.yaml): under `/home/<user>/` only,
  `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.profile`, `.bashrc`,
  `.bash_profile`, `.zshrc`, direct `?*.desktop` children of `.config/autostart/`
  and direct `?*.service` or `?*.timer` children of `.config/systemd/user/`.

Both rules accept `file.create`, `file.write_close` and the `file.rename_to`
destination. The home sensor emits only writable closes and moves in
(`file.create`), after rechecking the current regular file. It supplies no
source name or process. Reads, deletions and attribute changes do not match.
An alert identifies the observed path, not the writer or contents.
Normal package or account maintenance can trigger it. It does not show that
access was granted, a command ran or the activity was malicious.
