# Linux persistence rules

These rules are experimental and audit only, with low confidence and no
response actions. Their events come from the agent's
[file sensor](../../../crates/agent/README.md#file-sensor-p211): without
fanotify, or while a directory is not watched, they load but cannot match.
The events name no process.

## Cron and systemd (medium severity)

- [LNX-PERSIST-0001](LNX-PERSIST-0001.yaml) (T1053.003): `/etc/cron.d/?*`
- [LNX-PERSIST-0002](LNX-PERSIST-0002.yaml) (T1543.002, T1053.006):
  `/etc/systemd/system/?*`

A match is a `file.create`, `file.write_close`, `file.rename_to` or
`file.delete` of a direct child, hidden and temporary names included. For a
rename only the destination counts. The sensor reports a file moved out of
the directory as `file.delete`, which matches. Subdirectories (`*.wants/`,
`*.service.d/`), other cron and unit directories, and attribute changes are outside these rules. An alert says
that a file changed, not that a job or unit is active or malicious. Package
managers and administrators cause the same events. One change can give
several events, which share an alert only when the deduplication key is the
same.

The [guest scenarios](../../../tests/scenarios/README.md) for these two rules
write files that hold only a comment and remove them.

## System-wide preload file (high severity)

[LNX-PERSIST-0003](LNX-PERSIST-0003.yaml) (T1574.006) matches `file.create`,
`file.write_close`, `file.rename_to`, `file.delete` and `file.attr_change`
only at `/etc/ld.so.preload`. For a rename, the destination must match.
Reads, backups and other files in `/etc` do not match. Installing monitoring
software or restoring permissions can trigger the same alert. It does not
show that a library was loaded.
