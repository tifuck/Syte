# Response

Status: design draft (P0). Decision: ADR-0006 (enforcement off by default).

## Modes

- `off`: rule or feature disabled.
- `audit`: detect and alert only. **Default for everything.**
- `protect`: detect, alert, and run the rule's response actions.

Mode is set globally and can be overridden per rule. A rule's actions run only
when all of these hold:

1. effective mode is `protect`;
2. the alert confidence is `high` (or the operator lowered the threshold for
   that rule explicitly);
3. the alert category is eligible for automatic enforcement (`pua` and
   `anomaly` / first-seen alerts do not auto-enforce by default);
4. no allowlist entry matches;
5. the target passes the critical-process guard;
6. the action rate limit is not exceeded.

Process-tree risk scoring (P6.6.1) escalates *inspection* (deeper scans,
later memory scan or packet capture) automatically even in `audit` mode; it
does not bypass the enforcement checks above.

With pre-execution blocking in `protect` mode, a file never seen before has no
cached verdict: the exec waits up to a short budget (default 100 ms) for a
SHA-256 and IOC lookup, then fails open while the full scan finishes in the
background (ADR-0013). In `audit` mode an exec is never held.

## Actions

| Action | Mechanism | Reversible |
|---|---|---|
| Kill process | `SIGKILL` to the process (or tree) | no |
| Suspend process | `SIGSTOP`, or freeze its cgroup | yes (`ctl resume`) |
| Quarantine file | move into vault, strip permissions, record metadata | yes (`ctl quarantine restore`) |
| Block execution | fanotify `FAN_OPEN_EXEC_PERM` deny for matching files (gaps below) | yes (allowlist or release) |
| Block IP | nftables set entry with expiry | yes (expiry or `ctl unblock`) |
| Isolate host (v1) | nftables policy: drop all except loopback, allowlist, operator SSH | yes (`ctl unisolate` or expiry) |
| Deny via BPF LSM (later) | LSM hook returns error | yes (policy change) |

Notes from prior art: a kill signal sent during a syscall does not guarantee
that the syscall's effect did not happen (Tetragon documentation). Where an
operation itself must not complete, use a deny mechanism (fanotify permission
event or LSM return value), not only a signal.

`FAN_OPEN_EXEC_PERM` sees only `execve`, `execveat` and `uselib` opens. A
script passed to its interpreter, a binary loaded by `ld.so <file>` and memfd
exec avoid it. The process sensor detects these; only the BPF LSM backend
(later, P7.3.5) blocks them.

## Critical-process guard

Never kill or suspend: PID 1, kernel threads, the agent itself, the systemd
journal and udev daemons, the session manager and SSH session of the
operator's current login, and any process on the configured guard list.
Never quarantine files owned by an installed package without `--force`
(offer package reinstall instead). The guard list is data and testable.

## Quarantine vault

- Location: `/var/lib/<name>/quarantine/`, root-only, `noexec` if possible.
- Entry: content stored with all permissions removed (optionally encrypted),
  plus metadata (original path, owner, group, mode, xattrs, timestamps,
  hashes, detection that caused it, time).
- Move: open the file, copy it by descriptor into the vault (usually another
  filesystem, where `rename` fails with `EXDEV`), `fsync`, then unlink the
  original only if its path still points to the same file identity.
- Hardlinks: a file with more than one link stays reachable through the
  others; the agent records and reports the link count, and protect mode also
  blocks its execution (P4.2.3).
- Restore puts back content and all metadata exactly, then rescans.
  `ctl quarantine restore --allowlist` adds an allowlist entry first, so a
  false positive is not quarantined again.
- Retention configurable; deletion audited.

## Host isolation (v1, P6.7.4)

- Keeps loopback, allowlisted destinations, and by default inbound SSH from
  the source addresses of currently logged-in operators, so a remote admin is
  not locked out.
- Expires after a configurable time unless confirmed with `ctl isolate --keep`.
- Undo: `ctl unisolate`.

## Firewall coexistence

IP blocks (P4.3.1) and isolation (P6.7.4) live in the agent's own nftables
table and never edit rules owned by firewalld, ufw or Docker. A drop in any
nftables table is final, so blocks and isolation hold alongside other
tables; an accept in our table cannot override another table's drop. The
table hooks `input`, `output` and `forward` (container traffic passes
`forward`). A service reload or admin script can flush the whole ruleset, so
the agent watches nftables change notifications over netlink (as `nft
monitor` does), re-applies active blocks and isolation, and alerts on
unexpected removal [T1562.004]. Test on hosts running firewalld, ufw and
Docker.

## Safety

- Dry run: `protect` actions can be simulated (`would have killed ...`).
- Every action writes an audit record: what, why (alert id), when, who
  (rule or local operator).
- fanotify permission checks are answered by a dedicated responder thread
  that fails open on its own deadline (the kernel has none) and reports it
  (P2.1.7).
