# Behavior rule format v1

Status: specification v1 (P3.1.1). The parser (P3.1.2) and evaluator
(P3.1.3, P3.1.4) implement it.

Decisions: ADR-0004 (our own YAML format, no embedded scripting), ADR-0006
(audit by default, no automatic kill in the built-in pack). Context:
[DETECTION.md](DETECTION.md) (catalog, alert model),
[RESPONSE.md](RESPONSE.md) (modes, actions),
[OVERVIEW.md](OVERVIEW.md) (event model, rule precedence),
[THREAT-MODEL.md](THREAT-MODEL.md) (rule files are untrusted input).
Event types: `crates/common/src/` (P1.2.1, P1.2.2).

## 1. Overview

A behavior rule is a YAML document. It names the event kinds it applies to
and a condition on the fields of those events. A rule is one of three
forms:

- **single-event**: `event` plus `match`; an event that satisfies the
  condition raises an alert;
- **sequence**: ordered steps, each a single-event condition, that must
  occur in order within a time window, with optional references between
  steps;
- **threshold**: a single-event condition that must match a number of
  times, or for a number of distinct values of a field, within a window.

Conditions read fields of the event, of the acting process and its
lineage (parent and ancestors, from the process tree), and of signals the
engine computes (first-seen, provenance). There is no scripting and no
user-defined function. Every construct has a bounded cost, and every limit
is in section 10.

Terms used below:

- **parser**: the component that reads rule files and builds compiled rules
  (P3.1.2). It treats every rule file as hostile input.
- **evaluator**: the component that runs compiled rules against events
  (P3.1.3, P3.1.4).
- **acting process**: the process in the event envelope's `proc`
  (`ProcessRef`), the one that did what the event reports.
- **tree**: the process tree (P1.3.4), which keeps per process its key,
  creator, latest exec facts and exit, with retention after exit.
- **absent**: a field that has no value for this event: the payload field
  is `None`, the snapshot or `proc` is missing, the tree has no record, or
  the field does not exist on this event kind.
- "must" is a requirement on the parser or evaluator; "should" is
  guidance for rule authors.

## 4. Field reference

A rule names fields with dotted names. Every name below maps to one field
of the event types in `crates/common` (struct and field as in the code).
The parser rejects any other name (section 11).

### 4.1 Value classes

Each field has one class. The class decides which operators apply
(section 5) and how a literal in the rule is parsed.

| Class | Rust type | Literal in a rule | Operators |
|---|---|---|---|
| `text` | `Text<MAX>` (`NameText`, `ArgText`, `EnvText`) | YAML string | `eq`, `prefix`, `suffix`, `contains`, `glob`, `regex`, `truncated`, `nocase` |
| `path` | `PathText` | YAML string; `~` expands (5.6) | as `text`; glob patterns must start with `/` or `~` |
| `args` | `Argv` | YAML string per argument | as `text`, any argument (5.8) |
| `int` | `u16`, `u32`, `u64` | integer (5.3) | `eq`, `lt`, `le`, `gt`, `ge`, `any_bits`, `all_bits` |
| `uid`, `gid` | `UserId`, `GroupId` | integer: the POSIX id | as `int`, without the bit operators |
| `bool` | `bool` | `true` or `false` | `eq` |
| `enum` | the Rust enum | one of the names listed | `eq` |
| `ip` | `IpAddr` (also the address of a `SocketAddr`) | address text | `eq`, `cidr` |
| `port` | the port of a `SocketAddr` | integer 0 to 65535 | as `int` |
| `file_id` | `FileId` | none: only `ref` | `ref`, `exists` |
| `proc_key` | `ProcessKey` | none: only `ref` | `ref`, `exists` |

`exists` applies to every class. A list of values means any of them
(5.2). `file_id` and `proc_key` values are host-specific and opaque
(OVERVIEW.md, event model), so a rule cannot write one as a literal: it can
only test presence, compare with another step (`ref`, 7.3) or group by it
(`by`, 7.2).

### 4.2 Namespaces

- `event.*`: the envelope.
- `process.*`: the acting process. Snapshot fields come from the event's
  `ProcessRef.snapshot`. Exec fields come from the `Exec` payload on
  `process.exec` and from the tree's copy of the latest exec on every
  other kind (4.5).
- `process.parent.*`, `process.ancestors.*`: lineage from the tree
  (section 6).
- `target.*`: the process acted on (`process.ptrace`, `process.vm_write`,
  `file.sensitive_read` of `/proc/<pid>/mem`).
- `exit.*`, `cred.*`, `rename.*`, `memfd.*`: payloads of the other process
  kinds. They have their own names so they never collide with `process.*`,
  which always means the acting process.
- `file.*`, `net.*`, `auth.*`, `kernel.*`: payloads of those domains.

A name in a namespace that does not belong to an event kind is absent on
that kind. For example `file.path` is absent on `net.connect`.

### 4.3 Envelope

| Field | Rust | Class | Kinds | Absent when |
|---|---|---|---|---|
| `event.kind` | `Envelope.payload` (`Payload::kind`) | `enum`: the kind names of `EventKind` except `alert.raise` | all | never |

### 4.4 Acting process: snapshot

Kinds: every kind. All fields are absent when `Envelope.proc` is `None`
(for example every `net.promisc`), and all but `process.key` and
`process.pid` are absent when `ProcessRef.snapshot` is `None`. Each
snapshot field is also absent when the sensor did not know it.

| Field | Rust | Class | Notes |
|---|---|---|---|
| `process.key` | `ProcessRef.key` | `proc_key` | |
| `process.pid` | `ProcessKey.pid` | `int` (u32) | |
| `process.parent.key` | `ProcessSnapshot.parent` | `proc_key` | the tree's creator record wins (6.2) |
| `process.name` | `ProcessSnapshot.name` | `text` (256) | kernel `comm`, at most 15 bytes on Linux; a process can change it |
| `process.exe` | `ProcessSnapshot.exe` | `path` | |
| `process.exe_id` | `ProcessSnapshot.exe_id` | `file_id` | |
| `process.uid` | `Credentials.uid` (`ProcessSnapshot.creds`) | `uid` | real |
| `process.euid` | `Credentials.euid` | `uid` | effective |
| `process.suid` | `Credentials.suid` | `uid` | saved |
| `process.fsuid` | `Credentials.fsuid` | `uid` | file system |
| `process.gid` | `Credentials.gid` | `gid` | |
| `process.egid` | `Credentials.egid` | `gid` | |
| `process.sgid` | `Credentials.sgid` | `gid` | |
| `process.fsgid` | `Credentials.fsgid` | `gid` | |
| `process.session_id` | `ProcessSnapshot.session_id` | `int` (u32) | kernel session id, not `auth.session` |
| `process.tty` | `ProcessSnapshot.tty` | `text` (256) | absent means "no known name", see B.3 |
| `process.login_ip` | `ProcessSnapshot.login_ip` | `ip` | login origin (P2.4.2) |
| `process.cgroup_id` | `ProcessSnapshot.cgroup_id` | `int` (u64) | |
| `process.container.id` | `Container.id` (`ProcessSnapshot.container`) | `text` (256) | absent outside containers (P2.5.2) |
| `process.container.runtime` | `Container.runtime` | `text` (256) | |

### 4.5 Acting process: exec facts

On `process.exec` these come from the event's `Exec` payload. On every
other kind they come from the tree's record of the acting process's latest
exec (OVERVIEW.md: "the tree keeps them"); they are absent when the tree
has no such record (for example a process seeded from `/proc`, where
environment and stdio are not read).

| Field | Rust | Class | Absent when |
|---|---|---|---|
| `process.args` | `Exec.argv` | `args` | never on `process.exec` |
| `process.cmdline` | `Exec.argv`, joined (5.8) | `text` | as `process.args` |
| `process.cwd` | `Exec.cwd` | `path` | not read |
| `process.env.ld_preload` | `ExecEnv.ld_preload` (`Exec.env`) | `text` (4096) | not set, or environment not read |
| `process.env.ld_library_path` | `ExecEnv.ld_library_path` | `text` (4096) | same |
| `process.env.path` | `ExecEnv.path` | `text` (4096) | same |
| `process.stdin` | `Stdio.stdin` (`Exec.stdio`) | `enum`: `closed`, `tty`, `pipe`, `socket`, `file`, `other` | not read |
| `process.stdout` | `Stdio.stdout` | same | not read |
| `process.stderr` | `Stdio.stderr` | same | not read |
| `process.fileless` | `Exec.fileless` | `enum`: `memfd`, `deleted` | the exe is a regular file, or not known |
| `process.caps.effective` | `Capabilities.effective` (`Exec.caps`) | `int` (u64), bit n = capability n | not read |
| `process.caps.permitted` | `Capabilities.permitted` | same | not read |
| `process.caps.inheritable` | `Capabilities.inheritable` | same | not read |
| `process.caps.ambient` | `Capabilities.ambient` | same | not read |

The `process.env.*` values are colon- or space-separated lists, so they are
`text`, not `path`: `~` does not expand in them.

### 4.6 Lineage and target processes

Section 6 defines which process each prefix names. The fields after the
prefix are the lineage fields, with the same Rust source as for the acting
process, read from the tree's record of that process.

| Prefix | Kinds | Meaning |
|---|---|---|
| `process.parent.` | every kind with a process | the creator of the acting process (6.2) |
| `process.ancestors.` | every kind with a process | any of the parent, its parent, and so on, up to 16 (6.3) |
| `target.` | `process.ptrace`, `process.vm_write`, `file.sensitive_read` | the process acted on |

| Lineage field | Rust | Class |
|---|---|---|
| `pid` | `ProcessKey.pid` | `int` (u32) |
| `name` | `ProcessSnapshot.name` | `text` (256) |
| `exe` | `ProcessSnapshot.exe` | `path` |
| `exe_id` | `ProcessSnapshot.exe_id` | `file_id` |
| `uid` | `Credentials.uid` | `uid` |
| `euid` | `Credentials.euid` | `uid` |
| `tty` | `ProcessSnapshot.tty` | `text` (256) |
| `args` | `Exec.argv` | `args` |
| `cmdline` | `Exec.argv`, joined | `text` |

Two more target fields come straight from the payload, not the tree:

| Field | Rust | Class | Absent when |
|---|---|---|---|
| `target.key` | `ProcessAccess.target`, `SensitiveRead.target` | `proc_key` | `file.sensitive_read` of a file that is not `/proc/<pid>/mem` |
| `target.pid` | `ProcessKey.pid` of that key | `int` (u32) | same |

`process.parent.key` is in 4.4. `process.ancestors.*` has no `key`
field.

### 4.7 Other process payloads

| Field | Rust | Class | Kinds | Absent when |
|---|---|---|---|---|
| `exit.code` | `Exit.code` | `int` (u32) | `process.exit` | killed by a signal, or not known |
| `exit.signal` | `Exit.signal` | `int` (u32) | `process.exit` | exited on its own, or not known |
| `cred.old.<id>` | `CredChange.old`, then `Credentials.<id>` | `uid` or `gid` | `process.cred_change` | never |
| `cred.new.<id>` | `CredChange.new`, then `Credentials.<id>` | `uid` or `gid` | `process.cred_change` | never |
| `cred.old_caps.<set>` | `CredChange.old_caps`, then `Capabilities.<set>` | `int` (u64) | `process.cred_change` | not known |
| `cred.new_caps.<set>` | `CredChange.new_caps`, then `Capabilities.<set>` | `int` (u64) | `process.cred_change` | not known |
| `rename.old` | `Rename.old` | `text` (256) | `process.rename` | not known |
| `rename.new` | `Rename.new` | `text` (256) | `process.rename` | never |
| `memfd.name` | `MemfdCreate.name` | `text` (256) | `process.memfd_create` | never |
| `memfd.id` | `MemfdCreate.id` | `file_id` | `process.memfd_create` | not known |

`<id>` is one of `uid`, `euid`, `suid`, `fsuid` (class `uid`) or `gid`,
`egid`, `sgid`, `fsgid` (class `gid`). `<set>` is one of `effective`,
`permitted`, `inheritable`, `ambient`.

### 4.8 File payloads

File kinds: `file.create`, `file.write_close`, `file.rename_to`,
`file.delete`, `file.attr_change` (payload `FileEvent`, or `FileRename`
for `file.rename_to`) and `file.sensitive_read` (`SensitiveRead`).

| Field | Rust | Class | Kinds | Absent when |
|---|---|---|---|---|
| `file.path` | `FileEvent.path`, `FileRename.path`, `SensitiveRead.path` | `path` | all file kinds | never; on `file.rename_to` it is the destination |
| `file.id` | `FileEvent.id`, `FileRename.id`, `SensitiveRead.id` | `file_id` | all file kinds | not known |
| `file.from` | `FileRename.from` | `path` | `file.rename_to` | never |
| `file.mode` | `FileMeta.mode` (`FileEvent.meta`, `FileRename.meta`) | `int` (u32): type and permission bits | all but `file.sensitive_read` | metadata not read |
| `file.owner` | `FileMeta.owner` | `uid` | same | same |
| `file.group` | `FileMeta.group` | `gid` | same | same |
| `file.size` | `FileMeta.size` | `int` (u64) | same | same |

### 4.9 Network payloads

| Field | Rust | Class | Kinds | Absent when |
|---|---|---|---|---|
| `net.protocol` | `Connection.protocol` | open `enum`: `tcp`, `udp`, or another valid name | `net.connect`, `net.accept`, `net.listen`, `net.close` | never |
| `net.direction` | `Connection.direction` | `enum`: `outbound`, `inbound` | same | `net.listen`, or not known |
| `net.local.ip` | `Connection.local` (address) | `ip` | same | not known |
| `net.local.port` | `Connection.local` (port) | `port` | same | not known |
| `net.remote.ip` | `Connection.remote` (address) | `ip` | same | `net.listen`, or not known |
| `net.remote.port` | `Connection.remote` (port) | `port` | same | same |
| `net.raw.family` | `RawSocket.family` | `enum`: `inet`, `inet6`, `packet` | `net.raw_socket` | never |
| `net.raw.protocol` | `RawSocket.protocol` | `int` (u16): IP protocol or EtherType | `net.raw_socket` | never |
| `net.promisc.interface` | `Promisc.interface` | `text` (256) | `net.promisc` | never |
| `net.promisc.enabled` | `Promisc.enabled` | `bool` | `net.promisc` | never |

The IPv6 scope id of a `SocketAddr` is not part of `ip`. An IPv4-mapped
IPv6 address (`::ffff:a.b.c.d`) compares as the IPv4 address (5.7).

### 4.10 Auth payloads

Kinds: `auth.login`, `auth.sudo`, `auth.su` (`AuthEvent`). The acting
process is the service process that reported the attempt, when known.

| Field | Rust | Class | Absent when |
|---|---|---|---|
| `auth.service` | `AuthEvent.service` | open `enum`: `sshd`, `sudo`, `su`, `login`, or another valid name | never |
| `auth.outcome` | `AuthEvent.outcome` | `enum`: `success`, `failure` | never |
| `auth.user.id` | `User.id` (`AuthEvent.user`) | `uid` | unknown account |
| `auth.user.name` | `User.name` (`AuthEvent.user`) | `text` (256) | not reported |
| `auth.target_user.id` | `User.id` (`AuthEvent.target_user`) | `uid` | not `sudo` or `su`, or unknown |
| `auth.target_user.name` | `User.name` (`AuthEvent.target_user`) | `text` (256) | same |
| `auth.source` | `AuthEvent.source` | `ip` | not remote |
| `auth.session` | `AuthEvent.session` | `text` (256) | not reported |
| `auth.tty` | `AuthEvent.tty` | `text` (256) | not reported |

### 4.11 Kernel payloads

| Field | Rust | Class | Kinds | Absent when |
|---|---|---|---|---|
| `kernel.module.name` | `KernelModule.name` | `text` (256) | `kernel.module_load`, `kernel.module_unload` | never |
| `kernel.module.path` | `KernelModule.path` | `path` | same | loaded from memory |
| `kernel.module.id` | `KernelModule.id` | `file_id` | same | same |
| `kernel.bpf.prog_type` | `BpfLoad.prog_type` | `text` (256) | `kernel.bpf_load` | not known |
| `kernel.bpf.name` | `BpfLoad.name` | `text` (256) | `kernel.bpf_load` | not known |
| `kernel.bpf.prog_id` | `BpfLoad.prog_id` | `int` (u32) | `kernel.bpf_load` | not known |
| `kernel.kexec.path` | `KexecLoad.path` | `path` | `kernel.kexec_load` | `kexec_load` from memory |
| `kernel.kexec.id` | `KexecLoad.id` | `file_id` | `kernel.kexec_load` | same |
| `kernel.mount.source` | `Mount.source` | `text` (4096) | `kernel.mount` | not known |
| `kernel.mount.target` | `Mount.target` | `path` | `kernel.mount` | never |
| `kernel.mount.fs_type` | `Mount.fs_type` | `text` (256) | `kernel.mount` | not known |

`kernel.mount.source` is `text`, not `path`: it can be a name such as
`overlay`.

### 4.12 Not matchable

These fields exist in the event types but rules cannot name them.

| Rust | Why not |
|---|---|
| `Envelope.event_id`, `Envelope.boot_id`, `Envelope.host_id` | identity, not behavior; one host per agent |
| `Envelope.ts_mono_ns`, `Envelope.ts_wall` | time is handled by windows (section 7), not by conditions |
| `ProcessKey.start_ns` | an identifier, not a usable time (LINUX-SENSORS.md, process-key start time) |
| `Fork.child` | at fork the child is a copy of the parent; its exec arrives as `process.exec` with this process as parent |
| `FileMeta.mtime`, `FileMeta.ctime` | absolute wall-clock values; a relative check (mtime moved backwards) is the FIM signal `file.timestomp` (4.13) |
| `Alert` and its `Evidence`, `ProcessEvidence`, `FileEvidence` (`alert.raise`) | rules do not match alerts: no rule loops; grouping alerts is incident logic (P3.2.2). `alert.raise` is not a valid `event` |

### 4.13 Reserved fields

These names are part of format v1 but have no source yet. They come from
the design docs and arrive with the task named. Until then the parser
rejects them with "field not available in this agent build" (11.1): a rule
that silently never matches would be a hidden gap. When the task lands,
the field becomes valid without a format change; a pack that uses it
declares the minimum agent version in its manifest (ADR-0012).

Engine signals reach rules as fields, never as extra event kinds: the
engine component that computes a signal sets it on the event before rule
dispatch, so indexing by kind and every operator still apply, and no extra
events are generated. A signal that is not ready when the event is
evaluated is absent; the evaluator never waits for one (section 12).

| Field | Class | Kinds | Source | Arrives with |
|---|---|---|---|---|
| `process.provenance` (also `process.parent.`, `process.ancestors.`, `target.` `provenance`) | `enum`: `packaged_unmodified`, `packaged_modified`, `local_known`, `unknown` | every kind with a process | binary provenance | P3.6.2 (type in P1.2.4) |
| `process.exe_sha256` | `text`, 64 lowercase hex digits | every kind with a process | tree, exe hash (lazy) | P3.3.1 |
| `process.cmdline_signals` | list of `enum`: `base64`, `hex`, `high_entropy` | `process.exec` | command-line analyzer | P3.6.3 |
| `process.first_seen.exe` | `bool` | `process.exec` | first-seen: new binary on host | P3.6.1 |
| `process.first_seen.parent_child` | `bool` | `process.exec` | first-seen: new parent-child pair | P3.6.1 |
| `net.first_seen.remote` | `bool` | `net.connect` | first-seen: new destination for the process | P3.6.1 |
| `auth.first_seen.source` | `bool` | `auth.login` | first-seen: SSH user and source IP | P3.6.1 |
| `auth.first_seen.sudo` | `bool` | `auth.sudo` | first-seen: first sudo by the user | P3.6.1 |
| `process.login_user.id`, `process.login_user.name` | `uid`, `text` (256) | every kind with a process | user of the login session | P2.4.2 |
| `process.pkg_transaction` | `bool` | every kind with a process | process runs inside a package-manager transaction | P3.4.3 |
| `process.risk_score` | `int` (u32) | every kind with a process | process-tree risk score | P6.6.1 (v1) |
| `file.timestomp` | `bool` | `file.attr_change`, `file.write_close` | FIM: mtime moved backwards | P3.4.1 |
| `file.has_caps` | `bool` | file kinds with metadata | file capability xattr present | P3.5.3 (needs a `FileMeta` field, B.2) |
| `net.remote.ioc` | `bool` | `net.connect`, `net.accept` | remote address is on an IOC IP list | P3.3.1 (IP lists, B.2) |
| `net.remote.domain` | `text` (256) | `net.connect` | IP-to-domain cache | P6.7.2 (v1) |

`process.cmdline_signals` is a list: the operators apply to any element,
as for `args`. P3.6.3 may add names through a format revision.
