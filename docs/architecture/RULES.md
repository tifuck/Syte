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

## 2. Files and documents

### 2.1 Encoding and YAML subset

Rule files are hostile input (THREAT-MODEL.md, malicious rule content).
The parser accepts a small subset of YAML 1.2 and rejects the rest before
it builds any value.

- Encoding: UTF-8 without a byte order mark. Line ends LF or CR LF. A NUL
  or other C0 control character other than tab, LF and CR, anywhere in the
  file, is an error.
- Allowed: block mappings and sequences, flow sequences (`[a, b]`) and flow
  mappings (`{glob: "/tmp/**"}`), plain, single-quoted, double-quoted and
  block scalars (`|`, `>`), comments, document markers `---` and `...`.
- Forbidden, each an error: anchors (`&a`) and aliases (`*a`); tags
  (anything starting with `!`, including `!!str`); merge keys (`<<`);
  directives (`%YAML`, `%TAG`); complex keys (`? `); keys that are not
  scalars; null values (empty value, `~`, `null`); duplicate keys at any
  level; a scalar longer than 8192 bytes; nesting deeper than 16
  collections.
- Typing follows the schema, not YAML's tag resolution. Where text is
  expected, a plain scalar is its literal text: `process.name: yes` means
  the name `yes`, and `7z` is text. Where an integer is expected, only the
  forms in 5.3 are valid. A boolean is exactly `true` or `false`.
- The parser must read YAML as a stream of events with line and column,
  so it can reject forbidden features and report positions. Aliases are
  never expanded.

Why: anchors, aliases and merge keys allow exponential expansion and make
a rule's meaning depend on text elsewhere; tags and YAML 1.1 typing turn
`no` into `false` and `010` into 8.

### 2.2 Documents

A file holds one or more YAML documents. Each document is one rule (it has
the key `id`) or one override (it has the key `override`, 9.4). A
document with no content is an error. In a pack, a file holds exactly one
rule (2.3).

### 2.3 Sources, files and layout

| Source | Location | Holds | An invalid file |
|---|---|---|---|
| Packaged pack | `/usr/share/<name>/rules/behavior/` | pack rules | fails the pack (11.3) |
| Updated pack (v1, P6.7.3) | the active pack under `/var/lib/<name>/` | pack rules | fails the pack; rollback |
| Local | `/etc/<name>/rules.d/*.rules.yaml` | local rules, overrides | skips that file (11.3) |

- Precedence follows OVERVIEW.md: packaged packs, then updated packs, then
  local overrides. An updated pack replaces the packaged pack as a whole
  (the newer pack version is active); rules are not merged across packs.
  Local overrides change pack rules (9.4); local rules add rules.
- Pack layout, also used in this repository under `rules/behavior/`:
  `<tactic-dir>/<ID>.yaml`, one rule per file, the file stem equal to the
  rule id and the directory equal to the id's tactic (2.4). The parser
  checks all three for pack sources. Why: one file per rule gives one
  history, one review and one test per rule, and makes duplicate ids
  impossible within a directory.
- In `rules.d`, rule and override documents live in files named
  `*.rules.yaml`. Other files there belong to other formats (allowlists,
  P3.2.3) and the rule parser does not read them.
- The loader reads regular files only, in byte order of their paths.
  Symlinks, directories inside `rules.d`, hidden files (name starting with
  `.`) and files without the expected suffix are skipped; a skipped symlink
  is a warning.

### 2.4 Rule ids

Pack rule ids have the form `LNX-<TACTIC>-<NNNN>`: the platform `LNX`, a
tactic code from the table, four decimal digits. Local rules use
`LOCAL-<TEXT>` with `<TEXT>` 1 to 40 of `A-Z`, `0-9` and `-`. Regular
expressions: `^LNX-(EXEC|PERSIST|PRIV|EVADE|CRED|DISC|LATMOV|COLLECT|C2|EXFIL|IMPACT|INIT)-[0-9]{4}$`
and `^LOCAL-[A-Z0-9-]{1,40}$`.

| Code | ATT&CK tactic | Directory |
|---|---|---|
| `INIT` | Initial access | `initial-access/` |
| `EXEC` | Execution | `execution/` |
| `PERSIST` | Persistence | `persistence/` |
| `PRIV` | Privilege escalation | `privilege-escalation/` |
| `EVADE` | Defense evasion | `defense-evasion/` |
| `CRED` | Credential access | `credential-access/` |
| `DISC` | Discovery | `discovery/` |
| `LATMOV` | Lateral movement | `lateral-movement/` |
| `COLLECT` | Collection | `collection/` |
| `C2` | Command and control | `command-and-control/` |
| `EXFIL` | Exfiltration | `exfiltration/` |
| `IMPACT` | Impact | `impact/` |

- The tactic is the rule's primary tactic when it is created. It never
  changes, even if the `attack` list changes later. PATH and library
  hijacking rules (P3.5.8) use `PERSIST`.
- Ids are unique across every loaded source. A pack rule id is permanent:
  never renumbered, never reused for another detection. A retired rule
  stays in the pack with `status: deprecated` (3.2) so its id stays taken
  and local overrides that name it stay valid.
- `LNX-` ids are only valid in packs and `LOCAL-` ids only in `rules.d`,
  so a local rule can never shadow a pack rule (it uses an override
  instead).

## 3. Rule document

### 3.1 Keys

Every key below is a top-level key of a rule document. Any other key is an
error. Exactly one of `event`, `sequence` and `threshold` must be present.

| Key | Type | Required | Default | Allowed values |
|---|---|---|---|---|
| `format` | integer | yes | | `1` (11.4) |
| `id` | text | yes | | 2.4 |
| `title` | text | yes | | 1 to 256 bytes, one line |
| `description` | text | yes | | 1 to 4096 bytes |
| `false_positives` | list of text | yes | | 1 to 16 entries, each 1 to 512 bytes |
| `references` | list of text | no | `[]` | up to 8 `https://` URLs, each up to 512 bytes |
| `attack` | list of text | no | `[]` | up to 16 distinct ATT&CK ids, `T` and four digits, optionally `.` and three digits (`TechniqueId`) |
| `severity` | enum | yes | | `info`, `low`, `medium`, `high`, `critical` (`Severity`) |
| `confidence` | enum | yes | | `low`, `medium`, `high` (`Confidence`) |
| `category` | enum | no | `behavior` | `behavior`, `integrity`, `anomaly`, `pua`, `malware` (`Category`) |
| `class` | enum | no | `standard` | `standard`, `sensitive` |
| `status` | enum | no | `stable` | `stable`, `experimental`, `disabled`, `deprecated` |
| `event` | text or list of text | single-event form | | event kind names (3.3) |
| `match` | condition map | no | always true | section 5 |
| `sequence` | map | sequence form | | 7.1 |
| `threshold` | map | threshold form | | 7.4 |
| `response` | list of maps | no | `[]` | 9.1 |

### 3.2 Meaning of the keys

- `format`: the version of this specification the document follows. It
  is required so that a later format can never be misread as v1.
- `title`: becomes the alert title as written. There is no templating in
  v1: titles are fixed text, so they stay short, translatable later and
  safe to show (no attacker-controlled text in a title).
- `description`: what the rule detects and why it matters.
- `false_positives`: the known benign triggers (DETECTION.md: every rule
  records them). Write `none known` when there are none.
- `attack`: copied to the alert. Only the shape is checked, as by
  `TechniqueId`.
- `category`: copied to the alert. It also decides whether automatic
  response is eligible (RESPONSE.md, condition 3: `pua` and `anomaly` do
  not auto-enforce by default). `malware` is for known-bad content, for
  example a connection to an IOC address.
- `class`: `sensitive` means alerts of this rule are never auto-suppressed
  by learning (first-seen and the first-run learning period, P3.6.1,
  P5.3.4; THREAT-MODEL.md). Rules of severity `high` or `critical` are
  treated as `sensitive` whatever this key says.
- `status`: `stable` runs at the global mode. `experimental` runs, but its
  effective mode is at most `audit` unless a local override names a mode
  (9.3), so new rules can ship without ever acting. `disabled` ships off
  (effective mode `off`) until an override enables it. `deprecated` is
  off and kept only to reserve the id.
- `response`: actions for `protect` mode (section 9). An empty list means
  detect only.

A rule cannot set its own mode: there is no `mode` key in a rule (9.3).
There is no separate exceptions key either: conditions the author knows
are benign are written into `match` with `none` (5.1); operator
exceptions are allowlists (P3.2.3), which are data outside the rule.

### 3.3 Event kinds

`event` names one kind or a list of kinds (any of them), exactly as in
`EventKind` (`kind.rs`): the 28 names other than `alert.raise`. There is no
wildcard: a rule must name its kinds, because the evaluator indexes rules
by kind (section 12). Duplicates in the list are an error.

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

## 5. Conditions and operators

### 5.1 Condition maps

A condition map is a YAML mapping. Each key is a field name (section 4)
or one of the combinators `all`, `any` and `none`. The map is true when
every entry is true (AND).

| Combinator | Value | True when |
|---|---|---|
| `all` | non-empty list of condition maps | every map is true |
| `any` | non-empty list of condition maps | at least one map is true |
| `none` | non-empty list of condition maps | no map is true |

- NOT is written `none`: `none: [X]` is "not X", and `none: [X, Y]` is
  "neither X nor Y", the usual form of a list of benign exceptions. There
  is no `not` key, so there is one way to write negation.
- An empty condition map is an error; omit `match` instead.
- Combinators nest at most 4 deep: count the combinators on the path from
  the top map to the deepest condition.
- A YAML map cannot repeat a key, so two conditions on one field are
  written as one operator map with two operators (5.2) or inside `all`.
- Evaluation has no side effects, so the evaluator may test entries in any
  order and stop early; the result is the same.

### 5.2 Value forms

The value of a field entry has one of three forms:

| Form | Example | Meaning |
|---|---|---|
| scalar | `process.name: bash` | `eq` |
| list of scalars | `process.name: [sh, bash]` | `eq` any of them |
| operator map | `file.path: {prefix: /tmp/, nocase: true}` | every operator in the map holds |

In an operator map each operator takes a scalar or a non-empty list of
scalars, and a list means any of them. The exceptions take exactly one
value: `exists`, `truncated` and `nocase` (a boolean), `any_bits` and
`all_bits` (an integer) and `ref` (a reference). `nocase` is a modifier
and must not stand alone. A list (any of) is never empty.

### 5.3 Literals

- Text: the YAML string. Its UTF-8 bytes are what is compared. A pattern
  longer than the field's byte limit (section 4) can never match and is an
  error.
- Integer: decimal digits, or `0x` with hex digits, or `0o` with octal
  digits; no sign, no `_`, no leading zero in decimal. It must fit the
  field's width (u16, u32, u64). `uid` and `gid` take the POSIX id as an
  integer.
- Enum: one of the names listed for the field. A closed enum rejects other
  names. An open enum (`net.protocol`, `auth.service`) also accepts any
  name valid for `OtherName`: 1 to 64 of `a-z`, `0-9`, `.`, `_`, `-`.
- IP address: IPv4 dotted decimal or IPv6 text, without a scope id.
- CIDR: an address, `/` and a prefix length (0 to 32, or 0 to 128). Host
  bits must be zero (`192.0.2.1/24` is an error), which catches typos.

### 5.4 Operators

"Value" is the field's value in the event. "Truncated" means
`Text::is_truncated` (for `args` see 5.8): the kept bytes are a prefix of
the real value.

| Operator | Classes | True when | On a truncated value |
|---|---|---|---|
| `eq` | all but `file_id`, `proc_key` | the value equals the literal (text: the same bytes) | false: the real value is longer than any valid pattern |
| `prefix` | text, path, args | the value starts with the pattern | tested on the kept bytes; a true result is certain |
| `suffix` | text, path, args | the value ends with the pattern | false |
| `contains` | text, path, args | the pattern occurs in the value | tested on the kept bytes |
| `glob` | text, path, args | the whole value matches the glob (5.5) | false, except globs ending in `/**` (5.5) |
| `regex` | text, path, args | the regex finds a match (5.9) | false if end-anchored, else tested on the kept bytes (5.9) |
| `lt`, `le`, `gt`, `ge` | int, uid, gid, port | value is less, less or equal, greater, greater or equal | n/a |
| `any_bits` | int | value AND mask is not 0 | n/a |
| `all_bits` | int | value AND mask equals mask | n/a |
| `cidr` | ip | the address is in the network (5.7) | n/a |
| `exists` | all | `true`: the field has a value; `false`: it is absent | unaffected |
| `truncated` | text, path, args | the value's truncated flag equals the literal | the purpose of the operator |
| `nocase` | modifier of `eq`, `prefix`, `suffix`, `contains`, `glob` on text, path, args | ASCII letters compare without case; other bytes exactly | as the operator it modifies |
| `ref` | all but bool, text, path, args | sequences only: equals a field of an earlier step (7.3) | n/a |

`regex` uses `(?i)` instead of `nocase`; using both is an error. `eq` on
`enum` and `bool` compares names and values; `eq` on `ip` follows 5.7.

A truncated value can still be caught: `truncated: true` on a shell's
`process.cmdline` flags a command line padded past 8192 bytes to push a
payload out of view.

### 5.5 Glob dialect

A glob matches the whole value, from the first byte to the last, on bytes.

| Token | Matches |
|---|---|
| `*` | zero or more bytes, none of them `/` |
| `?` | exactly one byte other than `/` |
| `/**/` | `/`, or `/` plus one or more whole components plus `/` |
| `/**` at the end | `/` followed by one or more bytes: everything below the directory |
| `[abc]`, `[a-z]` | one byte in the set |
| `[!abc]` | one byte not in the set and not `/` |
| `\x` | the character `x`, for `x` one of `*`, `?`, `[`, `]`, `\` |
| any other byte | itself |

- `**` is valid only as a whole component of a `path` glob (`/**/` or a
  final `/**`). Anywhere else, and in `text` and `args` globs, it is an
  error.
- Sets hold ASCII characters and ranges only; `]` first in a set is
  literal; `/` in a set is an error, since a set never matches `/`.
- `{` and `}` are errors: there is no brace alternation; use a list of
  globs. Any other escape is an error.
- A leading `.` is not special: `*` matches hidden names.
- Paths are compared as the sensor reports them: absolute, and the matcher
  does no `..` resolution. A `path` glob must start with `/` or `~` (5.6).
- Case is exact unless `nocase` is set.
- On a truncated value a glob is false, except a glob `P/**`: it is true
  when the kept bytes begin with a match of `P` followed by `/`. A
  truncated path is still known to lie below `P`.
- Reference semantics: the parser compiles each glob into an anchored
  byte regex with Unicode off.

### 5.6 Home directories: `~`

- In `eq`, `prefix` and `glob` patterns of `path` fields, a pattern that
  is `~` or starts with `~/` stands for one pattern per home directory:
  `~` is replaced by each. Anywhere else `~` is a literal byte. `~user` is
  an error. In `text` and `args` fields `~` is always literal.
- Home directories: the sixth field of every line of `/etc/passwd` that is
  an absolute path other than `/`, without a trailing `/`, deduplicated.
  This includes `/root` and service accounts (DETECTION.md: every local
  user, not only `/home/*`). The file is parsed as hostile input: at most
  65536 lines and 4096 home directories; the rest is dropped, counted and
  reported as a health signal.
- Expansion happens when rules are compiled. The engine must recompile the
  matchers that use `~` when `/etc/passwd` changes (it is on the sensitive
  FIM watchlist, so the agent sees every change) and swap them in
  atomically; events are matched against the old set until the swap. If
  `/etc/passwd` cannot be read, the last good set stays; at startup with
  no good set, `~` expands to `/root` only and a health signal is raised.
- Expanded patterns count toward the compiled-set limits (section 10), not
  toward the per-rule pattern limits.
- Accounts from other name services (LDAP, sssd, systemd-homed) are not in
  `/etc/passwd` and are not covered (B.3).

### 5.7 Addresses

- `eq` compares addresses, not text: `2001:db8::1` equals
  `2001:0db8:0:0:0:0:0:1`.
- An IPv4-mapped IPv6 value (`::ffff:192.0.2.1`) is compared as the IPv4
  address, for `eq` and `cidr`, so a dual-stack socket cannot hide an IPv4
  peer. An IPv4 network matches IPv4 values only, an IPv6 network IPv6
  values only.
- The scope id of a link-local value is ignored.

### 5.8 Arguments and the command line

- `process.args` (and the lineage `args` fields) is a list. A text
  operator on it is true when it is true for any argument. Each argument
  has its own truncated flag (the argument that crossed the byte budget is
  cut). `truncated` on the field tests `Argv::is_truncated`: an argument
  was dropped or cut.
- `process.cmdline` is the kept arguments joined with one space (0x20),
  with no quoting or escaping; it is truncated when the `Argv` is. So
  `sh -c "a b"` and `sh -c a b` give the same command line; a rule that
  depends on argument boundaries uses `process.args`.
- `argv[0]` is what the caller passed, not the executable. Rules about the
  program use `process.exe` or `process.name`.

### 5.9 Regular expressions

- Dialect: the syntax of the Rust `regex` crate, matched with
  `regex::bytes` (and `RegexSet` for many patterns), Unicode mode on by
  default. The crate has no look-around and no backreferences, so a
  pattern using them fails to compile and is an error; matching takes time
  linear in the input.
- A regex searches anywhere in the value (unanchored); write `^` and `$`
  to anchor.
- Limits (section 10): pattern length, compiled size per regex
  (`RegexBuilder::size_limit`), and total compiled size. Exceeding one is
  an error at load, never a failure at match time.
- Non-UTF-8 values: matching runs on the exact bytes. Unicode classes and
  `.` match only valid UTF-8 sequences; `(?-u:.)` matches any byte and
  `(?-u:\xFF)` one specific byte. ASCII text inside an invalid value is
  still found.
- Truncated values: a regex that can match only at the end of the text
  (it contains `$` without the `m` flag, or `\z`) is end-anchored and is
  false on a truncated value. The parser decides this from the parsed
  pattern's assertions. Any other regex searches the kept bytes. A `\b` at
  the cut point can match where the full value would not; this is
  accepted.

### 5.10 Absent fields

Every operator is false on an absent field, except `exists: false`, which
is true. Combinators use ordinary two-valued logic on these results, so
`none: [{process.parent.name: nginx}]` is true when the parent is not
known.

Why: negation in rules is almost always a list of benign exceptions, and
missing data must not suppress a detection. An exec from `/dev/shm` with
`none: [{process.provenance: packaged_unmodified}]` still alerts while
provenance is not known. A rule that needs the data says so with
`exists: true`.

### 5.11 Bytes, UTF-8 and case

- Text operators compare the exact kept bytes (`Text::as_bytes`), never
  the lossy display form. A value that is not valid UTF-8 can match any
  operator on the bytes it shares with the pattern.
- Patterns are UTF-8 (YAML is UTF-8), so `eq`, `prefix`, `suffix`,
  `contains` and `glob` can only express valid UTF-8 bytes; a rule that
  must match other bytes uses `regex` with `(?-u:\xNN)`.
- `nocase` folds ASCII letters only. `(?i)` in a regex follows the crate's
  Unicode simple case folding.

## 6. Process lineage

### 6.1 Which process a prefix names

| Prefix | Process |
|---|---|
| `process.` | the acting process (`Envelope.proc`) |
| `process.parent.` | its creator (6.2) |
| `process.ancestors.` | any of: the creator, the creator's creator, and so on (6.3) |
| `target.` | the process acted on (4.6) |

### 6.2 Parent means creator

- The parent is the process that created the acting process (the actor
  of its `process.fork`), not the current parent. When a process is
  orphaned the kernel re-parents it to init or a subreaper; a double fork
  is the usual way to hide where a process came from. Lineage rules follow
  the creator so that `nginx` → `sh` → (fork, `sh` exits) → `python` still
  shows `nginx` as an ancestor.
- Requirement on the tree (P1.3.4): record for each process the key of the
  process that forked it, and never overwrite it on re-parenting. A process
  keeps its key and its creator across exec.
- When the tree has no creator record (for example a process seeded from
  `/proc`, where `stat` gives the current parent), the parent is
  `ProcessSnapshot.parent`, which can be a reaper. `process.parent.key`
  follows the same rule: the creator record first, else the snapshot.

### 6.3 Ancestors

- The ancestor chain starts at the parent and follows creators upward. It
  stops after 16 processes, at a process with no known creator, or at
  pid 1 (included). Why 16: real chains on servers and desktops are well
  below it, it matches the evidence chain (`ALERT_PROCESSES_MAX`), and it
  bounds the walk to 16 hash lookups.
- `process.ancestors.<field>` is true when it is true for any process in
  the chain. Each `process.ancestors.*` entry is tested on its own: two
  entries in one map can be satisfied by two different ancestors. "One
  ancestor with both properties" is not expressible in v1 (B.3).
- The fields of each ancestor are those of its latest image as the tree
  knows it when the event is evaluated. Earlier images of a process (before
  its last exec) are not part of lineage in v1; the exec event of each
  image is where rules see it.
- Exited processes stay in the tree for its retention window (OVERVIEW.md),
  so lineage of late events still resolves. Requirement on the tree: that
  retention must be at least the longest window of any loaded rule
  (section 7), subject to the tree's own bound (drop and count).

### 6.4 Unknown lineage

When the tree has no record of the parent or of an ancestor, every field
of that process is absent: a positive condition on it is false and a
`none` over it is true (5.10). A lineage rule therefore does not match on
unknown lineage. Why: "web server spawning a shell" must not fire on every
shell whose parent the agent never saw; the other way round would make a
benign exception (`none: [{process.parent.name: sshd}]`) fail open. A rule
that must hold even without lineage tests `process.parent.key` with
`exists: false` explicitly.

### 6.5 Session and login origin

The supported session conditions are `process.session_id`, `process.tty`
(absent when the process has no known terminal) and `process.login_ip`
(the source address of the login the process descends from, P2.4.2), plus
the reserved `process.login_user.*` (4.13). A "non-interactive" process
is written `process.tty: {exists: false}`; B.3 records why that is
approximate today. Auth events carry their own `auth.session`, which is
not the kernel session id.

## 7. Sequences and thresholds

### 7.1 Sequence form

```yaml
sequence:
  window: 60s            # required, 7.3
  by: [process.key]      # required, 0 to 4 fields, 7.2
  steps:                 # required, 2 to 8 steps
    - as: first          # optional alias, required when referenced
      event: file.write_close
      match: { ... }     # optional condition map
    - event: process.exec
      match: { ... }
```

The keys of `sequence` are exactly `window`, `by` and `steps`; the keys
of a step are exactly `as`, `event` and `match`. A sequence rule has no
top-level `event` or `match`.

An alias matches `^[a-z][a-z0-9_]{0,31}$`, is unique in the rule, and is
none of `event`, `process`, `target`, `exit`, `cred`, `rename`, `memfd`,
`file`, `net`, `auth`, `kernel`, `all`, `any`, `none`.

### 7.2 Correlation scope: `by`

`by` lists the fields whose values must be equal in every step (in a
threshold: in every counted event). It is required, with no default, so
every rule states its scope. Common scopes:

| `by` | Scope |
|---|---|
| `[process.key]` | the same process |
| `[process.parent.key]` | children of the same parent (siblings in a pipeline) |
| `[process.session_id]` | the same kernel session |
| `[process.uid]` | the same user |
| `[auth.source]` | the same remote address |
| `[]` | the whole host; steps are tied only by references (7.4) |

- Each field must exist on every kind of every step. Allowed classes:
  `proc_key`, `file_id`, `int`, `uid`, `gid`, `port`, `ip`, `enum`,
  `bool`, and `text` of at most 256 bytes. `path`, `args` and longer text
  are not allowed: they would make state large.
- Equality is as for `eq` (5.7 for addresses); text compares exact bytes,
  and a truncated text value does not take part.
- An event whose `by` field is absent does not take part in the rule.

### 7.3 Windows

A window is a duration: a positive integer and a unit, `ms`, `s`, `m` or
`h` (`^[1-9][0-9]*(ms|s|m|h)$`), from 1s to 1h. Times are `ts_mono_ns`;
the evaluator's clock is the same monotonic clock. A sequence matches when
the time from its first step's event to its last step's event is at most
the window.

### 7.4 References between steps

A step condition may compare a field with a field of an earlier step:

```yaml
process.exe_id: {ref: download.file.id}
```

- The value of `ref` is `<alias>.<field>`. The alias must belong to an
  earlier step; the field must exist on that step's kinds.
- Both fields must have the same class (`int` and `port` count as one
  class). Allowed classes: `proc_key`, `file_id`, `int`, `uid`, `gid`,
  `port`, `ip`, `enum`. Text classes are not allowed (state size).
- Comparison is equality only (5.7 for addresses). If either value is
  absent, the comparison is false.
- At most 4 references per step.
- The draft's string form `"{download.file.id}"` is replaced by `ref`:
  in YAML an unquoted `{...}` is a mapping, and a string form would need
  escaping rules for literal braces in patterns.

### 7.5 Sequence semantics

- Order: step k+1 matches only an event with `ts_mono_ns` greater than or
  equal to that of step k's event and evaluated after it. Events are
  evaluated in arrival order, so a later step whose event arrives before
  the earlier step's event is missed (B.3).
- Partial match: a sequence that has matched steps 1 to k. Its identity is
  the rule, k, the `by` values, and the values of the fields that later
  steps reference. The evaluator indexes partials by identity, so a step
  with references costs a hash lookup, not a scan.
- An event that matches step k+1 for a partial at step k moves that
  partial to step k+1. An event may advance several partials and also start
  a new partial at step 1, but it never fills two steps of one partial.
- Repeats: when a new partial has the same identity as an existing one at
  the same step, the newer replaces the older. A repeated first step thus
  restarts the window from the newest event; state does not grow with
  repeats.
- Completion: when the last step matches, the alert is raised (section 8)
  and the partial is removed.
- Expiry: a partial expires when the clock passes its first step's time
  plus the window. Expired partials are removed when next touched and by a
  sweep at least once per second.
- Negative steps (absence of an event) are not in v1: no MVP catalog rule
  needs them (Appendix A).
- State lives in memory. An agent restart clears it. A rule reload keeps
  the state of rules whose compiled form did not change and drops the rest.

### 7.6 Threshold form

```yaml
threshold:
  event: auth.login      # required, as the top-level `event`
  match: { ... }         # optional condition map
  by: [auth.source]      # required, 0 to 4 fields (7.2)
  window: 60s            # required (7.3)
  count: 10              # required, 2 to 256
  distinct: auth.user.name   # optional field (7.2 classes)
```

The keys of `threshold` are exactly these six. A threshold rule has no
top-level `event` or `match`.

- Per group (the `by` values), the evaluator keeps the matching events of
  the last window. The rule fires when at least `count` matching events
  have times within one window, or, with `distinct`, when at least `count`
  distinct values of that field have. An event whose `distinct` field is
  absent is not counted.
- After firing, the group is cleared; the next alert needs `count` fresh
  events. Further alerts for the same group merge by dedupe (8.3).
- Bounded memory: a group holds at most `count` entries: event times, or
  for `distinct` a 64-bit keyed hash of each value with its last time (a
  repeated value refreshes its time). Hash collisions can only undercount.
- Expiry: entries older than the window are dropped; an empty group is
  removed.

### 7.7 State limits

Sequence and threshold state is bounded per rule and in total. Hitting a
bound evicts, counts and reports; it never grows and never drops
silently (PLAN.md: no unbounded queues).

| State | Per rule | Total |
|---|---|---|
| Sequence partials | 4096 | 16384 |
| Threshold groups | 1024 | 4096 |
| Entries per threshold group | `count` (at most 256) | |

- Eviction: at a per-rule bound, the rule's oldest entry (earliest first
  step for a partial, oldest last update for a group) is evicted. At a
  total bound, the oldest entry of the rule with the most entries is
  evicted.
- Every eviction increments a per-rule counter. The first eviction of a
  rule in each 60 s interval raises a health signal with the rule id and
  the counts, shown by `ctl status`.
- Why evict the oldest: old partials are the likeliest to expire unmatched;
  an attacker who floods a rule's first step to push out a real partial
  also raises the health signal.
- Worst case at these bounds: 16384 partials of under 1 KiB each and 4096
  groups of at most 256 entries of 16 bytes, about 32 MiB in total, inside
  the memory budget (PLAN.md section 8); typical use is far below. The
  engine config may lower the bounds, not raise them.
