# Behavior rule format v1

This specification describes the format, not a catalog of live inputs.
See [current coverage](../status/README.md), section 7 for the compilable
subset of the stateful design, and section 9 for policy versus execution.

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
lineage (parent and ancestors, from the process tree). Engine signals
such as provenance are reserved (4.13), except `net.remote.ioc` (4.9) and
`process.first_seen.exe` (4.5). There is no
scripting and no user-defined function. Every construct has a bounded
cost, and every limit is in section 10.

Terms used below:

- **parser**: the component that reads rule files and builds compiled rules
  (P3.1.2). It treats every rule file as hostile input.
- **evaluator**: the component that runs compiled rules against events
  (P3.1.3, P3.1.4).
- **acting process**: the process in the event envelope's `proc`
  (`ProcessRef`), the one that did what the event reports.
- **tree**: the process tree (P1.3.6; daemon integration P1.3.4), which
  keeps the key, creator, latest exec facts and exit for each retained
  process lifetime.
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
| Packaged pack | `/usr/share/syte/rules/behavior/` by default | pack rules | fails the pack (11.3) |
| Updated pack (design, P6.7.3) | the active pack under `/var/lib/<name>/` | pack rules | fails the pack; rollback |
| Local | `/etc/syte/rules.d/*.rules.yaml` by default | local rules, overrides | skips that file (11.3) |

- The agent uses `rules.packaged_dir` and `rules.local_dir`. In the separate
  update design, an updated pack replaces the packaged pack as a whole
  (the newer pack version is active, PACKS.md 6.3); rules are not merged
  across packs. Local overrides change pack rules (9.4); local rules add
  rules.
- A pack holds behavior rules beside other content kinds and is verified
  as a whole against its manifest before any rule is parsed
  ([PACKS.md](PACKS.md)). The manifest decides which files a pack holds:
  every rule file is listed in its inventory, and an unlisted file other
  than documentation (`*.md`) fails the pack (P015). So no file of a
  pack is ever skipped, and a pack needs no warning for skipped files;
  the rule parser reads the files under `behavior/`, with paths relative
  to that directory.
- Pack layout, also used in this repository under `rules/behavior/`:
  `<tactic-dir>/<ID>.yaml`, one rule per file, the file stem equal to the
  rule id and the directory equal to the id's tactic (2.4). The parser
  checks all three for pack sources. Why: one file per rule gives one
  history, one review and one test per rule, and makes duplicate ids
  impossible within a directory.
- In `rules.d`, rule and override documents live in files named
  `*.rules.yaml`. The rule parser reads no other file there. Allowlist
  entries are not files: they live in the store ([ALLOWLISTS.md](ALLOWLISTS.md)
  section 9).
- In `rules.d` the loader reads regular files only, in byte order of
  their paths. Symlinks, directories inside `rules.d`, hidden files (name
  starting with `.`) and files without the expected suffix are skipped; a
  skipped symlink is a warning. In a pack, symlinks and unlisted files
  fail the pack (PACKS.md 2.3). The agent's loader (P3.1.6) and its
  bounds: [OVERVIEW.md](OVERVIEW.md), "Loading detection content".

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
| `threshold` | map | threshold form | | 7.6 |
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
- `category`: copied to the alert. `malware` is for known-bad content,
  for example a connection attempt to an IOC address. The proposed
  automatic response policy excludes `pua` and `anomaly` by default (9.2).
- `class`: `sensitive` means alerts of this rule are never auto-suppressed
  by learning (first-seen and the first-run learning period, P3.6.1,
  P5.3.4; THREAT-MODEL.md). Rules of severity `high` or `critical` are
  treated as `sensitive` whatever this key says.
- `status`: `stable` inherits the global policy mode. `experimental` caps
  it at `audit` unless a local override names a mode (9.3). `disabled`
  stays off until an override enables it. `deprecated` stays off and
  reserves the id.
- `response`: actions for the proposed automatic response policy (9.2).
  An empty list means detect only.

A rule cannot set its own mode: there is no `mode` key in a rule (9.3).
There is no separate exceptions key either: conditions the author knows
are benign are written into `match` with `none` (5.1); operator
exceptions are allowlists ([ALLOWLISTS.md](ALLOWLISTS.md)), which are
data outside the rule.

### 3.3 Event kinds

`event` names one kind or a list of kinds (any of them), exactly as in
`EventKind` (`kind.rs`): the 28 names other than `alert.raise`. There is no
wildcard: a rule must name its kinds, because the evaluator indexes rules
by kind (section 12). Duplicates in the list are an error.

## 4. Field reference

A rule names fields with dotted names. After `ProcessTree::observe`,
`EventFields` reads validated `Field`s from the stamped event and the
same tree. It excludes `alert.raise`. A missing value for a supported
field is absent (5.10). Unknown names (R018) and reserved names (R019,
4.13) fail validation, even with `exists: false`.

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
only test presence, compare with another step (`ref`, 7.4) or group by it
(`by`, 7.2).

### 4.2 Namespaces

- `event.*`: the envelope.
- `process.*`: the acting process. Snapshot fields come from the event's
  `ProcessRef.snapshot`. Exec fields come from the `Exec` payload on
  `process.exec`. Other kinds can read retained exec facts from the tree
  but never `process.requested_path` (4.5).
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

Kinds: every kind. All fields below are absent without `Envelope.proc`.
`process.key` and `process.pid` need only the actor's key. The tree
resolves `process.parent.key` even for a key-only actor if the parent
is known (6.2). The remaining fields come only from the event's own
snapshot. A missing snapshot or member stays absent; a different tree
snapshot never fills it in.

| Field | Rust | Class | Notes |
|---|---|---|---|
| `process.key` | `ProcessRef.key` | `proc_key` | |
| `process.pid` | `ProcessKey.pid` | `int` (u32) | |
| `process.parent.key` | `ProcessKey` of the resolved parent | `proc_key` | creator first, else snapshot parent (6.2) |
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
| `process.tty` | `ProcessSnapshot.tty` | `text` (256) | absent means "no known name" (B.2, item 8) |
| `process.login_ip` | `ProcessSnapshot.login_ip` | `ip` | login origin (P2.4.2) |
| `process.cgroup_id` | `ProcessSnapshot.cgroup_id` | `int` (u64) | |
| `process.container.id` | `Container.id` (`ProcessSnapshot.container`) | `text` (256) | absent outside containers (P2.5.2) |
| `process.container.runtime` | `Container.runtime` | `text` (256) | |

### 4.5 Acting process: exec facts

On `process.exec` the `Exec` fields come straight from the event's payload,
even if the tree holds a newer image. On other kinds all but `requested_path`
come from the latest `Exec` retained for the actor's lifetime (6.1), including
a seed if supplied. If the latest image is missing or its exec is later than
the event, these fields are absent. The tree does not keep older argv.

| Field | Rust | Class | Absent when |
|---|---|---|---|
| `process.args` | `Exec.argv` | `args` | never on `process.exec` |
| `process.cmdline` | `Exec.argv`, joined (5.8) | `text` | as `process.args` |
| `process.cwd` | `Exec.cwd` | `path` | not read |
| `process.requested_path` | `Exec.requested_path` | `path` | not captured, or any kind other than `process.exec` |
| `process.env.ld_preload` | `ExecEnv.ld_preload` (`Exec.env`) | `text` (4096) | not set, or environment not read |
| `process.env.ld_library_path` | `ExecEnv.ld_library_path` | `text` (4096) | same |
| `process.env.path` | `ExecEnv.path` | `text` (4096) | same |
| `process.stdin` | `Stdio.stdin` (`Exec.stdio`) | `enum`: `closed`, `tty`, `pipe`, `socket`, `file`, `other`, `net_socket`, `unix_socket` | not read |
| `process.stdout` | `Stdio.stdout` | same | not read |
| `process.stderr` | `Stdio.stderr` | same | not read |
| `process.fileless` | `Exec.fileless` | `enum`: `memfd`, `deleted` | the exe is a regular file, or not known |
| `process.caps.effective` | `Capabilities.effective` (`Exec.caps`) | `int` (u64), bit n = capability n | not read |
| `process.caps.permitted` | `Capabilities.permitted` | same | not read |
| `process.caps.inheritable` | `Capabilities.inheritable` | same | not read |
| `process.caps.ambient` | `Capabilities.ambient` | same | not read |
| `process.first_seen.exe` | first-seen store | `bool` | see below; always on every kind but `process.exec` |

`process.requested_path` is an **unverified** filename hint from eBPF when
no resolved executable path is available, for example after an early exit.
Rules match the raw, possibly truncated bytes lexically (5.4–5.5).
A relative name cannot match an absolute glob. Even an absolute hint can
contain `..` or traverse symlinks, so a match never proves the executable's
location. The hint never supplies `process.exe`, lineage, first-seen or
allowlist identity.

`process.first_seen.exe` says whether the executable path is new on this
host (P3.6.1). It is an anomaly, not a sign of malware: use it in rules of
category `anomaly` and severity `low`, or together with other conditions.

- **true** once per path, on the first `process.exec` seen of it after the
  learning period, and only after the store has committed the path as new.
  The agent evaluates the event at once with the field absent, holds the
  matches that true would add, and raises them when the commit is
  confirmed, normally about a second later. They cite the original event,
  use its lineage and the rules in force at that time. A rule that already
  matched without the field does not match again.
- **false** when the store holds the path already.
- **absent** otherwise: while learning for a path not stored yet, for an
  exec still waiting for the store, and whenever novelty cannot be proven.
  That is: no store or no readable baseline, a failed write, a full store
  or queue, an exhausted evaluation (12.1), a clock before 2025, or no
  verified path. A verified path is `process.exe` with a `process.exe_id`,
  absolute, not truncated, not deleted or a memfd, not in a known
  container. `process.args` is never used. After such a failure a later exec
  of the path can still be the new one. `alerts.first_seen_*` in `status`
  counts these cases.

The learning period is the 24 hours from the first stored observation.
It is finite and changes only this field: no rule, alert or severity is
suppressed by it. The rest of it after a restart follows the wall clock,
so a clock wrongly set ahead at that restart ends it early.

Only the path counts. A changed file at a known path is not new, a known
file at a new path is, and a path in a mount namespace the agent does not
recognize is taken as it reads there. Execs the agent did not see, such as
those of processes started before it, are not in the baseline. The store
holds at most 16,384 paths and 1 MiB of path bytes and never forgets one;
once full, no new path is reported. A crash between the commit and the
alert loses that alert.

The `process.env.*` values are colon- or space-separated lists, so they are
`text`, not `path`: `~` does not expand in them.

A standard stream that is a socket has one of three values: `net_socket`
(IPv4 or IPv6), `unix_socket` (a unix domain socket: local IPC) or
`socket` (a socket whose family the sensor does not report: not known, or
another family such as netlink). `net_socket` alone is precise;
`[net_socket, socket]` trades precision for coverage.

The daemon's Linux [startup seed](LINUX-SENSORS.md#startup-lineage-p134)
supplies current `/proc` facts, not an exec event. Neither Linux walk
reads the environment. Both leave all three stdio fields absent unless
they classify every descriptor. A closed descriptor is `closed`. The seed
skips `/proc/net`, so every socket is `socket` (`StdioKind::Socket`). A
`net_socket` condition alone therefore misses a seeded network socket.
Only the full `procfs::walk` inventory checks socket inodes against the
agent's network namespace tables; an unresolved family there also gives
`socket`, not absence.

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

For `target.` the payload supplies the key and pid even without a tree
record. Other target fields need the matching lifetime at access (6.1).
A fork child is alert evidence (8.2), not a rule `target.*` source.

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
| `net.remote.ioc` | lookup of `Connection.remote` (address) | `bool` | `net.connect`, `net.accept` | remote address not known |
| `net.raw.family` | `RawSocket.family` | `enum`: `inet`, `inet6`, `packet` | `net.raw_socket` | never |
| `net.raw.protocol` | `RawSocket.protocol` | `int` (u16): IP protocol or EtherType | `net.raw_socket` | never |
| `net.promisc.interface` | `Promisc.interface` | `text` (256) | `net.promisc` | never |
| `net.promisc.enabled` | `Promisc.enabled` | `bool` | `net.promisc` | never |

The IPv6 scope id of a `SocketAddr` is not part of `ip`. An IPv4-mapped
IPv6 address (`::ffff:a.b.c.d`) compares as the IPv4 address (5.7).

In the ordinary passes, `net.remote.ioc` is true when a loaded IP list contains
the remote address (IOC-LISTS.md 8) and false when none does, also while no
IP list is loaded. It reads the IOC set of the same generation as the rule,
so a reload changes both together and a refused reload changes neither. The
single-event and sequence passes each look up the address in memory at
most once per input. A library caller that does not bind a set with
`CompiledRules::with_ioc` sees the field as absent.

The boolean carries no list id, network or label. The Linux sensor reports
outbound TCP attempts, not a verdict. With `agent.network_monitor`,
`net.accept` reports an inbound accept, not just a handshake. Listeners,
sampled holders, history, UDP and DNS are not inputs to this field.

With audit detection, `CompiledRules::network_matches` can add a separately
budgeted single-event pass on an [approved](IOC-LISTS.md#approved-network-indicators)
TCP peer hit not already in the ordinary set. It supplies `true`, adds only
new matches and never reruns sequences or takes an ordinary hit away.
An exhausted extra pass adds nothing. Attribution in the alert title is
separate from the boolean. When `LNX-C2-0001` is `off`, skip only the
explicit final `none` exclusion of `net.remote.ioc: true` in `LNX-C2-0002`
and `LNX-C2-0003`. Keep their CIDR exclusions and all other predicates.

### 4.10 Auth payloads

Kinds: `auth.login`, `auth.sudo`, `auth.su` (`AuthEvent`). The acting
process is the service process that reported the attempt, when known.
The [Linux journal opt-in](LINUX-SENSORS.md#auth-sensor) supplies only
`auth.service`, `auth.outcome` and the verified reporter's `process.key`.
It does not populate account, terminal, address or session fields.

| Field | Rust | Class | Absent when |
|---|---|---|---|
| `auth.service` | `AuthEvent.service` | open `enum`: `sshd`, `sudo`, `su`, `login`, or another valid name | never |
| `auth.outcome` | `AuthEvent.outcome` | `enum`: `success`, `failure` | never |
| `auth.user.id` | `User.id` (`AuthEvent.user`) | `uid` | unknown account |
| `auth.user.name` | `User.name` (`AuthEvent.user`) | `text` (256) | not reported |
| `auth.target_user.id` | `User.id` (`AuthEvent.target_user`) | `uid` | not `sudo` or `su`, or unknown |
| `auth.target_user.name` | `User.name` (`AuthEvent.target_user`) | `text` (256) | same |
| `auth.source` | `AuthEvent.source` | `ip` | not remote or not reported |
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

These names are part of format v1 but not available to rules. The parser
rejects them with R019, even if a source component already exists. Once
wired into rule resolution, a field becomes valid without a format change;
a pack that uses it declares the minimum agent version in its manifest
(PACKS.md 4.3).

Engine signals reach rules as fields, never as extra event kinds: the
engine component that computes a signal sets it on the event before rule
dispatch, so indexing by kind and every operator still apply, and no extra
events are generated. A signal that is not ready when the event is
evaluated is absent; the evaluator never waits for one (section 12). For
`process.first_seen.exe` the matches it would add are held instead (4.5).

| Field | Class | Kinds | Source | Arrives with |
|---|---|---|---|---|
| `process.provenance` (also `process.parent.`, `process.ancestors.`, `target.` `provenance`) | `enum`: `packaged_unmodified`, `packaged_modified`, `local_known`, `unknown` | every kind with a process | binary provenance | P3.6.2 (type in P1.2.4) |
| `process.exe_sha256` | `text`, 64 lowercase hex digits | every kind with a process | tree, exe hash (lazy) | P3.3.1 |
| `process.cmdline_signals` | list of `enum`: `base64`, `hex`, `high_entropy` | `process.exec` | command-line analyzer | P3.6.3 |
| `process.first_seen.parent_child` | `bool` | `process.exec` | first-seen: new parent-child pair | P3.6.1 |
| `net.first_seen.remote` | `bool` | `net.connect` | first-seen: new destination for the process | P3.6.1 |
| `auth.first_seen.source` | `bool` | `auth.login` | first-seen: SSH user and source IP | P3.6.1 |
| `auth.first_seen.sudo` | `bool` | `auth.sudo` | first-seen: first sudo by the user | P3.6.1 |
| `process.login_user.id`, `process.login_user.name` | `uid`, `text` (256) | every kind with a process | user of the login session | P2.4.2 |
| `process.pkg_transaction` | `bool` | every kind with a process | process runs inside a package-manager transaction | P3.4.3 |
| `process.risk_score` | `int` (u32) | every kind with a process | process-tree risk score | P6.6.1 (v1) |
| `file.timestomp` | `bool` | `file.attr_change`, `file.write_close` | FIM: mtime moved backwards | P3.4.1 |
| `file.has_caps` | `bool` | file kinds with metadata | file capability xattr present | P3.5.3 (needs a `FileMeta` field, B.2) |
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
| `ref` | all but bool, text, path, args | sequences only: equals a field of an earlier step (7.4) | n/a |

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
- A `path` glob must start with `/` or `~` (5.6). Matching is lexical:
  the matcher does not resolve `..` or follow symlinks. Unlike resolved
  paths, `process.requested_path` can be relative (4.5). The matcher does
  not prepend a working directory, so absolute globs miss relative names.
- Case is exact unless `nocase` is set.
- On a truncated value a glob is false, except a glob `P/**`: it is true
  when the kept bytes begin with a match of `P` followed by `/`. For a
  truncated `process.requested_path`, this proves only the byte prefix,
  not that the executable lies below `P`.
- Reference semantics: the parser compiles each glob into an anchored
  byte regex with Unicode off.

### 5.6 Home directories: `~`

- In `eq`, `prefix` and `glob` patterns of `path` fields, a pattern that
  is `~` or starts with `~/` stands for one pattern per home directory:
  `~` is replaced by each. Anywhere else `~` is a literal byte. `~user` is
  an error. In `text` and `args` fields `~` is always literal.
- The agent's `rules::homes` loader (P3.1.10) reads `/etc/passwd` as
  bytes, not UTF-8. Only the first 65536 physical lines are eligible.
  Count and drop later lines and lines over 64 KiB excluding LF. Ignore
  blank lines, lines starting with `#`, `+` or `-`, and entries without
  an absolute path in the sixth colon-separated field. Include service
  accounts and `/root`, not only `/home/*` (DETECTION.md).
- Resolve directory aliases, including ordinary symlinks, before removing
  duplicates. Use canonical path bytes without a trailing slash; exclude
  `/` and aliases of `/`. Resolution uses `openat2` without magic links
  and the directory's `/proc/self/fd` link. Count and skip unresolved
  entries, including missing directories, NULs, input paths of 4096 bytes
  or more and resolved names over 4096 bytes. Keep the first 4096 distinct
  homes in file order and return them in byte order. Count each later
  entry outside that set, not aliases of retained homes.
- A successful read can yield an empty set, even when every eligible home
  was unresolved. It replaces the previous list only on publication. A read
  failure (including a non-regular file, final symlink, file over 4 MiB or
  byte count differing from the initial size) uses no partial input. Keep
  the last successfully read and published list, even if empty. Without
  one, a failure falls back to the literal `/root` alone.
- Expansion happens at compilation. Startup and SIGHUP reload each take
  one snapshot per candidate, outside publication locks and off the event
  path because filesystem calls can stall. The agent logs which fallback
  it uses and counts drops, unresolved entries and read failures in
  `rule_health`, even for a refused candidate. A change to `/etc/passwd`
  alone does not trigger a rebuild. A future FIM watcher should request a
  reload so matchers and homes still change together.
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
- Limits (section 10): pattern length, compiled size per regex, and total
  compiled size. A regex's compiled size is the smallest byte `RegexSet`
  `size_limit` (within 1/64) under which it builds alone as the shared
  matcher builds it: the limit applies to the forward NFA and to the
  reverse NFA kept for the lazy DFA, while each grows. Exceeding a limit is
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
missing data must not suppress a detection. A rule that needs the data
says so with `exists: true`. Zero, false, empty text and an empty argument
list are present values. Reserved names (4.13) are not absent fields.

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

For actor and target lookups the tree uses the full `ProcessKey` and
`ts_mono_ns`, never pid alone. It selects the last retained lifetime
first seen by that time, including its exit instant unless a restart
shares it. A delayed exit can separate the old image and creator from a
newer snapshot of the same key. A late event within the old lifetime can
still use them. Before first sighting, in a gap, at an ambiguous restart
or after eviction or expiry, tree facts are absent. Direct event evidence
remains available. A refused restart cannot reopen a shared exit instant:
either retained side records the ambiguity, including on readmission.
Once both sides are gone the tree has no history of that boundary.

The startup walk supplies current facts, not history. A seed's snapshot,
parent link and exec facts are available only at or after the consumer's
handoff time on the event clock. An earlier fork can prove the creator's
identity, not its seeded image. The handoff time does not order live
updates: an earlier queued exec or exit takes precedence over the seed.

### 6.2 Parent means creator

- The parent is the process that created the acting process (the actor
  of its `process.fork`), not the current parent. When a process is
  orphaned the kernel re-parents it to init or a subreaper; a double fork
  is the usual way to hide where a process came from. Lineage rules follow
  the creator so that `nginx` → `sh` → (fork, `sh` exits) → `python` still
  shows `nginx` as an ancestor.
- A fork binds the creator's lifetime, even before its first snapshot.
  An earlier fork can establish identity before the first observed exec,
  but not across a known birth or restart. It does not backdate the image.
  Exec and re-parenting do not change that link. A retained creator can
  have exited before the event. Losing the record makes even
  `process.parent.key` absent: never retry by key or switch to a reaper.
- Only without a known creator does the tree follow `ProcessSnapshot.parent`
  (for example the current parent in a `/proc` seed). This link also needs
  a retained record; a younger lifetime cannot fill an older snapshot's
  link. A live snapshot naming the full key can establish the seeded
  parent's identity before handoff, but not its image or parent link.

### 6.3 Ancestors

- The ancestor chain starts at the parent and follows creators upward. It
  stops before a missing link or cycle, after pid 1 (included), or after
  16 ancestors. Alert evidence has a separate 16-entry limit including
  the actor (`ALERT_PROCESSES_MAX`, 8.2).
- `process.ancestors.<field>` is true when it is true for any process in
  the chain. Each `process.ancestors.*` entry is tested on its own: two
  entries in one map can be satisfied by two different ancestors. "One
  ancestor with both properties" is not expressible in v1 (B.3).
- `EventFields::values` yields one candidate per ancestor, nearest first.
  Test all operators of one entry on the same candidate. A missing field
  gives `None` for that ancestor, not an end to the walk. An empty chain
  gives one `None` (6.4).
- For relatives and targets the tree uses a retained snapshot no later
  than the event. As in 4.5, the latest stored exec must also be no later
  than the event. A fork can establish a creator's key and pid before its
  name or arguments are known.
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
is written `process.tty: {exists: false}`; B.2 (item 8) records why that
is approximate today. An optional `auth.session` is not the kernel session
id. An authentication report does not establish a login origin.

## 7. Sequences and thresholds

**Supported subset.** The compiler accepts 2–8 ordered steps with scalar
`by` fields. In a two-step sequence only, step two can use `ref` on a
field directly in its top-level conjunction to compare with step one.
The evaluator checks presence, then looks up the exact typed tuple of
`by` and reference values. Missing values never join. Preflight rejects
nested or other references, multi-valued keys, `process.first_seen.exe`
(asynchronous) in sequences, and all thresholds, even for disabled rules.
The broader reference and threshold semantics below are design targets.

### 7.1 Sequence form

```text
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

```text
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
  plus the window. While draining queued events the consumer advances
  expiry by monotonic event time, never backwards. Only an empty queue
  permits an idle sweep using the current boot clock.
- Negative steps (absence of an event) are not in v1: no MVP catalog rule
  needs them (Appendix A).
- State lives in memory. A restart, host or boot change, or publication of
  a new rule generation clears all partials and replay history. Within a
  stream, event ids at or below the last processed id are ignored.
- Every chain grouped by `process.key` respects exec and exit boundaries,
  regardless of its first step. An explicit matching step can advance a
  chain across exec or complete it at exit. Otherwise exec drops pending
  evidence from the previous image; exit leaves no pending chain for that
  lifetime. Bounded exec and exit records (barriers) reject late starts
  from an older image. Barriers expire once their age exceeds the longest
  window among enabled sequences grouped by `process.key`, not the format's
  one-hour maximum.

### 7.6 Threshold form

```text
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
- Bounded memory: a group holds at most `count` entries. An entry is the
  event's time and event id (for evidence, 8.2), plus for `distinct` a
  64-bit keyed hash of the value; a repeated value refreshes its entry.
  Hash collisions can only undercount.
- Expiry: entries older than the window are dropped; an empty group is
  removed.

### 7.7 State limits

Sequence partials retain the original step events. In addition to the
count limits below, a 16 MiB budget on estimated retained event bytes
can force earlier eviction. This is not a bound on total memory usage.
`alerts.sequence_active` counts live partials. `alerts.sequence_evicted`
and `alerts.sequence_barrier_evicted` count capacity evictions of partials
and barriers respectively across publications. Only partial evictions
trigger the rule evaluation health gate. Neither counter contributes to
work exhaustion. Thresholds,
per-rule health reports and the sizing model below are targets.

| State | Per rule | Total |
|---|---|---|
| Sequence partials | 4096 | 16384 |
| Threshold groups | 1024 | 4096 |
| Entries per threshold group | `count` (at most 256) | |

- Eviction: at a per-rule bound, the rule's oldest entry (earliest first
  step for a partial, oldest last update for a group) is evicted. At a
  total bound, the oldest entry of the rule with the most entries is
  evicted.
- Target reporting: the first eviction of a rule in each 60 s interval
  raises a health signal with the rule id and
  the counts, shown by `ctl status`.
- Why evict the oldest: old partials are the likeliest to expire unmatched;
  an attacker who floods a rule's first step to push out a real partial
  also raises the health signal.
- Target sizing model: 16384 partials of under 1 KiB each and 4096
  groups of at most 256 entries of 24 bytes, about 40 MiB in total, inside
  the memory budget (PLAN.md section 8); typical use is far below. The
  engine config may lower the bounds, not raise them.

## 8. Alerts

### 8.1 From rule to alert

A new, unsuppressed match produces one `alert.raise` event. Its process
is the actor of the matching event: for a sequence, the last step; for
a threshold, the event that reached `count`.

| `Alert` field | Value |
|---|---|
| `Alert.rule_id` | `id` |
| `Alert.title` | `title`, as written |
| `Alert.category` | `category` |
| `Alert.severity` | the override's `severity` (9.4), else `severity` |
| `Alert.confidence` | `confidence` |
| `Alert.attack` | `attack` |
| `Alert.count` | 1; dedupe (8.3) raises it |
| `Alert.evidence` | 8.2 |

### 8.2 Evidence

| `Evidence` field | Single-event | Sequence | Threshold |
|---|---|---|---|
| `Evidence.events` | the event | one event per step, in step order | the group's events, newest first, at most 32 (with `distinct`: the newest event per value) |
| `Evidence.processes` | the chain from the session leader (or the oldest known ancestor) down to the alert's process, at most 16 | same, for the last step's process | same, for the last event's process |
| `Evidence.user` | auth kinds: `auth.user`; others: the alert process's real uid, with the account name when known | same, last step | same, last event |
| `Evidence.login_ip` | auth kinds: `auth.source`; others: `process.login_ip` | same, last step | same, last event |
| `Evidence.files` | file kinds: `file.path` and `file.id`; `process.exec`: `process.exe` and `process.exe_id`; module and kexec loads: their path and id | the files of every step, without duplicates | the files of the events in `events` |
| `Evidence.connections` | `net.connect`, `net.accept`, `net.listen`, `net.close`: the `Connection` | the connections of every step | the connections of the events in `events` |
| `Evidence.target` | `process.ptrace`, `process.vm_write`: `target.key`; `process.fork`: the child; `file.sensitive_read`: its target process | the latest step that has one | the last event's |

Lists are cut at the `limits.rs` bounds (`ALERT_EVENTS_MAX`,
`ALERT_PROCESSES_MAX`, `ALERT_FILES_MAX`, `ALERT_CONNECTIONS_MAX`) and
flagged truncated; a process chain that is too long keeps its newest
entries (the alert's process and its nearest ancestors). To fill
`events` for thresholds, each threshold entry keeps the event id with its
time (7.6). Files and connections come only from events the evaluator
still holds when the match completes: for a threshold that is the last
event, since a group entry keeps no other facts (7.6); a step or entry
known only by id is cited in `events` without them. `syte-ctl alerts show`
returns the stored evidence and any retained cited events, not a new walk
of the live process tree.

`Evidence.first_seen` and `Evidence.last_seen` start at the alert
event's `ts_wall`; `Evidence.dedupe` holds the key of 8.3.

### 8.3 Dedupe key

DETECTION.md: "same rule + same process key + same object within a window
is one alert with a count". The window and what a repeat changes are in
DETECTION.md (alert model); this table fixes the object per kind. A repeat
updates the count and last seen, not the first match's cited events,
process chain, file digests or severity.

| Kinds | Object |
|---|---|
| `process.exec` | `process.exe_id`, else `process.exe` |
| `process.ptrace`, `process.vm_write` | `target.key` |
| `process.cred_change` | `cred.new.euid` |
| `process.rename` | `rename.new` |
| `process.memfd_create` | `memfd.name` |
| `process.fork`, `process.exit` | none |
| file kinds | `file.id`, else `file.path` |
| `net.connect`, `net.accept`, `net.close` | `net.remote.ip` and `net.remote.port` |
| `net.listen` | `net.local.port` |
| `net.raw_socket` | `net.raw.family` and `net.raw.protocol` |
| `net.promisc` | `net.promisc.interface` |
| auth kinds | `auth.source` and `auth.user.name` |
| `kernel.module_load`, `kernel.module_unload` | `kernel.module.name` |
| `kernel.bpf_load` | `kernel.bpf.name`, else `kernel.bpf.prog_type` |
| `kernel.kexec_load` | `kernel.kexec.id`, else `kernel.kexec.path` |
| `kernel.mount` | `kernel.mount.target` |

- Single-event rule: (rule id, process key, object of the event).
- Sequence: (rule id, process key and object of the last step's event).
- Threshold: (rule id, the `by` values). The process varies between the
  events of a group (one `sshd` per connection), so it is not part of the
  key.
- An absent part of the object is left out of the key.
- File kinds include `file.rename_to` (its destination) and
  `file.sensitive_read`. Each part is compared as text in its wire form
  (the common crate's `KeyPart`): IP addresses in canonical form, an
  IPv4-mapped address as IPv4 (5.7); a truncated text value differs from
  the same bytes untruncated.

### 8.4 No templating

Titles and descriptions are fixed text in v1. Event values reach outputs
only through evidence, which is bounded and redacted for remote outputs
(OVERVIEW.md, outputs). A templating feature, if ever needed, is a format
revision.

### 8.5 Alerts without a rule

Some alerts come from no rule file. Their rule ids use a namespace with a
`:`, which no rule id of 2.4 can contain, so they can never collide with
a rule or be named by an override:

| Rule id | Raised by | Category | Dedupe object |
|---|---|---|---|
| `fim:content-changed` | live digest comparison | `integrity` | path, file id, previous and current digests, with the triggering process if known |
| `fim:<entry>` | watchlist design (FIM-WATCHLISTS.md 5.1) | `integrity` | set by P3.4.1 |
| `ioc:<list id>` | a SHA-256 IOC match (IOC-LISTS.md 1) | `malware` | `file.id`, else `file.path`, with the process of the triggering event |
| `yara:<namespace>:<rule>` | a public YARA hit (YARA.md 8) | `malware` | as for an IOC hash match |
| `network:<signal>` | [live network audit](DETECTION.md#network-audit) | `anomaly` | socket namespace and phase/endpoint or resolver/type, plus signal-specific evidence; caller if known |
| `agent:<name>` | the agent about itself (health) | `anomaly` | none |

Known-bad alerts take the list's `severity` and `confidence` hints, the
title `Known bad file content` followed by `: <label>` when the entry
has a label (list content, never text from the monitored system) and no
ATT&CK ids. Health alerts have fixed titles and ids such as
`agent:queue-loss`, `agent:pack-refused` and `agent:local-rules-skipped`
(DETECTION.md, alert model).

## 9. Response, modes and overrides

### 9.1 Actions

`response` is a list of action maps, at most 4, each action at most once.
These are rule-format names, not a list of manual `respond` commands.

| Action | Proposed effect | `target` (default first) | Parameters |
|---|---|---|---|
| `kill` | Kill process | `process` | `tree`: bool, default `false` (the process and its descendants) |
| `suspend` | Suspend process | `process` | `tree`: bool, default `false` |
| `quarantine` | Quarantine file | `file` on file kinds, else `exe` | none |
| `block_exec` | Block execution | `file` on file kinds, else `exe` | none |
| `block_ip` | Block IP | `net.remote.ip` on the kinds that have it (4.9), `auth.source` on auth kinds, else `process.login_ip` | `expiry`: duration 1m to 30d (units of 7.3 plus `d`), default `1h` |
| `isolate` | Isolate host (v1) | none | reserved: an error until P6.7.4 |

- `process` is the acting process of the selected event; `file` is its
  `file.id` and `file.path`; `exe` is `process.exe_id` and `process.exe`.
- In a sequence, `step: <alias>` selects the step whose event supplies
  the target; the default is the last step. In a threshold the event is
  the one that reached `count`.
- The parser checks that the target exists on the selected event's kinds.
- Example: `response: [{action: block_ip, target: auth.source, expiry: 1h}]`.

### 9.2 When actions run

The live behavior evaluator reports matches only. It does not execute a
rule's `response`, even under a `protect` policy.
[Manual response](RESPONSE.md#forward-eligibility) has separate checks.

The [proposed automatic policy](RESPONSE.md#outside-the-manual-path)
would require `protect` (9.3), an eligible category and confidence at
least `min_confidence` (default `high`, lowered only by an override, 9.4).
It would exclude `pua` and `anomaly` by default, honor
[allowlists](ALLOWLISTS.md), check the critical-process guard and action
rate limit, and audit every action (ADR-0006).

ADR-0006, no automatic kill in the built-in pack: `kill` in a rule from a
pack source (packaged or updated) is a load error (R034). Only an operator
can add it, in a local override's `response` or in a local rule. The other
actions may appear in pack rules but cannot turn on `protect`.

### 9.3 Modes

Modes are operator data, never rule content: a pack must not be able to
raise its own mode (ADR-0006: `audit` by default for every rule). A rule
document has no `mode` key (R035). `syte-ctl rules list --json` distinguishes
`policy_mode` from the live `effective_mode`: `off` stays off, while
`audit` and `protect` policies both run as `audit`. The engine computes
the policy mode using the first of these that applies:

1. `off` for `status: deprecated`, whatever an override says;
2. the `mode` of a local override naming the rule;
3. `off` for `status: disabled`;
4. for `status: experimental`, the global mode capped at `audit`;
5. the global mode (`agent.toml`, default `audit`).

| Status | No override mode | Override `off` | Override `audit` | Override `protect` |
|---|---|---|---|---|
| `stable` | global | `off` | `audit` | `protect` |
| `experimental` | global capped at `audit` | `off` | `audit` | `protect` |
| `disabled` | `off` | `off` | `audit` | `protect` |
| `deprecated` | `off` | `off` | `off` | `off` |

"Capped at `audit`": `off` stays `off`, `audit` and `protect` give
`audit`. An override without `mode` (only `severity`, `min_confidence`
or `response`) leaves the status rows 3 to 5 in force.

- An override's mode wins over the status and over the global mode,
  including a global `off`. So an operator may enable a rule shipped
  `disabled` (`mode: audit` or `protect`: an opt-in), and may select a
  `protect` policy for an `experimental` rule. Both are deliberate acts
  in a local file: ADR-0006 forbids a pack, not the operator, to raise a
  mode.
- A `deprecated` rule stays off even under an override (W004): its
  condition is no longer maintained and its id is kept only so overrides
  that name it stay valid (2.4). An override of a rule that a newer pack
  deprecated therefore turns into W004, and one of a rule the pack no
  longer has into W003; neither breaks local configuration.
- `RuleSet::effective_mode(rule, global)` computes this from the loaded
  set; the evaluator passes the global mode from the configuration when it
  compiles the set (P3.1.3).

What `off` means for loading and evaluation:

- A rule whose effective mode is `off` is still parsed and validated: an
  invalid disabled or deprecated rule fails its pack (11.3) or its local
  file. Why: a pack is tested as a unit, so an invalid rule in it means
  corruption whatever its status, and a rule an operator enables later
  must not turn out to be broken then.
- It holds its id (R014) and counts toward all loaded-set totals in
  section 10, including compiled regex bytes, expanded literal and glob
  bytes, and matcher links. These totals do not depend on mode.
- The evaluator leaves it out of dispatch: it is not evaluated, gets no
  matcher and keeps no state. Only enabled rules consume the matcher
  construction budget and its `RegexSet` allowance. A mode or override
  change takes effect on reload, which checks both budgets again.

### 9.4 Override documents

A local file in `rules.d` can change a pack or local rule without copying
it. An override document has these keys; any other key is an error.

| Key | Type | Required | Meaning |
|---|---|---|---|
| `format` | integer | yes | `1` |
| `override` | text | yes | the id of the rule to change |
| `mode` | enum | no | `off`, `audit`, `protect` |
| `severity` | enum | no | replaces the rule's severity |
| `min_confidence` | enum | no | `low`, `medium`, `high`: proposed automatic response threshold (9.2), not the alert's confidence |
| `response` | list | no | replaces the rule's `response`; may contain `kill` |
| `comment` | text | no | why, up to 512 bytes (in the file, not in `rules list`) |

```yaml
format: 1
override: LNX-PERSIST-0004
mode: protect
min_confidence: medium
comment: change ticket 42
```

- At least one of `mode`, `severity`, `min_confidence`, `response` must be
  present.
- Overrides are operator data: an override document in a pack is an
  error (R006, the code for a document of the wrong kind) and fails the
  pack.
- At most one override per rule id across all local files. A second one is
  an error (R036) and its file is skipped.
- An override naming an unknown id is a warning (W003), not an error: a
  pack update may retire a rule, and that must not break local config.
- `mode: off` is the per-rule disable of DETECTION.md; 9.5 says how
  `ctl` writes it.
- The pack manifest, pack versions and rollback are in
  [PACKS.md](PACKS.md). Allowlists: [ALLOWLISTS.md](ALLOWLISTS.md).

### 9.5 Enable and disable with `ctl`

As root, use `syte-ctl rules set <id> --mode off` to disable a loaded
behavior rule, or `--mode audit` to opt in. `set` accepts `--mode`
(`off`, `audit` or `protect`), `--severity` or both. It replaces the
whole managed override: omitted fields do not carry over.
`syte-ctl rules reset <id>` removes that override, restoring the policy
of section 9.3, which may itself be off.

Example of the override syntax, not the generated file:

```yaml
format: 1
override: LNX-PERSIST-0004
mode: off
comment: "disabled with ctl"
```

- The agent manages `ctl-<id>.rules.yaml` in `rules.local_dir`. It writes
  a managed header and a comment recording the caller's uid. It refuses
  unsafe locations, files without the header and conflicts with another
  loaded override. `set` refuses unknown and deprecated rules; `reset`
  can remove a stale managed file. An absent file needs no removal.
- Before changing a file the agent tries the proposed contents with the
  rule loader. It writes by temporary file and rename, or removes the
  managed file, then reloads. Check the reply: a refused reload leaves the
  disk change in place but does not change the running generation.
  `syte-ctl config check` checks `agent.toml`, not rules or pack contents.

## 10. Limits

The parser and loader report source limits by name (R005, R027, R037).
The compiler checks expansion and matcher budgets before publication.
The numbers fit the catalog (Appendix A) with margin; the largest expected
rules are the data-stealer path lists (about 100 globs) and the recon
command list (about 40 names). A format revision can raise them.

| Limit | Value | Reason |
|---|---|---|
| Rule file size | 1 MiB | a pack rule is a few KiB; bounds parser memory |
| Documents per file | 256 (packs: 1) | local files group overrides |
| Collection nesting | 16 | deepest valid rule is about 10 |
| Scalar length | 8192 bytes | longest field value is a command line (8192) |
| Rules per pack | 4096 | catalog v1 is about 150 rules |
| Local rules plus overrides | 4096 | same order as a pack |
| Loaded rules in total | 8192 | bounds compile time and dispatch tables |
| `id` | 46 bytes | `LOCAL-` plus 40 |
| `title`, `description` | 256, 4096 bytes | `TITLE_MAX_BYTES`; readable text |
| `false_positives`, `references` | 16 and 8 entries of 512 bytes | prose, not data |
| `attack` | 16 | `ALERT_ATTACK_MAX` |
| Field conditions per rule (all steps) | 64 | catalog rules use under 10 |
| Combinator depth | 4 | readable conditions; bounded recursion |
| Values in one list | 256 | long lists belong in IOC lists |
| Text patterns per rule | 512 | before `~` expansion |
| Globs per rule | 256 | data-stealer lists |
| Regexes per rule | 32 | regex is the costly operator |
| Regex pattern length | 1024 bytes | readable; bounds compile time |
| Compiled size per regex | 256 KiB (`size_limit`) | rejects patterns with huge automata |
| Compiled regex size, all rules | 32 MiB | memory budget (PLAN.md section 8) |
| Literal pattern bytes after `~` expansion, all rules | 16 MiB | Aho-Corasick and glob set memory |
| Home inputs before deduplication | 65536 | passwd line bound (5.6) |
| Home directories in `~` expansion | 4096 | 5.6 |
| Matcher links, all rules | 1048576 | includes empty patterns and kind fanout |
| Matcher construction, enabled rules | 64 MiB | aggregate reservations, not process memory |
| RegexSet reservations, enabled rules | 32 MiB | within the construction budget, includes globs |
| Sequence steps | 2 to 8 | catalog needs 2 or 3 |
| `by` fields | 0 to 4 | state key size |
| References per step | 4 | partial identity size |
| Window | 1s to 1h | state lifetime; brute force at one try a minute still fits |
| Threshold `count` | 2 to 256 | entries kept per group |
| Actions per rule | 4 | one per kind of target |
| `block_ip` `expiry` | 1m to 30d | blocks always expire |
| State | 7.7 | bounded memory |

Compilation checks **all** loaded rules, even `off` ones
(9.3). The 16 MiB total counts each expanded literal or glob once, not
once per kind. The separate 1,048,576-link cap counts each expanded text
pattern (including regexes, duplicates and empty strings) once per rule
kind supporting its field. A `~` pattern with no homes adds no links.
The caller supplies canonical, absolute, non-root home paths (5.6); the
compiler rejects invalid or excessive inputs rather than trimming them.

Unlike the loaded-set totals in 9.3, construction budgets apply only to
matchers actually built (no `off` rules). Before copying expanded inputs
the compiler charges every enabled kind and field against one 64 MiB
budget for operators, literal keys, links and automata. Within it, the
sum of byte `RegexSet` builder size limits is at most 32 MiB, including
generated globs and both forms of a final `/**`. A group's limit is 512
per pattern plus each regex's compiled size (5.9), so every regex that
validates also builds in a group of its own. This is separate from
the compiled regex total checked by the loader for all rules. Before
building each Aho-Corasick automaton the compiler also reserves for its
deduplicated needles and inherited suffix matches from the same 64 MiB.
These reservations do not bound parser scratch space or peak RSS. A failed
reservation or build rejects the candidate as a whole; no partial matcher
set is returned (reload policy in 11.3).

## 11. Validation and versioning

### 11.1 Reports

Each finding carries the file path, line and column, the rule id when
known, the key path (for example `sequence.steps[1].match.process.exe_id`),
a code from 11.2 and a message. The parser keeps going after an error to
report up to 100 findings per file, but any error makes the document
invalid. If warnings fill the cap, the first error displaces the last
warning, including when a later document or load check rejects the file.
The agent separately logs at most 100 finding lines per load and counts
omitted lines. Messages never echo more than 64 bytes of the offending
value.

### 11.2 Codes

Errors:

| Code | Condition |
|---|---|
| R001 | file unreadable, over the size limit, not UTF-8, has a BOM or a control character |
| R002 | YAML syntax error |
| R003 | forbidden YAML feature: anchor, alias, tag, merge key, directive, complex key, null value |
| R004 | duplicate key |
| R005 | nesting, scalar length or documents per file over the limit |
| R006 | empty document; a document with neither or both of `id` and `override`; an override in a pack |
| R007 | `format` missing or not an integer |
| R008 | `format` not supported (newer than this parser, or not `1`) |
| R009 | unknown key in a rule, sequence, step, threshold, action, override or operator map |
| R010 | required key missing |
| R011 | wrong YAML type for a key |
| R012 | value not allowed: enum name, length, count, empty list |
| R013 | malformed id; `LNX-` id outside a pack or `LOCAL-` id in a pack; pack file stem or directory does not match the id |
| R014 | duplicate id across the loaded sources |
| R015 | malformed or duplicate ATT&CK id |
| R016 | not exactly one of `event`, `sequence`, `threshold`; top-level `match` beside `sequence` or `threshold` |
| R017 | unknown event kind, `alert.raise`, or a kind listed twice |
| R018 | unknown field name |
| R019 | reserved field not available in this agent build (4.13) |
| R020 | field defined for none of the kinds of its rule or step |
| R021 | operator not valid for the field's class; `nocase` alone or with `regex`; `ref` outside a sequence |
| R022 | bad literal: integer form or width, address, CIDR with host bits, pattern longer than the field limit |
| R023 | bad glob: `**` placement, set, brace, escape, `path` glob not starting with `/` or `~` |
| R024 | `~user` in a path pattern |
| R025 | bad regex: syntax (including look-around and backreferences), length, compiled size |
| R026 | combinator with an empty list or map, or nested deeper than 4 |
| R027 | per-rule limit exceeded (10) |
| R028 | sequence step count; alias syntax, reserved alias, duplicate alias |
| R029 | `ref`: unknown or later alias, field not on that step's kinds, class mismatch or not allowed, more than 4 |
| R030 | `by`: field not on every kind, class not allowed, more than 4 |
| R031 | duration syntax or range |
| R032 | threshold `count` range; `distinct` field class or not on the kinds |
| R033 | `response`: unknown or repeated action, bad parameter, target not on the kinds, `isolate` before P6.7.4 |
| R034 | `kill` in a rule from a pack source |
| R035 | `mode` key in a rule document |
| R036 | override without a change key, or a second override for one id |
| R037 | global limit exceeded: rules per pack, loaded rules, compiled regex size, literal pattern bytes |

Warnings (the document still loads):

| Code | Condition |
|---|---|
| W001 | symlink or unexpected file skipped (2.3) |
| W002 | field defined for some but not all kinds of its rule or step (absent on the others) |
| W003 | override names an unknown rule id |
| W004 | override names a `deprecated` rule (it stays off) |

### 11.3 Failure policy

- Before any rule is parsed, the whole pack (every content kind) is
  verified against its manifest; a pack refused there parses nothing
  (PACKS.md 7.4, 8).
- Pack sources load all or nothing. One invalid rule fails the whole pack.
  Loading the rest could hide a detection gap. Rollback to a previous
  pack belongs to the separate update design (P6.7.3). A packaged pack
  that fails at startup loads no pack rules and signals a critical health
  alert.
- Local files load per file: an invalid file is skipped with all its
  documents and raises a health alert; other files and the pack still
  load. A skipped override can remove either an opt-in or a disable;
  check the running policy with `syte-ctl rules list`.
  Files are checked in byte order of their paths (2.3): a file that
  repeats an id or an override of an earlier loaded file is skipped
  (R014, R036). Overrides are then checked against the rules that load
  (R033); the files that fail are skipped together and the rest is checked
  again without them. A skipped file holds no id, override or total.
- `load_compiled_rules` checks expansion limits and rejects unsupported
  constructs (section 7) even when off. Healthy input needs
  one shared matcher build. A failed build is isolated by testing prefixes
  of enabled contributions, keeping disables in effect. An override that
  enables an otherwise off rule owns its activation. Skip the responsible
  local file or reject the pack and reconsider locals without it. All
  builds, including probes and retries, share 16 attempts. Exhaustion
  rejects the entire candidate, not the pack by default. If the pack had
  already failed, the rejection keeps the pack's findings.
- Reload (SIGHUP): publish the complete generation and configuration
  together. A refused pack blocks the reload if a pack is active. With
  no active pack, startup or reload can publish a local-only generation.
  Skipped local files do not block publication. A generation-wide failure
  prevents startup or leaves the running configuration and generation
  unchanged (OVERVIEW.md, "Loading detection content").

### 11.4 Format versions

- Every document declares `format`. This parser accepts exactly `1`.
- A newer `format` is error R008: in a pack the pack fails; in `rules.d`
  the file is skipped. A pack declares its rule format version in its
  manifest (`format_behavior`, PACKS.md 4.2), so an agent that does not
  read it refuses the pack with P008 before it parses any rule.
- Any change a v1 parser would reject or read differently (a new key,
  operator, combinator or semantics) is a new format version. New event
  kinds and the activation of reserved fields are not: they come with an
  agent release and its field table, and packs that use them declare the
  minimum agent version.
- New values of an enum a rule can name (the `enum` fields of section 4,
  `event.kind` included) are treated like new event kinds: no format
  version bump. An older agent rejects such a value (R012, or R017 for an
  event kind). A pack that uses one declares in its manifest the minimum
  agent version that knows it (`min_agent`, PACKS.md 4.3), so an older
  agent refuses the whole pack with P009, which names the version it
  needs, before any rule is parsed.
- A later parser either reads `format: 1` documents with exactly these
  semantics or rejects them with R008; it never reinterprets them.

## 12. Dispatch and cost

So that rule authors know what is cheap:

- Rules are indexed by event kind. An event visits only the rules of its
  kind; each step contributes its kinds and field tests. Process-key
  sequences also see exec and exit for invalidation. There is no wildcard kind.
- Single-event and sequence passes use separate byte matchers under one
  construction budget (section 10). Within each pass, enabled rules share
  matchers by kind and field: `eq`
  uses hash lookups, `prefix`, `suffix` and `contains` use overlapping
  Aho-Corasick searches, `glob` and `regex` share a `RegexSet`. The first
  text test computes hits for that field and ancestor depth in that pass.
  Arguments contribute separately to the same hit flags; `cmdline` is a
  different field. Hits never carry over to another event.
- Fields cost by tier: (1) envelope, snapshot and payload fields, including
  `target.key` and `target.pid`: direct reads, `net.remote.ioc`: one
  lookup per pass (4.9), and `process.first_seen.exe`: one lookup per exec,
  and a second evaluation of the event for a path that may be new, if a
  rule read the field (4.5); (2) tree fields: exec facts
  on non-exec kinds, `process.parent.*`, other `target.*` fields and
  `process.ancestors.*` (up to 16 ancestors);
  (3) engine signals (4.13): read if present, never awaited; (4) sequence
  and threshold state. The evaluator tests tier 1 conditions first and
  goes further only while the rule can still match. Correlation stages
  all step results before advancing any chain. Even when the pass exhausts
  its work budget, exec and exit still invalidate pending evidence for
  `process.key` without advancing or starting a chain.
- Authors should give every rule a cheap, selective tier 1 condition
  (`process.exe`, `process.name`, `file.path`), prefer `prefix` and `glob`
  to `regex`, and use lists rather than regex alternation.
- No scripting and no user-defined functions (ADR-0004).

### 12.1 Single-event work limits

Two allowances cover **one pass on one event**, not one rule, argument
or ancestor. They limit work, not time or memory. Compilation success
(section 10) does not guarantee every input will fit.

- **67,108,864 ordinary units** cover rule and condition visits, field
  candidates, operators, scalar list items, command-line joins, matcher
  calls and scratch slots, literal scans, overlapping occurrences, regex
  result slots and visits to matching predicates. A repeated literal hit
  still costs an occurrence but sets its targets only once per candidate.
- **276,824,064 scan units** cover regexes and globs. Before each search,
  charge `(input bytes + 1) × group reservation`, including on misses.
  Each argument has an end position even when empty. The reservation is
  the kind and field's `RegexSet` size limit before deduplication. Each
  regex contributes 512 plus its compiled size (5.9). Each generated glob
  contributes `512 + 192 × (home bytes + source bytes)` per form, counting
  the original `~` in the source and both forms of a final `/**`.

The separate scan limit keeps the ordinary work ceiling unchanged while
allowing a 32 KiB group over 8,448 positions (8,192 argument bytes plus
256 ends, or spaces and one end after joining). That allows, for example,
16 regexes reserving 2 KiB each or four 40-byte command-line globs. A
`~/**` over 128 ten-byte homes reserves 819,200 bytes. Scanning an 81-byte
path costs 67,174,400 scan units, already above the ordinary ceiling. Larger
expansions or multiple fields can still exhaust the shared scan allowance.

For those four 40-byte globs and that 128-home expansion together, the
scan charge is `32768 × (cmdline bytes + 1) + 819200 × (cwd bytes + 1)`
when both fields are searched. A 255-byte `cwd` leaves room for exactly
2,047 command-line bytes. At 2,048 bytes the event exceeds the limit by
32,768 units. An 8 KiB command line leaves room for only nine path bytes,
not even a ten-byte home. These boundaries assume no other scans.

An exact fit succeeds. Arithmetic overflow or either allowance running
short returns `WorkExhausted` for the **whole pass**, never a missing
field, a false predicate under `none` or a partial list of matches. Even
under `any`, exhaustion aborts before a later true alternative and discards
earlier rule hits. Both allowances reset on the next evaluation. The live
consumer (P1.6.4) counts exhaustion once per input. Single-event and
sequence passes are independent: a successful pass can still report.
The consumer uses the separate health alert gate with a store and
aggregate logging without one (OVERVIEW.md).

### 12.2 Scoped release sample

One warm `rule_matches` call per case and outcome, single-threaded, one
parsed rule and an empty tree. Each home is ten bytes. Times are rounded
to microseconds; the scan charge is identical for a hit and a miss.

| Input | Ordinary units (hit / miss) | Scan units | µs (hit / miss) |
|---|---:|---:|---:|
| 16 regexes, 8 KiB `cmdline` | 8239 / 8238 | 191388480 | 595 / 567 |
| 4 × 11-byte globs, 8 KiB `cmdline` | 8215 / 8214 | 85993728 | 760 / 1006 |
| 4 × 40-byte globs, 8 KiB `cmdline` | 8215 / 8214 | 268468224 | 736 / 789 |
| 4 × 40-byte globs, 2,047-byte `cmdline` hit, 128 homes, `~/**`, 255-byte `cwd` | 2589 / 2588 | 276824064 | 436 / 207 |
| 128 homes, `~/**`, 80-byte path | 520 / 519 | 66355200 | 88 / 23 |
| 128 homes, `~/**`, 81-byte path | 520 / 519 | 67174400 | 97 / 23 |

Reproduce with `cargo test --offline --locked -p syte-engine --lib
--release representative_scans -- --nocapture --test-threads=1`. Timing
includes evidence preparation on a hit but excludes parsing, compilation,
tree observation, alert construction and delivery. These samples do not
measure a full pack or establish the sensor-to-alert p99 target (PLAN.md
section 8).

## 13. Formal summary

`[x]` is optional, `{ }` is a YAML map whose keys may come in any order,
`a | b` is a choice, `[x, ...]` a non-empty YAML list. Every map rejects
keys not listed. Limits are in section 10.

```text
file       = document { "---" document }
document   = rule | override

rule       = { format: 1, id: ID, title: TEXT, description: TEXT,
               false_positives: [TEXT, ...], [references: [URL, ...]],
               [attack: [TECHNIQUE, ...]], severity: SEVERITY,
               confidence: CONFIDENCE, [category: CATEGORY],
               [class: standard | sensitive],
               [status: stable | experimental | disabled | deprecated],
               ( event: kinds, [match: cond]
               | sequence: seq
               | threshold: thr ),
               [response: [action, ...]] }
kinds      = KIND | [KIND, ...]                  # 3.3, no alert.raise

cond       = { entry, ... }                      # AND, never empty
entry      = FIELD: value                        # section 4
           | all: [cond, ...] | any: [cond, ...] | none: [cond, ...]
value      = SCALAR                              # eq
           | [SCALAR, ...]                       # eq, any of
           | { op, ... }                         # every op holds
op         = eq: lits | prefix: lits | suffix: lits | contains: lits
           | glob: lits | regex: lits | lt: INT | le: INT | gt: INT
           | ge: INT | any_bits: INT | all_bits: INT | cidr: lits
           | exists: BOOL | truncated: BOOL | nocase: BOOL
           | ref: ALIAS "." FIELD                # sequence steps only
lits       = SCALAR | [SCALAR, ...]

seq        = { window: DURATION, by: [FIELD, ...] | [],
               steps: [step, step, ...] }        # 2 to 8 steps
step       = { [as: ALIAS], event: kinds, [match: cond] }
thr        = { event: kinds, [match: cond], by: [FIELD, ...] | [],
               window: DURATION, count: INT, [distinct: FIELD] }

action     = { action: kill | suspend, [target: process], [tree: BOOL],
               [step: ALIAS] }
           | { action: quarantine | block_exec, [target: file | exe],
               [step: ALIAS] }
           | { action: block_ip,
               [target: net.remote.ip | auth.source | process.login_ip],
               [expiry: DURATION_D], [step: ALIAS] }

override   = { format: 1, override: ID, [mode: off | audit | protect],
               [severity: SEVERITY], [min_confidence: CONFIDENCE],
               [response: [action, ...]], [comment: TEXT] }

ID         = /^LNX-(INIT|EXEC|PERSIST|PRIV|EVADE|CRED|DISC|LATMOV|COLLECT|C2|EXFIL|IMPACT)-[0-9]{4}$/
           | /^LOCAL-[A-Z0-9-]{1,40}$/
TECHNIQUE  = /^T[0-9]{4}(\.[0-9]{3})?$/
ALIAS      = /^[a-z][a-z0-9_]{0,31}$/            # minus reserved words, 7.1
DURATION   = /^[1-9][0-9]*(ms|s|m|h)$/           # 1s to 1h
DURATION_D = /^[1-9][0-9]*(m|h|d)$/              # 1m to 30d
INT        = decimal | 0x hex | 0o octal         # 5.3
URL        = text starting with "https://"
```

Checks that the outline cannot show: the field exists on the rule's or
step's kinds (R020); the operator fits the field's class (4.1, 5.4); `ref`
and `by` classes (7.2, 7.4); `**` and `~` placement (5.5, 5.6); `kill`
only from local sources (9.2); limits (section 10).

## 14. Examples

Every example is valid under this specification. The first two replace the
drafts in DETECTION.md.

Single event, glob and `~` (every user's home, including `/root`):

```yaml
format: 1
id: LNX-PERSIST-0004
title: SSH authorized_keys modified
description: >
  A process changed an authorized_keys file. Rare on most hosts and a
  common persistence technique. Alerts even when the owner made the change.
false_positives:
  - An administrator or a provisioning tool (cloud-init, Ansible) adding a key.
attack: [T1098.004]
severity: high
confidence: medium
class: sensitive
event: [file.create, file.write_close, file.rename_to]
match:
  file.path:
    glob: ["~/.ssh/authorized_keys*"]
response: []
```

Sequence with a reference between steps:

```yaml
format: 1
id: LNX-EXEC-0007
title: Downloaded file executed within 60 seconds
description: >
  A file written by a download tool or script interpreter was executed as
  a program within a minute.
false_positives:
  - Install scripts fetched and run by an administrator.
attack: [T1105, T1059.004]
severity: medium
confidence: medium
sequence:
  window: 60s
  by: []
  steps:
    - as: download
      event: file.write_close
      match:
        process.name: [curl, wget, python3, perl]
    - event: process.exec
      match:
        process.exe_id: {ref: download.file.id}
response: []
```

Exec fields, reverse shell:

```yaml
format: 1
id: LNX-EXEC-0001
title: Shell with network sockets as standard input and output
description: >
  A shell started with stdin and stdout connected to network sockets, the
  shape of a reverse shell.
false_positives:
  - Remote administration tools that run shells over their own sockets.
attack: [T1059.004]
severity: high
confidence: medium
event: process.exec
match:
  process.name: [sh, bash, dash, zsh, ksh, ash, busybox]
  process.stdin: net_socket
  process.stdout: net_socket
```

This is the precise form: shells started over local IPC (`unix_socket`)
do not match. It misses a network socket whose family the sensor could not
tell (`socket`, 4.5); the cautious form lists both values,
`process.stdin: [net_socket, socket]`. The packaged rule (P3.5.1) chooses.

Exec fields, fileless execution:

```yaml
format: 1
id: LNX-EXEC-0005
title: Program executed from memory or from a deleted file
description: >
  The executable of a new program is a memfd or a file that no longer
  exists on disk.
false_positives:
  - runc re-executes itself from a memfd when it starts a container.
attack: [T1620]
severity: high
confidence: medium
event: process.exec
match:
  process.fileless: [memfd, deleted]
  none:
    - process.name: runc
```

Lineage, web server spawning a shell:

```yaml
format: 1
id: LNX-EXEC-0006
title: Web server or app runtime spawned a shell
description: >
  A shell whose parent is a web server or application runtime, the usual
  result of a web shell or remote code execution.
false_positives:
  - CGI scripts and applications that call a shell by design.
attack: [T1505.003]
severity: high
confidence: medium
event: process.exec
match:
  process.name: [sh, bash, dash, zsh, ksh]
  process.parent.name:
    prefix: [nginx, apache2, httpd, php-fpm, node, java]
```

Threshold with distinct counting, port scan:

```yaml
format: 1
id: LNX-DISC-0002
title: One process connected to many ports
description: >
  A process made outbound connections to 50 or more distinct ports within
  10 seconds.
false_positives:
  - Port scanners run by administrators; service discovery agents.
attack: [T1046]
severity: medium
confidence: medium
threshold:
  event: net.connect
  match:
    net.direction: outbound
  by: [process.key]
  window: 10s
  count: 50
  distinct: net.remote.port
```

Threshold with a response action, SSH brute force:

```yaml
format: 1
id: LNX-CRED-0010
title: SSH brute force against this host
description: >
  Ten or more failed SSH logins from one source address within a minute.
false_positives:
  - A misconfigured client or script retrying with a wrong key.
attack: [T1110]
severity: medium
confidence: high
threshold:
  event: auth.login
  match:
    auth.service: sshd
    auth.outcome: failure
  by: [auth.source]
  window: 60s
  count: 10
response:
  - action: block_ip
    target: auth.source
    expiry: 1h
```

Kernel event without conditions, module load:

```yaml
format: 1
id: LNX-PERSIST-0020
title: Kernel module loaded
description: >
  A kernel module was loaded. Rare after boot on servers; rootkits load
  modules.
false_positives:
  - Driver loads at boot or after a hardware change; DKMS module builds.
attack: [T1547.006]
severity: medium
confidence: low
class: sensitive
event: kernel.module_load
```

Network event with exceptions, packet socket:

```yaml
format: 1
id: LNX-CRED-0011
title: Packet socket opened by an unexpected process
description: >
  A process opened a link-layer packet socket, which can capture all
  traffic on an interface.
false_positives:
  - Packet capture by administrators (tcpdump, Wireshark).
attack: [T1040]
severity: medium
confidence: medium
event: net.raw_socket
match:
  net.raw.family: packet
  none:
    - process.name: [dhclient, dhcpcd, NetworkManager, systemd-network, wpa_supplicant, lldpd]
```

## Appendix A. Catalog check

Each line of the DETECTION.md default catalog for the MVP rule tasks,
checked against v1. Verdicts:

- **now**: expressible with fields that exist, whether or not a sensor
  reports the events yet;
- **signal**: needs a reserved field (4.13) from the named task;
- **partial**: expressible, but less precise than the catalog line; the
  gap is in B.2 or B.3;
- **no**: not expressible; what is missing is in B.2.

File rules assume the file sensor watches the paths they name (B.2, item
5).

| Catalog line | Task | Verdict | How, or what is missing |
|---|---|---|---|
| Shell with socket stdin/stdout | P3.5.1 | now | `process.stdin`, `process.stdout`: `net_socket` (14); add `socket` to also match sockets of unknown family (4.5) |
| Interpreter one-liners opening sockets | P3.5.1 | now | `process.exec` with `process.cmdline` `contains`/`regex` (`/dev/tcp/`, `socket.socket`, `nc -e`); or a sequence exec then `net.connect`, `by: [process.key]` |
| Download piped into a shell | P3.5.1 | partial | sequence `by: [process.parent.key]`: downloader exec with URL args, then shell exec with `process.stdin: pipe`; pipeline members exec in either order and the pipe peer is unknown (B.3) |
| Exec from `/tmp`, `/var/tmp`, `/dev/shm`, hidden directory | P3.5.1 | now | `process.exe` glob `/tmp/**`, `/dev/shm/**`, `/**/.*/**`; scripts run by an interpreter via `process.args` glob |
| Fileless exec (memfd, deleted) | P3.5.1 | now | `process.fileless` (14) |
| Web server or runtime spawning shell or recon tools | P3.5.1 | now | `process.parent.name` or `process.ancestors.name` (14) |
| Encoded or obfuscated command lines | P3.5.1 | signal | `process.cmdline_signals` (P3.6.3); a `regex` for long base64 runs works now |
| Cron, anacron, at, logrotate changes | P3.5.2 | now | file kinds, `file.path` globs; package noise needs `process.pkg_transaction` (P3.4.3) |
| systemd services, timers, generators | P3.5.2 | now | file kinds under `/etc/systemd/`, `/usr/lib/systemd/system*/`, `~/.config/systemd/user/**` |
| Shell startup files, `/etc/environment`, motd | P3.5.2 | now | file kinds, path lists with `~` |
| SSH authorized keys, `~/.ssh/config` | P3.5.2 | now | example LNX-PERSIST-0004 |
| `ld.so.preload`; `LD_PRELOAD`/`LD_LIBRARY_PATH` in services | P3.5.10 | partial | file rule for `/etc/ld.so.preload`; exec with `process.env.ld_preload: {exists: true}` and `process.parent.pid: 1`; needs the environment read at exec (P1.3.1) |
| Kernel module load | P3.5.10 | now | example LNX-PERSIST-0020 |
| PAM and polkit changes | P3.5.10 | now | file kinds under `/etc/pam.d/`, PAM module dirs, polkit dirs |
| apt/dnf hooks, rc scripts, XDG autostart, udev rules | P3.5.10 | now | file kinds, path globs |
| New local user or group, sudoers changes | P3.5.10 | partial | writes to `/etc/passwd`, `/etc/group`, `/etc/sudoers*`; "a user was added" needs a FIM content signal (B.2-10) |
| New executable shadowing a system command | P3.5.8 | now | file kinds in `~/.local/bin/`, `/usr/local/bin/`, `/usr/local/sbin/` with names from a list of system commands, `file.mode` `any_bits: 0o111` |
| `PATH` edits in startup files, `/etc/environment`, `secure_path` | P3.5.8 | partial | any write to those files (covered above); "PATH changed" needs a FIM content signal (B.2-10) |
| User-writable directory in root's `PATH` | P3.5.8 | partial | exec with `process.uid: 0` and `process.env.path` `regex` for `/tmp`, `/home/`, empty entries; real writability needs a signal (B.2-11) |
| `LD_PRELOAD`/`LD_LIBRARY_PATH` to a user-writable directory | P3.5.8 | partial | `process.env.ld_preload` `regex` on known writable prefixes; same gap (B.2-11) |
| New SUID/SGID binary | P3.5.3 | now | `file.attr_change`, `file.write_close`, `file.create` with `file.mode` `any_bits: 0o6000`; needs metadata read by the sensor |
| New file capability | P3.5.3 | signal | `file.has_caps` (B.2-2) |
| Unexpected uid change to 0 | P3.5.3 | now | `process.cred_change`, `cred.new.euid: 0`, `none` of `cred.old.euid: 0` and the `sudo`, `su`, `login`, `sshd` names |
| Writes to `/etc/passwd`, `/etc/shadow` by unusual processes | P3.5.3 | now | file kinds with `none` over expected `process.exe` values; `process.provenance` (P3.6.2) sharpens it |
| Log deletion or truncation under `/var/log`; journal vacuum | P3.5.11 | now | `file.delete` and `file.write_close` with `file.size: 0` under `/var/log/**`, `none` for logrotate; exec of `journalctl` with `--vacuum` args |
| Shell history cleared or disabled | P3.5.11 | partial | delete or truncation of history files; shell builtins (`history -c`, `unset HISTFILE`) create no event (B.3) |
| Timestomping | P3.5.11 | signal | `file.timestomp` (P3.4.1) |
| Process name does not match its exe | P3.5.11 | no | needs a comparison of `rename.new` with the exe name (B.2-6); now only names that imitate kernel threads (`rename.new` prefix `[`) |
| Dynamic loader run directly | P3.5.11 | now | `process.exec` with `process.exe` globs `/lib*/ld-linux*.so*`, `/usr/lib*/**/ld-linux*.so*` |
| ptrace or `process_vm_writev` into another process | P3.5.11 | now | `process.ptrace`, `process.vm_write`, `none` over debuggers; "target is not my child" is not expressible (B.3) |
| Stopping security tooling | P3.5.11 | now | exec of `systemctl` with `stop`/`disable`/`mask` and the unit names, `setenforce 0`, `aa-teardown`, `nft flush ruleset`, `iptables -F` via `process.args`; agent stop also raises its own tamper signal (P6.1.2) |
| eBPF program loaded by an unexpected process | P3.5.11 | now | `kernel.bpf_load` with `none` over expected `process.exe` |
| Reads of `/etc/shadow`, SSH keys, cloud and Kubernetes credentials | P3.5.4 | now | `file.sensitive_read` with `file.path` globs and `none` over expected readers |
| Data-stealer targets | P3.5.4 | now | same, longer path lists |
| Reading another process's memory | P3.5.4 | now | `file.sensitive_read` with `target.key: {exists: true}`; read or write mode is not reported (P2.1.4) |
| Burst of recon commands from a non-interactive parent | P3.5.12 | partial | threshold on `process.exec`, `by: [process.parent.key]`, `distinct: process.name`, `process.parent.tty: {exists: false}`; "no tty" and "unknown" look the same (B.2-8) |
| Port scanning | P3.5.12 | partial | example LNX-DISC-0002 (ports) and a second rule with `distinct: net.remote.ip`; needs failed connection attempts reported (B.2-3) |
| Outbound SSH from non-SSH clients | P3.5.12 | now | `net.connect`, `net.remote.port: 22`, `none` over `ssh`, `scp`, `sftp`, `rsync`, `git` |
| SSH brute force against this host | P3.5.12 | now | example LNX-CRED-0010 |
| Connections to IOC IPs | P3.5.5 | now | `net.connect`, `net.accept` with `net.remote.ioc: true` (4.9) |
| Raw or packet sockets, promiscuous interfaces | P3.5.5 | now | example LNX-CRED-0011; `net.promisc` with `net.promisc.enabled: true` |
| Mass deletion in configured data directories | P3.5.5 | partial | threshold on `file.delete`, `by: [process.key]`; the directories are operator data, so it is a local rule written by the operator (B.3) |
| v1 and later lines (IOC domains, large uploads, GeoIP, DGA, miners, ransomware, P6.6, P7) | P6.6, P6.7, P7 | not checked | outside the MVP rule tasks; `net.remote.domain` is reserved (P6.7.2) |

## Appendix B. Gaps and open questions

### B.1 Decisions this specification made

The main choices are one rule per pack file, `ref` instead of the
draft's string reference, `none` instead of `not`, absent fields false
with two-valued negation, parent means creator, explicit `by` without a
default, oldest-first eviction,
all-or-nothing packs and per-file local loading, and no `mode` in rules.

### B.2 Proposed tracker changes

These are design dependencies. For open items see
[remaining work](../status/REMAINING.md).

1. Standard streams: `StdioKind` tells `net_socket` from
   `unix_socket`; `socket` remains for a socket of unknown family (4.5).
2. File capabilities: `FileMeta` has no file-capability field; add a flag
   so `file.has_caps` can exist (P3.5.3 notes it; needs a payload task in
   P1.2 or P2.1.1).
3. Failed connections: port-scan rules need a rule-visible outcome. The
   socket monitor's explicit failure phase is not a `net.connect` field.
4. IP IOC lists: `net.remote.ioc` reads the IOC set of the active
   generation (4.9).
5. Watched paths: a `file.path` condition filters observed events; it does
   not add a watch. Automatic coverage would require the loader to pass
   path prefixes to the file sensor.
6. Masquerading: a derived boolean that compares the process name with
   the first 15 bytes of the exe's file name (P2.3.5 or P3.5.11), and a
   reserved field name for it (format revision or field table update).
7. Package transactions: P3.4.3 must expose `process.pkg_transaction` per
   process, not only to FIM.
8. Terminal: the snapshot cannot tell "no controlling terminal" from "a
   terminal without a known name"; add a has-terminal flag (P1.3.1).
9. Alert evidence: P3.2.1 and P3.1.3 carry the second process (such as
   the target of ptrace or `vm_write`) separately from the lineage.
10. FIM content signals: "a user was added" and "PATH changed" need a
    summary of what changed inside known text files (P3.4.1).
11. User-writable directories: a signal that a path lies in a
    user-writable directory (P3.6.2 computes this for executables) would
    make the `PATH` and `LD_PRELOAD` rules precise.

### B.3 Known limitations and open questions

- Sequences assume arrival order; events from different sensors can
  arrive out of order. P3.1.4 should measure this and decide whether a
  short reorder buffer is needed.
- Pipelines (`curl ... | sh`) start their members in no fixed order, and
  the pipe peer is not reported. Unordered steps or pipe-peer identity
  would be a format or telemetry extension; owner decision.
- "One ancestor with two properties" is not expressible; each
  `process.ancestors.*` entry may match a different ancestor.
- "The target is my own descendant" (debuggers) is not expressible.
- Shell builtins create no events; history clearing by builtin is
  invisible to rules.
- Operator-specific paths (mass deletion in data directories) need a
  local rule; whether packs should offer variables or a FIM-class field
  instead is an owner question.
- `~` covers `/etc/passwd` accounts only; users from LDAP, sssd or
  systemd-homed are not expanded.
- Masquerading and the `\b`-at-cut-point regex case are accepted
  imprecisions.
