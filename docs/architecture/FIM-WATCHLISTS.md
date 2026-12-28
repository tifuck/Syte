# FIM watchlist format v1

This is a **design specification**, except for [section 8.6](#86-first-slice-p211),
which describes the running sensors. The agent verifies the bytes of the
[pack watchlists](../../rules/fim/README.md) against the manifest but does
not parse them, load local lists or overrides, or install the built-in
self-watches described here. Neither watchlist patterns nor behavior rules
add watches. `syte-ctl config check` checks `agent.toml`, not these files.

Decisions: ADR-0004 (FIM watchlists are YAML under `rules/fim/`), ADR-0009
(content licence). Context: [DETECTION.md](DETECTION.md) (FIM baseline,
classes and their alert rules), [RULES.md](RULES.md) (the YAML subset, glob
dialect, `~` expansion, sources, limits style and validation this format
reuses), [LINUX-SENSORS.md](LINUX-SENSORS.md) (file sensor),
[OVERVIEW.md](OVERVIEW.md) (filesystem layout), `crates/store/SCHEMA.md`
(`fim_baseline`). Path research:
[../research/2026-12-12-fim-paths-by-distribution.md](../research/2026-12-12-fim-paths-by-distribution.md).

## 1. Overview

A watchlist is a YAML document that names paths the agent keeps a baseline
for and watches for changes. It holds metadata and a list of entries. An
entry names one or more path patterns, a class and the options that refine
how changes to those paths are reported.

What a change of each class leads to (alert, `info` log, package
transactions, acknowledgment) is defined once, in DETECTION.md, section
"File integrity monitoring". This specification defines the file format,
how patterns select paths, how entry options modify the class rules, and
how the patterns become watches.

Terms: **loader** is the component that reads watchlists and builds the
watch set (P3.4.1); **sensor** is the fanotify notification group (P2.1.1);
**entry reference** is `<list id>/<entry id>`; "must" binds the loader,
the sensor or the engine, "should" guides list authors.

## 2. Files and documents

### 2.1 Encoding and YAML subset

Exactly as RULES.md 2.1: UTF-8 without BOM, the same allowed and forbidden
YAML features, no null values, no duplicate keys, scalars up to 8192 bytes,
nesting up to 16, typing by the schema. The error codes are F001 to F005
(section 12) instead of R001 to R005.

### 2.2 Documents

A file holds one or more YAML documents. A document with the key `id` is a
watchlist (section 3); a document with the key `override` is an override
(section 9.2). A document with neither or both is an error (F006).

### 2.3 Sources, files and layout

| Source | Location | Holds | An invalid file |
|---|---|---|---|
| Built-in | compiled into the agent | the list `agent` (section 10) | not applicable |
| Packaged pack | `/usr/share/<name>/rules/fim/*.yaml` | pack watchlists | fails the pack |
| Updated pack (v1, P6.7.3) | the active pack under `/var/lib/<name>/` | pack watchlists | fails the pack; rollback |
| Local | `/etc/<name>/rules.d/*.fim.yaml` | local watchlists, overrides | skips that file |

- Precedence and failure policy follow RULES.md 2.3 and 11.3: an updated
  pack replaces the packaged pack as a whole; a pack loads all or nothing;
  a local file loads per file. A pack whose watchlists fail to load is a
  critical health alert, and the agent still watches the built-in list.
- Pack layout, also used in this repository under `rules/fim/`:
  `<list id>.yaml`, exactly one watchlist document per file, the file stem
  equal to the list id (F006, F013). A pack holds no override documents.
  Every pack watchlist is in the pack manifest's inventory and is
  verified with the rest of the pack before any list is parsed
  ([PACKS.md](PACKS.md); `format_fim` declares this format's version).
- Local files are named `*.fim.yaml` and may hold several watchlists and
  overrides. The rule parser reads `*.rules.yaml` in the same directory;
  each loader ignores the other's files.
- The loader reads regular files only, in byte order of their paths, and
  skips symlinks, directories, hidden files and other suffixes as RULES.md
  2.3 does (a skipped symlink is warning F101).

### 2.4 Ids

- List id: `^[a-z][a-z0-9-]{0,31}$` in packs, `^local-[a-z0-9-]{1,32}$` in
  local files (F013). Pack ids never start with `local-`, so a local list
  never shadows a pack list. The id `agent` is reserved for the built-in
  list. A list id is unique across all loaded sources (F014).
- Entry id: `^[a-z][a-z0-9-]{0,47}$`, unique within its list (F015).
- Entry reference: `<list id>/<entry id>`, for example
  `sensitive/ssh-authorized-keys`. Overrides (9.2), allowlists (P3.2.3)
  and alerts name entries by reference.
- Pack entry ids are permanent: never renamed, never reused for other
  paths. A removed entry's id moves to the list's `retired` key, so the
  id stays taken and overrides naming it get warning F103 instead of
  silently applying to something else.

## 3. Watchlist document

### 3.1 Keys

| Key | Type | Required | Default | Allowed values |
|---|---|---|---|---|
| `format` | integer | yes | | `1` |
| `id` | text | yes | | 2.4 |
| `title` | text | yes | | 1 to 256 bytes, one line |
| `description` | text | yes | | 1 to 4096 bytes |
| `retired` | list of text | no | `[]` | entry ids (2.4), up to 1024 |
| `entries` | list of maps | yes | | 1 to 512 entries (3.2) |

`format` is the version of this specification, independent of the rule
format's version; the rules of RULES.md 11.4 apply to it.

### 3.2 Entry keys

Any key not listed is an error (F009).

| Key | Type | Required | Default | Allowed values |
|---|---|---|---|---|
| `id` | text | yes | | 2.4 |
| `description` | text | yes | | 1 to 1024 bytes: what the path is, why it matters |
| `class` | enum | yes | | `sensitive`, `system`, `custom` (`custom` only in local lists) |
| `paths` | list of text | yes | | 1 to 32 path patterns (section 4) |
| `recurse` | boolean | no | `true` | only on an entry with a directory pattern (4.2) |
| `changes` | list of enum | no | all five | `content`, `metadata`, `create`, `delete`, `rename` (5.3) |
| `severity` | enum | `custom`: yes | `sensitive`: `high`; `system`: `medium` | `info`, `low`, `medium`, `high`, `critical` |
| `attack` | list of text | no | `[]` | up to 16 ATT&CK ids, as RULES.md 3.1 |
| `hash` | boolean | no | `true` | 5.4 |
| `packages_never_write` | boolean | no | `false` | 5.2 |
| `writers` | list of text | no | `[]` | 1 to 16 executable paths (section 6) |

- `description` is shown by `ctl` and copied into the alert's evidence.
- `severity` is the alert severity when a change alerts. DETECTION.md
  gives no number for "full severity"; the class defaults above are this
  specification's choice (section 15).
- `attack` is copied into alerts of the entry.

## 4. Path patterns

### 4.1 Dialect

A path pattern is a `path` glob of RULES.md 5.5 with `~` expansion of
RULES.md 5.6, with these additions, each an error (F017):

- It starts with `/` or `~/`, or is `~` alone. `~user` is F018.
- No empty, `.` or `..` component (`//`, `/./`, `/../`); no NUL; at most
  4095 bytes.
- A trailing `/` is allowed and has the meaning of 4.2. `/**` may also
  end a pattern (everything below, not the directory itself).

Patterns match the canonical path the sensor reports (4.5), as bytes,
case-sensitively. A pattern is **literal** if it has no unescaped `*`,
`?` or `[`. Its **literal prefix** is everything before the first such
character, after `~` expansion.

### 4.2 Files, directories and the trailing slash

- A pattern without a trailing `/` covers the objects at the paths it
  matches, whatever their type, and nothing below them.
- A pattern `P/` (a **directory pattern**) covers the objects at the
  paths `P` matches and everything below them: with `recurse: true` (the
  default) the whole tree, with `recurse: false` direct children only.
  So `P/` with `recurse: true` is the pair `P` and `P/**`, and with
  `recurse: false` the pair `P` and `P/*`.
- The type of the object found is not part of the match: a directory
  pattern whose path holds a file covers that file, and a file pattern
  whose path holds a directory covers the directory's own metadata,
  creation and deletion. Types change at runtime; a type-dependent
  meaning would be a race.
- `recurse` on an entry without a directory pattern is F022.

### 4.3 Missing paths

A pattern whose path does not exist is valid and is watched for creation.
The baseline records the path as absent (SCHEMA.md: an absent file is a
baseline too), and its creation is a `create` change. Section 8.2 says
what the sensor watches until the path appears. This is how one list
serves every distribution (section 7).

### 4.4 Symlinks

The agent never follows a symlink at a watched path:

- A symlink at a covered path is itself the object: its creation,
  deletion, replacement and owner are changes, and its content is its
  target text (a different target is a `content` change).
- A directory pattern whose path is a symlink covers the link only, not
  the tree it points to. On merged-`/usr` hosts this makes `/bin/`,
  `/sbin/`, `/lib/` and `/lib64/` cover only the four links, while the
  real trees are covered through `/usr` (4.5).
- A target is watched only if a pattern covers the target path itself.
  Lists name the usual targets where they matter (for example
  `/run/systemd/resolve/stub-resolv.conf` for `/etc/resolv.conf`).
- The loader and the scheduled check open files with `O_NOFOLLOW` and
  compare the opened file's identity (`file.id`) with the event's or the
  `lstat` result before hashing, so a swap between check and open is
  detected rather than followed.

Why: following links would let whoever controls a link redirect what the
agent hashes and watches (for example to `/proc` or a huge file), and
link targets can change between check and use. The sensor reports
directory entries, not resolved names, so the link is what it sees.

### 4.5 Canonical paths

- The sensor reports canonical paths: absolute, without symlink
  components, as seen from the host's root mount namespace. A pattern
  whose literal prefix crosses a symlink on this host (for example
  `/sbin/ldconfig` where `/sbin` links to `usr/sbin`) can never match.
  The loader counts such patterns and `ctl` lists them as information;
  this is normal on merged-`/usr` hosts.
- Lists therefore name `/usr/...` paths. Fedora 42 and later also link
  `/usr/sbin` to `bin`; entries for `sbin` paths list the `bin` form too
  where it matters (writers, section 6).
- Home directories come from RULES.md 5.6 without canonicalization; a
  home that is or crosses a symlink yields patterns that never match
  (section 15).

### 4.6 Which entry owns a path

Every path is owned by at most one entry, so a change is reported once
and the baseline row (`fim_baseline.class`) has one class. When several
entries match a path, the owner is chosen by, in order:

1. class rank: `sensitive` over `custom` over `system`;
2. the longer literal prefix of the matching pattern;
3. source: built-in, then pack, then local;
4. list id in byte order, then entry order in the list.

The loader warns (F105) when a literal pattern is matched by another
entry of equal or higher rank: the first entry then never owns its path.
Packs have a stricter content rule, checked by the content tests
(`rules/fim/README.md`): two pack entries may overlap only if the more
specific one has the higher rank (a `sensitive` directory inside a
`system` tree, such as PAM modules in `/usr/lib64/security/`).

## 5. Classes and options

### 5.1 Classes

`sensitive`, `system` and `custom` have exactly the meaning DETECTION.md
gives. The engine evaluates a detected change in this order:

1. The change types (5.3) not listed in `changes` are dropped; the
   baseline is updated silently for them. Nothing left: no report.
2. The acting process is an expected writer of the entry (section 6):
   `info` log, baseline updated.
3. The change is inside a package-manager transaction (P3.4.3), the class
   is `sensitive` or `system` and `packages_never_write` is not in
   effect: `info` log with the package name (DETECTION.md).
4. Otherwise: alert at the entry's `severity`, category `integrity`, with
   `attack` and the evidence DETECTION.md lists. The rule id of the alert
   is `fim:` followed by the entry reference. P3.4.1 fixes titles and
   evidence fields.

Learning (P3.6.1, P5.3.4) never changes an entry, its class or its
severity, and never suppresses a `sensitive` alert (DETECTION.md,
THREAT-MODEL.md). Only an override (9.2) changes an entry.

### 5.2 `packages_never_write`

Marks paths no package writes. A change to them keeps full severity even
inside a package transaction (step 3 does not apply). It is in effect when
the key is `true` and always for a path below a home directory of the `~`
set (RULES.md 5.6), whatever the key says: DETECTION.md names "anything in
home directories". Lists set it explicitly only for paths outside homes
(for example `/etc/ld.so.preload`).

### 5.3 Change types

An event or a scheduled check makes the engine compare the path's current
state with its baseline. The result is a set of change types:

| Type | Meaning |
|---|---|
| `content` | SHA-256 differs (for symlinks: the target text); with `hash: false`, size or mtime differs |
| `metadata` | mode, owner, group or xattrs (security labels, capabilities) differ, or mtime differs while the content does not |
| `create` | the baseline says absent, the path now exists |
| `delete` | the baseline says present, the path is now absent |
| `rename` | the event was a rename with this path as source or destination |

A rename that replaces a file yields `rename` plus the types of the diff
(usually `content`). A ctime change alone is not a change: it follows any
of the above. Mtime moved backwards is reported as `metadata` and also
feeds the timestomp signal (P3.4.1).

### 5.4 `hash`

`hash: true` records SHA-256 of regular files. `hash: false` records
metadata only (`fim_baseline.sha256` is NULL) and is for files that grow
all the time or are large, such as logs; it weakens `content` detection
to size and mtime. The built-in state entry uses it (section 10).

## 6. Expected writers

`writers` lists executables whose changes to the entry's paths are logged
at `info` instead of alerting (DETECTION.md).

- Each writer is an absolute, canonical executable path (4.5): no glob
  characters, no `.` or `..` component, at most 4095 bytes (F021).
- A writer may not be a shell or interpreter, since then every script
  would be a writer: the loader rejects file names `sh`, `bash`, `dash`,
  `zsh`, `ksh`, `busybox`, `env` and names starting with `python`,
  `perl`, `ruby`, `php`, `node` or `lua` (F021).
- A change matches a writer when the acting process (`proc` of the file
  event, attributed by P2.1.2) has the exec facts of the process tree
  (P1.3.4), and its executable path, as resolved by the kernel at exec,
  equals a listed path. The process name, `argv[0]` and the parent are
  never used: anyone can choose a name.
- The executable must also be the file that is at that path now: the
  `file.id` recorded at exec equals the path's current `file.id`, so a
  process that kept running a replaced or deleted binary does not match.
- With binary provenance (P3.6.2), the executable must be
  `packaged_unmodified`. Before P3.6.2 exists, the engine requires
  instead that the executable's own FIM baseline is clean (it lies on
  the `system` list, with no unacknowledged change), and marks the `info`
  record `writer_verified: false`.
- A change found only by a scheduled check has no acting process, so no
  writer rule applies.

Limits of the mechanism, accepted for v1: a writer injected with code
(ptrace, `LD_PRELOAD`) still matches; other detections cover injection
and the loader configuration. Writers that work through shell scripts,
such as DHCP clients (`dhclient-script`, `dhcpcd-run-hooks`), cannot be
named; their changes alert (section 15).

## 7. Distribution differences

Format v1 has no distribution condition. Lists name every distribution's
variant of a path in the same entry. Reasons:

- A missing path is valid and costs at most one watch on an existing
  ancestor (4.3, 8.2), and watching for its creation is wanted anyway: a
  new `/etc/ld.so.preload` or `/etc/apt/apt.conf.d/` file on a host that
  never had one is suspicious.
- No path in the default lists means different things on different
  families (research note). Where families differ, they use different
  paths (`/etc/bash.bashrc` and `/etc/bashrc`), and both are listed.
- A condition keyed on `/etc/os-release` would let anyone who can write
  that file switch coverage off, and a derivative with an unusual
  `ID_LIKE` would silently lose coverage.
- Conditions multiply the content test matrix.

Architecture differences use globs (`/usr/lib/*-linux-gnu/security/`).
If a real conflict appears, a later format version can add a minimal
condition key (for example `os_family` from `ID` and `ID_LIKE`).

## 8. From patterns to watches

Sections 8.1–8.5 describe how a watchlist loader would derive watches.
Fanotify marks inodes, mounts or filesystems, not patterns. The design
uses directory or filesystem marks and filters events in userspace.

### 8.1 Watch roots

For each pattern after `~` expansion the loader derives **watch roots**,
pairs of a directory and a depth (`children` or `tree`):

- Literal pattern `/a/b/c`: root `/a/b`, `children` (the object is a
  child of its directory, so its creation, deletion, rename, writes and
  attribute changes all arrive there).
- Literal directory pattern `/a/b/c/`: root `/a/b`, `children`, plus root
  `/a/b/c`, `tree` (or `children` with `recurse: false`).
- Pattern with a glob: the directory of the literal prefix, `children`.
  The component with the glob is resolved against that directory's
  entries at load and again on every create or rename in it; each match
  continues as a literal pattern. `**` makes the rest `tree`.

Roots covered by a `tree` root are dropped; the rest is the watch set.
The loader keeps it as a set of directory paths and a set of tree prefixes
so a reported path can be tested quickly.

### 8.2 Missing roots

A root that does not exist is replaced by its nearest existing ancestor,
`children`. When the next component appears there, the sensor marks it
and repeats, down to the root. A root that disappears goes back to its
ancestor. The baseline of the patterns below stays "absent" meanwhile.

### 8.3 Marks and cost

Mark choices for the proposed watch set:

- **Directory inode marks** report events on the directory's direct
  children only. A `tree` root needs a mark on every directory below it,
  added when a directory is created or renamed in, followed by a rescan
  of the new directory, because files can appear before the mark exists;
  inotify has the same race (inotify(7), NOTES). Each mark pins an inode
  in memory. Watch marks must not be evictable (`FAN_MARK_EVICTABLE`),
  since an evicted watch is a silent coverage gap.
- **Filesystem marks** (`FAN_MARK_FILESYSTEM`) report every event on one
  filesystem with one mark (fanotify(7): "monitor all of the objects in a
  mounted filesystem"). No per-directory cost and no race, but every event
  on that filesystem reaches userspace and is filtered there, so cost
  follows the filesystem's write rate, not the list size.
- **Mount marks** cannot provide the directory-entry events (create,
  delete, move) required here (fanotify_mark(2)).
- The notification group in 8.6 uses directory inode marks and does not
  request `FAN_UNLIMITED_MARKS`.
- Sizes measured for P2.1.3: the default lists give about 54 roots with
  one home and about 11 more per home (263 with 20 homes), before missing
  roots are replaced. The `tree` roots hold few directories each, except
  `/usr/lib`: 800 to 2,500 directories in the matrix cloud images and
  about 9,000 on a desktop. A plausible split for P2.1.1 to measure:
  a filesystem mark where `/usr` lives, directory marks elsewhere.

### 8.4 Filesystems

- A root on a filesystem the sensor excludes by type (proc, sysfs and
  network filesystems by default, LINUX-SENSORS.md) is not marked. Its
  entries are listed as unwatched in `ctl status`. Whether scheduled
  checks read them is P3.4.2's decision; they must never hang the agent.
- A `tree` root spans the filesystems mounted below it (for example the
  EFI system partition at `/boot/efi`, `vfat` on every matrix image).
  Filesystems without usable file handles give counted errors
  (LINUX-SENSORS.md).

### 8.5 Rule paths

The proposed loader would add directory prefixes of behavior rules'
`file.path` patterns for event delivery only, without creating baseline
rows or FIM alerts. Adding a behavior rule does not install a mark.

### 8.6 First slice (P2.1.1)

The system sensor uses a `FAN_CLASS_NOTIF` fanotify group for direct
children of `/etc/cron.d`, `/etc/profile.d` and `/etc/systemd/system`, plus
`/etc/ld.so.preload`, `/etc/profile`, `/etc/bash.bashrc` and `/etc/crontab`:

- Directory inode marks on the three roots and on `/etc` and `/etc/systemd`
  track missing or replaced roots. The sensor rechecks the directories on
  root-name changes, on queue overflow and every 30 seconds. It does not
  replay changes or rescan contents. Directories are opened without following
  symlinks. The `/etc` mark covers each exact name even when absent, not
  a subtree or filename prefix.
- Events are matched by filesystem id and directory file handle, not by
  pathname. Process and target evidence are independently optional
  ([sensor checks](LINUX-SENSORS.md)). See the [live scan criteria](DETECTION.md#content-scanning-and-updates)
  for verified writable closes, renames and eligible creates.
- `file.rename_to` requires a paired rename and a known source. For
  destinations in `cron.d` or `systemd/system`, a marked parent can supply
  the source. For exact names and `profile.d`, the source must itself be
  in scope. Otherwise a move in gives `file.create`, including replacement
  of `ld.so.preload` from an unwatched sibling. A paired move from a
  watched child in `cron.d`, `systemd/system` or `profile.d` onto an exact
  watched `/etc` name emits `file.delete` for the source followed by
  `file.rename_to` for the destination. A move away from an exact name or
  out of scope also reports a deletion. Without `FAN_RENAME`, the sensor
  reports in-scope ends separately (`rename_pairs` 0).
- Coverage, failed marks, unsupported filesystems, queue overflows and
  ambiguous records are the `sensor.file.` counters of `ctl status`. An
  overflow raises `agent:queue-loss`, an unwatchable root
  `agent:sensor-failed`. A missing child root clears its gauge without an
  alert; missing `/etc` is a sensor failure.

`roots.late` counts roots marked after startup, not missed events. Marks
are not recursive: subdirectories such as `*.service.d` and `*.wants` are
outside scope. A mark does not follow a covering mount or a symlink to
its target. A writable close does not prove that bytes changed. Details:
`crates/agent/src/daemon/file.rs`.

#### Home notifications

The optional inotify sensor is separate from system marks and rule
`~` expansion. It accepts at most 32 local accounts from trusted `/etc/passwd`,
UIDs 1000–59999 with matching `/home/<user>` paths. `/home` must be trusted
and local (ext2/3/4, Btrfs or XFS); only this component may cross a mount.
The home and watched subdirectories must belong to the account, with no
group or other write access, symlinks or further mount crossings.

The sensor treats `IN_CLOSE_WRITE` and `IN_MOVED_TO` as hints. It rechecks
account and directory identity and pins the regular file now at the name.
The resulting `file.write_close` or `file.create` carries the path, identity
and metadata, not a writer, source name or proof of the original contents.

- `agent.scan_downloads`: direct children of `Downloads` only, owned by the
  account and with one link. Eligible events can trigger a
  [bounded scan](DETECTION.md#content-scanning-and-updates), not an integrity
  baseline. No recursive or retroactive scan.
- `agent.watch_user_persistence`: metadata only for `.profile`, `.bashrc`,
  `.bash_profile`, `.zshrc`, `.ssh/authorized_keys`, `.ssh/authorized_keys2`,
  direct `.config/autostart/*.desktop` entries and direct children of
  `.config/systemd/user`. The behavior rule selects only `?*.service` and
  `?*.timer` names there. No private-key watches or persistence content scans.

Both default off and require restart. New or replaced directories can miss
changes until the 30-second refresh. A changed or unreadable account file
invalidates the watches; without an account snapshot the sensor retries
after one second. Inotify overflow increments `sensor.home.lost.overflow`
and raises `agent:queue-loss`; it does not force a refresh or catch-up scan.
`sensor.home.*` also reports marked directories, limits, expiry, late
watches, unsupported roots, account failures and rejected observations.

## 9. Local customization

### 9.1 Local lists

In this design an operator adds paths with `rules.d/*.fim.yaml`:
list id `local-...`, any class including `custom` (which needs
`severity`). Local entries follow the ownership rule of 4.6; to change a
packaged entry, use an override, not a second entry.

### 9.2 Override documents

An override changes one entry of a pack or local list without copying it,
as RULES.md 9.4 does for rules. Keys (any other is F009):

| Key | Type | Required | Meaning |
|---|---|---|---|
| `format` | integer | yes | `1` |
| `override` | text | yes | the entry reference (2.4) |
| `enabled` | boolean | no | `false` stops watching the entry's paths |
| `class` | enum | no | replaces the class |
| `severity` | enum | no | replaces the severity |
| `writers` | list of text | no | replaces the writers (`[]` removes them) |
| `comment` | text | no | why, up to 512 bytes (shown by `ctl`) |

- At least one of `enabled`, `class`, `severity`, `writers` (F023). At
  most one override per entry reference across all local files; a second
  is F023 and its file is skipped. A `class: custom` override needs a
  `severity` in the override or the entry (F020).
- An unknown list or entry is warning F102; a retired entry is F103.
  Neither breaks local configuration after a pack update.
- Overrides of the built-in list `agent` are errors (F023): the agent's
  own files stay watched (section 10).
- An operator may disable a packaged `sensitive` entry or re-class it
  below `sensitive`: it is their host. Every load then reports warning
  F104 with the override file. The proposed status view would show the
  downgraded entries until the override is removed. Nothing but an override
  does this; learning never does (5.1).

## 10. The agent's own files

The proposed built-in list `agent` would watch the agent's own files.
It is not a pack file because the paths depend on the running agent and
its configuration.
A placeholder in pack patterns would need a substitution syntax and still
could not know configured directories.

| Entry | Paths | Options |
|---|---|---|
| `agent/exe` | the agent's executable, canonical path of `/proc/self/exe` at startup | `sensitive` |
| `agent/config` | the directory of the configuration file (`/etc/<name>/`), tree: `agent.toml` and `rules.d` | `sensitive` |
| `agent/rules` | `rules.packaged_dir`, tree | `sensitive` |
| `agent/state` | `agent.state_dir`, tree | `sensitive`, `hash: false`; changes made by the agent process itself (by pid, not by name) are not reported |

- The paths are re-derived on configuration reload. The entries rank as
  built-in in 4.6 and accept no override. The CLI executable joins
  `agent/exe` when packaging (P5.3.2) fixes its path.
- The agent's systemd unit and drop-ins are covered by the `sensitive`
  `/etc/systemd/` and `system` `/usr/lib/` entries of the default lists.
- Tamper protection beyond alerting is P6.1.1.

## 11. Limits

The loader enforces each limit and names it when one is exceeded (F024,
F025). Runtime caps that depend on the host are not load errors: the
excess is dropped, counted and reported as a health signal, as for homes
in RULES.md 5.6.

| Limit | Value | Reason |
|---|---|---|
| Watchlist file size | 1 MiB | the default sensitive list is about 13 KiB |
| Documents per file | 256 (packs: 1) | as RULES.md 10 |
| Nesting, scalar length | 16, 8192 bytes | RULES.md 2.1 |
| Lists per pack | 64 | two default lists |
| Entries per list | 512 | the default sensitive list has under 100 |
| Local lists plus overrides, all files | 1024 | local config is small |
| Entries loaded in total | 4096 | bounds the matcher and the ownership table |
| List id, entry id | 38 and 48 bytes | 2.4 |
| `title`, list `description`, entry `description` | 256, 4096, 1024 bytes | readable text |
| `paths` per entry | 32 | the largest default entry has under 20 |
| Pattern, writer path | 4095 bytes | `PATH_MAX` minus the NUL |
| `writers` per entry | 16 | a few daemons per file |
| `attack` per entry | 16 | `ALERT_ATTACK_MAX` |
| `retired` per list | 1024 | ids stay taken |
| `comment` | 512 bytes | as RULES.md 9.4 |
| Home directories (runtime cap) | 4096 | RULES.md 5.6 |
| Patterns after `~` expansion (runtime cap) | 131072 | 4096 homes times about 25 home patterns, with margin |
| Watch roots after 8.1 (runtime cap) | 16384 | bounds the root tables; dropped in reverse order of 4.6 |

## 12. Validation

### 12.1 Reports and failure policy

Findings carry file, line, column, list and entry id when known, the key
path (for example `entries[3].paths[1]`), a code and a message, as
RULES.md 11.1. Failure policy: RULES.md 11.3 (packs all or nothing, local
files per file, the new set compiled completely before it replaces the
running one). These are proposed watchlist diagnostics, not output from
`syte-ctl config check`.

### 12.2 Codes

Errors:

| Code | Condition |
|---|---|
| F001 | file unreadable, over the size limit, not UTF-8, has a BOM or a control character |
| F002 | YAML syntax error |
| F003 | forbidden YAML feature: anchor, alias, tag, merge key, directive, complex key, null value |
| F004 | duplicate key |
| F005 | nesting, scalar length or documents per file over the limit |
| F006 | empty document; neither or both of `id` and `override`; a pack file without exactly one watchlist document |
| F007 | `format` missing or not an integer |
| F008 | `format` not supported |
| F009 | unknown key in a watchlist, entry or override |
| F010 | required key missing |
| F011 | wrong YAML type for a key |
| F012 | value not allowed: enum name, length, count, empty list, a value twice in one list |
| F013 | malformed list id; `local-` id in a pack or another id in a local file; `agent`; pack file stem not equal to the id |
| F014 | duplicate list id across the loaded sources |
| F015 | malformed or duplicate entry id; an entry id listed in `retired` |
| F016 | malformed or duplicate ATT&CK id |
| F017 | bad path pattern: start, empty or dot component, NUL, length, or a RULES.md 5.5 glob error (`**` placement, set, brace, escape) |
| F018 | `~user` in a path pattern |
| F019 | the same pattern twice in one entry or in two entries of the loaded set, compared after `~` expansion |
| F020 | `custom` entry without `severity`; `custom` entry in a pack list |
| F021 | bad writer: not absolute, glob character, dot component, length, interpreter name |
| F022 | `recurse` on an entry without a directory pattern |
| F023 | override: malformed reference, no change key, second override for one entry, target in the list `agent` |
| F024 | per-document limit exceeded (entries, paths, writers, attack, retired) |
| F025 | global limit exceeded: lists per pack, local documents, entries loaded |

Warnings (the document still loads):

| Code | Condition |
|---|---|
| F101 | symlink or unexpected file skipped (2.3) |
| F102 | override names an unknown list or entry |
| F103 | override names a retired entry |
| F104 | override disables a `sensitive` entry or re-classes it below `sensitive` |
| F105 | a literal pattern is matched by an entry of equal or higher rank and never owns its path (4.6) |

## 13. Formal summary

Notation as RULES.md 13. Every map rejects keys not listed. Limits are in
section 11.

```text
file      = document { "---" document }
document  = watchlist | override

watchlist = { format: 1, id: LIST_ID, title: TEXT, description: TEXT,
              [retired: [ENTRY_ID, ...]], entries: [entry, ...] }
entry     = { id: ENTRY_ID, description: TEXT,
              class: sensitive | system | custom,
              paths: [PATTERN, ...], [recurse: BOOL],
              [changes: [CHANGE, ...]], [severity: SEVERITY],
              [attack: [TECHNIQUE, ...]], [hash: BOOL],
              [packages_never_write: BOOL], [writers: [EXE, ...]] }
override  = { format: 1, override: LIST_ID "/" ENTRY_ID,
              [enabled: BOOL], [class: sensitive | system | custom],
              [severity: SEVERITY], [writers: [EXE, ...] | []],
              [comment: TEXT] }

LIST_ID   = /^[a-z][a-z0-9-]{0,31}$/          # packs; not "agent", not local-*
          | /^local-[a-z0-9-]{1,32}$/          # local files
ENTRY_ID  = /^[a-z][a-z0-9-]{0,47}$/
PATTERN   = path glob (RULES.md 5.5, 5.6), starting "/" or "~/" or "~",
            optional trailing "/" (4.2)
EXE       = absolute canonical path without glob characters (section 6)
CHANGE    = content | metadata | create | delete | rename
SEVERITY  = info | low | medium | high | critical
TECHNIQUE = /^T[0-9]{4}(\.[0-9]{3})?$/
```

Checks the outline cannot show: `custom` only in local lists and with a
severity (F020), `recurse` needs a directory pattern (F022), ownership
and overlaps (4.6), interpreter writers (F021), limits (section 11).

## 14. Examples

A pack list, shortened from `rules/fim/sensitive.yaml` (descriptions
abbreviated):

```yaml
format: 1
id: sensitive
title: Sensitive paths
description: >
  Persistence, privilege and authentication paths. Any change alerts.
entries:
  - id: ssh-authorized-keys
    description: SSH public keys that may log in as the user.
    class: sensitive
    paths: ["~/.ssh/authorized_keys*"]
    attack: [T1098.004]
  - id: ld-so-preload
    description: Libraries the dynamic loader injects into every program.
    class: sensitive
    paths: [/etc/ld.so.preload]
    packages_never_write: true
    attack: [T1574.006]
  - id: resolv-conf
    description: DNS resolver configuration and its usual symlink targets.
    class: sensitive
    paths:
      - /etc/resolv.conf
      - /run/systemd/resolve/stub-resolv.conf
      - /run/systemd/resolve/resolv.conf
    writers:
      - /usr/sbin/NetworkManager
      - /usr/bin/NetworkManager
      - /usr/lib/systemd/systemd-resolved
```

A local list, `/etc/<name>/rules.d/50-app.fim.yaml`:

```yaml
format: 1
id: local-app
title: Payment app files
description: Configuration and code of the payment service on this host.
entries:
  - id: app-config
    description: Service configuration; changes go through deploys only.
    class: custom
    severity: high
    paths: [/etc/payapp/, /opt/payapp/bin/]
  - id: app-data
    description: Upload directory; only deletions matter (mass deletion).
    class: custom
    severity: medium
    paths: [/srv/payapp/uploads/]
    changes: [delete]
    hash: false
```

A local override, `/etc/<name>/rules.d/90-overrides.fim.yaml`:

```yaml
format: 1
override: sensitive/shell-startup-user
severity: medium
comment: developer workstation, dotfiles change daily (ticket 17)
---
format: 1
override: sensitive/resolv-conf
writers:
  - /usr/sbin/NetworkManager
  - /usr/lib/systemd/systemd-resolved
  - /usr/sbin/dnsmasq
comment: dnsmasq manages DNS on this host
```

## 15. Open points

Design assumptions and ambiguities in DETECTION.md:

1. "Full severity" has no value; this specification defaults `sensitive`
   to `high` and `system` to `medium` (3.2).
2. Whether an `info` change (package transaction, expected writer)
   updates the baseline without acknowledgment. This specification
   assumes yes (5.1 steps 2 and 3); otherwise every later check re-reports
   it.
3. Whether package transactions downgrade `custom` changes. DETECTION.md
   names only `sensitive` and `system`; this specification does not
   downgrade `custom`.
4. DETECTION.md names DHCP clients as expected writers of
   `/etc/resolv.conf`, but they write through shell scripts and cannot be
   identified by executable (section 6). A later format could accept a
   writer's parent (`dhclient`, `dhcpcd`) with hook directories watched.
5. LINUX-SENSORS.md proposes always watching sensitive paths; 9.2 lets an
   operator disable a packaged `sensitive` entry, visibly.
6. SCHEMA.md stores `sha256` only for regular files; 4.4 needs the target
   text of symlinks in the baseline.
7. Transaction detection in step 3 of 5.1 would need the package manager's
   executable path for the same provenance check.
8. RULES.md 5.6 does not canonicalize home directories; a home that is a
   symlink (merged-`/usr` `/bin` homes of system accounts, `/home` linked
   to `/var/home` on image-based Fedora variants) gives patterns that
   never match.
