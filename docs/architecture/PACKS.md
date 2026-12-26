# Detection content pack format v1

`crates/engine/src/pack/` defines the inventory and replacement checks.
`crates/agent/src/rules.rs` reads the [default pack](../../rules/README.md)
and local files. Separate signed pack updates and rollback (P6.7.3) are
part of the design, not the agent's load path.

Decisions: ADR-0004 (content ships as a versioned pack, signed),
ADR-0012 (release assets, a manifest with channel, pack version, digests
and minimum agent version, an Ed25519 signature over the manifest,
monotonic versions), ADR-0009 (a separate optional GPL content pack),
ADR-0006 (audit by default). Context: [RULES.md](RULES.md) (sources,
failure policy, format versions), [IOC-LISTS.md](IOC-LISTS.md),
[FIM-WATCHLISTS.md](FIM-WATCHLISTS.md), [OVERVIEW.md](OVERVIEW.md)
(filesystem layout, updates), [THREAT-MODEL.md](THREAT-MODEL.md)
(tampered update mirror, malicious rule content, supply chain).

## 1. Overview

A **pack** groups behavior rules, IOC lists, FIM watchlists and YARA
rules in one directory tree. The unit of verification and replacement is
the whole pack, not the local rules and lists beside it. A tampered, partial
or older pack would blind the agent, so the checks of this document are a
trust boundary: they run before any content file is parsed.

Every pack has one **manifest** at a fixed name in its root. The manifest
names the pack and its version, the content format versions it uses, the
oldest agent that can read it, and the **inventory**: every content file
with its size and SHA-256. Loading a pack is one sequence (section 8):
verify the manifest and inventory against the files, decide whether the
pack may replace the active one, parse the supported content from those
same bytes, then swap. FIM files are checked against the inventory only;
they do not select the live watches.

Terms: **loader** is the agent component that reads the pack directory
(P3.1.6, P3.3.7, P3.4.1); **verifier** is the engine function that checks
a manifest against the files the loader read (`verify_pack`); **packager**
is whoever writes the manifest (a content task in this repository, the
release process later). "Must" binds the loader, the verifier or the
packager.

## 2. Layout

### 2.1 Pack root

| Location | Pack |
|---|---|
| `rules/` in this repository | the source of the default pack |
| `/usr/share/syte/rules/` | the packaged pack by default (`rules.packaged_dir`) |
| `/var/lib/<name>/` | design for updated packs, active and previous (P6.7.3) |

The pack root holds the manifest and one directory per content kind.

### 2.2 Content kinds

| Kind | Directory | Files | Path form | Format | Parser |
|---|---|---|---|---|---|
| `behavior` | `behavior/` | behavior rules | `behavior/<tactic-dir>/<ID>.yaml` | RULES.md | `load_compiled_rules` |
| `ioc` | `ioc/` | IOC lists | `ioc/<id>.ioc.txt` | IOC-LISTS.md | `IocSetBuilder` |
| `fim` | `fim/` | FIM watchlists | `fim/<id>.yaml` | FIM-WATCHLISTS.md | P3.4.1 |
| `yara` | `yara/` | YARA rules | `yara/<name>.yar` | YARA.md | `yara::compile` |

- A **content file** is a file in a kind directory, at the path form's
  depth (three components for `behavior`, two for the others), with the
  kind's suffix. Every content file is in the inventory.
- A `yara` file's name without `.yar` is its namespace: 1 to 64 bytes
  of `A-Z`, `a-z`, `0-9`, `_`, `-` (YARA.md 2), stricter than the path
  rules of 5.2; the compiler refuses other names (Y004).
- For `format_yara: 1`, compilation errors reject the entire pack.
- A new kind is a new manifest format version (section 9).

### 2.3 Other files

- `pack.manifest` in the root is the manifest. `pack.manifest.minisig`
  in the root is reserved for its signature (P6.7.3).
- **Documentation files**: a file whose name ends in `.md`, in any
  directory, without a hidden path component (`README.md`). They are not
  listed, not hashed and never read by a loader.
- Anything else that the inventory does not list fails the pack (P015):
  a stray file in a verified pack is a packaging mistake or tampering, and
  either way the pack is not the one that was tested. This includes
  hidden files, files with another suffix, files outside the kind
  directories and any entry that is not a regular file (symlink, device,
  FIFO, socket).

Why not skip unknown files, as `rules.d` does (RULES.md 2.3): a local
directory holds several formats and the operator's own files, so skipping
is right there. A pack is written by a packager and tested as a unit, so
an unexpected file is evidence that it changed.

## 3. Manifest syntax

### 3.1 Bytes and lines

The manifest is a line-oriented text file, like the IOC lists:

- ASCII: every byte is printable (0x20 to 0x7E) or LF. No CR, tab, NUL,
  other control character or non-ASCII byte (P001). Lines end in LF; the
  last line may end without one.
- Every line is at most 512 bytes without its LF (P001).
- Line 1 is the magic line, `#pack-manifest 1` exactly (P002, P003).
- Header lines follow from line 2 on, without blank lines or comments in
  between: `#`, a key of lowercase letters and `_`, `: ` (a colon and one
  space), then the value, which is not empty and does not start or end
  with a space (P004). The header ends at the first line that is not a
  header line; a header line after that is P004.
- After the header: blank lines (empty), comment lines (`#` followed by a
  space, or `#` alone) and inventory lines (section 5).

Why a line format and not YAML: every line is one fact, so a manifest is
trivial to generate with standard tools, to review as a diff and to sign;
it needs no YAML reader at the trust boundary (the rule parser's reader
reports rule codes and is coupled to the rule format); and positions come
from line numbers alone. The `toml` crate is not a dependency of the
engine and is not needed.

### 3.2 What a signature or digest covers

The manifest's identity is the SHA-256 of its exact bytes, as read from
the file. There is no canonical form and no normalization step: two
manifests that differ in any byte (a comment, a date) are different
manifests. In the signed update design (P6.7.3), the signature covers
exactly these bytes and the loader passes the same buffer to the
signature check and parser.

## 4. Header

### 4.1 Keys

| Key | Required | Value |
|---|---|---|
| `pack` | yes | pack id: `^[a-z][a-z0-9-]{0,31}$` |
| `channel` | no | update channel: `^[a-z][a-z0-9-]{0,31}$`; reserved for P6.7.3 |
| `version` | yes | pack version: decimal integer, 1 to 18446744073709551615, no leading zero (section 6) |
| `min_agent` | yes | oldest agent version that reads the pack: `MAJOR.MINOR.PATCH` (4.3) |
| `created` | yes | `YYYY-MM-DD`: when the manifest was written; informational |
| `format_behavior` | if the inventory lists a `behavior` file | rule format version (RULES.md 11.4) |
| `format_ioc` | if it lists an `ioc` file | IOC list format version (IOC-LISTS.md 3) |
| `format_fim` | if it lists a `fim` file | watchlist format version (FIM-WATCHLISTS.md 3.1) |
| `format_yara` | if it lists a `yara` file | YARA content version (2.2) |

An unknown or repeated key is P004, a missing required key P005, a value
of the wrong form P006.

- `pack` tells packs apart. The default pack is `default`. The optional
  GPL content pack of ADR-0009 gets its own id (P3.5.9); version order is
  per pack id, so the two never compare.
- `channel` is the release stream the pack was published on. It takes no
  part in version order (section 6); P6.7.3 checks that a fetched pack's
  channel is the configured one. A pack without it was not published on a
  channel (the packaged pack may carry it or not).
- `created` is never compared with the clock or with another pack.

### 4.2 Content format versions

`format_<kind>` is the format version every file of that kind in the pack
declares. It lets the agent refuse a pack it cannot read before it parses
any content file: a format it does not know is P008 for the whole pack,
not one R008 per rule.

- Required for each kind the inventory lists, and only for those (P007):
  a key without files says the packager listed the wrong files.
- The value must be a version this agent reads (P008):

| Kind | Versions this agent reads | Defined by |
|---|---|---|
| `behavior` | 1 | the rule parser (RULES.md 11.4) |
| `ioc` | 1 | the list parser (IOC-LISTS.md 3) |
| `fim` | 1 | FIM-WATCHLISTS.md 3.1; the parser is P3.4.1 |
| `yara` | 1 | YARA.md 2.1 |

- The manifest's value is a declaration; each content parser still
  checks its file version (R008, I004; F008 in the watchlist design). A
  version mismatch fails the pack at that stage. A YARA file
  declares no version of its own: the manifest's `format_yara` is the
  only declaration.

### 4.3 Minimum agent version

`min_agent` is three decimal numbers separated by `.`, each 0 to
18446744073709551615 without leading zeros. It has no pre-release or build suffix
(P006).

The agent's own version is its `CARGO_PKG_VERSION`: `MAJOR.MINOR.PATCH`,
optionally followed by `-<pre-release>` and `+<build>`. The pack is
readable when the agent's version is at least `min_agent` (else P009):

- Compare `(MAJOR, MINOR, PATCH)` as numbers, left to right. A greater
  agent triple satisfies any `min_agent` below it, a smaller one none.
  This works the same for `0.x` and `1.x` versions: `0.0.0` is the
  smallest, `0.10.0` is greater than `0.9.3`, and `1.0.0` greater than
  both.
- On equal triples, an agent without a pre-release suffix satisfies it
  and an agent with one does not: `1.2.0-rc.1` comes before `1.2.0`
  (Semantic Versioning 2.0.0, precedence), so it may lack what `1.2.0`
  adds.
- `+<build>` is ignored.

A packager sets `min_agent` to the first release that reads everything
the pack uses: a format version, a content kind, a reserved field that
became available (RULES.md 4.13), a new event kind or a new value of an
enum a rule can name (RULES.md 11.4). An older agent then refuses the pack
with P009 and a message that names the version it needs, before any rule
is parsed.

## 5. Inventory

### 5.1 Lines

```text
LINE   = DIGEST SP SIZE SP PATH
DIGEST = 64 lowercase hex digits: SHA-256 of the file's bytes
SIZE   = decimal byte count, "0" or no leading zero
PATH   = the file's path relative to the pack root (5.2)
SP     = one space (0x20)
```

A line that is not blank, a comment or a header line is an inventory
line. A wrong digest form (upper case included, so the text of a
manifest is unique for its content), size form or separator is P010; a
manifest with no inventory line is P010 too: a pack without content is
not a pack.

### 5.2 Paths

- Relative to the pack root, components separated by `/`, no leading
  `/`, no empty, `.` or `..` component, no component starting with `.`.
- Each component is 1 or more of `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`;
  the whole path at most 255 bytes.
- The first component is a kind directory of 2.2, the path has that
  kind's depth and the last component ends with the kind's suffix and has
  at least one byte before it.

Any other path is P011. The path rules do not repeat the content checks:
`behavior/execution/LNX-EXEC-0001.yaml` passes them whatever the rule's
id, and the rule parser checks the id against the path (R013).

### 5.3 Order

Lines are sorted by path in byte order (`LC_ALL=C sort`), each path
once: a path listed twice is P012, a path that sorts before the line
above it P013. One order means one text per inventory, so a regenerated
manifest of unchanged content is byte for byte the same.

### 5.4 What the inventory proves

The verifier checks the files the loader read against the inventory:

- every listed path is a regular file in the pack (P014, P015);
- its size and SHA-256 equal the line's (P016, P017; the size is checked
  first and a file of the wrong size is not hashed);
- every other entry is a documentation file or one of the two root files
  of 2.3 (P015).

So the agent detects a missing, an extra and a changed file relative to
the manifest. The inventory proves nothing about who wrote the manifest:
anyone who can change the files can write a matching manifest. Section 10
says where trust comes from.

## 6. Pack versions

### 6.1 Form and order

A pack version is one positive integer. Versions compare as integers: a
total order that cannot be compared wrongly (no dotted or date forms to
parse, no "1.10 before 1.9"). 0 is not a version.

- Versions form one sequence per pack id, shared by every channel:
  monotonic per channel (ADR-0012) follows, and moving an agent from one
  channel to another can never step back. A channel whose latest version
  is lower than the active pack's is refused until it passes it.
- Two packs with the same pack id and version must be the same pack: the
  same manifest bytes. Any change to the inventory raises `version` by at
  least 1 in the same change (a content task in this repository, a
  release later); a version once published is never reused.

### 6.2 Replace or refuse

`decide(active, candidate, request)` answers whether a verified pack may
become the active one. `active` is the record of the active pack, if
there is one; a record is the pack id, the version and the manifest's
SHA-256. `request` says which case the caller is in:

- `Install`: a pack from outside the agent's own history: the packaged
  pack at startup, an updated pack found on disk, a fetched update.
- `Rollback { previous }`: the agent goes back to the pack it had
  activated before the active one (P6.7.3 keeps active and previous),
  because the active one failed to load. `previous` is the record the
  agent stored when it activated the active pack.

| Case | Decision |
|---|---|
| no active pack, `Install` | replace |
| pack ids differ | refuse: other pack |
| `Rollback` and the candidate is not exactly `previous` (id, version, digest) | refuse: not the previous pack |
| same version, other manifest digest | refuse: conflict (two packs share a version) |
| same version, same digest | same: nothing to do |
| `Install`, candidate version higher | replace |
| `Install`, candidate version lower | refuse: older |
| `Rollback` to exactly `previous` | replace |

The rows apply in this order. A rollback is the one way to activate an
older pack, and it cannot be requested by accident: the caller names the
case and hands over the stored record of the previous pack, and only that
exact pack (same manifest bytes) passes. An older pack offered by a
mirror goes through `Install` and is refused. A rollback never goes below
`previous`, and the agent stores at most one previous record.

### 6.3 Packaged and updated packs

The agent checks the pack in `rules.packaged_dir` with `Request::Install`.
Startup has no active record. On reload the comparison is against the
running pack, if any. An unchanged pack can be reloaded with different
local files. The comparison is not a persistent version floor across
restarts.

In the separate update design, the loader verifies the packaged pack and,
if there is one, the active updated pack, and activates the newer
(RULES.md 2.3): `decide(packaged, updated, Install)`. Replace: the
updated pack; same: either; older: the packaged pack (a package upgrade
brought a newer pack than the last update); conflict: the packaged pack
and a critical health alert. A pack that fails verification or content
parsing does not compete.

## 7. Limits and diagnostics

### 7.1 Limits

The verifier checks the manifest's size before it reads it and every
limit before the work the limit bounds. Work is linear in the manifest's
bytes, the number of entries and the bytes of the listed files, each of
which is hashed at most once.

| Limit | Value | Reason |
|---|---|---|
| Manifest file size | 1 MiB | 4096 rules at about 120 bytes per line is under 512 KiB |
| Line length | 512 bytes | the longest inventory line is 329 bytes |
| Files in the inventory | 8192 | rules per pack (4096) plus lists, watchlists and YARA files |
| Path length | 255 bytes | the longest rule path is under 60 bytes |
| Content file size | 64 MiB | the largest content file limit (IOC-LISTS.md 6) |
| Pack size | 256 MiB | sum of the listed sizes; bounds hashing and the loader's memory |
| Findings | 100 | as RULES.md 11.1 |
| Excerpt | 64 bytes | as RULES.md 11.1 |

A loader reads at most "Content file size" plus one byte of any file and
stops reading a pack whose bytes read exceed "Pack size": a file cut that
way fails its size check.

### 7.2 Reports

Each finding carries the path it is about (the manifest, or an entry for
P015), the line and column in the manifest when there is one, a code and
a message that quotes at most 64 escaped bytes of the offending text. The
verifier keeps going after an error to report up to 100 findings; further
ones are counted. It stops at P001, P002 and P003, which make the rest
meaningless, and stops reading the inventory at P018 for the file count.

### 7.3 Codes

Errors (there are no warnings: every finding refuses the pack):

| Code | Condition |
|---|---|
| P001 | manifest missing, over the size limit, a byte that is not printable ASCII or LF, or a line over the length limit |
| P002 | first line is not the magic line `#pack-manifest <version>` |
| P003 | manifest format version not supported (not `1`) |
| P004 | malformed header line, unknown or duplicate header key, or a header line after the header |
| P005 | required header key missing: `pack`, `version`, `min_agent` or `created` |
| P006 | bad header value: `pack`, `channel`, `version`, `min_agent`, `created` or a content format version |
| P007 | content format version missing for a kind the inventory lists, or given for a kind it does not list |
| P008 | content format version not supported by this agent |
| P009 | `min_agent` is newer than this agent |
| P010 | malformed inventory line: digest, size or separators; no inventory line |
| P011 | bad inventory path: form, character, length, kind directory, depth or suffix |
| P012 | path listed twice in the inventory |
| P013 | inventory not sorted by path in byte order |
| P014 | file in the inventory missing from the pack |
| P015 | entry in the pack that the inventory does not list and that is not a documentation file, an entry that is not a regular file, or an entry given twice |
| P016 | file size differs from the inventory |
| P017 | file SHA-256 differs from the inventory |
| P018 | limit exceeded: files in the inventory, content file size, pack size |

### 7.4 Failure policy

Any finding refuses the whole pack, as RULES.md 11.3 does for an invalid
rule in a pack. The verifier returns either a verified pack or the
findings, never part of a pack. A refusal with an active pack leaves the
running configuration and generation unchanged. Without an active pack,
startup or reload can load local behavior and IOC files alone. A pack
refusal signals `agent:pack-refused` (critical).

## 8. Loading sequence

For bounds, startup and reload see [OVERVIEW.md](OVERVIEW.md), "Loading
detection content". `syte-ctl config check` checks `agent.toml`, not the
pack. `syte-ctl rules list` reports the running pack's id, version and
manifest digest when present, plus a page of behavior rules.

1. The loader reads `pack.manifest` (at most its size limit plus one
   byte) and walks the pack root. It lists documentation without reading
   its contents and reads other regular files under the caps in 7.1. It
   recurses at most three levels below the root (the depth of
   `behavior/<tactic-dir>/`); a directory at the third level is passed as
   an entry that is not a regular file.
2. Signed update design only (P6.7.3): verify the manifest signature.
3. `verify_pack(manifest, entries, agent version)`: a verified pack (pack
   id, channel, version, format versions, manifest digest, and the content
   files in inventory order, each with its kind) or the findings.
4. `decide` with `Request::Install` (6.2, 6.3).
5. Parse supported kinds from the verified pack's bytes, without reading the
   files again: the behavior files as `RuleFile`s of the pack source
   (paths relative to `behavior/`) into `load_compiled_rules` with the
   local files, candidate mode and home snapshot; the IOC files (paths
   relative to `ioc/`) into `IocSetBuilder`;
   the YARA sources (relative to `yara/`) into `yara::compile`. The
   `fim/` files contribute only to inventory verification.
6. Publish the configuration, compiled behavior rules, IOC lists and YARA
   set together. A pack failure follows section 7.4; a generation-wide
   compilation failure rejects the whole candidate (RULES.md 11.3).

Verification does not replace the content parsers: it proves the files
are the listed ones; the parsers prove the files are valid.

## 9. Manifest format versions

- The magic line names the manifest format version. This verifier reads
  exactly `1`; another number is P003, reported once, and the pack is
  refused: an agent never reads a manifest of a newer format, since any
  change to the header keys, the line grammar, the path rules or the
  content kinds is a new manifest format version.
- Raising a content format version, adding values to a content format
  (RULES.md 11.4) or raising `min_agent` is not a manifest format change.
- A later verifier either reads format `1` manifests with exactly these
  semantics or refuses them; it never reinterprets them.

## 10. Security notes

- The inventory detects missing, extra and changed files relative to the
  manifest. Until P6.7.3 adds the signature it proves nothing about who
  wrote the manifest.
- Trust in the packaged pack comes from the distribution and installation
  path, not `pack.manifest`. The loader checks ownership and permissions.
  The inventory still catches partial
  installs, files changed after install by something that did not also
  rewrite the manifest, and stray files.
- Updated packs (P6.7.3) are trusted only through the Ed25519 signature
  over the exact manifest bytes (ADR-0012), checked before the manifest
  is parsed; the inventory then extends the signature to every content
  file. Monotonic versions (section 6) stop a replayed older pack.
- Nothing in a pack is parsed before verification succeeds, and the
  content parsers still treat every file as hostile (THREAT-MODEL.md,
  malicious rule content). YARA rules are compiled from verified source,
  never deserialized.

## 11. Example

Illustrative FIM-only inventory (digests shortened), not the source or
installed pack version. See `rules/pack.manifest` for the source inventory.

```text
#pack-manifest 1
#pack: default
#version: 1
#min_agent: 0.0.0
#created: 2026-12-13
#format_fim: 1

# Format: docs/architecture/PACKS.md. Inventory: SHA-256, size in bytes,
# path, sorted by path. Regenerate it as rules/README.md says, and raise
# #version with every change to it.
76546d6f...83e4f319 12320 fim/sensitive.yaml
a6aba9da...8a007aaa 2445 fim/system.yaml
```

## 12. Open points

- Transport (P6.7.3): if packs travel as one archive, the archive must be
  checked before it is unpacked (unpacking is parsing). Either the files
  travel one by one beside the signed manifest, or the archive's digest
  is signed too (a manifest format 2 key or a separate signed file).
- Key rotation (P6.2.2) announces a new key "in a pack signed by the old
  key"; where that announcement lives (a content kind, a root file) is a
  manifest format question for P6.2.2.
- Optional packs (ADR-0009): a second pack id beside `default` needs a
  location and loading rules (P3.5.9, P6.7.3); this format already tells
  them apart.
