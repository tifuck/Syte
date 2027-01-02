# IOC list format v1

Format and lookup: `crates/engine/src/ioc/`. File loading:
`crates/agent/src/rules/ioc.rs` ([OVERVIEW.md](OVERVIEW.md), "Loading
detection content").
Default lists: [../../rules/ioc/](../../rules/ioc/README.md).

Decisions: ADR-0004 (IOCs are plain text with a header naming the source
and licence, under `rules/ioc/`), ADR-0009 (content licence policy),
ADR-0013 (hash lookup on the exec path). Context:
[DETECTION.md](DETECTION.md) (content scanning, hashing and the verdict
cache), [RULES.md](RULES.md) (sources, precedence, limits style,
validation and failure policy, which this format reuses),
[OVERVIEW.md](OVERVIEW.md) (filesystem layout),
[THREAT-MODEL.md](THREAT-MODEL.md) (list files and scanned files are
hostile).

## 1. Overview

An IOC list is a UTF-8 text file: a header that names the list, its type,
its source and its licence, then one indicator per line. A list holds one
type of indicator:

- `sha256`: SHA-256 digests of known bad file content. A match can raise a
  `malware` alert (DETECTION.md, alert model).
- `ip`: IPv4 and IPv6 addresses and networks. A match sets the rule field
  `net.remote.ioc` (RULES.md 4.9); rules decide what to alert on (P3.5.5).
- `domain`: reserved in this format. The ordinary pack and local parser
  rejects domain lists (I009). Only [approved network indicators](#approved-network-indicators)
  can match live DNS questions.

A hash alert uses `ioc:<list id>`, the list's severity and confidence,
the optional entry label in the title and the digest in file evidence.
An ordinary IP lookup supplies only a boolean to the rule. The alert carries the
rule's id, severity and confidence and the observed connection, not the
matched network, list id or label. Neither alert carries the list's source
or licence; read the list header for attribution.

Terms: **loader** is the agent component that lists the directories and
reads the files; **parser** is the engine function that checks one file;
**set** is the immutable lookup structure built from all loaded lists.
"Must" binds the loader, the parser or the engine; "should" guides list
authors.

### Approved network indicators

This is a separate opt-in input for [network audit](DETECTION.md#network-audit),
not a third directory for the ordinary loader. No provider, bundled feed
or automatic download. The [approval contract](../../crates/agent/NETWORK-SOURCES.md)
pins operator files by digest, source, terms and publication and expiry
times (maximum 30 days for manual pins). Load at most 16 named `local-`
lists, 2 MiB and 32,768 lines
combined. Domain files additionally require DNS permission. Replace files
atomically and reload; there is no watcher. A failed source load leaves no
approved set for that source, not the last known good one. Reload a valid
configuration to apply changes. A scope cut can reload indicators before
a replacement ruleset is refused.

The alternative [signed offline import](../../crates/agent/NETWORK-SOURCES.md#signed-offline-indicator-import)
uses the same in-house licence, not a general third-party ingestion path.
The administrator approves an exact manifest digest. A separate local
utility verifies the detached minisign signature with the update trust
roots, then enforces a monotonic edition, minimum agent version, publication
window (maximum 24 hours), sizes and hashes. A single protected receipt
selects immutable content-addressed files; it is the operator authorization,
not the staging directory. Removal is by full replacement or a withdrawal
tombstone retaining the edition floor. Never infer authorization from a
release, a list header or an ordinary IOC match. The daemon revalidates
approved bytes on reload and never invokes a verifier or updater.

Imported lists allow exact IP hosts and exact DNS names only. Reject
special-use address ranges and duplicate canonical claims. Review shared
hosting and reassignment independently; a hit is an observation, not a
verdict. `Hit.publication` binds the edition, manifest and signer fingerprints
alongside list-specific provenance in the engine. These fingerprints are not
new alert, status or retained-history fields.

Check `network_indicators` separately from ordinary list counts.
`approved_lists_loaded` is not proof of a hit. Detector, idle and status
checks share a wall-clock high-water mark. After partial expiry
(`some_lists_expired`) only active lists contribute. Full expiry, withdrawal
or a clock fault can revoke a publication until a fresh authorized reload.
An idle clock fault is not a lost match. Lookup rechecks validity; a missing clock,
expired coverage or ambiguous best match is a gap, not a negative. Prefer
the most specific active prefix (mapped IPv4 as IPv4), or an exact ASCII
question before the longest `*.` suffix for manual pins. A wildcard requires a subdomain,
not the bare suffix. Names are case-insensitive; ignore one trailing dot.
Never infer a domain from an IP, response or later connection.

A valid TCP hit can add [single-event matches](RULES.md#49-network-payloads).
An explained rule title names the approved list, prefix and validity dates
and can name a coincident ordinary list. Standalone `network:listed-*`
alerts record match time in the title and source class, list ID, generation
and any matched prefix in the dedupe object, not a DNS name. Neither form
is a full copy of the approval. Display-only address context is independent.

## 2. Files

### 2.1 Encoding and lines

- UTF-8 without a byte order mark. Line ends LF or CR LF. A NUL or other
  C0 control character other than tab, anywhere in a line, is an error
  (I001); so is a lone CR.
- Non-ASCII text is valid only in comments and in `description`;
  indicators, labels and other header values are ASCII.
- Leading and trailing spaces and tabs of every line are ignored.
- A line is one of:
  - blank (empty after trimming);
  - a **header line**: `#` directly followed by a lowercase ASCII letter,
    valid only in the header (section 3);
  - a **comment**: `#` followed by anything else (a space, the end of the
    line, any other character), valid anywhere;
  - an **entry**: anything else (section 4).
- Every line is at most 1024 bytes without its terminator (I002). The
  parser does not copy an over-long line; it reports it and goes on.

Why plain lines and not CSV: one indicator per line is what public feeds
publish and what `grep`, `sort` and `diff` handle; a header of `#` lines
keeps the file readable by tools that skip comments, while the "letter
right after `#`" rule keeps header lines and comments apart without
guessing. CSV quoting rules would add a parser for no gain: the only
per-entry field is the label.

### 2.2 Sources, files and layout

| Source | Location | Holds | An invalid file |
|---|---|---|---|
| Packaged pack | `/usr/share/syte/rules/ioc/<id>.ioc.txt` by default | pack lists | fails the pack |
| Updated pack (design, P6.7.3) | the active pack under `/var/lib/<name>/` | pack lists | fails the pack; rollback |
| Local | `/etc/syte/rules.d/*.ioc.txt` by default | local lists | skips that file |

- The agent reads `rules.packaged_dir` and `rules.local_dir` at startup
  and reload. It does not fetch network feeds or follow `#source` URLs.
  The [default pack](../../rules/README.md) has no IP list. See the
  [local list example](../../rules/behavior/command-and-control/README.md#setup).
  `LNX-C2-0002` and `LNX-C2-0003` exclude ordinary listed destinations
  unless the direct rule `LNX-C2-0001` is set to `off`. An approved-only
  match never excludes either sequence.
- Design precedence (RULES.md 2.3): packaged pack, updated pack, then
  local lists. An updated pack replaces the packaged pack's lists as a
  whole. Local lists add indicators; they cannot remove pack indicators
  (section 4.5).
- Pack layout, also used in this repository under `rules/ioc/`: one list
  per file, named `<id>.ioc.txt` (I007). Every pack list is in the pack
  manifest's inventory and is verified with the rest of the pack before
  any list is parsed ([PACKS.md](PACKS.md); `format_ioc` declares this
  format's version).
- Local files are named `*.ioc.txt`, one list per file, any file name.
  The behavior loader reads `*.rules.yaml` separately.
- The loader reads regular files only, in byte order of their paths, and
  skips symlinks, directories, hidden files and other suffixes as RULES.md
  2.3 does. The agent logs walk findings separately from parser codes.

### 2.3 Failure policy

As in RULES.md 11.3, pack content loads all or nothing. An invalid local
file is skipped with all its entries.
The agent publishes one immutable snapshot of behavior rules, IOC lists
and compiled YARA rules with the configuration. An invalid list, behavior
rule or YARA source in a pack refuses the whole pack. On refusal with
no active pack, only local rules and lists remain. With an active pack,
a refusal keeps the running snapshot unchanged. An invalid local list
counts toward the IOC skip total in the load summary and raises the
existing local-rules health signal, not a separate pipeline counter.

A list file without entries and without errors loads, with warning I103:
an empty in-house list is a valid placeholder.

### 2.4 Local IP list dates

`status.rule_health.ip_quality` reports four counters for the running
snapshot, including zeros. An absent field means the agent did not report
these counts. `ioc.ip.local.lists` counts loaded local `ip` lists, including
empty lists, not addresses. Skipped files count only toward the existing
`rule_health.content` counter `ioc.local_skipped`, not toward these totals.

At each status request the agent compares the declared `#date` with the
current UTC calendar day, never the file timestamp or reload time:

- `ioc.ip.local.stale`: generated more than 30 days ago (not exactly 30).
- `ioc.ip.local.future`: dated after today.
- `ioc.ip.local.undated`: no usable date. This includes an absent header,
  an impossible calendar date accepted by the format checks, or all loaded
  local IP lists if the clock is outside 1970–9999 UTC. A malformed header
  rejected by the loader still skips the file (I007).

These counts are advisory. A date does not verify a list's contents or
source. Neither age nor missing date information disables matching.

## 3. Header

The first line is the magic line `#ioc-list 1`: the format name and the
format version. Anything else on line 1 is I003, a different version is
I004, and the parser stops there: a file that is not an IOC list, or a list
of a newer format, yields one finding, not one per line.

Header lines follow from line 2 on, without blank lines or comments in
between: `#`, a key, `:`, optional spaces, the value. The header ends at
the first line that is not a header line. A header line after that is
I005 (a misplaced key would otherwise turn into a comment silently).

| Key | Required | Value |
|---|---|---|
| `type` | yes | `sha256` or `ip`; `domain` is reserved (I009); anything else is I008 |
| `id` | yes | 1 to 48 bytes of `a-z`, `0-9`, `-`, starting and ending with a letter or digit; local lists start with `local-`, pack lists do not; unique across the loaded lists (I014) |
| `source` | yes | `in-house`, or the `https://` URL the list was taken from, up to 512 printable ASCII bytes without spaces |
| `license` | yes | an SPDX licence expression (section 5) |
| `description` | no | up to 512 bytes of text |
| `date` | no | `YYYY-MM-DD`: when the list was generated |
| `severity` | no | alert severity hint: `info`, `low`, `medium`, `high`, `critical`; default `high` |
| `confidence` | no | alert confidence hint: `low`, `medium`, `high`; default `medium` |

An unknown or repeated key is I005, a missing required key I006, a bad
value I007 (I010 for the licence). A new key is a new format version
(RULES.md 11.4).

`severity` and `confidence` are hints for the alert a hash match raises
(P3.3.3). For `ip` lists the matching rule's own severity and confidence
apply. List confidence defaults to `medium`. Setting it to `high` does not
trigger automatic response. The separate
[pre-exec experiment](RESPONSE.md#experimental-pre-exec-denial) requires
explicit selection of a qualifying local SHA-256 list.

## 4. Entries

### 4.1 Form

An entry is an indicator, optionally followed by one or more spaces or
tabs and a label:

```text
ENTRY     = INDICATOR [ WS LABEL ]
WS        = 1*( " " / TAB )
LABEL     = 1 to 64 bytes of printable ASCII (0x20 to 0x7E) except "#"
```

There are no inline comments: `#` in a label is I013, so
`<digest> # note` is an error rather than a label `# note`. Fields
separated by commas (CSV) are not supported; the parser says so in the
message of I011 or I012.

### 4.2 `sha256`

Exactly 64 hex digits, upper or lower case, stored as 32 bytes (case does
not matter; reports print lowercase). Anything else is I011; a 32- or
40-digit value is named as an MD5 or SHA-1 digest, which this format does
not support.

### 4.3 `ip`

- An address in a form `std::net::IpAddr` parses (dotted IPv4, IPv6 with
  `::`), or a network `<address>/<prefix>` with a prefix of 0 to 32 (IPv4)
  or 0 to 128 (IPv6), decimal without leading zeros. An address without a
  prefix is a /32 or /128 network.
- Host bits must be zero (`192.0.2.0/24`, not `192.0.2.1/24`); otherwise
  I012, as R022 for rule literals. Why not mask with a warning: a list
  author who writes `192.0.2.1/24` may mean the host or the network, and
  a pack that fails is noticed where a masked range is not.
- Zone ids (`fe80::1%eth0`) are I012.
- IPv4-mapped IPv6 (`::ffff:192.0.2.1`, or a network inside
  `::ffff:0:0/96`) is stored as IPv4, as RULES.md 5.7 does for literals: a
  dual-stack socket cannot hide an IPv4 peer. A network with a prefix
  shorter than 96 that contains the mapped range stays IPv6 and matches
  IPv6 values only.
- An IPv4 prefix shorter than 8 or an IPv6 prefix shorter than 16 is
  warning I104 (a /0 makes every connection an IOC connection).

### 4.4 Labels

Labels are optional. They are kept once per distinct text (a feed repeats
a handful of family names over many entries), so the limit is on distinct
labels per list (section 6), not on labelled entries.

### 4.5 Duplicates and precedence

- An indicator listed twice in one list is warning I102; the first entry
  (its label) is kept. For `ip` lists, entries are equal when address and
  prefix are.
- The same indicator in several lists is allowed. A lookup selects one
  entry: the one from the list of highest precedence (local over updated
  over packaged pack), then the list whose path sorts first.
- Nested networks match the most specific network (longest prefix); equal
  networks follow the previous rule.

### 4.6 False positives

This format has no allow mechanism. A matching hash or path allowlist
entry ([ALLOWLISTS.md](ALLOWLISTS.md)) can suppress a non-`critical`
file alert. Suppression does not change the lookup or the scan result.
Remove a local indicator by editing the list and reloading. Local lists
cannot remove pack indicators.

## 5. Licences

`license` is an SPDX expression of licence ids joined by ` AND ` and
` OR ` (AND binds tighter), for example `CC0-1.0` or `MIT OR Apache-2.0`.
An id is ASCII letters, digits, `.` and `-`, optionally ending in `+`, or
a `LicenseRef-` id. Parentheses and `WITH` are not supported (I010); no
list needs them.

- A pack list must be satisfiable under the ADR-0009 content allowlist:
  `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, `ISC`, `CC0-1.0`,
  `CC-BY-4.0`. An expression is satisfiable when one of its OR terms has
  only allowed ids. Otherwise I010.
- A pack list with `source: in-house` must be `MIT OR Apache-2.0`
  (ADR-0009, in-house content).
- GPL-licensed content belongs in a separate optional pack with its own
  licence file (ADR-0009). This parser has one pack source, so a GPL pack
  list is I010 with a message that says so; optional packs, their
  location and their licence files are P3.5.9 and P6.7.3.
- Local lists may carry any licence, including `LicenseRef-` ids: the
  operator's own data is not shipped. The parser still checks licence syntax.
- Every third-party source of the packaged lists is recorded with its URL
  and licence in [../../rules/ioc/README.md](../../rules/ioc/README.md)
  before it is added (P3.5.9); a `CC-BY-4.0` list keeps its attribution
  in the `source` and `description` header lines.

## 6. Limits

The parser enforces each per-file limit, the set builder the totals; the
finding names the limit (I002, I007, I013, I015). A total over its limit
fails the pack, or skips the local file that crossed it.

| Limit | Value | Reason |
|---|---|---|
| List file size | 64 MiB | a million SHA-256 lines without labels is 62 MiB |
| Line length | 1024 bytes | an IPv6 network and a label are under 120 bytes |
| Entries per list | 1048576 | the largest expected feed; split larger ones |
| Distinct labels per list | 65536 | family names repeat |
| Label | 64 bytes | a family or campaign name |
| List id | 48 bytes | readable in alerts |
| `source` | 512 bytes | a URL |
| `description` | 512 bytes | one paragraph |
| Lists loaded in total | 256 | a pack has a handful |
| SHA-256 entries loaded in total | 1048576 | 36 MiB of lookup arrays, a quarter of the memory budget |
| IP entries loaded in total | 262144 | public IP feeds hold thousands to tens of thousands |
| Distinct labels loaded in total | 65536 | bounds the label table at 4 MiB |
| Findings per file | 100 | as RULES.md 11.1 |
| Excerpt | 64 bytes | as RULES.md 11.1 |

Memory (PLAN.md section 8: 150 MB RSS for the whole agent, YARA-X
included): a loaded SHA-256 entry costs 36 bytes (32 for the digest in a
sorted array, 4 for an index into a table of distinct list and label
pairs), an IP entry 8 (IPv4) or 20 (IPv6) bytes. At the totals' limits the
hash set is 36 MiB and the IP set at most 5 MiB. The packaged content
is expected to stay under 100 000 hashes (about 3.5 MiB; the P3.5.9
starter list has 311); the limits leave room for local feeds (P7.4.3). Loading is transient on
top: the parser keeps 40 bytes per hash entry, and `IocSetBuilder` keeps
the parsed lists until `finish` has built the set from them, so parsed
lists and the new set exist together; on reload the running set stays
alive beside the new one until it is replaced and its last reader lets
it go. The agent's loader parses the pack's lists while it holds the
pack (PACKS.md bounds), drops the pack's bytes, then reads the local
lists one file at a time (P3.3.10): the walk hands each list to the
parser before it reads the next and its bytes are released once it is
parsed, so at most one list's bytes (64 MiB plus one byte) are held. The
walk's 128 MiB cap still counts every byte read, and lists are parsed in
the walk's byte order. The 320 MiB of raw file bytes the loader can hold
at once (OVERVIEW.md, "Loading detection content") is a sum of read
caps, not RSS or total allocations.

## 7. Validation

### 7.1 Reports

Findings carry the file path, line and column, the list id when known, a
code and a message, as RULES.md 11.1. The parser keeps going after an error
and reports up to 100 findings per file; further findings are counted. It
stops after I001 for the file size or a BOM, I003, I004, a missing or
unknown type (I006, I008) and I009, which make the rest meaningless, and
after I015 for a per-list limit. Messages quote at most 64 bytes of the
offending text, escaped. The loader validates lists at startup and reload.
`syte-ctl config check` checks `agent.toml`, not detection content.
Use `syte-ctl status` for `ioc.sha256`, `ioc.ip` and `ioc.local_skipped`
when reported, and the agent log for file diagnostics.

### 7.2 Codes

Errors:

| Code | Condition |
|---|---|
| I001 | file over the size limit, not UTF-8, has a BOM, a NUL, a lone CR or another control character |
| I002 | line longer than the limit |
| I003 | first line is not the magic line `#ioc-list <version>` |
| I004 | format version not supported (not `1`) |
| I005 | malformed header line, unknown or duplicate header key, or a header line after the header |
| I006 | required header key missing: `type`, `id`, `source` or `license` |
| I007 | bad header value: id syntax or length, `local-` id in a pack or another id in a local file, pack file not named `<id>.ioc.txt`, `source`, `description`, `date`, `severity`, `confidence` |
| I008 | unknown list type |
| I009 | list type reserved but not supported yet (`domain`) |
| I010 | bad licence: unsupported SPDX syntax, not on the ADR-0009 content allowlist in a pack, in-house pack list not `MIT OR Apache-2.0` |
| I011 | bad SHA-256 entry: not 64 hex digits |
| I012 | bad IP entry: address, prefix length, zone id, host bits set |
| I013 | bad label: too long, a character outside printable ASCII, or `#` |
| I014 | duplicate list id across the loaded sources |
| I015 | limit exceeded: entries or distinct labels per list, lists, entries or labels loaded in total |

Warnings (the list still loads):

| Code | Condition |
|---|---|
| I101 | symlink or unexpected file skipped (2.2) |
| I102 | indicator listed twice in one list; the first entry is kept |
| I103 | list without entries |
| I104 | very broad network: IPv4 prefix under 8 or IPv6 prefix under 16 |

## 8. Matching

- `sha256`: exact match of the 32 bytes. The set is one sorted array of
  digests searched by binary search, with the metadata in a side table
  (DETECTION.md, content scanning). Lookups run per scanned file, not per
  packet.
- `ip`: the value is compared as RULES.md 5.7 says: an IPv4-mapped IPv6
  value as IPv4, an IPv4 network matches IPv4 values only and an IPv6
  network IPv6 values only. The most specific network that contains the
  value wins. The set keeps one sorted array per prefix length in use and
  searches from the longest prefix down, at most 33 (IPv4) or 129 (IPv6)
  binary searches and in practice a handful; no allocation. The rules of a
  generation hold its set, so `net.remote.ioc` never reads a list from
  another load.
- Sets are immutable once built and safe to share between threads. Each
  set has a generation number, unique and increasing within the agent
  process, which a clean verdict quotes ("clean as of generation N").

## 9. Examples

A packaged hash list (the digests are made up):

```ioc
#ioc-list 1
#type: sha256
#id: example-hashes
#source: in-house
#license: MIT OR Apache-2.0
#description: Example digests for the format specification.
#date: 2026-12-12
#severity: high
#confidence: high

# One digest per line, with an optional label.
0000000000000000000000000000000000000000000000000000000000000001 Example.Family
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

A local IP list (documentation ranges):

```ioc
#ioc-list 1
#type: ip
#id: local-c2
#source: in-house
#license: MIT OR Apache-2.0

192.0.2.10 Example C2
198.51.100.0/24
2001:db8::/32 Example v6 range
::ffff:203.0.113.7
```

## 10. Open points

- Optional packs (GPL content, ADR-0009): location, manifest and licence
  file; until then GPL lists are refused in packs (P3.5.9, P6.7.3).
- Domain lists would need an entry form (exact names, suffix matching),
  canonical form (IDNA, trailing dot) and limits.
