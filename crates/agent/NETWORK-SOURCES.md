# Local network source contract

`network_sources` has no default data. It takes effective permissions from
its caller, not from data files. There is no download, directory scan,
provider, or new `agent.toml` key in this module. The ordinary rule loader
is separate. Display context never supplies indicator evidence.

## Manual operator approval

The two optional approvals are independent. A missing approval disables that
source. Review authorship, permission, exact bytes, publication time, removal
and expiry **before** approving. Do not generate approvals by trusting files
or sidecars in `network.d`. No third-party data is supported.

- `/etc/syte/network-context.approved`: exactly one `context` row for
  `/etc/syte/network.d/context.tsv`.
- `/etc/syte/network-indicators.approved`: 1–16 `ip` or `domain` rows, one
  per `/etc/syte/network.d/ID.list`. IDs must be unique. Only named files
  are considered. Domain data is not opened without DNS permission.

Each approval is at most 4096 bytes. ASCII, one literal TAB between fields,
LF after every line, no blanks or comments. Templates (replace uppercase
placeholders; the licence expression is literal):

```text
syte-network-approval-v1
context	operator-authored	local-display-only	EDITION	SHA256	PUBLISHED_NS	EXPIRES_NS
```

```text
syte-network-approval-v1
ip	in-house	MIT OR Apache-2.0	ID	SHA256	PUBLISHED_NS	EXPIRES_NS
domain	in-house	MIT OR Apache-2.0	ID	SHA256	PUBLISHED_NS	EXPIRES_NS
```

`SHA256` is 64 hex digits for the entire approved file including the header.
Times are positive decimal UTC Unix nanoseconds without leading zeros.
Publication is inclusive, expiry exclusive, with at most 30 days between.
Neither mtime nor a reload extends this window.

- [Context format](../engine/src/network_context.rs): edition is a positive
  decimal `u32`. Edition, source, terms and both times must agree with the
  approval. Up to 512 KiB and 4096 disjoint rows. Estimates are for current
  display only; never persist, cache, score or alert on them.
- [Indicator format](../engine/src/ioc/network.rs): first three lines must
  be `#ioc-list 1`, `#type: ip` (or `#type: domain`), `#id: ID`, each
  terminated by LF. Use a `local-` ID of at most 48 lowercase ASCII letters,
  digits or hyphens, not ending in a hyphen. Require `#source: in-house`,
  `#license: MIT OR Apache-2.0` and `#date: YYYY-MM-DD` matching the approved
  UTC publication day. Up to 2 MiB and 32,768 lines combined. The whole
  applicable set is refused on any error; at lookup the engine excludes
  individually expired lists and reports gaps, not definitive negatives.

All components from `/` must be root-owned and not group/other writable.
Only singly linked regular files on the same local root mount (ext family,
XFS, Btrfs) are accepted. No symlink or bind mount traversal. The loader
uses `openat2`, reopens pinned regular files through procfs and rechecks
identity, timestamps, size and access before publication. Each source has
its own one-second cooperative deadline; a stalled filesystem syscall cannot
be interrupted by this check. Load away from event handling and locks.

The agent loads `context` while `agent.network_monitor` is on, at start and
after each accepted reload, and joins it to pages as they are read. Its
approval is the opt-in. A replaced, revoked or expired snapshot also revokes
pages that still wait for a slow client.

## Signed offline indicator import

This is an alternative to **manual indicator** pins, not a way to import
context or ordinary IOC files. No list, provider, signing material, timer
or new trust anchor comes with the tool. Only reviewed first-party lists
under the literal in-house licence above are supported. Do not relabel
third-party data. Source rights, transformations, redistribution, credits,
retention, takedown and a signing authority need separate approval before
adding any provider ([ADR-0009](../../docs/decisions/0009-licensing.md)).

### Publisher contract

One independent stream of full replacements. An authorized publisher
provides a detached minisign signature over these **exact** manifest bytes
(ASCII, TAB, LF as above). `MIN_AGENT` is a numeric `MAJOR.MINOR.PATCH`.
Edition is a positive decimal `u64`, strictly increasing even on corrections.
Publication cannot move backwards. All lists share one UTC window of **at
most 24 hours**. Use a shorter window if evidence can age out sooner.
Neither the signature time nor the file date grants extra time.

```text
syte-network-manifest-v1	EDITION	MIN_AGENT	PUBLISHED_NS	EXPIRES_NS
ip	in-house	MIT OR Apache-2.0	ID	SHA256	BYTES
domain	in-house	MIT OR Apache-2.0	ID	SHA256	BYTES
```

Each row specifies one complete list including its header, by positive
byte count and digest. The manual indicator header, ID, date, line, list
and aggregate byte limits apply. The manifest and signature each fit in
4096 bytes; the manifest **plus** the operator receipt header must also
fit in 4096 bytes. Omit a row or an entry to delist it. A signed header
with no rows withdraws the entire stream at that edition.

Use only **individual hosts** (IPv4 `/32` or IPv6 `/128`, or bare IPs)
and **exact** ASCII DNS names with alphabetic final labels. Imports reject
special-use IP ranges, suffix patterns, selected local or reserved DNS
suffixes, and repeated canonical values even within one list. No wildcard
expansion, resolver lookup, answer-to-peer link or shared-host inference.
Before signing and again before approving, exclude shared infrastructure,
reassigned addresses, public suffixes and uncorroborated reports. Syntax
cannot establish exclusive ownership or that a report is still true.

### Administrator procedure

1. Build the standalone utility from the same trusted source as the agent:
   `cargo build --offline --locked -p syte-agent --example syte-network-import`.
   It is not installed by the bundle. Use a protected executable, not a
   writable build tree, for admin operations. Apply requires Linux procfs
   and `/usr/bin/minisign`. The tool never starts or contacts the daemon.
2. The tool reads the protected default `/etc/syte/agent.toml`. Enable
   `agent.network_monitor` and `agent.network_detection` deliberately.
   For any domain row, also opt into `agent.udp_monitor` and
   `agent.dns_queries`. Do not enable these just to accept a mixed feed;
   request an IP-only publication instead. Restart for new monitor opt-ins.
   Imports use the [existing trust selection](../../docs/architecture/UPDATES.md):
   up to two `updates.public_keys`, replacing the built-in public key if
   set. Do **not** add a feed-only signer here: that also trusts it for
   software updates. If no approved signing authority exists, do not import.
3. Review the exact manifest and contents, including licence, evidence,
   dates, removals and the expected manifest SHA-256, independently of
   the staging directory. Stage `indicators.manifest`, its detached
   `indicators.manifest.minisig` and one `SHA256.list` per row in
   `/etc/syte/network.d/`. Use lowercase digest filenames, not paths
   supplied by the publisher. The root, link, mount and size checks above
   apply. Stage complete, durable files; **never overwrite** a list already
   referenced by an approval. Do not stage anything in `rules.d`.
4. As administrator run `syte-network-import apply MANIFEST_SHA256` with
   the independently reviewed digest. The utility never replaces a manual
   `network-indicators.approved`. To switch, deliberately withdraw manual
   pins first. It checks the digest and detached signature on bounded
   copies before parsing, checks the edition and scope, validates **all**
   sizes, hashes and contents, then fsyncs and atomically renames a single
   protected receipt into `network-indicators.approved`. The receipt records
   manifest and public-key fingerprints and the exact approved manifest.
   It is the daemon's trust boundary: only the admin tool checks the
   signature. Reload rechecks the receipt pin and applicable lists, not the
   staged signature. Key changes govern future imports; explicitly withdraw
   any publication no longer trusted.
5. Reload a valid configuration (`systemctl reload syte-agent`) and check
   `network_indicators` separately from ordinary IOC counts. File changes
   alone do not revoke current memory. Only actual running permissions
   enable lookups. A receipt's counts and expiry describe **approval**, not
   active coverage, a hit, or evidence that a connection succeeded.

For emergency withdrawal use `syte-network-import withdraw` and reload,
even if the signature, data or clock is unavailable. A tombstone retains
the edition and publication floor. Never delete or roll back the receipt,
including from backup: the floor, like all local trust, depends on root
and the integrity of that file. Recovery uses a reviewed, newly signed
higher edition, not reactivation of old files. If an update is rejected
before rename the old approval is unchanged; if no longer trusted, withdraw
it immediately. If interrupted or a directory sync fails, inspect the
receipt before reloading. A leftover `.network-indicators.next` is never
active; investigate before clearing it while the importer is stopped.
Remove obsolete staged files after confirming no approval references them,
subject to retention and takedown requirements.

## Worker lifecycle

Keep one `NetworkSources::default()` per worker. `Scope::default()` disables
all reads. Permit `context` only for enabled network display, `indicators`
only with live audit detection, and `dns` only with active, explicitly enabled
DNS collection. Pass `Some(WallTime)` from a trusted current UTC clock on
reload and **every lookup**, never from an event, or `None` if uncertain.

- `reload(scope, now)` drops previous snapshots first. `Report.context` is
  `Ok(true)` for a loaded snapshot; `Report.indicators` is the loaded count.
  Failure leaves the affected source empty. An invalid or regressed clock
  revokes both; the worker retains its UTC high-water mark across reloads.
- `context(peer_ip, now)` performs a checked `NetworkContext` lookup.
  `indicators(now)` lends the `NetworkIndicators`; pass that **same** `now`
  to engine matching. Never substitute ordinary lists on absence or error.
  Do not cache hits or suppress independent matches when evidence is unknown.
- Replace files atomically and reload to apply changes. Remove a manual
  approval and reload to withdraw it; for signed imports use the withdrawal
  command above instead. Files are not watched. Call `revoke()`
  immediately on pause, access loss or disable, including if an outer reload
  fails. Invalidate affected queued work, detector state and published details
  on every transition. Resume only with a fresh authorized reload.
