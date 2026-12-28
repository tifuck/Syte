# Release updates

How a portable installation learns about, verifies and installs a newer
release (ADR-0012 applied to the program bundles). Code:
`crates/common/src/update.rs` (verification), `crates/ctl/src/update.rs`
(`syte-ctl update`), `packaging/install.sh` (transaction),
`packaging/syte-update.{service,timer}`.

## Principles

- **The agent makes no update requests.** Optional passive UDP monitoring
  is unrelated to updates. Fetching and installing is `syte-ctl update`,
  a short-lived root process started by an administrator or the daily
  timer.
- **Verify the whole bundle.** The release manifest authenticates both
  archive digests and sizes, including the installer and packaged rules
  inside each archive. This is not an independent signature on a rule
  pack, local overrides, the bootstrap script or `SHA256SUMS`.
- **Fail closed before installation.** `ctl` rejects untrusted signatures,
  unknown formats, downgrades, architecture or channel mismatches and
  incorrect sizes or digests. Recording the outcome is best effort.
- **Verify before reading.** The minisign signature is checked over the
  exact manifest bytes before any field is parsed; the archive's exact
  size and SHA-256 are checked before it is unpacked.
- **No built-in HTTP client.** `ctl` runs `/usr/bin/curl` through
  posix_spawn(3): the system's TLS and CA store, no Rust HTTP or TLS
  crate, and none of std's process spawning (whose glibc 2.39 symbols
  the loaders of Ubuntu 22.04 and Rocky 9 warn about). `ctl` and the
  desktop keep needing glibc 2.34 at most.

## Release assets

The [maintainer script](../../scripts/README.md#optional-release) separates
version PRs from release tags. It waits for CI and tags the checked commit
on main, not a moving branch. Tag builds create drafts only. Preparation
does not handle signing material or change the updater trust boundary.
The pack's `#min_agent` governs loading its inventory; the release
manifest's `min_agent` governs upgrading an installed version. A bump-only
warning about the former requires a separate maintainer PR, not an
automatic edit by the release helper.

Every release carries, next to the two bundle archives:

- `release-manifest.txt` (written by `.github/workflows/release.yml`, the
  format `packaging/get-syte.sh` checks): UTF-8, LF line ends, at most
  64 KiB (`get-syte.sh` allows 4 KiB; a real one is under 1 KiB):

  ```text
  #syte-release-manifest 1
  version: <MAJOR.MINOR.PATCH>
  tag: <tag>
  channel: <stable|beta>
  arch: <x86_64|aarch64>
  min_agent: <MAJOR.MINOR.PATCH>
  cli_archive: <file name>
  cli_sha256: <64 lowercase hex>
  cli_size: <bytes>
  desktop_archive: <file name>
  desktop_sha256: <64 lowercase hex>
  desktop_size: <bytes>
  exec_sensor_sha256: <64 lowercase hex>
  ```

  Every key exactly once, any order, nothing else; `key: value` with one
  space, no whitespace or control character in a value. `tag` is `v` and
  the version. Archive names are 1 to 128 bytes of `[A-Za-z0-9._+-]`,
  start with a letter or digit, never contain `..` and end in
  `-linux-<arch>-cli.tar.gz` or `-linux-<arch>-desktop.tar.gz` (as
  `bundle.sh` names them: `syte-<version>-linux-<arch>-<mode>`), so
  they are plain file names and URL segments. Sizes are 1 byte to 1 GiB,
  as in `get-syte.sh`; the download is bounded by the signed size.
- `release-manifest.txt.minisig`: a detached minisign signature (at most
  4 KiB) made offline by `packaging/sign-release.sh` (`minisign -S -t
  "<repo> <tag> release-manifest.txt"`). Ed25519, pre-hashed (`ED`,
  minisign's default since 0.8) or legacy (`Ed`), as `minisign -V` in
  `get-syte.sh` accepts; other algorithms are refused. Without minisign,
  `get-syte.sh` verifies with the `openssl` command and accepts `ED`
  only. The trusted comment
  is signed too but not interpreted.

From GitHub, `ctl` reads the manifest and signature at
`https://github.com/<repo>/releases/latest/download/<asset>` and the
archive at `https://github.com/<repo>/releases/download/<tag>/<archive>`,
by the tag of the verified manifest, so a release published in between
cannot mix in. With `updates.base_url`, all files come from
`<base_url>/<asset>` (an `https://` mirror, or a `file:///` directory for
offline hosts and tests).

## Configuration

`[updates]` in `/etc/syte/agent.toml` (root-only, `0600`);
OVERVIEW.md lists the keys. Defaults: disabled, no automatic install,
channel `stable`, repository `tifuck/Syte`, GitHub, and no configured
key, which means the built-in release key: minisign Ed25519, key id
`5BA7CA55BA4FDB96`,
`RWSW20+6VcqnW7CGuMiszYpKlpTtf1zNFXHzc7OozJr2eNJzb4krSDeY`
(`RELEASE_PUBLIC_KEY` in `crates/common/src/update.rs`, also embedded in
`packaging/get-syte.sh`). Configured keys replace it, for a rotation or
a mirror signed with another key; it is never tried next to them. A
malformed key (not a 56-character `RW...` line) or more than two keys
refuse the file, as for every other key.

Use credential-free mirror URLs and paths. Configuration errors and
reload changes hide the values of `updates.base_url` and `updates.repo`,
but the URL still reaches curl's arguments. Never put credentials in
`agent.toml`.

## Flow

`update check`:

1. Read the configuration with the agent's own reader.
2. Fetch manifest and signature into a private directory (`0700`) with
   curl (HTTPS with TLS 1.2 or later, or `file:///` for local mirrors;
   HTTPS redirects only). Apply a 20 s connect timeout, total time and
   `--max-filesize` bounds; `ctl` also stops oversized downloads.
3. Verify the signature with each configured key (at most two), or with
   the built-in release key when none is configured.
4. Parse the manifest. Compare against the first field of
   `/usr/lib/syte/portable.sha256`. If the receipt is missing, use the CLI
   build version as the comparison baseline, not proof of installation:
   - other `arch` or `channel`: refused;
   - `version` equal: up to date;
   - `version` older: downgrade refused;
   - comparison version older than `min_agent`: refused (upgrade by hand);
   - otherwise: update available.
5. Try to save `/var/lib/syte-update/status.json`. Its directory must be
   root-owned and closed to other writers. Sync and rename the new `0644`
   file first. The CLI can widen directory permissions to `0755` only if
   the new file is single-linked and alone there. Other entries, even stale
   temporary files, can leave status private. A failed save may leave an
   earlier record.

Before any release check, `update apply` (root) and an install-enabled
`apply --auto` require a complete portable receipt header. If that initial
header is missing or invalid, even a retry stops before fetching or replacing
the saved result. `update check` and check-only timer runs can still use the
CLI version when the receipt is absent.

For an eligible release with installation enabled:

1. Reread the receipt and require the same comparison version. Select
   the CLI or desktop bundle from its mode (`desktop-userns` also selects
   desktop).
2. Download it; refuse it unless size and SHA-256 equal the signed values.
3. Unpack with `/usr/bin/tar` into the private directory; require exactly
   the bundle's directory, then require its `release.manifest` to name the
   signed version, architecture and exec-sensor digest. Only then, for a
   desktop install, read the enrolled user from `/usr/lib/syte/desktop-user`.
   By this point the new check may already have replaced the saved result.
4. Run the bundle's `install.sh` with `--cli` or `--desktop --user <user>`
   and `--sha256 <digest of release.manifest>`; the signed archive digest
   authenticates that file transitively.
5. Require both installer success and a portable receipt matching the
   target version and installation mode. The CLI build version is not a
   substitute for a missing receipt here.

## Public update status

`update status` is a local, unprivileged read. It needs no configuration,
agent or network access. Its seven JSON fields are `current_version`,
`latest_version`, `update_available`, `verified`, `channel`, `checked_at`
and `error`. A missing status record gives no check time. Normally the CLI
refreshes `current_version` from the receipt, falling back to its own build
version if the receipt is missing. It clears availability if the recorded
release is no longer newer.

**Installation failure:** `apply` rereads the receipt even on failure.
When the installation error below is recorded, `status` refreshes the
version only from a complete receipt header. Without one it keeps the
saved version and availability. CLI text then says `last observed` with
`(no current receipt confirmation)` instead of `current version`.

A complete receipt can show the target version even when the mode was
wrong. JSON has no receipt-confirmation field. Settings therefore shows
**Last observed version** for every recorded installation failure. Neither
the version nor a verified manifest proves installation, rollback or health.

The updater does not forward curl, tar or installer output. `error` is
null or a fixed reason. Fetch failure gives `update download failed`;
installer failure gives `update installation failed; check installed version and service state`.
The CLI and desktop bridge validate records before mapping unrecognized
error text, even a known reason with extra detail, to
`update failed; details unavailable`. Settings shows only the two specific
reasons above or the fallback. It never checks or installs a release.

Reading a legacy record does not rewrite it. Older clients, existing files
and past logs can still expose details. Treat them as sensitive.

## Transactional upgrade

`install.sh` stages files and attempts rollback on activation failure.
This is not an atomic snapshot of the host. The installation-root lock
(fd 9) serializes installers only.

1. On upgrade, take a separate nonblocking exclusive `flock` (fd 7) on
   the existing, trusted `0700` state directory `/var/lib/syte` before
   stopping the old agent. Hold it through commit or rollback. A conflict
   stops the upgrade before service shutdown. An absent directory has no
   store to restore; the installer does not create it for locking.
2. Stop the old agent (the timer stops with it). If agent bytes change,
   recheck the locked state directory and record the SQLite file identities.
   For existing files, create the empty `0700` backup directory
   `/var/lib/syte.portable-old` and sync it and its parent. Then create and
   pin the empty `0700` marker directory `/var/lib/syte/.portable-transition`
   and sync it and its parent.
3. Replace the managed files. Sync the guarded executable and its directory,
   then confirm marker ownership. **Only now** hard-link each existing
   SQLite file (`store.db`, `-wal`, `-shm` and `-journal`) into the backup.
   Sync the linked files and backup directory before substituting verified,
   synced copies (`cp -p`, `cmp`). Sync the state directory, remove the
   transition marker and sync its parent before startup. Unchanged agent
   bytes require no store copies.
4. Start the replacement. Check the executable and main PID,
   active service and one `ctl status` sample with the expected version,
   default pack version, no pack refusal, a positive rule count, built-in
   process sensor, attached exec/fork/exit hooks and `alerts.store_available`
   set. Desktop installs also check the socket ACL and unprivileged reads.
   This does not test alert writes, end-to-end detection, network or file
   coverage, or future service health.
5. On success, discard backups. On rollback, confirm the replacement has
   stopped. Re-establish the transition marker and sync it and its parent.
   Check original identities and link counts before restoration and again
   at use. An interrupted link pass can leave originals only in place;
   once copying starts, each original needs its backup link. Restore and
   sync the SQLite originals before restoring the old executable. Verify
   its original digest and sync it and its directory before removing the
   transition marker. Sync the state directory before releasing the backup.
   A failed stop or store restore blocks rollback.
   Restart the old agent only if previously active.

The two markers have different lifetimes:

- While `.portable-transition` exists, [store open](../../crates/store/README.md#opening)
  fails before SQLite access, including on restart. An unexpected entry or
  failed check blocks the switch. The installer removes only its own marker.
- `/var/lib/syte.portable-old` stays through activation until commit or
  restoration. The replacement can open the completed copies and serve
  health checks. The private directory lock and the backup each block
  [manual response](RESPONSE.md#request-and-confirmation), not ordinary
  status reads. The backup still blocks guarded requests if
  the installer dies and its lock is released.

Older releases may lack these checks. Inspect service and store state after
interruption; do not remove either marker to bypass recovery.

Restoring SQLite originals discards changes made to the copies. It does
not reverse host actions or restore vault contents. Before upgrading,
review `syte-ctl actions list` and actual host state. Avoid concurrent
response actions. A `pending` intent or missing reply is not a verified
outcome. Do not replay it on the strength of an update or rollback.

`install-test.sh` uses staged roots and simulated service operations for
changed-agent copies, failed activation, unfinished backups and older
receipts. These fixtures do not verify live activation or pending actions.

`install.sh` accepts ASCII comments, unindented packaged section headers,
`[updates]` settings and one optional literal `mode = "off"`, `mode = "audit"`
or `mode = "protect"` under `[response]`. Under `[agent]` only the literal
booleans `udp_monitor`, `dns_queries`, `scan_downloads` and
`watch_user_persistence` are accepted; `dns_queries = true` requires
`udp_monitor = true`. Older commented defaults remain valid. Duplicate
monitor keys, dotted equivalents, ambiguous headers and other custom
settings are refused (see [installer limits](../../packaging/README.md)).
Upgrades preserve an existing `agent.toml`, including `protect`, which
allows local root to confirm eligible [manual actions](RESPONSE.md).
Rules never act automatically. The four monitor keys require a compatible
agent and CLI and an agent restart. Do not add them before upgrading an
older build that rejects unknown keys.

## Timer

`syte-update.timer` (`OnCalendar=daily`, `RandomizedDelaySec=1h`,
`Persistent=true`) starts `syte-update.service` (oneshot,
`syte-ctl update apply --auto`, `PrivateTmp=yes`, 30 min start
timeout). It has no enablement link: `syte-agent.service` wants it
and it is `PartOf=` the agent unit, so it runs while the agent runs and
stops with it, also on `remove.sh --all`, which also removes both units,
the timer's stamp and the update status.
`--auto` does nothing unless `updates.enabled`, only records a check
unless also `updates.auto_apply`, and prints nothing when up to date.

## Key rotation

At most two keys are trusted at once (ADR-0012). To rotate: publish a
release that ships an `agent.toml` note and documentation of the new key,
signed by the old key; administrators add the new key next to the old
one; later releases are signed with the new key; then the old key is
removed. `ctl` tries each configured key; a third key is never used.
Hosts that configured no key trust only the built-in key, so a rotation
also ships the new key as `RELEASE_PUBLIC_KEY` and in `get-syte.sh`.

## Threat model

| Threat | Answer |
|---|---|
| Forged or modified manifest (mirror, CDN, TLS interception) | minisign signature over the exact bytes, checked first |
| Rollback to an older, vulnerable release | strictly newer versions only; equal is "up to date" |
| Release for another platform or channel | `arch` and `channel` must match |
| Swapped or truncated archive | exact size and SHA-256 from the signed manifest before unpacking |
| Path tricks in asset names | archive names are plain file names; tags `[A-Za-z0-9._-]` |
| Oversized responses | manifest 64 KiB, signature 4 KiB, archive its signed size (at most 1 GiB), enforced by curl and `ctl` |
| Bundle inconsistent with the manifest | its `release.manifest` must name the signed version, arch and sensor digest |
| Failed activation | Limited startup gate and attempted rollback of managed files and any saved SQLite originals |
| Compromised CI | Offline signing keeps the key out of CI; asset consistency checks alone do not establish build integrity (ADR-0012) |
| Unprivileged user | reads the status only; `apply` and the configuration need root |

Not covered: a compromised signing key (rotate it; there is no
revocation list), freeze attacks (a mirror withholding new releases: the
status shows the last check time), and a compromised root on the host.
