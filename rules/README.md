# rules

Detection content. Data, not code; shipped as versioned rule packs (ADR-0004); packs are signed from v1 (P6.7.3).

- `behavior/`: YAML behavior rules
- `yara/`: YARA rules for YARA-X
- `ioc/`: hash, IP and domain lists
- `fim/`: file integrity watchlists

Third-party content: record source URL and license in the subdirectory README before adding it; allowed licenses and the separate-pack rule are in ADR-0009. Never add malware samples.

## Pack manifest

This directory is the default pack (pack id `default`). Pack v10 requires
agent 0.1.5 or newer. `pack.manifest` lists every content file with its
SHA-256 and size. The agent refuses the whole pack if a file is missing,
extra or changed, or if the manifest asks for a newer agent or format
(docs/architecture/PACKS.md). Documentation files (`*.md`) are not listed.

Every change to a content file (a rule, list or watchlist added, removed
or edited) updates the manifest in the same commit:

1. Regenerate the inventory, from this directory:

   ```sh
   find behavior fim ioc yara -type f ! -name '*.md' | LC_ALL=C sort |
     while read -r p; do
       printf '%s %s %s\n' "$(sha256sum < "$p" | cut -d' ' -f1)" "$(stat -c %s "$p")" "$p"
     done
   ```

   and replace the inventory lines (everything after the comment block)
   with its output. The output is reproducible byte for byte.
2. Raise `#version` by 1: two different packs never share a version.
3. Add a `#format_<kind>` line when the first file of a kind arrives
   (`format_behavior: 1`, `format_ioc: 1`).
   Before a release, set `#min_agent` to its version if the pack changed
   since the last one: the pack ships only with that agent, and an older
   one may lack what it uses. This needs the version bump first, because an
   agent refuses a pack that asks for a newer one. `scripts/release.sh`
   refuses the draft until it is done.
4. Update the pinned manifest digest and inventory version in
   `packaging/bundle.sh` and `packaging/install.sh`. For a new file, also
   add its path to `install.sh`: to `more_rules` while no installation owns
   the pack that introduced that list, else to a new list, so receipts
   without the file stay valid.
5. Run `cargo test -p syte-engine --test pack_repository`. It
   fails while the manifest and the files differ, and its message prints
   the inventory of the files present.

Status: the default pack contains the [experimental audit-only behavior rules](behavior/README.md),
both default [FIM watchlists](fim/README.md), a starter
[SHA-256 list](ioc/README.md) and starter [YARA rules](yara/README.md)
(P3.5.9). `scripts/refresh-scan-content.sh` regenerates the third-party
files by hand; update the manifest afterwards as above.
Design: docs/architecture/DETECTION.md, docs/architecture/PACKS.md
