# rules

Detection content. Data, not code. The default pack travels with the agent
(ADR-0004). Its inventory checks file integrity, not a separate pack signature.

- `behavior/`: YAML behavior rules
- `yara/`: YARA rules for YARA-X
- `ioc/`: SHA-256 lists; the format also accepts IP lists, not domains
- `fim/`: file integrity watchlists, inventoried but not used to select live watches

Third-party content: record source URL and license in the subdirectory README before adding it; allowed licenses and the separate-pack rule are in ADR-0009. Never add malware samples.

## Pack manifest

This directory is the source of the `default` pack. [pack.manifest](pack.manifest)
gives its version, minimum agent version and each member's SHA-256 and size.
A release has its own snapshot. Use `syte-ctl rules list` to see the running
pack and behavior rules, and `syte-ctl status` for loaded content counts.
The agent refuses the whole pack for missing, extra or changed content or an
unsupported version ([pack format](../docs/architecture/PACKS.md)).
Documentation files (`*.md`) are not listed.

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
   append its path to the latest installer list only if no installation
   owns that list. Otherwise add a new list, keeping the previous receipt
   order intact. Cover the upgrade in `packaging/install-test.sh`.
5. Run `cargo test -p syte-engine --test pack_repository`. It
   fails while the manifest and the files differ, and its message prints
   the inventory of the files present.

The 19 source members are 13 [experimental behavior rules](behavior/README.md),
two [FIM watchlists](fim/README.md), one [SHA-256 list](ioc/README.md)
(311 digests) and three [YARA files](yara/README.md). The 67 compiled YARA
rules include 55 public third-party rules, 11 private helpers and one public
EICAR test rule. The pack has no IP list. The agent does not fetch feeds.
`scripts/refresh-scan-content.sh` regenerates the third-party files by hand;
update the manifest afterwards as above.
Design: docs/architecture/DETECTION.md, docs/architecture/PACKS.md
