# rules/ioc

Indicator lists: SHA-256 hashes of known bad files and IP addresses and
networks for the rule field `net.remote.ioc`. Domains are reserved for v1
(P6.7.2). Use documentation IP ranges and example.com in examples and
tests; tests generate their indicators.

The agent loads format 1 lists from verified packs and local `rules.d`
files (P3.3.1, P3.3.7); no lists ship by default. The
initial content and its sources are P3.5.9; threat-intel feeds P7.4.3.
Design: docs/architecture/IOC-LISTS.md (format), docs/architecture/DETECTION.md
(scanning, hashing, verdict cache)

## Format

Full specification: [IOC-LISTS.md](../../docs/architecture/IOC-LISTS.md).
In short:

- UTF-8 text, LF or CR LF, one list per file named `<id>.ioc.txt`.
- Line 1 is `#ioc-list 1`. Header lines follow: `#type:` (`sha256` or
  `ip`), `#id:`, `#source:` (`in-house` or an `https://` URL),
  `#license:` (SPDX), and optionally `#description:`, `#date:`,
  `#severity:`, `#confidence:`.
- Then one indicator per line, optionally followed by a label of up to 64
  printable ASCII bytes. `# ` starts a comment line.
- Lists in this directory are pack lists: their licence must be on the
  ADR-0009 content allowlist, in-house lists are `MIT OR Apache-2.0`.

## Sources

None yet. Every third-party source is recorded here with its URL and
licence before its list is added (ADR-0009, AGENTS.md, Never commit).
