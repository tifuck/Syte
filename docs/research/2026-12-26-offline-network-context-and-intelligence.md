# Offline network context and IP/domain intelligence

- Date: 2026-12-26 (primary sources reviewed on this date)
- Task: P6.6.3, P7.4.3
- Status: complete (documentation review only; no datasets downloaded or benchmarked)

## Question

What could explain a peer address locally, and what would justify reporting
an indicator match? These are separate questions. This note neither selects
a provider nor approves redistribution.

## Summary

- Proposal: evaluate operator-supplied DB-IP Lite Country and ASN snapshots
  for optional display only. Defer region data. Never score, alert or block on geography
  or network affiliation. A missing lookup is not a clean verdict.
- Follow the [coverage prerequisites](../status/REMAINING.md): attribute
  traffic and DNS to applications before offline enrichment; leave feed
  ingestion until after v1. No automatic downloads in this proposal.
- Review access, local storage, transformations and redistribution separately
  under [ADR-0009](../decisions/0009-licensing.md). Record the source URL and
  licence in the relevant directory README before adding third-party content.
  Use only credential-free public source and terms URLs in the repository,
  metadata, logs and displays. Never retain authenticated download URLs as provenance.

## Findings

### Address context

[DB-IP Lite](https://db-ip.com/db/lite.php) offers monthly CSV and MMDB
snapshots with reduced coverage and accuracy. December 2026 advertised MMDB
sizes were [Country](https://db-ip.com/db/download/ip-to-country-lite) 8.0 MB,
[ASN](https://db-ip.com/db/download/ip-to-asn-lite) 9.3 MB and
[City](https://db-ip.com/db/download/ip-to-city-lite) 119.5 MB, not measured
memory costs. City exposes [subdivision names](https://db-ip.com/db/format/ip-to-city-lite/mmdb.html).
The ASN product advertises autonomous system number and organization, but
its [CSV](https://db-ip.com/db/format/ip-to-asn-lite/csv.html)
and [MMDB](https://db-ip.com/db/format/ip-to-asn-lite/mmdb.html) pages describe
country fields. Confirm both address families and actual schemas before use.

DB-IP's [FAQ](https://db-ip.com/faq.php) describes full replacements, permits
commercial use and redistribution of free downloads subject to the licence,
and distinguishes `ZZ` (no location) and `XK` (nonstandard code).
[CC BY 4.0 §§2–4, 6](https://creativecommons.org/licenses/by/4.0/legalcode.en)
permits local copies, adaptation and sharing subject to its conditions. No
routine deletion deadline appears there. Credit DB-IP, keep supplied notices,
link source and licence and mark modifications. [DB-IP](https://db-ip.com/db/lite.php) requires a backlink on
web application pages using results. Resolve how this applies to the embedded
[offline desktop](../decisions/0021-linux-desktop-runtime.md) without enabling navigation.

[GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)
requires an account and licence key for automated downloads. [Country and City](https://dev.maxmind.com/geoip/docs/databases/city-and-country/)
and [ASN](https://dev.maxmind.com/geoip/docs/databases/asn/) support IPv4 and IPv6;
City adds optional subdivisions. [MaxMind's schedule](https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases)
lists Tuesday/Friday for Country and City, weekdays for ASN, 30 GeoLite
downloads per account per 24 hours and SHA-256 links. The [EULA §§1, 3, 5–7](https://www.maxmind.com/en/geolite/eula)
incorporates CC BY-SA 4.0 terms with additional disclosure and downstream
obligations. Credit MaxMind and apply updates promptly. Stop using and destroy
old versions within 30 days of a new release, not of local import. On licence
termination, cease use and destroy all versions immediately. Resolve cached
results, backups and [sharing duties](https://support.maxmind.com/knowledge-base/articles/who-is-covered-by-the-geolite-end-user-license-agreement)
before considering GeoLite. Never infer a person or household from an address.

### Indicators of compromise (IOCs)

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
  covers investigated IPv4/IPv6 ranges, changes daily and recommends JSON.
  It asks for product credit and retained date and copyright. Its [specific terms §§2–4](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)
  allow free, revocable use, grant no intellectual property licence, restrict
  commercial references to the name and warn about reassignment. Clarify
  caching, attribution and redistribution before integration. Daily change
  does not establish an expiry time.
- [abuse.ch terms §§2–4](https://abuse.ch/terms-of-use/) describe authenticated
  not-for-profit fair use; commercial ThreatFox or URLhaus use may require
  a subscription. Do not assume export access permits republishing.
  [ThreatFox](https://threatfox.abuse.ch/faq/) drops IOCs older than six months
  from [exports](https://threatfox.abuse.ch/export/); its domain file refreshes
  every five minutes. [URLhaus RPZ](https://urlhaus.abuse.ch/api/) uses active
  or recently added (48 hours) malware URLs, excludes Tranco Top 1M domains
  and refreshes every five minutes. Neither window proves continuing abuse.
  Feodo Tracker has a CC0 exception but its [FAQ](https://feodotracker.abuse.ch/faq/)
  reports empty datasets following takedowns.
- [CERT Polska's phishing list](https://cert.pl/lista-ostrzezen/) permits even
  commercial use without attribution, disclaims accuracy and forbids implying
  endorsement. Its guidance includes subdomains, five-minute refresh, six-month
  listings and stopping on removal. Confirm redistribution separately; the
  [integration tools' licence](https://github.com/CERT-Polska/warning-list-tools)
  is not evidence of a data licence.

## Implications

- Keep context outside [IOC lists](../architecture/IOC-LISTS.md). The format
  rejects domain lists. The warning for local IP lists older than 30 UTC days
  does not expire entries. [Two behavior rules](../../rules/behavior/command-and-control/README.md)
  exclude listed peers even if the listed-IP rule is off. Expired or untrusted
  feed data must neither trigger alerts nor suppress independent evidence.
- Show the same source, edition, age and uncertainty in CLI and desktop.
  [TCP attempts](../architecture/LINUX-SENSORS.md) do not prove success;
  sampled holders do not prove direction. Optional UDP DNS questions provide
  neither answers nor process attribution. Before linking a name to a flow,
  require the application lifetime, namespace, matching answer and valid DNS
  lifetime. Preserve ambiguity. Record which indicator matched and when.
  No remote lookups, uploaded names, sinkhole redirects or payload retention.

## Follow-up: proposed gates before use

1. Validate immutable local files off the event path. Bound bytes, time,
   allocations, depth, decoded values and expanded strings, including metadata
   and pointers ([MMDB reader limits](https://maxmind.github.io/MaxMind-DB/)).
   Compare a checked [Rust reader](https://docs.rs/crate/maxminddb/latest) with
   bounded [CSV range](https://db-ip.com/db/format/ip-to-country-lite/csv.html)
   import rejecting overlaps. Normalize mapped IPv4; skip special-use peers.
2. Record source, terms, trusted publication time, digest, version, expiry
   and removal policy per dataset. Never substitute reload time. Reject
   future, undated, expired or revoked data and report uncertain clocks.
   Enforce expiry at lookup, not just at load. Invalidate cached results on
   replacement. Keep a previous generation only while trusted and valid.
3. [DB-IP](https://db-ip.com/db/download/ip-to-country-lite) lists MD5/SHA-1
   checksums, not proof of origin. Require
   independently trusted provenance. [Whole-release updates](../architecture/UPDATES.md)
   do not cover feeds. Before independent updates, require opt-in, a signed
   manifest, size and hash checks before parsing, downgrade protection,
   atomic replacement, recovery and key rotation ([ADR-0012](../decisions/0012-rule-pack-distribution-and-signing.md)).
4. Exercise synthetic IPv4/IPv6, malformed data, delisting, failed reload,
   shared hosting, reassignment and suffix boundaries. Require no unexpected
   alerts or notifications on benign replays. Compare queue losses, idle CPU,
   build overhead, lookup and alert latency, steady and reload-peak RSS with
   the [baseline](2026-12-18-core-performance.md) and [budgets](../PLAN.md).
