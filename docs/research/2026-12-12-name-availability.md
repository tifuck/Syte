# Name availability check for Syte

- Date: 2026-12-12
- Task: P0.1.12
- Status: complete

This note is not legal advice and not a trademark clearance opinion. It
records what public registers and indexes showed on 2026-12-12. A missing hit
here does not prove a name is free, and a register that could not be queried
is listed as such.

## Question

ADR-0015 chose the name Syte (read as "sight"; `syte` for binaries,
packages and paths) for this open-source Linux endpoint-protection client.
Is the name safe to publish under? We checked trademark registers in Nice
classes 9 and 42 (and 45 where relevant), software package namespaces,
security products with the same or a similar name, and domains. The result
gates the rename (P0.1.3) and publishing (P0.1.10).

## Summary

- The word SYTE is registered in the US for IT security services: US Reg.
  No. 6494414, class 42, live, owned by Arctic Wolf Networks, Inc. Its
  wording covers detecting and protecting against malware and malicious
  activity, which is what this project does.
- Arctic Wolf is itself an endpoint-security and managed detection vendor
  and also owns the CYLANCE antivirus marks. An identical name for an
  endpoint-protection product is the clearest case of likely confusion.
- The EU, WIPO and UK registers could not be queried with the tools
  available; they still need a manual check.
- Namespaces are mostly free: no `syte` crate (or the planned `syte-*`
  crates), no package named `syte` in Debian, Ubuntu, Fedora, Arch or
  Homebrew, and no file named `syte` in Debian. PyPI `syte`, npm `syte` and GitHub
  user `syte` are taken by unrelated projects.
- The obvious domains (`syte.com`, `.net`, `.org`, `.io`, `.dev`, `.app`,
  `.ai`, `getsyte.com`) are registered by others; `syte.sh`, `getsyte.io`,
  `getsyte.dev`, `getsyte.org` and `syte.security` had no record.

Result: fail. Deciding facts: (1) SYTE, US Reg. No. 6494414, is live in
class 42 for IT security services that include detecting and protecting
against malware; (2) its owner, Arctic Wolf Networks, sells endpoint
security and managed detection and response, the same market as this
project; (3) the mark is identical to the chosen name, not just similar.

## Findings

All items checked on 2026-12-12 unless a line says otherwise.

### Trademark registers

**USPTO (United States).** The public search page
https://tmsearch.uspto.gov is a JavaScript application. We sent the same
search it sends to its JSON backend
(`POST https://tmsearch.uspto.gov/prod-stage-v1-0-0/tmsearch`, word mark
and pseudo mark fields) and confirmed the key record on the official TSDR
status page. The word search for SYTE returned 34 records, live and dead.

The decisive record:

- **SYTE**, US Reg. No. 6494414, serial 88934859, standard characters
  (TSDR: https://tsdr.uspto.gov/statusview/sn88934859).
  - Status: "LIVE/REGISTRATION/Issued and Active". Filed 2020-05-27,
    registered 2021-09-21, Principal Register, service mark.
  - Registrant: Tetra Defense, Inc. Current owner: ARCTIC WOLF NETWORKS,
    INC. (Delaware corporation), after an assignment recorded on
    2022-05-19.
  - Classes: 42 and 41. First use in commerce 2021-04-15.
  - Class 42 wording, quoted in part: "IT security, protection and
    restoration, namely, assessing, detecting, and preventing IT system
    vulnerabilities, security risks, and threats; [...] Detecting,
    analyzing, reporting on, and protecting computer networks, computer
    applications, and databases from unauthorized access, malicious use,
    malware, and cyberattack; Detecting security breaches and malicious
    activities on computer networks, computer applications, and databases;
    Monitoring, tracking, collecting, and analyzing the activities of users
    of computer networks, computer applications, and databases [...]".
  - Class 41: "providing instruction and training regarding computer and
    database security audits, and compliance with computer security
    standards and certifications."
  - Maintenance: TSDR shows "COURTESY REMINDER - SEC. 8 (6-YR) E-MAILED"
    on 2026-09-21 and no Section 8 filing yet. Under 15 U.S.C. 1058 the
    owner must file the six-year affidavit within the year before the sixth
    anniversary (here by 2027-09-21) or in a six-month grace period after
    it (here by 2028-03-21), or the registration is cancelled
    (https://www.law.cornell.edu/uscode/text/15/1058). Until then it stays
    in force.

Same owner, related: **READYSYTE** (serial 88934887, Tetra Defense, class
42, the same IT security wording) is dead, abandoned 2021-03-09. Arctic
Wolf also owns endpoint-security marks such as CYLANCE (Reg. 4589223),
CYLANCEPROTECT (Reg. 4730095) and the dead CYLANCE SMART ANTIVIRUS
(Reg. 5997742), found with an owner-name search on the same backend.

Other SYTE records, none live in classes 9, 42 or 45:

- SYTE, Reg. 6480207, live, class 12 (bicycles), owner YU WENG KIANG.
- SYTE, serial 99154400, dead (abandoned 2026-04-13), class 41 (website
  with articles on website and software development), owner Daniel
  Corcoran.
- SYTE SECURITY, serial 85685648, dead (abandoned 2016-05-02), class 9
  ("Cameras."), owner WGI Innovations, Ltd.
- SYTE, serial 73492840, dead, class 9 (computers, disk drives, monitors),
  owner SYTE INFORMATION TECHNOLOGY, INC.
- SYTE, serial 86752140, dead, classes 9 and 8 (float switches, probes).
- SYTË, serial 87440521, dead, class 9 (eyeglasses).
- Live marks that contain SYTE in class 9: ONSYTE, Reg. 2343935
  (printers and printer software; owner field lists Horticultural
  Printers, Ltd. and VERITIV VISUAL LLC); PRIMASYTE, serial 50022554, live
  application (battery testing software, owner W5 Engineering).

Phonetic neighbours (same backend; we kept only live marks whose whole word
mark is the neighbour word, in classes 9, 42 or 45):

- SITE: Reg. 5734506, class 9 (image and content management software
  for hospitality, signage and similar fields), owner field lists Enseo,
  Inc. and ENSEO, LLC; Reg. 8046299 and pending serial 98901394, class 42
  (online AI software that assesses commercial real estate facilities and
  industrial utilities), owner SITE Technologies, Inc.
- CYTE: Reg. 7430981, classes 9, 35, 41, 42, 44, 45, owner Cyte Limited
  (UK). The class 45 wording starts "Regulatory compliance legal research
  in the field of development of drugs, devices, biologics [...]"; we did
  not read the wording of the other classes.
- CITE: Reg. 4247326, classes 9, 41, 44 (clinical guideline software),
  owner MCG Health, LLC; Reg. 7867549, class 45 (court reporting), owner
  Cite, LLC.
- SIGHT: serial 99537142, class 9 ("Hard hats.").
- SYT: no live exact match.
- Limit: the SIGHT and SITE searches matched about 6,400 and 6,000
  records; the backend returned the top 1,000 by relevance. Compound marks
  (for example words ending in -SIGHT) were not reviewed.

None of the neighbours is in computer security. The exact mark SYTE in
computer security is the problem, not the neighbours.

The visual-search company Syte (https://www.syte.ai/, an "AI-powered
product recommendation and discovery platform" for ecommerce) has no US
record under an owner name containing "Syte Visual" in the same backend.
Its marks outside the US were not checked (see below).

**EUIPO and TMview (EU and national offices).** Not queried. On 2026-12-12
the host `www.tmdn.org` (TMview) did not resolve through the local resolver
or 1.1.1.1; `tmdn.org` only redirects to it. EUIPO eSearch plus
(https://www.euipo.europa.eu/en/search-ip) is a JavaScript application.
The TMview Search API (https://dev.euipo.europa.eu/product/tmview-search_100/api/tmview-search)
needs a developer account, which this task may not create. Needs a manual
check.

**WIPO Global Brand Database.** Not queried.
https://branddb.wipo.int/en/quicksearch?by=brandName&v=syte returned no
readable content (JavaScript application); its API answered "Missing
Authentication Token". Needs a manual check.

**UKIPO.** Not queried. https://trademarks.ipo.gov.uk/ipo-tmtext returned a
captcha page. Needs a manual check.

### Security products with the same or a similar name

- Arctic Wolf (https://arcticwolf.com/) is a security vendor. The old
  domain https://www.tetradefense.com/ now redirects to
  https://arcticwolf.com/tetra-defense/, titled "Tetra Defense Is Now
  Arctic Wolf". That page lists the solutions "Managed Detection and
  Response", "Exposure Management", "Security Awareness & Training",
  "Incident Response" and "Aurora Endpoint Security". Arctic Wolf is the
  current owner of the SYTE registration above.
- The Wayback Machine has 17 captures of `https://syte.tetradefense.com/`
  from 2021-01-21 to 2023-12-08, the last one titled "Arctic Wolf"
  (https://web.archive.org/web/20231208184939/https://syte.tetradefense.com/).
  The capture shows no readable content, so we could not see what the
  service did. On 2026-12-12 `syte.tetradefense.com` did not resolve. The
  page https://arcticwolf.com/ has no "Syte" text. Whether Arctic Wolf
  still uses the name today is unknown; the registration is in force
  either way.
- SYTE SECURITY (cameras, US, dead) is listed above.
- Web searches for a security, antivirus or EDR product called Syte or
  "Sight" returned only off-topic results (sports, dictionaries); this is
  weak evidence and not a clean result.

### Software namespaces

- crates.io (https://crates.io/api/v1/crates/<name>): `syte`,
  `syte-common`, `syte-agent`, `syte-ctl`, `syte-sensor-linux`,
  `syte-engine`, `syte-response`, `syte-store`, `syted` and `sytectl` all
  answer "does not exist" (HTTP 404). A search for "syte"
  (https://crates.io/api/v1/crates?q=syte) finds 6 crates, none named with
  `syte`; one, `http-diff`, has its repository at
  https://github.com/syte-ai/http-diff, the visual-search company's
  organisation.
- GitHub: the user `syte` exists (https://api.github.com/users/syte, a
  personal account created 2012 with 96 public repositories, unrelated to
  security as far as the account metadata shows). The organisation
  `syte-ai` (https://api.github.com/orgs/syte-ai) is "Syte", blog
  www.syte.ai. The names `syte-project`, `sytehq`, `syte-org`, `syte-sec`,
  `syte-security`, `getsyte` and `syte-dev` returned 404 from
  `https://api.github.com/users/<name>` (free at check time). The best-known
  repository named syte is `rigoneri/syte`, an archived personal-website
  project with about 2,750 stars
  (https://api.github.com/search/repositories?q=syte+in:name&sort=stars).
- PyPI: `syte` is taken, a 0.0.0 placeholder from 2021 described as "New
  modern web framework for building API with Python 3"
  (https://pypi.org/pypi/syte/json).
- npm: `syte` is taken, a static site generator with a `syte` command,
  last modified 2022-05-19 (https://registry.npmjs.org/syte). Other
  packages: `node-syte`, `@syte-tech/ui` ("syte.ms ui components")
  (https://registry.npmjs.org/-/v1/search?text=syte&size=10).
- Debian: no package name contains "syte" in any suite
  (https://packages.debian.org/search?keywords=syte&searchon=names&suite=all&section=all).
  No file named exactly `syte` in sid or trixie
  (https://packages.debian.org/search?searchon=contents&keywords=syte&mode=exactfilename&suite=sid&arch=any,
  same with `suite=trixie`).
- Ubuntu: no package name contains "syte" in any suite
  (https://packages.ubuntu.com/search?keywords=syte&searchon=names&suite=all&section=all).
  The filename search in noble
  (https://packages.ubuntu.com/search?searchon=contents&keywords=syte&mode=filename&suite=noble&arch=any)
  found 18 paths that only contain the letters inside longer names (for
  example `easytest.py`); the exact-filename search timed out and was not
  repeated.
- Fedora: 0 results in Fedora 44, 45, EPEL 8 to 10.4 and Rawhide
  (https://packages.fedoraproject.org/search?query=syte). The mdapi
  endpoint https://mdapi.fedoraproject.org/rawhide/pkg/syte returned
  "400: Bad Request", so it is not used as evidence.
- Arch Linux: no official package named `syte`
  (https://archlinux.org/packages/search/json/?name=syte). AUR name search
  (https://aur.archlinux.org/rpc/v5/search/syte?by=name) finds only names
  that contain the letters, such as `nsyte` ("Publish your site to nostr
  and blossom servers"); no `syte` package.
- openSUSE: not checked. https://software.opensuse.org/search?q=syte
  answered with a JavaScript proof-of-work challenge (HTTP 403).
- Homebrew: no formula or cask named `syte`, and none whose name contains
  "syte" (https://formulae.brew.sh/api/formula.json,
  https://formulae.brew.sh/api/cask.json; the direct URLs
  https://formulae.brew.sh/api/formula/syte.json and
  https://formulae.brew.sh/api/cask/syte.json return 404).
- Repology: https://repology.org/project/syte/versions returned 404 (no
  project of that name) through the fetch tool; direct `curl` requests got
  403. Weak evidence.
- Binary `syte` in major distributions: none found in the Debian, Arch and
  Fedora indexes above. Ubuntu exact-filename and openSUSE were not
  checked.

### Domains

Looked up with RDAP servers from the IANA bootstrap
(https://data.iana.org/rdap/dns.json) and, for `.io` and `.sh` (no RDAP
server in the bootstrap), with whois on port 43 (`whois.nic.io`,
`whois.nic.sh`). "Not registered" means no record at lookup time only.
Nothing was registered or bought.

- `syte.com`: registered 2005-02-26
  (https://rdap.verisign.com/com/v1/domain/syte.com). The site shows
  "Syte · A page for your art", a page service for artists.
- `syte.net`: registered 2003-12-11
  (https://rdap.verisign.com/net/v1/domain/syte.net).
- `syte.org`: registered 2004-02-04, name servers `ns.buydomains.com` and
  `this-domain-for-sale.com`
  (https://rdap.publicinterestregistry.org/rdap/domain/syte.org), so it
  looks offered for sale; price not checked.
- `syte.io`: registered 2018-04-13; registrant organisation "SYTE GmbH
  i.G.", country DE (whois.nic.io). The site title is "Für jede Adresse
  wissen, was wirklich geht | syte".
- `syte.dev`: registered 2019-06-19
  (https://pubapi.registry.google/rdap/domain/syte.dev); the site timed
  out.
- `syte.app`: registered 2018-05-11
  (https://pubapi.registry.google/rdap/domain/syte.app); the apex did not
  resolve.
- `syte.ai`: registered 2017-12-16
  (https://rdap.identitydigital.services/rdap/domain/syte.ai), used by the
  visual-search company.
- `getsyte.com`: registered 2026-12-05
  (https://rdap.verisign.com/com/v1/domain/getsyte.com); the site shows
  "SYte — Grid Overlay", a parking map for New York City.
- `sytesecurity.com`: registered 2025-09-26
  (https://rdap.verisign.com/com/v1/domain/sytesecurity.com); the site's
  TLS certificate does not match the name, so its content is unknown.
- Not registered at lookup time: `syte.sh` (whois.nic.sh: "Domain not
  found."), `getsyte.io` (whois.nic.io: "Domain not found."), `getsyte.dev`
  (Google RDAP 404), `getsyte.org` (PIR RDAP 404), `syte.security`
  (CentralNic RDAP 404).
- Unclear: `syte-security.com` and `usesyte.com` got HTTP 404 from
  Verisign RDAP, but the TLS connection ended with an error; recheck
  before relying on it.

## Implications

- P0.1.3 (rename): renaming the repository, crates and paths to `syte` now
  risks doing the rename twice if the owner drops the name. The owner
  decides whether P0.1.3 waits for an answer to the question below.
- P0.1.10 (publish): this note gives no basis to publish under Syte. ADR-0015
  says the check must pass before publishing; it did not pass.
- ADR-0015 says a failed check leads to a new ADR that supersedes its name
  part. That ADR, and any new name, are the owner's decision; this note
  proposes neither.
- The SYTE registration could lapse if Arctic Wolf files no Section 8
  affidavit by 2028-03-21. That is not a reason to rely on it: the owner may
  still file, and unregistered use can also count.
- If a different name is chosen, the same checks apply to it; this note
  can serve as the checklist.

## Follow-up

- Question for the owner: the name Syte matches a live US registration,
  SYTE (Reg. No. 6494414, Arctic Wolf Networks, class 42 IT security
  services including malware detection). Do you want to choose a different
  name (a new ADR superseding the name in ADR-0015, then the same check on
  the new name), or keep Syte after your own legal advice? P0.1.3 and
  P0.1.10 depend on the answer.
- Manual checks still open if Syte stays in consideration: EUIPO or TMview,
  WIPO Global Brand Database, UKIPO, and the visual-search company Syte's
  marks outside the US; Ubuntu exact-filename search and openSUSE package
  search.
- Domain availability changes daily; recheck right before any decision.
