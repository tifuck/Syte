# Name availability check for Syte

- Date: 2026-12-12
- Task: P0.1.12
- Status: draft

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
