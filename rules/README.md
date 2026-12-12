# rules

Detection content. Data, not code; shipped as versioned rule packs (ADR-0004); packs are signed from v1 (P6.7.3).

- `behavior/`: YAML behavior rules
- `yara/`: YARA rules for YARA-X
- `ioc/`: hash, IP and domain lists
- `fim/`: file integrity watchlists

Third-party content: record source URL and license in the subdirectory README before adding it; allowed licenses and the separate-pack rule are in ADR-0009. Never add malware samples.

Status: default FIM watchlists in `fim/` (P2.1.3); behavior, YARA and IOC
content not started. See docs/progress/TRACKER.md (P3.5).
Design: docs/architecture/DETECTION.md
