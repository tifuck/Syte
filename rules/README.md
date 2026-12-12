# rules

Detection content. Data, not code; shipped as versioned, signed rule packs (ADR-0004).

- `behavior/`: YAML behavior rules
- `yara/`: YARA rules for YARA-X
- `ioc/`: hash, IP and domain lists
- `fim/`: file integrity watchlists

Third-party content: record source URL and license in the subdirectory README before adding it. Never add malware samples.

Status: not started. See docs/progress/TRACKER.md (P2-02, P3-04).
Design: docs/architecture/DETECTION.md
