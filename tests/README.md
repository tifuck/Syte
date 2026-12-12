# tests

Cross-crate tests. Unit tests live in each crate.

- `integration/`: tests needing root, eBPF or enforcement. Run only in disposable VMs.
- `scenarios/`: benign attack emulations mapped to MITRE ATT&CK, one per rule, with the expected alert.

No malware samples, ever. Generate test artifacts at runtime. VM guide: P0.2.4; automated VM runner: P0.2.7.

Status: not started. See docs/progress/TRACKER.md (P0.2.4, P0.2.7).
