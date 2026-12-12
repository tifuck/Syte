# tests/integration

Integration tests that load sensors and exercise enforcement. They need root and must run in a disposable VM, never on a workstation with real enforcement on.

How to create, use and destroy the VM, the distribution matrix and the safety rules: [../README.md#test-vm-guide](../README.md#test-vm-guide).

Run them with the VM runner: `sh scripts/vm-test.sh <entry> <artifacts> -- <command>` ([../../scripts/README.md](../../scripts/README.md#vm-test-runner)).

Status: no tests yet (P1). VM guide done (P0.2.4); automated VM runner done (P0.2.7). See docs/progress/TRACKER.md.
