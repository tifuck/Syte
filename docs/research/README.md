# Research

Dated notes on anything learned from outside the repository. One topic per
file, named `YYYY-MM-DD-<topic>.md`. Every external claim has a source URL.
Do not silently rewrite old findings: append an `Update YYYY-MM-DD` section
or write a new note that links the old one. A finding that leads to a choice
becomes an ADR in `../decisions/`.

## Index

Newest first. Add one line per note.

- 2026-12-26 [offline-network-context-and-intelligence](2026-12-26-offline-network-context-and-intelligence.md): offline country and ASN lookup options, IP and domain source terms, freshness and validation gates.
- 2026-12-18 [core-performance](2026-12-18-core-performance.md): KVM process queue, alert latency, pack and scan memory, idle and build costs with and without five-second console refresh.
- 2026-12-18 [starter-scan-content](2026-12-18-starter-scan-content.md): licences of public SHA-256 and YARA sources (ESET BSD-2-Clause and ReversingLabs MIT used; abuse.ch, DRL, GPL and Elastic sets not), selection, format and false-positive checks, refresh.
- 2026-12-16 [desktop-ack-polkit](2026-12-16-desktop-ack-polkit.md): system bus sender binding, administrator authentication, cancellation and attribution limits.
- 2026-12-16 [installer-vm-images](2026-12-16-installer-vm-images.md): signed Arch cloud checksum, CentOS Stream 9 digest pin and NoCloud boot evidence.
- 2026-12-16 [linux-desktop-toolkit](2026-12-16-linux-desktop-toolkit.md): GTK and WebKitGTK runtime requirements, toolkit trade-offs, distribution evidence and validation limits.
- 2026-12-15 [linux-process-lifecycle](2026-12-15-linux-process-lifecycle.md): fork creator versus real parent, exec identity, racing thread exits, wait status and shared ring ordering.
- 2026-12-15 [initial-pid-time-namespaces](2026-12-15-initial-pid-time-namespaces.md): the initial pid and time namespaces have fixed inodes (0xEFFFFFFC, 0xEFFFFFFA) that no other namespace can get; read `/proc/self/ns` on nsfs, `mnt` tells `CONFIG_TIME_NS=n` from a broken `/proc`; `SO_PEERCRED` pid 0 is invalid in rustix `UCred`.
- 2026-12-15 [bpf-tracepoint-recursion-misses](2026-12-15-bpf-tracepoint-recursion-misses.md): fdinfo `recursion_misses` of our tracepoint program needs no profiling but counts `trace_call_bpf` skips only from v6.7 and never perf-recursion skips; nonzero is a lower bound, 0 proves nothing.
- 2026-12-15 [btrfs-exec-identity](2026-12-15-btrfs-exec-identity.md): st_dev on btrfs is the subvolume's anon_dev (btrfs_getattr), not s_dev; Fedora 45 has btrfs types in vmlinux BTF, aya relocates against vmlinux only; design of the exe identity read.
- 2026-12-15 [ebpf-core-kernel-matrix](2026-12-15-ebpf-core-kernel-matrix.md): the unchanged P1.1.1 CO-RE exec object on Rocky 9.9 (5.14) and Fedora 45 (7.2); fields match /proc, relocated offsets differ from build BTF; go for ADR-0010.
- 2026-12-13 [yara-x](2026-12-13-yara-x.md): yara-x 1.25.0 license, features kept and dropped, dependency count, build time and binary size, API facts (includes, slow patterns, one-second timeout), scan memory and time measurements.
- 2026-12-12 [test-adequacy](2026-12-12-test-adequacy.md): mutation testing (cargo-mutants 27.1.0) of common, store and sensor-linux; scores before and after, every missed mutant classified ([appendix](2026-12-12-test-adequacy-mutants.md)), review of what the tests assert; method for later crates.
- 2026-12-12 [fim-paths-by-distribution](2026-12-12-fim-paths-by-distribution.md): persistence, privilege and boot paths per distribution family from the defining software's documentation, checked in the six matrix images; basis of the default FIM watchlists.
- 2026-12-12 [vm-test-runners](2026-12-12-vm-test-runners.md): vmtest, virtme-ng, little-vm-helper and a plain QEMU sh wrapper against our needs; GitHub runner KVM; first boot and in-VM checks of all six matrix images.
- 2026-12-12 [name-availability](2026-12-12-name-availability.md): trademark, package, GitHub and domain check for the name Syte; result: fail (live US mark SYTE for IT security, Arctic Wolf).
- 2026-12-12 [plan-review](2026-12-12-plan-review.md): fanotify ignore marks and permission-event semantics, exec-check gaps, DNS attribution, VM test runners; update: fanotify group split, self-protection limits, YARA-X deserialization, git merge locking.
- 2026-12-12 [test-vm-images](2026-12-12-test-vm-images.md): official cloud images, checksums and signatures, kernel lines, BTF, fanotify, LSM and cgroup v2 defaults for the ADR-0011 VM matrix.
- 2026-12-12 [competitor-survey](2026-12-12-competitor-survey.md): Linux AV, EDR and HIDS tools; feature baseline; lessons.
- 2026-12-12 [os-telemetry-apis](2026-12-12-os-telemetry-apis.md): eBPF, fanotify, BPF LSM, Rust eBPF tooling; macOS and Windows APIs.

## Template

```markdown
# <Title>

- Date: YYYY-MM-DD
- Task: <tracker ID>
- Status: draft | complete | superseded by <file>

## Question

What we wanted to know and why.

## Summary

Three to six bullets with the answer.

## Findings

Details, each with a source URL. Mark secondary sources and unverified claims.

## Implications

What this means for our design; links to ADRs or tracker tasks it creates.

## Follow-up

Open questions and suggested tasks.
```
