# One CO-RE exec object on the oldest and newest target kernels

- Date: 2026-12-15
- Task: P1.1.2
- Status: draft

## Question

Does the unchanged P1.1.1 eBPF object (aya program, C shim with CO-RE reads,
ADR-0010) load and read correct `task_struct` fields on the oldest (Rocky 9)
and newest (current Fedora) kernels of the ADR-0011 matrix? This is the
go/no-go gate of ADR-0002 and ADR-0010.

## Artifacts under test

Neither artifact was rebuilt for this task. Both were checked against these
SHA-256 values before each use:

- eBPF object `exec-spike`:
  `e0d24baee9c15b46ae5f91a4c413fa13b125ca5d79fd1aec40b037a092c51bd9`, built
  from 7134e90 by `scripts/ebpf-build.sh` (nightly-2026-11-01, bpf-linker
  0.13.0, clang 21.1.8). Four CO-RE records in `sched_process_exec`, from
  the shim `crates/sensor-linux-ebpf/shim/exec_task.c`:
  `task_struct.group_leader`, `task_struct.start_boottime`,
  `task_struct.real_parent`, `task_struct.tgid`.
- Reader `exec_spike` (debug example of `crates/sensor-linux`, built from
  9be9925): `f8d0edb42d45b1022da83dd45a24ded4bc826468394909bc9b0c48e17358f746`.

The object's own BTF (the build-time layout from `vmlinux.h`) places the
four fields at byte offsets `group_leader=2864 start_boottime=3152
real_parent=2816 tgid=2804`. These are the offsets an unrelocated read
would use.

## Old kernel: Rocky 9 (reference from P1.1.1)

Run on 2026-12-15 with the runner at 9be9925, not repeated here:
`rocky9`, kernel `5.14.0-741.22.1.el9_9.x86_64` (Rocky Linux 9.9), image
sha256 `4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`
(`--pin`, checksum file signature good with the runner's pinned Rocky key),
KVM, `--check`. The verifier accepted the program; one record, no malformed
records, no drops; `read_status`, tgid, ppid, uid 65534, start time (1261
ticks) and `comm` all matched `/proc`. Details:
[../../tests/integration/README.md](../../tests/integration/README.md#exec-spikesh).

## New kernel: Fedora 45

Run on 2026-12-15 with the runner at 5d51c80 (unchanged since 9be9925 for
`scripts/vm-test.sh` and `tests/integration/exec-spike.sh`): `fedora`,
kernel `7.2.11-300.fc45.x86_64` (Fedora Linux 45 Cloud Edition, systemd
262), image `Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2` sha256
`50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`.
Before the run, the checksum file was fetched from the Fedora mirror and
its clearsigned signature checked with `gpgv` against the Fedora key file;
the signature was valid for the runner's pinned key
`4F50A6114CD5C6976A7F1179655A4B02F577861E` and listed that sha256, which
was then passed as `--pin`. The runner repeated both checks
("checksum file signature good", "verified"). KVM, `--check` passed,
runner duration 18 s, exit 0.

Reader output (exit 0): the verifier accepted the program; `records=1
malformed=0 drops=0`; all six checks passed against `/proc` of the child
`/usr/bin/sleep 2` started as uid and gid 65534: `read_status` 0, tgid
1228, parent tgid 1222, uid 65534, start time 14469204009 ns (1446 ticks,
equal to `/proc/<pid>/stat`), `comm` `sleep`. Unlike Rocky 9, no glibc
version warning (Fedora's glibc is newer than the reader's build host).

Field offsets: after the reader, a throwaway read-only script (not in the
repository; AGENTS.md section 9 allows no Python here) parsed the guest's
`/sys/kernel/btf/vmlinux` and printed the `task_struct` member offsets
(BTF stores member offsets in bits; format:
https://docs.kernel.org/bpf/btf.html). On the host the same script agreed
with `bpftool btf dump file <object> format raw` for the object's BTF.

| field | object (build BTF) | Fedora 45 guest |
| --- | --- | --- |
| `group_leader` | 2864 | 2936 |
| `start_boottime` | 3152 | 3224 |
| `real_parent` | 2816 | 2888 |
| `tgid` | 2804 | 2876 |

All four differ by 72 bytes. A fixed-offset read would have returned
wrong data; the correct values prove the loader relocated the shim's reads
against the Fedora kernel's BTF.

## Command

From the repository root, with the two verified files in `$A` and a
task-only runner cache holding a hard link to the verified image (so a
checksum mismatch cannot touch the shared cache):

```sh
SHA=e0d24baee9c15b46ae5f91a4c413fa13b125ca5d79fd1aec40b037a092c51bd9
sh scripts/vm-test.sh --cache <task cache> --accel kvm --check \
    --pin <image sha256> --boot-timeout 60 --timeout 25 <entry> \
    "$A/exec-spike" "$A/exec_spike" tests/integration/exec-spike.sh \
    -- sh exec-spike.sh "$SHA"
```
