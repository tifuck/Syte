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
