// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// CO-RE field reads for the exec spike (P1.1.1, ADR-0010). Reads only: no
// logic, no maps, no helpers beyond bpf_probe_read_kernel inside
// BPF_CORE_READ_INTO. vmlinux.h is generated from kernel BTF at build time
// (scripts/ebpf-build.sh) and never committed (ADR-0009).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// Mirrored by `ExecTask` in src/main.rs.
struct am_exec_task {
	__u64 start_boottime;
	__u32 ppid;
};

int am_read_exec_task(const void *task, struct am_exec_task *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->start_boottime, t, group_leader,
				 start_boottime);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->ppid, t, real_parent, tgid);
}
