// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// CO-RE field reads for the production exec program (P1.3.1, ADR-0010)
// and the fork, exit (P1.3.2) and connect (P2.2.1) programs of the same
// object, src/exec_sensor.rs. Reads only: no maps, no helpers beyond
// kernel probe reads inside the read macros, and no decisions beyond
// stopping at the first failed read. Pointers that may be NULL (the
// controlling terminal, a descriptor's file, a socket) are returned to
// Rust, which decides whether to follow them. Each function returns 0 or
// the negative error of its first failed read; on an error the caller
// discards the whole output struct. vmlinux.h is generated from kernel BTF
// at build time (scripts/ebpf-build.sh) and never committed (ADR-0009).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "udp.c"

// Each struct is mirrored by the struct of the same name in
// src/exec_sensor.rs (CamelCase, without the am_ prefix).

struct am_parent {
	__u64 start_boottime;
	__u32 tgid;
};

struct am_creds {
	__u32 uid, euid, suid, fsuid, gid, egid, sgid, fsgid;
	__u64 cap_inheritable, cap_permitted, cap_effective, cap_ambient;
};

struct am_exe {
	__u64 ino;
	__u64 magic;
	__u32 dev;
	__u32 nlink;
};

struct am_args {
	__u64 start;
	__u64 end;
};

struct am_tty_dev {
	__s32 major;
	__s32 minor_start;
	__s32 index;
};

struct am_fdtable {
	__u64 fd;
	__u32 max_fds;
};

struct am_file {
	__u64 private_data;
	__u32 rdev;
	__u16 mode;
};

struct am_ids {
	__u32 pid;
	__u32 tgid;
};

struct am_exit_status {
	__s32 exit_code;
	__s32 group_exit_code;
	__u32 signal_flags;
};

struct am_leader {
	__s32 exit_state;
	__s32 exit_code;
};

struct am_peer {
	__u32 addr4;
	__u16 family;
	__u16 protocol;
	__u16 port;
};

// The `__data_loc` word of the file name in the sched_process_exec
// tracepoint record: offset from the record start in the low 16 bits,
// length with the terminating NUL in the high 16 bits. Read through the
// record's BTF type, so the loader relocates the field's offset.
int am_exec_filename_loc(const void *ctx, __u32 *out)
{
	const struct trace_event_raw_sched_process_exec *r = ctx;

	return BPF_CORE_READ_INTO(out, r, __data_loc_filename);
}

// Host network namespace checks for the optional raw socket and device hooks.
int am_raw_netns(const void *task, __u32 *out)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(out, t, nsproxy, net_ns, ns.inum);
}

struct am_promisc {
	__u32 netns, references, flags;
};

int am_promisc_state(const void *device, struct am_promisc *out)
{
	const struct net_device *dev = device;
	int err = BPF_CORE_READ_INTO(&out->netns, dev, nd_net.net, ns.inum);

	if (err)
		return err;
	err = BPF_CORE_READ_INTO(&out->references, dev, promiscuity);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->flags, dev, flags);
}

int am_promisc_name(const void *device, char *out)
{
	const struct net_device *dev = device;

	return bpf_core_read_str(out, 16, &dev->name);
}

// task->group_leader->start_boottime.
int am_exec_start(const void *task, __u64 *out)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(out, t, group_leader, start_boottime);
}

// task->real_parent->tgid and its group leader's start_boottime.
int am_exec_parent(const void *task, struct am_parent *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->tgid, t, real_parent, tgid);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->start_boottime, t, real_parent,
				  group_leader, start_boottime);
}

// task->real_cred: the eight ids and the four capability sets, as
// /proc/<pid>/status shows them. kernel_cap_t is 8 bytes in every layout
// the supported kernels use (two __u32 words or one __u64), read whole.
int am_exec_creds(const void *task, struct am_creds *out)
{
	const struct task_struct *t = task;
	const struct cred *c;
	int err;

	err = BPF_CORE_READ_INTO(&c, t, real_cred);
	if (err)
		return err;
	if ((err = bpf_core_read(&out->uid, 4, &c->uid.val)) ||
	    (err = bpf_core_read(&out->euid, 4, &c->euid.val)) ||
	    (err = bpf_core_read(&out->suid, 4, &c->suid.val)) ||
	    (err = bpf_core_read(&out->fsuid, 4, &c->fsuid.val)) ||
	    (err = bpf_core_read(&out->gid, 4, &c->gid.val)) ||
	    (err = bpf_core_read(&out->egid, 4, &c->egid.val)) ||
	    (err = bpf_core_read(&out->sgid, 4, &c->sgid.val)) ||
	    (err = bpf_core_read(&out->fsgid, 4, &c->fsgid.val)) ||
	    (err = bpf_core_read(&out->cap_inheritable, 8,
				 &c->cap_inheritable)) ||
	    (err = bpf_core_read(&out->cap_permitted, 8, &c->cap_permitted)) ||
	    (err = bpf_core_read(&out->cap_effective, 8, &c->cap_effective)))
		return err;
	return bpf_core_read(&out->cap_ambient, 8, &c->cap_ambient);
}

// task->mm->exe_file->f_inode: inode number, superblock device and magic,
// links.
int am_exec_exe(const void *task, struct am_exe *out)
{
	const struct task_struct *t = task;
	const struct inode *inode;
	int err;

	err = BPF_CORE_READ_INTO(&inode, t, mm, exe_file, f_inode);
	if (err)
		return err;
	if ((err = BPF_CORE_READ_INTO(&out->ino, inode, i_ino)) ||
	    (err = BPF_CORE_READ_INTO(&out->dev, inode, i_sb, s_dev)) ||
	    (err = BPF_CORE_READ_INTO(&out->magic, inode, i_sb, s_magic)))
		return err;
	return BPF_CORE_READ_INTO(&out->nlink, inode, __i_nlink);
}

// The btrfs types this shim reads, reduced to the fields used. The
// "___am" flavor is dropped when the loader matches them against the
// kernel's BTF, so their layout there is what counts; the build host's
// vmlinux.h need not describe btrfs at all (it is a module there).
struct btrfs_root___am {
	dev_t anon_dev;
} __attribute__((preserve_access_index));

struct btrfs_inode___am {
	struct btrfs_root___am *root;
	struct inode vfs_inode;
} __attribute__((preserve_access_index));

// The device btrfs_getattr reports as st_dev for the exe:
// BTRFS_I(inode)->root->anon_dev, BTRFS_I being container_of(inode, struct
// btrfs_inode, vfs_inode). Only for an exe on btrfs (the caller checks
// s_magic). -ENOENT when the kernel's BTF has no struct btrfs_inode (btrfs
// absent or a module, whose BTF the loader does not read): the read below
// is then never reached, and its relocations are poisoned, not guessed.
int am_exec_exe_btrfs_dev(const void *task, __u32 *out)
{
	const struct task_struct *t = task;
	const struct inode *inode;
	const struct btrfs_inode___am *bi;
	int err;

	if (!bpf_core_type_exists(struct btrfs_inode___am))
		return -2;
	err = BPF_CORE_READ_INTO(&inode, t, mm, exe_file, f_inode);
	if (err)
		return err;
	bi = (const void *)inode -
	     bpf_core_field_offset(struct btrfs_inode___am, vfs_inode);
	return BPF_CORE_READ_INTO(out, bi, root, anon_dev);
}

// task->mm->arg_start and arg_end (user addresses).
int am_exec_args(const void *task, struct am_args *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->start, t, mm, arg_start);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->end, t, mm, arg_end);
}

// The session id in the initial pid namespace:
// task->signal->pids[PIDTYPE_SID]->numbers[0].nr.
int am_exec_sid(const void *task, __u32 *out)
{
	const struct task_struct *t = task;
	const struct pid *sid;
	int err;

	err = BPF_CORE_READ_INTO(&sid, t, signal, pids[PIDTYPE_SID]);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(out, sid, numbers[0].nr);
}

// task->signal->tty: the controlling terminal, or 0 for none.
int am_exec_tty(const void *task, __u64 *out)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(out, t, signal, tty);
}

// A terminal's driver major and first minor, and its index.
int am_exec_tty_dev(const void *tty, struct am_tty_dev *out)
{
	const struct tty_struct *y = tty;
	int err;

	if ((err = BPF_CORE_READ_INTO(&out->major, y, driver, major)) ||
	    (err = BPF_CORE_READ_INTO(&out->minor_start, y, driver,
				      minor_start)))
		return err;
	return BPF_CORE_READ_INTO(&out->index, y, index);
}

// task->files->fdt: the descriptor array and its size.
int am_exec_fdtable(const void *task, struct am_fdtable *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->fd, t, files, fdt, fd);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->max_fds, t, files, fdt, max_fds);
}

// An open file: its inode's mode and device number, and private_data (the
// struct socket of a socket file).
int am_exec_file(const void *file, struct am_file *out)
{
	const struct file *f = file;
	int err;

	if ((err = BPF_CORE_READ_INTO(&out->mode, f, f_inode, i_mode)) ||
	    (err = BPF_CORE_READ_INTO(&out->rdev, f, f_inode, i_rdev)))
		return err;
	return BPF_CORE_READ_INTO(&out->private_data, f, private_data);
}

// A socket's address family: socket->sk->__sk_common.skc_family.
int am_exec_sock_family(const void *socket, __u16 *out)
{
	const struct socket *s = socket;

	return BPF_CORE_READ_INTO(out, s, sk, __sk_common.skc_family);
}

// A task's own pid and tgid: the fork program reads the child's, to tell a
// new process (pid == tgid) from a new thread.
int am_fork_ids(const void *task, struct am_ids *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->pid, t, pid);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->tgid, t, tgid);
}

// task->signal->live: the threads of the process not yet past their
// decrement in do_exit, so 0 at the exit tracepoint of the last thread.
int am_exit_live(const void *task, __s32 *out)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(out, t, signal, live.counter);
}

// task->exit_code and task->signal->group_exit_code and flags: what
// wait_task_zombie chooses the reported status from.
int am_exit_status(const void *task, struct am_exit_status *out)
{
	const struct task_struct *t = task;
	int err;

	if ((err = BPF_CORE_READ_INTO(&out->exit_code, t, exit_code)) ||
	    (err = BPF_CORE_READ_INTO(&out->group_exit_code, t, signal,
				      group_exit_code)))
		return err;
	return BPF_CORE_READ_INTO(&out->signal_flags, t, signal, flags);
}

// task->group_leader->exit_state, then its exit_code. do_exit writes the
// exit code before exit_notify makes the task a zombie, so a code read
// after a zombie state is final.
int am_exit_leader(const void *task, struct am_leader *out)
{
	const struct task_struct *t = task;
	int err;

	err = BPF_CORE_READ_INTO(&out->exit_state, t, group_leader, exit_state);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(&out->exit_code, t, group_leader, exit_code);
}

// task->flags: the connect program tells kernel threads by PF_KTHREAD.
int am_task_flags(const void *task, __u32 *out)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(out, t, flags);
}

// A socket's family, protocol, peer port and IPv4 peer address, the last
// two in network byte order. sk_protocol is a plain 16-bit member since
// v5.6 (a bit-field before).
int am_sock_peer(const void *sock, struct am_peer *out)
{
	const struct sock *sk = sock;
	int err;

	if ((err = BPF_CORE_READ_INTO(&out->family, sk,
				      __sk_common.skc_family)) ||
	    (err = BPF_CORE_READ_INTO(&out->protocol, sk, sk_protocol)) ||
	    (err = BPF_CORE_READ_INTO(&out->port, sk, __sk_common.skc_dport)))
		return err;
	return BPF_CORE_READ_INTO(&out->addr4, sk, __sk_common.skc_daddr);
}

// A socket's IPv6 peer address. -ENOENT on a kernel built without IPv6,
// which has no such member (and no such socket).
int am_sock_peer6(const void *sock, struct in6_addr *out)
{
	const struct sock *sk = sock;

	if (!bpf_core_field_exists(sk->__sk_common.skc_v6_daddr))
		return -2;
	return BPF_CORE_READ_INTO(out, sk, __sk_common.skc_v6_daddr);
}

// Private socket association for the lifetime check, never a ring field.
int am_flow_socket(const void *sock, __u64 *out)
{
	const struct sock *sk = sock;

	return BPF_CORE_READ_INTO(out, sk, sk_socket);
}

// Called only on verified TCP sockets. Neither counter is used unless
// both fields exist and both reads succeed.
int am_tcp_bytes(const void *sock, __u64 *sent, __u64 *received)
{
	const struct tcp_sock *tp = sock;
	int err;

	if (!bpf_core_field_exists(tp->bytes_sent) ||
	    !bpf_core_field_exists(tp->bytes_received))
		return -2;
	err = BPF_CORE_READ_INTO(sent, tp, bytes_sent);
	if (err)
		return err;
	return BPF_CORE_READ_INTO(received, tp, bytes_received);
}

// Optional TCP programs (src/tcp_sensor.rs). Socket pointers never leave
// kernel-private tracking. All addresses are copied in network byte order.
int am_tcp_sock(const void *socket, __u64 *out)
{
	const struct socket *s = socket;

	return BPF_CORE_READ_INTO(out, s, sk);
}

int am_tcp_file(const void *socket, __u64 *out)
{
	const struct socket *s = socket;

	return BPF_CORE_READ_INTO(out, s, file);
}

struct am_tcp_endpoints {
	__u8 local[16], remote[16];
	__u32 netns;
	__u16 family, protocol, local_port, remote_port;
	__u8 state, reserved[3];
};

// Each program needs its own CO-RE relocations in the linked object.
__attribute__((always_inline))
int am_tcp_endpoints(const void *sock, struct am_tcp_endpoints *out)
{
	const struct sock *sk = sock;
	int err;

	if (!bpf_core_field_exists(sk->__sk_common.skc_net.net))
		return -2;
	if ((err = BPF_CORE_READ_INTO(&out->protocol, sk, sk_protocol)) ||
	    (err = BPF_CORE_READ_INTO(&out->family, sk, __sk_common.skc_family)) ||
	    (err = BPF_CORE_READ_INTO(&out->state, sk, __sk_common.skc_state)) ||
	    (err = BPF_CORE_READ_INTO(&out->local_port, sk, __sk_common.skc_num)) ||
	    (err = BPF_CORE_READ_INTO(&out->remote_port, sk, __sk_common.skc_dport)))
		return err;
	return BPF_CORE_READ_INTO(&out->netns, sk, __sk_common.skc_net.net, ns.inum);
}

int am_tcp_v4(const void *sock, struct am_tcp_endpoints *out)
{
	const struct sock *sk = sock;
	int err;

	err = bpf_core_read(out->local, 4, &sk->__sk_common.skc_rcv_saddr);
	if (err)
		return err;
	return bpf_core_read(out->remote, 4, &sk->__sk_common.skc_daddr);
}

int am_tcp_v6(const void *sock, struct am_tcp_endpoints *out)
{
	const struct sock *sk = sock;
	int err;

	if (!bpf_core_field_exists(sk->__sk_common.skc_v6_rcv_saddr) ||
	    !bpf_core_field_exists(sk->__sk_common.skc_v6_daddr))
		return -2;
	err = bpf_core_read(out->local, 16, &sk->__sk_common.skc_v6_rcv_saddr);
	if (err)
		return err;
	return bpf_core_read(out->remote, 16, &sk->__sk_common.skc_v6_daddr);
}

int am_tcp_error(const void *sock, __s32 *out)
{
	const struct sock *sk = sock;

	return BPF_CORE_READ_INTO(out, sk, sk_err);
}
