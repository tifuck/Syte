# Identifying the initial pid and time namespaces

- Date: 2026-12-15
- Task: P1.4.10
- Status: complete

## Question

How can the agent tell, at startup and on every supported kernel (5.14 and
later, ADR-0011), whether it runs in the initial pid namespace and the
initial time namespace, without trusting `/proc/1` to be the host's init
and without guessed constants? What does a kernel without time namespaces
(`CONFIG_TIME_NS=n`) look like, and how does it differ from an unreadable
or missing `/proc`? Process keys (LINUX-SENSORS.md, P1.3.3) and the
control socket's peer pid (P1.4.4) depend on the answer.

## Summary

- The initial namespaces have fixed inode numbers: pid `0xEFFFFFFC`
  (4026531836), time `0xEFFFFFFA` (4026531834). Same values in 5.14
  (`include/linux/proc_ns.h`) and current mainline, where they moved to the
  UAPI header `include/uapi/linux/nsfs.h` (`enum init_ns_ino`).
- Every other pid or time namespace gets its inode from
  `proc_alloc_inum`, which returns `0xF0000000` or above, so no
  non-initial pid or time namespace can have an initial inode. Checked
  for these two types only, at their creation sites in 5.14 and
  mainline; other namespace types are not probed and not covered here. Comparing the inode of `/proc/self/ns/<type>` with the
  constant is a sound test; `/proc/1` is not needed.
- The inode number is the nsfs inode's `i_ino`, set from `ns->inum`;
  nsfs's `f_type` is `NSFS_MAGIC` (`0x6e736673`), which tells a real
  namespace file from a forged plain file.
- The `time` and `time_for_children` entries exist only with
  `CONFIG_TIME_NS`; the `mnt` entry exists in every build. A missing
  `time` next to a readable `mnt` on nsfs therefore means "not built"
  (the initial time namespace is the only one), while a missing `mnt`
  means `/proc` (or `/proc/self`) is not usable.
- `/proc/self` resolves only if the caller has a pid in the `/proc`
  mount's pid namespace (`ENOENT` otherwise).
- `SO_PEERCRED` returns the peer pid as `pid_vnr`, i.e. in the reader's
  pid namespace: 0 for a peer the reader cannot see. rustix 1.1.6 reads
  it into `UCred { pid: Pid }`, where `Pid` wraps `NonZeroI32`, through
  `MaybeUninit::assume_init`: a 0 from the kernel is an invalid value.

## Findings

### Fixed inodes of the initial namespaces

- 5.14 `include/linux/proc_ns.h`: `PROC_PID_INIT_INO = 0xEFFFFFFCU`,
  `PROC_TIME_INIT_INO = 0xEFFFFFFAU`, "We always define these enumerators"
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/include/linux/proc_ns.h).
- 5.14 `kernel/pid.c`: `init_pid_ns` has `.ns.inum = PROC_PID_INIT_INO`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/pid.c).
- 5.14 `kernel/time/namespace.c`: `init_time_ns` has
  `.ns.inum = PROC_TIME_INIT_INO`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/time/namespace.c).
- Mainline (read 2026-12-15): `include/linux/proc_ns.h` defines
  `PROC_PID_INIT_INO = PID_NS_INIT_INO` and
  `PROC_TIME_INIT_INO = TIME_NS_INIT_INO`
  (https://raw.githubusercontent.com/torvalds/linux/master/include/linux/proc_ns.h);
  `include/uapi/linux/nsfs.h` has `PID_NS_INIT_INO = 0xEFFFFFFCU`,
  `TIME_NS_INIT_INO = 0xEFFFFFFAU`
  (https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/nsfs.h).
  `init_pid_ns` and `init_time_ns` use `NS_COMMON_INIT`, which sets
  `.inum = ns_init_inum(...)`; `is_ns_init_inum` treats the range
  `MNT_NS_INIT_INO..=IPC_NS_INIT_INO` as the initial namespaces
  (https://raw.githubusercontent.com/torvalds/linux/master/include/linux/ns_common.h,
  https://raw.githubusercontent.com/torvalds/linux/master/kernel/pid.c,
  https://raw.githubusercontent.com/torvalds/linux/master/kernel/time/namespace.c).
  Not checked: in which release the constants moved to the UAPI header.

### Every other pid or time namespace has a dynamic inode

- 5.14 and mainline `fs/proc/generic.c`: `PROC_DYNAMIC_FIRST 0xF0000000U`;
  `proc_alloc_inum` returns "an inode number between PROC_DYNAMIC_FIRST
  and 0xffffffff"
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/fs/proc/generic.c,
  https://raw.githubusercontent.com/torvalds/linux/master/fs/proc/generic.c).
- Mainline `kernel/nscommon.c` `__ns_common_init`: a namespace given no
  fixed inum takes `proc_alloc_inum`; `ns_common_init` passes the fixed
  inum only for the initial namespace (`ns_common.h`)
  (https://raw.githubusercontent.com/torvalds/linux/master/kernel/nscommon.c).
  `ns_common.h` also has `ns_common_init_inum`, which takes any inum
  from its caller, so the rule is not shown for every namespace type.
  For pid and time it holds: mainline `create_pid_namespace` and
  `clone_time_ns` call `ns_common_init(ns)` on a new, non-initial
  namespace
  (https://raw.githubusercontent.com/torvalds/linux/master/kernel/pid_namespace.c,
  https://raw.githubusercontent.com/torvalds/linux/master/kernel/time/namespace.c).
- 5.14: `create_pid_namespace` and `clone_time_ns` call
  `ns_alloc_inum`, which is `proc_alloc_inum(&ns->inum)`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/pid_namespace.c,
  https://raw.githubusercontent.com/torvalds/linux/v5.14/kernel/time/namespace.c,
  5.14 `include/linux/proc_ns.h` above).

### The inode of a namespace file, and nsfs

- 5.14 `fs/nsfs.c` `__ns_get_path`: `inode->i_ino = ns->inum`; the
  pseudo filesystem is created with `init_pseudo(fc, NSFS_MAGIC)`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/fs/nsfs.c).
  Mainline `nsfs_init_inode`: `inode->i_ino = ns->inum`
  (https://raw.githubusercontent.com/torvalds/linux/master/fs/nsfs.c).
- `NSFS_MAGIC 0x6e736673`, `PROC_SUPER_MAGIC 0x9fa0`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/include/uapi/linux/magic.h).
- namespaces(7): two processes are in the same namespace if `st_dev` and
  `st_ino` of their `/proc/pid/ns/xxx` links match
  (https://man7.org/linux/man-pages/man7/namespaces.7.html). All nsfs
  inodes share the one nsfs superblock, so the inode alone identifies the
  namespace once the file is known to be on nsfs.

### Which entries exist

- 5.14 and mainline `fs/proc/namespaces.c` `ns_entries[]`: `pid` and
  `pid_for_children` under `CONFIG_PID_NS`, `time` and
  `time_for_children` under `CONFIG_TIME_NS`, `mnt` unconditionally
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/fs/proc/namespaces.c,
  https://raw.githubusercontent.com/torvalds/linux/master/fs/proc/namespaces.c).
- time_namespaces(7): `unshare(CLONE_NEWTIME)` places only later children
  in the new namespace; `/proc/pid/ns/time` is the process's own time
  namespace, `time_for_children` that of its children; the example shows
  `time:[4026531834]` for the initial one
  (https://man7.org/linux/man-pages/man7/time_namespaces.7.html).
  Mainline `timens_install` (`setns`) changes both the process's own and
  its children's time namespace
  (https://raw.githubusercontent.com/torvalds/linux/master/kernel/time/namespace.c).
  The `time` link is therefore the one to check, not `time_for_children`.

### `/proc/self` and the `/proc` mount's pid namespace

- 5.14 `fs/proc/self.c` `proc_self_get_link`: `tgid =
  task_tgid_nr_ns(current, proc_pid_ns(sb))`; `ENOENT` if 0
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/fs/proc/self.c).
  A task in the initial pid namespace has a pid only there, so if its
  `/proc/self/ns/pid` resolves and shows the initial namespace, the
  `/proc` mount also belongs to the initial pid namespace, and pids in
  `/proc/<pid>` paths are initial-namespace pids.

### Peer credentials

- 5.14 `net/core/sock.c`: `SO_PEERCRED` fills the reply with
  `cred_to_ucred`, `ucred->pid = pid_vnr(pid)`
  (https://raw.githubusercontent.com/torvalds/linux/v5.14/net/core/sock.c).
  `pid_vnr` returns 0 when the pid has no number in the caller's active
  pid namespace (`pid_nr_ns`, mainline `kernel/pid.c` above). Every
  `struct pid` has a level-0 number, so a reader in the initial pid
  namespace always gets a nonzero pid for a peer that has one.
- unix(7): the credentials are those in effect at `connect(2)`,
  `listen(2)` or `socketpair(2)`
  (https://man7.org/linux/man-pages/man7/unix.7.html).
- rustix 1.1.6 (the version in `Cargo.lock`): `Pid` is
  `#[repr(transparent)] struct Pid(NonZeroI32)`
  (https://raw.githubusercontent.com/bytecodealliance/rustix/v1.1.6/src/pid.rs);
  `socket_peercred` returns `getsockopt::<UCred>`, which ends in
  `value.assume_init()` with no check of the pid
  (https://raw.githubusercontent.com/bytecodealliance/rustix/v1.1.6/src/backend/linux_raw/net/sockopt.rs).
  A kernel answer with pid 0 makes an invalid `NonZeroI32`: undefined
  behaviour, not an error. Before P1.4.10, `control/server.rs` read
  `cred.pid.as_raw_nonzero()` after this call.

## Implications

- `crates/agent/src/probe.rs` (P1.4.10 step 1): reads
  `/proc/self/ns/{mnt,pid,time}` by opening each file and checking
  `fstatfs` (nsfs) and `fstat` (inode) on that descriptor, and classifies
  each namespace as initial, not built, non-initial or unknown. Only
  initial or not built counts as ready; unreadable, forged or missing
  files without a working `mnt` entry are unknown, never ready.
- The control socket must not call rustix `socket_peercred` unless the
  agent is known to be in the initial pid namespace, or must read
  `SO_PEERCRED` into a type that allows pid 0. Step 2 does the latter
  (`crates/agent/src/control/server.rs`, `getsockopt(2)` through `libc`)
  and refuses a peer with pid 0 or an answer of the wrong length before
  any role decision.
- The startup `/proc` snapshot is not wired in yet (P1.3.4). Joining
  its process keys to the process sensor's requires both namespaces to
  be initial. If either is non-initial or unknown, step 2 keeps the
  sensor unregistered. A build that embeds it reports
  `sensor.process.built_in` 1 and `sensor.process.attached` 0 and raises
  `agent:sensor-failed`. `status` reports `namespace.pid.initial` and
  `namespace.time.initial` independently.

## Follow-up

- VM check in step 3: the probe on the ADR-0011 matrix, and degraded
  starts under `unshare --pid --fork --mount-proc` and
  `unshare --time --fork` in a disposable VM.
- Not checked: `CONFIG_PID_NS=n` builds (not on the matrix); the probe
  treats a missing `pid` next to a working `mnt` like a missing `time`.
