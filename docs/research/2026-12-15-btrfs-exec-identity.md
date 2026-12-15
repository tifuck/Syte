# Exec file identity on btrfs: the device stat(2) reports

- Date: 2026-12-15
- Task: P1.3.1
- Status: draft (design and capability evidence; the object with the new read is not yet built or run)

## Question

The exec sensor records the exe's file identity as the superblock device
(`inode->i_sb->s_dev`) and inode number. The startup snapshot, and every
userspace consumer, uses `stat(2)`'s `st_dev` and `st_ino`. On the Fedora 45
guest the two differed for `/usr/bin/sleep` (record `33:3573`, `stat`
`35:3573`), so no exe could be identified and no exe path attached. Which
device does `stat(2)` report on btrfs, can the eBPF program read it at the
exec, and on which kernels?

## Summary

- `stat(2)` fills `st_dev` from `inode->i_sb->s_dev` in `generic_fillattr`;
  ext4 uses `generic_fillattr` and xfs sets the same value, so the superblock
  device is `st_dev` there.
- `btrfs_getattr` overwrites it with `BTRFS_I(inode)->root->anon_dev`, the
  anonymous device of the subvolume holding the inode. Inode numbers repeat
  across subvolumes of one filesystem, so the superblock device plus inode
  does not identify a file, and the inode alone never does.
- On the Fedora 45 guest btrfs is built in (`CONFIG_BTRFS_FS=y`) and its types
  (`btrfs_inode`, `btrfs_root`, `anon_dev`) are in `/sys/kernel/btf/vmlinux`;
  there is no separate btrfs module BTF. So a CO-RE read of
  `root->anon_dev` can be relocated against vmlinux BTF there.
- aya 0.16 (aya-obj 0.6) relocates against `/sys/kernel/btf/vmlinux` only
  (`Btf::from_sys_fs`), supports type-exists and field-byte-offset
  relocations, strips `___flavor` suffixes when matching, and poisons
  relocations it cannot resolve. Where btrfs is a module (its BTF in
  `/sys/kernel/btf/btrfs`) or absent, the read is unavailable, not guessed.
- Design: the program reads `s_magic` with the exe, and on btrfs, guarded by
  `bpf_core_type_exists`, the subvolume's `anon_dev`. Userspace sets
  `exe_id` from the superblock device only for filesystems known to report
  it (ext2/3/4, xfs, tmpfs), from `anon_dev` on btrfs when it was read, and
  leaves `exe_id` absent otherwise, counted
  (`sensor.process.exe.id_unverified`).

## Findings

- `generic_fillattr` sets `stat->dev = inode->i_sb->s_dev` and
  `stat->ino = inode->i_ino`:
  https://raw.githubusercontent.com/torvalds/linux/master/fs/stat.c
- `ext4_getattr` ends in `generic_fillattr`:
  https://raw.githubusercontent.com/torvalds/linux/master/fs/ext4/inode.c
- `xfs_vn_getattr` sets `stat->dev = inode->i_sb->s_dev` itself:
  https://raw.githubusercontent.com/torvalds/linux/master/fs/xfs/xfs_iops.c
  The Rocky 9.9 guest (xfs root) confirmed it: the record's `exe_id` equalled
  `stat` (`64516:8529043`), P1.3.1 VM run of 2026-12-15.
- `btrfs_getattr` calls `generic_fillattr`, then sets
  `stat->dev = BTRFS_I(inode)->root->anon_dev` and reports the subvolume id
  (`STATX_SUBVOL`):
  https://raw.githubusercontent.com/torvalds/linux/master/fs/btrfs/inode.c
  The same file clears `anon_dev` to 0 when a subvolume is deleted, so a 0
  read is not a device.
- tmpfs (`shmem_getattr`) is taken to use `generic_fillattr` like ext4;
  not checked against source in this note (follow-up).
- Fedora 45 guest, kernel 7.2.11-300.fc45, pinned image
  `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`
  (one KVM preflight run, 2026-12-15): `CONFIG_BTRFS_FS=y`,
  `CONFIG_OVERLAY_FS=m`, `CONFIG_DEBUG_INFO_BTF_MODULES=y`; no `btrfs` or
  `overlay` entry in `/sys/kernel/btf/`; the strings `btrfs_inode`,
  `btrfs_root`, `anon_dev` and `vfs_inode` occur in
  `/sys/kernel/btf/vmlinux` (a string check, not a parse of the types); the
  root is btrfs `/dev/vda3[/root]`, `stat` of `/` and `/usr/bin/sleep`
  gives device 35.
- aya-obj 0.6 source (`src/btf/relocation.rs`): `RelocationKind` has
  `TypeExists` and `FieldByteOffset`; `flavorless_name` strips `___`;
  an unresolved target is applied with `poison_insn`. aya 0.16
  `EbpfLoader` default target BTF is `Btf::from_sys_fs()` (vmlinux).
  Read from the locally vendored crate sources, version as locked.
- Not covered: overlayfs (`ovl_getattr` chooses the device per layer and
  configuration); network and FUSE filesystems; bcachefs subvolumes. All
  give no `exe_id`.

## Implications

- Record layout version 2 (`crates/sensor-linux-ebpf/src/exec.rs`): header
  200 bytes, `exe_magic` and `exe_stat_dev` with the `EXE_STAT_DEV` flag.
  The common event format does not change: `exe_id` keeps the
  `st_dev:st_ino` meaning of the startup snapshot, or is absent.
- Distributions that build btrfs as a module (Ubuntu, Debian, Arch) get no
  `exe_id` on btrfs until the loader reads module BTF; counted, never
  guessed.
- The Fedora 45 VM run must be repeated with a rebuilt object to prove the
  read (verifier acceptance, `exe_id` equal to `stat`, exe path present),
  and Rocky 9 to prove the poisoned, unreachable btrfs read is accepted on a
  kernel without btrfs types.

## Follow-up

- Module BTF for CO-RE (split BTF on top of vmlinux) in aya, or a loader
  that merges `/sys/kernel/btf/btrfs`: would cover modular btrfs.
- overlayfs identity (containers): separate design.
- Check `shmem_getattr` against source.

## Update 2026-12-15

Layout version 2 run in the same pinned guests (one KVM run each, agent
built from branch commit 03b7a03, object
`d1ab906d6cf7c0f247461dda5080ab30f998bc510c9dfad9080549d107766540`;
tests/integration/README.md, "exec-sensor.sh results"):

- Fedora 45, kernel 7.2.11-300.fc45, root btrfs `/dev/vda3[/root]`: the
  object loaded and attached; `exe_id` 35:3573 equals `stat` of the running
  `/usr/bin/sleep` (version 1: 33:3573); exe paths present;
  `exe.id_unverified` 0, `exe.enriched` 114 of 119 events (5 gone).
- Rocky 9.9, kernel 5.14.0-741.22.1.el9_9, root xfs: loaded and attached,
  `exe_id` equals `stat`. This shows the verifier accepts the object there;
  that the btrfs types are absent from that kernel's BTF (so the guarded
  read is the poisoned branch) was not checked in this run.
- Not shown: modular btrfs, a non-default subvolume, a deleted subvolume
  (`anon_dev` 0), overlayfs.
