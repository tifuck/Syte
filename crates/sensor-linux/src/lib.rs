//! Userspace side of the Linux sensors: loads eBPF programs, runs fanotify,
//! netlink, procfs and journald readers, and enriches raw records into events.
//!
//! What exists: [`procfs`], the startup snapshot of the processes, loaded
//! shared libraries and open sockets that were running before the agent
//! (P1.3.3).

pub mod procfs;
