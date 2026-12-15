//! Userspace side of the Linux sensors: loads eBPF programs, runs fanotify,
//! netlink, procfs and journald readers, and enriches raw records into events.
//!
//! What exists: [`procfs`], the startup snapshot of the processes, loaded
//! shared libraries and open sockets that were running before the agent
//! (P1.3.3), and [`exec`], the conversion of live exec records into
//! `process.exec` events (P1.3.1).

pub mod exec;
#[cfg(feature = "exec-spike")]
pub mod exec_spike;
pub mod procfs;
