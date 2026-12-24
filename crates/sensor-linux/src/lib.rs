//! Userspace side of the Linux sensors: loads eBPF programs, runs fanotify,
//! netlink, procfs and journald readers, and enriches raw records into events.
//!
//! What exists: [`procfs`], the startup snapshot of the processes, loaded
//! shared libraries and open sockets that were running before the agent
//! (P1.3.3), [`exec`], the conversion of live exec records into
//! `process.exec` events (P1.3.1), [`lifecycle`], the conversion of live
//! fork and exit records (P1.3.2), and [`connect`], the conversion of live
//! TCP connect records (P2.2.1).

pub mod connect;
pub mod exec;
#[cfg(feature = "exec-spike")]
pub mod exec_spike;
pub mod lifecycle;
pub mod procfs;
