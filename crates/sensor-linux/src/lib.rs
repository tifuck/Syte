//! Userspace side of the Linux sensors: loads eBPF programs, runs fanotify,
//! netlink, procfs and journald readers, and enriches raw records into events.
