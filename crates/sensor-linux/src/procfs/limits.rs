//! Read limits for `/proc` files, in one place.
//!
//! `/proc` content is hostile input (a process controls its name, command
//! line, mapped file names and cgroup names) and some files grow with what a
//! process does (`maps`, `fd`, `status`). Every read stops at one of
//! these limits; what is cut is flagged or counted, never silently dropped.

use syte_common::limits::{ARGV_MAX_ARGS, ARGV_MAX_BYTES, PATH_MAX_BYTES};

/// Most bytes read of `/proc/<pid>/stat`. The kernel writes about 52
/// numbers and a name of at most 64 bytes, well under 1 KiB.
pub const STAT_MAX_BYTES: usize = 4096;

/// Longest `/proc/<pid>/status` line kept. Longer lines (`Groups:` with
/// many groups) are skipped; the lines the snapshot uses are short.
pub const STATUS_MAX_LINE: usize = 4096;

/// Most bytes read of `/proc/<pid>/status`: enough for a `Groups:` line
/// with the kernel's maximum of 65536 groups.
pub const STATUS_MAX_BYTES: usize = 1 << 20;

/// Most `/proc/<pid>/status` lines read (the kernel writes about 60).
pub const STATUS_MAX_LINES: usize = 256;

/// Most bytes kept of `/proc/<pid>/cmdline`: the argument budget of
/// [`Argv`](syte_common::Argv) plus one NUL per argument. The reader
/// asks for one byte more to know whether it cut.
pub const CMDLINE_MAX_BYTES: usize = ARGV_MAX_BYTES + ARGV_MAX_ARGS;

/// Most bytes read of `/proc/<pid>/cgroup`: one v2 line plus the v1
/// lines of a hybrid host, each at most a path.
pub const CGROUP_MAX_BYTES: usize = 16 * PATH_MAX_BYTES;

/// Longest `mountinfo` line kept: two escaped paths (up to four bytes per
/// path byte) plus options.
pub const MOUNTINFO_MAX_LINE: usize = 9 * PATH_MAX_BYTES;

/// Most `mountinfo` lines read.
pub const MOUNTINFO_MAX_LINES: usize = 1 << 16;

/// Longest `/proc/<pid>/maps` line kept: the fixed columns plus a path in
/// which every byte could be an escaped newline (`\012`, four bytes).
pub const MAPS_MAX_LINE: usize = 256 + 4 * PATH_MAX_BYTES;

/// Most `/proc/<pid>/maps` lines read per process. The default
/// `vm.max_map_count` is 65530.
pub const MAPS_MAX_LINES: usize = 1 << 18;

/// Most distinct executable mappings kept per process.
pub const MAPPINGS_MAX: usize = 1024;

/// Most `/proc/<pid>/fd` entries looked at per process.
pub const FDS_MAX: usize = 1 << 16;

/// Longest generated name classified in an fd link (`socket:[<inode>]`,
/// `anon_inode:<type>`). The kernel builds these with `dynamic_dname`,
/// which refuses names over `NAME_MAX` (255 bytes); paths are not cut
/// (only their start is looked at).
pub const FD_NAME_MAX_BYTES: usize = 255;

/// Most sockets kept per process.
pub const SOCKETS_MAX: usize = 4096;

/// Longest `/proc/net/{tcp,udp}{,6}` line kept (the kernel writes about
/// 150 bytes per IPv4 line and 180 per IPv6 line).
pub const NET_MAX_LINE: usize = 512;

/// Longest `/proc/net/unix` line kept: the fixed columns (about 60 bytes)
/// plus a path of at most 108 bytes (`sun_path`); a longer line is not
/// one the kernel wrote.
pub const UNIX_MAX_LINE: usize = 512;

/// Most lines read per `/proc/net` table.
pub const NET_MAX_LINES: usize = 1 << 20;

/// Most processes in one snapshot: the kernel's `PID_MAX_LIMIT` on 64-bit
/// (4194304), so a real `/proc` never reaches it.
pub const PROCESSES_MAX: usize = 1 << 22;

/// Maximum number of supplied process keys examined per observation: the
/// agent's whole published live process list, so one sample covers it.
pub const OBSERVE_MAX_KEYS: usize = 512;

/// `/proc/<pid>/fd` entries examined, one link read each, across one
/// sample: 64 per key on average, but shared, so one process may hold
/// many descriptors. An entry past the budget is a `limited` gap.
pub const OBSERVE_MAX_FD_LINKS: usize = 64 * OBSERVE_MAX_KEYS;

/// Maximum socket holders retained and rechecked across all observed
/// processes: 8 per key on average.
pub const OBSERVE_MAX_SOCKETS: usize = 4096;

/// Maximum bytes per cgroup file for a service label.
pub const OBSERVE_CGROUP_BYTES: usize = 8192;

/// Per TCP or UDP table name across all sampled network namespaces.
/// A partial final row is never joined.
pub const OBSERVE_TABLE_BYTES: usize = 256 << 10;

/// Most processes collected for startup lineage (not the full snapshot).
pub const SEED_MAX_PROCESSES: usize = 4096;

/// Estimated peak bytes of the seed walk, including the join and read scratch.
pub const SEED_MAX_BYTES: usize = 8 << 20;

/// Root entries examined during seeding, including malformed and vanished ones.
pub const SEED_MAX_ENTRIES: usize = 1 << 15;

/// Total bytes examined for the cgroup mount in the seed walk. The line
/// parser bounds storage, but must also stop skipping an overlong line.
pub const SEED_MOUNTINFO_MAX_BYTES: u64 = 1 << 20;
