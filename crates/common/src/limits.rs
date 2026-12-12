//! Size limits for values that come from the monitored system, in one
//! place.
//!
//! Paths, names, arguments and similar values are hostile input: a process
//! controls its own command line, file names and environment. Every such
//! value in a payload is a [`Text`](crate::Text), [`Argv`](crate::Argv) or
//! [`List`](crate::List) whose type carries one of these limits, so no
//! payload can exceed them however it was built or decoded. Changing a limit
//! changes what events can hold: treat it as a schema change (P1.2.3).

/// Longest path, in bytes: Linux `PATH_MAX`, including room for the
/// longest path the kernel hands to a process.
pub const PATH_MAX_BYTES: usize = 4096;

/// Longest short name, in bytes: process names, user and group names, tty
/// names, interface, module and file system type names, container ids, rule
/// ids, session ids. The kernel limits most of these far lower (a process
/// name is at most 15 bytes); user names from login records are hostile and
/// can be long.
pub const NAME_MAX_BYTES: usize = 256;

/// Most bytes kept of a command line, summed over all its arguments.
pub const ARGV_MAX_BYTES: usize = 8192;

/// Most arguments kept of a command line.
pub const ARGV_MAX_ARGS: usize = 256;

/// Longest environment variable value kept, in bytes.
pub const ENV_MAX_BYTES: usize = 4096;

/// Longest name an open enum (for example `Protocol`) keeps for a value it
/// does not know. Longer names are rejected, not truncated: a cut name would
/// be a different name.
pub const OTHER_NAME_MAX_BYTES: usize = 64;
