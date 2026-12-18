//! Size limits for values that come from the monitored system and for
//! the line protocol (JSON lines, control socket), in one place.
//!
//! Paths, names, arguments and similar values are hostile input: a process
//! controls its own command line, file names and environment. Every such
//! value in a payload is a [`Text`](crate::Text), [`Argv`](crate::Argv) or
//! [`List`](crate::List) whose type carries one of these limits, so no
//! payload can exceed them however it was built or decoded. Changing a limit
//! changes what events and messages can hold: it follows the schema
//! version rule in the crate docs (wire form, versions).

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

/// Longest alert title, in bytes.
pub const TITLE_MAX_BYTES: usize = 256;

/// Most ATT&CK technique ids on one alert.
pub const ALERT_ATTACK_MAX: usize = 16;

/// Most event references in one alert's evidence.
pub const ALERT_EVENTS_MAX: usize = 32;

/// Most processes in one alert's evidence (the chain from the session
/// leader down).
pub const ALERT_PROCESSES_MAX: usize = 16;

/// Most files in one alert's evidence.
pub const ALERT_FILES_MAX: usize = 16;

/// Most connections in one alert's evidence.
pub const ALERT_CONNECTIONS_MAX: usize = 16;

/// Most audit records of one alert in a control-socket `alert` line
/// (`AlertState::history`): the latest ones are kept.
pub const ALERT_HISTORY_MAX: usize = 16;

/// Most parts in an alert's dedupe object: a threshold rule's `by` has at
/// most 4 fields (RULES.md 7.2); the object of an event kind has at most 2
/// (RULES.md 8.3).
pub const ALERT_KEY_PARTS_MAX: usize = 4;

/// Longest name an open enum (for example `Protocol`) keeps for a value it
/// does not know, and longest [`Ident`](crate::Ident). Longer names are
/// rejected, not truncated: a cut name would be a different name.
pub const OTHER_NAME_MAX_BYTES: usize = 64;

/// Longest line a reader accepts, in bytes, without its `\n` or `\r\n`
/// terminator: every line from the agent (responses, stream messages) and
/// every line of a JSON lines file. One line holds at most one event; the
/// largest alert event the limits above allow is about 0.7 MiB.
pub const LINE_MAX_BYTES: usize = 1 << 20;

/// Longest request line the agent accepts, in bytes, without its
/// terminator. Requests come from any local process that can open the
/// socket, so the agent buffers at most this much per client.
pub const REQUEST_LINE_MAX_BYTES: usize = 64 << 10;

/// Longest [`Cursor`](crate::Cursor), in bytes. Longer cursors are
/// rejected, not truncated.
pub const CURSOR_MAX_BYTES: usize = 128;

/// Most event kinds in an `events.tail` filter. Longer filters are
/// rejected, not truncated: a cut filter would select other events.
pub const KIND_FILTER_MAX: usize = 64;

/// Most items one `alerts.list` request returns; the page size a client
/// asks for is 1 to this.
pub const PAGE_MAX_ITEMS: u32 = 1000;

/// Longest human-readable error message, in bytes.
pub const MESSAGE_MAX_BYTES: usize = 512;

/// Most sensors in a status response.
pub const STATUS_SENSORS_MAX: usize = 64;

/// Most pipeline counters in a status response.
pub const STATUS_COUNTERS_MAX: usize = 256;

/// Most capability probe results in a status response.
pub const STATUS_CAPABILITIES_MAX: usize = 128;

/// Largest configuration file, in bytes. Every reader of `agent.toml` (the
/// agent, `ctl config check`) refuses a larger file before parsing it;
/// [`Config::from_toml_str`](crate::Config::from_toml_str) does too. The
/// default file is a few KiB.
pub const CONFIG_MAX_BYTES: usize = 64 << 10;

/// Longest unix socket path, in bytes: Linux `sun_path` holds 108 bytes
/// including the terminating NUL.
pub const SOCKET_PATH_MAX_BYTES: usize = 107;

/// Longest group name, in bytes: the limit of shadow-utils `groupadd`.
pub const GROUP_NAME_MAX_BYTES: usize = 32;
