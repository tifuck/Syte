//! Files on the host that the agent trusts, read with the checks that
//! make trusting them safe: open without following a symlink, then check
//! the opened file's type, owner and mode before using its content.
//!
//! # Modules
//!
//! - [`config_file`]: reading `agent.toml` (the agent at start, on reload
//!   and with `--check-config`; `ctl config check`).
//! - [`escape`]: the escape rule for text in log lines and error
//!   messages, shared with the agent's logger.
//!
//! # Why a crate of its own
//!
//! `ctl config check` must read the file exactly as the agent does (same
//! checks, same messages), without linking the daemon (signal handling,
//! the control server, the pipeline). The reader could also have gone into
//! `crates/common`, but that crate does no I/O and stays platform-neutral
//! for the Windows and macOS sensors; this reader is Unix-specific (owner
//! uid, mode bits, `O_NOFOLLOW`) and needs `rustix`'s `fs` feature. So it
//! lives here: one more workspace member, `common`'s rules kept.
//!
//! Scope: Unix files the agent trusts, with their owner, mode and type
//! checks. The same style of check exists for the host id file
//! (`crates/agent`, `identity.rs`) and the store's directory and database
//! (`crates/store`, `open.rs`); they may move here later without a
//! rename. Only what the agent or `ctl` needs is public.
#![warn(missing_docs)]

pub mod config_file;
pub mod escape;

#[cfg(test)]
mod test_support;
