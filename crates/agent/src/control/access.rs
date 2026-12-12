//! Who may do what on the control socket: the peer's credentials, the role
//! decision and the group database it reads.
//!
//! # Two layers
//!
//! 1. The kernel: the socket file is `0660`, owned by the agent's user
//!    (root in production) and the admin group (`0600` when the group does
//!    not exist), so only those can `connect(2)` at all.
//! 2. This module: the kernel records the peer's uid, gid and pid at
//!    `connect(2)` (`SO_PEERCRED`); the server reads them once per
//!    connection, computes the peer's [`Access`] and checks it against
//!    [`RequestType::role`](antimalware_common::RequestType::role) on every
//!    request. The credentials cannot change for the life of the
//!    connection, so a decision per connection, enforced per request, is
//!    the per-request check THREAT-MODEL.md asks for. A peer that passes
//!    layer 1 by a misconfiguration (a socket made world-writable by hand)
//!    still gets nothing beyond its role here.
//!
//! # The rule
//!
//! - uid 0, or the agent's own effective uid: every request
//!   ([`Access::Full`]). In production the agent runs as root, so both are
//!   uid 0; accepting the effective uid is what lets the agent run
//!   unprivileged in tests and development, where the user who started it
//!   already owns it (and could kill or `ptrace` it anyway).
//! - The admin group as the peer's gid (`SO_PEERCRED` gives the effective
//!   gid at connect time) or as a group the peer's user belongs to in the
//!   group database: read-only requests ([`Access::ReadOnly`]).
//! - Anyone else: nothing ([`Access::None`]); each request gets
//!   `permission_denied`.
//!
//! # Group database
//!
//! `SO_PEERCRED` carries no supplementary groups. Reading
//! `/proc/<pid>/status` of the peer would race with the peer exiting and
//! its pid being reused, and a process can drop or change groups after
//! connecting. The membership is instead looked up by uid in the group
//! database, the standard approach (`getpwuid` and `getgrgid` semantics):
//! the first `/etc/passwd` entry with the peer's uid gives the user name
//! and primary group; the user is a member if that primary group is the
//! admin group or if a `/etc/group` entry with the admin group's gid lists
//! the name. The files are read again for every connection that needs
//! them, so membership changes apply to the next connection without a
//! restart.
//!
//! Limits of this first version:
//!
//! - Only the files are read: NSS sources (LDAP, SSSD, systemd-userdb) are
//!   not consulted, so a user who is in the admin group through such a
//!   source only gets access when the group is the gid of the connecting
//!   process (for example after `newgrp` or `sg`). Calling NSS needs libc
//!   and `unsafe` or a helper process; that is left for later.
//! - Each file is read up to [`DB_MAX_BYTES`]; a larger file is refused as
//!   a whole and the peer gets no read access (fail closed; root is not
//!   affected). Lines longer than [`DB_LINE_MAX_BYTES`], comments and NIS
//!   compat lines (`+`, `-`) are skipped.
//! - The admin group name is resolved to a gid once, when the socket is
//!   made, because that gid is the socket file's group.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use antimalware_common::Role;

/// The group database.
pub const GROUP_FILE: &str = "/etc/group";

/// The user database.
pub const PASSWD_FILE: &str = "/etc/passwd";

/// The most bytes read of either database file. Large sites keep users in
/// LDAP or SSSD, not in these files; 4 MiB is tens of thousands of lines.
pub const DB_MAX_BYTES: usize = 4 << 20;

/// The longest database line considered; longer lines are skipped. A group
/// line lists its members, so it can be long.
pub const DB_LINE_MAX_BYTES: usize = 64 << 10;

/// The credentials the kernel recorded for the peer at `connect(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Its process id at connect time (for logs only: pids are reused).
    pub pid: u32,
    /// Its effective user id.
    pub uid: u32,
    /// Its effective group id.
    pub gid: u32,
}

/// What a peer may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Every request: uid 0 or the agent's own user.
    Full,
    /// Requests of [`Role::Read`] only: the admin group.
    ReadOnly,
    /// Nothing.
    None,
}

impl Access {
    /// Whether a request of `role` is allowed.
    pub const fn allows(self, role: Role) -> bool {
        matches!((self, role), (Self::Full, _) | (Self::ReadOnly, Role::Read))
    }

    /// Whether this peer counts against the slots reserved for root
    /// (module docs of `control`).
    pub const fn is_privileged(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// The role decision (module docs). `admin_gid` is `None` when the admin
/// group does not exist; `member` is asked only when the answer depends
/// on the group database.
pub fn decide(
    peer: Peer,
    agent_euid: u32,
    admin_gid: Option<u32>,
    member: impl FnOnce(u32, u32) -> bool,
) -> Access {
    if peer.uid == 0 || peer.uid == agent_euid {
        return Access::Full;
    }
    let Some(gid) = admin_gid else {
        return Access::None;
    };
    if peer.gid == gid || member(peer.uid, gid) {
        Access::ReadOnly
    } else {
        Access::None
    }
}

/// Why a database file could not be used.
#[derive(Debug)]
pub enum DbError {
    /// It could not be read.
    Io(io::Error),
    /// It is larger than [`DB_MAX_BYTES`].
    TooLarge,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::TooLarge => write!(f, "larger than {DB_MAX_BYTES} bytes; not read"),
        }
    }
}

impl std::error::Error for DbError {}

/// Reads a database file, at most [`DB_MAX_BYTES`].
pub fn read_db(path: &Path) -> Result<Vec<u8>, DbError> {
    let file = File::open(path).map_err(DbError::Io)?;
    let limit = u64::try_from(DB_MAX_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(DbError::Io)?;
    if bytes.len() > DB_MAX_BYTES {
        return Err(DbError::TooLarge);
    }
    Ok(bytes)
}

/// The fields of each usable line of a colon-separated database: at most
/// [`DB_LINE_MAX_BYTES`], not a comment or NIS compat line.
fn records(text: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
    text.split(|&b| b == b'\n')
        .filter(|line| line.len() <= DB_LINE_MAX_BYTES)
        .filter(|line| !matches!(line.first(), None | Some(b'#' | b'+' | b'-')))
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .map(|line| line.split(|&b| b == b':').collect())
}

/// A decimal id of 1 to 10 ASCII digits that fits `u32`.
fn parse_id(field: &[u8]) -> Option<u32> {
    if field.is_empty() || field.len() > 10 || !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// The gid of the first `/etc/group` entry named `name`.
pub fn group_gid(group: &[u8], name: &str) -> Option<u32> {
    records(group)
        .filter(|fields| fields.len() >= 4)
        .find(|fields| fields.first() == Some(&name.as_bytes()))
        .and_then(|fields| parse_id(fields.get(2)?))
}

/// The name and primary gid of the first `/etc/passwd` entry with `uid`.
pub fn user_by_uid(passwd: &[u8], uid: u32) -> Option<(&[u8], u32)> {
    records(passwd)
        .filter(|fields| fields.len() >= 7)
        .find(|fields| fields.get(2).and_then(|f| parse_id(f)) == Some(uid))
        .and_then(|fields| {
            let name = *fields.first()?;
            let gid = parse_id(fields.get(3)?)?;
            (!name.is_empty()).then_some((name, gid))
        })
}

/// Whether the user with `uid` is in the group `gid` by the databases:
/// its primary group, or listed as a member of an entry with that gid.
pub fn is_member(passwd: &[u8], group: &[u8], uid: u32, gid: u32) -> bool {
    let Some((name, primary)) = user_by_uid(passwd, uid) else {
        return false;
    };
    primary == gid
        || records(group)
            .filter(|fields| fields.len() >= 4)
            .filter(|fields| fields.get(2).and_then(|f| parse_id(f)) == Some(gid))
            .any(|fields| {
                fields
                    .get(3)
                    .is_some_and(|members| members.split(|&b| b == b',').any(|m| m == name))
            })
}

/// [`is_member`] on the system's files; `false` (logged) when one cannot
/// be read.
pub fn is_member_on_host(uid: u32, gid: u32) -> bool {
    let read = |path: &str| {
        read_db(Path::new(path))
            .map_err(|e| log::warn!("control socket: cannot read {path}: {e}; no group access"))
            .ok()
    };
    match (read(PASSWD_FILE), read(GROUP_FILE)) {
        (Some(passwd), Some(group)) => is_member(&passwd, &group, uid, gid),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
