//! The socket file at `control.socket_path`.
//!
//! # The directory
//!
//! The parent directory is created if missing (last component only, mode
//! `0711`: group and others may reach the socket by name but not list or
//! change the directory). An existing one must be a directory, not a
//! symlink, owned by the agent's effective uid and not writable by group
//! or others; anything else is an error, never repaired (the store's and
//! the host id's rule). Because nobody else can write the directory,
//! nobody else can create, replace or remove names in it, which the
//! steps below rely on.
//!
//! # What may already be at the path
//!
//! - Nothing: fine.
//! - A socket: if `connect(2)` reaches it, another agent serves it and
//!   this one refuses to start ([`SocketError::InUse`]). If the connection
//!   is refused, it is the stale socket of a killed agent and is removed.
//! - Anything else, including a symlink to a socket: an error. It is never
//!   removed: the agent only deletes what it can tell is its own kind of
//!   file, and a symlink is not followed.
//!
//! # Bind sequence
//!
//! 1. `socket(2)`, `bind(2)`: the file appears with mode `0777` minus the
//!    umask, owned by the effective uid.
//! 2. `chmod 0600`; then, if the admin group exists, `lchown` to it and
//!    `chmod 0660`.
//! 3. `listen(2)`.
//!
//! Until `listen(2)`, a `connect(2)` to the socket fails with
//! `ECONNREFUSED` whatever its mode, so the wider mode between steps 1
//! and 2 opens no window, and the umask (process-wide, so changing it
//! would race with other threads) needs no change. The permission check
//! of `connect(2)` uses the mode at the time of the connect, which is the
//! final one for every connection that can succeed.
//!
//! When the admin group does not exist (the package creates it, P5.3.2)
//! or the agent may not give the socket to it (an unprivileged agent and
//! a group it is not in), the socket stays `0600` and a warning is
//! logged: protection does not depend on a client (ADR-0016).
//!
//! # Removal
//!
//! [`ControlSocket::remove`] unlinks the path only if it is still the
//! socket this agent made (same device and inode).

use std::fmt;
use std::fs::{self, DirBuilder, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use super::BACKLOG;
use crate::logger::escape;

/// Why the socket could not be set up.
#[derive(Debug)]
pub enum SocketError {
    /// A system call failed on this path.
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The parent directory is not a directory, or is a symlink.
    ParentNotADirectory(PathBuf),
    /// The parent directory is owned by another user.
    ParentOwner {
        /// The directory.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// The effective uid.
        expected: u32,
    },
    /// Group or others may write the parent directory.
    ParentWritable {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The path is a symlink.
    Symlink(PathBuf),
    /// The path is something other than a socket.
    NotASocket(PathBuf),
    /// Another process listens on the socket.
    InUse(PathBuf),
}

impl SocketError {
    /// Whether another agent serves the path.
    pub fn is_in_use(&self) -> bool {
        matches!(self, Self::InUse(_))
    }
}

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |path: &Path| escape(&path.to_string_lossy());
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", show(path)),
            Self::ParentNotADirectory(path) => {
                write!(
                    f,
                    "{}: not a directory (symlinks are not followed)",
                    show(path)
                )
            }
            Self::ParentOwner {
                path,
                owner,
                expected,
            } => write!(
                f,
                "{}: owned by uid {owner}, expected uid {expected}",
                show(path)
            ),
            Self::ParentWritable { path, mode } => write!(
                f,
                "{}: mode {mode:04o} is writable by group or others",
                show(path)
            ),
            Self::Symlink(path) => write!(f, "{}: is a symlink; not followed", show(path)),
            Self::NotASocket(path) => {
                write!(f, "{}: exists and is not a socket; not removed", show(path))
            }
            Self::InUse(path) => write!(
                f,
                "{}: another process (another agent?) is listening on it",
                show(path)
            ),
        }
    }
}

impl std::error::Error for SocketError {}

fn io_error(path: &Path, source: io::Error) -> SocketError {
    SocketError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The listening socket and the file it was bound to.
#[derive(Debug)]
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
    dev: u64,
    ino: u64,
    group: Option<u32>,
}

impl ControlSocket {
    /// Creates the socket at `path` (module docs), owned by `euid` and, if
    /// given and allowed, the group `admin_gid`.
    pub fn bind(path: &Path, euid: u32, admin_gid: Option<u32>) -> Result<Self, SocketError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| SocketError::ParentNotADirectory(path.to_path_buf()))?;
        prepare_parent(parent, euid)?;
        clear_stale(path)?;

        let fd = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| io_error(path, e.into()))?;
        let addr = SocketAddrUnix::new(path).map_err(|e| io_error(path, e.into()))?;
        match rustix::net::bind(&fd, &addr) {
            Ok(()) => {}
            Err(rustix::io::Errno::ADDRINUSE) => {
                return Err(SocketError::InUse(path.to_path_buf()));
            }
            Err(e) => return Err(io_error(path, e.into())),
        }
        let made = fs::symlink_metadata(path).map_err(|e| io_error(path, e));
        let made = match made {
            Ok(meta) if meta.file_type().is_socket() && meta.uid() == euid => meta,
            Ok(_) => return Err(SocketError::NotASocket(path.to_path_buf())),
            Err(e) => return Err(e),
        };
        let finish = || -> Result<Option<u32>, SocketError> {
            set_mode(path, 0o600)?;
            let group = admin_gid.filter(|&gid| {
                match std::os::unix::fs::lchown(path, None, Some(gid)) {
                    Ok(()) => true,
                    Err(e) => {
                        log::warn!(
                            "control socket {}: cannot give it to group id {gid}: {e}; only root \
                         (and the agent's user) can connect",
                            escape(&path.to_string_lossy())
                        );
                        false
                    }
                }
            });
            if group.is_some() {
                set_mode(path, 0o660)?;
            }
            rustix::net::listen(&fd, BACKLOG).map_err(|e| io_error(path, e.into()))?;
            Ok(group)
        };
        let group = match finish() {
            Ok(group) => group,
            Err(e) => {
                let _ = fs::remove_file(path);
                return Err(e);
            }
        };
        let listener = UnixListener::from(fd);
        listener
            .set_nonblocking(true)
            .map_err(|e| io_error(path, e))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            dev: made.dev(),
            ino: made.ino(),
            group,
        })
    }

    /// The listening socket (non-blocking).
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// The path it was bound to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The group it was given, if any: then its mode is `0660`, else
    /// `0600`.
    pub fn group(&self) -> Option<u32> {
        self.group
    }

    /// Closes the socket and removes its file if it is still the one this
    /// agent made.
    pub fn remove(self) {
        drop(self.listener);
        match fs::symlink_metadata(&self.path) {
            Ok(meta)
                if meta.file_type().is_socket()
                    && meta.dev() == self.dev
                    && meta.ino() == self.ino =>
            {
                if let Err(e) = fs::remove_file(&self.path) {
                    log::warn!(
                        "control socket {}: cannot remove it: {e}",
                        escape(&self.path.to_string_lossy())
                    );
                }
            }
            Ok(_) => log::warn!(
                "control socket {}: replaced by another file; not removed",
                escape(&self.path.to_string_lossy())
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => log::warn!(
                "control socket {}: {e}",
                escape(&self.path.to_string_lossy())
            ),
        }
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), SocketError> {
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|e| io_error(path, e))
}

/// Creates the socket's directory if missing and checks it (module docs).
pub fn prepare_parent(dir: &Path, euid: u32) -> Result<(), SocketError> {
    match DirBuilder::new().mode(0o711).create(dir) {
        Ok(()) => set_mode(dir, 0o711)?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(dir, e)),
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| io_error(dir, e))?;
    check_parent(dir, &meta, euid)
}

/// The directory checks: a directory, owned by `euid`, not writable by
/// group or others.
pub fn check_parent(dir: &Path, meta: &Metadata, euid: u32) -> Result<(), SocketError> {
    if !meta.file_type().is_dir() {
        return Err(SocketError::ParentNotADirectory(dir.to_path_buf()));
    }
    if meta.uid() != euid {
        return Err(SocketError::ParentOwner {
            path: dir.to_path_buf(),
            owner: meta.uid(),
            expected: euid,
        });
    }
    if meta.mode() & 0o022 != 0 {
        return Err(SocketError::ParentWritable {
            path: dir.to_path_buf(),
            mode: meta.mode() & 0o7777,
        });
    }
    Ok(())
}

/// Removes a stale socket at `path`; refuses anything else (module docs).
fn clear_stale(path: &Path) -> Result<(), SocketError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(path, e)),
    };
    if meta.file_type().is_symlink() {
        return Err(SocketError::Symlink(path.to_path_buf()));
    }
    if !meta.file_type().is_socket() {
        return Err(SocketError::NotASocket(path.to_path_buf()));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(SocketError::InUse(path.to_path_buf())),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            fs::remove_file(path).map_err(|e| io_error(path, e))?;
            log::info!(
                "control socket {}: removed the stale socket of a previous run",
                escape(&path.to_string_lossy())
            );
            Ok(())
        }
        Err(e) => Err(io_error(path, e)),
    }
}

#[cfg(test)]
mod tests;
