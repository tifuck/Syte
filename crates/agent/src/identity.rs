//! The agent's identities: the boot id, new for every start, and the host
//! id, kept in the state directory.
//!
//! # Random bytes
//!
//! Both ids are 16 bytes from the kernel's `getrandom(2)` (through
//! `rustix`, already a dependency of the workspace, without `unsafe` here).
//! Without flags it blocks only until the kernel's random pool is
//! initialised, early in boot, so an id is never made from a weak pool.
//! Each id gets the version and variant bits of a random UUID (RFC 9562,
//! version 4), so tools read it as one.
//!
//! # The host id file
//!
//! `<agent.state_dir>/host-id`: the id as a lowercase hyphenated UUID and a
//! newline. Same rule as the store (`crates/store`, `prepare`): the state
//! directory is created if missing (last component only, mode `0700`) and
//! must be a directory owned by the effective uid with no permission bit
//! for group or others; the file must be a regular file (a symlink is not
//! followed), owned by the effective uid, with no permission bit for group
//! or others. Anything else is an error, never repaired.
//!
//! Creation is atomic: the id is written to `host-id.tmp` (created with
//! `O_EXCL`, mode `0600`), synced, then hard-linked to `host-id`, which
//! fails if `host-id` already exists, so a reader sees no file or a
//! complete one and an existing id is never replaced. A leftover
//! `host-id.tmp` from a crash is removed first.
//!
//! An existing file that cannot be read, has the wrong owner or mode, or
//! does not hold a valid id stops the start with an error naming the
//! file. The agent does not mint a new id silently: the host id ties this
//! host's alerts and events together across restarts, and a silent new
//! identity would split that history and could hide tampering. An
//! administrator who wants a new id removes the file.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use antimalware_common::{BootId, HostId};
use rustix::fs::{Mode, OFlags};

/// The host id file's name in the state directory.
pub const HOST_ID_FILE: &str = "host-id";

/// The temporary file the host id is written to before it is linked.
const HOST_ID_TMP: &str = "host-id.tmp";

/// The most bytes read from the host id file: a UUID, a newline and room
/// to notice extra content.
const HOST_ID_MAX_BYTES: u64 = 64;

/// Why an identity could not be loaded or made.
#[derive(Debug)]
pub enum IdentityError {
    /// A system call failed on this path.
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The state directory path is not a directory.
    NotADirectory(PathBuf),
    /// The host id path is not a regular file (or is a symlink).
    NotAFile(PathBuf),
    /// Owned by another user than the agent's effective uid.
    Owner {
        /// The path.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// The effective uid.
        expected: u32,
    },
    /// Group or others have a permission bit.
    Permissions {
        /// The path.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The host id file does not hold one UUID and a newline.
    Malformed(PathBuf),
    /// The kernel random source failed.
    Random(io::Error),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::NotADirectory(path) => write!(f, "{}: not a directory", path.display()),
            Self::NotAFile(path) => write!(
                f,
                "{}: not a regular file (symlinks are not followed)",
                path.display()
            ),
            Self::Owner {
                path,
                owner,
                expected,
            } => write!(
                f,
                "{}: owned by uid {owner}, expected uid {expected}",
                path.display()
            ),
            Self::Permissions { path, mode } => write!(
                f,
                "{}: mode {mode:04o} gives group or others access, expected none",
                path.display()
            ),
            Self::Malformed(path) => write!(
                f,
                "{}: not a valid host id; remove the file to make a new one",
                path.display()
            ),
            Self::Random(source) => write!(f, "kernel random source: {source}"),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::Random(source) => Some(source),
            _ => None,
        }
    }
}

fn io_error(path: &Path, source: io::Error) -> IdentityError {
    IdentityError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// 16 random bytes from the kernel, with the bits of a version 4 UUID.
fn random_uuid() -> Result<[u8; 16], IdentityError> {
    let mut bytes = [0u8; 16];
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match rustix::rand::getrandom(rest, rustix::rand::GetRandomFlags::empty()) {
            Ok(n) => filled += n,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(IdentityError::Random(e.into())),
        }
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(bytes)
}

/// A new boot id for this start.
pub fn new_boot_id() -> Result<BootId, IdentityError> {
    random_uuid().map(BootId::from_bytes)
}

/// Creates the state directory if missing and checks it (module docs).
pub fn prepare_state_dir(dir: &Path) -> Result<(), IdentityError> {
    let euid = rustix::process::geteuid().as_raw();
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| io_error(dir, e))?
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(dir, e)),
    }
    let meta = fs::metadata(dir).map_err(|e| io_error(dir, e))?;
    if !meta.is_dir() {
        return Err(IdentityError::NotADirectory(dir.to_path_buf()));
    }
    check_access(dir, &meta, euid)
}

/// Checks owner and mode: owned by `euid`, no bit for group or others.
pub(crate) fn check_access(path: &Path, meta: &Metadata, euid: u32) -> Result<(), IdentityError> {
    if meta.uid() != euid {
        return Err(IdentityError::Owner {
            path: path.to_path_buf(),
            owner: meta.uid(),
            expected: euid,
        });
    }
    if meta.mode() & 0o077 != 0 {
        return Err(IdentityError::Permissions {
            path: path.to_path_buf(),
            mode: meta.mode() & 0o7777,
        });
    }
    Ok(())
}

/// The host id from `<state_dir>/host-id`, made and stored first if the
/// file does not exist. Prepares the state directory.
pub fn load_or_create_host_id(state_dir: &Path) -> Result<HostId, IdentityError> {
    prepare_state_dir(state_dir)?;
    let path = state_dir.join(HOST_ID_FILE);
    match read_host_id(&path) {
        Err(IdentityError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {}
        other => return other,
    }
    let id = HostId::from_bytes(random_uuid()?);
    let tmp = state_dir.join(HOST_ID_TMP);
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(io_error(&tmp, e)),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io_error(&tmp, e))?;
    let written = file
        .set_permissions(Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(format!("{id}\n").as_bytes()))
        .and_then(|()| file.sync_all());
    drop(file);
    let linked = written.and_then(|()| fs::hard_link(&tmp, &path));
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            File::open(state_dir)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| io_error(state_dir, e))?;
            log::info!("made a new host id {id} in {}", path.display());
            Ok(id)
        }
        // Another writer stored an id first: use that one.
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read_host_id(&path),
        Err(e) => Err(io_error(&path, e)),
    }
}

/// Reads and checks an existing host id file.
fn read_host_id(path: &Path) -> Result<HostId, IdentityError> {
    let euid = rustix::process::geteuid().as_raw();
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = rustix::fs::open(path, flags | OFlags::NONBLOCK, Mode::empty()).map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            IdentityError::NotAFile(path.to_path_buf())
        } else {
            io_error(path, e.into())
        }
    })?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| io_error(path, e))?;
    if !meta.file_type().is_file() {
        return Err(IdentityError::NotAFile(path.to_path_buf()));
    }
    check_access(path, &meta, euid)?;
    let mut text = String::new();
    file.take(HOST_ID_MAX_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| match e.kind() {
            ErrorKind::InvalidData => IdentityError::Malformed(path.to_path_buf()),
            _ => io_error(path, e),
        })?;
    text.strip_suffix('\n')
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| IdentityError::Malformed(path.to_path_buf()))
}

#[cfg(test)]
mod tests;
