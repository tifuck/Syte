//! Reading `agent.toml` from disk (the rules in `crates/common`,
//! `config.rs`, section "Reading the file").
//!
//! # Rule
//!
//! In this order:
//!
//! 1. Open the path read-only with `O_NOFOLLOW` (a symlink as the last
//!    component is refused; directories above it are followed),
//!    `O_NONBLOCK` (opening a FIFO does not hang) and `O_CLOEXEC`.
//! 2. Check the opened descriptor (`fstat`), not the path: a regular file,
//!    owned by the effective uid or by uid 0, with no write bit for group
//!    or others. Under systemd the agent runs as root, so this is "owned by
//!    root"; the effective uid is accepted so tests and `--check-config`
//!    run unprivileged on a user's own file.
//! 3. Read at most [`CONFIG_MAX_BYTES`] plus one byte; refuse a longer
//!    file, then text that is not UTF-8.
//! 4. Parse with [`Config::from_toml_str`].
//!
//! # A missing file
//!
//! At the default path ([`CONFIG_PATH`]) a missing file means the defaults,
//! the same as an empty file: the agent runs before a package installed
//! one. At a path given with `--config` it is an error: a path someone
//! typed should exist, and silently running on defaults would hide a typo.
//!
//! Errors name the path and the reason; a parse error is the
//! [`ConfigError`] text (key and line), never the file content.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use antimalware_common::limits::CONFIG_MAX_BYTES;
use antimalware_common::{CONFIG_PATH, Config, ConfigError};
use rustix::fs::{Mode, OFlags};

/// Where a configuration came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Read from the file.
    File,
    /// The default path had no file: the defaults.
    Defaults,
}

/// Why the configuration file was refused.
#[derive(Debug)]
pub enum LoadError {
    /// A system call failed (the file is missing at an explicit path,
    /// unreadable, and so on).
    Io(PathBuf, io::Error),
    /// The last path component is a symlink.
    Symlink(PathBuf),
    /// Not a regular file.
    NotAFile(PathBuf),
    /// Owned by a user other than the effective uid or root.
    Owner {
        /// The path.
        path: PathBuf,
        /// Its owner.
        owner: u32,
    },
    /// Writable by group or others.
    Permissions {
        /// The path.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// Larger than [`CONFIG_MAX_BYTES`].
    TooLarge(PathBuf),
    /// Not UTF-8.
    NotUtf8(PathBuf),
    /// Not a valid configuration.
    Invalid(PathBuf, ConfigError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |path: &PathBuf| crate::logger::escape(&path.to_string_lossy());
        match self {
            Self::Io(path, e) => write!(f, "{}: {e}", show(path)),
            Self::Symlink(path) => write!(f, "{}: is a symlink; not followed", show(path)),
            Self::NotAFile(path) => write!(f, "{}: not a regular file", show(path)),
            Self::Owner { path, owner } => write!(
                f,
                "{}: owned by uid {owner}; must be owned by root or the agent's user",
                show(path)
            ),
            Self::Permissions { path, mode } => write!(
                f,
                "{}: mode {mode:04o} is writable by group or others",
                show(path)
            ),
            Self::TooLarge(path) => {
                write!(f, "{}: larger than {CONFIG_MAX_BYTES} bytes", show(path))
            }
            Self::NotUtf8(path) => write!(f, "{}: not UTF-8 text", show(path)),
            Self::Invalid(path, e) => write!(f, "{}: {e}", show(path)),
        }
    }
}

impl std::error::Error for LoadError {}

/// Reads and checks the configuration at `path` (module docs). `explicit`:
/// the path was given on the command line, so a missing file is an error.
pub fn load(path: &Path, explicit: bool) -> Result<(Config, Origin), LoadError> {
    let euid = rustix::process::geteuid().as_raw();
    let missing_means_defaults = !explicit && path == Path::new(CONFIG_PATH);
    load_as(path, missing_means_defaults, euid)
}

/// [`load`], for the given effective uid.
fn load_as(
    path: &Path,
    missing_means_defaults: bool,
    euid: u32,
) -> Result<(Config, Origin), LoadError> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) if missing_means_defaults => {
            return Ok((Config::default(), Origin::Defaults));
        }
        Err(rustix::io::Errno::LOOP) => return Err(LoadError::Symlink(path.to_path_buf())),
        Err(e) => return Err(LoadError::Io(path.to_path_buf(), e.into())),
    };
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| LoadError::Io(path.to_path_buf(), e))?;
    check(
        path,
        meta.file_type().is_file(),
        meta.uid(),
        meta.mode(),
        euid,
    )?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(CONFIG_MAX_BYTES).unwrap_or(u64::MAX);
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| LoadError::Io(path.to_path_buf(), e))?;
    if bytes.len() > CONFIG_MAX_BYTES {
        return Err(LoadError::TooLarge(path.to_path_buf()));
    }
    let text = String::from_utf8(bytes).map_err(|_| LoadError::NotUtf8(path.to_path_buf()))?;
    let config =
        Config::from_toml_str(&text).map_err(|e| LoadError::Invalid(path.to_path_buf(), e))?;
    Ok((config, Origin::File))
}

/// The descriptor checks of the rule, step 2.
fn check(path: &Path, regular: bool, owner: u32, mode: u32, euid: u32) -> Result<(), LoadError> {
    if !regular {
        return Err(LoadError::NotAFile(path.to_path_buf()));
    }
    if owner != euid && owner != 0 {
        return Err(LoadError::Owner {
            path: path.to_path_buf(),
            owner,
        });
    }
    if mode & 0o022 != 0 {
        return Err(LoadError::Permissions {
            path: path.to_path_buf(),
            mode: mode & 0o7777,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
