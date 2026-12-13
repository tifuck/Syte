//! The `sd_notify` protocol without libsystemd.
//!
//! # Protocol
//!
//! sd_notify(3), section "Notes"
//! (<https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html>):
//! a message is one datagram whose payload is newline-separated
//! `NAME=value` assignments, sent to the `AF_UNIX` socket named by the
//! `NOTIFY_SOCKET` environment variable. A value starting with `/` is a
//! path; a value starting with `@` is a Linux abstract-namespace name
//! (the `@` stands for the leading NUL byte). The same page, subsection
//! "Standalone Implementations", describes this reimplementation without
//! external dependencies. The service manager reads the sender's
//! credentials from the socket itself (`SO_PASSCRED` on its side), so a
//! plain datagram from any thread of the main process is enough for
//! `NotifyAccess=main`.
//!
//! Here: `std::os::unix::net::UnixDatagram`, unbound, one per message,
//! sent with `send_to_addr` to a `SocketAddr` made with `from_pathname`
//! or `from_abstract_name` (`std::os::linux::net::SocketAddrExt`, stable
//! since Rust 1.70). No `unsafe`, no new dependency. The socket is
//! close-on-exec (std's default) and the send has a timeout
//! ([`SEND_TIMEOUT`]), so a stuck service manager cannot block a thread
//! for long. `vsock:` addresses (for virtual machine managers) are not
//! supported; such a value is logged once and ignored.
//!
//! # Failure never stops the agent
//!
//! Without `NOTIFY_SOCKET` every call does nothing. A value that is not a
//! usable address, or a send that fails, is logged once at warn level;
//! the agent keeps running. Under `Type=notify` a lost `READY=1` makes
//! systemd fail the start after `TimeoutStartSec=`, and lost keep-alives
//! make the watchdog restart the agent: the service manager notices,
//! the agent does not need to.
//!
//! # The environment variable stays
//!
//! libsystemd can unset `NOTIFY_SOCKET` after use; std's `remove_var` is
//! `unsafe` in edition 2024 (other threads may read the environment), so
//! the agent leaves it. Child processes the agent starts later (the
//! scanner, P6.3.2) inherit it and could send messages to the same
//! socket; the unit's `NotifyAccess=main` makes systemd ignore messages
//! from any process but the main one, so they cannot report readiness
//! or feed the watchdog. A task that spawns children may still clear the
//! variable for them with `Command::env_remove`, which is safe.

use std::ffi::OsStr;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The environment variable that names the service manager's socket.
pub const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

/// The longest one notification may block.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Sends notifications to the service manager, or nothing outside one.
#[derive(Debug)]
pub struct Notifier {
    target: Option<SocketAddr>,
    warned: AtomicBool,
}

impl Notifier {
    /// The notifier for `NOTIFY_SOCKET` of this process.
    pub fn from_env() -> Self {
        Self::new(std::env::var_os(NOTIFY_SOCKET).as_deref())
    }

    /// The notifier for a `NOTIFY_SOCKET` value; `None` sends nothing.
    pub fn new(value: Option<&OsStr>) -> Self {
        let target = value.and_then(|value| {
            address(value)
                .map_err(|e| log::warn!("{NOTIFY_SOCKET}: {e}; no service notifications"))
                .ok()
        });
        Self {
            target,
            warned: AtomicBool::new(false),
        }
    }

    /// Whether messages go anywhere.
    pub fn is_enabled(&self) -> bool {
        self.target.is_some()
    }

    /// `READY=1` with `status` as the status text.
    pub fn ready(&self, status: &str) {
        self.notify(&format!("READY=1\nSTATUS={}", one_line(status)));
    }

    /// `RELOADING=1` with `MONOTONIC_USEC=` (now, on `CLOCK_MONOTONIC`)
    /// and `status` as the status text: a reload begins. The service
    /// manager shows the unit as reloading until the next `READY=1`
    /// ([`ready`](Self::ready)), which must follow. `RELOADING=1` exists
    /// since systemd 217; `MONOTONIC_USEC=` since 253, and older versions
    /// ignore the unknown assignment (sd_notify(3)).
    pub fn reloading(&self, status: &str) {
        self.notify(&reloading_message(monotonic_usec(), status));
    }

    /// `STOPPING=1` with `status` as the status text.
    pub fn stopping(&self, status: &str) {
        self.notify(&format!("STOPPING=1\nSTATUS={}", one_line(status)));
    }

    /// A watchdog keep-alive, `WATCHDOG=1`.
    pub fn watchdog(&self) {
        self.notify("WATCHDOG=1");
    }

    /// A new status text (`systemctl status` shows it).
    pub fn status(&self, status: &str) {
        self.notify(&format!("STATUS={}", one_line(status)));
    }

    /// Sends `message`; logs the first failure at warn level.
    fn notify(&self, message: &str) {
        if let Err(e) = self.send(message)
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            log::warn!("service notification failed: {e}; further failures are not logged");
        }
    }

    /// Sends `message` as one datagram; does nothing without a target.
    fn send(&self, message: &str) -> io::Result<()> {
        let Some(target) = &self.target else {
            return Ok(());
        };
        let socket = UnixDatagram::unbound()?;
        socket.set_write_timeout(Some(SEND_TIMEOUT))?;
        let sent = socket.send_to_addr(message.as_bytes(), target)?;
        if sent == message.len() {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::WriteZero, "short datagram"))
        }
    }
}

/// The socket address of a `NOTIFY_SOCKET` value.
fn address(value: &OsStr) -> Result<SocketAddr, String> {
    let bytes = value.as_bytes();
    let shown = || crate::logger::escape(&value.to_string_lossy());
    let made = match bytes.split_first() {
        Some((b'/', _)) => SocketAddr::from_pathname(Path::new(value)),
        Some((b'@', name)) => SocketAddr::from_abstract_name(name),
        _ => {
            return Err(format!(
                "{} is neither a path nor an abstract socket name (@...); not supported",
                shown()
            ));
        }
    };
    made.map_err(|e| format!("{}: {e}", shown()))
}

/// The message of [`Notifier::reloading`] at `usec` microseconds.
fn reloading_message(usec: u64, status: &str) -> String {
    format!(
        "RELOADING=1\nMONOTONIC_USEC={usec}\nSTATUS={}",
        one_line(status)
    )
}

/// `CLOCK_MONOTONIC` now, in microseconds.
fn monotonic_usec() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(now.tv_sec).unwrap_or(0);
    let micros = u64::try_from(now.tv_nsec).unwrap_or(0) / 1000;
    secs.saturating_mul(1_000_000).saturating_add(micros)
}

/// `text` with line breaks replaced, so it stays one assignment.
fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests;
