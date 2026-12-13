//! Running as a systemd service (`packaging/antimalware-agent.service`):
//! readiness, stopping and watchdog notifications.
//!
//! # Modules
//!
//! - [`notify`]: the `sd_notify` protocol, one datagram per message to
//!   the socket in `NOTIFY_SOCKET`, with std only (no libsystemd, no
//!   `unsafe`).
//! - [`watchdog`]: `WATCHDOG_USEC`, the liveness check of the essential
//!   threads and the thread that sends `WATCHDOG=1` only while they all
//!   make progress.
//!
//! # What the daemon sends
//!
//! - `READY=1` (with a `STATUS=` line) once the pipeline and the control
//!   thread run: the same point as the [`READY`](crate::daemon::READY)
//!   log line. With `Type=notify`, `systemctl start` returns then, and
//!   units ordered after the agent start then.
//! - `WATCHDOG=1` from the watchdog thread, while every essential thread
//!   makes progress ([`watchdog`] module docs).
//! - `STOPPING=1` (with a `STATUS=` line) when the shutdown begins, after
//!   the watchdog thread has stopped.
//!
//! Outside systemd (`NOTIFY_SOCKET` unset: tests, development) nothing is
//! sent and no watchdog thread runs.

pub mod notify;
pub mod watchdog;
