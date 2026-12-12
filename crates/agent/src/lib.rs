//! The agent daemon as a library: the event pipeline and the daemon's
//! startup and shutdown. The binary (`main.rs`) only calls
//! [`daemon::main`].
//!
//! # Modules
//!
//! - [`queue`]: the one bounded queue between sensors and the consumer,
//!   with the priority drop policy and its counters.
//! - [`runner`]: one thread per sensor, the stop signal, failure
//!   recording, [`runner::MAX_POLL_TIMEOUT`].
//! - [`stage`]: the consumer thread, which stamps events and hands them to
//!   a [`stage::Consumer`].
//! - [`pipeline`]: the three together, start and bounded shutdown,
//!   counters for `ctl status`.
//! - [`identity`]: boot id and the persisted host id.
//! - [`config_file`]: reading `agent.toml` with owner and mode checks.
//! - [`logger`]: single-line records on stderr with sd-daemon priorities.
//! - [`control`]: the control socket: socket file, peer credentials and
//!   roles.
//! - [`daemon`]: command line, signals, exit codes.
//!
//! # Threads, not async
//!
//! The pipeline uses OS threads, a mutex and condition variables, and no
//! async runtime. The tokio runtime OVERVIEW.md plans for I/O (control
//! socket, outputs, timers) arrives with the first task that needs it
//! (P1.4.4); it attaches through [`stage::Consumer`] and
//! [`pipeline::PipelineStats`], which work from either world.
#![warn(missing_docs)]

pub mod config_file;
pub mod control;
pub mod daemon;
pub mod identity;
pub mod logger;
pub mod pipeline;
pub mod queue;
pub mod runner;
pub mod stage;

#[cfg(test)]
mod test_support;
