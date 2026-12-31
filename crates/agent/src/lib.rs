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
//! - [`alerts`]: the `alerts` thread, sole owner of the store, and the
//!   bounded paths to it from the consumer and the control thread.
//! - [`pipeline`]: the three together, start and bounded shutdown,
//!   counters for `ctl status`.
//! - [`sensors`]: the sensors this build runs (the process sensor when
//!   its eBPF program is embedded) and their counters.
//! - [`network`]: opt-in socket evidence, traffic windows and live-only taps.
//! - [`identity`]: boot id and the persisted host id.
//! - [`probe`]: startup probes of kernel state: the initial pid and time
//!   namespaces.
//! - [`logger`]: single-line records on stderr with sd-daemon priorities.
//! - [`reload`]: configuration reload on SIGHUP, the shared running
//!   configuration and rule set and their counters.
//! - [`rules`]: the rule loader: the packaged pack and `rules.d` read
//!   without following symlinks, verified and built into a rule set.
//! - [`control`]: the control socket: socket file, peer credentials and
//!   roles, the `events.tail` tap, the `control` thread.
//! - [`policy`]: local policy changes from the control socket
//!   (`rules.set`, `rules.reset`, `config.reload`), run on the main
//!   thread.
//! - [`service`]: systemd readiness, stopping and watchdog notifications.
//! - [`daemon`]: command line, signals, exit codes.
//!
//! # Threads, not async
//!
//! The pipeline uses OS threads, a mutex and condition variables; the
//! control socket one thread with a `poll(2)` loop. No async runtime
//! (ADR-0020). The control thread reads the pipeline through
//! [`pipeline::PipelineStats`] and is fed events by an observer on the
//! consumer stage ([`stage::Observer`]).
#![warn(missing_docs)]

pub mod alerts;
pub mod control;
pub mod daemon;
pub mod identity;
pub mod logger;
pub mod network;
pub mod network_sources;
pub mod pipeline;
pub mod policy;
pub mod probe;
pub mod queue;
pub mod reload;
pub mod rules;
pub mod runner;
pub mod sensors;
pub mod service;
pub mod stage;

// Sensor, consumer and control-thread panics are caught at their thread
// boundary (`runner`, `stage`, `control::server`); with `panic = "abort"`
// any of them would end the process instead. The root `Cargo.toml` states
// `panic = "unwind"` for release builds; this stops a build that changes it.
#[cfg(panic = "abort")]
compile_error!("the agent needs panic = \"unwind\": panics are caught at thread boundaries");

#[cfg(test)]
mod test_support;

#[cfg(all(feature = "test-hooks", debug_assertions))]
pub mod test_hooks;

/// Stand-in for the test hooks in every other build: no mock sensor, the
/// production limits (`test_hooks` module docs).
#[cfg(not(all(feature = "test-hooks", debug_assertions)))]
mod test_hooks {
    use syte_common::Sensor;

    use crate::control::Limits;
    use crate::control::scan::ScanBounds;

    pub fn sensors() -> Vec<Box<dyn Sensor>> {
        Vec::new()
    }

    pub fn control_limits(limits: Limits) -> Limits {
        limits
    }

    pub fn scan_bounds(bounds: ScanBounds) -> ScanBounds {
        bounds
    }
}
