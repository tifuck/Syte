//! The agent daemon as a library: the event pipeline (in progress, P1.4.2).
#![warn(missing_docs)]

pub mod identity;
pub mod pipeline;
pub mod queue;
pub mod runner;
pub mod stage;

#[cfg(test)]
mod test_support;
