//! Shared types: event envelope and payloads, process key, control-socket
//! messages, configuration, ids and errors. No I/O.
#![warn(missing_docs)]

mod error;
mod ids;
mod wire;

pub use error::ParseError;
pub use ids::{BootId, EventId, EventKey, HostId, ProcessKey};
