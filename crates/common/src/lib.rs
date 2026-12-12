//! Shared types: event envelope and payloads, process key, control-socket
//! messages, configuration, ids and errors. No I/O.
#![warn(missing_docs)]

mod error;
mod event;
mod ids;
mod kind;
mod time;
mod wire;

pub use error::ParseError;
pub use event::{Envelope, Payload, ProcessRef};
pub use ids::{BootId, EventId, EventKey, HostId, ProcessKey};
pub use kind::EventKind;
pub use time::{MonoTime, WallTime};
