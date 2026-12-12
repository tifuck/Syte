//! Shared types: event envelope and payloads, process key, control-socket
//! messages, configuration, ids and errors. No I/O.
//!
//! The crate reads no clocks, files or random sources. Ids and timestamps
//! are built from values the sensors and the agent supply, and nothing here
//! is specific to one operating system.
//!
//! # Events
//!
//! An event is an [`Envelope<P>`](Envelope): the header (`event_id`,
//! `boot_id`, `host_id`, `ts_mono_ns`, `ts_wall`), the process it is about
//! ([`ProcessRef`], holding a [`ProcessKey`]) and a payload `P`. The kind
//! is not stored: [`Envelope::kind`] asks the payload through [`Payload`], so
//! kind and payload cannot disagree. P1.2.2 adds the payload types without
//! changing the envelope. [`EventKey`] (boot id plus event id) identifies
//! an event across agent restarts.
//!
//! # Wire form (JSON)
//!
//! - Every `u64` (event id, nanosecond timestamps, process start time) is a
//!   decimal string, because JSON numbers above 2^53 lose precision in many
//!   consumers. Decoding accepts only the canonical form.
//! - `ts_wall` is nanoseconds since the Unix epoch, also as a decimal
//!   string; its `Display` form is RFC 3339 UTC.
//! - Host and boot ids are lowercase hyphenated UUID strings.
//! - Event kinds are dotted names such as `process.exec` ([`EventKind`]).
//! - A pid is a JSON number (it fits in 32 bits).
//!
//! Decoding is of untrusted input: malformed values are errors, never
//! panics.
#![warn(missing_docs)]

mod bounded;
mod error;
mod event;
mod identity;
mod ids;
mod kind;
pub mod limits;
mod payload;
mod time;
mod wire;

pub use bounded::{ArgText, Argv, EnvText, List, NameText, PathText, Text, TitleText};
pub use error::ParseError;
pub use event::{Envelope, Payload, ProcessRef};
pub use identity::{FileId, GroupId, User, UserId};
pub use ids::{BootId, EventId, EventKey, HostId, ProcessKey};
pub use kind::EventKind;
pub use payload::{
    Alert, Category, Confidence, Evidence, FileEvidence, ProcessEvidence, Severity, TechniqueId,
};
pub use payload::{
    AuthEvent, AuthService, BpfLoad, Capabilities, Connection, Container, CredChange, Credentials,
    Direction, Exec, ExecEnv, Exit, FileEvent, FileMeta, FileRename, Fileless, Fork, KernelModule,
    KexecLoad, MemfdCreate, Mount, OtherName, Outcome, ProcessAccess, ProcessSnapshot, Promisc,
    Protocol, RawSocket, Rename, SensitiveRead, Sha256, SocketFamily, Stdio, StdioKind,
};
pub use time::{MonoTime, WallTime};
