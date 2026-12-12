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
//! kind and payload cannot disagree. [`EventKey`] (boot id plus event id)
//! identifies an event across agent restarts.
//!
//! [`Event`] is an envelope with an [`EventPayload`]: one variant per
//! [`EventKind`], each a struct from the process, file, network, auth,
//! kernel or alert domain. The process reference carries a shared
//! [`ProcessSnapshot`] (parent, name, exe, credentials, tty, login origin,
//! container); exec-only facts such as argv are in the [`Exec`] payload.
//!
//! # Values from the monitored system
//!
//! Paths, names and command lines are hostile input. They are [`Text`],
//! [`Argv`] and [`List`] values: bounded by the limits in [`limits`],
//! truncated and flagged when longer, with exact bytes kept (non-UTF-8 as
//! hex). Files and users are named by the opaque [`FileId`], [`UserId`] and
//! [`GroupId`], never by raw inode numbers or uids.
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
//! - A pid is a JSON number (it fits in 32 bits); so are other integers
//!   of 32 bits or less.
//! - User and group ids are strings, so other platforms' ids fit later.
//! - In payloads, an optional field that is not known is omitted; decoding
//!   treats a missing optional field and `null` alike. Lists are always
//!   written. The envelope's own fields, including `proc`, are always
//!   written (`proc` as `null` when absent).
//! - Closed enums (severity, confidence, category and others) reject
//!   unknown names, so a reader older than the writer skips that one event,
//!   as for an unknown kind. Open enums (`Protocol`, `AuthService`) keep an
//!   unknown name in an `Other` variant.
//!
//! Decoding is of untrusted input: malformed values are errors, never
//! panics.
#![warn(missing_docs)]

mod bounded;
mod control;
mod error;
mod event;
mod identity;
mod ids;
mod kind;
pub mod limits;
mod line;
mod payload;
mod time;
mod wire;

pub use bounded::{ArgText, Argv, EnvText, List, MessageText, NameText, PathText, Text, TitleText};
pub use control::{
    AlertItem, AlertsGetParams, AlertsListParams, AlertsTailParams, Capability, Counter, Cursor,
    End, EndReason, ErrorBody, ErrorCode, EventsTailParams, Ident, KindFilter, Lost, PageSize,
    Reply, Request, RequestError, RequestLine, RequestType, Response, ResponseLine, Role,
    SensorStatus, Status, StatusParams,
};
pub use error::{LineError, ParseError};
pub use event::{Envelope, Payload, ProcessRef};
pub use identity::{FileId, GroupId, User, UserId};
pub use ids::{BootId, EventId, EventKey, HostId, ProcessKey, RequestId};
pub use kind::EventKind;
pub use line::{
    Decoded, LineSplitter, SCHEMA_VERSION, SkipReason, Skipped, decode_event_line,
    encode_event_line,
};
pub use payload::{
    Alert, Category, Confidence, Evidence, FileEvidence, ProcessEvidence, Severity, TechniqueId,
};
pub use payload::{
    AuthEvent, AuthService, BpfLoad, Capabilities, Connection, Container, CredChange, Credentials,
    Direction, Exec, ExecEnv, Exit, FileEvent, FileMeta, FileRename, Fileless, Fork, KernelModule,
    KexecLoad, MemfdCreate, Mount, OtherName, Outcome, ProcessAccess, ProcessSnapshot, Promisc,
    Protocol, RawSocket, Rename, SensitiveRead, Sha256, SocketFamily, Stdio, StdioKind,
};
pub use payload::{Event, EventPayload};
pub use time::{MonoTime, WallTime};
