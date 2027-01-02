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
//! # Platform scope
//!
//! Identities are platform-neutral: a process is a [`ProcessKey`], a file a
//! [`FileId`], a user a [`UserId`] plus a display name. Rules, the store and
//! the response side use only these: [`ProcessSnapshot::effective_user`]
//! names the user a process acts as and [`UserId::is_superuser`] says
//! whether that is the superuser, without reading platform credentials.
//! Facts that exist on some platforms only are optional fields whose docs
//! name their scope; a sensor of another platform leaves them empty:
//!
//! - POSIX: [`Credentials`] (the eight POSIX ids), the kernel session id
//!   and tty of [`ProcessSnapshot`], the exit signal, the mode and group
//!   of [`FileMeta`] (its size and times are on every platform).
//! - Linux: [`Capabilities`], the cgroup id, the loader variables in
//!   [`ExecEnv`], the [`Fileless`] values, [`SocketFamily::Packet`], and the
//!   kinds `process.memfd_create`, `kernel.bpf_load` and
//!   `kernel.kexec_load`.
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
//!
//! # JSON lines
//!
//! Events in files and every control-socket message travel as JSON lines:
//! one compact JSON object per line, ended by `\n`, of the form
//! `{"v":1,"id":"<request id>","type":"<name>","body":{...}}` (`id` only
//! on the socket). Encoders write exactly one line and escape every
//! character that could break it; decoders take one line as bytes and
//! enforce [`limits::LINE_MAX_BYTES`] (agent lines, files) or
//! [`limits::REQUEST_LINE_MAX_BYTES`] (requests). [`LineSplitter`] cuts a
//! byte stream into lines without unbounded buffering.
//!
//! - `v` is [`SCHEMA_VERSION`], on every line, so files written across
//!   upgrades stay readable line by line. A reader decodes only the
//!   versions it was built for; [`SCHEMA_VERSION`] states the rule and
//!   what counts as an additive or a breaking change.
//! - A well-formed line a reader cannot interpret (unknown `type`, unknown
//!   event kind, closed-enum value it does not know) decodes to
//!   [`Decoded::Skipped`]: count it and read on. A malformed line or one of
//!   another version is a [`LineError`].
//! - Event files: [`encode_event_line`] and [`decode_event_line`].
//! - Control socket: [`RequestLine`] from clients, [`ResponseLine`] from
//!   the agent (next section).
//!
//! # Control socket
//!
//! `type` names the body, as `kind` names the payload of an event; `body`
//! is always an object, `{}` when empty. A client sends [`RequestLine`]s;
//! the agent sends [`ResponseLine`]s, never more than one event per line.
//!
//! ## Conversation
//!
//! - The agent answers each request with one or more lines that carry the
//!   request's `id` ([`Reply`] says which). Requests on one connection are
//!   answered in the order they arrive, one after the other, never
//!   interleaved; a client may send several before reading (pipelining)
//!   and gives each its own id.
//! - A subscription (`events.tail`, `alerts.tail`) takes the connection
//!   over: it is the last request a client sends on that connection. The
//!   agent answers the requests before it, then streams until the client
//!   closes the connection or the agent sends `end`; it discards anything
//!   else the client sends. One subscription per connection; a client opens
//!   another connection for other requests.
//! - Stream lines: `subscribed` ([`Subscribed`]) comes first, once the
//!   subscription is live, and says from where (for events, the first event
//!   id the stream may carry); `lost` says how many items were dropped for
//!   this client because it read too slowly, and the stream goes on; `end`
//!   closes a stream, with a reason (`complete`, `too_slow` when the agent
//!   dropped the subscriber, `shutdown`). A refused subscription gets one
//!   `error` line and no `subscribed`.
//! - Errors: a request the agent cannot serve gets one `error` line with the
//!   request's id and a stable [`ErrorCode`]; the connection stays usable.
//!   `unavailable` means this agent cannot serve the request (do not
//!   retry), `busy` a transient limit (retry later), `internal` an
//!   unexpected failure. [`RequestError::response`] builds the line for
//!   lines that do not decode.
//! - Lines without an `id` are [`ConnectionError`]s only: a line without a
//!   readable header or id, or over the limit (`malformed`), and a
//!   connection over the agent's limit (`busy`). The agent closes the
//!   connection after one; a client that pipelined requests knows that
//!   those not answered before it were not served.
//! - [`SharedBody`] encodes one event or alert once for the lines of any
//!   number of requests, each with its [`LineHead`].
//!
//! ## Roles
//!
//! Each request type has a [`Role`] ([`RequestType::role`]); the agent
//! checks it against the peer credentials of the connection for every
//! request (P1.4.4) and answers `permission_denied` otherwise. Changes,
//! privileged scans and manual actions (including previews) require
//! [`Role::Change`]. A `respond` request selects an alert and an action,
//! never a target or actor. Without a preview token it can only preview.
//!
//! ## Untrusted input
//!
//! Any local process that can open the socket can send requests: every
//! field is bounded ([`limits`]), request bodies reject unknown fields (an
//! ignored parameter could change what a request does), and decoding never
//! panics. No schema type is recursive; serde_json skips unknown values
//! without recursion and stops typed nesting at 128 levels. Bodies the agent sends ignore unknown fields, as
//! events do. Text in responses comes from the monitored system: a client
//! must escape control characters before it prints any of it to a terminal.
//!
//! # Configuration
//!
//! [`Config`] is `agent.toml`: TOML, one section per component, every key
//! with a default, unknown keys an error. [`Config::from_toml_str`] parses
//! and validates the text; reading the file is the agent's job. [`RELOAD`]
//! says which keys a reload applies and which need a restart. The
//! module docs of `config.rs` give the conventions every key follows and
//! what a reader of the file must check.
//!
//! # Updates
//!
//! [`update`] verifies minisign-signed release manifests and decides
//! whether a release may replace the installed version; `syte-ctl
//! update` fetches and installs (docs/architecture/UPDATES.md).
#![warn(missing_docs)]

mod bounded;
mod config;
mod control;
mod coverage;
mod error;
mod event;
mod heap;
mod identity;
mod ids;
mod kind;
pub mod limits;
mod line;
mod network;
mod payload;
mod provenance;
mod response;
mod sensor;
mod time;
pub mod update;
mod wire;

pub use bounded::{ArgText, Argv, EnvText, List, MessageText, NameText, PathText, Text, TitleText};
pub use config::{
    AbsPath, AgentConfig, AlertRetentionMs, AuditRetentionMs, BaseUrl, CONFIG_PATH, Change,
    ClientBufferBytes, Config, ConfigError, ControlConfig, GroupName, KeyReload, LogLevel, NAME,
    NetworkHistoryMs, PipelineConfig, PublicKeys, QueueBytes, QueueCapacity, RELOAD, Reload,
    RepoName, ResponseConfig, RulesConfig, SECRET_VALUE, SOCKET_PATH, SocketPath, StoreConfig,
    StoreMaxBytes, UpdatesConfig, ValueError,
};
pub use control::{
    ACTIONS_PAGE_SIZE, ALLOWLIST_PAGE_SIZE, AckCondition, Acknowledged, ActionAllowlist, ActionRow,
    ActionsPage, ActorKind, AlertAudit, AlertHistory, AlertItem, AlertState, AlertsAckParams,
    AlertsGetParams, AlertsListParams, AlertsTailParams, AllowlistAddParams, AllowlistChanged,
    AllowlistPage, AllowlistRemoveParams, AllowlistRow, AuditAction, Capability,
    ConfigReloadParams, ConfigShowParams, ConnectionError, Counter, Coverage, CoverageCheck,
    Cursor, DeliveryHealth, End, EndReason, ErrorBody, ErrorCode, EventsTailParams,
    INCIDENT_ALERTS_MAX, INCIDENTS_PAGE_SIZE, Ident, IncidentClosed, IncidentDetail, IncidentRow,
    IncidentsListParams, IncidentsPage, IncidentsShowParams, KindFilter, LineHead, Lost,
    MonitorSettings, OBSERVATION_PROCESSES_MAX, OBSERVATION_SOCKETS_MAX, ObservationGaps,
    ObservationSample, ObservationsParams, ObservedExecutable, ObservedProcess, ObservedSocket,
    ObservedTcpState, PageSize, PolicyChanged, ProcessInfo, ProcessList, ProcessesListParams,
    PublicConfig, RULE_PAGE_SIZE, RecordsParams, Reply, Request, RequestError, RequestLine,
    RequestType, RespondParams, RespondResult, Response, ResponseLine, Role, RuleHealth, RuleInfo,
    RuleList, RuleOverrides, RulePack, RuleSource, RuleStatus, RulesListParams, RulesResetParams,
    RulesSetParams, SCAN_MATCHES_MAX, ScanFile, ScanParams, ScanSummary, SensorStatus, SharedBody,
    Status, StatusParams, Subscribed, TcpFlow, UdpObservation,
};
pub use coverage::{CheckHistory, CheckScope, CheckTimes, WatchAges};
pub use error::{LineError, ParseError};
pub use event::{Envelope, Payload, ProcessRef};
pub use identity::{FileId, GroupId, User, UserId};
pub use ids::{BootId, EventId, EventKey, HostId, ProcessKey, RequestId};
pub use kind::{EventKind, Priority};
pub use line::{
    Decoded, LineSplitter, SCHEMA_VERSION, SkipReason, Skipped, decode_event_line,
    encode_event_line,
};
pub use network::{
    ActivityKind, ByteSource, DnsEvidence, NETWORK_ACTIVITY_NS, NETWORK_PAGE_SIZE, NetActor,
    NetPhase, NetworkActivity, NetworkCoverage, NetworkFact, NetworkGaps, NetworkPage,
    NetworkParams, NetworkRecord, PacketPeer, PacketWindow, PeerContext, PeerSource, SocketKey,
    Traffic, TrafficBucket, TrafficTotal,
};
pub use payload::{
    Alert, Category, Confidence, DedupeKey, Evidence, FileEvidence, KeyPart, ProcessEvidence,
    Severity, TechniqueId,
};
pub use payload::{
    AuthEvent, AuthService, BpfLoad, Capabilities, Connection, Container, CredChange, Credentials,
    Direction, Exec, ExecEnv, Exit, FileEvent, FileMeta, FileRename, Fileless, Fork, KernelModule,
    KexecLoad, MemfdCreate, Mount, OtherName, Outcome, ProcessAccess, ProcessSnapshot, Promisc,
    Protocol, RawSocket, Rename, SensitiveRead, Sha256, SocketFamily, Stdio, StdioKind,
};
pub use payload::{Event, EventPayload};
pub use provenance::{BinaryProvenance, Provenance};
pub use response::{
    Action, ActionExecutor, ActionKind, ActionOutcome, ActionRequest, Actor, Approval, FileTarget,
    Guard, IpTarget, ManualAction, ManualProcess, ManualReceipt, ManualTarget, Mode, ProcessTarget,
};
pub use sensor::{
    EventSink, EventStamper, SendError, Sensor, SensorContext, SensorCounters, SensorError,
    SensorEvent, StopSignal,
};
pub use time::{MonoTime, WallTime};
