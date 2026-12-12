//! Control-socket messages between the agent and its clients (`ctl`, the
//! session helper, the desktop app), as JSON lines.
//!
//! # Lines
//!
//! Every line is `{"v":1,"id":"<request id>","type":"<name>","body":{...}}`
//! (see [`SCHEMA_VERSION`](crate::SCHEMA_VERSION) for `v`). `type` names
//! the body, as `kind` names the payload of an event; `body` is always an
//! object, `{}` when empty. A client sends [`RequestLine`]s, at most
//! [`REQUEST_LINE_MAX_BYTES`] each; the agent sends [`ResponseLine`]s, at
//! most [`LINE_MAX_BYTES`] each and never more than one event per line.
//!
//! # Conversation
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
//! - Stream lines: `lost` says how many items were dropped for this client
//!   because it read too slowly, and the stream goes on; `end` closes a
//!   stream, with a reason (`complete`, `too_slow` when the agent dropped
//!   the subscriber, `shutdown`).
//! - Errors: a request the agent cannot serve gets one `error` line with the
//!   request's id and a stable [`ErrorCode`]; the connection stays usable.
//!   [`RequestError::response`] builds it for lines that do not decode. A
//!   line without a readable header is answered with `malformed` and no
//!   `id`, and the agent closes the connection.
//!
//! # Roles
//!
//! Each request type has a [`Role`] ([`RequestType::role`]); the agent
//! checks it against the peer credentials of the connection for every
//! request (P1.4.4) and answers `permission_denied` otherwise.
//!
//! # Untrusted input
//!
//! Any local process that can open the socket can send requests: every field
//! is bounded ([`limits`](crate::limits)), request bodies reject unknown
//! fields (an ignored parameter could change what a request does), and
//! decoding never panics. Bodies the agent sends ignore unknown fields, as
//! events do. Text in responses comes from the monitored system: a client
//! must escape control characters before it prints any of it to a terminal.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    CURSOR_MAX_BYTES, KIND_FILTER_MAX, LINE_MAX_BYTES, PAGE_MAX_ITEMS, REQUEST_LINE_MAX_BYTES,
    STATUS_CAPABILITIES_MAX, STATUS_COUNTERS_MAX, STATUS_SENSORS_MAX,
};
use crate::line::{
    self, Decoded, EVENT, EventBody, KindProbe, Line, SkipReason, Skipped, json_error, read_body,
    read_event_body, read_header,
};
use crate::payload::{is_name, open_enum};
use crate::{
    BootId, Event, EventKey, EventKind, HostId, LineError, List, MessageText, NameText, ParseError,
    RequestId, wire,
};

/// A machine-readable name chosen by the agent: a sensor, counter or
/// capability name such as `process` or `queue.engine.dropped`.
///
/// Invariants: 1 to [`OTHER_NAME_MAX_BYTES`](crate::limits::OTHER_NAME_MAX_BYTES)
/// bytes of lowercase ASCII letters, digits, `.`, `_` and `-`. Anything else
/// is [`ParseError::InvalidName`], also on decoding.
///
/// Wire form: the name as a JSON string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ident(Box<str>);

impl Ident {
    /// Checks and copies a name.
    pub fn new(name: &str) -> Result<Self, ParseError> {
        if is_name(name) {
            Ok(Self(name.into()))
        } else {
            Err(ParseError::InvalidName)
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Ident {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Ident {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a lowercase name", Self::new)
    }
}

/// A position in the agent's alert store, made by the agent and opaque to
/// clients: pass it back unchanged as `since`.
///
/// Invariants: 1 to [`CURSOR_MAX_BYTES`] bytes of printable ASCII without
/// spaces (`!` to `~`). Anything else is [`ParseError::InvalidCursor`], also
/// on decoding: a cut cursor would be another position.
///
/// Wire form: the cursor as a JSON string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cursor(Box<str>);

impl Cursor {
    /// Checks and copies a cursor.
    pub fn new(text: &str) -> Result<Self, ParseError> {
        let valid = !text.is_empty()
            && text.len() <= CURSOR_MAX_BYTES
            && text.bytes().all(|b| b.is_ascii_graphic());
        if valid {
            Ok(Self(text.into()))
        } else {
            Err(ParseError::InvalidCursor)
        }
    }

    /// The cursor text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Cursor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Cursor {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a cursor string", Self::new)
    }
}

/// Who may send a request, checked by the agent from the connection's peer
/// credentials on every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Reads state and changes nothing: members of the admin group and
    /// uid 0.
    Read,
    /// Changes state (mode, allowlist, quarantine, rules, block, isolate,
    /// update): uid 0 only.
    Change,
}

/// How the agent answers a request. Every line of the answer carries the
/// request's `id`; any request can instead be answered with one `error`
/// line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reply {
    /// One line with the result.
    One,
    /// Item lines, then `end` with reason `complete`.
    Finite,
    /// Item and `lost` lines until the client closes the connection or the
    /// agent sends `end`. Takes the connection over.
    Subscription,
}

/// Defines [`RequestType`] and [`Request`] from one table of variants,
/// body types, wire names, roles and replies, so a request type cannot
/// lack a name, a role or a reply.
macro_rules! requests {
    ($(
        $(#[doc = $doc:literal])+
        $variant:ident($body:ty) => $name:literal, $role:ident, $reply:ident;
    )+) => {
        /// The type of a request: its wire name, [`Role`] and [`Reply`].
        ///
        /// New request types are additive: an agent that does not know one
        /// answers `unknown_request` and keeps the connection.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum RequestType {
            $($(#[doc = $doc])+ $variant,)+
        }

        impl RequestType {
            /// Every request type, in declaration order.
            pub const ALL: &'static [RequestType] = &[$(RequestType::$variant,)+];

            /// The wire name, for example `alerts.list`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// The type with this exact wire name.
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Who may send it.
            pub const fn role(self) -> Role {
                match self {
                    $(Self::$variant => Role::$role,)+
                }
            }

            /// How the agent answers it.
            pub const fn reply(self) -> Reply {
                match self {
                    $(Self::$variant => Reply::$reply,)+
                }
            }
        }

        /// A request from a client, with its parameters.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Request {
            $($(#[doc = $doc])+ $variant($body),)+
        }

        impl Request {
            /// The type of this request.
            pub const fn request_type(&self) -> RequestType {
                match self {
                    $(Self::$variant(_) => RequestType::$variant,)+
                }
            }

            /// Decodes the body of a line of type `ty`.
            fn read(ty: RequestType, text: &str) -> Result<Self, serde_json::Error> {
                match ty {
                    $(RequestType::$variant => read_body::<$body>(text).map(Self::$variant),)+
                }
            }

            fn serialize_body<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                match self {
                    $(Self::$variant(body) => body.serialize(s),)+
                }
            }
        }
    };
}

requests! {
    /// `status`: the agent's state. Answer: one `status` line ([`Status`]).
    Status(StatusParams) => "status", Read, One;
    /// `events.tail`: live events, optionally of some kinds only. Answer:
    /// `event` lines as events leave the pipeline and `lost` lines. Live
    /// only: past events are not replayed.
    EventsTail(EventsTailParams) => "events.tail", Read, Subscription;
    /// `alerts.list`: stored alerts after a cursor, oldest first, at most
    /// one page, including alerts raised while no client was connected.
    /// Answer: `alert` lines, then `end` with the cursor to continue from.
    AlertsList(AlertsListParams) => "alerts.list", Read, Finite;
    /// `alerts.get`: one stored alert and the events it cites. Answer: one
    /// `alert` line, an `event` line per cited event the store kept, then
    /// `end`; `not_found` if no such alert is stored.
    AlertsGet(AlertsGetParams) => "alerts.get", Read, Finite;
    /// `alerts.tail`: alerts as they are raised. With `since`, every stored
    /// alert after it first, then live ones, with no gap and no duplicate.
    /// Answer: `alert` and `lost` lines; after `lost`, list from the last
    /// cursor received to get the alerts dropped.
    AlertsTail(AlertsTailParams) => "alerts.tail", Read, Subscription;
}

impl Request {
    /// Who may send this request.
    pub const fn role(&self) -> Role {
        self.request_type().role()
    }
}

/// Parameters of `status`: none. Wire form: `{}`; unknown fields are
/// rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusParams {}

/// Parameters of `events.tail`.
///
/// Wire form: `{"kinds":["process.exec",...]}`, `kinds` omitted for every
/// kind; unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsTailParams {
    /// Only events of these kinds; every kind when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<KindFilter>,
}

/// A set of event kinds to select: 1 to [`KIND_FILTER_MAX`] kinds.
///
/// Wire form: an array of kind names. Decoding rejects an empty or longer
/// array and unknown kind names: a cut or partly understood filter would
/// select other events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct KindFilter(List<EventKind, KIND_FILTER_MAX>);

impl KindFilter {
    /// A filter of `kinds`, or `None` if there are none or more than
    /// [`KIND_FILTER_MAX`].
    pub fn new(kinds: impl IntoIterator<Item = EventKind>) -> Option<Self> {
        let kinds = List::from_items(kinds);
        (!kinds.items().is_empty() && !kinds.is_truncated()).then_some(Self(kinds))
    }

    /// The kinds selected.
    pub fn kinds(&self) -> &[EventKind] {
        self.0.items()
    }

    /// Whether events of `kind` are selected.
    pub fn contains(&self, kind: EventKind) -> bool {
        self.kinds().contains(&kind)
    }
}

impl<'de> Deserialize<'de> for KindFilter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let kinds = List::<EventKind, KIND_FILTER_MAX>::deserialize(d)?;
        Self::new(kinds.items().iter().copied())
            .filter(|_| !kinds.is_truncated())
            .ok_or_else(|| serde::de::Error::custom("expected 1 to 64 event kinds"))
    }
}

/// Parameters of `alerts.list`.
///
/// Wire form: `{"since":"<cursor>","limit":<number>}`, both optional:
/// without `since` the list starts at the oldest stored alert, without
/// `limit` a page holds at most [`PAGE_MAX_ITEMS`]. Unknown fields are
/// rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsListParams {
    /// List the alerts stored after this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Cursor>,
    /// The most alerts to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<PageSize>,
}

/// A page size: 1 to [`PAGE_MAX_ITEMS`]. Wire form: a JSON number; others
/// are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PageSize(u32);

impl PageSize {
    /// The largest page.
    pub const MAX: Self = Self(PAGE_MAX_ITEMS);

    /// A page size, or `None` if `items` is 0 or above [`PAGE_MAX_ITEMS`].
    pub const fn new(items: u32) -> Option<Self> {
        if items == 0 || items > PAGE_MAX_ITEMS {
            None
        } else {
            Some(Self(items))
        }
    }

    /// The number of items.
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl<'de> Deserialize<'de> for PageSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(u32::deserialize(d)?)
            .ok_or_else(|| serde::de::Error::custom("expected a page size of 1 to 1000"))
    }
}

/// Parameters of `alerts.get`.
///
/// Wire form: `{"alert":{"boot_id":"<uuid>","event_id":"<decimal>"}}`, the
/// key of the alert's `alert.raise` event; unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsGetParams {
    /// The alert's event key.
    pub alert: EventKey,
}

/// Parameters of `alerts.tail`.
///
/// Wire form: `{"since":"<cursor>"}`, `since` omitted for live alerts only;
/// unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsTailParams {
    /// First send the alerts stored after this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Cursor>,
}

/// One request line: `{"v":1,"id":"<id>","type":"<request type>",
/// "body":<parameters>}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    /// Copied into every line of the answer.
    pub id: RequestId,
    /// The request.
    pub request: Request,
}

impl RequestLine {
    /// Encodes the request as one line, `\n` included. Fails only if the
    /// line would be longer than [`REQUEST_LINE_MAX_BYTES`], which the
    /// limits on request fields rule out.
    pub fn encode(&self) -> Result<Vec<u8>, LineError> {
        let line = Line {
            id: Some(self.id),
            ty: self.request.request_type().as_str(),
            body: &RequestBody(&self.request),
        };
        line::encode(&line, REQUEST_LINE_MAX_BYTES)
    }

    /// Decodes one request line, given without its terminator. On error,
    /// answer with [`RequestError::response`].
    pub fn decode(line: &[u8]) -> Result<Self, RequestError> {
        let fail = |id, error| RequestError { id, error };
        let (text, header) =
            read_header(line, REQUEST_LINE_MAX_BYTES).map_err(|e| fail(None, e))?;
        header.check_version().map_err(|e| fail(header.id, e))?;
        let id = header.id.ok_or(fail(None, LineError::InvalidHeader))?;
        let ty =
            RequestType::from_name(&header.ty).ok_or(fail(Some(id), LineError::UnknownRequest))?;
        let request = Request::read(ty, text)
            .map_err(|e| fail(Some(id), json_error(&e, LineError::InvalidBody)))?;
        Ok(Self { id, request })
    }
}

struct RequestBody<'a>(&'a Request);

impl Serialize for RequestBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize_body(s)
    }
}

/// A request line the agent cannot serve, and the request it belongs to if
/// the line had a readable header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestError {
    /// The request's id; `None` when the line had no readable header.
    pub id: Option<RequestId>,
    /// What is wrong with the line.
    pub error: LineError,
}

impl RequestError {
    /// The error code to answer with: `unsupported_version`,
    /// `unknown_request`, `invalid_request` (the body), or `malformed`
    /// (anything else, without an id; the agent then closes the
    /// connection).
    pub fn code(&self) -> ErrorCode {
        match self.error {
            LineError::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            LineError::UnknownRequest => ErrorCode::UnknownRequest,
            LineError::InvalidBody => ErrorCode::InvalidRequest,
            _ => ErrorCode::Malformed,
        }
    }

    /// The `error` line that answers the request.
    pub fn response(&self) -> ResponseLine {
        ResponseLine {
            id: self.id,
            response: Response::Error(ErrorBody {
                code: self.code(),
                message: MessageText::from(self.error.to_string().as_str()),
            }),
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for RequestError {}

/// What the agent sends: a result, an error or a stream message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Wire type `status`: the answer to `status`.
    Status(Status),
    /// Wire type `error`: the request failed; the last line for it.
    Error(ErrorBody),
    /// Wire type `event`: one event, from `events.tail` or one an alert
    /// cites (`alerts.get`).
    Event(Box<Event>),
    /// Wire type `alert`: one stored alert with its cursor.
    Alert(Box<AlertItem>),
    /// Wire type `lost`: items were dropped for this client; the stream
    /// goes on.
    Lost(Lost),
    /// Wire type `end`: the stream is over; the last line for the request.
    End(End),
}

impl Response {
    /// The wire `type` of this message.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Error(_) => "error",
            Self::Event(_) => EVENT,
            Self::Alert(_) => "alert",
            Self::Lost(_) => "lost",
            Self::End(_) => "end",
        }
    }
}

struct ResponseBody<'a>(&'a Response);

impl Serialize for ResponseBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Response::Status(body) => body.serialize(s),
            Response::Error(body) => body.serialize(s),
            Response::Event(body) => body.serialize(s),
            Response::Alert(body) => body.serialize(s),
            Response::Lost(body) => body.serialize(s),
            Response::End(body) => body.serialize(s),
        }
    }
}

/// One line from the agent: `{"v":1,"id":"<id>","type":"<type>",
/// "body":<body>}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseLine {
    /// The request this line answers. `None` only on a `malformed` error
    /// for a line without a readable header.
    pub id: Option<RequestId>,
    /// The message.
    pub response: Response,
}

impl ResponseLine {
    /// Encodes the message as one line, `\n` included. Fails only if the
    /// line would be longer than [`LINE_MAX_BYTES`], which the limits on
    /// event and alert values rule out.
    pub fn encode(&self) -> Result<Vec<u8>, LineError> {
        let line = Line {
            id: self.id,
            ty: self.response.type_name(),
            body: &ResponseBody(&self.response),
        };
        line::encode(&line, LINE_MAX_BYTES)
    }

    /// Decodes one line from the agent, given without its terminator.
    ///
    /// A line of an unknown `type`, or an event or alert this reader cannot
    /// interpret, is [`Decoded::Skipped`] with its id: count it and read on.
    pub fn decode(line: &[u8]) -> Result<Decoded<Self>, LineError> {
        let (text, header) = read_header(line, LINE_MAX_BYTES)?;
        header.check_version()?;
        let id = header.id;
        let skipped = |reason| Ok(Decoded::Skipped(Skipped { id, reason }));
        let invalid = |e: serde_json::Error| json_error(&e, LineError::InvalidBody);
        let response = match &*header.ty {
            "status" => Response::Status(read_body(text).map_err(invalid)?),
            "error" => Response::Error(read_body(text).map_err(invalid)?),
            "lost" => Response::Lost(read_body(text).map_err(invalid)?),
            "end" => Response::End(read_body(text).map_err(invalid)?),
            EVENT => match read_event_body(text)? {
                Ok(event) => Response::Event(Box::new(event)),
                Err(reason) => return skipped(reason),
            },
            "alert" => match read_event_body(text)? {
                Ok(item) => Response::Alert(Box::new(item)),
                Err(reason) => return skipped(reason),
            },
            _ => return skipped(SkipReason::UnknownType),
        };
        Ok(Decoded::Message(Self { id, response }))
    }
}

/// Body of `status`: the agent's state.
///
/// Wire form: `{"agent_version":<Text>,"schema_version":1,
/// "host_id":"<uuid>","boot_id":"<uuid>","uptime_ns":"<decimal>",
/// "sensors":[<SensorStatus>,...],"pipeline":[<Counter>,...],
/// "capabilities":[<Capability>,...]}`. Lists are always written; a missing
/// list decodes as empty; unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The agent's version, for example `0.1.0`.
    pub agent_version: NameText,
    /// The agent's [`SCHEMA_VERSION`](crate::SCHEMA_VERSION).
    pub schema_version: u32,
    /// This host.
    pub host_id: HostId,
    /// The current agent boot.
    pub boot_id: BootId,
    /// Nanoseconds since the agent started.
    #[serde(with = "wire::decimal_u64")]
    pub uptime_ns: u64,
    /// One entry per sensor.
    #[serde(default)]
    pub sensors: List<SensorStatus, STATUS_SENSORS_MAX>,
    /// Pipeline counters (queue drops and the like); names are the
    /// pipeline's (P1.4.2).
    #[serde(default)]
    pub pipeline: List<Counter, STATUS_COUNTERS_MAX>,
    /// Kernel capability probe results; names are the probe's (P1.4.3).
    #[serde(default)]
    pub capabilities: List<Capability, STATUS_CAPABILITIES_MAX>,
}

/// One sensor's counters since the agent started (LINUX-SENSORS.md,
/// overhead rules).
///
/// Wire form: `{"name":"process","seen":"<decimal>","filtered":"<decimal>",
/// "sent":"<decimal>","dropped":"<decimal>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    /// The sensor's name.
    pub name: Ident,
    /// Events the sensor saw.
    #[serde(with = "wire::decimal_u64")]
    pub seen: u64,
    /// Events it filtered out.
    #[serde(with = "wire::decimal_u64")]
    pub filtered: u64,
    /// Events it sent on.
    #[serde(with = "wire::decimal_u64")]
    pub sent: u64,
    /// Events it dropped.
    #[serde(with = "wire::decimal_u64")]
    pub dropped: u64,
}

/// A named counter. Wire form: `{"name":"<name>","value":"<decimal>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counter {
    /// What it counts.
    pub name: Ident,
    /// The count.
    #[serde(with = "wire::decimal_u64")]
    pub value: u64,
}

/// One capability probe result. Wire form:
/// `{"name":"<name>","available":<bool>}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// The capability.
    pub name: Ident,
    /// Whether this host has it.
    pub available: bool,
}

open_enum! {
    /// A stable, machine-readable error code.
    ///
    /// Wire form: the lowercase name. Open set: a client that does not know
    /// a code keeps it in [`ErrorCode::Other`] and shows the message.
    ErrorCode {
        /// The line had no readable header; it carries no `id` and the
        /// agent closes the connection.
        Malformed => "malformed",
        /// The line's schema version is not the agent's.
        UnsupportedVersion => "unsupported_version",
        /// The agent does not know the request type.
        UnknownRequest => "unknown_request",
        /// The request body is not valid for its type: a missing, unknown
        /// or out-of-bounds field.
        InvalidRequest => "invalid_request",
        /// The peer's role does not allow the request.
        PermissionDenied => "permission_denied",
        /// The request names something that does not exist.
        NotFound => "not_found",
        /// The agent failed to serve a valid request.
        Internal => "internal",
    }
}

/// Body of `error`.
///
/// Wire form: `{"code":"<code>","message":<Text>}`, both required; the
/// message is for people and may change, the code is for programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// What went wrong, for programs.
    pub code: ErrorCode,
    /// What went wrong, for people. Escape it before display.
    pub message: MessageText,
}

/// Body of `alert`: a stored alert and its position in the store.
///
/// Wire form: `{"cursor":"<cursor>","alert":<Event>}`. The event's kind is
/// `alert.raise`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertItem {
    /// Pass as `since` to continue after this alert.
    pub cursor: Cursor,
    /// The alert's `alert.raise` event.
    pub alert: Event,
}

/// Probe for the event inside an [`AlertItem`].
#[derive(Deserialize)]
pub(crate) struct AlertProbe<'a> {
    #[serde(borrow)]
    alert: KindProbe<'a>,
}

impl<'a> EventBody<'a> for AlertItem {
    type Probe = AlertProbe<'a>;

    fn kind(probe: &Self::Probe) -> &str {
        &probe.alert.kind
    }
}

/// Body of `lost`: items dropped for this client since the previous `lost`
/// or the start of the stream. Wire form: `{"count":"<decimal>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    /// How many.
    #[serde(with = "wire::decimal_u64")]
    pub count: u64,
}

open_enum! {
    /// Why a stream ended.
    ///
    /// Wire form: the lowercase name. Open set: a client that does not know
    /// a reason keeps it in [`EndReason::Other`].
    EndReason {
        /// Every item was sent (`alerts.list`, `alerts.get`).
        Complete => "complete",
        /// The client read too slowly and the agent dropped it (P1.4.7).
        TooSlow => "too_slow",
        /// The agent is stopping.
        Shutdown => "shutdown",
    }
}

/// Body of `end`.
///
/// Wire form: `{"reason":"<reason>","cursor":"<cursor>"}`. `cursor` is set
/// at the end of `alerts.list`: the position after the last alert sent, or
/// the current end of the store when none was, so `alerts.tail` with it
/// as `since` misses nothing. A page with fewer alerts than its limit was
/// the last one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    /// Why the stream ended.
    pub reason: EndReason,
    /// Where to continue from, for lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use super::*;
    use crate::line::tests::{SAMPLE_EVENT, sample_event};
    use crate::{EventId, EventPayload, ProcessKey, ProcessRef};

    const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn id(n: u64) -> RequestId {
        RequestId::new(n)
    }

    fn cursor(text: &str) -> Cursor {
        Cursor::new(text).unwrap()
    }

    fn ident(text: &str) -> Ident {
        Ident::new(text).unwrap()
    }

    /// One request of each type with its exact line.
    fn requests() -> Vec<(RequestLine, String)> {
        let line = |n, request| RequestLine { id: id(n), request };
        vec![
            (
                line(1, Request::Status(StatusParams {})),
                r#"{"v":1,"id":"1","type":"status","body":{}}"#.to_owned(),
            ),
            (
                line(
                    2,
                    Request::EventsTail(EventsTailParams {
                        kinds: KindFilter::new([EventKind::ProcessExec, EventKind::NetConnect]),
                    }),
                ),
                concat!(
                    r#"{"v":1,"id":"2","type":"events.tail","#,
                    r#""body":{"kinds":["process.exec","net.connect"]}}"#
                )
                .to_owned(),
            ),
            (
                line(3, Request::EventsTail(EventsTailParams::default())),
                r#"{"v":1,"id":"3","type":"events.tail","body":{}}"#.to_owned(),
            ),
            (
                line(
                    4,
                    Request::AlertsList(AlertsListParams {
                        since: Some(cursor("c-41")),
                        limit: PageSize::new(50),
                    }),
                ),
                r#"{"v":1,"id":"4","type":"alerts.list","body":{"since":"c-41","limit":50}}"#
                    .to_owned(),
            ),
            (
                line(5, Request::AlertsList(AlertsListParams::default())),
                r#"{"v":1,"id":"5","type":"alerts.list","body":{}}"#.to_owned(),
            ),
            (
                line(
                    6,
                    Request::AlertsGet(AlertsGetParams {
                        alert: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"6","type":"alerts.get","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}}}}}}"#
                ),
            ),
            (
                line(
                    7,
                    Request::AlertsTail(AlertsTailParams {
                        since: Some(cursor("c-41")),
                    }),
                ),
                r#"{"v":1,"id":"7","type":"alerts.tail","body":{"since":"c-41"}}"#.to_owned(),
            ),
            (
                line(u64::MAX, Request::AlertsTail(AlertsTailParams::default())),
                r#"{"v":1,"id":"18446744073709551615","type":"alerts.tail","body":{}}"#.to_owned(),
            ),
        ]
    }

    #[test]
    fn every_request_has_a_pinned_wire_form() {
        let requests = requests();
        let types: HashSet<_> = requests
            .iter()
            .map(|(line, _)| line.request.request_type())
            .collect();
        assert_eq!(types.len(), RequestType::ALL.len(), "one sample per type");
        for (line, json) in requests {
            let encoded = line.encode().unwrap();
            assert_eq!(String::from_utf8(encoded).unwrap(), format!("{json}\n"));
            assert_eq!(RequestLine::decode(json.as_bytes()), Ok(line));
        }
    }

    fn status() -> Status {
        Status {
            agent_version: NameText::from("0.1.0"),
            schema_version: crate::SCHEMA_VERSION,
            host_id: HOST.parse().unwrap(),
            boot_id: BOOT.parse().unwrap(),
            uptime_ns: 5_000_000_000,
            sensors: List::from_items([SensorStatus {
                name: ident("process"),
                seen: 10,
                filtered: 2,
                sent: 8,
                dropped: u64::MAX,
            }]),
            pipeline: List::from_items([Counter {
                name: ident("queue.engine.dropped"),
                value: 0,
            }]),
            capabilities: List::from_items([
                Capability {
                    name: ident("btf"),
                    available: true,
                },
                Capability {
                    name: ident("bpf_lsm"),
                    available: false,
                },
            ]),
        }
    }

    const STATUS_JSON: &str = concat!(
        r#"{"agent_version":"0.1.0","schema_version":1,"#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","uptime_ns":"5000000000","#,
        r#""sensors":[{"name":"process","seen":"10","filtered":"2","sent":"8","#,
        r#""dropped":"18446744073709551615"}],"#,
        r#""pipeline":[{"name":"queue.engine.dropped","value":"0"}],"#,
        r#""capabilities":[{"name":"btf","available":true},"#,
        r#"{"name":"bpf_lsm","available":false}]}"#
    );

    fn alert_event() -> Event {
        let alert = crate::Alert {
            rule_id: NameText::from("LNX-EXEC-0007"),
            title: crate::TitleText::from("t"),
            category: crate::Category::Behavior,
            severity: crate::Severity::High,
            confidence: crate::Confidence::Medium,
            attack: List::from_items(["T1059.004".parse().unwrap()]),
            count: std::num::NonZeroU32::MIN,
            evidence: crate::Evidence::default(),
        };
        Event {
            payload: EventPayload::AlertRaise(alert),
            ..sample_event("/tmp/x")
        }
    }

    const ALERT_EVENT_JSON: &str = concat!(
        r#"{"event_id":"7","boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""ts_mono_ns":"100","ts_wall":"200","kind":"alert.raise","#,
        r#""proc":{"key":{"pid":1,"start_ns":"1"}},"payload":{"rule_id":"LNX-EXEC-0007","#,
        r#""title":"t","category":"behavior","severity":"high","confidence":"medium","#,
        r#""attack":["T1059.004"],"count":1,"evidence":{"events":[],"processes":[],"#,
        r#""files":[],"connections":[]}}}"#
    );

    /// One message of each response type with its exact line.
    fn responses() -> Vec<(ResponseLine, String)> {
        let line = |n, response| ResponseLine {
            id: Some(id(n)),
            response,
        };
        vec![
            (
                line(1, Response::Status(status())),
                format!(r#"{{"v":1,"id":"1","type":"status","body":{STATUS_JSON}}}"#),
            ),
            (
                line(
                    8,
                    Response::Error(ErrorBody {
                        code: ErrorCode::PermissionDenied,
                        message: MessageText::from("needs uid 0"),
                    }),
                ),
                concat!(
                    r#"{"v":1,"id":"8","type":"error","#,
                    r#""body":{"code":"permission_denied","message":"needs uid 0"}}"#
                )
                .to_owned(),
            ),
            (
                ResponseLine {
                    id: None,
                    response: Response::Error(ErrorBody {
                        code: ErrorCode::Malformed,
                        message: MessageText::from("line is not valid JSON"),
                    }),
                },
                concat!(
                    r#"{"v":1,"type":"error","#,
                    r#""body":{"code":"malformed","message":"line is not valid JSON"}}"#
                )
                .to_owned(),
            ),
            (
                line(2, Response::Event(Box::new(sample_event("/tmp/x")))),
                format!(r#"{{"v":1,"id":"2","type":"event","body":{SAMPLE_EVENT}}}"#),
            ),
            (
                line(
                    4,
                    Response::Alert(Box::new(AlertItem {
                        cursor: cursor("c-42"),
                        alert: alert_event(),
                    })),
                ),
                format!(
                    r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c-42","alert":{ALERT_EVENT_JSON}}}}}"#
                ),
            ),
            (
                line(2, Response::Lost(Lost { count: 12 })),
                r#"{"v":1,"id":"2","type":"lost","body":{"count":"12"}}"#.to_owned(),
            ),
            (
                line(
                    4,
                    Response::End(End {
                        reason: EndReason::Complete,
                        cursor: Some(cursor("c-42")),
                    }),
                ),
                r#"{"v":1,"id":"4","type":"end","body":{"reason":"complete","cursor":"c-42"}}"#
                    .to_owned(),
            ),
            (
                line(
                    2,
                    Response::End(End {
                        reason: EndReason::TooSlow,
                        cursor: None,
                    }),
                ),
                r#"{"v":1,"id":"2","type":"end","body":{"reason":"too_slow"}}"#.to_owned(),
            ),
        ]
    }

    #[test]
    fn every_response_has_a_pinned_wire_form() {
        let responses = responses();
        let types: HashSet<_> = responses
            .iter()
            .map(|(line, _)| line.response.type_name())
            .collect();
        assert_eq!(types.len(), 6, "one sample per type");
        for (line, json) in responses {
            let encoded = line.encode().unwrap();
            assert_eq!(String::from_utf8(encoded).unwrap(), format!("{json}\n"));
            assert_eq!(
                ResponseLine::decode(json.as_bytes()),
                Ok(Decoded::Message(line))
            );
        }
    }

    #[test]
    fn alert_file_line_has_the_pinned_wire_form() {
        let json = format!(r#"{{"v":1,"type":"event","body":{ALERT_EVENT_JSON}}}"#);
        let line = crate::encode_event_line(&alert_event()).unwrap();
        assert_eq!(String::from_utf8(line).unwrap(), format!("{json}\n"));
        assert_eq!(
            crate::decode_event_line(json.as_bytes()),
            Ok(Decoded::Message(alert_event()))
        );
    }

    #[test]
    fn every_request_type_has_a_name_role_and_reply() {
        let names: HashSet<_> = RequestType::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(names.len(), RequestType::ALL.len());
        for &ty in RequestType::ALL {
            let name = ty.as_str();
            assert_eq!(RequestType::from_name(name), Some(ty));
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'),
                "{name}"
            );
            // Everything defined so far only reads state.
            assert_eq!(ty.role(), Role::Read, "{name}");
            let subscription = ty.reply() == Reply::Subscription;
            assert_eq!(subscription, name.ends_with(".tail"), "{name}");
        }
        for (line, _) in requests() {
            let ty = line.request.request_type();
            assert_eq!(line.request.role(), ty.role());
        }
        for bad in ["", "Status", "status ", "alerts", "scan", "events.tail\0"] {
            assert_eq!(RequestType::from_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn unknown_request_types_get_an_error_and_the_connection_goes_on() {
        let lines = concat!(
            r#"{"v":1,"id":"8","type":"scan.start","body":{"profile":"quick"}}"#,
            "\n",
            r#"{"v":1,"id":"9","type":"status","body":{}}"#,
            "\n"
        );
        let mut splitter = crate::LineSplitter::new(REQUEST_LINE_MAX_BYTES);
        splitter.push(lines.as_bytes());
        let first = splitter.pop().unwrap().unwrap();
        let error = RequestLine::decode(first).unwrap_err();
        assert_eq!(
            error,
            RequestError {
                id: Some(id(8)),
                error: LineError::UnknownRequest,
            }
        );
        assert_eq!(error.code(), ErrorCode::UnknownRequest);
        let answer = error.response().encode().unwrap();
        assert_eq!(
            String::from_utf8(answer).unwrap(),
            concat!(
                r#"{"v":1,"id":"8","type":"error","#,
                r#""body":{"code":"unknown_request","message":"unknown request type"}}"#,
                "\n"
            )
        );
        let second = splitter.pop().unwrap().unwrap();
        assert_eq!(
            RequestLine::decode(second),
            Ok(RequestLine {
                id: id(9),
                request: Request::Status(StatusParams {}),
            })
        );
    }

    #[test]
    fn unknown_response_types_kinds_and_codes_are_tolerated() {
        let skipped = |n, reason| {
            Ok(Decoded::Skipped(Skipped {
                id: Some(id(n)),
                reason,
            }))
        };
        let line = r#"{"v":1,"id":"3","type":"progress","body":{"done":"5"}}"#;
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            skipped(3, SkipReason::UnknownType)
        );
        let line = format!(
            r#"{{"v":1,"id":"2","type":"event","body":{}}}"#,
            SAMPLE_EVENT.replace("file.create", "usb.attach")
        );
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            skipped(2, SkipReason::UnknownKind)
        );
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c","alert":{}}}}}"#,
            ALERT_EVENT_JSON.replace("alert.raise", "alert.update")
        );
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            skipped(4, SkipReason::UnknownKind)
        );
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c","alert":{}}}}}"#,
            ALERT_EVENT_JSON.replace(r#""high""#, r#""severe""#)
        );
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            skipped(4, SkipReason::UndecodableEvent)
        );

        let line =
            r#"{"v":1,"id":"5","type":"error","body":{"code":"rate_limited","message":"m"}}"#;
        let Ok(Decoded::Message(decoded)) = ResponseLine::decode(line.as_bytes()) else {
            panic!("{line}");
        };
        let Response::Error(body) = &decoded.response else {
            panic!("{decoded:?}");
        };
        assert_eq!(body.code, ErrorCode::from_name("rate_limited").unwrap());
        assert!(matches!(body.code, ErrorCode::Other(_)));
        assert_eq!(
            String::from_utf8(decoded.encode().unwrap()).unwrap(),
            format!("{line}\n")
        );
        let line = r#"{"v":1,"id":"5","type":"end","body":{"reason":"restarting"}}"#;
        let Ok(Decoded::Message(decoded)) = ResponseLine::decode(line.as_bytes()) else {
            panic!("{line}");
        };
        assert!(matches!(
            decoded.response,
            Response::End(End {
                reason: EndReason::Other(_),
                cursor: None,
            })
        ));
    }

    #[test]
    fn the_largest_alert_fits_in_one_line() {
        let (alert, snapshot) = crate::payload::largest_alert();
        let event = Event {
            proc: Some(ProcessRef::with_snapshot(
                ProcessKey::new(u32::MAX, u64::MAX),
                Arc::clone(&snapshot),
            )),
            payload: EventPayload::AlertRaise(alert),
            ..sample_event("/tmp/x")
        };
        let line = ResponseLine {
            id: Some(id(u64::MAX)),
            response: Response::Alert(Box::new(AlertItem {
                cursor: cursor(&"~".repeat(CURSOR_MAX_BYTES)),
                alert: event.clone(),
            })),
        };
        let encoded = line.encode().unwrap();
        println!("largest alert line: {} bytes", encoded.len());
        assert!(encoded.len() < LINE_MAX_BYTES * 3 / 4, "{}", encoded.len());
        assert_eq!(
            ResponseLine::decode(&encoded[..encoded.len() - 1]),
            Ok(Decoded::Message(line))
        );
        let file_line = crate::encode_event_line(&event).unwrap();
        assert!(file_line.len() < LINE_MAX_BYTES * 3 / 4);
    }

    #[test]
    fn the_largest_request_fits_in_one_line() {
        let kinds = (0..KIND_FILTER_MAX).map(|i| EventKind::ALL[i % EventKind::ALL.len()]);
        let filter = KindFilter::new(kinds).unwrap();
        let longest_kinds = EventKind::ALL
            .iter()
            .map(|k| k.as_str().len())
            .max()
            .unwrap();
        let json_len = serde_json::to_string(&filter).unwrap().len();
        assert!(json_len <= KIND_FILTER_MAX * (longest_kinds + 3));
        for request in [
            Request::EventsTail(EventsTailParams {
                kinds: Some(filter),
            }),
            Request::AlertsList(AlertsListParams {
                since: Some(cursor(&"~".repeat(CURSOR_MAX_BYTES))),
                limit: Some(PageSize::MAX),
            }),
        ] {
            let line = RequestLine {
                id: id(u64::MAX),
                request,
            };
            let encoded = line.encode().unwrap();
            assert!(
                encoded.len() < REQUEST_LINE_MAX_BYTES / 8,
                "{}",
                encoded.len()
            );
            assert_eq!(RequestLine::decode(&encoded), Ok(line));
        }
    }

    fn request_error(line: &str) -> RequestError {
        RequestLine::decode(line.as_bytes()).unwrap_err()
    }

    #[test]
    fn malformed_request_lines_are_errors_without_an_id() {
        let long = format!(
            r#"{{"v":1,"id":"1","type":"status","body":{{}},"pad":"{}"}}"#,
            "x".repeat(REQUEST_LINE_MAX_BYTES)
        );
        for (line, error) in [
            (long.as_str(), LineError::TooLong),
            ("", LineError::Empty),
            ("  ", LineError::Empty),
            ("status", LineError::Syntax),
            (
                r#"{"v":1,"id":"1","type":"status","body":{}"#,
                LineError::Truncated,
            ),
            (r#"{"v":1,"id":"1","type":"stat"#, LineError::Truncated),
            ("[]", LineError::InvalidHeader),
            ("42", LineError::InvalidHeader),
            (r#""status""#, LineError::InvalidHeader),
            (
                r#"{"v":1,"type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (
                r#"{"v":1,"id":1,"type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (
                r#"{"v":1,"id":"01","type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (
                r#"{"v":1,"id":"-1","type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (r#"{"v":1,"id":"1","body":{}}"#, LineError::InvalidHeader),
            (
                r#"{"id":"1","type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (
                r#"{"v":"1","id":"1","type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
            (
                r#"{"v":1,"id":"1","id":"2","type":"status","body":{}}"#,
                LineError::InvalidHeader,
            ),
        ] {
            let got = request_error(line);
            assert_eq!(got, RequestError { id: None, error }, "{line:.80}");
            assert_eq!(got.code(), ErrorCode::Malformed);
            assert_eq!(got.response().id, None);
        }
        assert_eq!(
            RequestLine::decode(b"{\"v\":1,\"id\":\"1\",\"type\":\"st\xc3\x28tus\"}"),
            Err(RequestError {
                id: None,
                error: LineError::InvalidUtf8,
            })
        );
    }

    #[test]
    fn version_errors_keep_the_id() {
        for (v, found) in [("0", 0), ("2", 2), ("4294967296", 1 << 32)] {
            let line = format!(r#"{{"v":{v},"id":"3","type":"status","body":{{}}}}"#);
            let error = request_error(&line);
            assert_eq!(
                error,
                RequestError {
                    id: Some(id(3)),
                    error: LineError::UnsupportedVersion { found },
                }
            );
            assert_eq!(error.code(), ErrorCode::UnsupportedVersion);
            let answer = String::from_utf8(error.response().encode().unwrap()).unwrap();
            assert!(
                answer.starts_with(
                    r#"{"v":1,"id":"3","type":"error","body":{"code":"unsupported_version","#
                ),
                "{answer}"
            );
            assert!(
                ResponseLine::decode(line.replace("status", "lost").as_bytes())
                    == Err(LineError::UnsupportedVersion { found })
            );
        }
        // A newer agent's lines: the client learns the version it found.
        let line = r#"{"v":2,"id":"1","type":"status","body":{"anything":true}}"#;
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            Err(LineError::UnsupportedVersion { found: 2 })
        );
    }

    #[test]
    fn invalid_request_bodies_are_errors_with_the_id() {
        let max_cursor = "~".repeat(CURSOR_MAX_BYTES);
        let long_cursor = "~".repeat(CURSOR_MAX_BYTES + 1);
        let many_kinds = vec![r#""process.exec""#; KIND_FILTER_MAX + 1].join(",");
        let bodies = [
            ("status", "".to_owned()),
            ("status", r#","body":null"#.to_owned()),
            ("status", r#","body":[]"#.to_owned()),
            ("status", r#","body":"{}""#.to_owned()),
            ("status", r#","body":{"verbose":true}"#.to_owned()),
            ("status", r#","body":{},"body":{}"#.to_owned()),
            ("events.tail", r#","body":{"kinds":[]}"#.to_owned()),
            (
                "events.tail",
                r#","body":{"kinds":["usb.attach"]}"#.to_owned(),
            ),
            (
                "events.tail",
                r#","body":{"kinds":"process.exec"}"#.to_owned(),
            ),
            (
                "events.tail",
                format!(r#","body":{{"kinds":[{many_kinds}]}}"#),
            ),
            (
                "events.tail",
                r#","body":{"kind":["process.exec"]}"#.to_owned(),
            ),
            ("alerts.list", r#","body":{"limit":0}"#.to_owned()),
            ("alerts.list", r#","body":{"limit":1001}"#.to_owned()),
            ("alerts.list", r#","body":{"limit":-1}"#.to_owned()),
            ("alerts.list", r#","body":{"limit":1.5}"#.to_owned()),
            ("alerts.list", r#","body":{"limit":"5"}"#.to_owned()),
            ("alerts.list", r#","body":{"limit":4294967296}"#.to_owned()),
            ("alerts.list", r#","body":{"since":""}"#.to_owned()),
            ("alerts.list", r#","body":{"since":"a b"}"#.to_owned()),
            ("alerts.list", r#","body":{"since":"a\nb"}"#.to_owned()),
            (
                "alerts.list",
                "\u{2c}\"body\":{\"since\":\"caf\u{e9}\"}".to_owned(),
            ),
            (
                "alerts.list",
                format!(r#","body":{{"since":"{long_cursor}"}}"#),
            ),
            ("alerts.list", r#","body":{"since":1}"#.to_owned()),
            ("alerts.get", r#","body":{}"#.to_owned()),
            (
                "alerts.get",
                r#","body":{"alert":{"boot_id":"x","event_id":"1"}}"#.to_owned(),
            ),
            (
                "alerts.get",
                format!(r#","body":{{"alert":{{"boot_id":"{BOOT}","event_id":1}}}}"#),
            ),
            (
                "alerts.tail",
                r#","body":{"since":null,"until":"x"}"#.to_owned(),
            ),
            (
                "alerts.tail",
                format!(r#","body":{{"since":"{long_cursor}"}}"#),
            ),
        ];
        for (ty, body) in &bodies {
            let line = format!(r#"{{"v":1,"id":"5","type":"{ty}"{body}}}"#);
            let error = request_error(&line);
            assert_eq!(
                error,
                RequestError {
                    id: Some(id(5)),
                    error: LineError::InvalidBody,
                },
                "{line:.120}"
            );
            assert_eq!(error.code(), ErrorCode::InvalidRequest);
        }
        // At the limits, and with unknown fields outside the body.
        let since = format!(
            r#"{{"v":1,"id":"5","type":"alerts.list","body":{{"since":"{max_cursor}","limit":1000}},"trace":[1]}}"#
        );
        assert!(RequestLine::decode(since.as_bytes()).is_ok());
        let kinds = vec![r#""process.exec""#; KIND_FILTER_MAX].join(",");
        let line =
            format!(r#"{{"v":1,"id":"5","type":"events.tail","body":{{"kinds":[{kinds}]}}}}"#);
        assert!(RequestLine::decode(line.as_bytes()).is_ok());
        let line = r#"{"body":{"limit":1},"type":"alerts.list","id":"5","v":1,"x":null}"#;
        assert_eq!(
            RequestLine::decode(line.as_bytes()),
            Ok(RequestLine {
                id: id(5),
                request: Request::AlertsList(AlertsListParams {
                    since: None,
                    limit: PageSize::new(1),
                }),
            })
        );
        // A null optional parameter means the same as a missing one.
        let line = r#"{"v":1,"id":"5","type":"alerts.tail","body":{"since":null}}"#;
        assert_eq!(
            RequestLine::decode(line.as_bytes()),
            Ok(RequestLine {
                id: id(5),
                request: Request::AlertsTail(AlertsTailParams::default()),
            })
        );
    }

    #[test]
    fn bounded_values_enforce_their_limits() {
        let longest = "a".repeat(crate::limits::OTHER_NAME_MAX_BYTES);
        assert_eq!(Ident::new(&longest).unwrap().as_str(), longest);
        let too_long = "a".repeat(crate::limits::OTHER_NAME_MAX_BYTES + 1);
        for bad in ["", "Process", "a b", "a/b", "\u{e9}", too_long.as_str()] {
            assert_eq!(Ident::new(bad), Err(ParseError::InvalidName), "{bad:?}");
        }
        let longest = "~".repeat(CURSOR_MAX_BYTES);
        assert_eq!(Cursor::new(&longest).unwrap().as_str(), longest);
        let too_long = "~".repeat(CURSOR_MAX_BYTES + 1);
        for bad in [
            "",
            " ",
            "a b",
            "a\tb",
            "a\u{7f}",
            "\u{e9}",
            too_long.as_str(),
        ] {
            assert_eq!(Cursor::new(bad), Err(ParseError::InvalidCursor), "{bad:?}");
        }
        assert_eq!(PageSize::new(0), None);
        assert_eq!(PageSize::new(1).map(PageSize::get), Some(1));
        assert_eq!(PageSize::new(PAGE_MAX_ITEMS), Some(PageSize::MAX));
        assert_eq!(PageSize::new(PAGE_MAX_ITEMS + 1), None);
        assert_eq!(KindFilter::new([]), None);
        assert_eq!(
            KindFilter::new(vec![EventKind::AuthSu; KIND_FILTER_MAX + 1]),
            None
        );
        let filter = KindFilter::new([EventKind::AuthSu]).unwrap();
        assert!(filter.contains(EventKind::AuthSu) && !filter.contains(EventKind::AuthSudo));
        assert_eq!(filter.kinds(), &[EventKind::AuthSu]);

        // Response bodies: names are rejected, lists and texts truncated.
        let status_line =
            |status: &str| format!(r#"{{"v":1,"id":"1","type":"status","body":{status}}}"#);
        let bad_name = STATUS_JSON.replace(r#""name":"btf""#, &format!(r#""name":"{too_long}""#));
        assert_eq!(
            ResponseLine::decode(status_line(&bad_name).as_bytes()),
            Err(LineError::InvalidBody)
        );
        let sensor = r#"{"name":"s","seen":"1","filtered":"0","sent":"1","dropped":"0"}"#;
        let sensors = vec![sensor; STATUS_SENSORS_MAX + 5].join(",");
        let capability = r#"{"name":"c","available":true}"#;
        let capabilities = vec![capability; STATUS_CAPABILITIES_MAX + 5].join(",");
        let counter = r#"{"name":"n","value":"1"}"#;
        let counters = vec![counter; STATUS_COUNTERS_MAX + 5].join(",");
        let version = "9".repeat(1000);
        let big = format!(
            r#"{{"agent_version":"{version}","schema_version":1,"host_id":"{HOST}","boot_id":"{BOOT}","uptime_ns":"1","sensors":[{sensors}],"pipeline":[{counters}],"capabilities":[{capabilities}],"later":{{}}}}"#
        );
        let Ok(Decoded::Message(ResponseLine {
            response: Response::Status(status),
            ..
        })) = ResponseLine::decode(status_line(&big).as_bytes())
        else {
            panic!("{big:.200}");
        };
        assert_eq!(status.agent_version.len(), crate::limits::NAME_MAX_BYTES);
        assert!(status.agent_version.is_truncated());
        assert_eq!(status.sensors.items().len(), STATUS_SENSORS_MAX);
        assert!(status.sensors.is_truncated());
        assert_eq!(status.pipeline.items().len(), STATUS_COUNTERS_MAX);
        assert_eq!(status.capabilities.items().len(), STATUS_CAPABILITIES_MAX);
        // Missing lists decode as empty.
        let minimal = format!(
            r#"{{"agent_version":"1","schema_version":1,"host_id":"{HOST}","boot_id":"{BOOT}","uptime_ns":"0"}}"#
        );
        assert!(matches!(
            ResponseLine::decode(status_line(&minimal).as_bytes()),
            Ok(Decoded::Message(_))
        ));

        let message = "m".repeat(crate::limits::MESSAGE_MAX_BYTES * 4);
        let line = format!(
            r#"{{"v":1,"id":"1","type":"error","body":{{"code":"internal","message":"{message}"}}}}"#
        );
        let Ok(Decoded::Message(ResponseLine {
            response: Response::Error(error),
            ..
        })) = ResponseLine::decode(line.as_bytes())
        else {
            panic!("{line:.100}");
        };
        assert_eq!(error.message.len(), crate::limits::MESSAGE_MAX_BYTES);
        assert!(error.message.is_truncated());

        let long = format!(
            r#"{{"v":1,"id":"1","type":"lost","body":{{"count":"1"}},"pad":"{}"}}"#,
            "x".repeat(LINE_MAX_BYTES)
        );
        assert_eq!(
            ResponseLine::decode(long.as_bytes()),
            Err(LineError::TooLong)
        );
    }

    #[test]
    fn malformed_response_bodies_are_errors() {
        for line in [
            r#"{"v":1,"id":"1","type":"status","body":{}}"#,
            r#"{"v":1,"id":"1","type":"status","body":[]}"#,
            r#"{"v":1,"id":"1","type":"error","body":{"code":"internal"}}"#,
            r#"{"v":1,"id":"1","type":"error","body":{"code":"Internal","message":"m"}}"#,
            r#"{"v":1,"id":"1","type":"lost","body":{"count":12}}"#,
            r#"{"v":1,"id":"1","type":"lost","body":{"count":"-1"}}"#,
            r#"{"v":1,"id":"1","type":"lost"}"#,
            r#"{"v":1,"id":"1","type":"end","body":{"reason":"complete","cursor":""}}"#,
            r#"{"v":1,"id":"1","type":"end","body":{}}"#,
            r#"{"v":1,"id":"1","type":"event","body":null}"#,
            r#"{"v":1,"id":"1","type":"alert","body":[]}"#,
        ] {
            assert_eq!(
                ResponseLine::decode(line.as_bytes()),
                Err(LineError::InvalidBody),
                "{line}"
            );
        }
        for (line, error) in [
            ("", LineError::Empty),
            ("{", LineError::Truncated),
            ("}", LineError::Syntax),
            ("[1]", LineError::InvalidHeader),
            (
                r#"{"v":1,"id":7,"type":"end","body":{}}"#,
                LineError::InvalidHeader,
            ),
        ] {
            assert_eq!(ResponseLine::decode(line.as_bytes()), Err(error), "{line}");
        }
        // An alert item with a bad cursor cannot be used either: skipped.
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"","alert":{ALERT_EVENT_JSON}}}}}"#
        );
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            Ok(Decoded::Skipped(Skipped {
                id: Some(id(4)),
                reason: SkipReason::UndecodableEvent,
            }))
        );
    }

    #[test]
    fn response_bodies_ignore_unknown_fields() {
        let line = r#"{"v":1,"id":"2","type":"lost","body":{"count":"3","since":"x"},"meta":{}}"#;
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            Ok(Decoded::Message(ResponseLine {
                id: Some(id(2)),
                response: Response::Lost(Lost { count: 3 }),
            }))
        );
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"ack":false,"cursor":"c-42","alert":{}}}}}"#,
            ALERT_EVENT_JSON.replacen('{', r#"{"score":7,"#, 1)
        );
        assert!(matches!(
            ResponseLine::decode(line.as_bytes()),
            Ok(Decoded::Message(_))
        ));
    }

    #[test]
    fn text_with_line_breaks_stays_on_one_line() {
        let nasty = "a\nb\rc\u{2028}d\u{2029}e\u{85}f\u{1b}[31m";
        let mut status = status();
        status.agent_version = NameText::from(nasty);
        let lines = [
            ResponseLine {
                id: Some(id(1)),
                response: Response::Status(status),
            },
            ResponseLine {
                id: Some(id(2)),
                response: Response::Error(ErrorBody {
                    code: ErrorCode::Internal,
                    message: MessageText::from(nasty),
                }),
            },
            ResponseLine {
                id: Some(id(3)),
                response: Response::Event(Box::new(sample_event(nasty))),
            },
        ];
        let mut splitter = crate::LineSplitter::new(LINE_MAX_BYTES);
        for line in &lines {
            let encoded = line.encode().unwrap();
            assert_eq!(encoded.iter().filter(|&&b| b == b'\n').count(), 1);
            assert!(!encoded.contains(&b'\r'));
            let text = String::from_utf8(encoded.clone()).unwrap();
            assert!(
                !text.contains(['\u{85}', '\u{2028}', '\u{2029}', '\u{1b}']),
                "{text}"
            );
            splitter.push(&encoded);
        }
        for line in lines {
            let one = splitter.pop().unwrap().unwrap();
            assert_eq!(ResponseLine::decode(one), Ok(Decoded::Message(line)));
        }
        assert_eq!(splitter.pop(), None);
    }

    #[test]
    fn request_errors_answer_with_bounded_messages() {
        for error in [
            LineError::TooLong,
            LineError::Empty,
            LineError::InvalidUtf8,
            LineError::Syntax,
            LineError::Truncated,
            LineError::InvalidHeader,
            LineError::UnsupportedVersion { found: u64::MAX },
            LineError::UnknownRequest,
            LineError::InvalidBody,
        ] {
            let answer = RequestError {
                id: Some(id(1)),
                error,
            }
            .response();
            let Response::Error(body) = &answer.response else {
                panic!("{answer:?}");
            };
            assert!(!body.message.is_truncated(), "{error}");
            let encoded = answer.encode().unwrap();
            assert_eq!(
                ResponseLine::decode(&encoded),
                Ok(Decoded::Message(answer.clone()))
            );
        }
    }
}
