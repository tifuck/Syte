//! Control-socket messages between the agent and its clients (`ctl`, the
//! session helper, the desktop app), as JSON lines. The crate docs
//! (section "Control socket") describe the conversation.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    ALERT_ATTACK_MAX, ALERT_HISTORY_MAX, CURSOR_MAX_BYTES, KIND_FILTER_MAX, LINE_MAX_BYTES,
    PAGE_MAX_ITEMS, REQUEST_LINE_MAX_BYTES, STATUS_CAPABILITIES_MAX, STATUS_COUNTERS_MAX,
    STATUS_SENSORS_MAX,
};
use crate::line::{
    self, Decoded, EVENT, EventBody, KindProbe, Line, SkipReason, Skipped, json_error, read_body,
    read_event_body, read_header,
};
use crate::payload::{closed_enum, is_name, open_enum};
use crate::{
    ActionOutcome, BootId, Confidence, Connection, Event, EventId, EventKey, EventKind, FileId,
    HostId, LineError, List, LogLevel, ManualAction, MessageText, Mode, MonoTime, NameText,
    NetworkPage, NetworkParams, ParseError, PathText, ProcessKey, RequestId, SCHEMA_VERSION,
    Severity, Sha256, TechniqueId, Text, TitleText, User, UserId, WallTime, wire,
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
/// line. Only a [`ConnectionError`] is sent without an `id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reply {
    /// One line with the result.
    One,
    /// Item lines, then `end` with reason `complete`.
    Finite,
    /// `subscribed` first, then item and `lost` lines until the client
    /// closes the connection or the agent sends `end`. Takes the
    /// connection over.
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
    /// `processes.list`: one `processes` line with the observed live tree.
    ProcessesList(ProcessesListParams) => "processes.list", Read, One;
    /// `rules.list`: one `rules` page from the published generation.
    RulesList(RulesListParams) => "rules.list", Read, One;
    /// `config.show`: one `config` line with public running settings only.
    ConfigShow(ConfigShowParams) => "config.show", Read, One;
    /// `allowlist.list`: one `allowlist` page ordered by descending entry id.
    AllowlistList(RecordsParams) => "allowlist.list", Read, One;
    /// `actions.list`: one `actions` page ordered by descending audit sequence.
    ActionsList(RecordsParams) => "actions.list", Read, One;
    /// `observations`: one `observations` sample of the live process list:
    /// cached, or refreshed on demand at most once per five seconds.
    Observations(ObservationsParams) => "observations", Read, One;
    /// `network.list`: one `network` page of opt-in socket evidence.
    NetworkList(NetworkParams) => "network.list", Read, One;
    /// `events.tail`: live events, optionally of some kinds only. Answer:
    /// `event` lines as events leave the pipeline and `lost` lines. Live
    /// only: past events are not replayed.
    EventsTail(EventsTailParams) => "events.tail", Read, Subscription;
    /// `alerts.list`: stored alerts changed after a cursor, at most one
    /// page, including alerts raised while no client was connected,
    /// optionally only unacknowledged or only acknowledged ones. Answer:
    /// `alert` lines, then `end` with the cursor to continue from.
    ///
    /// Order: by change position (every write to an alert, stored,
    /// repeated or acknowledged, takes the next one), increasing; not by
    /// event time. Each `alert` line holds the alert's state at that
    /// change. An alert that changes again after it was sent is sent
    /// again at its later position, also within the same answer, so no
    /// update is lost: a client keeps the latest line per alert key
    /// (`<boot id>/<event id>`), the later line replacing the earlier.
    AlertsList(AlertsListParams) => "alerts.list", Read, Finite;
    /// `alerts.get`: one stored alert and the events it cites. Answer: one
    /// `alert` line, an `event` line per cited event the store kept, then
    /// `end`; `not_found` if no such alert is stored.
    AlertsGet(AlertsGetParams) => "alerts.get", Read, Finite;
    /// `alerts.tail`: alert changes (stored, repeated, acknowledged,
    /// reopened) as they are committed. With `since`, the changes after it
    /// first, then live ones, in increasing position with no gap and no
    /// duplicate ([`Subscribed`]). Answer: `subscribed`, then `alert` and
    /// `lost` lines; after `lost`, list from the last cursor received
    /// before the first `lost` to get the alerts whose changes were
    /// dropped, in their latest state.
    AlertsTail(AlertsTailParams) => "alerts.tail", Read, Subscription;
    /// `alerts.ack`: acknowledge one stored alert as the connection's peer
    /// (the agent takes the operator from the peer credentials, never from
    /// the request). Idempotent: an acknowledged alert keeps its first
    /// acknowledgement. Answer: one `alert` line with the alert's state
    /// after the request (acknowledged, by whom and when; no cited events,
    /// empty history), then `end`; `not_found` if no such alert is stored.
    AlertsAck(AlertsAckParams) => "alerts.ack", Change, Finite;
    /// `incidents.list`: stored incidents changed after a cursor, oldest
    /// change first, one `incidents` page of at most
    /// [`INCIDENTS_PAGE_SIZE`] (P5.1.6). The cursor is the one of
    /// `alerts.list`: incident and alert changes share one counter.
    IncidentsList(IncidentsListParams) => "incidents.list", Read, One;
    /// `incidents.show`: one stored incident by id with the keys of its
    /// alerts (at most [`INCIDENT_ALERTS_MAX`]). Answer: one `incident`
    /// line; `not_found` if no such incident is stored.
    IncidentsShow(IncidentsShowParams) => "incidents.show", Read, One;
    /// `allowlist.add`: store one allowlist entry, checked by the engine
    /// first, as the connection's peer (never a name from the request),
    /// and put the new set in force at once (P5.1.9). Answer: one
    /// `allowlist_changed` line with the stored entry.
    AllowlistAdd(AllowlistAddParams) => "allowlist.add", Change, One;
    /// `allowlist.remove`: remove one entry by id and put the new set in
    /// force at once. Answer: one `allowlist_changed` line with the
    /// removed entry; `not_found` for an unknown id.
    AllowlistRemove(AllowlistRemoveParams) => "allowlist.remove", Change, One;
    /// `rules.set`: write the managed override file of one rule
    /// (RULES.md 9.5) with a mode and/or a severity, checked with the rule
    /// loader first, then reload. Answer: one `policy` line.
    RulesSet(RulesSetParams) => "rules.set", Change, One;
    /// `rules.reset`: remove the managed override file of one rule, then
    /// reload. Answer: one `policy` line.
    RulesReset(RulesResetParams) => "rules.reset", Change, One;
    /// `config.reload`: reload the agent's configuration file and rules,
    /// as SIGHUP does, and answer once it is done. Answer: one `policy`
    /// line.
    ConfigReload(ConfigReloadParams) => "config.reload", Change, One;
    /// `scan`: scan one file or directory on demand with the running IOC
    /// and YARA content (P3.3.8). Root only: the agent reads what the path
    /// names with its own privileges. One scan runs at a time; another is
    /// `busy`. Answer: one `scan_file` line per entry reported
    /// ([`ScanFile`]), one `scan` line with the summary ([`ScanSummary`]),
    /// then `end`.
    Scan(ScanParams) => "scan", Change, Finite;
    /// `respond`: preview or confirm a manual action on a stored alert.
    /// Root only, including previews. Answer: one `respond` line.
    Respond(RespondParams) => "respond", Change, One;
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

/// Parameters of `processes.list`: none. Unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessesListParams {}

/// One observed lifetime. No command line, environment or login data.
/// Shorter text limits than events keep even worst-case escaping within
/// one response line. Unknown facts are `null`, not inferred from a pid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// The full identity within this agent boot.
    pub key: ProcessKey,
    /// Live creator, or live snapshot parent without a known creator.
    pub parent: Option<ProcessKey>,
    /// Kernel name.
    pub name: Option<Text<32>>,
    /// Executable path.
    pub exe: Option<Text<192>>,
    /// Effective user.
    pub uid: Option<UserId>,
    /// Controlling terminal name, when available.
    pub tty: Option<Text<32>>,
    /// A terminal can be present even when its name is unknown.
    pub has_tty: Option<bool>,
    /// Observation of the image, or first sighting without an image.
    pub observed_ns: MonoTime,
}

/// A single bounded view of the daemon's observations, not a system census.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessList {
    /// Compare process keys only within one boot.
    pub boot_id: BootId,
    /// The startup walk is still pending.
    pub seeding: bool,
    /// Startup was incomplete or the tree has encountered pressure.
    pub incomplete: bool,
    /// Live records; the list and each text value flag their own truncation.
    pub processes: List<ProcessInfo, 512>,
}

/// Parameters of `rules.list`. Omit `offset` to start at the first rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesListParams {
    /// Index in load order. Past the end returns an empty page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

/// Parameters of `config.show`: none. In particular no file or key selector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigShowParams {}

/// An allowlist, not a serialization of the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicConfig {
    /// Changes on every daemon start.
    pub boot_id: BootId,
    /// Successful reload count, scoped to `boot_id`.
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// Running global setting before per-rule policy or execution limits.
    pub configured_mode: Mode,
    /// Global mode limited by this agent's execution support.
    pub effective_mode: Mode,
    /// Whether the running agent can execute automatic response actions.
    pub enforcement_supported: bool,
    /// Least severe record logged.
    pub log_level: LogLevel,
    /// Event queue count limit.
    pub queue_capacity: u32,
    /// Event queue memory budget.
    pub queue_bytes: u32,
    /// Control client buffer budget.
    pub client_buffer_bytes: u32,
    /// Host probes as in `status`, not a claim of sensor coverage.
    pub capabilities: List<Capability, STATUS_CAPABILITIES_MAX>,
}

/// Verified manifest of the active pack, independent of local rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePack {
    /// Pack name, never its location.
    pub id: Text<32>,
    /// Pack version.
    #[serde(with = "wire::decimal_u64")]
    pub version: u64,
    /// Digest of the verified manifest bytes.
    pub manifest_sha256: Sha256,
}

closed_enum! {
    /// Origin of a loaded rule, without the file name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    RuleSource {
        /// Shipped with the package.
        Packaged => "packaged",
        /// Installed update.
        Updated => "updated",
        /// Local rule.
        Local => "local",
    }
}

closed_enum! {
    /// Declared rule status, before overrides.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    RuleStatus {
        /// Normally follows the global mode.
        Stable => "stable",
        /// Normally capped at audit.
        Experimental => "experimental",
        /// Normally off.
        Disabled => "disabled",
        /// Always off.
        Deprecated => "deprecated",
    }
}

/// Public settings of one loaded override. No comments or action arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOverrides {
    /// Configured mode override, if set.
    pub mode: Option<Mode>,
    /// Replacement severity, if set.
    pub severity: Option<Severity>,
    /// Configured response threshold, if set.
    pub min_confidence: Option<Confidence>,
    /// The override supplies a replacement action list.
    pub response_replaced: bool,
}

/// Public metadata, not match expressions or raw rule documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    /// Rule identifier.
    pub id: Text<46>,
    /// Rule title.
    pub title: TitleText,
    /// Description preview; the text flags truncation.
    pub description: Text<512>,
    /// Declared status, distinct from the effective mode.
    pub status: RuleStatus,
    /// Location class.
    pub source: RuleSource,
    /// ATT&CK techniques.
    pub techniques: List<TechniqueId, ALERT_ATTACK_MAX>,
    /// Severity as written.
    pub base_severity: Severity,
    /// Severity used for alerts.
    pub severity: Severity,
    /// Matching local override, if present.
    pub overrides: Option<RuleOverrides>,
    /// Compiled policy after status, global mode and override resolution.
    pub policy_mode: Mode,
    /// Runtime mode after accounting for execution support.
    pub effective_mode: Mode,
}

/// A bounded page, small enough for one line even with all text escaped.
/// Only combine pages with the same (`boot_id`, `generation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleList {
    /// Agent run.
    pub boot_id: BootId,
    /// Successful reload count, scoped to `boot_id`.
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// Global mode used to compile the generation.
    pub configured_mode: Mode,
    /// Absent for a local-only generation.
    pub pack: Option<RulePack>,
    /// Pack refused when this generation was built.
    pub pack_refused: bool,
    /// Skipped local entries and files.
    pub local_skipped: u32,
    /// Rule set findings; no paths, excerpts or messages.
    pub diagnostics: u32,
    /// Loaded overrides, including ones without a matching rule.
    pub overrides: u32,
    /// All loaded rules, including off rules.
    pub total: u32,
    /// Requested start index.
    pub offset: u32,
    /// First omitted index, or `null` at the end.
    pub next_offset: Option<u32>,
    /// One page in load order.
    pub rules: List<RuleInfo, RULE_PAGE_SIZE>,
}

/// Maximum rules per `rules.list` answer.
pub const RULE_PAGE_SIZE: usize = 64;

/// Parameters of `allowlist.list` and `actions.list`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordsParams {
    /// Exclusive entry id or audit sequence. Omit for the newest page.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub before: Option<u64>,
}

/// Eight maximum-size lineage values fit even with six-byte JSON escapes.
pub const ALLOWLIST_PAGE_SIZE: usize = 8;
/// Maximum action records per `actions.list` answer.
pub const ACTIONS_PAGE_SIZE: usize = 32;

/// A stored exemption, not necessarily active in the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistRow {
    /// Stable entry id.
    #[serde(with = "wire::decimal_u64")]
    pub id: u64,
    /// Scope name.
    pub scope: Ident,
    /// Full stored bytes, including lineage separators.
    pub value: Text<16_387>,
    /// Optional restriction to one rule.
    pub rule: Option<NameText>,
    /// Wall clock expiry, or no expiry.
    pub expires: Option<WallTime>,
    /// When the operator added the entry.
    pub added: WallTime,
    /// Operator identity; no name for read-only peers.
    pub added_by: User,
    /// Operator note; redacted for read-only peers.
    pub reason: MessageText,
}

/// One `allowlist` line, newest id first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistPage {
    /// Agent answering the request, not necessarily the writer.
    pub boot_id: BootId,
    /// Last returned id when older rows exist.
    #[serde(with = "wire::opt_decimal_u64")]
    pub next_before: Option<u64>,
    /// Stored entries, including any awaiting expiry removal.
    pub entries: List<AllowlistRow, ALLOWLIST_PAGE_SIZE>,
}

/// The only allowlist target metadata published in action history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAllowlist {
    /// Entry id, even if the entry has been removed.
    #[serde(with = "wire::decimal_u64")]
    pub id: u64,
    /// Scope name, not the stored value.
    pub scope: Ident,
}

/// Public action metadata; no operator identities, free text or raw targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRow {
    /// Store sequence, independent of alert change positions.
    #[serde(with = "wire::decimal_u64")]
    pub seq: u64,
    /// When the action was recorded.
    pub at: WallTime,
    /// Stored action name.
    pub action: AuditAction,
    /// Actor kind only.
    pub actor: ActorKind,
    /// Recorded result.
    pub outcome: Ident,
    /// Whether the action was requested as a simulation.
    pub dry_run: bool,
    /// Related alert, if any, including the originating boot.
    pub alert: Option<EventKey>,
    /// Subject of an allowlist change, otherwise absent.
    pub allowlist: Option<ActionAllowlist>,
}

/// One `actions` line, newest sequence first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionsPage {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// Last returned sequence when older rows exist.
    #[serde(with = "wire::opt_decimal_u64")]
    pub next_before: Option<u64>,
    /// Action history in store order, not wall time.
    pub actions: List<ActionRow, ACTIONS_PAGE_SIZE>,
}

/// Most incidents in one `incidents` page: the store's page size.
pub const INCIDENTS_PAGE_SIZE: usize = 100;

/// Most alert keys in one `incident` answer: the engine's alerts per
/// incident (INCIDENTS.md section 5).
pub const INCIDENT_ALERTS_MAX: usize = 64;

/// Parameters of `incidents.list`, both optional: without `since` the
/// list starts at the oldest stored incident; `limit` above
/// [`INCIDENTS_PAGE_SIZE`] is lowered to it. Unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentsListParams {
    /// List the incidents changed after this cursor (from `incidents` or
    /// `alerts.list`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Cursor>,
    /// The most incidents to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<PageSize>,
}

/// Parameters of `incidents.show`.
///
/// Wire form: `{"incident":{"boot_id":"<uuid>","event_id":"<decimal>"}}`,
/// the key of the alert that opened it; unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentsShowParams {
    /// The incident's id.
    pub incident: EventKey,
}

/// When and why an incident closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentClosed {
    /// Wall clock.
    pub at: WallTime,
    /// `idle`, `span`, `full`, `overflow`, `restart` or `recovered`
    /// (INCIDENTS.md sections 3 and 6); other names may follow.
    pub reason: Ident,
}

/// One stored incident's state, without its alert keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentRow {
    /// The key of the alert that opened it.
    pub id: EventKey,
    /// Its latest change position, as `alerts.list` cursors are.
    pub cursor: Cursor,
    /// Never below its highest alert's.
    pub severity: Severity,
    /// The earliest first seen of its alerts.
    pub first_seen: WallTime,
    /// The latest last seen of its alerts.
    pub last_seen: WallTime,
    /// The process of the alert that opened it.
    pub root: Option<ProcessKey>,
    /// The login session leader of that process.
    pub session: Option<ProcessKey>,
    /// `null` while open.
    pub closed: Option<IncidentClosed>,
    /// Stored alerts linked to it.
    #[serde(with = "wire::decimal_u64")]
    pub alert_count: u64,
}

/// One `incidents` line, oldest change first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentsPage {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// Where the next page starts: the last incident's cursor, else the
    /// `since` asked for; `null` for an empty first page.
    pub cursor: Option<Cursor>,
    /// The page is full: more incidents may follow after `cursor`.
    pub more: bool,
    /// The incidents.
    pub incidents: List<IncidentRow, INCIDENTS_PAGE_SIZE>,
}

/// One `incident` line: an incident and its alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentDetail {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// The incident.
    pub incident: IncidentRow,
    /// Keys of its stored alerts in store order; cut (and flagged) only
    /// for a store holding more than the engine links.
    pub alerts: List<EventKey, INCIDENT_ALERTS_MAX>,
}

/// Parameters of `allowlist.add` (ALLOWLISTS.md sections 2 and 3). The
/// operator and the time come from the agent, never from the request;
/// unknown fields are rejected. A truncated `value`, `rule` or `reason`
/// is refused, not stored cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistAddParams {
    /// `path`, `hash`, `lineage`, `user` or `rule`.
    pub scope: Ident,
    /// The value bytes: a lineage joins its paths with one NUL byte.
    pub value: Text<16_387>,
    /// Only alerts of this rule; not with scope `rule`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<NameText>,
    /// When the entry stops matching; after now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<WallTime>,
    /// Why: 1 to 512 bytes, no control character.
    pub reason: MessageText,
}

/// Parameters of `allowlist.remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistRemoveParams {
    /// The entry id, as `allowlist.list` shows it.
    #[serde(with = "wire::decimal_u64")]
    pub id: u64,
}

/// One `allowlist_changed` line: the entry added or removed. The new set
/// is in force when it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistChanged {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// `false`: added; `true`: removed.
    pub removed: bool,
    /// The entry as stored.
    pub entry: AllowlistRow,
}

/// Parameters of `rules.set`: at least one of `mode` and `severity`;
/// unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSetParams {
    /// The rule id.
    pub rule: NameText,
    /// The rule's mode (RULES.md 9.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// The rule's severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

/// Parameters of `rules.reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesResetParams {
    /// The rule id.
    pub rule: NameText,
}

/// Parameters of `config.reload`: none. Unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigReloadParams {}

/// One `policy` line: what a local policy change did on disk and the
/// reload after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChanged {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// The managed file's name in the local rule directory (no
    /// directory); `null` for `config.reload`.
    pub file: Option<NameText>,
    /// `written`, `removed` or `unchanged`; `null` for `config.reload`.
    pub file_change: Option<Ident>,
    /// The reload applied the files: the change is in force.
    pub reloaded: bool,
    /// Why the reload was refused: the files stay as written and apply at
    /// the next reload or start that accepts them.
    pub refused: Option<MessageText>,
    /// The running generation after it (`rules.list`'s).
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
}

/// Parameters of `respond`. The peer supplies the operator identity and
/// the agent resolves the target; neither is accepted in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RespondWire")]
pub struct RespondParams {
    /// Stored alert that prompted the request.
    pub alert: EventKey,
    /// Operator's choice, independent of any rule actions.
    pub action: ManualAction,
    /// Omitted for preview. Otherwise the preview's agent boot and audit
    /// sequence, not the alert's boot and event id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apply: Option<EventKey>,
    /// Original effect audit sequence, required exactly for recovery.
    #[serde(
        serialize_with = "wire::opt_decimal_u64::serialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub receipt: Option<u64>,
    /// Permit quarantine of a package-owned file. No other override.
    #[serde(skip_serializing_if = "is_false")]
    pub force: bool,
}

// Unlike additive event data, a selector must be an object with exactly
// the two key fields. Do not change EventKey decoding for older clients.
struct RespondKey(EventKey);

impl<'de> Deserialize<'de> for RespondKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = RespondKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an event key object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<RespondKey, A::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Key {
                    boot_id: BootId,
                    event_id: EventId,
                }
                let Key { boot_id, event_id } =
                    Key::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(RespondKey(EventKey { boot_id, event_id }))
            }
        }
        d.deserialize_map(KeyVisitor)
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ReceiptSeq(#[serde(with = "wire::decimal_u64")] u64);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RespondWire {
    alert: RespondKey,
    action: ManualAction,
    #[serde(default, deserialize_with = "present")]
    apply: Option<RespondKey>,
    #[serde(default, deserialize_with = "present")]
    receipt: Option<ReceiptSeq>,
    #[serde(default)]
    force: bool,
}

impl TryFrom<RespondWire> for RespondParams {
    type Error = &'static str;

    fn try_from(wire: RespondWire) -> Result<Self, Self::Error> {
        let apply = wire.apply.map(|key| key.0);
        let receipt = wire.receipt.map(|seq| seq.0);
        if apply.is_some_and(|key| key.event_id.get() == 0) || receipt == Some(0) {
            return Err("expected a positive audit sequence");
        }
        if wire.action.is_recovery() != receipt.is_some() {
            return Err("receipt required exactly for recovery");
        }
        if wire.force && wire.action != ManualAction::Quarantine {
            return Err("force applies only to quarantine");
        }
        Ok(Self {
            alert: wire.alert.0,
            action: wire.action,
            apply,
            receipt,
            force: wire.force,
        })
    }
}

/// One `respond` answer, without private target or operator metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespondResult {
    /// Agent that audited this request.
    pub boot_id: BootId,
    /// Reviewed alert.
    pub alert: EventKey,
    /// Requested action.
    pub action: ManualAction,
    /// Audit sequence of this result. Only a successful preview can be confirmed.
    #[serde(with = "wire::decimal_u64")]
    pub seq: u64,
    /// Whether the request was a preview.
    pub dry_run: bool,
    /// Recorded result of the request.
    pub outcome: ActionOutcome,
    /// Bounded explanation for the operator.
    pub summary: MessageText,
}

/// Parameters of `observations`: none. Unknown fields are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationsParams {}

/// Parameters of `scan`: the absolute path of a file or directory. The
/// agent refuses a truncated or relative path, or one with a NUL byte.
/// Unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanParams {
    /// What to scan.
    pub path: PathText,
}

/// Most rule ids one `scan_file` line names: one IOC list and the 16 YARA
/// rules a verdict keeps.
pub const SCAN_MATCHES_MAX: usize = 17;

/// One `scan_file` line: the result for one entry of a `scan`. Every file
/// looked at gets one; a directory only when it was not entered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFile {
    /// The requested path joined with the names below it.
    pub path: PathText,
    /// `matched`, `clean`, `skipped` or `timed_out`. Only `clean` says
    /// that nothing matched.
    pub outcome: Ident,
    /// Why a `skipped` entry was not scanned: `too_large`, `symlink`
    /// (never followed), `special` (FIFO, socket or device, never
    /// opened), `not_regular`, `other_filesystem` (never crossed),
    /// `excluded` (a virtual file system such as `/proc`), `unreadable`,
    /// `changed` (while it was read), `too_deep`, `no_detector` (no
    /// applicable check) or `error` (the scanner failed); `null` otherwise.
    pub reason: Option<Ident>,
    /// The content's SHA-256, when the file was read in full.
    pub sha256: Option<Sha256>,
    /// The rule ids that matched, as on the alerts they raise:
    /// `ioc:<list id>` and `yara:<namespace>:<rule>`.
    pub matches: List<NameText, SCAN_MATCHES_MAX>,
    /// SHA-256 indicator check: `checked`, `unavailable`, `not_target`,
    /// `timed_out`, `skipped` or `failed`. Missing means unknown, even
    /// with a digest or a legacy `clean` outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ioc_check: Option<Ident>,
    /// YARA check, with the same states as `ioc_check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yara_check: Option<Ident>,
}

/// Body of `scan`: the summary after the `scan_file` lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Agent answering the request.
    pub boot_id: BootId,
    /// The running generation scanned with (`rules.list`'s).
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// SHA-256 indicators loaded.
    #[serde(with = "wire::decimal_u64")]
    pub ioc_hashes: u64,
    /// YARA rules loaded.
    #[serde(with = "wire::decimal_u64")]
    pub yara_rules: u64,
    /// `scan_file` lines sent: the sum of the four counts below.
    pub files: u32,
    /// Entries that matched.
    pub matched: u32,
    /// Entries scanned without a match.
    pub clean: u32,
    /// Entries not scanned.
    pub skipped: u32,
    /// Entries whose scan ran out of time.
    pub timed_out: u32,
    /// Bytes read from scanned files.
    #[serde(with = "wire::decimal_u64")]
    pub bytes: u64,
    /// How long the scan took.
    #[serde(with = "wire::decimal_u64")]
    pub elapsed_ns: u64,
    /// Why the scan ended before every entry was looked at:
    /// `time_limit`, `entry_limit`, `file_limit`, `byte_limit` or
    /// `shutdown`; `null` when it finished.
    pub stopped: Option<Ident>,
    /// Complete checks and no missing findings at enqueue. Not a verdict
    /// of no matches or proof of persistence. Missing means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete: Option<bool>,
    /// Findings accepted into the alert inbox, not committed writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_queued: Option<u32>,
    /// Findings not accepted into the inbox. Missing means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_dropped: Option<u32>,
}

/// Most processes in one `observations` sample: the whole live process
/// list (`processes.list`).
pub const OBSERVATION_PROCESSES_MAX: usize = 512;
/// Most socket holders in one `observations` sample.
pub const OBSERVATION_SOCKETS_MAX: usize = 4096;

/// Metadata of the file behind `/proc/<pid>/exe`. Untrusted and private:
/// the path is the link text, not proof of identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ObservedExecutable {
    /// Device and inode, unchanged across the link read.
    pub id: FileId,
    /// Link text; shorter than events to keep samples small.
    pub path: Text<512>,
    /// Size in bytes.
    #[serde(with = "wire::decimal_u64")]
    pub size_bytes: u64,
    /// `st_mode`, file type bits included.
    pub mode: u32,
    /// Modification time in seconds since the epoch, possibly negative.
    #[serde(with = "wire::decimal_i64")]
    pub mtime_secs: i64,
    /// Local package ownership hint, not proof of file integrity or trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<NameText>,
    /// Whether the file checksum agrees with the host dpkg record for
    /// `package`. Absent when unknown; agreement does not establish trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_checksum: Option<bool>,
}

// Keep the derived wire format, but discard an orphaned checksum in both directions.
impl Serialize for ObservedExecutable {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.package.is_none() && self.package_checksum.is_some() {
            let mut exe = self.clone();
            exe.package_checksum = None;
            return Self::serialize(&exe, s);
        }
        Self::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for ObservedExecutable {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut exe = Self::deserialize(d)?;
        if exe.package.is_none() {
            exe.package_checksum = None;
        }
        Ok(exe)
    }
}

/// One sampled process. Unknown facts are omitted or `null`, never zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProcess {
    /// The exact lifetime both `stat` reads matched.
    pub key: ProcessKey,
    /// Kernel state letter.
    pub state: char,
    /// User plus system time in clock ticks (100 per second), cumulative;
    /// compare only within the same key.
    #[serde(with = "wire::decimal_u64")]
    pub cpu_ticks: u64,
    /// Resident set size.
    #[serde(with = "wire::decimal_u64")]
    pub rss_bytes: u64,
    /// Innermost cgroup v2 `.service` name: a display hint, not authority.
    pub service: Option<Text<255>>,
    /// Executable metadata: `null` for a kernel thread, which has none,
    /// or when not read (see `gaps`).
    pub executable: Option<ObservedExecutable>,
    /// Observed leader of the kernel session, not a login identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_leader: Option<ProcessKey>,
    /// Device and inode of the sampled network namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_namespace: Option<FileId>,
}

closed_enum! {
    /// TCP state at the sample, not a history, direction, byte count or
    /// outcome of a particular connection attempt.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    ObservedTcpState {
        /// Established connection.
        Established => "established",
        /// Waiting for a reply to a SYN.
        SynSent => "syn_sent",
        /// Waiting for acknowledgment of a SYN-ACK.
        SynRecv => "syn_recv",
        /// Waiting for acknowledgment of a FIN or the peer's FIN.
        FinWait1 => "fin_wait1",
        /// Waiting for the peer's FIN after acknowledgment of a FIN.
        FinWait2 => "fin_wait2",
        /// Waiting for delayed segments to expire.
        TimeWait => "time_wait",
        /// Closed socket.
        Close => "close",
        /// Waiting for a local close after the peer's FIN.
        CloseWait => "close_wait",
        /// Waiting for acknowledgment of the final FIN.
        LastAck => "last_ack",
        /// Listening socket.
        Listen => "listen",
        /// Simultaneous close in progress.
        Closing => "closing",
        /// Half-open request socket.
        NewSynRecv => "new_syn_recv",
        /// Bound but inactive socket.
        BoundInactive => "bound_inactive",
    }
}

/// One TCP or UDP socket held by a sampled process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSocket {
    /// The holder. A shared socket has one entry per holder.
    pub owner: ProcessKey,
    /// The socket inode, the same for every holder.
    #[serde(with = "wire::decimal_u64")]
    pub inode: u64,
    /// Protocol and addresses; never a direction.
    pub connection: Connection,
    /// A TCP listener or a UDP socket without a peer.
    pub listening: bool,
    /// Absent for UDP, unknown states and older samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_state: Option<ObservedTcpState>,
}

impl ObservedSocket {
    /// Whether a reported state agrees with the protocol and listener flag.
    pub fn valid_tcp_state(&self) -> bool {
        self.tcp_state.is_none_or(|state| {
            self.connection.protocol == crate::Protocol::Tcp
                && (state == ObservedTcpState::Listen) == self.listening
        })
    }
}

/// Observed transitions of one outbound TCP socket. Times use `CLOCK_BOOTTIME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpFlow {
    /// Original connecting lifetime, not necessarily the holder or sender.
    pub process: ProcessKey,
    /// Peer of the outbound attempt.
    pub remote: SocketAddr,
    /// Entry into `SYN_SENT`.
    pub started: MonoTime,
    /// Observed establishment. Absence does not imply failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub established: Option<MonoTime>,
    /// Observed close, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<MonoTime>,
    /// Explicit `SYN_SENT` to `CLOSE` transition only.
    pub failed: bool,
    /// Socket `bytes_sent` at close, not total wire traffic.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub sent: Option<u64>,
    /// Socket `bytes_received` at close, not total wire traffic.
    #[serde(
        default,
        with = "wire::opt_decimal_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub received: Option<u64>,
}

impl TcpFlow {
    /// Whether the lifetime, transitions and optional close counters agree.
    pub fn valid(&self) -> bool {
        let last = self.established.unwrap_or(self.started);
        self.process.pid() != 0
            && self.process.start_ns() <= self.started.as_nanos()
            && self.started.as_nanos() != 0
            && self.remote.port() != 0
            && !self.remote.ip().is_unspecified()
            && !self.remote.ip().is_multicast()
            && last >= self.started
            && self.sent.is_some() == self.received.is_some()
            && match self.closed {
                Some(end) => end >= last && (!self.failed || self.established.is_none()),
                None => self.established.is_some() && !self.failed && self.sent.is_none(),
            }
    }
}

/// One local UDP packet observation, not evidence of delivery or a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpObservation {
    /// Local endpoint at observation.
    pub local: SocketAddr,
    /// Other packet endpoint.
    pub remote: SocketAddr,
    /// True for a locally observed outgoing packet.
    pub outbound: bool,
    /// When observed on `CLOCK_BOOTTIME`.
    pub at: MonoTime,
    /// UDP payload length in bytes.
    pub bytes: u32,
    /// Lowercase ASCII question name of a standard DNS query, without a final dot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<NameText>,
}

impl UdpObservation {
    /// Check packet bounds and the optional question, not the peer's identity.
    pub fn valid(&self) -> bool {
        let max_payload = if self.local.is_ipv4() { 65_507 } else { 65_527 };
        self.at.as_nanos() != 0
            && self.local.is_ipv4() == self.remote.is_ipv4()
            && [self.local, self.remote]
                .iter()
                .all(|ep| ep.port() != 0 && !ep.ip().is_unspecified() && !ep.ip().is_multicast())
            && self.bytes <= max_payload
            && self.query.as_ref().is_none_or(|name| {
                // DNS header, label lengths and root, QTYPE and QCLASS.
                self.outbound
                    && self.remote.port() == 53
                    && self.bytes as usize >= 18 + name.len()
                    && valid_question_name(name)
            })
    }
}

pub(crate) fn valid_question_name(name: &NameText) -> bool {
    !name.is_truncated()
        && name.len() <= 253
        && name.as_bytes().split(|&b| b == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
                && label
                    .iter()
                    .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}

/// Reads that did not count, by cause. Counts of causes, not of distinct
/// processes; never proof of inactivity. Every field is required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationGaps {
    /// Gone before or during the read.
    pub missing: u32,
    /// Permission denied.
    pub denied: u32,
    /// Other read errors.
    pub failed: u32,
    /// Content that did not parse.
    pub malformed: u32,
    /// Identity changed, exiting, or an ambiguous socket match.
    pub stale: u32,
    /// Limits reached, not the size of the unseen part.
    pub limited: u32,
    /// Sockets of another network namespace, not listed.
    pub other_namespace: u32,
    /// Socket holders in no TCP or UDP table: raw, packet and other
    /// sockets the sample does not list, or ones that closed. Unix and
    /// netlink sockets are local IPC and not counted.
    pub unmatched: u32,
}

/// Body of `observations`: one sample of the live process list, not a
/// census and not a history. The agent drops processes from the end, with
/// their sockets, when the answer would not fit one line, and counts that
/// as one `limited` gap.
///
/// `gaps` covers processes and executable metadata, `socket_gaps` the
/// additional descriptor and table reads; both stay separate. `incomplete`
/// is true whenever anything was not covered: fewer keys offered than
/// eligible, an incomplete or truncated process list, or any gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSample {
    /// Process keys are valid only within this boot.
    pub boot_id: BootId,
    /// When the sample started, on `CLOCK_BOOTTIME` like `processes`.
    pub observed_ns: MonoTime,
    /// Age when answered.
    #[serde(with = "wire::decimal_u64")]
    pub age_ns: u64,
    /// The last refresh failed or the sample is older than two intervals.
    pub stale: bool,
    /// Coverage is partial (see the type docs).
    pub incomplete: bool,
    /// Keys in the live process list when the sample started.
    pub eligible: u32,
    /// Keys sampled: the whole live list, at most 512.
    pub offered: u32,
    /// Processes whose reads matched their key, in sample order.
    pub processes: List<ObservedProcess, OBSERVATION_PROCESSES_MAX>,
    /// Sockets of the sampled processes.
    pub sockets: List<ObservedSocket, OBSERVATION_SOCKETS_MAX>,
    /// Process and executable gaps.
    pub gaps: ObservationGaps,
    /// Descriptor and network table gaps.
    pub socket_gaps: ObservationGaps,
    /// Recent TCP activity, newest first, independent of the sampled holders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flows: Option<List<TcpFlow, 64>>,
    /// Recent UDP observations, newest first, independent of the holder sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_activity: Option<List<UdpObservation, 64>>,
}

impl ObservationSample {
    /// Check the optional recent lists independently of process and socket coverage.
    pub fn valid_activity(&self) -> bool {
        self.tcp_flows.as_ref().is_none_or(|flows| {
            !flows.is_truncated()
                && flows.items().iter().all(TcpFlow::valid)
                && flows
                    .items()
                    .is_sorted_by(|a, b| a.closed.or(a.established) >= b.closed.or(b.established))
        }) && self.udp_activity.as_ref().is_none_or(|packets| {
            !packets.is_truncated()
                && packets.items().iter().all(UdpObservation::valid)
                && packets.items().is_sorted_by(|a, b| a.at >= b.at)
        })
    }
}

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
/// Wire form: `{"since":"<cursor>","limit":<number>,"acknowledged":false}`,
/// all optional: without `since` the list starts at the oldest stored
/// alert, without `limit` a page holds at most [`PAGE_MAX_ITEMS`], without
/// `acknowledged` both states are listed. Unknown fields are rejected, so
/// an agent older than `acknowledged` (P5.1.1) answers `invalid_request`
/// instead of listing every alert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsListParams {
    /// List the alerts stored after this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Cursor>,
    /// The most alerts to return; [`PageSize::MAX`] when `None`. The
    /// answer holds exactly this many alerts when at least this many
    /// match after `since`, and fewer only on the last page: a client
    /// stops paging at a short page. An agent whose store returns smaller
    /// pages fills the answer from several store reads; it never cuts a
    /// page short while more alerts match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<PageSize>,
    /// Only acknowledged (`true`) or only unacknowledged (`false`)
    /// alerts, by their state when the page is read; both when `None`. A
    /// reopened alert is unacknowledged. The cursor still moves past the
    /// alerts left out, so paging with a filter misses none that match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<bool>,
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

/// Parameters of `alerts.ack`.
///
/// Wire form: `{"alert":{"boot_id":"<uuid>","event_id":"<decimal>"}}`, as
/// for `alerts.get`, optionally with both `"if_cursor":"<cursor>"` and
/// `"if_agent_boot_id":"<uuid>"` ([`AckCondition`]). One of the two alone,
/// `null` or an invalid value is `invalid_request`. Unknown fields are
/// rejected, so no operator name or other identity can be passed in; an
/// agent older than the condition rejects it the same way instead of
/// acknowledging unconditionally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AckWire", into = "AckWire")]
pub struct AlertsAckParams {
    /// The alert's event key.
    pub alert: EventKey,
    /// Acknowledge only the reviewed revision; `None` is the key-only,
    /// idempotent form.
    pub condition: Option<AckCondition>,
}

/// What a conditional `alerts.ack` requires, compared before any write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckCondition {
    /// The reviewed `alert` line's `cursor`: the alert is still open at
    /// exactly this change position. Never a page or `end` cursor.
    pub cursor: Cursor,
    /// The `boot_id` of the agent that served the review: the running
    /// agent's own, not the alert key's.
    pub agent_boot_id: BootId,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AckWire {
    alert: EventKey,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    if_cursor: Option<Cursor>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    if_agent_boot_id: Option<BootId>,
}

/// A field that is there must hold a value: `null` is an error.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl TryFrom<AckWire> for AlertsAckParams {
    type Error = &'static str;

    fn try_from(wire: AckWire) -> Result<Self, Self::Error> {
        let condition = match (wire.if_cursor, wire.if_agent_boot_id) {
            (Some(cursor), Some(agent_boot_id)) => Some(AckCondition {
                cursor,
                agent_boot_id,
            }),
            (None, None) => None,
            _ => return Err("if_cursor and if_agent_boot_id go together"),
        };
        Ok(Self {
            alert: wire.alert,
            condition,
        })
    }
}

impl From<AlertsAckParams> for AckWire {
    fn from(params: AlertsAckParams) -> Self {
        let (if_cursor, if_agent_boot_id) = params
            .condition
            .map(|c| (c.cursor, c.agent_boot_id))
            .unzip();
        Self {
            alert: params.alert,
            if_cursor,
            if_agent_boot_id,
        }
    }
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
    /// Encodes one line including `\n`, checking network parameters and [`REQUEST_LINE_MAX_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, LineError> {
        if matches!(&self.request, Request::NetworkList(params) if !params.valid()) {
            return Err(LineError::InvalidBody);
        }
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
    /// (a line without a readable `id`, whatever else is wrong with it,
    /// and anything else; the agent then closes the connection).
    pub fn code(&self) -> ErrorCode {
        if self.id.is_none() {
            return ErrorCode::Malformed;
        }
        match self.error {
            LineError::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            LineError::UnknownRequest => ErrorCode::UnknownRequest,
            LineError::InvalidBody => ErrorCode::InvalidRequest,
            _ => ErrorCode::Malformed,
        }
    }

    /// The `error` line that answers the request: with its id, or without
    /// one ([`ConnectionError::Malformed`]) when the line had no readable
    /// id.
    pub fn response(&self) -> ResponseLine {
        let Some(id) = self.id else {
            return ConnectionError::Malformed(self.error).response();
        };
        ResponseLine {
            id: Some(id),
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

/// A condition of the connection, not of one request: the only kind of
/// line the agent sends without an `id`. The agent sends one `error` line
/// with [`ConnectionError::code`] and closes the connection.
///
/// A client that pipelined requests matches answers by `id`: every
/// request whose last line arrived before the id-less line was answered
/// in full; no request after it was served (the agent reads requests in
/// order and answers each before it reads the next). After `busy` the
/// client may send those requests again on a new connection; after
/// `malformed` it must fix the line first.
///
/// The connection may end with a reset instead of a clean end of stream
/// when the client sent bytes the agent did not read; the error line is
/// still read first. Idle, request and write timeouts close the
/// connection without a line, as does a shutdown for a connection that is
/// not subscribed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionError {
    /// A line without a readable header or `id`, or longer than
    /// [`REQUEST_LINE_MAX_BYTES`]: code `malformed`.
    Malformed(LineError),
    /// The agent already serves its most connections, `max`: code
    /// `busy`, before any request is read.
    TooManyClients {
        /// The agent's connection limit.
        max: usize,
    },
}

impl ConnectionError {
    /// The error code: `malformed` or `busy`.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Malformed(_) => ErrorCode::Malformed,
            Self::TooManyClients { .. } => ErrorCode::Busy,
        }
    }

    /// The `error` line, without an `id`.
    pub fn response(&self) -> ResponseLine {
        ResponseLine {
            id: None,
            response: Response::Error(ErrorBody {
                code: self.code(),
                message: MessageText::from(self.to_string().as_str()),
            }),
        }
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => fmt::Display::fmt(error, f),
            Self::TooManyClients { max } => write!(
                f,
                "too many clients: at most {max} connections at once; try again later"
            ),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// What the agent sends: a result, an error or a stream message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Wire type `status`: the answer to `status`.
    Status(Status),
    /// Wire type `processes`: the answer to `processes.list`.
    Processes(ProcessList),
    /// Wire type `rules`: one page of `rules.list`.
    Rules(RuleList),
    /// Wire type `config`: the answer to `config.show`.
    Config(PublicConfig),
    /// Wire type `allowlist`: one page of `allowlist.list`.
    Allowlist(AllowlistPage),
    /// Wire type `actions`: one page of `actions.list`.
    Actions(ActionsPage),
    /// Wire type `observations`: the answer to `observations`.
    Observations(Box<ObservationSample>),
    /// Wire type `network`: one page of `network.list`.
    Network(Box<NetworkPage>),
    /// Wire type `incidents`: one page of `incidents.list`.
    Incidents(IncidentsPage),
    /// Wire type `incident`: the answer to `incidents.show`.
    Incident(Box<IncidentDetail>),
    /// Wire type `allowlist_changed`: the answer to `allowlist.add` and
    /// `allowlist.remove`.
    AllowlistChanged(Box<AllowlistChanged>),
    /// Wire type `policy`: the answer to `rules.set`, `rules.reset` and
    /// `config.reload`.
    Policy(PolicyChanged),
    /// Wire type `respond`: one audited manual action result.
    Respond(RespondResult),
    /// Wire type `scan_file`: one entry of a `scan`.
    ScanFile(Box<ScanFile>),
    /// Wire type `scan`: the summary of a `scan`.
    Scan(Box<ScanSummary>),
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
    /// Wire type `subscribed`: the subscription is accepted and live; the
    /// first line of every subscription, before any item.
    Subscribed(Subscribed),
}

impl Response {
    /// The wire `type` of this message.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Processes(_) => "processes",
            Self::Rules(_) => "rules",
            Self::Config(_) => "config",
            Self::Allowlist(_) => "allowlist",
            Self::Actions(_) => "actions",
            Self::Observations(_) => "observations",
            Self::Network(_) => "network",
            Self::Incidents(_) => "incidents",
            Self::Incident(_) => "incident",
            Self::AllowlistChanged(_) => "allowlist_changed",
            Self::Policy(_) => "policy",
            Self::Respond(_) => "respond",
            Self::ScanFile(_) => "scan_file",
            Self::Scan(_) => "scan",
            Self::Error(_) => "error",
            Self::Event(_) => EVENT,
            Self::Alert(_) => ALERT,
            Self::Lost(_) => "lost",
            Self::End(_) => "end",
            Self::Subscribed(_) => "subscribed",
        }
    }
}

/// The type name of a line that carries one stored alert.
const ALERT: &str = "alert";

struct ResponseBody<'a>(&'a Response);

impl Serialize for ResponseBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Response::Status(body) => body.serialize(s),
            Response::Processes(body) => body.serialize(s),
            Response::Rules(body) => body.serialize(s),
            Response::Config(body) => body.serialize(s),
            Response::Allowlist(body) => body.serialize(s),
            Response::Actions(body) => body.serialize(s),
            Response::Observations(body) => body.serialize(s),
            Response::Network(body) => body.serialize(s),
            Response::Incidents(body) => body.serialize(s),
            Response::Incident(body) => body.serialize(s),
            Response::AllowlistChanged(body) => body.serialize(s),
            Response::Policy(body) => body.serialize(s),
            Response::Respond(body) => body.serialize(s),
            Response::ScanFile(body) => body.serialize(s),
            Response::Scan(body) => body.serialize(s),
            Response::Error(body) => body.serialize(s),
            Response::Event(body) => body.serialize(s),
            Response::Alert(body) => body.serialize(s),
            Response::Lost(body) => body.serialize(s),
            Response::End(body) => body.serialize(s),
            Response::Subscribed(body) => body.serialize(s),
        }
    }
}

/// One line from the agent: `{"v":1,"id":"<id>","type":"<type>",
/// "body":<body>}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseLine {
    /// The request this line answers. `None` only on the `error` line of a
    /// [`ConnectionError`].
    pub id: Option<RequestId>,
    /// The message.
    pub response: Response,
}

impl ResponseLine {
    /// Encodes one line including `\n`, checking network scope and [`LINE_MAX_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, LineError> {
        if matches!(&self.response, Response::Network(page) if !page.valid()) {
            return Err(LineError::InvalidBody);
        }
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
            "processes" => Response::Processes(read_body(text).map_err(invalid)?),
            "rules" => Response::Rules(read_body(text).map_err(invalid)?),
            "config" => Response::Config(read_body(text).map_err(invalid)?),
            "allowlist" => Response::Allowlist(read_body(text).map_err(invalid)?),
            "actions" => Response::Actions(read_body(text).map_err(invalid)?),
            "observations" => Response::Observations(read_body(text).map_err(invalid)?),
            "network" => {
                let page: Box<NetworkPage> = read_body(text).map_err(invalid)?;
                if !page.valid() {
                    return Err(LineError::InvalidBody);
                }
                Response::Network(page)
            }
            "incidents" => Response::Incidents(read_body(text).map_err(invalid)?),
            "incident" => Response::Incident(read_body(text).map_err(invalid)?),
            "allowlist_changed" => Response::AllowlistChanged(read_body(text).map_err(invalid)?),
            "policy" => Response::Policy(read_body(text).map_err(invalid)?),
            "respond" => Response::Respond(read_body(text).map_err(invalid)?),
            "scan_file" => Response::ScanFile(read_body(text).map_err(invalid)?),
            "scan" => Response::Scan(read_body(text).map_err(invalid)?),
            "error" => Response::Error(read_body(text).map_err(invalid)?),
            "lost" => Response::Lost(read_body(text).map_err(invalid)?),
            "end" => Response::End(read_body(text).map_err(invalid)?),
            "subscribed" => Response::Subscribed(read_body(text).map_err(invalid)?),
            EVENT => match read_event_body(text)? {
                Ok(event) => Response::Event(Box::new(event)),
                Err(reason) => return skipped(reason),
            },
            ALERT => match read_event_body(text)? {
                Ok(item) => Response::Alert(Box::new(item)),
                Err(reason) => return skipped(reason),
            },
            _ => return skipped(SkipReason::UnknownType),
        };
        Ok(Decoded::Message(Self { id, response }))
    }
}

/// The start of every line the agent sends for one request:
/// `{"v":1,"id":"<id>",`. Made once per request and shared by reference
/// counting; [`SharedBody::line`] completes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineHead {
    id: RequestId,
    bytes: Arc<[u8]>,
}

impl LineHead {
    /// The head of the lines for request `id`.
    pub fn new(id: RequestId) -> Self {
        Self {
            id,
            bytes: format!("{{\"v\":{SCHEMA_VERSION},\"id\":\"{id}\",")
                .into_bytes()
                .into(),
        }
    }

    /// The request id.
    pub fn id(&self) -> RequestId {
        self.id
    }

    /// The head's bytes.
    pub fn bytes(&self) -> &Arc<[u8]> {
        &self.bytes
    }
}

/// One `event`, `alert` or `processes` message encoded once, for the lines of any
/// number of requests: `"type":"<type>","body":<body>}` and `\n`, the
/// part of the line after its [`LineHead`].
///
/// [`SharedBody::line`] joins a head and the body into exactly the bytes
/// [`ResponseLine::encode`] makes for that request, without serializing
/// the message again; the bytes are an `Arc<[u8]>`, so threads share one
/// copy. The body holds no line break but its final `\n` (the encoder
/// escapes every other one), and a line is made only if it fits in
/// [`LINE_MAX_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedBody(Arc<[u8]>);

impl SharedBody {
    /// The body of an `event` line. Fails only if the event does not fit
    /// in one line, which the limits on event values rule out.
    pub fn event(event: &Event) -> Result<Self, LineError> {
        Self::encode(EVENT, event)
    }

    /// A `processes` body shared by clients reading the same generation.
    pub fn processes(list: &ProcessList) -> Result<Self, LineError> {
        Self::encode("processes", list)
    }

    /// The body of an `alert` line. Fails only if the item does not fit in
    /// one line, which the limits on alert values rule out.
    pub fn alert(item: &AlertItem) -> Result<Self, LineError> {
        Self::encode(ALERT, item)
    }

    /// Encodes the line without an id, the shortest form, and keeps what
    /// follows `{"v":1,`.
    fn encode<B: Serialize>(ty: &str, body: &B) -> Result<Self, LineError> {
        let line = line::encode(&Line { id: None, ty, body }, LINE_MAX_BYTES)?;
        let start = format!("{{\"v\":{SCHEMA_VERSION},");
        let rest = line
            .strip_prefix(start.as_bytes())
            .ok_or(LineError::InvalidBody)?;
        Ok(Self(rest.into()))
    }

    /// The body's bytes.
    pub fn bytes(&self) -> &Arc<[u8]> {
        &self.0
    }

    /// The length of the line with `head`, its `\n` included.
    pub fn line_len(&self, head: &LineHead) -> usize {
        head.bytes.len() + self.0.len()
    }

    /// Whether the line with `head` is at most [`LINE_MAX_BYTES`] without
    /// its `\n`. A writer must not send a longer one.
    pub fn fits(&self, head: &LineHead) -> bool {
        self.line_len(head) <= LINE_MAX_BYTES + 1
    }

    /// The complete line for `head`'s request, `\n` included, or
    /// [`LineError::TooLong`] if it does not [fit](Self::fits).
    pub fn line(&self, head: &LineHead) -> Result<Vec<u8>, LineError> {
        if !self.fits(head) {
            return Err(LineError::TooLong);
        }
        Ok([&head.bytes[..], &self.0[..]].concat())
    }
}

/// Restart-only monitor policy, not evidence that a sensor is attached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorSettings {
    /// Observe local UDP endpoints and packet sizes.
    pub udp_monitor: bool,
    /// Include selected outgoing DNS question names.
    pub dns_queries: bool,
    /// Check eligible files directly in Downloads.
    pub scan_downloads: bool,
    /// Observe selected user persistence paths.
    pub watch_user_persistence: bool,
}

/// Alert delivery for this agent boot only. No continuity across restarts
/// or acknowledgement by a client is implied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryHealth {
    /// An unresolved delivery failure.
    pub degraded: bool,
    /// Failure episodes, including any current episode.
    #[serde(with = "wire::decimal_u64")]
    pub episodes: u64,
    /// Known unrecoverable losses.
    #[serde(with = "wire::decimal_u64")]
    pub losses: u64,
    /// Retry attempts, not successes.
    #[serde(with = "wire::decimal_u64")]
    pub retries: u64,
    /// Age of the last verified write, unknown until one succeeds.
    pub last_write_age_s: Option<u32>,
    /// Live bytes measured at the last successful prune exceeded the budget.
    /// A refused write alone does not set this flag.
    pub over_budget: bool,
}

/// One bounded observation. Names and reasons are snake-case codes, not
/// paths, packet data, rule text or system error messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCheck {
    /// Scope, e.g. `process_exec` or the name of a monitor setting.
    pub name: Ident,
    /// `live`, `off`, `restart_required`, `paused`, `degraded`, `stale`,
    /// `unavailable` or `unknown`.
    pub state: Ident,
    /// Evidence for the state, scoped to this agent run.
    pub reason: Ident,
    /// Whether this check must be live for a healthy summary.
    pub required: bool,
    /// Whole seconds since the last known successful check, capped at
    /// `u32::MAX`. Not the age of an event or proof of current coverage.
    /// Absent when unmeasured or reported by an older agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_age_s: Option<u32>,
}

/// Evidence sampled at [`Status::uptime_ns`] within [`Status::boot_id`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Successful reload count of the running configuration and rules.
    #[serde(with = "wire::decimal_u64")]
    pub generation: u64,
    /// Settings in the last accepted file (or startup defaults).
    pub requested: MonitorSettings,
    /// Settings actually applied at startup.
    pub running: MonitorSettings,
    /// Observations, distinct from both policy and startup probes.
    pub checks: List<CoverageCheck, 64>,
    /// Missing when delivery cannot be observed.
    pub delivery: Option<DeliveryHealth>,
    /// Latest manual summary only. Its own generation may be older.
    pub last_scan: Option<ScanSummary>,
}

/// Body of `status`: the agent's state.
///
/// Wire form: `{"agent_version":<Text>,"schema_version":1,
/// "host_id":"<uuid>","boot_id":"<uuid>","uptime_ns":"<decimal>",
/// "sensors":[<SensorStatus>,...],"pipeline":[<Counter>,...],
/// "capabilities":[<Capability>,...],"rule_health":<RuleHealth>,"coverage":<Coverage>}`.
/// `rule_health` and `coverage` are optional. Top-level lists are always
/// written; a missing list decodes as empty; unknown fields are ignored.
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
    /// Rule counters outside the full pipeline list. Absent means the
    /// agent does not report them, not that there were no failures. Boxed
    /// to keep every other control response small.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_health: Option<Box<RuleHealth>>,
    /// Absent on older agents: coverage is unknown, not healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Box<Coverage>>,
}

/// Rule input and evaluation counters since startup, as decimal strings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHealth {
    /// Home input dropped at the limits in RULES.md 5.6.
    #[serde(with = "wire::decimal_u64")]
    pub homes_dropped: u64,
    /// Homes that could not be resolved to a canonical path.
    #[serde(with = "wire::decimal_u64")]
    pub homes_unresolved: u64,
    /// Failed reads of the home directory list.
    #[serde(with = "wire::decimal_u64")]
    pub home_read_failures: u64,
    /// Evaluations that ran out of work budget, not queue drops.
    #[serde(with = "wire::decimal_u64")]
    pub evaluations_exhausted: u64,
    /// Active content counts, separate from the full pipeline counters.
    /// Omitted by older agents and when no content was loaded or skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<List<Counter, 5>>,
    /// `ioc.ip.local` list counts: `lists`, `stale`, `future`, `undated`.
    /// Absent means unreported, not zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_quality: Option<List<Counter, 4>>,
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
/// `{"name":"<name>","available":<bool>,"required":true,"detail":<Text>}`.
/// `required` is written only when true and `detail` only when known;
/// a missing `required` decodes as false.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// The capability.
    pub name: Ident,
    /// Whether this host has it. False also when the probe could not tell.
    pub available: bool,
    /// Whether a sensor this agent was built to run needs it (P1.4.3).
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Why it is unavailable, or how that was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<MessageText>,
}

open_enum! {
    /// A stable, machine-readable error code.
    ///
    /// Wire form: the lowercase name. Open set: a client that does not know
    /// a code keeps it in [`ErrorCode::Other`] and shows the message.
    ErrorCode {
        /// The line had no readable header or `id`, or was over the limit:
        /// a [`ConnectionError`], sent without an `id`; the agent closes the
        /// connection.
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
        /// An unexpected failure inside the agent while it served a valid
        /// request. Report it; retrying may not help.
        Internal => "internal",
        /// The agent knows the request but cannot serve it in this build or
        /// state, for example the alert requests before the alert store is
        /// wired in. Retrying the same agent does not help; another agent
        /// version or configuration may. The id is kept and the connection
        /// stays usable.
        Unavailable => "unavailable",
        /// The agent is at a limit for now, for example its connection
        /// limit. Transient: retry a read later, on a new connection when
        /// the agent closed this one. For a change request (`alerts.ack`)
        /// with an id, `busy` can also mean the agent stopped waiting for
        /// a change it had already submitted: its outcome is unknown, and
        /// a client checks the state before it decides, never retrying
        /// blindly.
        Busy => "busy",
        /// A conditional change found the target changed since it was
        /// reviewed (another revision, already acknowledged, or another
        /// running agent): nothing was written. Review it again; never
        /// retry the same condition or drop it.
        Stale => "stale",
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
/// Wire form: `{"cursor":"<cursor>","alert":<Event>,"state":<AlertState>}`.
/// The event's kind is `alert.raise`; its payload carries the count and,
/// in the evidence, first and last seen (the event's `ts_wall` when
/// absent). `state` (P5.1.1) is omitted by an agent that does not report
/// it, which a client shows as unknown, never as unacknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertItem {
    /// Pass as `since` to continue after this alert.
    pub cursor: Cursor,
    /// The alert's `alert.raise` event.
    pub alert: Event,
    /// The alert's operator state, when the agent reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<AlertState>,
}

/// The operator state of a stored alert, as the store holds it when the
/// line is made (DETECTION.md, alert model; store `alerts` and
/// `action_audit`).
///
/// Wire form: `{"acknowledged":<Acknowledged>,"reopened":true,
/// "history":<AlertHistory>}`. `acknowledged` is omitted while the
/// alert is unacknowledged, `reopened` when false; `history` is always
/// written, and a missing one decodes as empty. Unknown fields are
/// ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    /// Who acknowledged the alert and when; `None` while unacknowledged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<Acknowledged>,
    /// The alert was acknowledged before and repeated since, so it is
    /// unacknowledged again (an `alert.reopen` audit record after the
    /// latest `alert.acknowledge`). Never true while acknowledged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reopened: bool,
    /// The alert's latest audit records. `alerts.get` fills it;
    /// `alerts.list` and `alerts.tail` send it empty to keep their lines
    /// short.
    #[serde(default)]
    pub history: AlertHistory,
}

/// The latest audit records of an alert: at most [`ALERT_HISTORY_MAX`],
/// in audit order (the order the store wrote them, oldest first), and
/// whether earlier records were left out.
///
/// Audit order is not necessarily timestamp order: the wall clock can
/// jump between records. A reader shows the records in the order given
/// and never sorts them by `at`.
///
/// Unlike [`List`], which keeps the first items and drops the rest, this
/// type never chooses what to drop: [`AlertHistory::latest`] takes a
/// window the store already cut to the latest records. Decoding rejects
/// more than [`ALERT_HISTORY_MAX`] records instead of keeping the first
/// ones, so an oversized history is never read as its oldest records
/// shown as the newest (the `alert` line is then skipped as
/// undecodable).
///
/// Wire form: `[<AlertAudit>,...]` when nothing was left out;
/// `{"items":[<AlertAudit>,...],"truncated":true}` when earlier records
/// were left out (`truncated` false or missing in the object form means
/// none were). The object form ignores unknown fields; with `truncated`
/// true it needs at least one record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlertHistory {
    records: Vec<AlertAudit>,
    earlier_omitted: bool,
}

impl AlertHistory {
    /// The latest records, oldest first, as the store returns them, and
    /// whether the store left earlier ones out. `None` if there are more
    /// than [`ALERT_HISTORY_MAX`] records, or none while earlier ones were
    /// left out: the caller cuts the window, this type does not.
    pub fn latest(records: Vec<AlertAudit>, earlier_omitted: bool) -> Option<Self> {
        let valid = records.len() <= ALERT_HISTORY_MAX && !(earlier_omitted && records.is_empty());
        valid.then_some(Self {
            records,
            earlier_omitted,
        })
    }

    /// The records, in audit order, oldest first.
    pub fn records(&self) -> &[AlertAudit] {
        &self.records
    }

    /// Whether earlier records were left out.
    pub const fn earlier_omitted(&self) -> bool {
        self.earlier_omitted
    }
}

impl Serialize for AlertHistory {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !self.earlier_omitted {
            return self.records.serialize(s);
        }
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("items", &self.records)?;
        map.serialize_entry("truncated", &true)?;
        map.end()
    }
}

/// At most [`ALERT_HISTORY_MAX`] records; one more is an error, and
/// nothing after it is read.
struct HistoryWindow(Vec<AlertAudit>);

struct HistoryWindowVisitor;

impl<'de> Visitor<'de> for HistoryWindowVisitor {
    type Value = HistoryWindow;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at most {ALERT_HISTORY_MAX} audit records")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<HistoryWindow, A::Error> {
        let mut records = Vec::new();
        while let Some(record) = seq.next_element()? {
            if records.len() == ALERT_HISTORY_MAX {
                return Err(de::Error::invalid_length(ALERT_HISTORY_MAX + 1, &self));
            }
            records.push(record);
        }
        Ok(HistoryWindow(records))
    }
}

impl<'de> Deserialize<'de> for HistoryWindow {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(HistoryWindowVisitor)
    }
}

/// The object form of [`AlertHistory`].
#[derive(Deserialize)]
struct HistoryObject {
    items: HistoryWindow,
    #[serde(default)]
    truncated: bool,
}

struct AlertHistoryVisitor;

impl<'de> Visitor<'de> for AlertHistoryVisitor {
    type Value = AlertHistory;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of audit records or an object with `items`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<AlertHistory, A::Error> {
        let HistoryWindow(records) = HistoryWindowVisitor.visit_seq(seq)?;
        Ok(AlertHistory {
            records,
            earlier_omitted: false,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<AlertHistory, A::Error> {
        let object = HistoryObject::deserialize(de::value::MapAccessDeserializer::new(map))?;
        let HistoryWindow(records) = object.items;
        AlertHistory::latest(records, object.truncated)
            .ok_or_else(|| de::Error::custom("earlier audit records left out but none kept"))
    }
}

impl<'de> Deserialize<'de> for AlertHistory {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(AlertHistoryVisitor)
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// An acknowledgement: when and by whom.
///
/// Wire form: `{"at":"<ns>","by":<User>}`, both required; `by` is the
/// peer of the connection that sent the acknowledgement, as the agent
/// resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledged {
    /// When (wall clock).
    pub at: WallTime,
    /// The operator.
    pub by: User,
}

open_enum! {
    /// What an audit record of an alert says happened.
    ///
    /// Wire form: the store's action name. Open set: a client that does not
    /// know one keeps it in [`AuditAction::Other`] and shows the name.
    AuditAction {
        /// An operator acknowledged the alert.
        Acknowledge => "alert.acknowledge",
        /// A repeat made an acknowledged alert unacknowledged again.
        Reopen => "alert.reopen",
    }
}

open_enum! {
    /// Who acted in an audit record.
    ///
    /// Wire form: the lowercase name. Open set, as [`AuditAction`].
    ActorKind {
        /// The agent itself (dedupe, policy).
        Agent => "agent",
        /// An operator through the control socket.
        Operator => "operator",
    }
}

/// One audit record of an alert.
///
/// Wire form: `{"at":"<ns>","action":"alert.acknowledge","actor":"operator",
/// "user":<User>}`; `user` omitted when the actor has none (the agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertAudit {
    /// When (wall clock).
    pub at: WallTime,
    /// What happened.
    pub action: AuditAction,
    /// Who acted.
    pub actor: ActorKind,
    /// The operator, for operator actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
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
/// at the end of `alerts.list`: the change position after the last change
/// the agent read for the answer, past alerts the filter left out, or
/// the current end of the store when none was, so `alerts.tail` with it
/// as `since` misses nothing. It never moves backwards. A page with
/// fewer alerts than its limit was the last one; an agent that cannot
/// move past a full page's position fails the request instead of
/// answering the same position again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    /// Why the stream ended.
    pub reason: EndReason,
    /// Where to continue from, for lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

/// Body of `subscribed`: the first line of every accepted subscription,
/// sent before any item, `lost` or `end` line of it. From this line on the
/// stream is live. A refused subscription gets one `error` line instead.
///
/// Wire form: `{"boot_id":"<uuid>","next_event_id":"<decimal>"}` for
/// `events.tail`; `{"boot_id":"<uuid>","cursor":"<cursor>"}` for
/// `alerts.tail` (P1.6.1). Unknown fields are ignored.
///
/// The guarantee for `alerts.tail`: `cursor` is the live boundary, the
/// store's last change position when the subscription attached, read by
/// the store's only writer with no change in between. Every alert change
/// after it is sent, in increasing position, or counted in `lost`. With
/// `since`, the changes after `since` up to the boundary are sent first,
/// as `alerts.list` would list them: the latest state of each alert, so
/// a later change supersedes an earlier one, and positions have gaps
/// (incidents share the counter). Until a client has received the line at
/// the boundary it resumes from `since` or from the last `alert` line it
/// received, never from `cursor`; without `since` the stream starts at
/// `cursor`. After `lost` it lists the alerts of the dropped changes, in
/// their latest state, with `alerts.list` from the last cursor it received
/// before the first `lost` line, and never resumes from a later one.
///
/// A `since` past the boundary is no position of this store (it comes
/// from another store, or one reset since): the subscription is refused
/// with `invalid_request` instead of `subscribed`, and retrying the same
/// cursor cannot help; the client lists from the start. `since` equal to
/// the boundary is valid. Cursors are numeric change positions, so a
/// cursor from a replaced store that is not past this store's boundary
/// is accepted and read as a position of this store: not every store
/// replacement is detected.
///
/// The guarantee for `events.tail`: every event of this boot with an id
/// of at least `next_event_id` that the kind filter selects is sent on the
/// stream, in id order, or counted in a `lost` line, until the stream
/// ends; no event with a smaller id is sent. Without a kind filter and
/// without `lost`, the first event sent has exactly this id. Events with
/// smaller ids were stamped before the subscription took effect and are
/// not replayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscribed {
    /// The agent run that serves the stream; event ids count per boot.
    pub boot_id: BootId,
    /// `events.tail`: the id of the first event the stream may carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_event_id: Option<EventId>,
    /// `alerts.tail` (P1.6.1): the store position the live part of the
    /// stream continues from; alerts after it are sent or counted in
    /// `lost`, as `since` would list them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use super::*;
    use crate::line::tests::{SAMPLE_EVENT, sample_event};
    use crate::line::{json_error, read_body, read_event_body, read_header};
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
                line(10, Request::ProcessesList(ProcessesListParams {})),
                r#"{"v":1,"id":"10","type":"processes.list","body":{}}"#.to_owned(),
            ),
            (
                line(11, Request::RulesList(RulesListParams::default())),
                r#"{"v":1,"id":"11","type":"rules.list","body":{}}"#.to_owned(),
            ),
            (
                line(12, Request::ConfigShow(ConfigShowParams {})),
                r#"{"v":1,"id":"12","type":"config.show","body":{}}"#.to_owned(),
            ),
            (
                line(13, Request::AllowlistList(RecordsParams::default())),
                r#"{"v":1,"id":"13","type":"allowlist.list","body":{}}"#.to_owned(),
            ),
            (
                line(14, Request::ActionsList(RecordsParams { before: Some(8) })),
                r#"{"v":1,"id":"14","type":"actions.list","body":{"before":"8"}}"#.to_owned(),
            ),
            (
                line(15, Request::Observations(ObservationsParams {})),
                r#"{"v":1,"id":"15","type":"observations","body":{}}"#.to_owned(),
            ),
            (
                line(30, Request::NetworkList(NetworkParams { before: Some(9), limit: 4 })),
                r#"{"v":1,"id":"30","type":"network.list","body":{"before":"9","limit":4}}"#.to_owned(),
            ),
            (
                line(
                    16,
                    Request::Scan(ScanParams {
                        path: PathText::from("/tmp"),
                    }),
                ),
                r#"{"v":1,"id":"16","type":"scan","body":{"path":"/tmp"}}"#.to_owned(),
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
                        acknowledged: None,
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
                    8,
                    Request::AlertsList(AlertsListParams {
                        acknowledged: Some(false),
                        ..AlertsListParams::default()
                    }),
                ),
                r#"{"v":1,"id":"8","type":"alerts.list","body":{"acknowledged":false}}"#.to_owned(),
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
            (
                line(
                    9,
                    Request::AlertsAck(AlertsAckParams {
                        alert: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                        condition: None,
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"9","type":"alerts.ack","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}}}}}}"#
                ),
            ),
            (
                line(
                    10,
                    Request::AlertsAck(AlertsAckParams {
                        alert: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                        condition: Some(AckCondition {
                            cursor: Cursor::new("c12").unwrap(),
                            agent_boot_id: OTHER_BOOT.parse().unwrap(),
                        }),
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"10","type":"alerts.ack","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}},"if_cursor":"c12","if_agent_boot_id":"{OTHER_BOOT}"}}}}"#
                ),
            ),
            (
                line(
                    16,
                    Request::IncidentsList(IncidentsListParams {
                        since: Some(cursor("c7")),
                        limit: PageSize::new(5),
                    }),
                ),
                r#"{"v":1,"id":"16","type":"incidents.list","body":{"since":"c7","limit":5}}"#
                    .to_owned(),
            ),
            (
                line(
                    17,
                    Request::IncidentsShow(IncidentsShowParams {
                        incident: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"17","type":"incidents.show","body":{{"incident":{{"boot_id":"{BOOT}","event_id":"9"}}}}}}"#
                ),
            ),
            (
                line(
                    18,
                    Request::AllowlistAdd(AllowlistAddParams {
                        scope: ident("lineage"),
                        value: Text::from_bytes(b"/usr/bin/a\0/usr/bin/b"),
                        rule: Some(NameText::from("LOCAL-X")),
                        expires: Some(WallTime::from_unix_nanos(5)),
                        reason: MessageText::from("ticket 42"),
                    }),
                ),
                concat!(
                    r#"{"v":1,"id":"18","type":"allowlist.add","body":{"scope":"lineage","#,
                    r#""value":"/usr/bin/a\u0000/usr/bin/b","rule":"LOCAL-X","expires":"5","#,
                    r#""reason":"ticket 42"}}"#
                )
                .to_owned(),
            ),
            (
                line(19, Request::AllowlistRemove(AllowlistRemoveParams { id: u64::MAX })),
                r#"{"v":1,"id":"19","type":"allowlist.remove","body":{"id":"18446744073709551615"}}"#
                    .to_owned(),
            ),
            (
                line(
                    20,
                    Request::RulesSet(RulesSetParams {
                        rule: NameText::from("LNX-PERSIST-0004"),
                        mode: Some(Mode::Off),
                        severity: Some(Severity::Low),
                    }),
                ),
                r#"{"v":1,"id":"20","type":"rules.set","body":{"rule":"LNX-PERSIST-0004","mode":"off","severity":"low"}}"#
                    .to_owned(),
            ),
            (
                line(
                    21,
                    Request::RulesReset(RulesResetParams {
                        rule: NameText::from("LOCAL-X"),
                    }),
                ),
                r#"{"v":1,"id":"21","type":"rules.reset","body":{"rule":"LOCAL-X"}}"#.to_owned(),
            ),
            (
                line(22, Request::ConfigReload(ConfigReloadParams {})),
                r#"{"v":1,"id":"22","type":"config.reload","body":{}}"#.to_owned(),
            ),
            (
                line(
                    23,
                    Request::Respond(RespondParams {
                        alert: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                        action: ManualAction::Suspend,
                        apply: None,
                        receipt: None,
                        force: false,
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"23","type":"respond","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}},"action":"suspend"}}}}"#
                ),
            ),
            (
                line(
                    24,
                    Request::Respond(RespondParams {
                        alert: EventKey {
                            boot_id: BOOT.parse().unwrap(),
                            event_id: EventId::new(9),
                        },
                        action: ManualAction::Resume,
                        apply: Some(EventKey {
                            boot_id: OTHER_BOOT.parse().unwrap(),
                            event_id: EventId::new(u64::MAX),
                        }),
                        receipt: Some(u64::MAX - 1),
                        force: false,
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"24","type":"respond","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}},"action":"resume","apply":{{"boot_id":"{OTHER_BOOT}","event_id":"18446744073709551615"}},"receipt":"18446744073709551614"}}}}"#
                ),
            ),
        ]
    }

    const OTHER_BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";

    #[test]
    fn respond_accepts_only_alert_bound_requests_and_explicit_confirmations() {
        let key = format!(r#"{{"boot_id":"{BOOT}","event_id":"9"}}"#);
        let request = |alert: &str, fields: &str| {
            format!(r#"{{"v":1,"id":"3","type":"respond","body":{{"alert":{alert},{fields}}}}}"#)
        };
        let invalid = |line: String| {
            let error = request_error(&line);
            assert_eq!(error.id, Some(id(3)), "{line}");
            assert_eq!(error.code(), ErrorCode::InvalidRequest, "{line}");
        };
        for fields in [
            r#""action":"kill","actor":{"id":"0"}"#,
            r#""action":"kill","by":"root""#,
            r#""action":"kill","operator_pid":1"#,
            r#""action":"kill","uid":0"#,
            r#""action":"kill","target":{}"#,
            r#""action":"kill","pid":1"#,
            r#""action":"block_ip","ip":"192.0.2.1""#,
            r#""action":"quarantine","path":"/bin/example""#,
            r#""action":"kill","dry_run":false"#,
            r#""action":"kill","force":true"#,
            r#""action":"quarantine","force":1"#,
            r#""action":"kill","action":"kill_tree""#,
            r#""action":"block_exec""#,
            r#""action":"Kill""#,
            r#""action":"kill","apply":true"#,
            r#""action":"kill","apply":null"#,
            r#""action":"kill","apply":"1""#,
            r#""action":"kill","receipt":"1""#,
            r#""action":"kill","receipt":null"#,
            r#""action":"resume""#,
            r#""action":"restore","receipt":1"#,
            r#""action":"restore","receipt":"0""#,
            r#""action":"restore","receipt":"01""#,
            r#""action":"unblock","receipt":"18446744073709551616""#,
            r#""action":"unblock","receipt":"1","force":true"#,
        ] {
            invalid(request(&key, fields));
        }
        for bad in [
            format!(r#"{{"boot_id":"{BOOT}","event_id":"1","actor":"root"}}"#),
            format!(r#"{{"boot_id":"{BOOT}","event_id":1}}"#),
            format!(r#"{{"boot_id":"{BOOT}"}}"#),
            format!(r#"["{BOOT}","1"]"#),
        ] {
            invalid(request(&bad, r#""action":"kill""#));
            invalid(request(&key, &format!(r#""action":"kill","apply":{bad}"#)));
        }
        invalid(request(
            &key,
            &format!(r#""action":"kill","apply":{{"boot_id":"{BOOT}","event_id":"0"}}"#),
        ));
        for &action in ManualAction::ALL {
            let line = RequestLine {
                id: id(3),
                request: Request::Respond(RespondParams {
                    alert: serde_json::from_str(&key).unwrap(),
                    action,
                    apply: None,
                    receipt: action.is_recovery().then_some(1),
                    force: action == ManualAction::Quarantine,
                }),
            };
            assert_eq!(RequestLine::decode(&line.encode().unwrap()), Ok(line));
        }
    }

    #[test]
    fn conditional_acks_need_both_conditions_and_older_agents_refuse_them() {
        let alert = format!(r#""alert":{{"boot_id":"{BOOT}","event_id":"9"}}"#);
        let cursor = r#""if_cursor":"c12""#;
        let boot = format!(r#""if_agent_boot_id":"{OTHER_BOOT}""#);
        for body in [
            format!("{{{alert},{cursor}}}"),
            format!("{{{alert},{boot}}}"),
            format!(r#"{{{alert},"if_cursor":null,{boot}}}"#),
            format!(r#"{{{alert},{cursor},"if_agent_boot_id":null}}"#),
            format!(r#"{{{alert},"if_cursor":"",{boot}}}"#),
            format!(r#"{{{alert},"if_cursor":"c 1",{boot}}}"#),
            format!(r#"{{{alert},{cursor},"if_agent_boot_id":"not-a-uuid"}}"#),
            format!(r#"{{{alert},{cursor},"if_agent_boot_id":7}}"#),
            format!(r#"{{{alert},{cursor},{boot},"by":"root"}}"#),
        ] {
            let line = format!(r#"{{"v":1,"id":"3","type":"alerts.ack","body":{body}}}"#);
            let error = RequestLine::decode(line.as_bytes()).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidRequest, "{body}");
        }
        let both = format!("{{{alert},{cursor},{boot}}}");
        let params: AlertsAckParams = serde_json::from_str(&both).unwrap();
        let condition = params.condition.unwrap();
        assert_eq!(condition.cursor.as_str(), "c12");
        assert_eq!(condition.agent_boot_id.to_string(), OTHER_BOOT);
        // The key-only form an older agent decoded: it refuses the
        // conditions instead of ignoring them.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OlderAckParams {
            alert: EventKey,
        }
        assert!(serde_json::from_str::<OlderAckParams>(&both).is_err());
        assert!(serde_json::from_str::<OlderAckParams>(&format!("{{{alert}}}")).is_ok());
        assert_eq!(ErrorCode::from_name("stale"), Ok(ErrorCode::Stale));
    }

    #[test]
    fn every_request_has_the_expected_role_and_reply() {
        for ty in RequestType::ALL {
            // No wildcard: a new request type must choose its role here.
            let (role, reply) = match ty {
                RequestType::Status
                | RequestType::ProcessesList
                | RequestType::RulesList
                | RequestType::ConfigShow
                | RequestType::AllowlistList
                | RequestType::ActionsList
                | RequestType::Observations
                | RequestType::NetworkList
                | RequestType::IncidentsList
                | RequestType::IncidentsShow => (Role::Read, Reply::One),
                RequestType::EventsTail | RequestType::AlertsTail => {
                    (Role::Read, Reply::Subscription)
                }
                RequestType::AlertsList | RequestType::AlertsGet => (Role::Read, Reply::Finite),
                RequestType::AlertsAck => (Role::Change, Reply::Finite),
                RequestType::AllowlistAdd
                | RequestType::AllowlistRemove
                | RequestType::RulesSet
                | RequestType::RulesReset
                | RequestType::ConfigReload
                | RequestType::Respond => (Role::Change, Reply::One),
                RequestType::Scan => (Role::Change, Reply::Finite),
            };
            assert_eq!(ty.role(), role, "{}", ty.as_str());
            assert_eq!(ty.reply(), reply, "{}", ty.as_str());
        }
        // An operator cannot name another identity.
        let line = format!(
            r#"{{"v":1,"id":"3","type":"alerts.ack","body":{{"alert":{{"boot_id":"{BOOT}","event_id":"9"}},"by":{{"id":"0"}}}}}}"#
        );
        assert_eq!(
            RequestLine::decode(line.as_bytes()).map_err(|e| e.code()),
            Err(ErrorCode::InvalidRequest)
        );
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

    #[test]
    fn operator_reads_reject_selectors_and_invalid_offsets() {
        for (ty, body) in [
            ("actions.list", r#"{"before":1}"#),
            ("actions.list", r#"{"before":"01"}"#),
            ("allowlist.list", r#"{"before":"18446744073709551616"}"#),
            ("allowlist.list", r#"{"limit":1000}"#),
            ("observations", r#"{"pid":1}"#),
            ("network.list", r#"{"pid":1}"#),
            ("network.list", r#"{"before":9}"#),
            ("network.list", r#"{"before":"0"}"#),
            ("network.list", r#"{"before":"01"}"#),
            ("network.list", r#"{"before":null}"#),
            ("network.list", r#"{"limit":0}"#),
            ("network.list", r#"{"limit":65}"#),
            ("rules.list", r#"{"offset":-1}"#),
            ("rules.list", r#"{"offset":4294967296}"#),
            ("rules.list", r#"{"limit":1}"#),
            ("config.show", r#"{"file":"other"}"#),
            ("config.show", r#"{"key":"agent.state_dir"}"#),
            ("incidents.list", r#"{"limit":0}"#),
            ("incidents.list", r#"{"since":"c 1"}"#),
            ("incidents.list", r#"{"acknowledged":false}"#),
            ("incidents.show", r#"{}"#),
            (
                "incidents.show",
                r#"{"incident":{"boot_id":"x","event_id":"1"}}"#,
            ),
            // No caller-supplied operator, time or id.
            (
                "allowlist.add",
                r#"{"scope":"path","value":"/opt/a","reason":"r","added_by":{"id":"0"}}"#,
            ),
            (
                "allowlist.add",
                r#"{"scope":"path","value":"/opt/a","reason":"r","added":"1"}"#,
            ),
            ("allowlist.add", r#"{"scope":"path","value":"/opt/a"}"#),
            (
                "allowlist.add",
                r#"{"scope":"Path","value":"/opt/a","reason":"r"}"#,
            ),
            ("allowlist.remove", r#"{"id":7}"#),
            ("allowlist.remove", r#"{}"#),
            ("rules.set", r#"{"rule":"X","mode":"enforce"}"#),
            ("rules.set", r#"{"rule":"X","comment":"c"}"#),
            ("rules.reset", r#"{}"#),
            ("config.reload", r#"{"file":"/etc/x"}"#),
        ] {
            let json = format!(r#"{{"v":1,"id":"1","type":"{ty}","body":{body}}}"#);
            assert_eq!(request_error(&json).code(), ErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn largest_records_pages_with_escaped_text_fit_one_line() {
        let boot_id = BOOT.parse().unwrap();
        let last = Some(u64::MAX);
        let at = WallTime::from_unix_nanos(u64::MAX);
        let row = AllowlistRow {
            id: u64::MAX,
            scope: ident("lineage"),
            value: Text::from_partial_bytes(&[0; 16_387]),
            rule: Some(NameText::from_partial_bytes(&[0; 256])),
            expires: Some(at),
            added: at,
            added_by: User {
                id: Some(UserId::from_uid(u32::MAX)),
                name: Some(NameText::from_partial_bytes(&[0; 256])),
            },
            reason: MessageText::from_partial_bytes(&[0; 512]),
        };
        let action = ActionRow {
            seq: u64::MAX,
            at,
            action: AuditAction::Acknowledge,
            actor: ActorKind::Operator,
            outcome: ident("ok"),
            dry_run: false,
            alert: Some(EventKey {
                boot_id,
                event_id: EventId::new(u64::MAX),
            }),
            allowlist: None,
        };
        for response in [
            Response::Allowlist(AllowlistPage {
                boot_id,
                next_before: last,
                entries: List::from_items(std::iter::repeat_n(row, ALLOWLIST_PAGE_SIZE)),
            }),
            Response::Actions(ActionsPage {
                boot_id,
                next_before: last,
                actions: List::from_items(std::iter::repeat_n(action, ACTIONS_PAGE_SIZE)),
            }),
        ] {
            let line = ResponseLine {
                id: Some(id(u64::MAX)),
                response,
            };
            let encoded = line.encode().unwrap();
            assert!(encoded.len() <= LINE_MAX_BYTES);
            assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        }
    }

    #[test]
    fn largest_incident_answers_fit_one_line_and_round_trip() {
        let boot_id = BOOT.parse().unwrap();
        let key = EventKey {
            boot_id,
            event_id: EventId::new(u64::MAX),
        };
        let process = Some(ProcessKey::new(u32::MAX, u64::MAX));
        let at = WallTime::from_unix_nanos(u64::MAX);
        let row = IncidentRow {
            id: key,
            cursor: cursor(&format!("c{}", u64::MAX)),
            severity: Severity::Critical,
            first_seen: at,
            last_seen: at,
            root: process,
            session: process,
            closed: Some(IncidentClosed {
                at,
                reason: ident(&"x".repeat(64)),
            }),
            alert_count: u64::MAX,
        };
        for response in [
            Response::Incidents(IncidentsPage {
                boot_id,
                cursor: Some(row.cursor.clone()),
                more: true,
                incidents: List::from_items(std::iter::repeat_n(row.clone(), INCIDENTS_PAGE_SIZE)),
            }),
            Response::Incident(Box::new(IncidentDetail {
                boot_id,
                incident: row.clone(),
                alerts: List::from_items(std::iter::repeat_n(key, INCIDENT_ALERTS_MAX + 1)),
            })),
        ] {
            let line = ResponseLine {
                id: Some(id(u64::MAX)),
                response,
            };
            let encoded = line.encode().unwrap();
            assert!(encoded.len() <= LINE_MAX_BYTES);
            assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        }
        let json = serde_json::to_value(&row).unwrap();
        assert_eq!(json["alert_count"], serde_json::json!(u64::MAX.to_string()));
        assert_eq!(
            json["id"]["event_id"],
            serde_json::json!(u64::MAX.to_string())
        );
    }

    #[test]
    fn mutation_answers_round_trip() {
        let boot_id = BOOT.parse().unwrap();
        let at = WallTime::from_unix_nanos(u64::MAX);
        let entry = AllowlistRow {
            id: u64::MAX,
            scope: ident("lineage"),
            value: Text::from_partial_bytes(&[0; 16_387]),
            rule: Some(NameText::from_partial_bytes(&[0; 256])),
            expires: Some(at),
            added: at,
            added_by: User {
                id: Some(UserId::from_uid(0)),
                name: None,
            },
            reason: MessageText::from_partial_bytes(&[0; 512]),
        };
        for response in [
            Response::AllowlistChanged(Box::new(AllowlistChanged {
                boot_id,
                removed: true,
                entry,
            })),
            Response::Policy(PolicyChanged {
                boot_id,
                file: Some(NameText::from("ctl-LOCAL-X.rules.yaml")),
                file_change: Some(ident("written")),
                reloaded: false,
                refused: Some(MessageText::from("why")),
                generation: u64::MAX,
            }),
            Response::Respond(RespondResult {
                boot_id,
                alert: EventKey {
                    boot_id: OTHER_BOOT.parse().unwrap(),
                    event_id: EventId::new(u64::MAX),
                },
                action: ManualAction::Quarantine,
                seq: u64::MAX,
                dry_run: false,
                outcome: ActionOutcome::Failed {
                    reason: MessageText::from_partial_bytes(&[0; 512]),
                },
                summary: MessageText::from_partial_bytes(&[0; 512]),
            }),
            Response::ScanFile(Box::new(ScanFile {
                path: PathText::from_partial_bytes(&[0xff; 4096]),
                outcome: ident("matched"),
                reason: Some(ident("too_large")),
                sha256: Some(Sha256::from_bytes([0xab; 32])),
                matches: List::from_items(
                    (0..=SCAN_MATCHES_MAX).map(|_| NameText::from_partial_bytes(&[0; 256])),
                ),
                ioc_check: Some(ident("checked")),
                yara_check: Some(ident("timed_out")),
            })),
            Response::Scan(Box::new(ScanSummary {
                boot_id,
                generation: u64::MAX,
                ioc_hashes: u64::MAX,
                yara_rules: 0,
                files: u32::MAX,
                matched: 1,
                clean: 2,
                skipped: 3,
                timed_out: 4,
                bytes: u64::MAX,
                elapsed_ns: u64::MAX,
                stopped: Some(ident("time_limit")),
                complete: Some(false),
                findings_queued: Some(u32::MAX),
                findings_dropped: Some(1),
            })),
        ] {
            let line = ResponseLine {
                id: Some(id(u64::MAX)),
                response,
            };
            let encoded = line.encode().unwrap();
            assert!(encoded.len() <= LINE_MAX_BYTES);
            assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        }
    }

    #[test]
    fn full_observation_samples_round_trip_and_escaped_text_needs_the_agent_to_trim() {
        let v6 = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535";
        let socket = |owner| ObservedSocket {
            owner,
            inode: u64::MAX,
            connection: Connection {
                protocol: crate::Protocol::Tcp,
                direction: None,
                local: Some(v6.parse().unwrap()),
                remote: Some(v6.parse().unwrap()),
            },
            listening: false,
            tcp_state: Some(ObservedTcpState::Established),
        };
        let gaps = ObservationGaps {
            missing: u32::MAX,
            denied: u32::MAX,
            failed: u32::MAX,
            malformed: u32::MAX,
            stale: u32::MAX,
            limited: u32::MAX,
            other_namespace: u32::MAX,
            unmatched: u32::MAX,
        };
        let line = |path: &[u8], service: &[u8], sockets: usize| {
            let process = |pid| ObservedProcess {
                key: ProcessKey::new(pid, u64::MAX),
                state: 'S',
                cpu_ticks: u64::MAX,
                rss_bytes: u64::MAX,
                service: Some(Text::from_partial_bytes(service)),
                executable: Some(ObservedExecutable {
                    id: FileId::new(u64::MAX, u128::MAX),
                    path: Text::from_partial_bytes(path),
                    size_bytes: u64::MAX,
                    mode: u32::MAX,
                    mtime_secs: i64::MIN,
                    package: Some(NameText::from("gnome-session-bin")),
                    package_checksum: Some(false),
                }),
                session_leader: Some(ProcessKey::new(pid, u64::MAX)),
                net_namespace: Some(FileId::new(u64::MAX, u128::MAX)),
            };
            let pids = (0..OBSERVATION_PROCESSES_MAX).map(|n| u32::MAX - u32::try_from(n).unwrap());
            ResponseLine {
                id: Some(id(u64::MAX)),
                response: Response::Observations(Box::new(ObservationSample {
                    boot_id: BOOT.parse().unwrap(),
                    observed_ns: MonoTime::from_nanos(u64::MAX),
                    age_ns: u64::MAX,
                    stale: false,
                    incomplete: true,
                    eligible: u32::MAX,
                    offered: u32::MAX,
                    processes: List::from_items(pids.clone().map(process)),
                    sockets: List::from_items(
                        pids.flat_map(|pid| {
                            std::iter::repeat_n(ProcessKey::new(pid, u64::MAX), sockets)
                        })
                        .map(socket),
                    ),
                    gaps,
                    socket_gaps: gaps,
                    tcp_flows: None,
                    udp_activity: None,
                })),
            }
        };
        // A full list with ordinary paths and labels and 4 sockets each.
        let full = line(
            b"/usr/lib/x86_64-linux-gnu/libexec/gnome-session-binary",
            b"gnome-session-manager@ubuntu.service",
            4,
        );
        let encoded = full.encode().unwrap();
        assert!(encoded.len() <= LINE_MAX_BYTES, "{}", encoded.len());
        assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(full)));
        // Escaping makes each control byte six: the agent trims those.
        let escaped = line(&[0; 512], &[0; 255], 0);
        assert_eq!(escaped.encode(), Err(LineError::TooLong));
    }

    fn flow() -> TcpFlow {
        TcpFlow {
            process: ProcessKey::new(7, 10),
            remote: "[2001:db8::1]:443".parse().unwrap(),
            started: MonoTime::from_nanos(11),
            established: None,
            closed: Some(MonoTime::from_nanos(13)),
            failed: false,
            sent: None,
            received: None,
        }
    }

    #[test]
    fn tcp_close_does_not_imply_failure_or_known_counters() {
        let mut tcp = flow();
        assert!(tcp.valid());
        let wire = serde_json::to_value(&tcp).unwrap();
        assert_eq!(wire["started"], "11");
        assert_eq!(wire["closed"], "13");
        for field in ["established", "sent", "received"] {
            assert!(wire.get(field).is_none());
        }
        tcp.failed = true;
        assert!(tcp.valid());
        tcp.established = Some(MonoTime::from_nanos(12));
        assert!(!tcp.valid());
        tcp.failed = false;
        tcp.sent = Some(u64::MAX);
        assert!(!tcp.valid());
        tcp.received = Some(0);
        assert!(tcp.valid());
        let mut wire = serde_json::to_value(&tcp).unwrap();
        assert_eq!(wire["sent"], u64::MAX.to_string());
        assert_eq!(wire["received"], "0");
        assert_eq!(
            serde_json::from_value::<TcpFlow>(wire.clone()).unwrap(),
            tcp
        );
        wire["sent"] = serde_json::json!(1);
        assert!(serde_json::from_value::<TcpFlow>(wire).is_err());
        tcp.closed = None;
        assert!(!tcp.valid());
        tcp.sent = None;
        tcp.received = None;
        assert!(tcp.valid());
        tcp.established = None;
        assert!(!tcp.valid());
    }

    #[test]
    fn tcp_transitions_must_follow_the_connecting_lifetime() {
        let mut tcp = flow();
        for at in [9, 14] {
            tcp.established = Some(MonoTime::from_nanos(at));
            assert!(!tcp.valid());
        }
        tcp.established = None;
        tcp.process = ProcessKey::new(7, 12);
        assert!(!tcp.valid());
        tcp.process = ProcessKey::new(0, 10);
        assert!(!tcp.valid());
    }

    fn packet() -> UdpObservation {
        UdpObservation {
            local: "192.0.2.1:45678".parse().unwrap(),
            remote: "192.0.2.2:53".parse().unwrap(),
            outbound: true,
            at: MonoTime::from_nanos(20),
            bytes: 29,
            query: Some(NameText::from("example.com")),
        }
    }

    #[test]
    fn udp_questions_are_bounded_and_canonical() {
        let mut udp = packet();
        assert!(udp.valid());
        let wire = serde_json::to_value(&udp).unwrap();
        assert_eq!(wire["bytes"], 29);
        assert_eq!(wire["at"], "20");
        assert_eq!(wire["query"], "example.com");
        udp.outbound = false;
        assert!(!udp.valid());
        udp.outbound = true;
        udp.bytes = 28;
        assert!(!udp.valid());
        udp.bytes = 512;
        for bad in ["", "a.", "a..b", "A", "a b", "a\n", "é", &"a".repeat(64)] {
            udp.query = Some(NameText::from(bad));
            assert!(!udp.valid(), "{bad:?}");
        }
        udp.query = Some(NameText::from_partial_bytes(b"example"));
        assert!(!udp.valid());
        udp.query = None;
        assert!(udp.valid());
        assert!(serde_json::to_value(&udp).unwrap().get("query").is_none());
        udp.bytes = 65_508;
        assert!(!udp.valid());
        udp.bytes = 0;
        udp.remote = "[2001:db8::1]:53".parse().unwrap();
        assert!(!udp.valid());
    }

    #[test]
    fn recent_lists_are_optional_independent_and_never_cut() {
        let mut sample = ObservationSample {
            boot_id: BOOT.parse().unwrap(),
            observed_ns: MonoTime::from_nanos(1),
            age_ns: 0,
            stale: false,
            incomplete: false,
            eligible: 0,
            offered: 0,
            processes: List::new(),
            sockets: List::new(),
            gaps: ObservationGaps::default(),
            socket_gaps: ObservationGaps::default(),
            tcp_flows: None,
            udp_activity: None,
        };
        let old = serde_json::to_value(&sample).unwrap();
        assert!(old.get("tcp_flows").is_none() && old.get("udp_activity").is_none());
        assert_eq!(
            serde_json::from_value::<ObservationSample>(old).unwrap(),
            sample
        );
        assert!(sample.valid_activity());
        let mut earlier = flow();
        earlier.closed = Some(MonoTime::from_nanos(12));
        sample.tcp_flows = Some(List::from_items([earlier, flow()]));
        assert!(!sample.valid_activity());
        sample.tcp_flows = Some(List::from_items(std::iter::repeat_n(flow(), 64)));
        sample.udp_activity = Some(List::from_items(std::iter::repeat_n(packet(), 64)));
        assert!(sample.valid_activity());
        let mut wire = serde_json::to_value(&sample).unwrap();
        wire["udp_activity"][0]["query"] = serde_json::json!("A");
        let invalid: ObservationSample = serde_json::from_value(wire).unwrap();
        assert!(!invalid.valid_activity());
        sample.tcp_flows = Some(List::from_items(std::iter::repeat_n(flow(), 65)));
        assert!(!sample.valid_activity());
        sample.tcp_flows = None;
        sample.udp_activity = Some(List::from_items(std::iter::repeat_n(packet(), 65)));
        assert!(!sample.valid_activity());
    }

    #[test]
    fn older_observations_keep_unreported_facts_absent() {
        let old = serde_json::json!({
            "key": {"pid": 7, "start_ns": "12"}, "state": "S",
            "cpu_ticks": "5", "rss_bytes": "4096", "service": null,
            "executable": {"id": "1:2", "path": "/bin/example", "size_bytes": "4",
                           "mode": 0, "mtime_secs": "-1"}
        });
        let process: ObservedProcess = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(process.session_leader, None);
        assert_eq!(process.net_namespace, None);
        assert_eq!(process.executable.as_ref().unwrap().package, None);
        assert_eq!(process.executable.as_ref().unwrap().package_checksum, None);
        assert_eq!(serde_json::to_value(process).unwrap(), old);
    }

    #[test]
    fn observed_tcp_states_use_exact_wire_names() {
        let names = [
            "established",
            "syn_sent",
            "syn_recv",
            "fin_wait1",
            "fin_wait2",
            "time_wait",
            "close",
            "close_wait",
            "last_ack",
            "listen",
            "closing",
            "new_syn_recv",
            "bound_inactive",
        ];
        assert_eq!(ObservedTcpState::ALL.len(), names.len());
        for (&state, name) in ObservedTcpState::ALL.iter().zip(names) {
            assert_eq!(state.as_str(), name);
            let wire = serde_json::to_value(state).unwrap();
            assert_eq!(wire, name);
            let decoded: ObservedTcpState = serde_json::from_value(wire).unwrap();
            assert_eq!(decoded, state);
        }
        assert!(serde_json::from_str::<ObservedTcpState>(r#""LISTEN""#).is_err());
        assert!(serde_json::from_str::<ObservedTcpState>("10").is_err());
    }

    #[test]
    fn observed_tcp_state_is_optional_and_must_agree_with_the_socket() {
        let old = serde_json::json!({
            "owner": {"pid": 7, "start_ns": "12"}, "inode": "42",
            "connection": {"protocol": "tcp"}, "listening": true
        });
        let mut socket: ObservedSocket = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(socket.tcp_state, None);
        assert!(socket.valid_tcp_state());
        assert_eq!(serde_json::to_value(&socket).unwrap(), old);

        socket.tcp_state = Some(ObservedTcpState::Listen);
        assert!(socket.valid_tcp_state());
        socket.listening = false;
        assert!(!socket.valid_tcp_state());
        socket.tcp_state = Some(ObservedTcpState::Established);
        assert!(socket.valid_tcp_state());
        socket.listening = true;
        assert!(!socket.valid_tcp_state());
        socket.connection.protocol = crate::Protocol::Udp;
        socket.tcp_state = Some(ObservedTcpState::Listen);
        assert!(!socket.valid_tcp_state());
        socket.tcp_state = None;
        assert!(socket.valid_tcp_state());
    }

    #[test]
    fn observation_checksums_round_trip_only_with_package_ownership() {
        let mut wire = serde_json::json!({
            "id": "1:2", "path": "/bin/example", "size_bytes": "4", "mode": 0,
            "mtime_secs": "-1", "package": "example"
        });
        let mut exe: ObservedExecutable = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(exe.package_checksum, None);
        assert_eq!(serde_json::to_value(&exe).unwrap(), wire);
        for agrees in [true, false] {
            wire["package_checksum"] = agrees.into();
            exe = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(exe.package_checksum, Some(agrees));
            assert_eq!(serde_json::to_value(&exe).unwrap(), wire);
        }
        exe.package = None;
        let unowned = serde_json::to_value(&exe).unwrap();
        assert!(unowned.get("package_checksum").is_none());
        wire["package"] = serde_json::Value::Null;
        wire["package_checksum"] = true.into();
        let orphan: ObservedExecutable = serde_json::from_value(wire).unwrap();
        assert_eq!(orphan.package_checksum, None);
    }

    #[test]
    fn observation_gaps_are_never_defaulted_to_zero() {
        let full = r#"{"missing":1,"denied":0,"failed":0,"malformed":0,"stale":0,"limited":0,"other_namespace":0,"unmatched":0}"#;
        let gaps: ObservationGaps = serde_json::from_str(full).unwrap();
        assert_eq!(gaps.missing, 1);
        let partial = r#"{"missing":1,"denied":0}"#;
        assert!(serde_json::from_str::<ObservationGaps>(partial).is_err());
    }

    #[test]
    fn largest_rule_page_with_escaped_text_fits_one_line() {
        let row = RuleInfo {
            id: Text::from_partial_bytes(&[0; 46]),
            title: TitleText::from_partial_bytes(&[0; 256]),
            description: Text::from_partial_bytes(&[0; 512]),
            status: RuleStatus::Experimental,
            source: RuleSource::Packaged,
            techniques: List::from_items(std::iter::repeat_n(
                "T1059.004".parse().unwrap(),
                ALERT_ATTACK_MAX + 1,
            )),
            base_severity: Severity::Critical,
            severity: Severity::Critical,
            overrides: Some(RuleOverrides {
                mode: Some(Mode::Protect),
                severity: Some(Severity::Critical),
                min_confidence: Some(Confidence::Medium),
                response_replaced: false,
            }),
            policy_mode: Mode::Protect,
            effective_mode: Mode::Audit,
        };
        let page = RuleList {
            boot_id: BOOT.parse().unwrap(),
            generation: u64::MAX,
            configured_mode: Mode::Protect,
            pack: Some(RulePack {
                id: Text::from_partial_bytes(&[0; 32]),
                version: u64::MAX,
                manifest_sha256: Sha256::from_bytes([255; 32]),
            }),
            pack_refused: false,
            local_skipped: u32::MAX,
            diagnostics: u32::MAX,
            overrides: u32::MAX,
            total: u32::MAX,
            offset: u32::MAX - 100,
            next_offset: Some(u32::MAX - 36),
            rules: List::from_items(std::iter::repeat_n(row, RULE_PAGE_SIZE + 1)),
        };
        assert!(page.rules.is_truncated());
        let line = ResponseLine {
            id: Some(id(u64::MAX)),
            response: Response::Rules(page),
        };
        let encoded = line.encode().unwrap();
        assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
    }

    #[test]
    fn processes_wire_form_and_worst_case_fit_one_line() {
        assert_eq!(
            request_error(r#"{"v":1,"id":"1","type":"processes.list","body":{"pid":1}}"#).code(),
            ErrorCode::InvalidRequest
        );
        let json = format!(
            r#"{{"v":1,"id":"1","type":"processes","body":{{"boot_id":"{BOOT}","seeding":false,"incomplete":false,"processes":[{{"key":{{"pid":2,"start_ns":"3"}},"parent":null,"name":"sh","exe":"/bin/sh","uid":"0","tty":null,"has_tty":false,"observed_ns":"9"}}]}}}}"#
        );
        let Decoded::Message(line) = ResponseLine::decode(json.as_bytes()).unwrap() else {
            panic!("processes skipped");
        };
        assert_eq!(line.encode().unwrap(), format!("{json}\n").as_bytes());
        let Response::Processes(mut list) = line.response else {
            panic!("wrong type");
        };
        let key = ProcessKey::new(u32::MAX, u64::MAX);
        let row = ProcessInfo {
            key,
            parent: Some(key),
            name: Some(Text::from_partial_bytes(&[0; 32])),
            exe: Some(Text::from_partial_bytes(&[0; 192])),
            uid: Some(UserId::from_uid(u32::MAX)),
            tty: Some(Text::from_partial_bytes(&[0; 32])),
            has_tty: Some(false),
            observed_ns: MonoTime::from_nanos(u64::MAX),
        };
        list.processes = List::from_items(std::iter::repeat_n(row, 513));
        assert_eq!(list.processes.items().len(), 512);
        assert!(list.processes.is_truncated());
        let bytes = SharedBody::processes(&list)
            .unwrap()
            .line(&LineHead::new(id(u64::MAX)))
            .unwrap();
        let expected = ResponseLine {
            id: Some(id(u64::MAX)),
            response: Response::Processes(list),
        };
        assert_eq!(ResponseLine::decode(&bytes), Ok(Decoded::Message(expected)));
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
                    required: false,
                    detail: None,
                },
                Capability {
                    name: ident("bpf_lsm"),
                    available: false,
                    required: false,
                    detail: None,
                },
            ]),
            rule_health: None,
            coverage: None,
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
                        state: None,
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
            // Include previews and scans: the agent uses its own privileges.
            let changes = matches!(
                ty,
                RequestType::AlertsAck
                    | RequestType::AllowlistAdd
                    | RequestType::AllowlistRemove
                    | RequestType::RulesSet
                    | RequestType::RulesReset
                    | RequestType::ConfigReload
                    | RequestType::Respond
                    | RequestType::Scan
            );
            let role = if changes { Role::Change } else { Role::Read };
            assert_eq!(ty.role(), role, "{name}");
            let subscription = ty.reply() == Reply::Subscription;
            assert_eq!(subscription, name.ends_with(".tail"), "{name}");
        }
        for (line, _) in requests() {
            let ty = line.request.request_type();
            assert_eq!(line.request.role(), ty.role());
        }
        for bad in [
            "",
            "Status",
            "status ",
            "alerts",
            "scan.start",
            "events.tail\0",
        ] {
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
                state: None,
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

    fn root() -> User {
        User {
            id: Some(crate::UserId::from_uid(0)),
            name: Some(NameText::from("root")),
        }
    }

    #[test]
    fn alert_state_has_a_pinned_wire_form() {
        let state = AlertState {
            acknowledged: Some(Acknowledged {
                at: WallTime::from_unix_nanos(5),
                by: root(),
            }),
            reopened: false,
            history: AlertHistory::latest(
                vec![
                    AlertAudit {
                        at: WallTime::from_unix_nanos(3),
                        action: AuditAction::Acknowledge,
                        actor: ActorKind::Operator,
                        user: Some(root()),
                    },
                    AlertAudit {
                        at: WallTime::from_unix_nanos(4),
                        action: AuditAction::Reopen,
                        actor: ActorKind::Agent,
                        user: None,
                    },
                ],
                false,
            )
            .unwrap(),
        };
        let line = ResponseLine {
            id: Some(id(4)),
            response: Response::Alert(Box::new(AlertItem {
                cursor: cursor("c-42"),
                alert: alert_event(),
                state: Some(state),
            })),
        };
        let json = format!(
            concat!(
                r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c-42","alert":{},"#,
                r#""state":{{"acknowledged":{{"at":"5","by":{{"id":"0","name":"root"}}}},"#,
                r#""history":[{{"at":"3","action":"alert.acknowledge","actor":"operator","#,
                r#""user":{{"id":"0","name":"root"}}}},"#,
                r#"{{"at":"4","action":"alert.reopen","actor":"agent"}}]}}}}}}"#
            ),
            ALERT_EVENT_JSON
        );
        assert_eq!(
            String::from_utf8(line.encode().unwrap()).unwrap(),
            format!("{json}\n")
        );
        assert_eq!(
            ResponseLine::decode(json.as_bytes()),
            Ok(Decoded::Message(line))
        );
    }

    #[test]
    fn alert_state_is_optional_and_open() {
        let decode = |body: &str| {
            let line = format!(
                r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c","alert":{ALERT_EVENT_JSON}{body}}}}}"#
            );
            match ResponseLine::decode(line.as_bytes()) {
                Ok(Decoded::Message(ResponseLine {
                    response: Response::Alert(item),
                    ..
                })) => item.state,
                other => panic!("{other:?}"),
            }
        };
        // An agent older than the state: unknown, not unacknowledged.
        assert_eq!(decode(""), None);
        assert_eq!(decode(r#","state":{}"#), Some(AlertState::default()));
        let reopened = decode(r#","state":{"reopened":true,"score":1}"#).unwrap();
        assert!(reopened.reopened && reopened.acknowledged.is_none());
        let later = decode(
            r#","state":{"history":[{"at":"1","action":"alert.escalate","actor":"policy"}]}"#,
        )
        .unwrap();
        let record = &later.history.records()[0];
        assert_eq!(record.action.as_str(), "alert.escalate");
        assert!(matches!(record.action, AuditAction::Other(_)));
        assert!(matches!(record.actor, ActorKind::Other(_)));
        // A state the reader cannot interpret makes the item unusable.
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c","alert":{ALERT_EVENT_JSON},"state":{{"reopened":"yes"}}}}}}"#
        );
        assert!(matches!(
            ResponseLine::decode(line.as_bytes()),
            Ok(Decoded::Skipped(_)) | Err(_)
        ));
    }

    #[test]
    fn the_largest_alert_with_its_full_state_fits_in_one_line() {
        let (alert, snapshot) = crate::payload::largest_alert();
        let user = User {
            id: Some(crate::UserId::from_uid(u32::MAX)),
            name: Some(NameText::from_bytes(&[0xff; crate::limits::NAME_MAX_BYTES])),
        };
        let record = AlertAudit {
            at: WallTime::from_unix_nanos(u64::MAX),
            action: AuditAction::Acknowledge,
            actor: ActorKind::Operator,
            user: Some(user.clone()),
        };
        let line = ResponseLine {
            id: Some(id(u64::MAX)),
            response: Response::Alert(Box::new(AlertItem {
                cursor: cursor(&"~".repeat(CURSOR_MAX_BYTES)),
                alert: Event {
                    proc: Some(ProcessRef::with_snapshot(
                        ProcessKey::new(u32::MAX, u64::MAX),
                        snapshot,
                    )),
                    payload: EventPayload::AlertRaise(alert),
                    ..sample_event("/tmp/x")
                },
                state: Some(AlertState {
                    acknowledged: Some(Acknowledged {
                        at: WallTime::from_unix_nanos(u64::MAX),
                        by: user,
                    }),
                    reopened: true,
                    history: AlertHistory::latest(vec![record; ALERT_HISTORY_MAX], true).unwrap(),
                }),
            })),
        };
        let encoded = line.encode().unwrap();
        assert!(encoded.len() <= LINE_MAX_BYTES, "{}", encoded.len());
        let Ok(Decoded::Message(decoded)) = ResponseLine::decode(&encoded[..encoded.len() - 1])
        else {
            panic!("the line does not decode");
        };
        let Response::Alert(item) = &decoded.response else {
            panic!("{decoded:?}");
        };
        let history = &item.state.as_ref().unwrap().history;
        assert_eq!(history.records().len(), ALERT_HISTORY_MAX);
        assert!(history.earlier_omitted());
        assert_eq!(decoded, line);
    }

    /// Audit record `n`; its time is not in audit order.
    fn audit(n: u64) -> AlertAudit {
        AlertAudit {
            at: WallTime::from_unix_nanos((n * 7) % 17),
            action: if n.is_multiple_of(2) {
                AuditAction::Acknowledge
            } else {
                AuditAction::Reopen
            },
            actor: ActorKind::Agent,
            user: None,
        }
    }

    fn audit_json(n: u64) -> String {
        let action = if n.is_multiple_of(2) {
            "acknowledge"
        } else {
            "reopen"
        };
        format!(
            r#"{{"at":"{}","action":"alert.{action}","actor":"agent"}}"#,
            (n * 7) % 17
        )
    }

    #[test]
    fn alert_history_keeps_the_latest_window_in_audit_order() {
        let all: Vec<AlertAudit> = (0..17).map(audit).collect();
        for stored in [0_u64, 1, 16, 17] {
            // The store's window: the latest records, oldest first.
            let earlier = stored > 16;
            let first = stored.saturating_sub(16);
            let window: Vec<AlertAudit> = (first..stored).map(audit).collect();
            let history = AlertHistory::latest(window.clone(), earlier).unwrap();
            assert_eq!(history.records(), &window[..], "{stored}");
            assert_eq!(history.earlier_omitted(), earlier, "{stored}");
            let items: Vec<String> = (first..stored).map(audit_json).collect();
            let items = items.join(",");
            let json = if earlier {
                format!(r#"{{"items":[{items}],"truncated":true}}"#)
            } else {
                format!("[{items}]")
            };
            assert_eq!(serde_json::to_string(&history).unwrap(), json, "{stored}");
            let decoded: AlertHistory = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, history, "{stored}");
        }
        let latest = AlertHistory::latest(all[1..].to_vec(), true).unwrap();
        assert_eq!(latest.records().first(), Some(&all[1]), "the oldest kept");
        assert_eq!(latest.records().last(), Some(&all[16]), "the newest kept");
        // Shown in audit order, which is not time order here.
        assert!(latest.records()[1].at > latest.records()[2].at);

        // The caller cuts the window; this type never drops records.
        assert_eq!(AlertHistory::latest(all.clone(), true), None);
        assert_eq!(AlertHistory::latest(all.clone(), false), None);
        assert_eq!(AlertHistory::latest(Vec::new(), true), None);
        assert_eq!(
            AlertHistory::latest(Vec::new(), false),
            Some(AlertHistory::default())
        );
    }

    #[test]
    fn an_oversized_or_inconsistent_history_does_not_decode() {
        let items: Vec<String> = (0..17).map(audit_json).collect();
        let items = items.join(",");
        for json in [
            format!("[{items}]"),
            format!(r#"{{"items":[{items}],"truncated":true}}"#),
            format!(r#"{{"items":[{items}]}}"#),
            r#"{"items":[],"truncated":true}"#.to_owned(),
            r#"{"truncated":true}"#.to_owned(),
            "7".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<AlertHistory>(&json).is_err(),
                "{json}"
            );
        }
        // The object form without the flag, and newer fields, are fine.
        let one = format!(r#"{{"items":[{}],"note":1}}"#, audit_json(3));
        let history: AlertHistory = serde_json::from_str(&one).unwrap();
        assert_eq!(history.records(), &[audit(3)][..]);
        assert!(!history.earlier_omitted());
        // In a line, an oversized history makes the alert unreadable, not
        // a list of its oldest records.
        let line = format!(
            r#"{{"v":1,"id":"4","type":"alert","body":{{"cursor":"c","alert":{ALERT_EVENT_JSON},"state":{{"history":[{items}]}}}}}}"#
        );
        assert_eq!(
            ResponseLine::decode(line.as_bytes()),
            Ok(Decoded::Skipped(Skipped {
                id: Some(id(4)),
                reason: crate::SkipReason::UndecodableEvent,
            }))
        );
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
                acknowledged: Some(false),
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
            ("respond", r#","body":{}"#.to_owned()),
            ("respond", r#","body":{"action":"kill"}"#.to_owned()),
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
                    acknowledged: None,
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
    fn page_sizes_keep_their_value() {
        for items in [1, 50, PAGE_MAX_ITEMS] {
            assert_eq!(PageSize::new(items).map(PageSize::get), Some(items));
        }
        let line = r#"{"v":1,"id":"5","type":"alerts.list","body":{"limit":1000}}"#;
        let Ok(RequestLine {
            request: Request::AlertsList(params),
            ..
        }) = RequestLine::decode(line.as_bytes())
        else {
            panic!("{line}");
        };
        assert_eq!(params.limit.map(PageSize::get), Some(PAGE_MAX_ITEMS));
    }

    #[test]
    fn malformed_response_bodies_are_errors() {
        for line in [
            r#"{"v":1,"id":"1","type":"status","body":{}}"#,
            r#"{"v":1,"id":"1","type":"status","body":[]}"#,
            r#"{"v":1,"id":"1","type":"respond","body":{}}"#,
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
    #[test]
    fn respond_result_is_additive_and_carries_only_audit_metadata_and_summary() {
        let line = ResponseLine {
            id: Some(id(23)),
            response: Response::Respond(RespondResult {
                boot_id: OTHER_BOOT.parse().unwrap(),
                alert: EventKey {
                    boot_id: BOOT.parse().unwrap(),
                    event_id: EventId::new(9),
                },
                action: ManualAction::Suspend,
                seq: 11,
                dry_run: true,
                outcome: ActionOutcome::Simulated,
                summary: MessageText::from("one process"),
            }),
        };
        let json = format!(
            r#"{{"v":1,"id":"23","type":"respond","body":{{"boot_id":"{OTHER_BOOT}","alert":{{"boot_id":"{BOOT}","event_id":"9"}},"action":"suspend","seq":"11","dry_run":true,"outcome":{{"outcome":"simulated"}},"summary":"one process"}}}}"#
        );
        assert_eq!(line.encode().unwrap(), format!("{json}\n").as_bytes());
        assert_eq!(
            decode_before_the_additions(json.as_bytes()),
            Ok(Decoded::Skipped(Skipped {
                id: Some(id(23)),
                reason: SkipReason::UnknownType,
            }))
        );
        let future = json.replace(r#""seq":"#, r#""future":1,"seq":"#);
        for valid in [&json, &future] {
            assert_eq!(
                ResponseLine::decode(valid.as_bytes()),
                Ok(Decoded::Message(line.clone()))
            );
        }
        for bad in [
            json.replace(r#""11""#, "11"),
            json.replace("suspend", "block_exec"),
            json.replace("simulated", "unknown"),
            json.replace(r#""dry_run":true,"#, ""),
            json.replace(r#","summary":"one process""#, ""),
        ] {
            assert_eq!(
                ResponseLine::decode(bad.as_bytes()),
                Err(LineError::InvalidBody),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_additions_have_pinned_wire_forms() {
        let line = |n, response| ResponseLine {
            id: Some(id(n)),
            response,
        };
        let error = |code, message: &str| {
            Response::Error(ErrorBody {
                code,
                message: MessageText::from(message),
            })
        };
        let cases = [
            (
                line(
                    2,
                    Response::Subscribed(Subscribed {
                        boot_id: BOOT.parse().unwrap(),
                        next_event_id: Some(EventId::new(u64::MAX)),
                        cursor: None,
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"2","type":"subscribed","body":{{"boot_id":"{BOOT}","next_event_id":"18446744073709551615"}}}}"#
                ),
            ),
            (
                line(
                    7,
                    Response::Subscribed(Subscribed {
                        boot_id: BOOT.parse().unwrap(),
                        next_event_id: None,
                        cursor: Some(cursor("c-41")),
                    }),
                ),
                format!(
                    r#"{{"v":1,"id":"7","type":"subscribed","body":{{"boot_id":"{BOOT}","cursor":"c-41"}}}}"#
                ),
            ),
            (
                line(4, error(ErrorCode::Unavailable, "not available yet")),
                r#"{"v":1,"id":"4","type":"error","body":{"code":"unavailable","message":"not available yet"}}"#
                    .to_owned(),
            ),
            (
                line(5, error(ErrorCode::Busy, "later")),
                r#"{"v":1,"id":"5","type":"error","body":{"code":"busy","message":"later"}}"#
                    .to_owned(),
            ),
            (
                ConnectionError::TooManyClients { max: 16 }.response(),
                concat!(
                    r#"{"v":1,"type":"error","body":{"code":"busy","#,
                    r#""message":"too many clients: at most 16 connections at once; try again later"}}"#
                )
                .to_owned(),
            ),
            (
                ConnectionError::Malformed(LineError::TooLong).response(),
                r#"{"v":1,"type":"error","body":{"code":"malformed","message":"line too long"}}"#
                    .to_owned(),
            ),
        ];
        for (line, json) in cases {
            let encoded = line.encode().unwrap();
            assert_eq!(String::from_utf8(encoded).unwrap(), format!("{json}\n"));
            assert_eq!(
                ResponseLine::decode(json.as_bytes()),
                Ok(Decoded::Message(line))
            );
        }
        assert_eq!(
            ErrorCode::from_name("unavailable"),
            Ok(ErrorCode::Unavailable)
        );
        assert_eq!(ErrorCode::from_name("busy"), Ok(ErrorCode::Busy));
        // The acknowledgement ignores unknown fields; `boot_id` is required.
        let line = format!(
            r#"{{"v":1,"id":"2","type":"subscribed","body":{{"boot_id":"{BOOT}","next_event_id":"0","later":[1]}}}}"#
        );
        let Ok(Decoded::Message(ResponseLine {
            response: Response::Subscribed(body),
            ..
        })) = ResponseLine::decode(line.as_bytes())
        else {
            panic!("{line}");
        };
        assert_eq!(body.next_event_id, Some(EventId::new(0)));
        for body in [
            r#"{}"#.to_owned(),
            r#"{"boot_id":"x"}"#.to_owned(),
            format!(r#"{{"boot_id":"{BOOT}","next_event_id":0}}"#),
            format!(r#"{{"boot_id":"{BOOT}","cursor":""}}"#),
        ] {
            let line = format!(r#"{{"v":1,"id":"2","type":"subscribed","body":{body}}}"#);
            assert_eq!(
                ResponseLine::decode(line.as_bytes()),
                Err(LineError::InvalidBody),
                "{line}"
            );
        }
    }

    /// `ResponseLine::decode` as P1.4.4 released it, before `subscribed`:
    /// the reader a client built without the additions has.
    fn decode_before_the_additions(line: &[u8]) -> Result<Decoded<&'static str>, LineError> {
        let (text, header) = read_header(line, LINE_MAX_BYTES)?;
        header.check_version()?;
        let skipped = |reason| {
            Ok(Decoded::Skipped(Skipped {
                id: header.id,
                reason,
            }))
        };
        let invalid = |e: serde_json::Error| json_error(&e, LineError::InvalidBody);
        let known = match &*header.ty {
            "status" => read_body::<OldStatus>(text).map(|_| "status"),
            "error" => read_body::<OldErrorBody>(text).map(|_| "error"),
            "lost" => read_body::<Lost>(text).map(|_| "lost"),
            "end" => read_body::<End>(text).map(|_| "end"),
            EVENT => match read_event_body::<Event>(text)? {
                Ok(_) => Ok(EVENT),
                Err(reason) => return skipped(reason),
            },
            "alert" => match read_event_body::<AlertItem>(text)? {
                Ok(_) => Ok("alert"),
                Err(reason) => return skipped(reason),
            },
            _ => return skipped(SkipReason::UnknownType),
        };
        known.map(Decoded::Message).map_err(invalid)
    }

    crate::payload::open_enum! {
        /// `ErrorCode` as P1.4.4 released it.
        OldErrorCode {
            /// -
            Malformed => "malformed",
            /// -
            UnsupportedVersion => "unsupported_version",
            /// -
            UnknownRequest => "unknown_request",
            /// -
            InvalidRequest => "invalid_request",
            /// -
            PermissionDenied => "permission_denied",
            /// -
            NotFound => "not_found",
            /// -
            Internal => "internal",
        }
    }

    /// The reader before `rule_health`, including the original list limits.
    #[derive(Deserialize, Serialize)]
    struct OldStatus {
        agent_version: NameText,
        schema_version: u32,
        host_id: HostId,
        boot_id: BootId,
        #[serde(with = "wire::decimal_u64")]
        uptime_ns: u64,
        #[serde(default)]
        sensors: List<SensorStatus, STATUS_SENSORS_MAX>,
        #[serde(default)]
        pipeline: List<Counter, 128>,
        #[serde(default)]
        capabilities: List<Capability, STATUS_CAPABILITIES_MAX>,
    }

    #[test]
    fn rule_health_is_optional_and_old_readers_keep_the_original_status() {
        let mut body = status();
        assert_eq!(serde_json::from_str::<Status>(STATUS_JSON).unwrap(), body);
        body.rule_health = Some(Box::new(RuleHealth {
            homes_dropped: 1,
            homes_unresolved: 2,
            home_read_failures: 3,
            evaluations_exhausted: u64::MAX,
            content: None,
            ip_quality: None,
        }));
        let line = ResponseLine {
            id: Some(id(1)),
            response: Response::Status(body),
        };
        let encoded = line.encode().unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(concat!(
            r#""rule_health":{"homes_dropped":"1","homes_unresolved":"2","#,
            r#""home_read_failures":"3","evaluations_exhausted":"18446744073709551615"}"#
        )));
        assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        let old: OldStatus = read_body(text).unwrap();
        assert_eq!(serde_json::to_string(&old).unwrap(), STATUS_JSON);

        for bad in ["1", r#""-1""#, r#""18446744073709551616""#] {
            let malformed = text.replace(
                r#""homes_dropped":"1""#,
                &format!(r#""homes_dropped":{bad}"#),
            );
            assert_eq!(
                ResponseLine::decode(malformed.as_bytes()),
                Err(LineError::InvalidBody)
            );
        }
    }

    #[test]
    fn coverage_is_additive_bounded_and_uses_canonical_decimals() {
        let mut body = status();
        assert!(body.coverage.is_none());
        let check = CoverageCheck {
            name: ident("scan_downloads"),
            state: ident("restart_required"),
            reason: ident("still_off"),
            required: false,
            last_success_age_s: None,
        };
        body.coverage = Some(Box::new(Coverage {
            generation: u64::MAX,
            requested: MonitorSettings {
                scan_downloads: true,
                ..MonitorSettings::default()
            },
            checks: List::from_items(vec![check; 64]),
            delivery: Some(DeliveryHealth {
                degraded: true,
                episodes: u64::MAX,
                losses: u64::MAX,
                retries: u64::MAX,
                last_write_age_s: Some(u32::MAX),
                over_budget: false,
            }),
            ..Coverage::default()
        }));
        let line = ResponseLine {
            id: Some(id(1)),
            response: Response::Status(body),
        };
        let encoded = line.encode().unwrap();
        assert!(encoded.len() <= LINE_MAX_BYTES);
        assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        let old: OldStatus = read_body(std::str::from_utf8(&encoded).unwrap()).unwrap();
        assert_eq!(serde_json::to_string(&old).unwrap(), STATUS_JSON);
        let mut wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let coverage = &mut wire["body"]["coverage"];
        assert_eq!(coverage["generation"], u64::MAX.to_string());
        assert_eq!(coverage["delivery"]["last_write_age_s"], u32::MAX);
        // The desktop compares the entire coverage object after decoding.
        // An older check must not acquire even a null field on re-encoding.
        assert!(coverage["checks"][0].get("last_success_age_s").is_none());
        let old: Coverage = serde_json::from_value(coverage.clone()).unwrap();
        assert_eq!(old.checks.items()[0].last_success_age_s, None);
        assert_eq!(serde_json::to_value(old).unwrap(), *coverage);
        for age in [0, u32::MAX] {
            coverage["checks"][0]["last_success_age_s"] = serde_json::json!(age);
            let read: Coverage = serde_json::from_value(coverage.clone()).unwrap();
            assert_eq!(read.checks.items()[0].last_success_age_s, Some(age));
            assert_eq!(serde_json::to_value(read).unwrap(), *coverage);
        }
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(1_u64 << 32),
            serde_json::json!("1"),
        ] {
            let mut malformed = coverage.clone();
            malformed["checks"][0]["last_success_age_s"] = bad;
            assert!(serde_json::from_value::<Coverage>(malformed).is_err());
        }
        for key in ["episodes", "losses", "retries"] {
            assert_eq!(coverage["delivery"][key], u64::MAX.to_string());
            for bad in [serde_json::json!(1), serde_json::json!("01")] {
                let mut malformed = coverage.clone();
                malformed["delivery"][key] = bad;
                assert!(serde_json::from_value::<Coverage>(malformed).is_err());
            }
        }
        let mut malformed = coverage.clone();
        malformed["generation"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Coverage>(malformed).is_err());
        for key in ["name", "state", "reason"] {
            let mut malformed = coverage.clone();
            malformed["checks"][0][key] = serde_json::json!("x".repeat(65));
            assert!(serde_json::from_value::<Coverage>(malformed).is_err());
        }
        let checks = coverage["checks"].as_array_mut().unwrap();
        checks.push(checks[0].clone());
        let read: Coverage = serde_json::from_value(coverage.clone()).unwrap();
        assert!(read.checks.is_truncated());
        assert_eq!(read.checks.items().len(), 64);
    }

    #[test]
    fn legacy_scan_fields_are_unknown_not_successful_or_zero() {
        let mut file = serde_json::json!({
            "path": "/tmp/example", "outcome": "clean", "matches": []
        });
        let legacy: ScanFile = serde_json::from_value(file.clone()).unwrap();
        assert_eq!((legacy.ioc_check, legacy.yara_check), (None, None));
        file["ioc_check"] = serde_json::json!("not valid");
        assert!(serde_json::from_value::<ScanFile>(file).is_err());
        let mut wire = serde_json::json!({
            "boot_id": BOOT, "generation": "2", "ioc_hashes": "0", "yara_rules": "0",
            "files": 1, "matched": 0, "clean": 1, "skipped": 0, "timed_out": 0,
            "bytes": "1", "elapsed_ns": "2", "stopped": null
        });
        let old: ScanSummary = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(old.complete, None);
        assert_eq!(old.findings_queued, None);
        assert_eq!(old.findings_dropped, None);
        assert_eq!(serde_json::to_value(old).unwrap(), wire);
        wire["complete"] = serde_json::json!(false);
        wire["findings_queued"] = serde_json::json!(0);
        wire["findings_dropped"] = serde_json::json!(1);
        let new: ScanSummary = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(new.complete, Some(false));
        assert_eq!(new.findings_queued, Some(0));
        assert_eq!(new.findings_dropped, Some(1));
        wire["findings_dropped"] = serde_json::json!(1_u64 << 32);
        assert!(serde_json::from_value::<ScanSummary>(wire).is_err());
    }

    #[test]
    fn ip_quality_reports_zero_separately_from_unreported_and_bounds_the_list() {
        let mut body = status();
        let counters = ["lists", "stale", "future", "undated"].map(|suffix| Counter {
            name: ident(&format!("ioc.ip.local.{suffix}")),
            value: 0,
        });
        body.rule_health = Some(Box::new(RuleHealth {
            ip_quality: Some(List::from_items(counters)),
            ..RuleHealth::default()
        }));
        let mut wire = serde_json::to_value(&body).unwrap();
        let quality = &wire["rule_health"]["ip_quality"];
        assert_eq!(quality[3]["name"], "ioc.ip.local.undated");
        assert_eq!(quality[3]["value"], "0");
        assert_eq!(
            serde_json::from_value::<Status>(wire.clone()).unwrap(),
            body
        );
        wire["rule_health"]["ip_quality"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"name": "extra", "value": "1"}));
        let read: Status = serde_json::from_value(wire).unwrap();
        let quality = read.rule_health.unwrap().ip_quality.unwrap();
        assert_eq!(quality.items().len(), 4);
        assert!(quality.is_truncated());
        assert_eq!(read.pipeline, body.pipeline);
    }

    #[test]
    fn capability_requirement_and_detail_are_optional() {
        let mut body = status();
        let capabilities = vec![
            Capability {
                name: ident("kernel.btf"),
                available: false,
                required: true,
                detail: Some(MessageText::from("no /sys/kernel/btf/vmlinux")),
            },
            Capability {
                name: ident("systemd"),
                available: true,
                required: false,
                detail: None,
            },
        ];
        body.capabilities = List::from_items(capabilities.clone());
        let line = ResponseLine {
            id: Some(id(1)),
            response: Response::Status(body),
        };
        let encoded = line.encode().unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.contains(concat!(
            r#""capabilities":[{"name":"kernel.btf","available":false,"required":true,"#,
            r#""detail":"no /sys/kernel/btf/vmlinux"},{"name":"systemd","available":true}]"#
        )));
        assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
        // The original form: not required, no detail.
        let old = serde_json::from_str::<Status>(STATUS_JSON).unwrap();
        assert!(
            old.capabilities
                .items()
                .iter()
                .all(|c| !c.required && c.detail.is_none())
        );
        // A long detail is cut, not refused.
        let long = "d".repeat(crate::limits::MESSAGE_MAX_BYTES * 2);
        let cap: Capability = serde_json::from_str(&format!(
            r#"{{"name":"c","available":false,"detail":"{long}"}}"#
        ))
        .unwrap();
        let detail = cap.detail.unwrap();
        assert_eq!(detail.len(), crate::limits::MESSAGE_MAX_BYTES);
        assert!(detail.is_truncated());
        for bad in [r#""required":1"#, r#""required":"true""#, r#""detail":1"#] {
            let json = format!(r#"{{"name":"c","available":false,{bad}}}"#);
            assert!(serde_json::from_str::<Capability>(&json).is_err(), "{bad}");
        }
    }

    #[derive(Deserialize)]
    struct OldErrorBody {
        code: OldErrorCode,
        message: MessageText,
    }

    #[test]
    fn older_readers_tolerate_the_additions() {
        // New line type: an older reader skips and counts it, with its id
        // (SCHEMA_VERSION: "a new line type").
        let ack = ResponseLine {
            id: Some(id(2)),
            response: Response::Subscribed(Subscribed {
                boot_id: BOOT.parse().unwrap(),
                next_event_id: Some(EventId::new(5)),
                cursor: Some(cursor("c-1")),
            }),
        };
        let encoded = ack.encode().unwrap();
        assert_eq!(
            decode_before_the_additions(&encoded),
            Ok(Decoded::Skipped(Skipped {
                id: Some(id(2)),
                reason: SkipReason::UnknownType,
            }))
        );
        // A file reader skips it too.
        assert!(matches!(
            crate::decode_event_line(&encoded),
            Ok(Decoded::Skipped(Skipped {
                reason: SkipReason::UnknownType,
                ..
            }))
        ));
        // The lines it knows still decode in the old reader.
        for (line, _) in responses() {
            assert!(matches!(
                decode_before_the_additions(&line.encode().unwrap()),
                Ok(Decoded::Message(_))
            ));
        }

        // New values of the open error code: kept as `Other` with the name
        // and the message (SCHEMA_VERSION: "a new value of an open enum").
        let lines = [
            ResponseLine {
                id: Some(id(4)),
                response: Response::Error(ErrorBody {
                    code: ErrorCode::Unavailable,
                    message: MessageText::from("not available yet"),
                }),
            },
            ConnectionError::TooManyClients { max: 16 }.response(),
        ];
        for (line, name) in lines.iter().zip(["unavailable", "busy"]) {
            let encoded = line.encode().unwrap();
            assert_eq!(
                decode_before_the_additions(&encoded),
                Ok(Decoded::Message("error"))
            );
            let text = std::str::from_utf8(&encoded).unwrap();
            let old: OldErrorBody = read_body(text).unwrap();
            assert!(matches!(&old.code, OldErrorCode::Other(other) if other.as_str() == name));
            assert_eq!(old.code.as_str(), name);
            assert!(!old.message.is_empty());
        }
        // The id-less busy line has no id, like the malformed one.
        let encoded = lines[1].encode().unwrap();
        let (_, header) = read_header(&encoded, LINE_MAX_BYTES).unwrap();
        assert_eq!(header.id, None);
    }

    #[test]
    fn only_connection_errors_lack_an_id() {
        // A wrong version without an id: no request to answer, so it is a
        // connection error (malformed, closed), not an id-less
        // unsupported_version.
        let error = request_error(r#"{"v":2,"type":"status","body":{}}"#);
        assert_eq!(
            error,
            RequestError {
                id: None,
                error: LineError::UnsupportedVersion { found: 2 },
            }
        );
        assert_eq!(error.code(), ErrorCode::Malformed);
        assert_eq!(
            error.response(),
            ConnectionError::Malformed(LineError::UnsupportedVersion { found: 2 }).response()
        );
        for error in [
            LineError::TooLong,
            LineError::Syntax,
            LineError::InvalidHeader,
            LineError::UnsupportedVersion { found: 0 },
        ] {
            let connection = ConnectionError::Malformed(error);
            assert_eq!(connection.code(), ErrorCode::Malformed);
            assert_eq!(connection.to_string(), error.to_string());
            let answer = connection.response();
            assert_eq!(answer.id, None);
            assert_eq!(
                answer,
                RequestError { id: None, error }.response(),
                "{error}"
            );
        }
        let busy = ConnectionError::TooManyClients { max: 3 };
        assert_eq!(busy.code(), ErrorCode::Busy);
        let answer = busy.response();
        assert_eq!(answer.id, None);
        let Response::Error(body) = &answer.response else {
            panic!("{answer:?}");
        };
        assert_eq!(body.code, ErrorCode::Busy);
        assert_eq!(
            body.message.as_str(),
            Some("too many clients: at most 3 connections at once; try again later")
        );
        // Request-scoped errors keep their id.
        for error in [
            LineError::UnsupportedVersion { found: 2 },
            LineError::UnknownRequest,
            LineError::InvalidBody,
        ] {
            let answer = RequestError {
                id: Some(id(9)),
                error,
            }
            .response();
            assert_eq!(answer.id, Some(id(9)), "{error}");
        }
    }

    fn smallest_event() -> Event {
        Event {
            proc: None,
            payload: EventPayload::ProcessExit(crate::Exit {
                code: None,
                signal: None,
            }),
            ..sample_event("/")
        }
    }

    fn largest_event() -> Event {
        let (alert, snapshot) = crate::payload::largest_alert();
        Event {
            proc: Some(ProcessRef::with_snapshot(
                ProcessKey::new(u32::MAX, u64::MAX),
                snapshot,
            )),
            payload: EventPayload::AlertRaise(alert),
            ..sample_event("/tmp/x")
        }
    }

    #[test]
    fn shared_bodies_make_the_protocol_lines() {
        let ids = [0, 1, 7, 1 << 53, u64::MAX];
        let nasty = sample_event("/tmp/a\nb\u{2028}c\u{85}d");
        for event in [smallest_event(), nasty, largest_event()] {
            let body = SharedBody::event(&event).unwrap();
            for n in ids {
                let head = LineHead::new(id(n));
                assert_eq!(head.id(), id(n));
                let line = body.line(&head).unwrap();
                let expected = ResponseLine {
                    id: Some(id(n)),
                    response: Response::Event(Box::new(event.clone())),
                }
                .encode()
                .unwrap();
                assert_eq!(line, expected, "id {n}");
                assert_eq!(line.len(), body.line_len(&head));
                assert!(body.fits(&head));
                assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
                assert_eq!(line.last(), Some(&b'\n'));
            }
        }
        let item = AlertItem {
            cursor: cursor(&"~".repeat(CURSOR_MAX_BYTES)),
            alert: largest_event(),
            state: None,
        };
        let body = SharedBody::alert(&item).unwrap();
        for n in ids {
            let expected = ResponseLine {
                id: Some(id(n)),
                response: Response::Alert(Box::new(item.clone())),
            };
            let line = body.line(&LineHead::new(id(n))).unwrap();
            assert_eq!(line, expected.encode().unwrap(), "id {n}");
            assert_eq!(
                ResponseLine::decode(&line[..line.len() - 1]),
                Ok(Decoded::Message(expected))
            );
        }
        // Encoded once: every line shares the same bytes.
        let copy = body.clone();
        assert!(Arc::ptr_eq(copy.bytes(), body.bytes()));
    }

    #[test]
    fn shared_bodies_enforce_the_line_limit() {
        let head = LineHead::new(id(u64::MAX));
        let room = LINE_MAX_BYTES + 1 - head.bytes().len();
        let at_limit = SharedBody(vec![b'x'; room].into());
        assert!(at_limit.fits(&head));
        assert_eq!(
            at_limit.line(&head).map(|l| l.len()),
            Ok(LINE_MAX_BYTES + 1)
        );
        let over = SharedBody(vec![b'x'; room + 1].into());
        assert!(!over.fits(&head));
        assert_eq!(over.line_len(&head), LINE_MAX_BYTES + 2);
        assert_eq!(over.line(&head), Err(LineError::TooLong));
        // A shorter id still fits the same body.
        assert!(over.fits(&LineHead::new(id(1))));
    }
}
