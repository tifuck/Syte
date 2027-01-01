//! One bounded reader. Only fixed, read-only ctl commands cross this boundary.

use std::ffi::{CString, OsStr};
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use syte_common::limits::{
    ALERT_ATTACK_MAX, ALERT_EVENTS_MAX, LINE_MAX_BYTES, PAGE_MAX_ITEMS, STATUS_CAPABILITIES_MAX,
};
use syte_common::update::{Channel, Version, public_error};
use syte_common::{
    BootId, Capability, ClientBufferBytes, Confidence, Cursor, Decoded, EventId, EventKey, HostId,
    IncidentDetail, IncidentsPage, List, LogLevel, Mode, MonoTime, NetworkPage, NetworkParams,
    ObservationSample, ProcessInfo, ProcessRef, QueueBytes, QueueCapacity, Response, ResponseLine,
    SCHEMA_VERSION, Severity, Sha256, SkipReason, Status, TechniqueId, Text, TitleText, WallTime,
};

const CTL: &str = "/usr/bin/syte-ctl";
pub const MAX_REQUEST: usize = 1024;
const MAX_OUTPUT: usize = 4 << 20;
// The document can inspect one detail per listed incident in one user step.
const INCIDENT_BATCH: usize = 4;
const DEADLINE: Duration = Duration::from_secs(10);
const DELIVERY: Duration = Duration::from_secs(3);
const CHUNK_BYTES: usize = 256 << 10;
const TIMEOUT: &str = "Request timed out; data may be stale";
const INVALID: &str = "Invalid desktop request";
const PROTOCOL: &str = "Invalid response from syte-ctl";
const TOO_LARGE: &str = "Response too large; request fewer records";
const IO: &str = "Cannot read syte-ctl output";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(tag = "op", content = "args", deny_unknown_fields)]
enum Operation {
    #[serde(rename = "status")]
    Status {},
    #[serde(rename = "processes")]
    Processes {},
    #[serde(rename = "rules.list")]
    Rules { offset: u32 },
    #[serde(rename = "config.show")]
    Config {},
    #[serde(rename = "observations")]
    Observations {},
    #[serde(rename = "network.list")]
    Network(NetworkParams),
    #[serde(rename = "network.images")]
    Images {},
    #[serde(rename = "incidents.list")]
    Incidents { since: Option<Cursor> },
    #[serde(rename = "incidents.show")]
    Incident { id: String },
    #[serde(rename = "alerts.list")]
    List {
        since: Option<Cursor>,
        limit: Option<u32>,
        #[serde(default)]
        unacked: bool,
    },
    #[serde(rename = "alerts.show")]
    Show { id: String },
    #[serde(rename = "actions.list")]
    Actions { before: Option<String> },
    #[serde(rename = "allowlist.list")]
    Allowlist { before: Option<String> },
    #[serde(rename = "update.status")]
    UpdateStatus {},
}

impl Operation {
    fn argv(&self) -> Result<Vec<String>> {
        let mut args = match self {
            Self::Status {} => vec!["status".into()],
            Self::Processes {} => vec!["processes".into()],
            Self::Rules { offset } => vec![
                "rules".into(),
                "list".into(),
                "--offset".into(),
                offset.to_string(),
            ],
            Self::Config {} => vec!["config".into(), "show".into()],
            Self::UpdateStatus {} => vec!["update".into(), "status".into()],
            Self::Observations {} | Self::Images {} => vec!["observations".into()],
            Self::Incidents { since } => {
                let mut args = vec![
                    "incidents".into(),
                    "list".into(),
                    "--limit".into(),
                    INCIDENT_BATCH.to_string(),
                ];
                if let Some(cursor) = since {
                    args.extend(["--since".into(), cursor.as_str().to_owned()]);
                }
                args
            }
            Self::Network(params) => return network_argv::argv(*params).ok_or(INVALID),
            Self::List {
                since,
                limit,
                unacked,
            } => {
                let mut args = vec!["alerts".into(), "list".into()];
                if let Some(cursor) = since {
                    args.extend(["--since".into(), cursor.as_str().to_owned()]);
                }
                if let Some(n) = limit {
                    if !(1..=PAGE_MAX_ITEMS).contains(n) {
                        return Err(INVALID);
                    }
                    args.extend(["--limit".into(), n.to_string()]);
                }
                if *unacked {
                    args.push("--unacked".into());
                }
                args
            }
            Self::Show { id } | Self::Incident { id } => {
                let (boot, event) = id.split_once('/').ok_or(INVALID)?;
                // The page indexes records by the exact key printed by ctl.
                let key = EventKey {
                    boot_id: boot.parse().map_err(|_| INVALID)?,
                    event_id: EventId::new(event.parse().map_err(|_| INVALID)?),
                };
                if key.to_string() != *id {
                    return Err(INVALID);
                }
                let kind = if matches!(self, Self::Show { .. }) {
                    "alerts"
                } else {
                    "incidents"
                };
                vec![kind.into(), "show".into(), id.clone()]
            }
            Self::Actions { before } | Self::Allowlist { before } => {
                let name = if matches!(self, Self::Actions { .. }) {
                    "actions"
                } else {
                    "allowlist"
                };
                let mut args = vec![name.into(), "list".into()];
                if let Some(key) = before {
                    records::key(key).ok_or(INVALID)?;
                    args.extend(["--before".into(), key.clone()]);
                }
                args
            }
        };
        args.push("--json".into());
        Ok(args)
    }

    fn decode(&self, output: &[u8], deadline: Instant, closed: &AtomicBool) -> Result<Vec<Value>> {
        if output.len() > MAX_OUTPUT {
            return Err(TOO_LARGE);
        }
        let text = std::str::from_utf8(output).map_err(|_| PROTOCOL)?;
        let mut rows = Vec::new();
        let mut cited = Vec::new();
        let mut alert_host = None;
        for line in text.lines() {
            check_time(deadline, closed)?;
            if line.len() > LINE_MAX_BYTES {
                return Err(TOO_LARGE);
            }
            // Keep additive fields for newer screens, but validate the original
            // line, not a re-encoding that loses duplicate fields or precision.
            let mut row: Value = serde_json::from_str(line).map_err(|_| PROTOCOL)?;
            if !row.is_object() {
                return Err(PROTOCOL);
            }
            match self {
                Self::Status {} if rows.is_empty() => {
                    let status: Status = serde_json::from_str(line).map_err(|_| PROTOCOL)?;
                    if status.schema_version != SCHEMA_VERSION
                        || row["boot_id"] != status.boot_id.to_string()
                        || row["host_id"] != status.host_id.to_string()
                        || ["sensors", "pipeline", "capabilities"]
                            .iter()
                            .any(|key| row.get(*key).is_none())
                    {
                        return Err(PROTOCOL);
                    }
                    // A bounded decoder can cut a list. Only forward the exact
                    // public coverage projection, never extra scan fields.
                    if let Some(coverage) = &status.coverage
                        && row["coverage"]
                            != serde_json::to_value(coverage).map_err(|_| PROTOCOL)?
                    {
                        return Err(PROTOCOL);
                    }
                    // Derive this locally even if the CLI supplied a field of the same name.
                    row["health_problems"] = Value::from(status.health_problems());
                }
                Self::Processes {} if rows.is_empty() && processes(&row) => {}
                Self::Rules { offset } if rows.is_empty() => {
                    let page: RulePage = public_body(line, &row)?;
                    if !page.valid(*offset) {
                        return Err(PROTOCOL);
                    }
                }
                Self::Config {} if rows.is_empty() => {
                    let config: RunningConfig = public_body(line, &row)?;
                    if !config.valid() {
                        return Err(PROTOCOL);
                    }
                }
                Self::Network(params) if rows.is_empty() => {
                    let page: NetworkPage = public_body(line, &row)?;
                    if !page.valid_for(params) {
                        return Err(PROTOCOL);
                    }
                }
                Self::Incidents { since } if rows.is_empty() => {
                    let page: IncidentsPage = public_body(line, &row)?;
                    let items = page.incidents.items();
                    if page.incidents.is_truncated()
                        || items.len() > INCIDENT_BATCH
                        || page.more != (items.len() == INCIDENT_BATCH)
                        || page.cursor.as_ref()
                            != items.last().map(|r| &r.cursor).or(since.as_ref())
                        || items.iter().enumerate().any(|(i, item)| {
                            Some(&item.cursor) == since.as_ref()
                                || items[..i]
                                    .iter()
                                    .any(|prev| prev.id == item.id || prev.cursor == item.cursor)
                        })
                    {
                        return Err(PROTOCOL);
                    }
                }
                Self::Incident { id } if rows.is_empty() => {
                    let detail: IncidentDetail = public_body(line, &row)?;
                    let keys = detail.alerts.items();
                    if detail.incident.id.to_string() != *id
                        || detail.alerts.is_truncated()
                        || usize::try_from(detail.incident.alert_count) != Ok(keys.len())
                        || keys
                            .iter()
                            .enumerate()
                            .any(|(i, key)| keys[..i].contains(key))
                    {
                        return Err(PROTOCOL);
                    }
                }
                Self::Observations {} | Self::Images {} if rows.is_empty() => {
                    let sample: ObservationSample = public_body(line, &row)?;
                    if sample.processes.is_truncated()
                        || sample.sockets.is_truncated()
                        || sample.sockets.items().iter().any(|s| !s.valid_tcp_state())
                        || !sample.valid_activity()
                        || sample.offered > sample.eligible
                        || sample.processes.items().len() > sample.offered as usize
                    {
                        return Err(PROTOCOL);
                    }
                    if matches!(self, Self::Images {}) {
                        // Never send the legacy packet history or holder data with image labels.
                        let images: Vec<_> = sample.processes.items().iter().filter_map(|p| {
                            let image = p.executable.as_ref()?;
                            Some(serde_json::json!({"key":p.key,"id":image.id,"path":image.path}))
                        }).collect();
                        row = serde_json::json!({"boot_id":sample.boot_id,"stale":sample.stale,"images":images});
                    }
                }
                Self::List { limit, unacked, .. }
                    if rows.len() < limit.unwrap_or(PAGE_MAX_ITEMS) as usize =>
                {
                    let item = alert(line, &row)?;
                    if *unacked && item.state.is_some_and(|s| s.acknowledged.is_some()) {
                        return Err(PROTOCOL);
                    }
                }
                Self::Show { id } if rows.is_empty() => {
                    let item = alert(line, &row)?;
                    if item.alert.key().to_string() != *id {
                        return Err(PROTOCOL);
                    }
                    alert_host = Some(item.alert.host_id);
                    let finding = item.alert.alert().ok_or(PROTOCOL)?;
                    cited.extend_from_slice(finding.evidence.events.items());
                }
                Self::Show { .. } if rows.len() <= ALERT_EVENTS_MAX => {
                    let key = event_key(line, &row, alert_host.ok_or(PROTOCOL)?)?;
                    let index = cited.iter().position(|k| *k == key).ok_or(PROTOCOL)?;
                    cited.swap_remove(index);
                }
                Self::Actions { before } if rows.is_empty() => {
                    records::actions(line, &row, before.as_deref())?;
                }
                Self::Allowlist { before } if rows.is_empty() => {
                    records::allowlist(line, &row, before.as_deref())?;
                }
                Self::UpdateStatus {} if rows.is_empty() => {
                    let status: UpdateStatus = public_body(line, &row)?;
                    if !status.valid() {
                        return Err(PROTOCOL);
                    }
                    // Older CLIs can return private mirror or installer details.
                    if let Some(error) = status.error.as_deref() {
                        row["error"] = Value::from(public_error(error));
                    }
                }
                _ => return Err(PROTOCOL),
            }
            rows.push(row);
        }
        if rows.is_empty() && !matches!(self, Self::List { .. }) {
            return Err(PROTOCOL);
        }
        Ok(rows)
    }
}

// These two CLI bodies are public projections, not arbitrary configuration or
// rule files. Require the exact typed shape, including nullable fields. Common
// Text and List decoders can truncate on input; never forward the original if so.
fn public_body<T: serde::de::DeserializeOwned + Serialize>(line: &str, row: &Value) -> Result<T> {
    let body: T = serde_json::from_str(line).map_err(|_| PROTOCOL)?;
    if serde_json::to_value(&body).map_err(|_| PROTOCOL)? != *row {
        return Err(PROTOCOL);
    }
    Ok(body)
}

fn decimal(value: &str) -> bool {
    value.len() <= 20 && value.parse::<u64>().is_ok_and(|n| n.to_string() == value)
}

// The current agent has no automatic action executor.
fn runtime_mode(policy: Mode, effective: Mode) -> bool {
    matches!(
        (policy, effective),
        (Mode::Off, Mode::Off) | (Mode::Audit | Mode::Protect, Mode::Audit)
    )
}

#[derive(Deserialize, Serialize)]
struct RunningConfig {
    boot_id: BootId,
    generation: String,
    configured_mode: Mode,
    effective_mode: Mode,
    enforcement_supported: bool,
    log_level: LogLevel,
    queue_capacity: u32,
    queue_bytes: u32,
    client_buffer_bytes: u32,
    capabilities: List<Capability, STATUS_CAPABILITIES_MAX>,
}

impl RunningConfig {
    fn valid(&self) -> bool {
        decimal(&self.generation)
            && !self.enforcement_supported
            && runtime_mode(self.configured_mode, self.effective_mode)
            && QueueCapacity::new(self.queue_capacity).is_ok()
            && QueueBytes::new(self.queue_bytes).is_ok()
            && ClientBufferBytes::new(self.client_buffer_bytes).is_ok()
    }
}

// The recorded result of `ctl update check`, read from a world-readable
// file. Never claim an update that no verified manifest announced.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UpdateStatus {
    current_version: String,
    latest_version: Option<String>,
    update_available: bool,
    verified: bool,
    channel: Channel,
    checked_at: Option<String>,
    error: Option<String>,
}

impl UpdateStatus {
    fn valid(&self) -> bool {
        let version = |v: &str| v.parse::<Version>().is_ok();
        version(&self.current_version)
            && self.latest_version.as_deref().is_none_or(version)
            && self.verified == self.latest_version.is_some()
            && (!self.verified || self.checked_at.is_some())
            && (!self.update_available || self.verified)
            && self.checked_at.as_deref().is_none_or(|t| {
                t.len() == 20
                    && t.ends_with('Z')
                    && t.bytes()
                        .all(|b| b.is_ascii_digit() || b"-:TZ".contains(&b))
            })
            && self
                .error
                .as_deref()
                .is_none_or(|e| (1..=512).contains(&e.len()) && !e.chars().any(char::is_control))
    }
}

#[derive(Deserialize, Serialize)]
struct Pack {
    id: Text<32>,
    version: String,
    manifest_sha256: Sha256,
}

#[derive(Deserialize, Serialize)]
struct Overrides {
    mode: Option<Mode>,
    severity: Option<Severity>,
    min_confidence: Option<Confidence>,
    response_replaced: bool,
}

#[derive(Deserialize, Serialize)]
struct Rule {
    id: String,
    title: TitleText,
    description: Text<512>,
    status: String,
    source: String,
    techniques: List<TechniqueId, ALERT_ATTACK_MAX>,
    base_severity: Severity,
    severity: Severity,
    overrides: Option<Overrides>,
    policy_mode: Mode,
    effective_mode: Mode,
}

impl Rule {
    fn valid(&self) -> bool {
        (1..=46).contains(&self.id.len())
            && matches!(
                self.status.as_str(),
                "stable" | "experimental" | "disabled" | "deprecated"
            )
            && matches!(self.source.as_str(), "packaged" | "updated" | "local")
            && runtime_mode(self.policy_mode, self.effective_mode)
    }
}

const RULE_PAGE_SIZE: u32 = 64;

#[derive(Deserialize, Serialize)]
struct RulePage {
    boot_id: BootId,
    generation: String,
    configured_mode: Mode,
    pack: Option<Pack>,
    pack_refused: bool,
    local_skipped: u32,
    diagnostics: u32,
    overrides: u32,
    total: u32,
    offset: u32,
    next_offset: Option<u32>,
    rules: List<Rule, { RULE_PAGE_SIZE as usize }>,
}

impl RulePage {
    fn valid(&self, offset: u32) -> bool {
        let remaining = self.total.saturating_sub(offset);
        let end = offset.saturating_add(RULE_PAGE_SIZE);
        decimal(&self.generation)
            && self.pack.as_ref().is_none_or(|p| decimal(&p.version))
            && self.total <= 8192
            && self.offset == offset
            && self.next_offset == (end < self.total).then_some(end)
            && !self.rules.is_truncated()
            && self.rules.items().len() == remaining.min(RULE_PAGE_SIZE) as usize
            && self.rules.items().iter().all(Rule::valid)
    }
}

// ctl flattens the list truncation flag into the document. Validate the
// observed lifetime and nullable image facts, not just the enclosing array.
fn processes(row: &Value) -> bool {
    BootId::deserialize(&row["boot_id"]).is_ok_and(|boot| row["boot_id"] == boot.to_string())
        && ["incomplete", "seeding", "truncated"]
            .iter()
            .all(|key| row[*key].is_boolean())
        && row["processes"].as_array().is_some_and(|list| {
            list.len() <= 512
                && list.iter().all(|p| {
                    p["key"].is_object()
                        && (p["parent"].is_null() || p["parent"].is_object())
                        && ProcessInfo::deserialize(p).is_ok()
                })
        })
}

fn canonical(body: &Value, key: EventKey, host: HostId) -> bool {
    body["boot_id"] == key.boot_id.to_string()
        && body["host_id"] == host.to_string()
        && body["event_id"] == key.event_id.to_string()
}

fn alert(line: &str, row: &Value) -> Result<Box<syte_common::AlertItem>> {
    let body = &row["body"]["alert"];
    match ResponseLine::decode(line.as_bytes()).map_err(|_| PROTOCOL)? {
        Decoded::Message(ResponseLine {
            id: Some(_),
            response: Response::Alert(item),
        }) if item.alert.alert().is_some()
            && canonical(body, item.alert.key(), item.alert.host_id) =>
        {
            Ok(item)
        }
        _ => Err(PROTOCOL),
    }
}

fn event_key(line: &str, row: &Value, host: HostId) -> Result<EventKey> {
    let body = &row["body"];
    match ResponseLine::decode(line.as_bytes()).map_err(|_| PROTOCOL)? {
        Decoded::Message(ResponseLine {
            id: Some(_),
            response: Response::Event(event),
        }) if canonical(body, event.key(), host) => Ok(event.key()),
        // Like ctl, preserve future event kinds. Only their envelope is known.
        Decoded::Skipped(skipped)
            if skipped.id.is_some()
                && skipped.reason == SkipReason::UnknownKind
                && row["type"] == "event"
                && body["kind"].as_str().is_some_and(|s| !s.is_empty())
                && body["payload"].is_object()
                && MonoTime::deserialize(&body["ts_mono_ns"]).is_ok()
                && WallTime::deserialize(&body["ts_wall"]).is_ok()
                && body.get("proc").is_some()
                && Option::<ProcessRef>::deserialize(&body["proc"]).is_ok() =>
        {
            let key = EventKey::deserialize(body).map_err(|_| PROTOCOL)?;
            canonical(body, key, host).then_some(key).ok_or(PROTOCOL)
        }
        _ => Err(PROTOCOL),
    }
}

fn check_exit(status: ExitStatus) -> Result<()> {
    Err(match status.code() {
        Some(0) => return Ok(()),
        Some(1) => "Agent refused the request or the data is unavailable",
        Some(2) => "Installed syte-ctl does not support this request",
        Some(3) => "Agent is not running",
        Some(4) => "Permission denied on the agent socket",
        Some(5) => PROTOCOL,
        Some(6) => "Agent timed out",
        Some(7) => "Agent ended the response early; records may be missing",
        Some(10) => "Agent is busy",
        Some(17) => "Not found",
        _ => "syte-ctl failed",
    })
}

// Drop runs only on the worker. Always reap, including on excess output,
// cancellation, a read error or a child that closes stdout before exiting.
struct Reader(spawn::Child);

impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn check_time(deadline: Instant, closed: &AtomicBool) -> Result<()> {
    if closed.load(Ordering::Relaxed) || Instant::now() >= deadline {
        return Err(TIMEOUT);
    }
    Ok(())
}

fn read_ctl(op: &Operation, deadline: Instant, closed: &AtomicBool) -> Result<Vec<Value>> {
    check_time(deadline, closed)?;
    let args = op.argv()?;
    let (mut pipe, output) = std::io::pipe().map_err(|_| IO)?;
    // An empty environment; stdin and stderr on /dev/null.
    let child = spawn::spawn(OsStr::new(CTL), &args, Vec::new(), Some(output.as_fd()))
        .map_err(|_| "Cannot start the installed syte-ctl")?;
    // Only the child may hold the write end, or EOF never arrives.
    drop(output);
    let mut reader = Reader(child);
    let flags = fcntl_getfl(&pipe).map_err(|_| IO)?;
    fcntl_setfl(&pipe, flags | OFlags::NONBLOCK).map_err(|_| IO)?;
    let mut output = Vec::new();
    let mut chunk = [0; 16384];
    loop {
        check_time(deadline, closed)?;
        match pipe.read(&mut chunk) {
            Ok(0) => {
                if let Some(status) = reader.0.try_wait().map_err(|_| IO)? {
                    check_exit(status)?;
                    return op.decode(&output, deadline, closed);
                }
            }
            Ok(n) => {
                if output.len() + n > MAX_OUTPUT {
                    return Err(TOO_LARGE);
                }
                output.extend_from_slice(&chunk[..n]);
                continue;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(IO),
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[derive(Serialize)]
struct Reply {
    id: u64,
    ok: bool,
    data: Vec<Value>,
    error: Option<&'static str>,
}

// Split on the worker, not in a GTK callback. A tick hands WebKit at most
// one chunk; the document parses only a complete, successful sequence.
pub struct Delivery {
    pub expires: Instant,
    pub parts: std::vec::IntoIter<CString>,
}

impl Delivery {
    fn new(mut json: &str, expires: Instant) -> Option<Self> {
        let mut parts = Vec::new();
        while !json.is_empty() {
            let (head, tail) = json.split_at(json.floor_char_boundary(CHUNK_BYTES));
            parts.push(CString::new(head).ok()?);
            json = tail;
        }
        Some(Self {
            expires,
            parts: parts.into_iter(),
        })
    }
}

fn reply(bytes: &[u8], deadline: Instant, closed: &AtomicBool) -> Option<Delivery> {
    check_time(deadline + DELIVERY, closed).ok()?;
    let mut value: Value = serde_json::from_slice(bytes).ok()?;
    let id = value.as_object_mut()?.remove("id")?.as_u64()?;
    if !(1..=9_007_199_254_740_991).contains(&id) {
        return None;
    }
    let result: Result<Vec<Value>> = (|| {
        let args = value["args"].as_object().ok_or(INVALID)?;
        if args.values().any(Value::is_null) {
            return Err(INVALID);
        }
        let op: Operation = serde_json::from_value(value).map_err(|_| INVALID)?;
        let data = read_ctl(&op, deadline, closed)?;
        check_time(deadline, closed)?;
        Ok(data)
    })();
    let mut response = Reply {
        id,
        ok: result.is_ok(),
        error: result.as_ref().err().copied(),
        data: result.unwrap_or_default(),
    };
    let mut encoded = serde_json::to_string(&response).ok()?;
    if encoded.len() > MAX_OUTPUT || Instant::now() >= deadline {
        response.ok = false;
        response.data.clear();
        response.error = Some(if encoded.len() > MAX_OUTPUT {
            TOO_LARGE
        } else {
            TIMEOUT
        });
        encoded = serde_json::to_string(&response).ok()?;
    }
    let expires = Instant::now().min(deadline) + DELIVERY;
    check_time(expires, closed).ok()?;
    Delivery::new(&encoded, expires)
}

pub struct Bridge {
    requests: SyncSender<(Instant, Vec<u8>)>,
    pub replies: Receiver<Delivery>,
    closed: Arc<AtomicBool>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // Stop the worker at window destruction, before GTK teardown or join.
        self.closed.store(true, Ordering::Relaxed);
    }
}

impl Bridge {
    pub fn submit(&self, bytes: &[u8]) {
        if (1..=MAX_REQUEST).contains(&bytes.len()) && !bytes.contains(&0) {
            // Never wait or build an unbounded error queue for a flooding page.
            let deadline = Instant::now() + DEADLINE;
            let _ = self.requests.try_send((deadline, bytes.to_vec()));
        }
    }
}

pub fn with_worker(run: impl FnOnce(Bridge) -> Result<()>) -> Result<()> {
    let closed = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let (requests, input) = sync_channel(8);
        let (output, replies) = sync_channel(4);
        let bridge = Bridge {
            requests,
            replies,
            closed: Arc::clone(&closed),
        };
        let worker = thread::Builder::new()
            .spawn_scoped(scope, move || {
                for (deadline, bytes) in input {
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    // A stalled renderer cannot block the reader. The UI caps
                    // outstanding requests at four and expires missing replies.
                    if let Some(message) = reply(&bytes, deadline, &closed) {
                        let _ = output.try_send(message);
                    }
                }
            })
            .map_err(|_| "Cannot start the desktop reader")?;
        // The GUI has returned and dropped both channel ends before joining.
        let result = run(bridge);
        worker.join().map_err(|_| "Desktop reader stopped")?;
        result
    })
}

mod network_argv;
mod records;
#[path = "../../ctl/src/bin/session/spawn.rs"]
mod spawn;

#[cfg(test)]
mod tests;
