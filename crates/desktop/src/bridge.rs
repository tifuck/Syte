//! One bounded reader. Only fixed, read-only ctl commands cross this boundary.

use std::ffi::CString;
use std::io::{ErrorKind, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_common::limits::{ALERT_EVENTS_MAX, LINE_MAX_BYTES, PAGE_MAX_ITEMS};
use antimalware_common::{BootId, Status};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const CTL: &str = "/usr/bin/antimalware-ctl";
pub const MAX_REQUEST: usize = 1024;
const MAX_OUTPUT: usize = 4 << 20;
const DEADLINE: Duration = Duration::from_secs(10);
const INVALID: &str = "Invalid desktop request";
const PROTOCOL: &str = "Invalid response from antimalware-ctl";
const TOO_LARGE: &str = "Response too large; request fewer records";
const IO: &str = "Cannot read antimalware-ctl output";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(tag = "op", content = "args", deny_unknown_fields)]
enum Operation {
    #[serde(rename = "status")]
    Status {},
    #[serde(rename = "processes")]
    Processes {},
    #[serde(rename = "alerts.list")]
    List {
        since: Option<String>,
        limit: Option<u32>,
        #[serde(default)]
        unacked: bool,
    },
    #[serde(rename = "alerts.show")]
    Show { id: String },
}

fn decimal(s: &str) -> bool {
    s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

impl Operation {
    fn argv(&self) -> Result<Vec<String>> {
        let mut args = match self {
            Self::Status {} => vec!["status".into()],
            Self::Processes {} => vec!["processes".into()],
            Self::List {
                since,
                limit,
                unacked,
            } => {
                let mut args = vec!["alerts".into(), "list".into()];
                if let Some(cursor) = since {
                    if !cursor.strip_prefix('c').is_some_and(decimal) {
                        return Err(INVALID);
                    }
                    args.extend(["--since".into(), cursor.clone()]);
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
            Self::Show { id } => {
                let (boot, event) = id.split_once('/').ok_or(INVALID)?;
                if boot.parse::<BootId>().is_err() || !decimal(event) {
                    return Err(INVALID);
                }
                vec!["alerts".into(), "show".into(), id.clone()]
            }
        };
        args.push("--json".into());
        Ok(args)
    }

    fn decode(&self, output: &[u8]) -> Result<Vec<Value>> {
        let text = std::str::from_utf8(output).map_err(|_| PROTOCOL)?;
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.len() > LINE_MAX_BYTES {
                return Err(TOO_LARGE);
            }
            let row: Value = serde_json::from_str(line).map_err(|_| PROTOCOL)?;
            let valid = match self {
                Self::Status {} => rows.is_empty() && serde_json::from_str::<Status>(line).is_ok(),
                Self::Processes {} => {
                    rows.is_empty()
                        && row["boot_id"]
                            .as_str()
                            .is_some_and(|s| s.parse::<BootId>().is_ok())
                        && row["processes"].as_array().is_some_and(|list| {
                            list.len() <= 512 && list.iter().all(Value::is_object)
                        })
                        && ["incomplete", "seeding", "truncated"]
                            .iter()
                            .all(|key| row[*key].is_boolean())
                }
                Self::List { limit, .. } => {
                    rows.len() < limit.unwrap_or(PAGE_MAX_ITEMS) as usize && alert(&row)
                }
                Self::Show { .. } if rows.is_empty() => alert(&row),
                Self::Show { .. } => {
                    rows.len() <= ALERT_EVENTS_MAX
                        && row["type"] == "event"
                        && row["body"].is_object()
                }
            };
            if !valid || !row.is_object() {
                return Err(PROTOCOL);
            }
            rows.push(row);
        }
        if rows.is_empty() && !matches!(self, Self::List { .. }) {
            return Err(PROTOCOL);
        }
        Ok(rows)
    }
}

fn alert(row: &Value) -> bool {
    row["type"] == "alert" && row["body"]["cursor"].is_string() && row["body"]["alert"].is_object()
}

fn check_exit(status: ExitStatus) -> Result<()> {
    Err(match status.code() {
        Some(0) => return Ok(()),
        Some(1) => "Agent refused the request or the data is unavailable",
        Some(2) => "Installed antimalware-ctl does not support this request",
        Some(3) => "Agent is not running",
        Some(4) => "Permission denied on the agent socket",
        Some(5) => PROTOCOL,
        Some(6) => "Agent timed out",
        Some(7) => "Agent ended the response early; records may be missing",
        Some(10) => "Agent is busy",
        _ => "antimalware-ctl failed",
    })
}

// Drop runs only on the worker. Always reap, including on excess output,
// cancellation, a read error or a child that closes stdout before exiting.
struct Reader(Child);

impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn check_time(start: Instant, closed: &AtomicBool) -> Result<()> {
    if closed.load(Ordering::Relaxed) || start.elapsed() >= DEADLINE {
        return Err("Request timed out; data may be stale");
    }
    Ok(())
}

fn read_ctl(op: &Operation, start: Instant, closed: &AtomicBool) -> Result<Vec<Value>> {
    check_time(start, closed)?;
    let child = Command::new(CTL)
        .args(op.argv()?)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "Cannot start the installed antimalware-ctl")?;
    let mut reader = Reader(child);
    let mut pipe = reader.0.stdout.take().ok_or(IO)?;
    let flags = fcntl_getfl(&pipe).map_err(|_| IO)?;
    fcntl_setfl(&pipe, flags | OFlags::NONBLOCK).map_err(|_| IO)?;
    let mut output = Vec::new();
    let mut chunk = [0; 16384];
    loop {
        check_time(start, closed)?;
        match pipe.read(&mut chunk) {
            Ok(0) => {
                if let Some(status) = reader.0.try_wait().map_err(|_| IO)? {
                    check_exit(status)?;
                    return op.decode(&output);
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

fn reply(bytes: &[u8], start: Instant, closed: &AtomicBool) -> Option<CString> {
    let mut value: Value = serde_json::from_slice(bytes).ok()?;
    let id = value.as_object_mut()?.remove("id")?.as_u64()?;
    if !(1..=9_007_199_254_740_991).contains(&id) {
        return None;
    }
    let result = (|| {
        let args = value["args"].as_object().ok_or(INVALID)?;
        if args.values().any(Value::is_null) {
            return Err(INVALID);
        }
        let op: Operation = serde_json::from_value(value).map_err(|_| INVALID)?;
        read_ctl(&op, start, closed)
    })();
    let mut response = Reply {
        id,
        ok: result.is_ok(),
        error: result.as_ref().err().copied(),
        data: result.unwrap_or_default(),
    };
    let mut encoded = serde_json::to_vec(&response).ok()?;
    if encoded.len() > MAX_OUTPUT {
        response.ok = false;
        response.data.clear();
        response.error = Some(TOO_LARGE);
        encoded = serde_json::to_vec(&response).ok()?;
    }
    CString::new(encoded).ok()
}

pub struct Bridge {
    requests: SyncSender<(Instant, Vec<u8>)>,
    pub replies: Receiver<CString>,
}

impl Bridge {
    pub fn submit(&self, bytes: &[u8]) {
        if bytes.len() <= MAX_REQUEST {
            // Never wait or build an unbounded error queue for a flooding page.
            let _ = self.requests.try_send((Instant::now(), bytes.to_vec()));
        }
    }
}

pub fn with_worker(run: impl FnOnce(Bridge) -> Result<()>) -> Result<()> {
    let closed = AtomicBool::new(false);
    thread::scope(|scope| {
        let (requests, input) = sync_channel(8);
        let (output, replies) = sync_channel(2);
        let bridge = Bridge { requests, replies };
        let stop = &closed;
        let worker = thread::Builder::new()
            .spawn_scoped(scope, move || {
                for (start, bytes) in input {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(message) = reply(&bytes, start, stop)
                        && output.send(message).is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|_| "Cannot start the desktop reader")?;
        // The GUI has returned and dropped both channel ends before joining.
        let result = run(bridge);
        closed.store(true, Ordering::Relaxed);
        worker.join().map_err(|_| "Desktop reader stopped")?;
        result
    })
}
