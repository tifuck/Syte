//! Native side of acknowledging one alert (P10.1.7,
//! `docs/architecture/DESKTOP-ACK.md`). The renderer can only ask for a
//! selection it shows; native Rust re-reads it between two status reads,
//! confirms it in a GTK dialog, then calls the system helper's `Prepare`
//! and `Commit` on a private system bus connection. The renderer gets back
//! its generation and one state name, never a token or bus data.
//!
//! Every entry point and callback runs on the GTK main thread. GIO and GTK
//! callback data is the action serial, never a Rust pointer.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use antimalware_alert_ack::protocol::{
    BUS_NAME, INTERFACE, KEY_MAX_BYTES, OBJECT_PATH, Outcome, TOKEN_BYTES, Target, Token,
};
use antimalware_common::Cursor;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::bridge::Bridge;

type Ptr = *mut c_void;
type Text = *const c_char;
type Callback = extern "C" fn();
type AsyncReady = extern "C" fn(Ptr, Ptr, Ptr);

#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gtk_message_dialog_new(
        parent: Ptr,
        flags: c_int,
        kind: c_int,
        buttons: c_int,
        format: Text,
        ...
    ) -> Ptr;
    fn gtk_message_dialog_format_secondary_text(dialog: Ptr, format: Text, ...);
    fn gtk_dialog_add_button(dialog: Ptr, text: Text, response: c_int) -> Ptr;
    fn gtk_dialog_set_default_response(dialog: Ptr, response: c_int);
    fn gtk_window_set_title(window: Ptr, title: Text);
    fn gtk_widget_show_all(widget: Ptr);
    fn gtk_widget_grab_focus(widget: Ptr);
    fn gtk_widget_destroy(widget: Ptr);
}

#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_object_ref(object: Ptr) -> Ptr;
    fn g_object_unref(object: Ptr);
    fn g_signal_connect_data(
        instance: Ptr,
        signal: Text,
        callback: Callback,
        data: Ptr,
        destroy: Option<extern "C" fn(Ptr, Ptr)>,
        flags: c_uint,
    ) -> c_ulong;
}

#[link(name = "libgio-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_cancellable_new() -> Ptr;
    fn g_cancellable_cancel(cancellable: Ptr);
    fn g_dbus_connection_new_for_address(
        address: Text,
        flags: c_uint,
        observer: Ptr,
        cancellable: Ptr,
        callback: AsyncReady,
        data: Ptr,
    );
    fn g_dbus_connection_new_for_address_finish(result: Ptr, error: *mut Ptr) -> Ptr;
    fn g_dbus_connection_close(
        connection: Ptr,
        cancellable: Ptr,
        callback: Option<AsyncReady>,
        data: Ptr,
    );
    fn g_dbus_connection_call(
        connection: Ptr,
        bus_name: Text,
        path: Text,
        interface: Text,
        method: Text,
        parameters: Ptr,
        reply_type: Ptr,
        flags: c_uint,
        timeout_msec: c_int,
        cancellable: Ptr,
        callback: AsyncReady,
        data: Ptr,
    );
    fn g_dbus_connection_call_finish(connection: Ptr, result: Ptr, error: *mut Ptr) -> Ptr;
}

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_error_free(error: Ptr);
    fn g_variant_new_parsed(format: Text, ...) -> Ptr;
    fn g_variant_new_fixed_array(
        element_type: Ptr,
        elements: *const c_void,
        n_elements: usize,
        element_size: usize,
    ) -> Ptr;
    fn g_variant_new_tuple(children: *const Ptr, n_children: usize) -> Ptr;
    fn g_variant_type_checked_(type_string: Text) -> Ptr;
    fn g_variant_get_type_string(value: Ptr) -> Text;
    fn g_variant_get_child_value(value: Ptr, index: usize) -> Ptr;
    fn g_variant_get_string(value: Ptr, length: *mut usize) -> Text;
    fn g_variant_get_uint32(value: Ptr) -> u32;
    fn g_variant_get_byte(value: Ptr) -> u8;
    fn g_variant_get_fixed_array(
        value: Ptr,
        n_elements: *mut usize,
        element_size: usize,
    ) -> *const c_void;
    fn g_variant_ref_sink(value: Ptr) -> Ptr;
    fn g_variant_unref(value: Ptr);
}

#[link(
    name = "libwebkit2gtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    fn webkit_web_view_call_async_javascript_function(
        view: Ptr,
        body: Text,
        length: isize,
        arguments: Ptr,
        world: Text,
        source: Text,
        cancellable: Ptr,
        callback: extern "C" fn(Ptr, Ptr, Ptr),
        data: Ptr,
    );
    fn webkit_web_view_call_async_javascript_function_finish(
        view: Ptr,
        result: Ptr,
        error: *mut Ptr,
    ) -> Ptr;
}

/// The system bus, never discovered from the environment.
const SYSTEM_BUS: &CStr = c"unix:path=/run/dbus/system_bus_socket";
const DBUS: &CStr = c"org.freedesktop.DBus";
const DBUS_PATH: &CStr = c"/org/freedesktop/DBus";
/// `AUTHENTICATION_CLIENT | MESSAGE_BUS_CONNECTION`.
const CONNECTION_FLAGS: c_uint = 1 | 8;
/// `G_DBUS_CALL_FLAGS_NO_AUTO_START`: never start a missing service.
const NO_AUTO_START: c_uint = 1;
/// `G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION`.
const INTERACTIVE: c_uint = 2;
/// The dialog's explicit confirmation; every other response cancels.
const ACCEPT: c_int = 1;
/// `GTK_RESPONSE_CANCEL`.
const CANCEL: c_int = -6;

/// The three bracketing reads, from the first request.
const READ_DEADLINE: Duration = Duration::from_secs(10);
/// A probe for the helper.
const PROBE_DEADLINE: Duration = Duration::from_secs(5);
/// From confirmation through the `Commit` reply.
const ACTION_DEADLINE: Duration = Duration::from_secs(75);
/// JavaScript's largest safe integer: the renderer's generations.
const MAX_GEN: u64 = (1 << 53) - 1;

/// One renderer request on the `ack` message channel.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    /// Is a helper owned by root on the system bus? Reported as generation 0.
    Probe {},
    /// Acknowledge the alert `id` whose shown line has `cursor`.
    Start {
        #[serde(rename = "gen")]
        generation: u64,
        id: String,
        cursor: String,
    },
    /// The selection changed or the user cancelled. Ignored once `Commit`
    /// was handed to the bus.
    Cancel {
        #[serde(rename = "gen")]
        generation: u64,
    },
}

/// One reply of the desktop reader: the bridge's `{id, ok, data, error}`.
#[derive(Deserialize)]
struct ReadReply {
    id: u64,
    ok: bool,
    data: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Owner,
    Uid(String),
    Prepare { owner: String, target: Target },
    Commit { owner: String, token: Token },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Effect {
    /// A request line for the desktop reader.
    Read(String),
    /// Show the confirmation dialog with this text.
    Confirm(String),
    /// Open a fresh private system bus connection.
    Connect,
    Call(Call, Duration),
    /// Tell the renderer: generation and state name.
    Report(u64, &'static str),
    /// Drop the connection and the dialog; cancel pending calls.
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Before,
    Show,
    After,
    Confirming,
    Connecting,
    Owner,
    Uid,
    Preparing,
    Committing,
}

/// The reviewed selection, frozen before confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frozen {
    target: Target,
    reopened: bool,
    count: Option<u64>,
}

impl Frozen {
    fn text(&self) -> String {
        let count = self
            .count
            .map_or_else(|| "Not reported".to_owned(), |n| n.to_string());
        format!(
            "Alert ID: {}\nState: {}\nMatches: {count}\n\n\
             Acknowledging records that this alert was reviewed. It does not \
             stop any process, remove any file or suppress future alerts. A \
             new match reopens it.\n\n\
             The system asks for administrator authentication next.",
            self.target.key,
            if self.reopened { "Reopened" } else { "Open" },
        )
    }
}

/// Validates the bracketed reads: the same serving agent before and after,
/// the requested alert at the shown revision, open or reopened.
fn freeze(
    id: &str,
    cursor: &str,
    before: Option<&str>,
    line: Option<&Value>,
    after: Option<&str>,
) -> Result<Frozen, Outcome> {
    let (Some(before), Some(line), Some(after)) = (before, line, after) else {
        return Err(Outcome::Unavailable);
    };
    if before != after {
        return Err(Outcome::Stale);
    }
    let body = &line["body"];
    let alert = &body["alert"];
    let key = alert["boot_id"]
        .as_str()
        .zip(alert["event_id"].as_str())
        .map(|(boot, event)| format!("{boot}/{event}"));
    if line["type"] != "alert" || key.as_deref() != Some(id) {
        return Err(Outcome::Rejected);
    }
    let state = &body["state"];
    if !state.is_object() {
        return Err(Outcome::Unavailable);
    }
    if body["cursor"] != cursor || !state["acknowledged"].is_null() {
        return Err(Outcome::Stale);
    }
    Ok(Frozen {
        target: Target::parse(id, cursor, before).ok_or(Outcome::Rejected)?,
        reopened: state["reopened"] == true,
        count: alert["payload"]["count"].as_u64(),
    })
}

/// A `Prepare` reply, `None` on a bus error. Nothing can have been written
/// yet, but an unknown byte stays unknown.
fn prepared(reply: Option<(u8, Vec<u8>)>) -> Result<Token, Outcome> {
    let Some((byte, token)) = reply else {
        return Err(Outcome::Unavailable);
    };
    match Outcome::from_byte(byte) {
        Some(Outcome::Ready) => token.try_into().map_err(|_| Outcome::Unavailable),
        Some(Outcome::Acknowledged) | None => Err(Outcome::Unknown),
        Some(outcome) => Err(outcome),
    }
}

/// A `Commit` reply, `None` on a bus error: once handed off, a missing or
/// unexpected answer is uncertain.
fn committed(reply: Option<u8>) -> Outcome {
    match reply.and_then(Outcome::from_byte) {
        Some(Outcome::Ready) | None => Outcome::Unknown,
        Some(outcome) => outcome,
    }
}

struct Action {
    /// The renderer's generation; 0 for a probe.
    generation: u64,
    id: String,
    cursor: String,
    phase: Phase,
    deadline: Option<Instant>,
    boot: Option<String>,
    line: Option<Value>,
    target: Option<Target>,
    owner: Option<String>,
}

/// One action at a time, no queue, never a retry.
struct Machine {
    serial: u64,
    action: Option<Action>,
}

impl Machine {
    const fn new() -> Self {
        Self {
            serial: 0,
            action: None,
        }
    }

    fn live(&mut self, serial: u64, phase: Phase) -> Option<&mut Action> {
        self.action
            .as_mut()
            .filter(|a| serial == self.serial && a.phase == phase)
    }

    fn begin(
        &mut self,
        generation: u64,
        id: String,
        cursor: String,
        phase: Phase,
        deadline: Instant,
    ) {
        self.serial += 1;
        self.action = Some(Action {
            generation,
            id,
            cursor,
            phase,
            deadline: Some(deadline),
            boot: None,
            line: None,
            target: None,
            owner: None,
        });
    }

    fn request(&mut self, bytes: &[u8], now: Instant) -> Vec<Effect> {
        let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
            return Vec::new();
        };
        match request {
            Request::Probe {} if self.action.is_some() => vec![Effect::Report(0, "busy")],
            Request::Probe {} => {
                self.begin(
                    0,
                    String::new(),
                    String::new(),
                    Phase::Connecting,
                    now + PROBE_DEADLINE,
                );
                vec![Effect::Connect]
            }
            Request::Start { generation, .. } if generation == 0 || generation > MAX_GEN => {
                Vec::new()
            }
            Request::Start { generation, .. } if self.action.is_some() => {
                vec![Effect::Report(generation, Outcome::Unavailable.name())]
            }
            Request::Start {
                generation,
                id,
                cursor,
            } => {
                if id.len() > KEY_MAX_BYTES || Cursor::new(&cursor).is_err() {
                    return vec![Effect::Report(generation, Outcome::Rejected.name())];
                }
                self.begin(generation, id, cursor, Phase::Before, now + READ_DEADLINE);
                vec![Effect::Report(generation, "checking"), self.read()]
            }
            Request::Cancel { generation } => match &self.action {
                Some(a)
                    if generation != 0
                        && a.generation == generation
                        && a.phase != Phase::Committing =>
                {
                    self.finish(Outcome::Cancelled)
                }
                _ => Vec::new(),
            },
        }
    }

    fn read(&self) -> Effect {
        let (step, request) = match &self.action {
            Some(a) if a.phase == Phase::Show => {
                (2, json!({"op": "alerts.show", "args": {"id": a.id}}))
            }
            Some(a) if a.phase == Phase::After => (3, json!({"op": "status", "args": {}})),
            _ => (1, json!({"op": "status", "args": {}})),
        };
        let mut request = request;
        request["id"] = json!(self.serial * 4 + step);
        Effect::Read(request.to_string())
    }

    fn read_reply(&mut self, bytes: &[u8]) -> Vec<Effect> {
        let serial = self.serial;
        let Some(a) = self.action.as_mut() else {
            return Vec::new();
        };
        let step = match a.phase {
            Phase::Before => 1,
            Phase::Show => 2,
            Phase::After => 3,
            _ => return Vec::new(),
        };
        let Ok(reply) = serde_json::from_slice::<ReadReply>(bytes) else {
            return Vec::new();
        };
        if reply.id != serial * 4 + step {
            return Vec::new();
        }
        let Some(first) = reply.data.into_iter().next().filter(|_| reply.ok) else {
            return self.finish(Outcome::Unavailable);
        };
        let boot = first["boot_id"].as_str().map(str::to_owned);
        match step {
            1 => (a.boot, a.phase) = (boot, Phase::Show),
            2 => (a.line, a.phase) = (Some(first), Phase::After),
            _ => {
                return match freeze(
                    &a.id,
                    &a.cursor,
                    a.boot.as_deref(),
                    a.line.as_ref(),
                    boot.as_deref(),
                ) {
                    Ok(frozen) => {
                        (a.target, a.phase, a.deadline) =
                            (Some(frozen.target.clone()), Phase::Confirming, None);
                        vec![
                            Effect::Report(a.generation, "confirming"),
                            Effect::Confirm(frozen.text()),
                        ]
                    }
                    Err(outcome) => self.finish(outcome),
                };
            }
        }
        vec![self.read()]
    }

    fn confirmed(&mut self, serial: u64, accept: bool, now: Instant) -> Vec<Effect> {
        let Some(a) = self.live(serial, Phase::Confirming) else {
            return Vec::new();
        };
        if !accept {
            return self.finish(Outcome::Cancelled);
        }
        (a.phase, a.deadline) = (Phase::Connecting, Some(now + ACTION_DEADLINE));
        vec![Effect::Report(a.generation, "authorizing"), Effect::Connect]
    }

    fn connected(&mut self, serial: u64, ok: bool, now: Instant) -> Vec<Effect> {
        let Some(a) = self.live(serial, Phase::Connecting) else {
            return Vec::new();
        };
        if !ok {
            return self.fail(Outcome::Unavailable);
        }
        a.phase = Phase::Owner;
        vec![Effect::Call(Call::Owner, remaining(a, now))]
    }

    fn owner(&mut self, serial: u64, owner: Option<String>, now: Instant) -> Vec<Effect> {
        let Some(a) = self.live(serial, Phase::Owner) else {
            return Vec::new();
        };
        let Some(owner) = owner.filter(|o| o.starts_with(':') && o.len() <= 255) else {
            return self.fail(Outcome::Unavailable);
        };
        (a.phase, a.owner) = (Phase::Uid, Some(owner.clone()));
        vec![Effect::Call(Call::Uid(owner), remaining(a, now))]
    }

    fn uid(&mut self, serial: u64, uid: Option<u32>, now: Instant) -> Vec<Effect> {
        let Some(a) = self.live(serial, Phase::Uid) else {
            return Vec::new();
        };
        if uid != Some(0) {
            return self.fail(Outcome::Unavailable);
        }
        if a.generation == 0 {
            self.action = None;
            return vec![Effect::Close, Effect::Report(0, "available")];
        }
        let (Some(owner), Some(target)) = (a.owner.clone(), a.target.clone()) else {
            return self.fail(Outcome::Unavailable);
        };
        a.phase = Phase::Preparing;
        vec![Effect::Call(
            Call::Prepare { owner, target },
            remaining(a, now),
        )]
    }

    fn prepared(&mut self, serial: u64, reply: Option<(u8, Vec<u8>)>, now: Instant) -> Vec<Effect> {
        let Some(a) = self.live(serial, Phase::Preparing) else {
            return Vec::new();
        };
        let token = match prepared(reply) {
            Ok(token) => token,
            Err(outcome) => return self.finish(outcome),
        };
        let Some(owner) = a.owner.clone() else {
            return self.finish(Outcome::Unavailable);
        };
        a.phase = Phase::Committing;
        vec![
            Effect::Report(a.generation, "committing"),
            Effect::Call(Call::Commit { owner, token }, remaining(a, now)),
        ]
    }

    fn committed(&mut self, serial: u64, reply: Option<u8>) -> Vec<Effect> {
        if self.live(serial, Phase::Committing).is_none() {
            return Vec::new();
        }
        self.finish(committed(reply))
    }

    /// A call that could not be started: nothing was dispatched.
    fn abort(&mut self, serial: u64) -> Vec<Effect> {
        if serial != self.serial || self.action.is_none() {
            return Vec::new();
        }
        self.fail(Outcome::Unavailable)
    }

    fn tick(&mut self, now: Instant) -> Vec<Effect> {
        match &self.action {
            Some(a) if a.deadline.is_some_and(|d| now >= d) => {
                if a.phase == Phase::Committing {
                    self.finish(Outcome::Unknown)
                } else {
                    self.fail(Outcome::Unavailable)
                }
            }
            _ => Vec::new(),
        }
    }

    fn fail(&mut self, outcome: Outcome) -> Vec<Effect> {
        if self.action.as_ref().is_some_and(|a| a.generation == 0) {
            self.action = None;
            return vec![Effect::Close, Effect::Report(0, "missing")];
        }
        self.finish(outcome)
    }

    fn finish(&mut self, outcome: Outcome) -> Vec<Effect> {
        match self.action.take() {
            Some(a) => vec![Effect::Close, Effect::Report(a.generation, outcome.name())],
            None => Vec::new(),
        }
    }
}

fn remaining(action: &Action, now: Instant) -> Duration {
    action
        .deadline
        .map_or(Duration::ZERO, |d| d.saturating_duration_since(now))
        .max(Duration::from_millis(1))
}

struct Runtime {
    machine: Machine,
    reader: Bridge,
    window: Ptr,
    view: Ptr,
    conn: Ptr,
    cancel: Ptr,
    dialog: Ptr,
}

thread_local! {
    static RUNTIME: RefCell<Option<Runtime>> = const { RefCell::new(None) };
}

/// Starts serving the `ack` channel for this window and view, both held by
/// the caller until [`detach`]. `reader` is a private desktop reader.
pub fn attach(window: Ptr, view: Ptr, reader: Bridge) {
    RUNTIME.set(Some(Runtime {
        machine: Machine::new(),
        reader,
        window,
        view,
        conn: null_mut(),
        cancel: null_mut(),
        dialog: null_mut(),
    }));
}

/// Window teardown: drops any action. A `Commit` already handed to the bus
/// is not rolled back. The dialog went with its parent window.
pub fn detach() {
    if let Some(rt) = RUNTIME.take() {
        // SAFETY: each pointer is our own reference or null.
        unsafe {
            if !rt.dialog.is_null() {
                g_object_unref(rt.dialog);
            }
            release(rt.cancel, rt.conn);
        }
    }
}

/// A renderer message on the `ack` channel.
pub fn submit(bytes: &[u8]) {
    drive(|m, now| m.request(bytes, now));
}

/// Called from the GTK delivery timer: reader replies and deadlines.
pub fn tick() {
    let mut replies = Vec::new();
    RUNTIME.with_borrow(|rt| {
        if let Some(rt) = rt {
            while let Ok(delivery) = rt.reader.replies.try_recv() {
                replies.push(
                    delivery
                        .parts
                        .flat_map(|p| p.into_bytes())
                        .collect::<Vec<u8>>(),
                );
            }
        }
    });
    for reply in replies {
        drive(|m, _| m.read_reply(&reply));
    }
    drive(|m, now| m.tick(now));
}

fn drive(step: impl FnOnce(&mut Machine, Instant) -> Vec<Effect>) {
    let effects = RUNTIME.with_borrow_mut(|rt| match rt {
        Some(rt) => {
            let effects = step(&mut rt.machine, Instant::now());
            effects
                .into_iter()
                .map(|e| (rt.machine.serial, e))
                .collect()
        }
        None => Vec::new(),
    });
    for (serial, effect) in effects {
        apply(serial, effect);
    }
}

fn data(serial: u64) -> Ptr {
    // Serial 0 never names an action.
    std::ptr::without_provenance_mut(usize::try_from(serial).unwrap_or(0))
}

fn serial(data: Ptr) -> u64 {
    u64::try_from(data.addr()).unwrap_or(0)
}

fn millis(d: Duration) -> c_int {
    c_int::try_from(d.as_millis()).unwrap_or(c_int::MAX)
}

fn apply(serial: u64, effect: Effect) {
    let started = RUNTIME.with_borrow_mut(|rt| {
        let Some(rt) = rt else { return true };
        // SAFETY: GTK main thread; every pointer in rt is live or null, and
        // every GObject callback receives the serial, not Rust memory.
        unsafe {
            match effect {
                Effect::Read(line) => rt.reader.submit(line.as_bytes()),
                Effect::Confirm(text) => rt.dialog = confirm(rt.window, &text, serial),
                Effect::Connect => {
                    rt.cancel = g_cancellable_new();
                    g_dbus_connection_new_for_address(
                        SYSTEM_BUS.as_ptr(),
                        CONNECTION_FLAGS,
                        null_mut(),
                        rt.cancel,
                        connected,
                        data(serial),
                    );
                }
                Effect::Call(call, timeout) => return call_helper(rt, call, timeout, serial),
                Effect::Report(generation, state) => report(rt.view, generation, state),
                Effect::Close => {
                    if !rt.dialog.is_null() {
                        gtk_widget_destroy(rt.dialog);
                        g_object_unref(rt.dialog);
                    }
                    release(rt.cancel, rt.conn);
                    (rt.dialog, rt.cancel, rt.conn) = (null_mut(), null_mut(), null_mut());
                }
            }
        }
        true
    });
    if !started {
        drive(|m, _| m.abort(serial));
    }
}

/// # Safety
/// Main thread; each argument is our own reference or null.
unsafe fn release(cancel: Ptr, conn: Ptr) {
    // SAFETY: per the contract. Closing first tells the helper the
    // requester went away; late callbacks find another serial.
    unsafe {
        if !cancel.is_null() {
            g_cancellable_cancel(cancel);
            g_object_unref(cancel);
        }
        if !conn.is_null() {
            g_dbus_connection_close(conn, null_mut(), None, null_mut());
            g_object_unref(conn);
        }
    }
}

/// # Safety
/// Main thread; `rt.conn` is live or null.
unsafe fn call_helper(rt: &Runtime, call: Call, timeout: Duration, serial: u64) -> bool {
    if rt.conn.is_null() {
        return false;
    }
    let text = |s: &str| CString::new(s).ok();
    let (Some(bus_name), Some(object), Some(interface)) =
        (text(BUS_NAME), text(OBJECT_PATH), text(INTERFACE))
    else {
        return false;
    };
    let mut flags = NO_AUTO_START;
    let mut cancel = rt.cancel;
    // SAFETY: constant formats whose conversions match the C string
    // arguments; GLib copies them into floating values the call consumes.
    unsafe {
        let (dest, path, iface, method, params, done): (
            CString,
            CString,
            CString,
            &CStr,
            Ptr,
            AsyncReady,
        ) = match call {
            Call::Owner => {
                let params = g_variant_new_parsed(c"(%s,)".as_ptr(), bus_name.as_ptr());
                (
                    DBUS.into(),
                    DBUS_PATH.into(),
                    DBUS.into(),
                    c"GetNameOwner",
                    params,
                    owner_ready,
                )
            }
            Call::Uid(owner) => {
                let Some(owner) = text(&owner) else {
                    return false;
                };
                let params = g_variant_new_parsed(c"(%s,)".as_ptr(), owner.as_ptr());
                (
                    DBUS.into(),
                    DBUS_PATH.into(),
                    DBUS.into(),
                    c"GetConnectionUnixUser",
                    params,
                    uid_ready,
                )
            }
            Call::Prepare { owner, target } => {
                let (Some(owner), Some(key), Some(cursor), Some(boot)) = (
                    text(&owner),
                    text(&target.key.to_string()),
                    text(target.cursor.as_str()),
                    text(&target.agent_boot_id.to_string()),
                ) else {
                    return false;
                };
                flags |= INTERACTIVE;
                let params = g_variant_new_parsed(
                    c"(%s, %s, %s)".as_ptr(),
                    key.as_ptr(),
                    cursor.as_ptr(),
                    boot.as_ptr(),
                );
                (owner, object, interface, c"Prepare", params, prepare_ready)
            }
            Call::Commit { owner, token } => {
                let Some(owner) = text(&owner) else {
                    return false;
                };
                // Once handed to the bus, closing no longer cancels.
                cancel = null_mut();
                let bytes = g_variant_new_fixed_array(
                    g_variant_type_checked_(c"y".as_ptr()),
                    token.as_ptr().cast(),
                    TOKEN_BYTES,
                    1,
                );
                let params = if bytes.is_null() {
                    null_mut()
                } else {
                    g_variant_new_tuple(&bytes, 1)
                };
                (owner, object, interface, c"Commit", params, commit_ready)
            }
        };
        if params.is_null() {
            return false;
        }
        g_dbus_connection_call(
            rt.conn,
            dest.as_ptr(),
            path.as_ptr(),
            iface.as_ptr(),
            method.as_ptr(),
            params,
            null_mut(),
            flags,
            millis(timeout),
            cancel,
            done,
            data(serial),
        );
    }
    true
}

extern "C" fn connected(_: Ptr, result: Ptr, data: Ptr) {
    let serial = serial(data);
    let mut error = null_mut();
    // SAFETY: GIO's ready callback; the connection reference is ours.
    let conn = unsafe { g_dbus_connection_new_for_address_finish(result, &mut error) };
    free_error(error);
    let kept = RUNTIME.with_borrow_mut(|rt| match rt {
        Some(rt) if !conn.is_null() => {
            let live = rt.machine.live(serial, Phase::Connecting).is_some();
            if live {
                rt.conn = conn;
            }
            live
        }
        _ => false,
    });
    if !kept && !conn.is_null() {
        // SAFETY: an unwanted connection of our own.
        unsafe { release(null_mut(), conn) };
    }
    drive(|m, now| m.connected(serial, kept, now));
}

fn free_error(error: Ptr) {
    if !error.is_null() {
        // SAFETY: an error GIO handed us.
        unsafe { g_error_free(error) };
    }
}

/// The owned reply of a finished call if it has exactly `signature`.
///
/// # Safety
/// `source` and `result` come from GIO's ready callback.
unsafe fn reply(source: Ptr, result: Ptr, signature: &CStr) -> Option<Ptr> {
    let mut error = null_mut();
    // SAFETY: per the contract; the type string is borrowed from value.
    unsafe {
        let value = g_dbus_connection_call_finish(source, result, &mut error);
        free_error(error);
        if value.is_null() {
            return None;
        }
        if CStr::from_ptr(g_variant_get_type_string(value)) != signature {
            g_variant_unref(value);
            return None;
        }
        Some(value)
    }
}

/// Reads child `index` of an owned tuple and releases the tuple.
///
/// # Safety
/// `value` is an owned tuple with a child at `index`.
unsafe fn child<T>(value: Ptr, index: usize, read: impl FnOnce(Ptr) -> T) -> T {
    // SAFETY: per the contract.
    unsafe {
        let item = g_variant_get_child_value(value, index);
        let out = read(item);
        g_variant_unref(item);
        out
    }
}

extern "C" fn owner_ready(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: a `(s)` reply; the string is copied before release.
    let owner = unsafe {
        reply(source, result, c"(s)").map(|v| {
            let s = child(v, 0, |s| {
                CStr::from_ptr(g_variant_get_string(s, null_mut()))
                    .to_str()
                    .ok()
                    .map(str::to_owned)
            });
            g_variant_unref(v);
            s
        })
    };
    drive(|m, now| m.owner(serial(data), owner.flatten(), now));
}

extern "C" fn uid_ready(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: a `(u)` reply.
    let uid = unsafe {
        reply(source, result, c"(u)").map(|v| {
            let uid = child(v, 0, |u| g_variant_get_uint32(u));
            g_variant_unref(v);
            uid
        })
    };
    drive(|m, now| m.uid(serial(data), uid, now));
}

extern "C" fn prepare_ready(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: a `(yay)` reply; the byte array is copied before release.
    let answer = unsafe {
        reply(source, result, c"(yay)").map(|v| {
            let byte = child(v, 0, |b| g_variant_get_byte(b));
            let token = child(v, 1, |a| {
                let mut n = 0;
                let bytes = g_variant_get_fixed_array(a, &mut n, 1).cast::<u8>();
                if bytes.is_null() || n > TOKEN_BYTES {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(bytes, n).to_vec()
                }
            });
            g_variant_unref(v);
            (byte, token)
        })
    };
    drive(|m, now| m.prepared(serial(data), answer, now));
}

extern "C" fn commit_ready(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: a `(y)` reply.
    let byte = unsafe {
        reply(source, result, c"(y)").map(|v| {
            let byte = child(v, 0, |b| g_variant_get_byte(b));
            g_variant_unref(v);
            byte
        })
    };
    drive(|m, _| m.committed(serial(data), byte));
}

/// A modal, keyboard-operable confirmation with Cancel as the default.
/// Plain text, no password field; the response arrives in [`responded`].
///
/// # Safety
/// Main thread; `window` is the live top-level window.
unsafe fn confirm(window: Ptr, text: &str, serial: u64) -> Ptr {
    let Ok(text) = CString::new(text) else {
        return null_mut();
    };
    // SAFETY: per the contract. "%s" formats keep the text plain; GTK
    // copies it. We keep one reference until Close or detach.
    unsafe {
        // GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, a question with
        // no stock buttons.
        let dialog = gtk_message_dialog_new(
            window,
            1 | 2,
            2,
            0,
            c"%s".as_ptr(),
            c"Acknowledge this alert?".as_ptr(),
        );
        if dialog.is_null() {
            return null_mut();
        }
        g_object_ref(dialog);
        gtk_message_dialog_format_secondary_text(dialog, c"%s".as_ptr(), text.as_ptr());
        gtk_window_set_title(dialog, c"Acknowledge alert".as_ptr());
        let cancel = gtk_dialog_add_button(dialog, c"_Cancel".as_ptr(), CANCEL);
        gtk_dialog_add_button(dialog, c"_Acknowledge and authenticate".as_ptr(), ACCEPT);
        gtk_dialog_set_default_response(dialog, CANCEL);
        let callback = std::mem::transmute::<*const (), Callback>(responded as *const ());
        g_signal_connect_data(
            dialog,
            c"response".as_ptr(),
            callback,
            data(serial),
            None,
            0,
        );
        gtk_widget_show_all(dialog);
        if !cancel.is_null() {
            gtk_widget_grab_focus(cancel);
        }
        dialog
    }
}

/// `GtkDialog::response`. Escape and closing the dialog report
/// `GTK_RESPONSE_DELETE_EVENT`: only the explicit button accepts.
extern "C" fn responded(dialog: Ptr, response: c_int, data: Ptr) {
    let view = RUNTIME.with_borrow_mut(|rt| match rt {
        Some(rt) => {
            if rt.dialog == dialog {
                rt.dialog = null_mut();
                // SAFETY: our own reference, taken in confirm.
                unsafe { g_object_unref(dialog) };
            }
            rt.view
        }
        None => null_mut(),
    });
    // SAFETY: GTK lends the dialog for this signal; destroying it inside
    // its own response handler is the documented pattern.
    unsafe {
        gtk_widget_destroy(dialog);
        if !view.is_null() {
            gtk_widget_grab_focus(view);
        }
    }
    drive(|m, now| m.confirmed(serial(data), response == ACCEPT, now));
}

/// Calls `window.ackReply(gen, state)` in the page with two strings.
///
/// # Safety
/// Main thread; `view` is the live view or null.
unsafe fn report(view: Ptr, generation: u64, state: &str) {
    let (Ok(text), Ok(state)) = (CString::new(generation.to_string()), CString::new(state)) else {
        return;
    };
    if view.is_null() {
        return;
    }
    // SAFETY: per the contract; the fixed format consumes two C strings.
    unsafe {
        let args = g_variant_new_parsed(
            c"{'gen': <%s>, 'state': <%s>}".as_ptr(),
            text.as_ptr(),
            state.as_ptr(),
        );
        if args.is_null() {
            return;
        }
        g_variant_ref_sink(args);
        webkit_web_view_call_async_javascript_function(
            view,
            c"if (typeof window.ackReply === 'function') window.ackReply(generation, state); return true;"
                .as_ptr(),
            -1,
            args,
            null(),
            null(),
            null_mut(),
            reported,
            null_mut(),
        );
        g_variant_unref(args);
    }
}

extern "C" fn reported(view: Ptr, result: Ptr, _: Ptr) {
    // SAFETY: WebKit lends both; the finish result transfers one reference.
    unsafe {
        let value = webkit_web_view_call_async_javascript_function_finish(view, result, null_mut());
        if !value.is_null() {
            g_object_unref(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    const AGENT: &str = "11111111-2222-4333-8444-555555555555";
    const OWNER: &str = ":1.42";

    fn id() -> String {
        format!("{BOOT}/15")
    }

    fn start(m: &mut Machine, generation: u64, now: Instant) -> Vec<Effect> {
        let line =
            json!({"op": "start", "gen": generation, "id": id(), "cursor": "c15"}).to_string();
        m.request(line.as_bytes(), now)
    }

    fn status(id: u64, boot: &str) -> Vec<u8> {
        json!({"id": id, "ok": true, "data": [{"boot_id": boot}], "error": null})
            .to_string()
            .into_bytes()
    }

    fn line(cursor: &str, state: Value) -> Value {
        json!({"v": 1, "id": "1", "type": "alert", "body": {"cursor": cursor, "state": state,
            "alert": {"boot_id": BOOT, "event_id": "15", "payload": {"count": 3}}}})
    }

    fn show(id: u64, line: Value) -> Vec<u8> {
        json!({"id": id, "ok": true, "data": [line], "error": null})
            .to_string()
            .into_bytes()
    }

    /// Runs the three reads; returns the effects of the last one.
    fn freeze_with(m: &mut Machine, after: &str, line: Value) -> Vec<Effect> {
        let s = m.serial;
        assert!(m.read_reply(&status(s * 4 + 1, AGENT)).len() == 1);
        assert!(m.read_reply(&show(s * 4 + 2, line)).len() == 1);
        m.read_reply(&status(s * 4 + 3, after))
    }

    fn token() -> Vec<u8> {
        vec![7; TOKEN_BYTES]
    }

    /// Start, freeze, confirm and pin the helper: ready for `Prepare`.
    fn to_prepare(m: &mut Machine, now: Instant) -> u64 {
        start(m, 5, now);
        freeze_with(
            m,
            AGENT,
            line("c15", json!({"reopened": true, "history": []})),
        );
        let s = m.serial;
        assert_eq!(
            m.confirmed(s, true, now),
            vec![Effect::Report(5, "authorizing"), Effect::Connect]
        );
        assert!(matches!(
            m.connected(s, true, now)[..],
            [Effect::Call(Call::Owner, _)]
        ));
        assert!(matches!(
            &m.owner(s, Some(OWNER.into()), now)[..],
            [Effect::Call(Call::Uid(o), _)] if o == OWNER
        ));
        let target = Target::parse(&id(), "c15", AGENT).unwrap();
        assert_eq!(
            m.uid(s, Some(0), now),
            vec![Effect::Call(
                Call::Prepare {
                    owner: OWNER.into(),
                    target
                },
                ACTION_DEADLINE
            )]
        );
        s
    }

    #[test]
    fn requests_are_strict() {
        let now = Instant::now();
        for bad in [
            r#"{"op":"start","gen":1,"id":"x","cursor":"c","extra":1}"#,
            r#"{"op":"start","gen":0,"id":"x","cursor":"c"}"#,
            r#"{"op":"start","gen":9007199254740992,"id":"x","cursor":"c"}"#,
            r#"{"op":"start","gen":-1,"id":"x","cursor":"c"}"#,
            r#"{"op":"commit","gen":1}"#,
            r#"{"op":"probe","gen":1}"#,
            r#"{"gen":1}"#,
            "[]",
            "",
        ] {
            let mut m = Machine::new();
            assert!(m.request(bad.as_bytes(), now).is_empty(), "{bad}");
            assert!(m.action.is_none());
        }
        let mut m = Machine::new();
        let long = format!(
            r#"{{"op":"start","gen":1,"id":"{}","cursor":"c"}}"#,
            "1".repeat(58)
        );
        assert_eq!(
            m.request(long.as_bytes(), now),
            vec![Effect::Report(1, "rejected")]
        );
        let spaced = format!(r#"{{"op":"start","gen":1,"id":"{}","cursor":"c 1"}}"#, id());
        assert_eq!(
            m.request(spaced.as_bytes(), now),
            vec![Effect::Report(1, "rejected")]
        );
        assert!(m.action.is_none());
    }

    #[test]
    fn freezes_the_line_cursor_and_serving_boot_then_acknowledges() {
        let now = Instant::now();
        let mut m = Machine::new();
        let effects = start(&mut m, 5, now);
        assert_eq!(effects[0], Effect::Report(5, "checking"));
        assert!(matches!(&effects[1], Effect::Read(r) if r.contains(r#""op":"status""#)));
        let s = m.serial;
        // A reply for another request is not this read.
        assert!(m.read_reply(&status(s * 4 + 2, AGENT)).is_empty());
        let effects = m.read_reply(&status(s * 4 + 1, AGENT));
        assert!(
            matches!(&effects[..], [Effect::Read(r)] if r.contains(&id()) && r.contains("alerts.show"))
        );
        m.read_reply(&show(s * 4 + 2, line("c15", json!({"history": []}))));
        let effects = m.read_reply(&status(s * 4 + 3, AGENT));
        assert_eq!(effects[0], Effect::Report(5, "confirming"));
        let Effect::Confirm(text) = &effects[1] else {
            panic!("{effects:?}")
        };
        assert!(text.contains(&format!("Alert ID: {}", id())));
        assert!(text.contains("State: Open\nMatches: 3"));
        assert!(text.contains("does not stop any process"));
        assert!(text.contains("suppress future alerts"));
        assert_eq!(
            m.action.as_ref().unwrap().target,
            Target::parse(&id(), "c15", AGENT)
        );

        let mut m = Machine::new();
        let s = to_prepare(&mut m, now);
        // A late cancel cannot reach a handed-off Commit; a stale serial is
        // ignored.
        assert!(m.prepared(s + 1, Some((1, token())), now).is_empty());
        let effects = m.prepared(s, Some((1, token())), now);
        assert_eq!(effects[0], Effect::Report(5, "committing"));
        assert!(matches!(
            &effects[1],
            Effect::Call(Call::Commit { owner, token: t }, _) if owner == OWNER && t[..] == token()[..]
        ));
        assert!(m.request(br#"{"op":"cancel","gen":5}"#, now).is_empty());
        assert!(start(&mut m, 6, now) == vec![Effect::Report(6, "unavailable")]);
        assert_eq!(
            m.committed(s, Some(2)),
            vec![Effect::Close, Effect::Report(5, "acknowledged")]
        );
        assert!(m.action.is_none());
        assert!(m.committed(s, Some(2)).is_empty());
    }

    #[test]
    fn changed_or_unreadable_selections_are_not_offered() {
        let now = Instant::now();
        let open = || json!({"history": []});
        for (after, line, outcome) in [
            (
                "22222222-2222-4333-8444-555555555555",
                line("c15", open()),
                "stale",
            ),
            (AGENT, line("c16", open()), "stale"),
            (
                AGENT,
                line("c15", json!({"acknowledged": {"at": "1"}})),
                "stale",
            ),
            (AGENT, line("c15", Value::Null), "unavailable"),
            (AGENT, json!({"type": "event", "body": {}}), "rejected"),
        ] {
            let mut m = Machine::new();
            start(&mut m, 9, now);
            assert_eq!(
                freeze_with(&mut m, after, line),
                vec![Effect::Close, Effect::Report(9, outcome)]
            );
            assert!(m.action.is_none());
        }
        let mut m = Machine::new();
        start(&mut m, 9, now);
        let failed = json!({"id": m.serial * 4 + 1, "ok": false, "data": [], "error": "Agent is not running"});
        assert_eq!(
            m.read_reply(failed.to_string().as_bytes()),
            vec![Effect::Close, Effect::Report(9, "unavailable")]
        );
        // The reads share one deadline.
        let mut m = Machine::new();
        start(&mut m, 9, now);
        assert!(
            m.tick(now + READ_DEADLINE - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(
            m.tick(now + READ_DEADLINE),
            vec![Effect::Close, Effect::Report(9, "unavailable")]
        );
    }

    #[test]
    fn cancel_before_commit_closes_the_connection() {
        let now = Instant::now();
        // Dialog Cancel or Escape.
        let mut m = Machine::new();
        start(&mut m, 3, now);
        freeze_with(&mut m, AGENT, line("c15", json!({})));
        let s = m.serial;
        assert_eq!(
            m.confirmed(s, false, now),
            vec![Effect::Close, Effect::Report(3, "cancelled")]
        );
        // Selection change while authorizing; the late reply is ignored.
        let mut m = Machine::new();
        let s = to_prepare(&mut m, now);
        assert!(m.request(br#"{"op":"cancel","gen":4}"#, now).is_empty());
        assert_eq!(
            m.request(br#"{"op":"cancel","gen":5}"#, now),
            vec![Effect::Close, Effect::Report(5, "cancelled")]
        );
        assert!(m.prepared(s, Some((1, token())), now).is_empty());
        assert!(start(&mut m, 6, now).starts_with(&[Effect::Report(6, "checking")]));
    }

    #[test]
    fn outcomes_map_without_retry() {
        assert_eq!(
            prepared(Some((1, token()))).map(|t| t.to_vec()),
            Ok(token())
        );
        assert_eq!(prepared(Some((1, vec![7; 31]))), Err(Outcome::Unavailable));
        assert_eq!(prepared(None), Err(Outcome::Unavailable));
        assert_eq!(prepared(Some((2, Vec::new()))), Err(Outcome::Unknown));
        assert_eq!(prepared(Some((0, Vec::new()))), Err(Outcome::Unknown));
        assert_eq!(prepared(Some((200, Vec::new()))), Err(Outcome::Unknown));
        for outcome in [
            Outcome::Cancelled,
            Outcome::Denied,
            Outcome::Unavailable,
            Outcome::Refused,
            Outcome::Stale,
            Outcome::Rejected,
            Outcome::Unknown,
        ] {
            assert_eq!(prepared(Some((outcome.byte(), Vec::new()))), Err(outcome));
            assert_eq!(committed(Some(outcome.byte())), outcome);
        }
        assert_eq!(committed(Some(2)), Outcome::Acknowledged);
        assert_eq!(committed(Some(1)), Outcome::Unknown);
        assert_eq!(committed(Some(77)), Outcome::Unknown);
        assert_eq!(committed(None), Outcome::Unknown);

        let now = Instant::now();
        let mut m = Machine::new();
        let s = to_prepare(&mut m, now);
        assert_eq!(
            m.prepared(s, Some((4, Vec::new())), now),
            vec![Effect::Close, Effect::Report(5, "denied")]
        );
        // After the hand-off, a deadline means unknown, not unavailable.
        let mut m = Machine::new();
        let s = to_prepare(&mut m, now);
        m.prepared(s, Some((1, token())), now);
        assert_eq!(
            m.tick(now + ACTION_DEADLINE),
            vec![Effect::Close, Effect::Report(5, "unknown")]
        );
        let mut m = Machine::new();
        to_prepare(&mut m, now);
        assert_eq!(
            m.tick(now + ACTION_DEADLINE),
            vec![Effect::Close, Effect::Report(5, "unavailable")]
        );
    }

    #[test]
    fn helper_must_be_owned_by_root() {
        let now = Instant::now();
        let mut m = Machine::new();
        assert_eq!(m.request(br#"{"op":"probe"}"#, now), vec![Effect::Connect]);
        let s = m.serial;
        assert_eq!(
            m.request(br#"{"op":"probe"}"#, now),
            vec![Effect::Report(0, "busy")]
        );
        m.connected(s, true, now);
        m.owner(s, Some(OWNER.into()), now);
        assert_eq!(
            m.uid(s, Some(1000), now),
            vec![Effect::Close, Effect::Report(0, "missing")]
        );
        m.request(br#"{"op":"probe"}"#, now);
        let s = m.serial;
        assert_eq!(
            m.connected(s, false, now),
            vec![Effect::Close, Effect::Report(0, "missing")]
        );
        m.request(br#"{"op":"probe"}"#, now);
        let s = m.serial;
        m.connected(s, true, now);
        assert_eq!(
            m.owner(s, Some("org.antimalware.AlertAck1".into()), now),
            vec![Effect::Close, Effect::Report(0, "missing")]
        );
        m.request(br#"{"op":"probe"}"#, now);
        let s = m.serial;
        m.connected(s, true, now);
        m.owner(s, Some(OWNER.into()), now);
        assert_eq!(
            m.uid(s, Some(0), now),
            vec![Effect::Close, Effect::Report(0, "available")]
        );

        let mut m = Machine::new();
        start(&mut m, 5, now);
        freeze_with(&mut m, AGENT, line("c15", json!({})));
        let s = m.serial;
        m.confirmed(s, true, now);
        m.connected(s, true, now);
        m.owner(s, Some(OWNER.into()), now);
        assert_eq!(
            m.uid(s, None, now),
            vec![Effect::Close, Effect::Report(5, "unavailable")]
        );
    }
}
