//! GIO glue: the fixed system bus connection, the object, name tracking,
//! the authority calls and the agent worker. Every GIO callback runs on the
//! main thread in the default main context; the worker thread only talks to
//! the agent and hands its result back with `g_idle_add`. No borrowed Rust
//! pointer is retained by GIO: call data is the action's generation number.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr::{self, null, null_mut};
use std::slice;
use std::thread;
use std::time::{Duration, Instant};

use antimalware_alert_ack::agent;
use antimalware_alert_ack::authority::{self, AuthReply};
use antimalware_alert_ack::machine::{
    AUTHORIZATION_DEADLINE, COMMIT_DEADLINE, Cancel, Check, Effect, Finish, Gen, Machine, Step,
};
use antimalware_alert_ack::members;
use antimalware_alert_ack::protocol::{
    ACTION_ID, BODY_MAX_BYTES, BUS_NAME, COMMIT_SIGNATURE, INTERFACE, INTROSPECTION, OBJECT_PATH,
    Outcome, PREPARE_SIGNATURE, Reason, Record, TOKEN_BYTES, Target, Token,
};
use rustix::rand::{GetRandomFlags, getrandom};

type Ptr = *mut c_void;
type Text = *const c_char;
type AsyncReady = extern "C" fn(Ptr, Ptr, Ptr);
type SourceFunc = extern "C" fn(Ptr) -> c_int;
type MethodCall = extern "C" fn(Ptr, Text, Text, Text, Text, Ptr, Ptr, Ptr);
type SignalCallback = extern "C" fn(Ptr, Text, Text, Text, Text, Ptr, Ptr);
type NameCallback = extern "C" fn(Ptr, Text, Ptr);

/// `GDBusInterfaceVTable`.
#[repr(C)]
struct VTable {
    method_call: MethodCall,
    get_property: Ptr,
    set_property: Ptr,
    padding: [Ptr; 8],
}

#[link(name = "libgio-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_dbus_connection_new_for_address_sync(
        address: Text,
        flags: c_uint,
        observer: Ptr,
        cancellable: Ptr,
        error: *mut Ptr,
    ) -> Ptr;
    fn g_dbus_node_info_new_for_xml(xml: Text, error: *mut Ptr) -> Ptr;
    fn g_dbus_node_info_lookup_interface(info: Ptr, name: Text) -> Ptr;
    fn g_dbus_connection_register_object(
        connection: Ptr,
        path: Text,
        info: Ptr,
        vtable: *const VTable,
        data: Ptr,
        free: Ptr,
        error: *mut Ptr,
    ) -> c_uint;
    fn g_dbus_connection_signal_subscribe(
        connection: Ptr,
        sender: Text,
        interface: Text,
        member: Text,
        path: Text,
        arg0: Text,
        flags: c_uint,
        callback: SignalCallback,
        data: Ptr,
        free: Ptr,
    ) -> c_uint;
    fn g_bus_own_name_on_connection(
        connection: Ptr,
        name: Text,
        flags: c_uint,
        acquired: Option<NameCallback>,
        lost: Option<NameCallback>,
        data: Ptr,
        free: Ptr,
    ) -> c_uint;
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
        callback: Option<AsyncReady>,
        data: Ptr,
    );
    fn g_dbus_connection_call_finish(connection: Ptr, result: Ptr, error: *mut Ptr) -> Ptr;
    fn g_dbus_method_invocation_get_message(invocation: Ptr) -> Ptr;
    fn g_dbus_method_invocation_return_value(invocation: Ptr, parameters: Ptr);
    fn g_dbus_method_invocation_return_dbus_error(invocation: Ptr, name: Text, message: Text);
    fn g_dbus_message_get_num_unix_fds(message: Ptr) -> u32;
}

#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_signal_connect_data(
        instance: Ptr,
        signal: Text,
        callback: Ptr,
        data: Ptr,
        destroy: Ptr,
        flags: c_uint,
    ) -> c_ulong;
}

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_error_free(error: Ptr);
    fn g_main_loop_new(context: Ptr, running: c_int) -> Ptr;
    fn g_main_loop_run(main_loop: Ptr);
    fn g_main_loop_quit(main_loop: Ptr);
    fn g_timeout_add(interval: c_uint, callback: SourceFunc, data: Ptr) -> c_uint;
    fn g_idle_add(callback: SourceFunc, data: Ptr) -> c_uint;
    fn g_variant_new_parsed(format: Text, ...) -> Ptr;
    fn g_variant_new_byte(value: u8) -> Ptr;
    fn g_variant_new_fixed_array(
        element_type: Ptr,
        elements: *const c_void,
        n_elements: usize,
        element_size: usize,
    ) -> Ptr;
    fn g_variant_new_tuple(children: *const Ptr, n_children: usize) -> Ptr;
    fn g_variant_type_checked_(type_string: Text) -> Ptr;
    fn g_variant_get_type_string(value: Ptr) -> Text;
    fn g_variant_get_size(value: Ptr) -> usize;
    fn g_variant_get_child_value(value: Ptr, index: usize) -> Ptr;
    fn g_variant_get_string(value: Ptr, length: *mut usize) -> Text;
    fn g_variant_get_fixed_array(
        value: Ptr,
        n_elements: *mut usize,
        element_size: usize,
    ) -> *const c_void;
    fn g_variant_get_boolean(value: Ptr) -> c_int;
    fn g_variant_get_uint32(value: Ptr) -> u32;
    fn g_variant_lookup_value(dictionary: Ptr, key: Text, expected_type: Ptr) -> Ptr;
    #[cfg(test)]
    fn g_variant_ref_sink(value: Ptr) -> Ptr;
    fn g_variant_unref(value: Ptr);
}

/// The system bus, never discovered from the environment.
const SYSTEM_BUS: &CStr = c"unix:path=/run/dbus/system_bus_socket";
const DBUS: &CStr = c"org.freedesktop.DBus";
const DBUS_PATH: &CStr = c"/org/freedesktop/DBus";
const POLKIT: &str = "org.freedesktop.PolicyKit1";
const AUTHORITY_PATH: &CStr = c"/org/freedesktop/PolicyKit1/Authority";
const AUTHORITY_INTERFACE: &CStr = c"org.freedesktop.PolicyKit1.Authority";
/// `CheckAuthorization((sa{sv})sa{ss}us)`.
const CHECK_FORMAT: &CStr =
    c"(('system-bus-name', {'name': <%s>}), %s, {'polkit.message': %s}, %u, %s)";
const ONE_STRING: &CStr = c"(%s,)";
/// `AUTHENTICATION_CLIENT | MESSAGE_BUS_CONNECTION`.
const CONNECTION_FLAGS: c_uint = 1 | 8;
/// `G_DBUS_CALL_FLAGS_NO_AUTO_START`: never start a missing service.
const NO_AUTO_START: c_uint = 1;
/// `G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE`: exit instead of waiting.
const DO_NOT_QUEUE: c_uint = 4;
/// Bus daemon calls and `CancelCheckAuthorization`.
const BUS_CALL_TIMEOUT: Duration = Duration::from_secs(5);

struct App {
    conn: Ptr,
    main_loop: Ptr,
    machine: Machine,
    /// The pending `Prepare` invocation and its generation.
    prepare: Option<(Gen, Ptr)>,
    /// The pending `Commit` invocation while the agent request runs.
    commit: Option<Ptr>,
    helper_uid: u32,
    failed: bool,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app(f: impl FnOnce(&mut App)) {
    APP.with(|cell| {
        if let Some(app) = cell.borrow_mut().as_mut() {
            f(app);
        }
    });
}

fn journal(record: &Record) {
    eprintln!("antimalware-alert-ack: {record}");
}

fn millis(d: Duration) -> c_int {
    c_int::try_from(d.as_millis()).unwrap_or(c_int::MAX).max(1)
}

fn data(action: Gen) -> Ptr {
    ptr::without_provenance_mut(action)
}

/// Connects, registers, owns the name and runs until the connection or
/// the name is lost: 1 then (the supervisor restarts; nothing is replayed).
pub fn run(helper_uid: u32) -> u8 {
    let (Ok(name), Ok(path), Ok(interface), Ok(xml)) = (
        CString::new(BUS_NAME),
        CString::new(OBJECT_PATH),
        CString::new(INTERFACE),
        CString::new(INTROSPECTION),
    ) else {
        return 1;
    };
    let mut error = null_mut();
    // SAFETY: constant NUL-terminated address; no observer or cancellable;
    // error is a valid out pointer.
    let conn = unsafe {
        g_dbus_connection_new_for_address_sync(
            SYSTEM_BUS.as_ptr(),
            CONNECTION_FLAGS,
            null_mut(),
            null_mut(),
            &mut error,
        )
    };
    if conn.is_null() {
        free_error(error);
        eprintln!("antimalware-alert-ack: cannot connect to the system bus");
        return 1;
    }
    // SAFETY: constant XML; error is a valid out pointer. The node info is
    // kept for the life of the process, as the registration needs it.
    let node = unsafe { g_dbus_node_info_new_for_xml(xml.as_ptr(), &mut error) };
    let info = if node.is_null() {
        null_mut()
    } else {
        // SAFETY: node is valid; the name is NUL-terminated.
        unsafe { g_dbus_node_info_lookup_interface(node, interface.as_ptr()) }
    };
    if info.is_null() {
        free_error(error);
        eprintln!("antimalware-alert-ack: invalid interface data");
        return 1;
    }
    let vtable = VTable {
        method_call,
        get_property: null_mut(),
        set_property: null_mut(),
        padding: [null_mut(); 8],
    };
    // SAFETY: conn and info are valid; GIO copies the vtable; no user data.
    let registered = unsafe {
        g_dbus_connection_register_object(
            conn,
            path.as_ptr(),
            info,
            &vtable,
            null_mut(),
            null_mut(),
            &mut error,
        )
    };
    if registered == 0 {
        free_error(error);
        eprintln!("antimalware-alert-ack: cannot register the object");
        return 1;
    }
    // SAFETY: conn is valid; constant match strings; the callback takes no
    // user data.
    unsafe {
        g_dbus_connection_signal_subscribe(
            conn,
            DBUS.as_ptr(),
            DBUS.as_ptr(),
            c"NameOwnerChanged".as_ptr(),
            DBUS_PATH.as_ptr(),
            null(),
            0,
            on_name_owner_changed,
            null_mut(),
            null_mut(),
        );
        g_signal_connect_data(
            conn,
            c"closed".as_ptr(),
            on_closed as *mut c_void,
            null_mut(),
            null_mut(),
            0,
        );
    }
    // SAFETY: the default context; not running yet.
    let main_loop = unsafe { g_main_loop_new(null_mut(), 0) };
    APP.with(|cell| {
        *cell.borrow_mut() = Some(App {
            conn,
            main_loop,
            machine: Machine::new(),
            prepare: None,
            commit: None,
            helper_uid,
            failed: false,
        });
    });
    // SAFETY: conn is valid; the callbacks take no user data. Owned only
    // after the object and subscriptions exist.
    unsafe {
        g_bus_own_name_on_connection(
            conn,
            name.as_ptr(),
            DO_NOT_QUEUE,
            Some(on_name_acquired),
            Some(on_name_lost),
            null_mut(),
            null_mut(),
        );
        g_main_loop_run(main_loop);
    }
    let mut failed = true;
    with_app(|app| failed = app.failed);
    u8::from(failed)
}

fn free_error(error: Ptr) {
    if !error.is_null() {
        // SAFETY: a GError GIO handed over; freed once, message unread.
        unsafe { g_error_free(error) };
    }
}

fn stop(app: &mut App) {
    app.failed = true;
    // SAFETY: the loop is valid for the life of the process.
    unsafe { g_main_loop_quit(app.main_loop) };
}

extern "C" fn on_name_acquired(_conn: Ptr, _name: Text, _data: Ptr) {
    eprintln!("antimalware-alert-ack: ready on the system bus as {BUS_NAME}");
}

extern "C" fn on_name_lost(_conn: Ptr, _name: Text, _data: Ptr) {
    eprintln!("antimalware-alert-ack: {BUS_NAME} not owned; exiting");
    with_app(stop);
}

extern "C" fn on_closed(_conn: Ptr, _vanished: c_int, _error: Ptr, _data: Ptr) {
    eprintln!("antimalware-alert-ack: the system bus connection closed; exiting");
    with_app(stop);
}

/// Copies a borrowed UTF-8 C string.
///
/// # Safety
/// `text` is NULL or a valid NUL-terminated string.
unsafe fn text(text: Text) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    unsafe { CStr::from_ptr(text) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// Whether `value` is non-NULL and of exactly type `ty`.
///
/// # Safety
/// `value` is NULL or a valid GVariant.
unsafe fn type_is(value: Ptr, ty: &str) -> bool {
    // SAFETY: value is checked; the type string is owned by the value.
    !value.is_null() && unsafe { text(g_variant_get_type_string(value)) }.as_deref() == Some(ty)
}

/// Child `index` of a tuple whose type was checked, as a string.
///
/// # Safety
/// `value` is a valid container with a string child at `index`.
unsafe fn child_string(value: Ptr, index: usize) -> Option<String> {
    // SAFETY: per the contract; the child reference is released below.
    unsafe {
        let child = g_variant_get_child_value(value, index);
        let out = string_of(child);
        g_variant_unref(child);
        out
    }
}

/// # Safety
/// `value` is a valid GVariant.
unsafe fn string_of(value: Ptr) -> Option<String> {
    // SAFETY: per the contract; the string is borrowed from the value and
    // copied before it is released.
    unsafe {
        if !type_is(value, "s") {
            return None;
        }
        let mut len = 0;
        let bytes = g_variant_get_string(value, &mut len);
        if bytes.is_null() {
            return None;
        }
        std::str::from_utf8(slice::from_raw_parts(bytes.cast::<u8>(), len))
            .ok()
            .map(str::to_owned)
    }
}

/// # Safety
/// `value` is a valid container with a boolean child at `index`.
unsafe fn child_bool(value: Ptr, index: usize) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let child = g_variant_get_child_value(value, index);
        let out = g_variant_get_boolean(child) != 0;
        g_variant_unref(child);
        out
    }
}

/// The three `Prepare` strings of a checked `(sss)` body.
///
/// # Safety
/// `params` is a valid `(sss)` tuple.
unsafe fn prepare_args(params: Ptr) -> Option<Target> {
    // SAFETY: per the contract.
    let (key, cursor, boot) = unsafe {
        (
            child_string(params, 0)?,
            child_string(params, 1)?,
            child_string(params, 2)?,
        )
    };
    Target::parse(&key, &cursor, &boot)
}

/// The token of a checked `(ay)` body: exactly [`TOKEN_BYTES`] bytes.
///
/// # Safety
/// `params` is a valid `(ay)` tuple.
unsafe fn commit_token(params: Ptr) -> Option<Token> {
    // SAFETY: per the contract; the bytes are copied before the child is
    // released.
    unsafe {
        let child = g_variant_get_child_value(params, 0);
        let mut n = 0;
        let bytes = g_variant_get_fixed_array(child, &mut n, 1);
        let token = (n == TOKEN_BYTES && !bytes.is_null())
            .then(|| slice::from_raw_parts(bytes.cast::<u8>(), n))
            .and_then(|b| Token::try_from(b).ok());
        g_variant_unref(child);
        token
    }
}

/// The body is within [`BODY_MAX_BYTES`], of exactly `signature` and has
/// no descriptors: checked before any argument is copied.
///
/// # Safety
/// `params` and `invocation` come from GIO's method call.
unsafe fn clean(params: Ptr, invocation: Ptr, signature: &str) -> bool {
    // SAFETY: per the contract; the message is borrowed from the
    // invocation.
    unsafe {
        let message = g_dbus_method_invocation_get_message(invocation);
        !message.is_null()
            && g_dbus_message_get_num_unix_fds(message) == 0
            && !params.is_null()
            && g_variant_get_size(params) <= BODY_MAX_BYTES
            && type_is(params, signature)
    }
}

/// `(yay)`: the outcome byte and the token or an empty array.
fn prepare_reply(outcome: Outcome, token: Option<&Token>) -> Ptr {
    let bytes: &[u8] = token.map_or(&[], |t| &t[..]);
    // SAFETY: floating children consumed by the floating tuple; the array
    // is copied from a live slice.
    unsafe {
        let children = [
            g_variant_new_byte(outcome.byte()),
            g_variant_new_fixed_array(
                g_variant_type_checked_(c"y".as_ptr()),
                bytes.as_ptr().cast(),
                bytes.len(),
                1,
            ),
        ];
        g_variant_new_tuple(children.as_ptr(), children.len())
    }
}

/// `(y)`: the outcome byte.
fn commit_reply(outcome: Outcome) -> Ptr {
    // SAFETY: the floating child is consumed by the floating tuple.
    unsafe {
        let children = [g_variant_new_byte(outcome.byte())];
        g_variant_new_tuple(children.as_ptr(), children.len())
    }
}

/// Answers and releases a method invocation.
fn answer(invocation: Ptr, reply: Ptr) {
    // SAFETY: the invocation is owned by us until this call consumes it;
    // the floating reply is consumed.
    unsafe { g_dbus_method_invocation_return_value(invocation, reply) };
}

extern "C" fn method_call(
    _conn: Ptr,
    sender: Text,
    _path: Text,
    _interface: Text,
    method: Text,
    params: Ptr,
    invocation: Ptr,
    _data: Ptr,
) {
    // SAFETY: GIO passes NULL or valid strings for this call.
    let (sender, method) = unsafe { (text(sender), text(method)) };
    let sender = sender.unwrap_or_default();
    match method.as_deref() {
        Some("Prepare") => {
            // SAFETY: the parameters and invocation of this call; the
            // signature is checked before the strings are read.
            let target = unsafe {
                clean(params, invocation, PREPARE_SIGNATURE)
                    .then(|| prepare_args(params))
                    .flatten()
            };
            prepare(&sender, target, invocation);
        }
        Some("Commit") => {
            // SAFETY: as above, for `(ay)`.
            let token = unsafe {
                clean(params, invocation, COMMIT_SIGNATURE)
                    .then(|| commit_token(params))
                    .flatten()
            };
            commit(&sender, token, invocation);
        }
        _ => {
            // SAFETY: consumes the invocation with constant strings.
            unsafe {
                g_dbus_method_invocation_return_dbus_error(
                    invocation,
                    c"org.freedesktop.DBus.Error.UnknownMethod".as_ptr(),
                    c"unknown method".as_ptr(),
                );
            }
        }
    }
}

fn prepare(sender: &str, target: Option<Target>, invocation: Ptr) {
    let mut immediate = Some(Outcome::Unavailable);
    with_app(
        |app| match app.machine.prepare(Instant::now(), sender, target) {
            Ok(effect) => {
                let Effect::ResolveUid { action, .. } = &effect else {
                    return;
                };
                app.prepare = Some((*action, invocation));
                immediate = None;
                arm(AUTHORIZATION_DEADLINE);
                app.execute(effect);
            }
            Err(record) => {
                journal(&record);
                immediate = Some(record.outcome);
            }
        },
    );
    if let Some(outcome) = immediate {
        answer(invocation, prepare_reply(outcome, None));
    }
}

fn commit(sender: &str, token: Option<Token>, invocation: Ptr) {
    let mut immediate = Some(Outcome::Unavailable);
    with_app(|app| {
        let Some(token) = token else {
            let record = Record::new(None, None, Outcome::Rejected, Reason::InvalidInput);
            journal(&record);
            immediate = Some(record.outcome);
            return;
        };
        match app
            .machine
            .commit(Instant::now(), sender, &token, members::eligible_on_host)
        {
            Ok(dispatch) => {
                let helper_uid = app.helper_uid;
                let spawned = thread::Builder::new()
                    .name("agent".to_owned())
                    .spawn(move || {
                        let (outcome, reason) = agent::acknowledge(&dispatch.target, helper_uid);
                        let record = Box::new(Record::new(
                            Some(dispatch.uid),
                            Some(dispatch.target.key),
                            outcome,
                            reason,
                        ));
                        // SAFETY: g_idle_add is thread-safe and adds to the
                        // default context; on_agent_done takes the box back.
                        unsafe { g_idle_add(on_agent_done, Box::into_raw(record).cast()) };
                    });
                if spawned.is_ok() {
                    app.commit = Some(invocation);
                    immediate = None;
                } else {
                    app.machine.committed();
                    let record = Record::new(None, None, Outcome::Unavailable, Reason::NoWorker);
                    journal(&record);
                    immediate = Some(record.outcome);
                }
            }
            Err(record) => {
                journal(&record);
                immediate = Some(record.outcome);
            }
        }
    });
    if let Some(outcome) = immediate {
        answer(invocation, commit_reply(outcome));
    }
}

extern "C" fn on_agent_done(data: Ptr) -> c_int {
    // SAFETY: the box the worker leaked, taken back once.
    let record = unsafe { Box::from_raw(data.cast::<Record>()) };
    journal(&record);
    with_app(|app| {
        app.machine.committed();
        if let Some(invocation) = app.commit.take() {
            answer(invocation, commit_reply(record.outcome));
        }
    });
    0
}

fn arm(after: Duration) {
    let ms = c_uint::try_from(after.as_millis())
        .unwrap_or(c_uint::MAX)
        .saturating_add(1);
    // SAFETY: a plain function without data; removed by returning 0.
    unsafe { g_timeout_add(ms, on_timer, null_mut()) };
}

extern "C" fn on_timer(_data: Ptr) -> c_int {
    with_app(|app| {
        if let Some(finish) = app.machine.expire(Instant::now()) {
            app.finish(finish);
        }
    });
    0
}

fn random_token() -> Option<Token> {
    let mut token = [0; TOKEN_BYTES];
    let n = getrandom(&mut token[..], GetRandomFlags::empty()).ok()?;
    (n == TOKEN_BYTES).then_some(token)
}

impl App {
    fn step(&mut self, step: Step) {
        match step {
            Step::Ignore => {}
            Step::Next(effect) => self.execute(effect),
            Step::Finish(finish) => self.finish(finish),
        }
    }

    /// Starts the call an effect asks for; a call that cannot be built is
    /// answered as failed at once.
    fn execute(&mut self, effect: Effect) {
        let now = Instant::now();
        match effect {
            Effect::ResolveUid { action, sender } => {
                if !self.call_one(
                    DBUS,
                    DBUS_PATH,
                    DBUS,
                    c"GetConnectionUnixUser",
                    &sender,
                    action,
                    on_uid,
                ) {
                    let step = self.machine.uid_resolved(action, now, None, |_| false);
                    self.step(step);
                }
            }
            Effect::ResolveAuthority { action } => {
                if !self.call_one(
                    DBUS,
                    DBUS_PATH,
                    DBUS,
                    c"GetNameOwner",
                    POLKIT,
                    action,
                    on_owner,
                ) {
                    let step = self.machine.authority_resolved(action, now, None);
                    self.step(step);
                }
            }
            Effect::Check(check) => {
                let action = check.action;
                if !self.call_check(&check) {
                    let step = self.machine.checked(action, now, None, || None);
                    self.step(step);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_one(
        &self,
        dest: &CStr,
        path: &CStr,
        interface: &CStr,
        method: &CStr,
        arg: &str,
        action: Gen,
        callback: AsyncReady,
    ) -> bool {
        let Ok(arg) = CString::new(arg) else {
            return false;
        };
        // SAFETY: constant format; the argument outlives the call, which
        // copies it.
        let params = unsafe { g_variant_new_parsed(ONE_STRING.as_ptr(), arg.as_ptr()) };
        self.call(
            dest,
            path,
            interface,
            method,
            params,
            BUS_CALL_TIMEOUT,
            Some(callback),
            action,
        )
    }

    fn call_check(&self, check: &Check) -> bool {
        let (Ok(authority), Ok(subject), Ok(action), Ok(message), Ok(cancel_id)) = (
            CString::new(check.authority.as_str()),
            CString::new(check.subject.as_str()),
            CString::new(ACTION_ID),
            CString::new(check.message.as_str()),
            CString::new(check.cancel_id.as_str()),
        ) else {
            return false;
        };
        let params = check_params(&subject, &action, &message, check.flags(), &cancel_id);
        let left = check.deadline.saturating_duration_since(Instant::now());
        self.call(
            &authority,
            AUTHORITY_PATH,
            AUTHORITY_INTERFACE,
            c"CheckAuthorization",
            params,
            left,
            Some(on_check),
            check.action,
        )
    }

    fn cancel(&self, cancel: &Cancel) {
        let Ok(authority) = CString::new(cancel.authority.as_str()) else {
            return;
        };
        let Ok(id) = CString::new(cancel.cancel_id.as_str()) else {
            return;
        };
        // SAFETY: constant format; the id outlives the call.
        let params = unsafe { g_variant_new_parsed(ONE_STRING.as_ptr(), id.as_ptr()) };
        self.call(
            &authority,
            AUTHORITY_PATH,
            AUTHORITY_INTERFACE,
            c"CancelCheckAuthorization",
            params,
            BUS_CALL_TIMEOUT,
            None,
            0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn call(
        &self,
        dest: &CStr,
        path: &CStr,
        interface: &CStr,
        method: &CStr,
        params: Ptr,
        timeout: Duration,
        callback: Option<AsyncReady>,
        action: Gen,
    ) -> bool {
        if params.is_null() {
            return false;
        }
        // SAFETY: valid connection and strings; the floating parameters are
        // consumed; the callback data is the generation, not a pointer.
        unsafe {
            g_dbus_connection_call(
                self.conn,
                dest.as_ptr(),
                path.as_ptr(),
                interface.as_ptr(),
                method.as_ptr(),
                params,
                null_mut(),
                NO_AUTO_START,
                millis(timeout),
                null_mut(),
                callback,
                data(action),
            );
        }
        true
    }

    fn finish(&mut self, finish: Finish) {
        journal(&finish.record);
        if let Some(cancel) = &finish.cancel {
            self.cancel(cancel);
        }
        if let Some((action, invocation)) = self.prepare.take() {
            if action == finish.action {
                answer(
                    invocation,
                    prepare_reply(finish.record.outcome, finish.token.as_ref()),
                );
            } else {
                self.prepare = Some((action, invocation));
            }
        }
        if finish.record.outcome == Outcome::Ready {
            arm(COMMIT_DEADLINE);
        }
    }
}

/// The `CheckAuthorization` body for the original requester, never the
/// helper itself.
fn check_params(subject: &CStr, action: &CStr, message: &CStr, flags: u32, id: &CStr) -> Ptr {
    // SAFETY: constant format whose conversions match the arguments: four
    // strings and one guint32; GLib copies them.
    unsafe {
        g_variant_new_parsed(
            CHECK_FORMAT.as_ptr(),
            subject.as_ptr(),
            action.as_ptr(),
            message.as_ptr(),
            c_uint::from(flags),
            id.as_ptr(),
        )
    }
}

/// The reply of a finished call, owned; `None` on any error.
///
/// # Safety
/// `source` and `result` come from GIO's ready callback.
unsafe fn finish_call(source: Ptr, result: Ptr) -> Option<Ptr> {
    let mut error = null_mut();
    // SAFETY: per the contract; error is a valid out pointer.
    let value = unsafe { g_dbus_connection_call_finish(source, result, &mut error) };
    free_error(error);
    (!value.is_null()).then_some(value)
}

/// Runs `read` on an owned reply and releases it.
///
/// # Safety
/// `value` is an owned GVariant.
unsafe fn consume<T>(value: Ptr, read: impl FnOnce(Ptr) -> Option<T>) -> Option<T> {
    let out = read(value);
    // SAFETY: per the contract.
    unsafe { g_variant_unref(value) };
    out
}

extern "C" fn on_uid(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: GIO's ready callback; the reply type is checked first.
    let uid = unsafe {
        finish_call(source, result).and_then(|v| {
            consume(v, |v| {
                type_is(v, "(u)").then(|| {
                    let child = g_variant_get_child_value(v, 0);
                    let uid = g_variant_get_uint32(child);
                    g_variant_unref(child);
                    uid
                })
            })
        })
    };
    with_app(|app| {
        let step =
            app.machine
                .uid_resolved(data.addr(), Instant::now(), uid, members::eligible_on_host);
        app.step(step);
    });
}

extern "C" fn on_owner(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: GIO's ready callback; the reply type is checked first.
    let owner = unsafe {
        finish_call(source, result)
            .and_then(|v| consume(v, |v| type_is(v, "(s)").then(|| child_string(v, 0))?))
    };
    with_app(|app| {
        let step = app
            .machine
            .authority_resolved(data.addr(), Instant::now(), owner);
        app.step(step);
    });
}

extern "C" fn on_check(source: Ptr, result: Ptr, data: Ptr) {
    // SAFETY: GIO's ready callback.
    let reply = unsafe { finish_call(source, result).and_then(|v| consume(v, |v| auth_reply(v))) };
    with_app(|app| {
        let step = app
            .machine
            .checked(data.addr(), Instant::now(), reply, random_token);
        app.step(step);
    });
}

/// Reads a `(bba{ss})` `CheckAuthorization` answer.
///
/// # Safety
/// `value` is a valid GVariant.
unsafe fn auth_reply(value: Ptr) -> Option<AuthReply> {
    // SAFETY: the type is checked before the children are read.
    unsafe {
        if !type_is(value, "(bba{ss})") {
            return None;
        }
        let details = g_variant_get_child_value(value, 2);
        let reply = AuthReply {
            authorized: child_bool(value, 0),
            challenge: child_bool(value, 1),
            dismissed: detail(details, authority::DISMISSED).as_deref() == Some("true"),
            temporary: detail(details, authority::TEMPORARY).is_some(),
            retained: detail(details, authority::RETAINED).is_some(),
        };
        g_variant_unref(details);
        Some(reply)
    }
}

/// # Safety
/// `dict` is a valid `a{ss}`.
unsafe fn detail(dict: Ptr, key: &str) -> Option<String> {
    let key = CString::new(key).ok()?;
    // SAFETY: per the contract; the looked-up value is owned and released.
    unsafe {
        let value = g_variant_lookup_value(dict, key.as_ptr(), null_mut());
        if value.is_null() {
            return None;
        }
        consume(value, |v| string_of(v))
    }
}

extern "C" fn on_name_owner_changed(
    _conn: Ptr,
    _sender: Text,
    _path: Text,
    _interface: Text,
    _signal: Text,
    params: Ptr,
    _data: Ptr,
) {
    // SAFETY: the signal's borrowed parameters; the type is checked first.
    let names = unsafe {
        type_is(params, "(sss)").then(|| {
            (
                child_string(params, 0),
                child_string(params, 1),
                child_string(params, 2),
            )
        })
    };
    let Some((Some(name), Some(old), Some(new))) = names else {
        return;
    };
    with_app(|app| {
        let finish = if name == POLKIT && !old.is_empty() {
            app.machine.authority_lost(&old)
        } else if name.starts_with(':') && new.is_empty() {
            app.machine.requester_gone(&name)
        } else {
            None
        };
        if let Some(finish) = finish {
            app.finish(finish);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes ownership of a floating value for the test.
    fn sink(value: Ptr) -> Ptr {
        assert!(!value.is_null());
        // SAFETY: a valid floating value.
        unsafe { g_variant_ref_sink(value) }
    }

    fn type_of(value: Ptr) -> String {
        // SAFETY: a valid value.
        unsafe { text(g_variant_get_type_string(value)) }.unwrap()
    }

    #[test]
    fn the_check_names_the_requester_and_the_fixed_action() {
        let v = sink(check_params(
            c":1.42",
            c"org.antimalware.alerts.ack",
            c"Authenticate as an administrator to acknowledge local alert x.",
            1,
            c"antimalware-alert-ack-3",
        ));
        assert_eq!(type_of(v), "((sa{sv})sa{ss}us)");
        // SAFETY: a valid `((sa{sv})sa{ss}us)`.
        unsafe {
            let subject = g_variant_get_child_value(v, 0);
            assert_eq!(child_string(subject, 0).as_deref(), Some("system-bus-name"));
            let dict = g_variant_get_child_value(subject, 1);
            let name = g_variant_lookup_value(dict, c"name".as_ptr(), null_mut());
            // a{sv} lookups unbox the variant.
            assert_eq!(string_of(name).as_deref(), Some(":1.42"));
            g_variant_unref(name);
            g_variant_unref(dict);
            g_variant_unref(subject);
            assert_eq!(
                child_string(v, 1).as_deref(),
                Some("org.antimalware.alerts.ack")
            );
            let flags = g_variant_get_child_value(v, 3);
            assert_eq!(g_variant_get_uint32(flags), 1);
            g_variant_unref(flags);
            assert_eq!(
                child_string(v, 4).as_deref(),
                Some("antimalware-alert-ack-3")
            );
            g_variant_unref(v);
        }
    }

    #[test]
    fn replies_carry_one_byte_and_a_token_only_when_ready() {
        let token = [5; TOKEN_BYTES];
        let ready = sink(prepare_reply(Outcome::Ready, Some(&token)));
        assert_eq!(type_of(ready), "(yay)");
        // SAFETY: a valid `(yay)` and `(ay)`-compatible child read.
        unsafe {
            assert_eq!(g_variant_get_size(ready), 1 + TOKEN_BYTES);
            let wrapped = sink(g_variant_new_tuple(
                [g_variant_get_child_value(ready, 1)].as_ptr(),
                1,
            ));
            assert_eq!(commit_token(wrapped), Some(token));
            g_variant_unref(wrapped);
            g_variant_unref(ready);
        }
        let denied = sink(prepare_reply(Outcome::Denied, None));
        // SAFETY: a valid `(yay)`.
        unsafe {
            assert_eq!(type_of(denied), "(yay)");
            let bytes = g_variant_get_child_value(denied, 1);
            assert_eq!(g_variant_get_size(bytes), 0);
            g_variant_unref(bytes);
            g_variant_unref(denied);
        }
        let commit = sink(commit_reply(Outcome::Unknown));
        assert_eq!(type_of(commit), "(y)");
        // SAFETY: a valid value.
        unsafe { g_variant_unref(commit) };
    }

    #[test]
    fn short_or_long_tokens_are_not_tokens() {
        for n in [0, 31, 33] {
            let bytes = vec![1_u8; n];
            // SAFETY: builds and reads a `(ay)` value.
            unsafe {
                let array = g_variant_new_fixed_array(
                    g_variant_type_checked_(c"y".as_ptr()),
                    bytes.as_ptr().cast(),
                    n,
                    1,
                );
                let v = sink(g_variant_new_tuple([array].as_ptr(), 1));
                assert_eq!(commit_token(v), None, "{n}");
                g_variant_unref(v);
            }
        }
    }

    #[test]
    fn authority_answers_are_read_by_detail() {
        for (text, expected) in [
            (
                c"(true, false, @a{ss} {})",
                AuthReply {
                    authorized: true,
                    ..AuthReply::default()
                },
            ),
            (
                c"(false, false, {'polkit.dismissed': 'true'})",
                AuthReply {
                    dismissed: true,
                    ..AuthReply::default()
                },
            ),
            (
                c"(true, false, {'polkit.temporary_authorization_id': 'tmpauthz1', 'polkit.retains_authorization_after_challenge': '1'})",
                AuthReply {
                    authorized: true,
                    temporary: true,
                    retained: true,
                    ..AuthReply::default()
                },
            ),
            (
                c"(false, true, @a{ss} {})",
                AuthReply {
                    challenge: true,
                    ..AuthReply::default()
                },
            ),
        ] {
            // SAFETY: constant text without conversions.
            let v = sink(unsafe { g_variant_new_parsed(text.as_ptr()) });
            // SAFETY: a valid value.
            unsafe {
                assert_eq!(auth_reply(v), Some(expected), "{text:?}");
                g_variant_unref(v);
            }
        }
        // SAFETY: as above.
        let wrong = sink(unsafe { g_variant_new_parsed(c"(true, false)".as_ptr()) });
        // SAFETY: a valid value.
        unsafe {
            assert_eq!(auth_reply(wrong), None);
            g_variant_unref(wrong);
        }
    }
}
