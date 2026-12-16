//! GTK 3 and WebKit2GTK 4.1 ABI. All entry points and callbacks run on
//! the main thread. No borrowed Rust pointer is retained by a GObject.
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void};
use std::ptr::{null, null_mut};

use crate::bridge::{Bridge, MAX_REQUEST};

// Opaque borrowed handles unless noted. gboolean is a C int, not a Rust bool.
type Ptr = *mut c_void;
type Text = *const c_char;
type Callback = extern "C" fn();

#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gtk_init_check(argc: *mut c_int, argv: *mut *mut *mut c_char) -> c_int;
    fn gtk_window_new(kind: c_int) -> Ptr;
    fn gtk_window_set_default_size(window: Ptr, width: c_int, height: c_int);
    fn gtk_window_set_title(window: Ptr, title: Text);
    fn gtk_window_set_icon_name(window: Ptr, name: Text);
    fn gtk_container_add(container: Ptr, widget: Ptr);
    fn gtk_widget_show_all(widget: Ptr);
    fn gtk_widget_grab_focus(widget: Ptr);
    fn gtk_widget_destroy(widget: Ptr);
    fn gtk_main();
    fn gtk_main_quit();
}

#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_object_ref_sink(object: Ptr) -> Ptr;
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

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn g_set_prgname(name: Text);
    fn g_bytes_get_data(bytes: Ptr, size: *mut usize) -> *const u8;
    fn g_bytes_unref(bytes: Ptr);
    fn g_variant_new_parsed(format: Text, ...) -> Ptr;
    fn g_variant_ref_sink(value: Ptr) -> Ptr;
    fn g_variant_unref(value: Ptr);
    fn g_timeout_add(interval: c_uint, callback: extern "C" fn(Ptr) -> c_int, data: Ptr) -> c_uint;
    fn g_source_remove(id: c_uint) -> c_int;
}

#[link(
    name = "libjavascriptcoregtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    fn jsc_value_is_string(value: Ptr) -> c_int;
    fn jsc_value_to_string_as_bytes(value: Ptr) -> Ptr;
}

#[link(
    name = "libwebkit2gtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    fn webkit_web_context_new_ephemeral() -> Ptr;
    fn webkit_web_context_set_sandbox_enabled(context: Ptr, enabled: c_int);
    fn webkit_web_context_get_sandbox_enabled(context: Ptr) -> c_int;
    fn webkit_web_view_new_with_context(context: Ptr) -> Ptr;
    fn webkit_web_view_get_user_content_manager(view: Ptr) -> Ptr;
    fn webkit_web_view_get_settings(view: Ptr) -> Ptr;
    fn webkit_settings_set_enable_developer_extras(settings: Ptr, enabled: c_int);
    fn webkit_settings_set_enable_html5_local_storage(settings: Ptr, enabled: c_int);
    fn webkit_settings_set_enable_webrtc(settings: Ptr, enabled: c_int);
    fn webkit_settings_set_enable_tabs_to_links(settings: Ptr, enabled: c_int);
    fn webkit_settings_set_allow_file_access_from_file_urls(settings: Ptr, allowed: c_int);
    fn webkit_settings_set_allow_universal_access_from_file_urls(settings: Ptr, allowed: c_int);
    fn webkit_web_view_load_html(view: Ptr, html: Text, base_uri: Text);
    fn webkit_navigation_policy_decision_get_navigation_action(decision: Ptr) -> Ptr;
    fn webkit_navigation_action_get_request(action: Ptr) -> Ptr;
    fn webkit_response_policy_decision_get_request(decision: Ptr) -> Ptr;
    fn webkit_uri_request_get_uri(request: Ptr) -> Text;
    fn webkit_policy_decision_ignore(decision: Ptr);
    fn webkit_permission_request_deny(request: Ptr);
    fn webkit_file_chooser_request_cancel(request: Ptr);
    fn webkit_download_cancel(download: Ptr);
    fn webkit_user_content_manager_register_script_message_handler(
        manager: Ptr,
        name: Text,
    ) -> c_int;
    fn webkit_user_content_manager_unregister_script_message_handler(manager: Ptr, name: Text);
    fn webkit_javascript_result_get_js_value(result: Ptr) -> Ptr;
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
}

thread_local! {
    static BRIDGE: RefCell<Option<Bridge>> = const { RefCell::new(None) };
    static COMMITTED: Cell<bool> = const { Cell::new(false) };
    static SENDING: Cell<bool> = const { Cell::new(false) };
}

extern "C" fn loaded(_: Ptr, event: c_int, _: Ptr) {
    if event == 2 {
        // WEBKIT_LOAD_COMMITTED. No later navigation, even to about:blank.
        COMMITTED.set(true);
    }
}

extern "C" fn policy(_: Ptr, decision: Ptr, kind: c_int, _: Ptr) -> c_int {
    // SAFETY: decide-policy supplies a live decision of the subtype selected
    // by kind. Borrowed requests and their NUL-terminated URIs stay local.
    unsafe {
        if !COMMITTED.get() {
            let request = match kind {
                0 => {
                    let action = webkit_navigation_policy_decision_get_navigation_action(decision);
                    if action.is_null() {
                        null_mut()
                    } else {
                        webkit_navigation_action_get_request(action)
                    }
                }
                2 => webkit_response_policy_decision_get_request(decision),
                _ => null_mut(), // Includes new windows.
            };
            if !request.is_null() {
                let uri = webkit_uri_request_get_uri(request);
                if !uri.is_null() && CStr::from_ptr(uri) == c"about:blank" {
                    return 0; // WebKit's default policy for load_html(NULL base).
                }
            }
        }
        webkit_policy_decision_ignore(decision);
    }
    1
}

extern "C" fn permission(_: Ptr, request: Ptr, _: Ptr) -> c_int {
    // SAFETY: the permission-request signal borrows a WebKitPermissionRequest.
    unsafe { webkit_permission_request_deny(request) };
    1
}

extern "C" fn chooser(_: Ptr, request: Ptr, _: Ptr) -> c_int {
    // SAFETY: run-file-chooser lends the request until this callback returns.
    unsafe { webkit_file_chooser_request_cancel(request) };
    1
}

extern "C" fn download(_: Ptr, item: Ptr, _: Ptr) {
    // SAFETY: download-started lends a live WebKitDownload.
    unsafe { webkit_download_cancel(item) };
}

extern "C" fn menu(_: Ptr, _: Ptr, _: Ptr, _: Ptr, _: Ptr) -> c_int {
    1 // No browser actions (reload, save, open in another window).
}

extern "C" fn message(_: Ptr, result: Ptr, _: Ptr) {
    if !COMMITTED.get() || result.is_null() {
        return;
    }
    // SAFETY: the non-reply 4.1 signal lends a WebKitJavascriptResult, not
    // a JSCValue directly. Keep GBytes alive until submit copies its bytes;
    // length is explicit so embedded NUL never truncates a request.
    unsafe {
        let value = webkit_javascript_result_get_js_value(result);
        if value.is_null() || jsc_value_is_string(value) == 0 {
            return;
        }
        let bytes = jsc_value_to_string_as_bytes(value);
        if bytes.is_null() {
            return;
        }
        let mut len = 0;
        let data = g_bytes_get_data(bytes, &mut len);
        if !data.is_null() && (1..=MAX_REQUEST).contains(&len) {
            let input = std::slice::from_raw_parts(data, len);
            BRIDGE.with_borrow(|slot| {
                if let Some(bridge) = slot {
                    bridge.submit(input);
                }
            });
        }
        g_bytes_unref(bytes);
    }
}

extern "C" fn sent(_: Ptr, _: Ptr, _: Ptr) {
    // No callback data or window reference; safe even after destruction.
    SENDING.set(false);
}

extern "C" fn deliver(view: Ptr) -> c_int {
    if SENDING.get() {
        return 1;
    }
    let next = BRIDGE.with_borrow(|slot| slot.as_ref()?.replies.try_recv().ok());
    if let Some(json) = next {
        // SAFETY: the timer runs under our strong view reference. The fixed
        // format consumes one NUL-terminated UTF-8 string, creating a{sv}.
        // WebKit borrows the arguments during the call, not the Rust string.
        unsafe {
            let args = g_variant_new_parsed(c"{'payload': <%s>}".as_ptr(), json.as_ptr());
            g_variant_ref_sink(args);
            SENDING.set(true);
            webkit_web_view_call_async_javascript_function(
                view,
                c"window.agentReply(JSON.parse(payload));".as_ptr(),
                -1,
                args,
                null(),
                null(),
                null_mut(),
                sent,
                null_mut(),
            );
            g_variant_unref(args);
        }
    }
    1
}

extern "C" fn destroy(_: Ptr, _: Ptr) {
    if BRIDGE.take().is_some() {
        // SAFETY: only the top-level window with an active bridge owns gtk_main.
        unsafe { gtk_main_quit() };
    }
}

// G_CALLBACK erases the type at registration. Each function below has the
// signal's actual C signature, including its final (unused) gpointer.
macro_rules! connect {
    ($object:expr, $signal:expr, $handler:ident) => {{
        let callback = std::mem::transmute::<*const (), Callback>($handler as *const ());
        g_signal_connect_data($object, $signal.as_ptr(), callback, null_mut(), None, 0) != 0
    }};
}

pub fn run(bridge: Bridge) -> Result<(), &'static str> {
    let html = CStr::from_bytes_with_nul(include_bytes!(concat!(env!("OUT_DIR"), "/index.html")))
        .map_err(|_| "Invalid embedded document")?;
    // SAFETY: called once from main. GTK gets no command line. The new
    // context owns one reference; a new view retains it independently.
    // No process may be created before sandbox configuration succeeds.
    unsafe {
        g_set_prgname(c"antimalware".as_ptr());
        if gtk_init_check(null_mut(), null_mut()) == 0 {
            return Err("Cannot open the graphical session");
        }
        let context = webkit_web_context_new_ephemeral();
        if context.is_null() {
            return Err("Cannot create a private WebKit context");
        }
        webkit_web_context_set_sandbox_enabled(context, 1);
        if webkit_web_context_get_sandbox_enabled(context) == 0
            || !connect!(context, c"download-started", download)
        {
            g_object_unref(context);
            return Err("Cannot isolate WebKit");
        }
        let view = webkit_web_view_new_with_context(context);
        g_object_unref(context);
        if view.is_null() {
            return Err("Cannot create WebKit view");
        }
        g_object_ref_sink(view);
        let result = show(view, html, bridge);
        g_object_unref(view);
        result
    }
}

unsafe fn show(view: Ptr, html: &CStr, bridge: Bridge) -> Result<(), &'static str> {
    // SAFETY: run holds the view through timer removal. Borrow settings and
    // retain the manager explicitly through widget disposal. Every signal
    // uses a static callback with no Rust userdata; no unwinding C ABI.
    unsafe {
        let settings = webkit_web_view_get_settings(view);
        let manager = webkit_web_view_get_user_content_manager(view);
        if manager.is_null() || settings.is_null() {
            return Err("Missing WebKit settings or content manager");
        }
        webkit_settings_set_enable_developer_extras(settings, 0);
        webkit_settings_set_enable_html5_local_storage(settings, 0);
        webkit_settings_set_enable_webrtc(settings, 0);
        webkit_settings_set_enable_tabs_to_links(settings, 1);
        webkit_settings_set_allow_file_access_from_file_urls(settings, 0);
        webkit_settings_set_allow_universal_access_from_file_urls(settings, 0);
        let window = gtk_window_new(0); // GTK_WINDOW_TOPLEVEL, managed by GTK.
        if window.is_null() {
            return Err("Cannot create the desktop window");
        }
        let name = c"agent".as_ptr();
        if !connect!(view, c"decide-policy", policy)
            || !connect!(view, c"load-changed", loaded)
            || !connect!(view, c"context-menu", menu)
            || !connect!(view, c"permission-request", permission)
            || !connect!(view, c"run-file-chooser", chooser)
            || !connect!(manager, c"script-message-received::agent", message)
            || !connect!(window, c"destroy", destroy)
            || webkit_user_content_manager_register_script_message_handler(manager, name) == 0
        {
            gtk_widget_destroy(window);
            return Err("Cannot secure the desktop message channel");
        }
        g_object_ref(manager);
        gtk_window_set_title(window, c"antimalware".as_ptr());
        gtk_window_set_icon_name(window, c"antimalware".as_ptr());
        gtk_window_set_default_size(window, 1280, 800);
        gtk_container_add(window, view);
        BRIDGE.set(Some(bridge));
        let timer = g_timeout_add(25, deliver, view);
        webkit_web_view_load_html(view, html.as_ptr(), null());
        gtk_widget_show_all(window);
        gtk_widget_grab_focus(view);
        gtk_main();
        g_source_remove(timer);
        BRIDGE.take();
        webkit_user_content_manager_unregister_script_message_handler(manager, name);
        g_object_unref(manager);
    }
    Ok(())
}
