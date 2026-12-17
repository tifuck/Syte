//! The top bar Watcher: one StatusNotifierItem with a read-only menu on
//! the user's session bus. It shows the latest [`Indication`] and offers
//! only to open the desktop app at its fixed path. Without an indicator
//! host it waits for one; without a session bus it retries quietly.
//! Notifications never depend on it.

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::bus::{
    Bus, DRIVER, METHOD_CALL, Message, NO_REPLY_EXPECTED, SIGNAL, Value, session_address,
};
use crate::status::{Indication, Why};

pub const WATCHER: &str = "org.kde.StatusNotifierWatcher";
pub const ITEM_PATH: &str = "/StatusNotifierItem";
pub const MENU_PATH: &str = "/MenuBar";
pub const SNI: &str = "org.kde.StatusNotifierItem";
pub const MENU: &str = "com.canonical.dbusmenu";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
const PEER: &str = "org.freedesktop.DBus.Peer";
/// The desktop app; the only program the indicator starts.
pub const APP: &str = "/usr/bin/antimalware-desktop";
const LAUNCH_GAP: Duration = Duration::from_secs(2);
const TOKEN_MAX: usize = 256;
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);
/// Pixmap sizes; the design's minimum is 16 px.
const SIZES: [usize; 5] = [16, 22, 24, 32, 48];

const LABEL: i32 = 1;
const SEPARATOR: i32 = 2;
const OPEN: i32 = 3;

const TEXT: [f32; 3] = [237.0, 237.0, 238.0];
const RED: [f32; 3] = [255.0, 79.0, 79.0];
const DOTS: [(f32, f32); 6] = [
    (38.0, 24.0),
    (31.0, 36.12),
    (17.0, 36.12),
    (10.0, 24.0),
    (17.0, 11.88),
    (31.0, 11.88),
];

/// How the Watcher mark is drawn for a state (docs/design/DESKTOP-APP.md:
/// the eye carries the state; paused is the whole mark at 40%).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Look {
    pub dots: f32,
    pub eye: f32,
    pub red: bool,
    pub pupil: bool,
    pub closed: bool,
}

pub fn look(indication: Indication) -> Look {
    let full = Look {
        dots: 1.0,
        eye: 1.0,
        red: false,
        pupil: true,
        closed: false,
    };
    match indication {
        Indication::Watching => full,
        Indication::Alert { .. } => Look { red: true, ..full },
        Indication::Paused => Look {
            dots: 0.4,
            eye: 0.4,
            ..full
        },
        Indication::Limited(_) => Look {
            pupil: false,
            ..full
        },
        Indication::Stale => Look {
            dots: 0.4,
            eye: 0.4,
            pupil: false,
            ..full
        },
        Indication::Unavailable(_) => Look {
            dots: 0.4,
            eye: 0.4,
            pupil: false,
            closed: true,
            ..full
        },
    }
}

#[allow(clippy::cast_possible_truncation, reason = "clamped to 0..=255 first")]
fn byte(x: f32) -> u8 {
    x.clamp(0.0, 255.0).round() as u8
}

#[allow(clippy::cast_precision_loss, reason = "sizes are at most 48")]
fn unit(n: usize) -> f32 {
    n as f32
}

/// The mark at `size` px as ARGB32 in network byte order, straight alpha,
/// 4x4 samples per pixel on the 48 unit grid.
pub fn pixmap(look: Look, size: usize) -> Vec<u8> {
    let scale = 48.0 / unit(size);
    let eye_color = if look.red { RED } else { TEXT };
    let mut out = Vec::with_capacity(size * size * 4);
    for py in 0..size {
        for px in 0..size {
            let (mut alpha, mut color) = (0.0, [0.0; 3]);
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = (unit(px) + (unit(sx) + 0.5) / 4.0) * scale;
                    let y = (unit(py) + (unit(sy) + 0.5) / 4.0) * scale;
                    let d = ((x - 24.0).powi(2) + (y - 24.0).powi(2)).sqrt();
                    let hit = if DOTS
                        .iter()
                        .any(|(cx, cy)| (x - cx).powi(2) + (y - cy).powi(2) <= 16.0)
                    {
                        Some((look.dots, TEXT))
                    } else if look.closed {
                        let along = x.clamp(17.8, 30.2);
                        ((x - along).powi(2) + (y - 24.0).powi(2) <= 1.44)
                            .then_some((look.eye, eye_color))
                    } else if (5.4..=7.8).contains(&d) || (look.pupil && d <= 2.6) {
                        Some((look.eye, eye_color))
                    } else {
                        None
                    };
                    if let Some((a, c)) = hit {
                        alpha += a;
                        for i in 0..3 {
                            color[i] += a * c[i];
                        }
                    }
                }
            }
            let rgb = color.map(|c| if alpha > 0.0 { c / alpha } else { 0.0 });
            out.extend([
                byte(alpha / 16.0 * 255.0),
                byte(rgb[0]),
                byte(rgb[1]),
                byte(rgb[2]),
            ]);
        }
    }
    out
}

/// The `a(iiay)` icon property for a look.
pub fn pixmaps(look: Look) -> Value {
    Value::Array(
        "(iiay)".into(),
        SIZES
            .iter()
            .map(|&size| {
                let side = i32::try_from(size).unwrap_or(16);
                Value::Struct(vec![
                    Value::I32(side),
                    Value::I32(side),
                    Value::Bytes(pixmap(look, size)),
                ])
            })
            .collect(),
    )
}

const ITEM_XML: &str = r#"<node>
<interface name="org.kde.StatusNotifierItem">
<property name="Category" type="s" access="read"/>
<property name="Id" type="s" access="read"/>
<property name="Title" type="s" access="read"/>
<property name="Status" type="s" access="read"/>
<property name="WindowId" type="i" access="read"/>
<property name="IconThemePath" type="s" access="read"/>
<property name="Menu" type="o" access="read"/>
<property name="ItemIsMenu" type="b" access="read"/>
<property name="IconName" type="s" access="read"/>
<property name="IconPixmap" type="a(iiay)" access="read"/>
<property name="OverlayIconName" type="s" access="read"/>
<property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
<property name="AttentionIconName" type="s" access="read"/>
<property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
<property name="AttentionMovieName" type="s" access="read"/>
<property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
<property name="IconAccessibleDesc" type="s" access="read"/>
<property name="AttentionAccessibleDesc" type="s" access="read"/>
<method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
<method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
<method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
<method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
<method name="ProvideXdgActivationToken"><arg name="token" type="s" direction="in"/></method>
<signal name="NewTitle"/>
<signal name="NewIcon"/>
<signal name="NewAttentionIcon"/>
<signal name="NewOverlayIcon"/>
<signal name="NewToolTip"/>
<signal name="NewStatus"><arg name="status" type="s"/></signal>
</interface>
</node>"#;

const MENU_XML: &str = r#"<node>
<interface name="com.canonical.dbusmenu">
<property name="Version" type="u" access="read"/>
<property name="TextDirection" type="s" access="read"/>
<property name="Status" type="s" access="read"/>
<property name="IconThemePath" type="as" access="read"/>
<method name="GetLayout"><arg type="i" name="parentId" direction="in"/><arg type="i" name="recursionDepth" direction="in"/><arg type="as" name="propertyNames" direction="in"/><arg type="u" name="revision" direction="out"/><arg type="(ia{sv}av)" name="layout" direction="out"/></method>
<method name="GetGroupProperties"><arg type="ai" name="ids" direction="in"/><arg type="as" name="propertyNames" direction="in"/><arg type="a(ia{sv})" name="properties" direction="out"/></method>
<method name="GetProperty"><arg type="i" name="id" direction="in"/><arg type="s" name="name" direction="in"/><arg type="v" name="value" direction="out"/></method>
<method name="Event"><arg type="i" name="id" direction="in"/><arg type="s" name="eventId" direction="in"/><arg type="v" name="data" direction="in"/><arg type="u" name="timestamp" direction="in"/></method>
<method name="EventGroup"><arg type="a(isvu)" name="events" direction="in"/><arg type="ai" name="idErrors" direction="out"/></method>
<method name="AboutToShow"><arg type="i" name="id" direction="in"/><arg type="b" name="needUpdate" direction="out"/></method>
<method name="AboutToShowGroup"><arg type="ai" name="ids" direction="in"/><arg type="ai" name="updatesNeeded" direction="out"/><arg type="ai" name="idErrors" direction="out"/></method>
<signal name="LayoutUpdated"><arg type="u" name="revision"/><arg type="i" name="parent"/></signal>
<signal name="ItemsPropertiesUpdated"><arg type="a(ia{sv})" name="updatedProps"/><arg type="a(ias)" name="removedProps"/></signal>
</interface>
</node>"#;

const ROOT_XML: &str = r#"<node><node name="StatusNotifierItem"/><node name="MenuBar"/></node>"#;

fn args<'a>(m: &'a Message, sig: &str) -> Option<&'a [Value]> {
    let got: String = m.body.iter().map(Value::signature).collect();
    (got == sig).then_some(m.body.as_slice())
}

fn bad_args(m: &Message) -> Message {
    Message::error(
        m,
        "org.freedesktop.DBus.Error.InvalidArgs",
        "invalid arguments",
    )
}

/// The state shown and how to reach it: shared by the status thread
/// ([`Publisher`]) and the indicator thread.
#[derive(Debug)]
pub struct Shared(Mutex<Indication>);

impl Shared {
    fn get(&self) -> Indication {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Hands new states to the indicator thread without blocking.
#[derive(Debug)]
pub struct Publisher {
    shared: Arc<Shared>,
    wake: UnixStream,
}

impl Publisher {
    pub fn set(&self, indication: Indication) {
        *self.shared.0.lock().unwrap_or_else(PoisonError::into_inner) = indication;
        // A full wake-up buffer already holds a pending wake-up.
        let _ = (&self.wake).write(&[1]);
    }
}

/// The indicator thread's side: state and wake-up.
pub struct Feed {
    pub shared: Arc<Shared>,
    pub wake: UnixStream,
}

/// A connected publisher and feed, starting at "checking".
pub fn channel() -> io::Result<(Publisher, Feed)> {
    let (tx, rx) = UnixStream::pair()?;
    tx.set_nonblocking(true)?;
    rx.set_nonblocking(true)?;
    let shared = Arc::new(Shared(Mutex::new(Indication::Unavailable(Why::Checking))));
    Ok((
        Publisher {
            shared: Arc::clone(&shared),
            wake: tx,
        },
        Feed { shared, wake: rx },
    ))
}

/// Starts the indicator thread on the session bus.
pub fn start() -> io::Result<Publisher> {
    let (publisher, feed) = channel()?;
    thread::Builder::new()
        .name("indicator".into())
        .spawn(move || serve(&feed))?;
    Ok(publisher)
}

/// Connects to the session bus again and again; logs only changes.
fn serve(feed: &Feed) {
    let mut delay = FIRST_RETRY;
    let mut previous = String::new();
    loop {
        let reason = match session_address() {
            None => "no session bus address".to_owned(),
            Some(address) => match Bus::connect(&address) {
                Err(e) => format!("cannot connect to the session bus: {e}"),
                Ok(mut bus) => {
                    delay = FIRST_RETRY;
                    let mut item = Item::new(PathBuf::from(APP));
                    format!("session bus lost: {}", item.run(&mut bus, feed))
                }
            },
        };
        if reason != previous {
            eprintln!("antimalware-session: status indicator: {reason}; retrying");
            previous = reason;
        }
        thread::sleep(delay);
        delay = delay.saturating_mul(2).min(MAX_RETRY);
    }
}

/// The exported item and menu.
pub struct Item {
    pub state: Indication,
    pub revision: u32,
    pub name: String,
    pub registered: bool,
    pub app: PathBuf,
    icon: Value,
    attention: Value,
    host: Option<String>,
    token: Option<String>,
    child: Option<Child>,
    launched: Option<Instant>,
}

impl Item {
    pub fn new(app: PathBuf) -> Self {
        let state = Indication::Unavailable(Why::Checking);
        Self {
            state,
            revision: 1,
            name: format!("org.kde.StatusNotifierItem-{}-1", std::process::id()),
            registered: false,
            app,
            icon: pixmaps(look(state)),
            attention: pixmaps(look(Indication::Alert {
                paused: false,
                limited: false,
            })),
            host: None,
            token: None,
            child: None,
            launched: None,
        }
    }

    fn status(&self) -> &'static str {
        if matches!(self.state, Indication::Alert { .. }) {
            "NeedsAttention"
        } else {
            "Active"
        }
    }

    fn description(&self) -> String {
        format!("Antimalware: {}", self.state.label())
    }

    fn tooltip(&self) -> Value {
        Value::Struct(vec![
            Value::str(""),
            Value::Array("(iiay)".into(), Vec::new()),
            Value::str("Antimalware"),
            Value::Str(self.state.label()),
        ])
    }

    /// The properties of `interface` at `path`, or `None` if it has none.
    pub fn properties(&self, path: &str, interface: &str) -> Option<Vec<(&'static str, Value)>> {
        let empty = || Value::Array("(iiay)".into(), Vec::new());
        match (path, interface) {
            (ITEM_PATH, SNI) => Some(vec![
                ("Category", Value::str("SystemServices")),
                ("Id", Value::str("antimalware")),
                ("Title", Value::str("Antimalware")),
                ("Status", Value::str(self.status())),
                ("WindowId", Value::I32(0)),
                ("IconThemePath", Value::str("")),
                ("Menu", Value::Path(MENU_PATH.into())),
                ("ItemIsMenu", Value::Bool(false)),
                ("IconName", Value::str("")),
                ("IconPixmap", self.icon.clone()),
                ("OverlayIconName", Value::str("")),
                ("OverlayIconPixmap", empty()),
                ("AttentionIconName", Value::str("")),
                ("AttentionIconPixmap", self.attention.clone()),
                ("AttentionMovieName", Value::str("")),
                ("ToolTip", self.tooltip()),
                ("IconAccessibleDesc", Value::Str(self.description())),
                ("AttentionAccessibleDesc", Value::Str(self.description())),
            ]),
            (MENU_PATH, MENU) => Some(vec![
                ("Version", Value::U32(3)),
                ("TextDirection", Value::str("ltr")),
                ("Status", Value::str("normal")),
                ("IconThemePath", Value::Array("s".into(), Vec::new())),
            ]),
            _ => None,
        }
    }

    fn has_app(&self) -> bool {
        self.app.is_file()
    }

    fn menu_ids(&self) -> Vec<i32> {
        let mut ids = vec![LABEL, SEPARATOR];
        if self.has_app() {
            ids.push(OPEN);
        }
        ids
    }

    fn menu_props(&self, id: i32) -> Option<Vec<(&'static str, Value)>> {
        match id {
            0 => Some(vec![("children-display", Value::str("submenu"))]),
            LABEL => Some(vec![
                ("label", Value::Str(self.state.label())),
                ("enabled", Value::Bool(false)),
            ]),
            SEPARATOR => Some(vec![("type", Value::str("separator"))]),
            OPEN if self.has_app() => Some(vec![("label", Value::str("Open Antimalware"))]),
            _ => None,
        }
    }

    fn layout(&self, id: i32) -> Option<Value> {
        let props = self.menu_props(id)?;
        let children = if id == 0 {
            self.menu_ids()
                .into_iter()
                .filter_map(|c| self.layout(c))
                .map(Value::variant)
                .collect()
        } else {
            Vec::new()
        };
        Some(Value::Struct(vec![
            Value::I32(id),
            Value::dict(props),
            Value::Array("v".into(), children),
        ]))
    }

    fn group(&self, ids: &[Value]) -> Value {
        let ids: Vec<i32> = if ids.is_empty() {
            std::iter::once(0).chain(self.menu_ids()).collect()
        } else {
            ids.iter().filter_map(Value::as_i32).collect()
        };
        Value::Array(
            "(ia{sv})".into(),
            ids.into_iter()
                .filter_map(|id| {
                    let props = self.menu_props(id)?;
                    Some(Value::Struct(vec![Value::I32(id), Value::dict(props)]))
                })
                .collect(),
        )
    }

    /// Handles a menu event; `false` for an unknown item.
    fn event(&mut self, id: i32, name: &str, now: Instant) -> bool {
        if self.menu_props(id).is_none() {
            return false;
        }
        if id == OPEN && name == "clicked" {
            self.launch(now);
        }
        true
    }

    /// Starts the desktop app at its fixed path: at most one child at a
    /// time and one start per [`LAUNCH_GAP`]. No arguments from the bus.
    pub fn launch(&mut self, now: Instant) {
        self.reap();
        let token = self.token.take();
        if self.child.is_some()
            || self
                .launched
                .is_some_and(|at| now.saturating_duration_since(at) < LAUNCH_GAP)
            || !self.has_app()
        {
            return;
        }
        let mut command = Command::new(&self.app);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_remove("XDG_ACTIVATION_TOKEN")
            .env_remove("DESKTOP_STARTUP_ID");
        if let Some(token) = token {
            command.env("XDG_ACTIVATION_TOKEN", token);
        }
        self.launched = Some(now);
        match command.spawn() {
            Ok(child) => self.child = Some(child),
            Err(e) => eprintln!("antimalware-session: cannot open the desktop app: {e}"),
        }
    }

    /// Reaps an exited app; `true` while one still runs.
    pub fn reap(&mut self) -> bool {
        if let Some(child) = &mut self.child
            && !matches!(child.try_wait(), Ok(None))
        {
            self.child = None;
        }
        self.child.is_some()
    }

    /// The reply to a method call (an error for anything not exported).
    pub fn answer(&mut self, m: &Message, now: Instant) -> Message {
        let path = m.path.as_deref().unwrap_or_default();
        let member = m.member.as_deref().unwrap_or_default();
        let is = |want: &str| m.interface.as_deref().is_none_or(|i| i == want);
        let known = matches!(path, "/" | ITEM_PATH | MENU_PATH);
        match member {
            _ if !known => Message::error(
                m,
                "org.freedesktop.DBus.Error.UnknownObject",
                "no such object",
            ),
            "Ping" if is(PEER) => Message::reply(m, Vec::new()),
            "Introspect" if is(INTROSPECTABLE) => {
                let xml = match path {
                    ITEM_PATH => ITEM_XML,
                    MENU_PATH => MENU_XML,
                    _ => ROOT_XML,
                };
                Message::reply(m, vec![Value::str(xml)])
            }
            "Get" | "GetAll" | "Set" if is(PROPERTIES) => self.property(m, path, member),
            _ if path == ITEM_PATH && is(SNI) => self.item_call(m, member, now),
            _ if path == MENU_PATH && is(MENU) => self.menu_call(m, member, now),
            _ => Message::error(
                m,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "no such method",
            ),
        }
    }

    fn property(&self, m: &Message, path: &str, member: &str) -> Message {
        let interface = m.body.first().and_then(Value::as_str).unwrap_or_default();
        let Some(props) = self.properties(path, interface) else {
            return Message::error(
                m,
                "org.freedesktop.DBus.Error.UnknownInterface",
                "no such interface",
            );
        };
        match member {
            "GetAll" if args(m, "s").is_some() => Message::reply(m, vec![Value::dict(props)]),
            "Get" if args(m, "ss").is_some() => {
                let name = m.body.get(1).and_then(Value::as_str).unwrap_or_default();
                match props.into_iter().find(|(n, _)| *n == name) {
                    Some((_, value)) => Message::reply(m, vec![Value::variant(value)]),
                    None => Message::error(
                        m,
                        "org.freedesktop.DBus.Error.UnknownProperty",
                        "no such property",
                    ),
                }
            }
            "Set" => Message::error(
                m,
                "org.freedesktop.DBus.Error.PropertyReadOnly",
                "read-only",
            ),
            _ => bad_args(m),
        }
    }

    fn item_call(&mut self, m: &Message, member: &str, now: Instant) -> Message {
        match member {
            "Activate" if args(m, "ii").is_some() => {
                self.launch(now);
                Message::reply(m, Vec::new())
            }
            "SecondaryActivate" | "ContextMenu" if args(m, "ii").is_some() => {
                Message::reply(m, Vec::new())
            }
            "Scroll" if args(m, "is").is_some() => Message::reply(m, Vec::new()),
            "XAyatanaSecondaryActivate" if args(m, "u").is_some() => Message::reply(m, Vec::new()),
            "ProvideXdgActivationToken" if args(m, "s").is_some() => {
                let token = m.body.first().and_then(Value::as_str).unwrap_or_default();
                self.token = (token.len() <= TOKEN_MAX
                    && !token.is_empty()
                    && token.bytes().all(|b| b.is_ascii_graphic()))
                .then(|| token.to_owned());
                Message::reply(m, Vec::new())
            }
            "Activate"
            | "SecondaryActivate"
            | "ContextMenu"
            | "Scroll"
            | "XAyatanaSecondaryActivate"
            | "ProvideXdgActivationToken" => bad_args(m),
            _ => Message::error(
                m,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "no such method",
            ),
        }
    }

    fn menu_call(&mut self, m: &Message, member: &str, now: Instant) -> Message {
        let unknown =
            || Message::error(m, "org.freedesktop.DBus.Error.InvalidArgs", "no such item");
        match (member, m.body.as_slice()) {
            ("GetLayout", [Value::I32(id), Value::I32(_), Value::Array(..)])
                if args(m, "iias").is_some() =>
            {
                match self.layout(*id) {
                    Some(layout) => Message::reply(m, vec![Value::U32(self.revision), layout]),
                    None => unknown(),
                }
            }
            ("GetGroupProperties", [Value::Array(_, ids), _]) if args(m, "aias").is_some() => {
                Message::reply(m, vec![self.group(ids)])
            }
            ("GetProperty", [Value::I32(id), Value::Str(name)]) => {
                match self
                    .menu_props(*id)
                    .and_then(|p| p.into_iter().find(|(n, _)| n == name))
                {
                    Some((_, value)) => Message::reply(m, vec![Value::variant(value)]),
                    None => unknown(),
                }
            }
            (
                "Event",
                [
                    Value::I32(id),
                    Value::Str(name),
                    Value::Variant(_),
                    Value::U32(_),
                ],
            ) => {
                if self.event(*id, name, now) {
                    Message::reply(m, Vec::new())
                } else {
                    unknown()
                }
            }
            ("EventGroup", [Value::Array(element, events)]) if element == "(isvu)" => {
                let mut errors = Vec::new();
                for event in events {
                    if let Value::Struct(parts) = event
                        && let [Value::I32(id), Value::Str(name), ..] = parts.as_slice()
                        && !self.event(*id, name, now)
                    {
                        errors.push(Value::I32(*id));
                    }
                }
                Message::reply(m, vec![Value::Array("i".into(), errors)])
            }
            ("AboutToShow", [Value::I32(id)]) => match self.menu_props(*id) {
                Some(_) => Message::reply(m, vec![Value::Bool(false)]),
                None => unknown(),
            },
            ("AboutToShowGroup", [Value::Array(element, ids)]) if element == "i" => {
                let errors = ids
                    .iter()
                    .filter(|id| id.as_i32().is_none_or(|id| self.menu_props(id).is_none()))
                    .cloned()
                    .collect();
                Message::reply(
                    m,
                    vec![
                        Value::Array("i".into(), Vec::new()),
                        Value::Array("i".into(), errors),
                    ],
                )
            }
            (
                "GetLayout" | "GetGroupProperties" | "GetProperty" | "Event" | "EventGroup"
                | "AboutToShow" | "AboutToShowGroup",
                _,
            ) => bad_args(m),
            _ => Message::error(
                m,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "no such method",
            ),
        }
    }

    /// Replies to calls and notes changes of the indicator host.
    pub fn handle(&mut self, bus: &mut Bus, m: Message) -> io::Result<()> {
        match m.kind {
            METHOD_CALL => {
                let reply = self.answer(&m, Instant::now());
                if m.flags & NO_REPLY_EXPECTED == 0 {
                    bus.send(&reply)?;
                }
            }
            SIGNAL if m.sender.as_deref() == Some(DRIVER) && m.is(DRIVER, "NameOwnerChanged") => {
                if let [Value::Str(name), _, Value::Str(owner)] = m.body.as_slice()
                    && name == WATCHER
                {
                    self.host = Some(owner.clone());
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Shows a new state: properties, the D-Bus change signals and the
    /// menu revision.
    pub fn show(&mut self, bus: &mut Bus, state: Indication) -> io::Result<()> {
        if state == self.state {
            return Ok(());
        }
        self.state = state;
        self.revision = self.revision.wrapping_add(1);
        self.icon = pixmaps(look(state));
        for member in ["NewIcon", "NewAttentionIcon", "NewToolTip", "NewTitle"] {
            bus.send(&Message::signal(ITEM_PATH, SNI, member, Vec::new()))?;
        }
        bus.send(&Message::signal(
            ITEM_PATH,
            SNI,
            "NewStatus",
            vec![Value::str(self.status())],
        ))?;
        let changed = Value::dict(vec![
            ("Status", Value::str(self.status())),
            ("IconPixmap", self.icon.clone()),
            ("ToolTip", self.tooltip()),
            ("IconAccessibleDesc", Value::Str(self.description())),
            ("AttentionAccessibleDesc", Value::Str(self.description())),
        ]);
        bus.send(&Message::signal(
            ITEM_PATH,
            PROPERTIES,
            "PropertiesChanged",
            vec![
                Value::str(SNI),
                changed,
                Value::Array("s".into(), Vec::new()),
            ],
        ))?;
        bus.send(&Message::signal(
            MENU_PATH,
            MENU,
            "LayoutUpdated",
            vec![Value::U32(self.revision), Value::I32(0)],
        ))?;
        Ok(())
    }

    /// Registers with the current indicator host. A refusal or no answer
    /// leaves the item unregistered until the host changes.
    fn register(&mut self, bus: &mut Bus) -> io::Result<()> {
        let msg = Message::call(
            WATCHER,
            "/StatusNotifierWatcher",
            WATCHER,
            "RegisterStatusNotifierItem",
        )
        .with(vec![Value::Str(self.name.clone())]);
        let result = bus.call(&msg, &mut |bus, m| self.handle(bus, m));
        match result {
            Ok(_) => {
                if !self.registered {
                    eprintln!("antimalware-session: status indicator shown");
                }
                self.registered = true;
                Ok(())
            }
            Err(e) if matches!(e.kind(), ErrorKind::Other | ErrorKind::TimedOut) => {
                eprintln!("antimalware-session: indicator host did not accept the item: {e}");
                self.registered = false;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Serves the item until the bus fails; returns why.
    pub fn run(&mut self, bus: &mut Bus, feed: &Feed) -> io::Error {
        match self.serve(bus, feed) {
            Ok(never) => match never {},
            Err(e) => e,
        }
    }

    fn serve(&mut self, bus: &mut Bus, feed: &Feed) -> io::Result<std::convert::Infallible> {
        let request = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "RequestName")
            .with(vec![Value::Str(self.name.clone()), Value::U32(4)]);
        bus.call(&request, &mut |bus, m| self.handle(bus, m))?;
        let rule = format!(
            "type='signal',sender='{DRIVER}',interface='{DRIVER}',member='NameOwnerChanged',arg0='{WATCHER}'"
        );
        let add = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "AddMatch")
            .with(vec![Value::Str(rule)]);
        bus.call(&add, &mut |bus, m| self.handle(bus, m))?;
        self.show(bus, feed.shared.get())?;
        let owner = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "GetNameOwner")
            .with(vec![Value::str(WATCHER)]);
        match bus.call(&owner, &mut |bus, m| self.handle(bus, m)) {
            Ok(_) => self.register(bus)?,
            Err(e) if e.kind() == ErrorKind::Other => {
                eprintln!("antimalware-session: no indicator host; waiting for one");
            }
            Err(e) => return Err(e),
        }
        let mut fed = true;
        loop {
            while let Some(m) = bus.buffered()? {
                self.handle(bus, m)?;
            }
            if let Some(owner) = self.host.take() {
                if owner.is_empty() {
                    if self.registered {
                        eprintln!("antimalware-session: indicator host gone; waiting for one");
                    }
                    self.registered = false;
                } else {
                    self.register(bus)?;
                }
                continue;
            }
            let running = self.reap();
            let (bus_ready, woken) = {
                // A closed feed (its publisher gone) keeps the last state.
                let mut fds = vec![PollFd::new(bus.stream(), PollFlags::IN)];
                if fed {
                    fds.push(PollFd::new(&feed.wake, PollFlags::IN));
                }
                // Wake up to reap a started app; otherwise sleep until input.
                let tick = Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                };
                match poll(&mut fds, running.then_some(&tick)) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                let ready = |i: usize| fds.get(i).is_some_and(|fd| !fd.revents().is_empty());
                (ready(0), ready(1))
            };
            if woken {
                let mut drain = [0; 64];
                loop {
                    match (&feed.wake).read(&mut drain) {
                        Ok(0) => fed = false,
                        Ok(_) => continue,
                        Err(_) => {}
                    }
                    break;
                }
                self.show(bus, feed.shared.get())?;
            }
            if bus_ready {
                bus.fill()?;
            }
        }
    }
}

#[cfg(test)]
#[path = "indicator/tests.rs"]
mod tests;
