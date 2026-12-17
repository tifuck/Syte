//! A minimal blocking D-Bus client for the status indicator: EXTERNAL
//! authentication on a unix socket, the wire format and bounded parsing.
//! Enough for one StatusNotifierItem, not a general binding. Every value
//! from the bus is hostile: messages are capped at [`MESSAGE_MAX`],
//! containers at [`DEPTH_MAX`] and padding, lengths, booleans and text
//! are checked.

use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::getuid;

/// The largest message read or written. Larger ones end the connection.
pub const MESSAGE_MAX: usize = 64 * 1024;
const DEPTH_MAX: usize = 32;
const SIGNATURE_MAX: usize = 255;
const AUTH_LINE_MAX: usize = 512;
/// How long a method call or a blocked write may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);

pub const METHOD_CALL: u8 = 1;
pub const METHOD_RETURN: u8 = 2;
pub const ERROR: u8 = 3;
pub const SIGNAL: u8 = 4;
/// Header flag: the caller wants no reply.
pub const NO_REPLY_EXPECTED: u8 = 1;

pub const DRIVER: &str = "org.freedesktop.DBus";

/// One D-Bus value. `Bytes` is an `ay`; `Array` names its element type
/// so that an empty array still has a signature.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Byte(u8),
    Bool(bool),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F64(f64),
    Str(String),
    Path(String),
    Sig(String),
    Bytes(Vec<u8>),
    Array(String, Vec<Value>),
    Struct(Vec<Value>),
    Entry(Box<Value>, Box<Value>),
    Variant(Box<Value>),
}

impl Value {
    pub fn str(text: &str) -> Self {
        Self::Str(text.to_owned())
    }

    pub fn variant(value: Self) -> Self {
        Self::Variant(Box::new(value))
    }

    /// An `a{sv}` dictionary.
    pub fn dict(entries: Vec<(&str, Self)>) -> Self {
        Self::Array(
            "{sv}".to_owned(),
            entries
                .into_iter()
                .map(|(k, v)| Self::Entry(Box::new(Self::str(k)), Box::new(Self::variant(v))))
                .collect(),
        )
    }

    pub fn signature(&self) -> String {
        match self {
            Self::Byte(_) => "y".into(),
            Self::Bool(_) => "b".into(),
            Self::I16(_) => "n".into(),
            Self::U16(_) => "q".into(),
            Self::I32(_) => "i".into(),
            Self::U32(_) => "u".into(),
            Self::I64(_) => "x".into(),
            Self::U64(_) => "t".into(),
            Self::F64(_) => "d".into(),
            Self::Str(_) => "s".into(),
            Self::Path(_) => "o".into(),
            Self::Sig(_) => "g".into(),
            Self::Bytes(_) => "ay".into(),
            Self::Array(element, _) => format!("a{element}"),
            Self::Struct(items) => {
                let inner: String = items.iter().map(Self::signature).collect();
                format!("({inner})")
            }
            Self::Entry(k, v) => format!("{{{}{}}}", k.signature(), v.signature()),
            Self::Variant(_) => "v".into(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) | Self::Path(s) | Self::Sig(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::I32(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::U32(n) => Some(*n),
            _ => None,
        }
    }
}

fn alignment(code: u8) -> usize {
    match code {
        b'n' | b'q' => 2,
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => 4,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 1,
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, format!("D-Bus: {what}"))
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Marshals into a buffer whose offset 0 is 8-aligned in the message.
struct Out(Vec<u8>);

impl Out {
    fn pad(&mut self, n: usize) {
        while !self.0.len().is_multiple_of(n) {
            self.0.push(0);
        }
    }

    fn u32_at(&mut self, at: usize, n: u32) {
        if let Some(slot) = self.0.get_mut(at..at + 4) {
            slot.copy_from_slice(&n.to_le_bytes());
        }
    }

    fn put(&mut self, value: &Value) {
        match value {
            Value::Byte(b) => self.0.push(*b),
            Value::Bool(b) => self.num(4, &u32::from(*b).to_le_bytes()),
            Value::I16(n) => self.num(2, &n.to_le_bytes()),
            Value::U16(n) => self.num(2, &n.to_le_bytes()),
            Value::I32(n) => self.num(4, &n.to_le_bytes()),
            Value::U32(n) => self.num(4, &n.to_le_bytes()),
            Value::I64(n) => self.num(8, &n.to_le_bytes()),
            Value::U64(n) => self.num(8, &n.to_le_bytes()),
            Value::F64(n) => self.num(8, &n.to_le_bytes()),
            Value::Str(s) | Value::Path(s) => {
                self.num(4, &len32(s.len()).to_le_bytes());
                self.0.extend_from_slice(s.as_bytes());
                self.0.push(0);
            }
            Value::Sig(s) => {
                self.0.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
                self.0.extend_from_slice(s.as_bytes());
                self.0.push(0);
            }
            Value::Bytes(bytes) => {
                self.num(4, &len32(bytes.len()).to_le_bytes());
                self.0.extend_from_slice(bytes);
            }
            Value::Array(element, items) => {
                self.pad(4);
                let at = self.0.len();
                self.0.extend_from_slice(&[0; 4]);
                self.pad(alignment(element.bytes().next().unwrap_or(b'y')));
                let start = self.0.len();
                for item in items {
                    self.put(item);
                }
                let n = len32(self.0.len() - start);
                self.u32_at(at, n);
            }
            Value::Struct(items) => {
                self.pad(8);
                for item in items {
                    self.put(item);
                }
            }
            Value::Entry(k, v) => {
                self.pad(8);
                self.put(k);
                self.put(v);
            }
            Value::Variant(v) => {
                self.put(&Value::Sig(v.signature()));
                self.put(v);
            }
        }
    }

    fn num(&mut self, align: usize, bytes: &[u8]) {
        self.pad(align);
        self.0.extend_from_slice(bytes);
    }
}

/// The length of the first complete type in `sig`, checked.
fn type_len(sig: &[u8], depth: usize) -> io::Result<usize> {
    if depth > DEPTH_MAX {
        return Err(invalid("signature nested too deeply"));
    }
    match sig.first() {
        Some(
            b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's' | b'o'
            | b'g' | b'v',
        ) => Ok(1),
        Some(b'a') => {
            let rest = sig.get(1..).unwrap_or_default();
            if rest.first() == Some(&b'{') {
                let key = rest.get(1).copied();
                if !matches!(
                    key,
                    Some(
                        b'y' | b'b'
                            | b'n'
                            | b'q'
                            | b'i'
                            | b'u'
                            | b'x'
                            | b't'
                            | b'd'
                            | b'h'
                            | b's'
                            | b'o'
                            | b'g'
                    )
                ) {
                    return Err(invalid("bad dictionary key"));
                }
                let value = type_len(rest.get(2..).unwrap_or_default(), depth + 2)?;
                if rest.get(2 + value) != Some(&b'}') {
                    return Err(invalid("bad dictionary entry"));
                }
                Ok(4 + value)
            } else {
                Ok(1 + type_len(rest, depth + 1)?)
            }
        }
        Some(b'(') => {
            let mut at = 1;
            while sig.get(at) != Some(&b')') {
                if at >= sig.len() {
                    return Err(invalid("unterminated struct"));
                }
                at += type_len(sig.get(at..).unwrap_or_default(), depth + 1)?;
            }
            if at == 1 {
                return Err(invalid("empty struct"));
            }
            Ok(at + 1)
        }
        _ => Err(invalid("bad signature")),
    }
}

/// `sig` split into complete types.
fn split(sig: &str) -> io::Result<Vec<&[u8]>> {
    let bytes = sig.as_bytes();
    if bytes.len() > SIGNATURE_MAX {
        return Err(invalid("signature too long"));
    }
    let mut types = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let n = type_len(bytes.get(at..).unwrap_or_default(), 0)?;
        types.push(bytes.get(at..at + n).unwrap_or_default());
        at += n;
    }
    Ok(types)
}

/// Reads values from a message, offsets relative to its 8-aligned start.
struct In<'a> {
    buf: &'a [u8],
    pos: usize,
    big: bool,
}

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("length"))?;
        let bytes = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| invalid("truncated"))?;
        self.pos = end;
        Ok(bytes)
    }

    fn align(&mut self, n: usize) -> io::Result<()> {
        let next = self.pos.next_multiple_of(n);
        if self.take(next - self.pos)?.iter().any(|&b| b != 0) {
            return Err(invalid("nonzero padding"));
        }
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.align(N)?;
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        if self.big {
            out.reverse();
        }
        Ok(out)
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn text(&mut self, len: usize) -> io::Result<String> {
        let bytes = self.take(len)?;
        if self.take(1)? != [0] || bytes.contains(&0) {
            return Err(invalid("text not terminated"));
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| invalid("text not UTF-8"))
    }

    fn signature(&mut self) -> io::Result<String> {
        let len = usize::from(self.take(1)?[0]);
        let sig = self.text(len)?;
        split(&sig)?;
        Ok(sig)
    }

    fn get(&mut self, ty: &[u8], depth: usize) -> io::Result<Value> {
        if depth > DEPTH_MAX {
            return Err(invalid("value nested too deeply"));
        }
        Ok(match ty.first().copied().unwrap_or_default() {
            b'y' => Value::Byte(self.take(1)?[0]),
            b'b' => match self.u32()? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                _ => return Err(invalid("bad boolean")),
            },
            b'n' => Value::I16(i16::from_le_bytes(self.array()?)),
            b'q' => Value::U16(u16::from_le_bytes(self.array()?)),
            b'i' => Value::I32(i32::from_le_bytes(self.array()?)),
            b'u' => Value::U32(self.u32()?),
            b'x' => Value::I64(i64::from_le_bytes(self.array()?)),
            b't' => Value::U64(u64::from_le_bytes(self.array()?)),
            b'd' => Value::F64(f64::from_le_bytes(self.array()?)),
            b's' => {
                let len = self.u32()? as usize;
                Value::Str(self.text(len)?)
            }
            b'o' => {
                let len = self.u32()? as usize;
                let path = self.text(len)?;
                if !path.starts_with('/') {
                    return Err(invalid("bad object path"));
                }
                Value::Path(path)
            }
            b'g' => Value::Sig(self.signature()?),
            b'v' => {
                let sig = self.signature()?;
                let types = split(&sig)?;
                let [inner] = types.as_slice() else {
                    return Err(invalid("variant must hold one type"));
                };
                Value::variant(self.get(inner, depth + 1)?)
            }
            b'a' => {
                let len = self.u32()? as usize;
                let element = ty.get(1..).unwrap_or_default();
                self.align(alignment(element.first().copied().unwrap_or(b'y')))?;
                let end = self.pos.checked_add(len).ok_or_else(|| invalid("length"))?;
                if end > self.buf.len() {
                    return Err(invalid("array past the message"));
                }
                if element == b"y" {
                    return Ok(Value::Bytes(self.take(len)?.to_vec()));
                }
                let mut items = Vec::new();
                while self.pos < end {
                    items.push(self.get(element, depth + 1)?);
                }
                if self.pos != end {
                    return Err(invalid("array length"));
                }
                let name = String::from_utf8_lossy(element).into_owned();
                Value::Array(name, items)
            }
            b'(' => {
                self.align(8)?;
                let inner = ty.get(1..ty.len().saturating_sub(1)).unwrap_or_default();
                let mut items = Vec::new();
                let mut at = 0;
                while at < inner.len() {
                    let n = type_len(inner.get(at..).unwrap_or_default(), depth + 1)?;
                    items.push(self.get(inner.get(at..at + n).unwrap_or_default(), depth + 1)?);
                    at += n;
                }
                Value::Struct(items)
            }
            b'{' => {
                self.align(8)?;
                let key = ty.get(1..2).unwrap_or_default();
                let value = ty.get(2..ty.len().saturating_sub(1)).unwrap_or_default();
                let k = self.get(key, depth + 1)?;
                let v = self.get(value, depth + 1)?;
                Value::Entry(Box::new(k), Box::new(v))
            }
            _ => return Err(invalid("unsupported type")),
        })
    }
}

/// One message. Absent header fields are `None`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    pub kind: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub body: Vec<Value>,
}

impl Message {
    pub fn call(destination: &str, path: &str, interface: &str, member: &str) -> Self {
        Self {
            kind: METHOD_CALL,
            destination: Some(destination.into()),
            path: Some(path.into()),
            interface: Some(interface.into()),
            member: Some(member.into()),
            ..Self::default()
        }
    }

    pub fn signal(path: &str, interface: &str, member: &str, body: Vec<Value>) -> Self {
        Self {
            kind: SIGNAL,
            path: Some(path.into()),
            interface: Some(interface.into()),
            member: Some(member.into()),
            body,
            ..Self::default()
        }
    }

    pub fn with(mut self, body: Vec<Value>) -> Self {
        self.body = body;
        self
    }

    pub fn reply(call: &Self, body: Vec<Value>) -> Self {
        Self {
            kind: METHOD_RETURN,
            reply_serial: Some(call.serial),
            destination: call.sender.clone(),
            body,
            ..Self::default()
        }
    }

    pub fn error(call: &Self, name: &str, text: &str) -> Self {
        Self {
            kind: ERROR,
            reply_serial: Some(call.serial),
            destination: call.sender.clone(),
            error_name: Some(name.into()),
            body: vec![Value::str(text)],
            ..Self::default()
        }
    }

    /// Whether this is `interface.member`.
    pub fn is(&self, interface: &str, member: &str) -> bool {
        self.interface.as_deref() == Some(interface) && self.member.as_deref() == Some(member)
    }

    pub fn encode(&self, serial: u32) -> Vec<u8> {
        let mut body = Out(Vec::new());
        for value in &self.body {
            body.put(value);
        }
        let signature: String = self.body.iter().map(Value::signature).collect();
        let mut fields = Vec::new();
        let mut field = |code: u8, value: Value| {
            fields.push(Value::Struct(vec![
                Value::Byte(code),
                Value::variant(value),
            ]));
        };
        if let Some(v) = &self.path {
            field(1, Value::Path(v.clone()));
        }
        for (code, v) in [
            (2, &self.interface),
            (3, &self.member),
            (4, &self.error_name),
            (6, &self.destination),
            (7, &self.sender),
        ] {
            if let Some(v) = v {
                field(code, Value::Str(v.clone()));
            }
        }
        if let Some(v) = self.reply_serial {
            field(5, Value::U32(v));
        }
        if !signature.is_empty() {
            field(8, Value::Sig(signature));
        }
        let mut out = Out(vec![b'l', self.kind, self.flags, 1]);
        out.0.extend_from_slice(&len32(body.0.len()).to_le_bytes());
        out.0.extend_from_slice(&serial.to_le_bytes());
        out.put(&Value::Array("(yv)".into(), fields));
        out.pad(8);
        out.0.extend_from_slice(&body.0);
        out.0
    }

    /// The size of the message starting `buf`, once its fixed header is
    /// there. Errors for a stream that is not D-Bus or a message above
    /// [`MESSAGE_MAX`].
    fn framed(buf: &[u8]) -> io::Result<Option<usize>> {
        let Some(head) = buf.get(..16) else {
            return Ok(None);
        };
        let big = match head[0] {
            b'l' => false,
            b'B' => true,
            _ => return Err(invalid("bad endianness")),
        };
        if head[3] != 1 {
            return Err(invalid("bad protocol version"));
        }
        let word = |at: usize| {
            let mut b = [0; 4];
            b.copy_from_slice(&head[at..at + 4]);
            if big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let fields = (word(12) as usize).next_multiple_of(8);
        let total = 16usize
            .saturating_add(fields)
            .saturating_add(word(4) as usize);
        if total > MESSAGE_MAX {
            return Err(invalid("message too large"));
        }
        Ok(Some(total))
    }

    /// Decodes one framed message.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let big = bytes.first() == Some(&b'B');
        let mut input = In {
            buf: bytes,
            pos: 0,
            big,
        };
        let head = input.take(4)?;
        let (kind, flags) = (head[1], head[2]);
        let body_len = input.u32()? as usize;
        let serial = input.u32()?;
        if serial == 0 || !(1..=4).contains(&kind) {
            return Err(invalid("bad header"));
        }
        let Value::Array(_, fields) = input.get(b"a(yv)", 0)? else {
            return Err(invalid("bad header fields"));
        };
        input.align(8)?;
        let mut msg = Self {
            kind,
            flags,
            serial,
            ..Self::default()
        };
        let mut signature = String::new();
        for field in fields {
            let Value::Struct(parts) = field else {
                continue;
            };
            let [Value::Byte(code), Value::Variant(value)] = parts.as_slice() else {
                return Err(invalid("bad header field"));
            };
            let text = || value.as_str().map(str::to_owned);
            match code {
                1 => msg.path = text(),
                2 => msg.interface = text(),
                3 => msg.member = text(),
                4 => msg.error_name = text(),
                5 => msg.reply_serial = value.as_u32(),
                6 => msg.destination = text(),
                7 => msg.sender = text(),
                8 => signature = text().unwrap_or_default(),
                9 if value.as_u32() != Some(0) => return Err(invalid("file descriptors")),
                _ => {}
            }
        }
        let body_start = input.pos;
        if body_start + body_len != bytes.len() {
            return Err(invalid("body length"));
        }
        let mut body = In {
            buf: bytes.get(body_start..).unwrap_or_default(),
            pos: 0,
            big,
        };
        for ty in split(&signature)? {
            msg.body.push(body.get(ty, 0)?);
        }
        if body.pos != body_len {
            return Err(invalid("trailing body bytes"));
        }
        Ok(msg)
    }
}

/// An authenticated bus connection.
pub struct Bus {
    stream: UnixStream,
    buf: Vec<u8>,
    serial: u32,
    pub unique: String,
    pub timeout: Duration,
}

/// The session bus address: `DBUS_SESSION_BUS_ADDRESS`, else the
/// systemd default `$XDG_RUNTIME_DIR/bus`.
pub fn session_address() -> Option<String> {
    if let Some(address) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        return address.into_string().ok();
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;
    Some(format!("unix:path={}/bus", runtime.to_str()?))
}

fn unescape(value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(b);
        }
    }
    Some(out)
}

/// The unix socket addresses in a D-Bus address list, in order.
pub fn socket_addresses(address: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for entry in address.split(';') {
        let Some(params) = entry.strip_prefix("unix:") else {
            continue;
        };
        for param in params.split(',') {
            let parsed = match param.split_once('=') {
                Some(("path", v)) => unescape(v)
                    .and_then(|p| SocketAddr::from_pathname(Path::new(OsStr::from_bytes(&p))).ok()),
                Some(("abstract", v)) => {
                    unescape(v).and_then(|p| SocketAddr::from_abstract_name(p).ok())
                }
                _ => None,
            };
            if let Some(addr) = parsed {
                out.push(addr);
            }
        }
    }
    out
}

fn wait(stream: &UnixStream, flags: PollFlags, until: Instant) -> io::Result<bool> {
    let left = until.saturating_duration_since(Instant::now());
    let timeout = Timespec {
        tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(left.subsec_nanos()),
    };
    let mut fds = [PollFd::new(stream, flags)];
    match poll(&mut fds, Some(&timeout)) {
        Ok(n) => Ok(n > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Bus {
    /// Connects to the first reachable address, authenticates as this
    /// user and says Hello.
    pub fn connect(address: &str) -> io::Result<Self> {
        let mut last = io::Error::new(ErrorKind::NotFound, "no unix address in the bus address");
        for addr in socket_addresses(address) {
            match UnixStream::connect_addr(&addr) {
                Ok(stream) => return Self::over(stream, CALL_TIMEOUT),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Authenticates over a connected stream and says Hello.
    pub fn over(mut stream: UnixStream, timeout: Duration) -> io::Result<Self> {
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let uid: String = getuid()
            .as_raw()
            .to_string()
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        stream.write_all(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes())?;
        let line = auth_line(&mut stream)?;
        if !line.starts_with("OK ") {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "D-Bus: authentication refused",
            ));
        }
        stream.write_all(b"BEGIN\r\n")?;
        stream.set_nonblocking(true)?;
        let mut bus = Self {
            stream,
            buf: Vec::new(),
            serial: 0,
            unique: String::new(),
            timeout,
        };
        let hello = Message::call(DRIVER, "/org/freedesktop/DBus", DRIVER, "Hello");
        let reply = bus.call(&hello, &mut |_, _| Ok(()))?;
        bus.unique = reply
            .body
            .first()
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Hello without a name"))?
            .to_owned();
        Ok(bus)
    }

    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// Sends `msg`; returns its serial.
    pub fn send(&mut self, msg: &Message) -> io::Result<u32> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let bytes = msg.encode(self.serial);
        if bytes.len() > MESSAGE_MAX {
            return Err(invalid("outgoing message too large"));
        }
        let until = Instant::now() + self.timeout;
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            match self.stream.write(rest) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => rest = rest.get(n..).unwrap_or_default(),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if !wait(&self.stream, PollFlags::OUT, until)? && Instant::now() >= until {
                        return Err(ErrorKind::TimedOut.into());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(self.serial)
    }

    /// The next complete message already read, skipping malformed ones.
    pub fn buffered(&mut self) -> io::Result<Option<Message>> {
        while let Some(total) = Message::framed(&self.buf)? {
            if self.buf.len() < total {
                return Ok(None);
            }
            let decoded = Message::decode(self.buf.get(..total).unwrap_or_default());
            self.buf.drain(..total);
            if let Ok(msg) = decoded {
                return Ok(Some(msg));
            }
        }
        Ok(None)
    }

    /// One non-blocking read into the buffer; an error once the bus closed.
    pub fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                self.buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default());
                Ok(())
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The next message before `until`, or `None` then.
    pub fn next(&mut self, until: Instant) -> io::Result<Option<Message>> {
        loop {
            if let Some(msg) = self.buffered()? {
                return Ok(Some(msg));
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            if wait(&self.stream, PollFlags::IN, until)? {
                self.fill()?;
            }
        }
    }

    /// Calls a method and waits for its reply. Other messages that arrive
    /// meanwhile go to `other`. A D-Bus error reply is an `Other` error.
    pub fn call(
        &mut self,
        msg: &Message,
        other: &mut dyn FnMut(&mut Self, Message) -> io::Result<()>,
    ) -> io::Result<Message> {
        let serial = self.send(msg)?;
        let until = Instant::now() + self.timeout;
        loop {
            let Some(reply) = self.next(until)? else {
                return Err(io::Error::new(ErrorKind::TimedOut, "D-Bus: no reply"));
            };
            if reply.reply_serial == Some(serial) && matches!(reply.kind, METHOD_RETURN | ERROR) {
                if reply.kind == ERROR {
                    let name = reply.error_name.clone().unwrap_or_default();
                    return Err(io::Error::other(format!("D-Bus: {name}")));
                }
                return Ok(reply);
            }
            other(self, reply)?;
        }
    }
}

fn auth_line(stream: &mut UnixStream) -> io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0];
    while !line.ends_with(b"\r\n") {
        if line.len() >= AUTH_LINE_MAX {
            return Err(invalid("authentication line too long"));
        }
        if stream.read(&mut byte)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        line.push(byte[0]);
    }
    String::from_utf8(line).map_err(|_| invalid("authentication line"))
}

#[cfg(test)]
#[path = "bus/tests.rs"]
mod tests;
