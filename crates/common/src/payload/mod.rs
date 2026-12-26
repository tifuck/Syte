//! Event payloads, one module per domain.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::heap::HeapSize;
use crate::limits::OTHER_NAME_MAX_BYTES;
use crate::{Envelope, EventKind, ParseError, Payload};

/// Defines an open enum: each known name maps to a variant and any other
/// valid name to `Other`, which keeps it as written. A reader older than the
/// writer keeps the value instead of failing on the event.
macro_rules! open_enum {
    (
        $(#[doc = $doc:literal])+
        $name:ident {
            $($(#[doc = $vdoc:literal])+ $variant:ident => $text:literal,)+
        }
    ) => {
        $(#[doc = $doc])+
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[doc = $vdoc])+ $variant,)+
            /// A name this version does not know, kept as written. Never
            /// holds a known name.
            Other($crate::payload::OtherName),
        }

        impl $name {
            /// Parses a name: a known name gives its variant, any other
            /// valid name (see [`OtherName`](crate::OtherName))
            /// gives `Other`.
            pub fn from_name(name: &str) -> Result<Self, $crate::ParseError> {
                match name {
                    $($text => Ok(Self::$variant),)+
                    _ => $crate::payload::OtherName::new(name).map(Self::Other),
                }
            }

            /// The name.
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Other(other) => other.as_str(),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl $crate::heap::HeapSize for $name {
            fn heap_size(&self) -> usize {
                match self {
                    Self::Other(other) => $crate::heap::HeapSize::heap_size(other),
                    _ => 0,
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $crate::wire::deserialize_str(d, "a lowercase name", Self::from_name)
            }
        }
    };
}

pub(crate) use open_enum;

/// Defines a closed enum from one table of variants and wire names, so the
/// enum, `ALL`, `as_str`, parsing and the serde forms cannot drift. The
/// caller gives the derives (`Copy` is required), docs and variant
/// attributes such as `#[default]`. Parsing or
/// decoding any other name fails with [`ParseError::UnknownName`]; a reader
/// older than the writer skips and counts the event that carries it.
macro_rules! closed_enum {
    (
        $(#[$attr:meta])*
        $name:ident {
            $($(#[$vattr:meta])+ $variant:ident => $text:literal,)+
        }
    ) => {
        $(#[$attr])*
        pub enum $name {
            $($(#[$vattr])+ $variant,)+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The wire name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// The value with this exact wire name; anything else, including
            /// other case, is [`ParseError::UnknownName`](crate::ParseError::UnknownName).
            pub fn from_name(name: &str) -> Result<Self, $crate::ParseError> {
                match name {
                    $($text => Ok(Self::$variant),)+
                    _ => Err($crate::ParseError::UnknownName),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $crate::wire::deserialize_str(d, "a lowercase name", Self::from_name)
            }
        }
    };
}

pub(crate) use closed_enum;

#[cfg(test)]
pub(crate) use alert::tests::largest_alert;

mod alert;
mod auth;
mod file;
mod kernel;
mod net;
mod process;

pub use alert::{
    Alert, Category, Confidence, DedupeKey, Evidence, FileEvidence, KeyPart, ProcessEvidence,
    Severity, TechniqueId,
};
pub use auth::{AuthEvent, AuthService, Outcome};
pub use file::{FileEvent, FileMeta, FileRename, SensitiveRead, Sha256};
pub use kernel::{BpfLoad, KernelModule, KexecLoad, Mount};
pub use net::{Connection, Direction, Promisc, Protocol, RawSocket, SocketFamily};
pub use process::{
    Capabilities, Container, CredChange, Credentials, Exec, ExecEnv, Exit, Fileless, Fork,
    MemfdCreate, ProcessAccess, ProcessSnapshot, Rename, Stdio, StdioKind,
};

/// Defines [`EventPayload`] from one table of variants and payload types.
/// Each variant has the name of its [`EventKind`] variant, so the kind of a
/// payload and the payload type of a kind come from the same line, and the
/// exhaustive `match` in `deserialize_for_kind` fails to compile when a kind
/// has no payload.
macro_rules! payloads {
    ($($(#[doc = $doc:literal])+ $variant:ident($ty:ty),)+) => {
        /// The payload of every event: one variant per [`EventKind`], named
        /// after it. The variant decides the event's kind; several kinds
        /// share a payload struct where their fields are the same.
        ///
        /// Wire form: the variant's struct alone, with no tag (the envelope
        /// writes `kind` next to it). Decoding reads the struct the envelope's
        /// `kind` names, so the result always has that kind; a body that does
        /// not fit that struct is an error.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum EventPayload {
            $($(#[doc = $doc])+ $variant($ty),)+
        }

        impl Payload for EventPayload {
            fn kind(&self) -> EventKind {
                match self {
                    $(Self::$variant(_) => EventKind::$variant,)+
                }
            }

            fn deserialize_for_kind<'de, D: Deserializer<'de>>(
                kind: EventKind,
                d: D,
            ) -> Result<Self, D::Error> {
                match kind {
                    $(EventKind::$variant => <$ty>::deserialize(d).map(Self::$variant),)+
                }
            }
        }

        impl Serialize for EventPayload {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                match self {
                    $(Self::$variant(payload) => payload.serialize(s),)+
                }
            }
        }

        impl HeapSize for EventPayload {
            fn heap_size(&self) -> usize {
                match self {
                    $(Self::$variant(payload) => payload.heap_size(),)+
                }
            }
        }
    };
}

payloads! {
    /// `process.exec`.
    ProcessExec(Exec),
    /// `process.fork`.
    ProcessFork(Fork),
    /// `process.exit`.
    ProcessExit(Exit),
    /// `process.cred_change`.
    ProcessCredChange(CredChange),
    /// `process.rename`.
    ProcessRename(Rename),
    /// `process.ptrace`.
    ProcessPtrace(ProcessAccess),
    /// `process.vm_write`.
    ProcessVmWrite(ProcessAccess),
    /// `process.memfd_create`.
    ProcessMemfdCreate(MemfdCreate),
    /// `file.create`.
    FileCreate(FileEvent),
    /// `file.write_close`.
    FileWriteClose(FileEvent),
    /// `file.rename_to`.
    FileRenameTo(FileRename),
    /// `file.delete`.
    FileDelete(FileEvent),
    /// `file.attr_change`.
    FileAttrChange(FileEvent),
    /// `file.sensitive_read`.
    FileSensitiveRead(SensitiveRead),
    /// `net.connect`.
    NetConnect(Connection),
    /// `net.accept`.
    NetAccept(Connection),
    /// `net.listen`.
    NetListen(Connection),
    /// `net.close`.
    NetClose(Connection),
    /// `net.raw_socket`.
    NetRawSocket(RawSocket),
    /// `net.promisc`.
    NetPromisc(Promisc),
    /// `auth.login`.
    AuthLogin(AuthEvent),
    /// `auth.sudo`.
    AuthSudo(AuthEvent),
    /// `auth.su`.
    AuthSu(AuthEvent),
    /// `kernel.module_load`.
    KernelModuleLoad(KernelModule),
    /// `kernel.module_unload`.
    KernelModuleUnload(KernelModule),
    /// `kernel.bpf_load`.
    KernelBpfLoad(BpfLoad),
    /// `kernel.kexec_load`.
    KernelKexecLoad(KexecLoad),
    /// `kernel.mount`.
    KernelMount(Mount),
    /// `alert.raise`.
    AlertRaise(Alert),
}

/// An event with any payload: what the engine, store and clients read.
/// Sensors emit [`SensorEvent`](crate::SensorEvent)s, which the pipeline
/// completes into events.
pub type Event = Envelope<EventPayload>;

impl Event {
    /// The alert, if this is an `alert.raise` event.
    pub fn alert(&self) -> Option<&Alert> {
        match &self.payload {
            EventPayload::AlertRaise(alert) => Some(alert),
            _ => None,
        }
    }
}

/// Whether `name` is 1 to [`OTHER_NAME_MAX_BYTES`] bytes of lowercase ASCII
/// letters, digits, `.`, `_` and `-`.
pub(crate) fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= OTHER_NAME_MAX_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// A name of an open enum (such as [`Protocol`]) that this version does not
/// know.
///
/// Invariants: 1 to [`OTHER_NAME_MAX_BYTES`] bytes of lowercase ASCII
/// letters, digits, `.`, `_` and `-`; never a name the enum knows (only
/// the enum's `from_name` builds one). Anything else is
/// [`ParseError::InvalidName`], so a hostile name cannot grow without limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OtherName(Box<str>);

impl OtherName {
    pub(crate) fn new(name: &str) -> Result<Self, ParseError> {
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

impl HeapSize for OtherName {
    fn heap_size(&self) -> usize {
        // A boxed `str` of exactly the name.
        self.0.len()
    }
}

impl fmt::Display for OtherName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use super::*;
    use crate::{
        Argv, EnvText, EventId, FileId, GroupId, List, MonoTime, NameText, PathText, ProcessKey,
        ProcessRef, TitleText, User, UserId, WallTime,
    };

    #[test]
    fn other_names_are_bounded_identifiers() {
        let longest = "a".repeat(OTHER_NAME_MAX_BYTES);
        for good in ["sctp", "sshd-session", "org.example_1", longest.as_str()] {
            assert_eq!(OtherName::new(good).unwrap().as_str(), good);
        }
        let too_long = "a".repeat(OTHER_NAME_MAX_BYTES + 1);
        for bad in ["", "TCP", "a b", "a/b", "\u{e9}", "a\0", too_long.as_str()] {
            assert_eq!(OtherName::new(bad), Err(ParseError::InvalidName), "{bad:?}");
        }
        assert!(serde_json::from_str::<Protocol>(&format!("\"{too_long}\"")).is_err());
    }

    /// Checks a closed enum's name table against `names`, the expected
    /// values and wire names in `ALL` order: names, parsing, serde, and
    /// rejection of other names and of serde's externally tagged map form.
    fn check_names<T>(
        all: &[T],
        names: &[(T, &str)],
        as_str: fn(T) -> &'static str,
        from_name: fn(&str) -> Result<T, ParseError>,
    ) where
        T: Copy + PartialEq + fmt::Debug + fmt::Display + Serialize + for<'de> Deserialize<'de>,
    {
        let values: Vec<T> = names.iter().map(|&(value, _)| value).collect();
        assert_eq!(all, values.as_slice());
        for &(value, name) in names {
            assert_eq!(as_str(value), name);
            assert_eq!(value.to_string(), name);
            assert_eq!(from_name(name), Ok(value));
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value);
            let upper = name.to_ascii_uppercase();
            assert_eq!(from_name(&upper), Err(ParseError::UnknownName), "{upper}");
            assert!(serde_json::from_str::<T>(&format!("{{{json}:null}}")).is_err());
        }
        for bad in ["", "x", " socket", "socket ", "unknown", "0"] {
            assert_eq!(from_name(bad), Err(ParseError::UnknownName), "{bad:?}");
        }
        for bad in ["\"x\"", "0", "null", "[]", "{}"] {
            assert!(serde_json::from_str::<T>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn closed_payload_enums_have_stable_name_tables() {
        check_names(
            StdioKind::ALL,
            &[
                (StdioKind::Closed, "closed"),
                (StdioKind::Tty, "tty"),
                (StdioKind::Pipe, "pipe"),
                (StdioKind::Socket, "socket"),
                (StdioKind::File, "file"),
                (StdioKind::Other, "other"),
                (StdioKind::NetSocket, "net_socket"),
                (StdioKind::UnixSocket, "unix_socket"),
            ],
            StdioKind::as_str,
            StdioKind::from_name,
        );
        check_names(
            Fileless::ALL,
            &[(Fileless::Memfd, "memfd"), (Fileless::Deleted, "deleted")],
            Fileless::as_str,
            Fileless::from_name,
        );
        check_names(
            Direction::ALL,
            &[
                (Direction::Outbound, "outbound"),
                (Direction::Inbound, "inbound"),
            ],
            Direction::as_str,
            Direction::from_name,
        );
        check_names(
            SocketFamily::ALL,
            &[
                (SocketFamily::Inet, "inet"),
                (SocketFamily::Inet6, "inet6"),
                (SocketFamily::Packet, "packet"),
            ],
            SocketFamily::as_str,
            SocketFamily::from_name,
        );
        check_names(
            Outcome::ALL,
            &[(Outcome::Success, "success"), (Outcome::Failure, "failure")],
            Outcome::as_str,
            Outcome::from_name,
        );
        // Names of one enum are not names of another.
        assert_eq!(Fileless::from_name("socket"), Err(ParseError::UnknownName));
        assert_eq!(StdioKind::from_name("inet"), Err(ParseError::UnknownName));
    }

    fn creds(id: u32) -> Credentials {
        Credentials {
            uid: UserId::from_uid(id),
            euid: UserId::from_uid(id),
            suid: UserId::from_uid(id),
            fsuid: UserId::from_uid(id),
            gid: GroupId::from_gid(id),
            egid: GroupId::from_gid(id),
            sgid: GroupId::from_gid(id),
            fsgid: GroupId::from_gid(id),
        }
    }

    const CREDS_0: &str = concat!(
        r#"{"uid":"0","euid":"0","suid":"0","fsuid":"0","#,
        r#""gid":"0","egid":"0","sgid":"0","fsgid":"0"}"#
    );

    fn file(path: &str) -> FileEvent {
        FileEvent {
            path: PathText::from(path),
            id: None,
            meta: None,
        }
    }

    fn conn(
        protocol: Protocol,
        direction: Option<Direction>,
        local: &str,
        remote: &str,
    ) -> Connection {
        let addr = |a: &str| (!a.is_empty()).then(|| a.parse().unwrap());
        Connection {
            protocol,
            direction,
            local: addr(local),
            remote: addr(remote),
        }
    }

    fn auth(service: AuthService, outcome: Outcome, user: &str) -> AuthEvent {
        AuthEvent {
            service,
            outcome,
            user: Some(User {
                id: None,
                name: Some(NameText::from(user)),
            }),
            target_user: None,
            source: None,
            session: None,
            tty: None,
        }
    }

    /// One payload per kind with its exact wire text.
    fn samples() -> Vec<(EventPayload, String)> {
        let child = ProcessKey::new(2, 3);
        let module = KernelModule {
            name: NameText::from("m"),
            path: None,
            id: None,
        };
        let alert = Alert {
            rule_id: NameText::from("R-1"),
            title: TitleText::from("t"),
            category: Category::Integrity,
            severity: Severity::High,
            confidence: Confidence::High,
            attack: List::from_items(["T1098.004".parse().unwrap()]),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        };
        let raw = [
            (
                EventPayload::ProcessExec(Exec {
                    argv: Argv::from_args(["id"]),
                    requested_path: None,
                    cwd: None,
                    env: None,
                    stdio: None,
                    fileless: Some(Fileless::Deleted),
                    caps: None,
                }),
                r#"{"argv":["id"],"fileless":"deleted"}"#.to_owned(),
            ),
            (
                EventPayload::ProcessFork(Fork { child }),
                r#"{"child":{"pid":2,"start_ns":"3"}}"#.to_owned(),
            ),
            (
                EventPayload::ProcessExit(Exit {
                    code: Some(1),
                    signal: None,
                }),
                r#"{"code":1}"#.to_owned(),
            ),
            (
                EventPayload::ProcessCredChange(CredChange {
                    old: creds(0),
                    new: creds(0),
                    old_caps: None,
                    new_caps: None,
                }),
                format!(r#"{{"old":{CREDS_0},"new":{CREDS_0}}}"#),
            ),
            (
                EventPayload::ProcessRename(Rename {
                    old: None,
                    new: NameText::from("sshd"),
                }),
                r#"{"new":"sshd"}"#.to_owned(),
            ),
            (
                EventPayload::ProcessPtrace(ProcessAccess { target: child }),
                r#"{"target":{"pid":2,"start_ns":"3"}}"#.to_owned(),
            ),
            (
                EventPayload::ProcessVmWrite(ProcessAccess { target: child }),
                r#"{"target":{"pid":2,"start_ns":"3"}}"#.to_owned(),
            ),
            (
                EventPayload::ProcessMemfdCreate(MemfdCreate {
                    name: NameText::from(""),
                    id: Some(FileId::new(0, 9)),
                }),
                r#"{"name":"","id":"0:9"}"#.to_owned(),
            ),
            (
                EventPayload::FileCreate(file("/etc/cron.d/x")),
                r#"{"path":"/etc/cron.d/x"}"#.to_owned(),
            ),
            (
                EventPayload::FileWriteClose(FileEvent {
                    id: Some(FileId::new(1, 2)),
                    ..file("/tmp/x")
                }),
                r#"{"path":"/tmp/x","id":"1:2"}"#.to_owned(),
            ),
            (
                EventPayload::FileRenameTo(FileRename {
                    path: PathText::from("/b"),
                    id: None,
                    from: PathText::from("/a"),
                    meta: None,
                }),
                r#"{"path":"/b","from":"/a"}"#.to_owned(),
            ),
            (
                EventPayload::FileDelete(file("/var/log/auth.log")),
                r#"{"path":"/var/log/auth.log"}"#.to_owned(),
            ),
            (
                EventPayload::FileAttrChange(FileEvent {
                    meta: Some(FileMeta {
                        mode: Some(0o4755),
                        owner: Some(UserId::from_uid(0)),
                        group: Some(GroupId::from_gid(0)),
                        size: 0,
                        mtime: WallTime::from_unix_nanos(0),
                        ctime: WallTime::from_unix_nanos(0),
                    }),
                    ..file("/tmp/x")
                }),
                concat!(
                    r#"{"path":"/tmp/x","meta":{"mode":2541,"owner":"0","group":"0","#,
                    r#""size":"0","mtime":"0","ctime":"0"}}"#
                )
                .to_owned(),
            ),
            (
                EventPayload::FileSensitiveRead(SensitiveRead {
                    path: PathText::from("/etc/shadow"),
                    id: None,
                    target: None,
                }),
                r#"{"path":"/etc/shadow"}"#.to_owned(),
            ),
            (
                EventPayload::NetConnect(conn(
                    Protocol::Tcp,
                    Some(Direction::Outbound),
                    "",
                    "203.0.113.1:443",
                )),
                r#"{"protocol":"tcp","direction":"outbound","remote":"203.0.113.1:443"}"#
                    .to_owned(),
            ),
            (
                EventPayload::NetAccept(conn(
                    Protocol::Tcp,
                    Some(Direction::Inbound),
                    "192.0.2.1:22",
                    "198.51.100.2:50000",
                )),
                concat!(
                    r#"{"protocol":"tcp","direction":"inbound","local":"192.0.2.1:22","#,
                    r#""remote":"198.51.100.2:50000"}"#
                )
                .to_owned(),
            ),
            (
                EventPayload::NetListen(conn(Protocol::Tcp, None, "[::]:8080", "")),
                r#"{"protocol":"tcp","local":"[::]:8080"}"#.to_owned(),
            ),
            (
                EventPayload::NetClose(conn(Protocol::Udp, None, "", "")),
                r#"{"protocol":"udp"}"#.to_owned(),
            ),
            (
                EventPayload::NetRawSocket(RawSocket {
                    family: SocketFamily::Inet,
                    protocol: 1,
                }),
                r#"{"family":"inet","protocol":1}"#.to_owned(),
            ),
            (
                EventPayload::NetPromisc(Promisc {
                    interface: NameText::from("eth0"),
                    enabled: false,
                }),
                r#"{"interface":"eth0","enabled":false}"#.to_owned(),
            ),
            (
                EventPayload::AuthLogin(AuthEvent {
                    source: Some("192.0.2.9".parse().unwrap()),
                    ..auth(AuthService::Sshd, Outcome::Failure, "admin")
                }),
                concat!(
                    r#"{"service":"sshd","outcome":"failure","user":{"name":"admin"},"#,
                    r#""source":"192.0.2.9"}"#
                )
                .to_owned(),
            ),
            (
                EventPayload::AuthSudo(auth(AuthService::Sudo, Outcome::Success, "a")),
                r#"{"service":"sudo","outcome":"success","user":{"name":"a"}}"#.to_owned(),
            ),
            (
                EventPayload::AuthSu(auth(AuthService::Su, Outcome::Failure, "b")),
                r#"{"service":"su","outcome":"failure","user":{"name":"b"}}"#.to_owned(),
            ),
            (
                EventPayload::KernelModuleLoad(module.clone()),
                r#"{"name":"m"}"#.to_owned(),
            ),
            (
                EventPayload::KernelModuleUnload(module),
                r#"{"name":"m"}"#.to_owned(),
            ),
            (
                EventPayload::KernelBpfLoad(BpfLoad::default()),
                "{}".to_owned(),
            ),
            (
                EventPayload::KernelKexecLoad(KexecLoad::default()),
                "{}".to_owned(),
            ),
            (
                EventPayload::KernelMount(Mount {
                    source: None,
                    target: PathText::from("/mnt"),
                    fs_type: None,
                }),
                r#"{"target":"/mnt"}"#.to_owned(),
            ),
            (
                EventPayload::AlertRaise(alert),
                concat!(
                    r#"{"rule_id":"R-1","title":"t","category":"integrity","#,
                    r#""severity":"high","confidence":"high","attack":["T1098.004"],"#,
                    r#""count":1,"evidence":{"events":[],"processes":[],"files":[],"#,
                    r#""connections":[]}}"#
                )
                .to_owned(),
            ),
        ];
        raw.into_iter().collect()
    }

    const HEADER: &str = concat!(
        r#"{"event_id":"7","boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""ts_mono_ns":"100","ts_wall":"200","#
    );

    fn event(payload: EventPayload, proc: Option<ProcessRef>) -> Event {
        Event {
            event_id: EventId::new(7),
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            host_id: "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap(),
            ts_mono_ns: MonoTime::from_nanos(100),
            ts_wall: WallTime::from_unix_nanos(200),
            proc,
            payload,
        }
    }

    fn event_json(kind: &str, proc: &str, payload: &str) -> String {
        format!(r#"{HEADER}"kind":"{kind}","proc":{proc},"payload":{payload}}}"#)
    }

    #[test]
    fn every_kind_has_a_payload_with_a_pinned_wire_form() {
        let samples = samples();
        let kinds: HashSet<EventKind> = samples.iter().map(|(p, _)| p.kind()).collect();
        assert_eq!(kinds.len(), samples.len(), "one sample per kind");
        for &kind in EventKind::ALL {
            assert!(kinds.contains(&kind), "no sample payload for {kind}");
        }
        let proc = ProcessRef::new(ProcessKey::new(1, 1));
        for (payload, payload_json) in samples {
            let kind = payload.kind();
            assert_eq!(
                serde_json::to_string(&payload).unwrap(),
                payload_json,
                "{kind}"
            );
            let event = event(payload, Some(proc.clone()));
            let json = event_json(
                kind.as_str(),
                r#"{"key":{"pid":1,"start_ns":"1"}}"#,
                &payload_json,
            );
            assert_eq!(serde_json::to_string(&event).unwrap(), json, "{kind}");
            let back: Event = serde_json::from_str(&json).unwrap();
            assert_eq!(back, event, "{kind}");
            assert_eq!(back.kind(), kind);
        }
    }

    #[test]
    fn decoding_reads_the_payload_the_kind_names() {
        // ptrace and vm_write share a body: the envelope's kind decides.
        let json = event_json(
            "process.vm_write",
            "null",
            r#"{"target":{"pid":2,"start_ns":"3"}}"#,
        );
        let event: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(event.kind(), EventKind::ProcessVmWrite);
        assert!(matches!(event.payload, EventPayload::ProcessVmWrite(_)));
    }

    #[test]
    fn decoding_rejects_a_payload_that_does_not_fit_the_kind() {
        for (kind, payload) in [
            ("process.exec", r#"{"child":{"pid":2,"start_ns":"3"}}"#),
            ("process.fork", r#"{"argv":["id"]}"#),
            ("file.create", r#"{"protocol":"tcp"}"#),
            ("file.rename_to", r#"{"path":"/b"}"#),
            ("net.connect", r#"{"path":"/tmp/x"}"#),
            ("net.raw_socket", r#"{"interface":"eth0","enabled":true}"#),
            ("auth.login", r#"{"name":"m"}"#),
            ("kernel.mount", r#"{"name":"m"}"#),
            ("kernel.module_load", "{}"),
            ("alert.raise", r#"{"argv":["id"]}"#),
            ("process.exit", "[]"),
            ("process.exit", "null"),
            ("file.delete", r#""/tmp/x""#),
        ] {
            let json = event_json(kind, "null", payload);
            assert!(serde_json::from_str::<Event>(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn decoding_rejects_malformed_payloads_of_each_domain() {
        for (kind, payload) in [
            ("process.exec", r#"{"argv":["id"],"fileless":"ram"}"#),
            ("process.exit", r#"{"code":1.5}"#),
            ("file.write_close", r#"{"path":"/x","id":"1-2"}"#),
            ("file.attr_change", r#"{"path":{"hex":"xyz"}}"#),
            (
                "net.connect",
                r#"{"protocol":"tcp","remote":"999.0.0.1:1"}"#,
            ),
            ("net.promisc", r#"{"interface":"eth0"}"#),
            ("auth.sudo", r#"{"service":"sudo","outcome":"ok"}"#),
            ("kernel.bpf_load", r#"{"prog_id":4294967296}"#),
            ("alert.raise", r#"{"rule_id":"R"}"#),
        ] {
            let json = event_json(kind, "null", payload);
            assert!(serde_json::from_str::<Event>(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn decoding_ignores_unknown_payload_fields() {
        let json = event_json(
            "file.create",
            "null",
            r#"{"path":"/x","future":{"deep":[1,{"a":null}]},"hash":"abc"}"#,
        );
        let event: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(event.payload, EventPayload::FileCreate(file("/x")));
    }

    #[test]
    fn only_alert_events_have_an_alert() {
        for (payload, _) in samples() {
            let is_alert = payload.kind() == EventKind::AlertRaise;
            let expected = match &payload {
                EventPayload::AlertRaise(alert) => Some(alert.clone()),
                _ => None,
            };
            let event = event(payload, None);
            assert_eq!(event.alert().is_some(), is_alert, "{}", event.kind());
            assert_eq!(event.alert(), expected.as_ref());
        }
    }

    #[test]
    fn usb_attach_is_not_a_kind_until_it_has_a_payload() {
        assert!("usb.attach".parse::<EventKind>().is_err());
    }

    /// A typical exec event with a full process snapshot: the size the
    /// pipeline, store and outputs see most often.
    #[test]
    fn typical_exec_event_size() {
        let snapshot = ProcessSnapshot {
            parent: Some(ProcessKey::new(41_000, 1_765_584_000_123_456_789)),
            name: Some(NameText::from("curl")),
            exe: Some(PathText::from("/usr/bin/curl")),
            exe_id: Some(FileId::new(66_305, 1_835_123)),
            creds: Some(creds(1000)),
            session_id: Some(40_990),
            tty: Some(NameText::from("pts/0")),
            has_tty: Some(true),
            login_ip: Some("198.51.100.23".parse().unwrap()),
            cgroup_id: Some(12_345),
            container: None,
        };
        let proc = ProcessRef::with_snapshot(
            ProcessKey::new(41_234, 1_765_584_100_123_456_789),
            Arc::new(snapshot),
        );
        let exec = Exec {
            argv: Argv::from_args([
                "curl",
                "-fsSL",
                "https://example.com/install.sh",
                "-o",
                "/tmp/install.sh",
            ]),
            requested_path: None,
            cwd: Some(PathText::from("/root")),
            env: Some(ExecEnv {
                ld_preload: None,
                ld_library_path: None,
                path: Some(EnvText::from(
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                )),
            }),
            stdio: Some(Stdio {
                stdin: StdioKind::Tty,
                stdout: StdioKind::Tty,
                stderr: StdioKind::Tty,
            }),
            fileless: None,
            caps: None,
        };
        let mut event = event(EventPayload::ProcessExec(exec), Some(proc));
        event.event_id = EventId::new(123_456_789);
        event.ts_mono_ns = MonoTime::from_nanos(98_765_432_101_234);
        event.ts_wall = WallTime::from_unix_nanos(1_765_584_100_123_456_789);
        let json = serde_json::to_string(&event).unwrap();
        let snapshot_len = serde_json::to_string(&event.proc).unwrap().len();
        println!(
            "typical exec event: {} bytes of JSON, of which proc with snapshot: {snapshot_len}",
            json.len()
        );
        assert!(json.len() < 1100, "{}: {json}", json.len());
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), event);
    }
}
