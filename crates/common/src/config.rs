//! The agent configuration, `agent.toml` (OVERVIEW.md, configuration).
//!
//! [`Config::from_toml_str`] turns the text of the file into a [`Config`]
//! or a [`ConfigError`]; [`Config::default`] is the configuration of an
//! empty file. Validation is part of parsing: every value has a type that
//! carries its rule, and the checks across keys run before a `Config` is
//! returned, so an invalid `Config` cannot exist. No I/O here.
//!
//! # Format
//!
//! - TOML, one file ([`CONFIG_PATH`]), one table per component:
//!   `[agent]`, `[store]`, `[pipeline]`, `[control]`, `[response]`, `[rules]`,
//!   `[updates]` (read by `syte-ctl update`, not by the agent).
//! - Every key has a default, so an empty file is valid; a missing key or
//!   section takes its default. `packaging/agent.toml` lists every key with
//!   its default, and a test keeps it equal to [`Config::default`].
//! - What the agent does not know is an error, never ignored: an unknown
//!   key or section, a value of the wrong type or form (a section that is
//!   not a table), a value out of range, a duplicate key (TOML rejects it).
//!   This is security configuration: a misspelt key must not leave a
//!   default silently in place.
//!
//! # Conventions for every key
//!
//! Later tasks follow these when they add keys:
//!
//! - Section names are component names; key names are snake_case.
//! - Paths are [`AbsPath`] (or a narrower type such as [`SocketPath`]):
//!   absolute, bounded, no `..`, no control characters. A relative path
//!   would depend on the daemon's working directory; root creates and opens
//!   these paths. Existence is checked by the user of the path, not here.
//! - A required string is never empty. Strings from a closed set (modes,
//!   levels) are lowercase names of an enum with an `ALL` table; an unknown
//!   name is an error that lists the valid ones.
//! - Integers use the smallest unsigned type that fits their range and have
//!   a minimum, a default and a maximum ([`QueueCapacity`] shows the form).
//!   A negative value has its own message.
//! - Sizes are integer bytes, durations integer milliseconds, with the unit
//!   in the key name (`client_buffer_bytes`, `timeout_ms`); counts name what
//!   they count (`queue_capacity`, in events). Values carry no unit
//!   suffixes; TOML's `_` digit separators are allowed (`2_097_152`).
//! - Booleans are TOML booleans: `true` or `false`, never `"yes"`.
//! - A key whose value is a secret (webhook URLs, mail credentials:
//!   THREAT-MODEL.md) is listed in `SECRET_KEYS`, so its errors never show
//!   the value.
//!
//! # Errors
//!
//! A [`ConfigError`] names the key as a dotted path and its line, with a
//! bounded message; for a secret key it names the key only. Syntax errors
//! name the line. An error never quotes the source line.
//!
//! # Reading the file
//!
//! The agent (P1.4.2, P1.4.6) and `ctl config check` read the file; every
//! reader must:
//!
//! - Check the opened descriptor (`fstat`), not the path, so the file
//!   checked is the file read.
//! - Refuse a file that is not a regular file, is owned by a user other
//!   than root (uid 0) or the reader's own effective uid, or is writable
//!   by group or others. The agent runs as root, so in production both
//!   rules mean "owned by root"; the effective uid is accepted so tests
//!   and checks run unprivileged on a user's own file. Output sections
//!   (P5.2.x) will hold secrets, so packages install it `0600`.
//! - Read at most [`CONFIG_MAX_BYTES`] plus one byte and refuse a longer
//!   file, then refuse text that is not UTF-8.
//! - Log a refused file's error with [`ConfigError`]'s `Display`, never the
//!   file content.
//!
//! # Adding a section or key
//!
//! A task that adds configuration adds a struct for its section with
//! `#[serde(default, deny_unknown_fields)]`, a `Default` impl with the
//! documented defaults, and a field in [`Config`] with
//! `#[serde(deserialize_with = "table")]` and an accessor; or a field in an
//! existing section. Each key gets a doc comment naming its consumer task,
//! default and range, and a type that carries its rule. The task adds the
//! key to `packaging/agent.toml` and its section to the tests' schema list;
//! the tests then check the default, unknown keys and the packaged file.
//! Adding is additive: an older file stays valid. Removing or renaming a
//! key breaks existing files and needs a migration note.
//!
//! # Reload
//!
//! [`RELOAD`] says for every key whether a change applies on reload
//! (SIGHUP, `systemctl reload`) or needs a restart, and why; a test keeps
//! it in step with the keys. [`Config::reloaded`] is the configuration a
//! reload leads to: the reloadable keys from the new file, the others from
//! the running configuration, checked across keys again.
//! [`Config::changes`] lists what differs, with values as text; values of
//! secret keys are never shown. A task that adds a key adds its row to
//! [`RELOAD`] and, if it applies on reload, its line to
//! [`Config::reloaded`] and the code that applies it in the agent.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Range;
use std::path::Path;

use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, Visitor};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::limits::{
    CONFIG_MAX_BYTES, GROUP_NAME_MAX_BYTES, MESSAGE_MAX_BYTES, NAME_MAX_BYTES, PATH_MAX_BYTES,
    SOCKET_PATH_MAX_BYTES,
};
use crate::payload::closed_enum;
use crate::update::{Channel, PUBLIC_KEYS_MAX, UpdateKey};
use crate::{Mode, ParseError};

/// The product name, the one place it is written: paths and the admin
/// group below derive from it (ADR-0023).
macro_rules! name {
    () => {
        "syte"
    };
}

/// The product name, as used in paths and the default admin group.
pub const NAME: &str = name!();

/// Where the configuration file is: `/etc/<name>/agent.toml`
/// (OVERVIEW.md, filesystem layout).
pub const CONFIG_PATH: &str = concat!("/etc/", name!(), "/agent.toml");

/// The default control socket path, `/run/<name>/ctl.sock`: where the
/// agent creates the socket unless `control.socket_path` says otherwise,
/// and where clients connect without an explicit path.
pub const SOCKET_PATH: &str = concat!("/run/", name!(), "/ctl.sock");

closed_enum! {
    /// The least severe log record the agent writes (P1.4.2).
    ///
    /// Configuration form: the lowercase name. Closed set. The default is
    /// `info`.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    LogLevel {
        /// Errors only.
        Error => "error",
        /// Errors and warnings.
        Warn => "warn",
        /// Also start, stop, reload and other state changes.
        #[default]
        Info => "info",
        /// Also details for debugging.
        Debug => "debug",
        /// Everything, including per-event records.
        Trace => "trace",
    }
}

/// A configuration value that breaks the rule of its key.
///
/// It carries no copy of the value: a value may be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueError {
    /// An empty string where a value is required.
    Empty,
    /// A path that does not start with `/`.
    Relative,
    /// A path with a `..` component.
    ParentComponent,
    /// A control character (which includes NUL).
    ControlCharacter,
    /// Longer than the key allows.
    TooLong {
        /// The most bytes allowed.
        max: usize,
    },
    /// Not a group name of the documented form.
    InvalidGroupName,
    /// A negative integer.
    Negative,
    /// An integer outside the key's range.
    OutOfRange {
        /// The smallest value allowed.
        min: u64,
        /// The largest value allowed.
        max: u64,
    },
    /// A path equal to, inside of or containing the path of another key
    /// (named here) that needs other owners or permissions.
    Overlaps {
        /// The other key, as a dotted path such as `agent.state_dir`.
        other: &'static str,
    },
    /// Not a minisign Ed25519 public key.
    InvalidPublicKey,
    /// Not a repository name of the form `owner/name`.
    InvalidRepo,
    /// Not an `https://` or `file:///` URL of the documented form.
    InvalidUrl,
    /// A list longer than the key allows.
    TooMany {
        /// The most items allowed.
        max: usize,
    },
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("must not be empty"),
            Self::Relative => f.write_str("must be an absolute path (starting with `/`)"),
            Self::ParentComponent => f.write_str("must not contain a `..` component"),
            Self::ControlCharacter => {
                f.write_str("must not contain control characters (NUL, newline and others)")
            }
            Self::TooLong { max } => write!(f, "longer than {max} bytes"),
            Self::InvalidGroupName => write!(
                f,
                "not a group name: 1 to {GROUP_NAME_MAX_BYTES} ASCII letters, digits, `_`, `-` \
                 or `.`, starting with a letter or `_`"
            ),
            Self::Negative => f.write_str("must not be negative"),
            Self::OutOfRange { min, max } => write!(f, "out of range: expected {min} to {max}"),
            Self::Overlaps { other } => write!(
                f,
                "must not be equal to, inside of or contain `{other}`: the two need different \
                 owners or permissions"
            ),
            Self::InvalidPublicKey => f.write_str(
                "not a minisign Ed25519 public key (the 56-character base64 line of a \
                 minisign.pub file, starting with RW)",
            ),
            Self::InvalidRepo => f.write_str(
                "not a repository name: owner/name, each 1 to 100 ASCII letters, digits, `.`, \
                 `_` or `-`",
            ),
            Self::InvalidUrl => f.write_str(
                "not a URL: empty, or https://host/path or file:///path, at most 512 bytes of \
                 ASCII letters, digits and -._~:/%@+",
            ),
            Self::TooMany { max } => write!(f, "more than {max} items"),
        }
    }
}

impl std::error::Error for ValueError {}

/// Checks a path of at most `max` bytes for the rules of [`AbsPath`].
fn check_path(path: &str, max: usize) -> Result<(), ValueError> {
    if path.is_empty() {
        return Err(ValueError::Empty);
    }
    if !path.starts_with('/') {
        return Err(ValueError::Relative);
    }
    if path.len() > max {
        return Err(ValueError::TooLong { max });
    }
    if path.chars().any(char::is_control) {
        return Err(ValueError::ControlCharacter);
    }
    if path.split('/').any(|part| part == "..") {
        return Err(ValueError::ParentComponent);
    }
    Ok(())
}

/// An absolute path to a file or directory the agent, a root daemon,
/// creates or opens.
///
/// Invariants: starts with `/`; at most `PATH_MAX_BYTES - 1` (4095) bytes,
/// so it fits `PATH_MAX` with its NUL; no `..` component, so the path names
/// the place it reads as and a check on a prefix (such as
/// [`ValueError::Overlaps`]) holds; no control character, which excludes
/// NUL (the kernel would cut the path there) and line breaks (the path
/// appears in logs). Anything else is a [`ValueError`]. Nothing here checks
/// whether the path exists: that is I/O, done by its user.
///
/// Configuration form: a TOML string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AbsPath(Cow<'static, str>);

impl AbsPath {
    /// The longest path, in bytes.
    pub const MAX_BYTES: usize = PATH_MAX_BYTES - 1;

    /// Checks and copies a path.
    pub fn new(path: &str) -> Result<Self, ValueError> {
        check_path(path, Self::MAX_BYTES)?;
        Ok(Self(Cow::Owned(path.to_owned())))
    }

    /// A default from this module; a test checks each with
    /// [`new`](Self::new).
    const fn known(path: &'static str) -> Self {
        Self(Cow::Borrowed(path))
    }

    /// The path as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path.
    pub fn as_path(&self) -> &Path {
        Path::new(self.as_str())
    }
}

impl fmt::Display for AbsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AbsPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(CheckedStr {
            expecting: "an absolute path",
            check: Self::new,
        })
    }
}

/// The path of a unix socket the agent creates: an [`AbsPath`] of at most
/// [`SOCKET_PATH_MAX_BYTES`] (107) bytes, the most `sun_path` holds.
///
/// Configuration form: a TOML string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocketPath(AbsPath);

impl SocketPath {
    /// Checks and copies a socket path.
    pub fn new(path: &str) -> Result<Self, ValueError> {
        check_path(path, SOCKET_PATH_MAX_BYTES)?;
        Ok(Self(AbsPath(Cow::Owned(path.to_owned()))))
    }

    /// The path.
    pub fn path(&self) -> &AbsPath {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SocketPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(CheckedStr {
            expecting: "an absolute path",
            check: Self::new,
        })
    }
}

/// The name of a local group. Resolving it to a group id is the agent's
/// job (P1.4.4): a name that resolves to no group is an error there.
///
/// Invariants: 1 to [`GROUP_NAME_MAX_BYTES`] (32) bytes of ASCII letters,
/// digits, `_`, `-` and `.`, starting with a letter or `_` (so it is never
/// a number, which tools read as a group id, and never an option such as
/// `-g`). Anything else is [`ValueError::InvalidGroupName`].
///
/// Configuration form: a TOML string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupName(Cow<'static, str>);

impl GroupName {
    /// Checks and copies a group name.
    pub fn new(name: &str) -> Result<Self, ValueError> {
        if name.is_empty() {
            return Err(ValueError::Empty);
        }
        let mut bytes = name.bytes();
        let first = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        let rest = bytes.all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
        if first && rest && name.len() <= GROUP_NAME_MAX_BYTES {
            Ok(Self(Cow::Owned(name.to_owned())))
        } else {
            Err(ValueError::InvalidGroupName)
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GroupName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for GroupName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(CheckedStr {
            expecting: "a group name",
            check: Self::new,
        })
    }
}

/// Reads a string and checks it. The error names the rule, never the
/// value.
struct CheckedStr<T> {
    expecting: &'static str,
    check: fn(&str) -> Result<T, ValueError>,
}

impl<T> Visitor<'_> for CheckedStr<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.expecting)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        (self.check)(v).map_err(E::custom)
    }
}

/// Reads an integer from `min` to `max`. A negative value and one out of
/// range get their own messages, which name the range, not the value.
struct RangedInt {
    min: u64,
    max: u64,
}

impl Visitor<'_> for RangedInt {
    type Value = u64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an integer from {} to {}", self.min, self.max)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
        let v = u64::try_from(v).map_err(|_| E::custom(ValueError::Negative))?;
        self.visit_u64(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
        if (self.min..=self.max).contains(&v) {
            Ok(v)
        } else {
            Err(E::custom(ValueError::OutOfRange {
                min: self.min,
                max: self.max,
            }))
        }
    }
}

/// Reads a name from a closed set. An unknown name is an error that lists
/// the valid ones (from `all`, the enum's own table) and not the value.
fn closed_name<'de, D, T>(
    d: D,
    all: &'static [T],
    parse: fn(&str) -> Result<T, ParseError>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: fmt::Display,
{
    struct Names<T: 'static> {
        all: &'static [T],
        parse: fn(&str) -> Result<T, ParseError>,
    }

    impl<T: fmt::Display> Names<T> {
        fn list(&self) -> String {
            let names: Vec<String> = self.all.iter().map(|t| format!("`{t}`")).collect();
            names.join(", ")
        }
    }

    impl<T: fmt::Display> Visitor<'_> for Names<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "one of {}", self.list())
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
            (self.parse)(v)
                .map_err(|_| E::custom(format!("unknown name: expected one of {}", self.list())))
        }
    }

    d.deserialize_str(Names { all, parse })
}

fn mode<'de, D: Deserializer<'de>>(d: D) -> Result<Mode, D::Error> {
    closed_name(d, Mode::ALL, Mode::from_name)
}

fn log_level<'de, D: Deserializer<'de>>(d: D) -> Result<LogLevel, D::Error> {
    closed_name(d, LogLevel::ALL, LogLevel::from_name)
}

fn channel<'de, D: Deserializer<'de>>(d: D) -> Result<Channel, D::Error> {
    closed_name(d, Channel::ALL, Channel::from_name)
}

/// Reads a section: a TOML table and nothing else. The derived
/// `Deserialize` of a struct also takes an array, field by field in
/// order, which is not a form this file has.
fn table<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Table<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Table<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a table")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Table(PhantomData))
}

/// Defines an integer newtype with a range and a default, checked at
/// compile time to lie in the range.
macro_rules! ranged_int {
    (
        $(#[$attr:meta])*
        $name:ident($ty:ty): $min:expr, default $default:expr, max $max:expr;
    ) => {
        $(#[$attr])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name($ty);

        impl $name {
            /// The smallest value.
            pub const MIN: $ty = $min;
            /// The largest value.
            pub const MAX: $ty = $max;
            /// The value of an empty file.
            pub const DEFAULT: Self = Self($default);

            /// Checks a value.
            pub fn new(value: $ty) -> Result<Self, ValueError> {
                if (Self::MIN..=Self::MAX).contains(&value) {
                    Ok(Self(value))
                } else {
                    Err(ValueError::OutOfRange {
                        min: u64::from(Self::MIN),
                        max: u64::from(Self::MAX),
                    })
                }
            }

            /// The value.
            pub const fn get(self) -> $ty {
                self.0
            }
        }

        const _: () = assert!($name::MIN <= $name::DEFAULT.0 && $name::DEFAULT.0 <= $name::MAX);

        impl Default for $name {
            fn default() -> Self {
                Self::DEFAULT
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let value = d.deserialize_i64(RangedInt {
                    min: u64::from(Self::MIN),
                    max: u64::from(Self::MAX),
                })?;
                <$ty>::try_from(value)
                    .map_err(|_| {
                        de::Error::custom(ValueError::OutOfRange {
                            min: u64::from(Self::MIN),
                            max: u64::from(Self::MAX),
                        })
                    })
                    .map(Self)
            }
        }
    };
}

ranged_int! {
    /// Most events waiting in the queue between the sensors and the engine
    /// (P1.4.2). When it is full, the pipeline drops the oldest
    /// low-priority events and counts them (OVERVIEW.md, pipeline rules).
    ///
    /// Default 16384: at about 1 KiB per queued event (a typical exec event
    /// is about 840 bytes of JSON, OVERVIEW.md, event model) a full queue
    /// holds about 16 MiB, a tenth of the 150 MB memory budget (PLAN.md
    /// section 8), and absorbs seconds of an exec storm. Minimum 1024: a
    /// smaller queue drops events in ordinary bursts. Maximum 262144: about
    /// 256 MiB, above the whole memory budget.
    QueueCapacity(u32): 1024, default 16_384, max 262_144;
}

ranged_int! {
    /// Most bytes of events waiting in the queue between the sensors and the
    /// engine, summed over their size estimates
    /// ([`SensorEvent::size_estimate`](crate::SensorEvent::size_estimate):
    /// inline size plus owned heap, a shared process snapshot counted per
    /// event, allocator overhead not included) (P1.4.8). Enforced next to
    /// [`QueueCapacity`] with the same drop policy, so a flood of large
    /// events (long command lines) cannot exceed the memory budget.
    ///
    /// Default 24 MiB, a sixth of the 150 MB budget (PLAN.md section 8): a
    /// typical event is estimated at 0.7 to 1.2 KiB, so 16384 of them take
    /// 11 to 20 MiB and the count bound binds first under normal load; the
    /// byte bound binds only when the average queued event exceeds 1.5
    /// KiB, as in a flood of large events (about 650 maximal exec events of
    /// 38 KiB each). Allocator overhead can add up to about as much again for
    /// events made of many tiny allocations. Minimum 4 MiB: a hundred
    /// maximal exec events, nine of the largest alerts. Maximum 256 MiB, the
    /// most [`QueueCapacity`] holds at about 1 KiB per event. Any pair of
    /// the two keys is valid: whichever bound is reached first applies.
    QueueBytes(u32): 4 << 20, default 24 << 20, max 256 << 20;
}

ranged_int! {
    /// Most bytes the agent buffers for one control-socket client before it
    /// drops that client's items (P1.4.4, P1.4.7; OVERVIEW.md, service and
    /// clients).
    ///
    /// Default 2 MiB: about 2500 typical events of about 840 bytes.
    /// Minimum 1 MiB, [`LINE_MAX_BYTES`](crate::limits::LINE_MAX_BYTES), so
    /// the longest line always fits. Maximum 16 MiB, so a few clients stay
    /// well inside the memory budget.
    ClientBufferBytes(u32): 1 << 20, default 2 << 20, max 16 << 20;
}

ranged_int! {
    /// How long the store keeps an acknowledged alert after its
    /// acknowledgement, in milliseconds (P5.3.3). The agent never prunes
    /// unacknowledged alerts, even under the size cap ([`StoreMaxBytes`]).
    ///
    /// Default 90 days. Minimum 1 day. Maximum 3650 days.
    AlertRetentionMs(u64): 86_400_000, default 7_776_000_000, max 315_360_000_000;
}

ranged_int! {
    /// How long the store keeps an action audit record, in milliseconds,
    /// once its alert is gone or if it names none (P5.3.3). The records of
    /// a stored alert stay with it.
    ///
    /// Default 365 days, so the audit outlives the alerts it names.
    /// Minimum 1 day. Maximum 3650 days.
    AuditRetentionMs(u64): 86_400_000, default 31_536_000_000, max 315_360_000_000;
}

ranged_int! {
    /// Persistent socket evidence lifetime (P2.2.1), in milliseconds. Zero
    /// (default) disables persistence. Maximum seven days. Never includes
    /// DNS names or optional display context.
    NetworkHistoryMs(u32): 0, default 0, max 604_800_000;
}

ranged_int! {
    /// The store's size cap: bytes of database pages in use (P5.3.3).
    /// The agent reclaims space from the least recently changed acknowledged
    /// alerts regardless of age. A new alert that would exceed the cap is
    /// refused, not stored at the expense of an unacknowledged alert.
    ///
    /// Default 256 MiB: tens of thousands of alerts, and the integrity check
    /// on open reads the whole file in about a second. Minimum 16 MiB.
    /// Maximum 64 GiB.
    StoreMaxBytes(u64): 16 << 20, default 256 << 20, max 64 << 30;
}

/// The agent configuration: one section per component. Built only by
/// [`Default`] and by parsing, so every value is valid.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "a TOML document")]
pub struct Config {
    #[serde(deserialize_with = "table")]
    agent: AgentConfig,
    #[serde(deserialize_with = "table")]
    store: StoreConfig,
    #[serde(deserialize_with = "table")]
    pipeline: PipelineConfig,
    #[serde(deserialize_with = "table")]
    control: ControlConfig,
    #[serde(deserialize_with = "table")]
    response: ResponseConfig,
    #[serde(deserialize_with = "table")]
    rules: RulesConfig,
    #[serde(deserialize_with = "table")]
    updates: UpdatesConfig,
}

impl Config {
    /// The `[agent]` section.
    pub fn agent(&self) -> &AgentConfig {
        &self.agent
    }

    /// The `[store]` section.
    pub fn store(&self) -> &StoreConfig {
        &self.store
    }

    /// The `[pipeline]` section.
    pub fn pipeline(&self) -> &PipelineConfig {
        &self.pipeline
    }

    /// The `[control]` section.
    pub fn control(&self) -> &ControlConfig {
        &self.control
    }

    /// The `[response]` section.
    pub fn response(&self) -> &ResponseConfig {
        &self.response
    }

    /// The `[rules]` section.
    pub fn rules(&self) -> &RulesConfig {
        &self.rules
    }

    /// The `[updates]` section.
    pub fn updates(&self) -> &UpdatesConfig {
        &self.updates
    }

    /// Parses and validates the text of `agent.toml`. A pure function of
    /// the text: no file access. Refuses text over [`CONFIG_MAX_BYTES`]
    /// before parsing it. Never panics.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let (config, root) = parse::<Self>(text, SECRET_KEYS)?;
        let agent = config.agent();
        let needs_monitor = "requires agent.network_monitor = true";
        let needs_detection = "requires agent.network_detection = true";
        let has_history = config.store.network_history_ms.get() != 0;
        for (invalid, key, message) in [
            (
                agent.dns_queries && !agent.udp_monitor,
                "agent.dns_queries",
                "requires agent.udp_monitor = true",
            ),
            (
                agent.network_accounting && !agent.network_monitor,
                "agent.network_accounting",
                needs_monitor,
            ),
            (
                agent.network_detection && !agent.network_monitor,
                "agent.network_detection",
                needs_monitor,
            ),
            (
                agent.network_auth && !agent.network_detection,
                "agent.network_auth",
                needs_detection,
            ),
            (
                agent.network_packets && !agent.network_monitor,
                "agent.network_packets",
                needs_monitor,
            ),
            (
                agent.network_baselines && !agent.network_detection,
                "agent.network_baselines",
                needs_detection,
            ),
            (
                agent.network_baselines && !has_history,
                "agent.network_baselines",
                "requires store.network_history_ms > 0",
            ),
            (
                has_history && !agent.network_monitor,
                "store.network_history_ms",
                needs_monitor,
            ),
        ] {
            if invalid {
                let path: Vec<Segment> =
                    key.split('.').map(|k| Segment::Key(k.to_owned())).collect();
                return Err(ConfigError::at(
                    text,
                    &path,
                    key_pos(root.get_ref(), key),
                    message,
                    SECRET_KEYS,
                ));
            }
        }
        if let Some((first, second)) = config.overlap() {
            // Name the key the document sets; the defaults never overlap.
            let (key, other, pos) = match key_pos(root.get_ref(), second) {
                Some(pos) => (second, first, Some(pos)),
                None => (first, second, key_pos(root.get_ref(), first)),
            };
            let path: Vec<Segment> = key.split('.').map(|k| Segment::Key(k.to_owned())).collect();
            let message = ValueError::Overlaps { other }.to_string();
            return Err(ConfigError::at(text, &path, pos, &message, SECRET_KEYS));
        }
        Ok(config)
    }

    /// The first two keys, in file order, whose paths are equal or one
    /// inside the other. They need different owners and permissions: the
    /// state directory is root-only (`0700`), the packaged rules belong to
    /// the package manager, the local rules to the administrator, and the
    /// socket's directory must be reachable by the admin group.
    fn overlap(&self) -> Option<(&'static str, &'static str)> {
        let paths = [
            ("agent.state_dir", self.agent.state_dir.as_path()),
            (
                "control.socket_path",
                self.control.socket_path.path().as_path(),
            ),
            ("rules.packaged_dir", self.rules.packaged_dir.as_path()),
            ("rules.local_dir", self.rules.local_dir.as_path()),
        ];
        paths.iter().enumerate().find_map(|(i, &(first, a))| {
            let later = paths.get(i + 1..).unwrap_or_default();
            later
                .iter()
                .find(|(_, b)| a.starts_with(b) || b.starts_with(a))
                .map(|&(second, _)| (first, second))
        })
    }
}

/// The byte offset of the key at dotted `path` in the document, if the
/// document sets it.
fn key_pos(table: &DeTable<'_>, path: &str) -> Option<usize> {
    let (first, rest) = match path.split_once('.') {
        Some((first, rest)) => (first, Some(rest)),
        None => (path, None),
    };
    let (key, value) = table.iter().find(|(key, _)| key.get_ref() == first)?;
    match (rest, value.get_ref()) {
        (None, _) => Some(key.span().start),
        (Some(rest), DeValue::Table(table)) => key_pos(table, rest),
        (Some(_), _) => None,
    }
}

/// Keys whose values are secrets, as dotted paths (`outputs.webhook.url`).
/// An error at such a key, inside it or at a table that contains it names
/// the key and never its value. Output sections (P5.2.x) add their keys
/// here.
const SECRET_KEYS: &[&str] = &["updates.base_url", "updates.repo"];

/// Parses `text` into `T`: the size limit, then TOML, then `T`'s own
/// rules. Returns the parsed document too, for checks across keys.
fn parse<'i, T: DeserializeOwned>(
    text: &'i str,
    secrets: &[&str],
) -> Result<(T, Spanned<DeTable<'i>>), ConfigError> {
    if text.len() > CONFIG_MAX_BYTES {
        return Err(ConfigError {
            key: None,
            line: None,
            message: Some(format!("larger than {CONFIG_MAX_BYTES} bytes").into()),
        });
    }
    let root = DeTable::parse(text).map_err(|e| ConfigError::from_toml(text, None, &e, secrets))?;
    let value = T::deserialize(toml::de::Deserializer::from(root.clone()))
        .map_err(|e| ConfigError::from_toml(text, Some(root.get_ref()), &e, secrets))?;
    Ok((value, root))
}

/// One step of a key path: a key, or an index into an array.
enum Segment {
    Key(String),
    Index(usize),
}

/// Why a configuration document was refused: which key, on which line,
/// and what is wrong.
///
/// Every part is bounded and printable: control characters are escaped,
/// the key path is cut at [`NAME_MAX_BYTES`] and the message at
/// [`MESSAGE_MAX_BYTES`]. The message never quotes the value of a secret
/// key: for those it is left out when the error is made, so no formatting
/// can show it. Messages for other keys may quote the rejected value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    key: Option<Box<str>>,
    line: Option<usize>,
    message: Option<Box<str>>,
}

/// What [`ConfigError`] says instead of the message for a secret key.
const REDACTED: &str = "invalid value (not shown: the key holds a secret)";

impl ConfigError {
    /// The key the error is about, as a dotted path (`control.socket_path`,
    /// `agent."odd key"`); `None` for an error of the whole document, such
    /// as a syntax error or its size.
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// The line the error is on, from 1; `None` when no line applies (the
    /// document's size).
    pub fn line(&self) -> Option<usize> {
        self.line
    }

    /// What is wrong; `None` for a secret key, whose error names the key
    /// only.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// An error of the toml crate: its message and span, never its
    /// `Display` form, which quotes the source line.
    fn from_toml(
        text: &str,
        root: Option<&DeTable<'_>>,
        error: &toml::de::Error,
        secrets: &[&str],
    ) -> Self {
        let pos = error.span().map(|span| span.start);
        let mut path = Vec::new();
        if let (Some(root), Some(pos)) = (root, pos) {
            locate(root, pos, &mut path);
        }
        // Without a parsed table even the parser's message can quote input,
        // for example a duplicate key inside an inline table.
        let message = match root {
            None if error.message().starts_with("duplicate key") => "duplicate key",
            None => "invalid TOML syntax",
            Some(_) if path.is_empty() => "invalid configuration",
            Some(_) => error.message(),
        };
        Self::at(text, &path, pos, message, secrets)
    }

    /// An error at `path` (empty: the whole document), at byte `pos` of
    /// `text`.
    fn at(
        text: &str,
        path: &[Segment],
        pos: Option<usize>,
        message: &str,
        secrets: &[&str],
    ) -> Self {
        let line = pos.map(|pos| {
            let before = text.as_bytes().get(..pos).unwrap_or(text.as_bytes());
            before.iter().filter(|&&b| b == b'\n').count() + 1
        });
        let key = (!path.is_empty()).then(|| render_path(path));
        let message = (!is_secret(path, secrets)).then(|| value_message(path, message));
        Self { key, line, message }
    }
}

// Serde can quote a rejected mirror even when it was pasted into a flag.
// Keep valid settings visible on reload, but never retain such input here.
fn value_message(path: &[Segment], message: &str) -> Box<str> {
    if let [Segment::Key(section), Segment::Key(field), rest @ ..] = path
        && section == "updates"
    {
        match field.as_str() {
            "enabled" | "auto_apply" => return "expected a boolean".into(),
            "channel" => return "expected one of `stable`, `beta`".into(),
            "public_keys" if !rest.is_empty() => {
                return ValueError::InvalidPublicKey.to_string().into();
            }
            "public_keys" => {
                let limit = ValueError::TooMany {
                    max: PUBLIC_KEYS_MAX,
                }
                .to_string();
                if message == limit {
                    return limit.into();
                }
                return format!(
                    "expected a list of at most {PUBLIC_KEYS_MAX} minisign public keys"
                )
                .into();
            }
            _ => {}
        }
    }
    bounded(message, MESSAGE_MAX_BYTES)
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.message().unwrap_or(match self.key() {
            Some("updates") => "expected a table",
            Some("updates.base_url") => "not a URL: expected an HTTPS or local file mirror",
            Some("updates.repo") => "not a repository name: expected owner/name",
            _ => REDACTED,
        });
        match (self.line, self.key()) {
            (Some(line), Some(key)) => write!(f, "line {line}, key `{key}`: {message}"),
            (Some(line), None) => write!(f, "line {line}: {message}"),
            (None, Some(key)) => write!(f, "key `{key}`: {message}"),
            (None, None) => f.write_str(message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Finds the deepest key whose key or value covers byte `pos` and leaves
/// its path in `path`. Depth is bounded by the parser's nesting limit.
fn locate(table: &DeTable<'_>, pos: usize, path: &mut Vec<Segment>) -> bool {
    for (key, value) in table.iter() {
        path.push(Segment::Key(key.get_ref().to_string()));
        if locate_value(value, pos, path) || covers(key.span(), pos) {
            return true;
        }
        path.pop();
    }
    false
}

fn locate_value(value: &Spanned<DeValue<'_>>, pos: usize, path: &mut Vec<Segment>) -> bool {
    // An error about a value itself points at its start. The first table
    // of an array of tables starts there too: the error is the array's.
    if value.span().start == pos {
        return true;
    }
    let inside = match value.get_ref() {
        DeValue::Table(table) => locate(table, pos, path),
        DeValue::Array(items) => items.iter().enumerate().any(|(i, item)| {
            path.push(Segment::Index(i));
            let found = locate_value(item, pos, path);
            if !found {
                path.pop();
            }
            found
        }),
        _ => false,
    };
    inside || covers(value.span(), pos)
}

fn covers(span: Range<usize>, pos: usize) -> bool {
    span.start <= pos && pos < span.end
}

/// Whether `path` is a secret key, inside one or a table holding one.
fn is_secret(path: &[Segment], secrets: &[&str]) -> bool {
    let keys: Vec<&str> = path
        .iter()
        .filter_map(|segment| match segment {
            Segment::Key(key) => Some(key.as_str()),
            Segment::Index(_) => None,
        })
        .collect();
    !keys.is_empty()
        && secrets.iter().any(|secret| {
            let secret: Vec<&str> = secret.split('.').collect();
            let n = keys.len().min(secret.len());
            keys[..n] == secret[..n]
        })
}

/// The path in TOML's dotted form: bare keys as they are, other keys
/// quoted with escapes, array indices as `[i]`.
fn render_path(path: &[Segment]) -> Box<str> {
    let mut out = String::new();
    for segment in path {
        match segment {
            Segment::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                let bare = !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if bare {
                    out.push_str(key);
                } else {
                    out.push('"');
                    out.extend(key.chars().flat_map(char::escape_debug));
                    out.push('"');
                }
            }
            Segment::Index(i) => out.push_str(&format!("[{i}]")),
        }
        if out.len() > NAME_MAX_BYTES {
            break;
        }
    }
    bounded(&out, NAME_MAX_BYTES)
}

/// `text` with control characters escaped, cut to at most `max` bytes
/// (ending in `…` when cut).
fn bounded(text: &str, max: usize) -> Box<str> {
    const CUT: char = '…';
    let mut out = String::new();
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if out.len() > max {
        let mut end = max.saturating_sub(CUT.len_utf8());
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push(CUT);
    }
    out.into()
}

/// `[agent]`: the daemon as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// `state_dir`: the directory of the local store, updated rule packs
    /// (v1) and the quarantine vault; root-only, the store enforces it
    /// (crates/store, P1.4.5). Default `/var/lib/<name>`. Read when the
    /// agent opens its store (P1.4.2, P1.6.1).
    pub state_dir: AbsPath,
    /// `log_level`: the least severe record the agent logs (P1.4.2).
    /// Default `info`.
    #[serde(deserialize_with = "log_level")]
    pub log_level: LogLevel,
    /// Observe local UDP packets for the activity view. Default false.
    pub udp_monitor: bool,
    /// Include standard DNS question names. Requires `udp_monitor`. Default false.
    pub dns_queries: bool,
    /// Observe socket operations (P2.2.1). UDP also needs `udp_monitor`. Default false.
    pub network_monitor: bool,
    /// Measure traffic (P6.7.1). Requires `network_monitor`. Default false.
    pub network_accounting: bool,
    /// Audit live network evidence (P3.5.5). Requires `network_monitor`. Default false.
    pub network_detection: bool,
    /// Correlate local authentication outcomes. Requires `network_detection`. Default false.
    pub network_auth: bool,
    /// Observe packet headers and raw socket events. Requires `network_monitor`. Default false.
    pub network_packets: bool,
    /// Learn local per-image baselines. Requires `network_detection` and
    /// positive `store.network_history_ms`. Default false.
    pub network_baselines: bool,
    /// Audit downloaded files. Default false.
    pub scan_downloads: bool,
    /// Audit changes to user persistence locations. Default false.
    pub watch_user_persistence: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            state_dir: AbsPath::known(concat!("/var/lib/", name!())),
            log_level: LogLevel::default(),
            udp_monitor: false,
            dns_queries: false,
            network_monitor: false,
            network_accounting: false,
            network_detection: false,
            network_auth: false,
            network_packets: false,
            network_baselines: false,
            scan_downloads: false,
            watch_user_persistence: false,
        }
    }
}

/// `[store]`: what the local store keeps (P5.3.3; crates/store).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    /// `retention_ms`: [`AlertRetentionMs`]. Default 90 days.
    pub retention_ms: AlertRetentionMs,
    /// `audit_retention_ms`: [`AuditRetentionMs`]. Default 365 days.
    pub audit_retention_ms: AuditRetentionMs,
    /// `max_bytes`: [`StoreMaxBytes`]. Default 256 MiB.
    pub max_bytes: StoreMaxBytes,
    /// `network_history_ms`: [`NetworkHistoryMs`]. Nonzero requires `agent.network_monitor`.
    pub network_history_ms: NetworkHistoryMs,
}

/// `[pipeline]`: the event path from sensors to the engine (P1.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineConfig {
    /// `queue_capacity`: [`QueueCapacity`], in events. Default 16384.
    pub queue_capacity: QueueCapacity,
    /// `queue_bytes`: [`QueueBytes`], in estimated bytes. Default 24 MiB.
    pub queue_bytes: QueueBytes,
}

/// `[control]`: the control socket (OVERVIEW.md, local IPC; P1.4.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// `socket_path`: where the agent creates the socket (P1.4.4). Default
    /// [`SOCKET_PATH`].
    pub socket_path: SocketPath,
    /// `admin_group`: the group that owns the socket with root and may send
    /// read-only requests (P1.4.4). Default `<name>`.
    pub admin_group: GroupName,
    /// `client_buffer_bytes`: [`ClientBufferBytes`]. Default 2 MiB.
    pub client_buffer_bytes: ClientBufferBytes,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            socket_path: SocketPath(AbsPath::known(SOCKET_PATH)),
            admin_group: GroupName(Cow::Borrowed(name!())),
            client_buffer_bytes: ClientBufferBytes::default(),
        }
    }
}

/// `[response]`: manual actions and experimental pre-exec policy (RESPONSE.md).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseConfig {
    /// `mode`: the global response mode, `off`, `audit` or `protect`
    /// (RESPONSE.md). Default `audit` (ADR-0006). Rules cap `protect`
    /// at `audit`. Only configured `protect` permits local root to confirm
    /// a manual forward action. Receipt-based recovery is mode-independent.
    #[serde(deserialize_with = "mode")]
    pub mode: Mode,
    /// `pre_exec_list`: one exact local SHA-256 IOC list ID (at most 48 bytes).
    /// Empty by default (disabled). Requires `preexec-lab` and `protect`.
    #[serde(deserialize_with = "pre_exec_list")]
    pub pre_exec_list: String,
    /// `pre_exec_timeout_ms`: hash budget, 0 to 250 ms (ADR-0013).
    /// Default 100 ms. Zero allows immediately.
    #[serde(deserialize_with = "pre_exec_timeout_ms")]
    pub pre_exec_timeout_ms: u16,
    /// `pre_exec_max_bytes`: file size cap for hashing (ADR-0013).
    /// Range 1 byte to 64 MiB. Default 64 MiB.
    #[serde(deserialize_with = "pre_exec_max_bytes")]
    pub pre_exec_max_bytes: u64,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            mode: Mode::default(),
            pre_exec_list: String::new(),
            pre_exec_timeout_ms: 100,
            pre_exec_max_bytes: 64 << 20,
        }
    }
}

fn pre_exec_list<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    // Match the engine's local IOC list grammar without depending on the engine.
    if id.is_empty()
        || (id.len() <= 48
            && id.starts_with("local-")
            && !id.ends_with('-')
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        Ok(id)
    } else {
        Err(de::Error::custom(
            "expected an empty string or one `local-` IOC list ID: at most 48 bytes of \
             `a-z`, `0-9` and `-`, ending with a letter or digit",
        ))
    }
}

fn pre_exec_timeout_ms<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let value = d.deserialize_i64(RangedInt { min: 0, max: 250 })?;
    u16::try_from(value).map_err(de::Error::custom)
}

fn pre_exec_max_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    d.deserialize_i64(RangedInt {
        min: 1,
        max: 64 << 20,
    })
}

/// `[rules]`: where detection content is loaded from (OVERVIEW.md,
/// filesystem layout).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// `packaged_dir`: rule packs shipped with the package, lowest
    /// precedence. Default `/usr/share/<name>/rules`: the pack root, with
    /// `pack.manifest`. Read by the rule loader (P3.1.6) at start and on
    /// reload.
    pub packaged_dir: AbsPath,
    /// `local_dir`: local rule overrides and allowlists, highest
    /// precedence. Default `/etc/<name>/rules.d`. Read by the rule loader
    /// (P3.1.6) at start and on reload: `*.rules.yaml` files.
    pub local_dir: AbsPath,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            packaged_dir: AbsPath::known(concat!("/usr/share/", name!(), "/rules")),
            local_dir: AbsPath::known(concat!("/etc/", name!(), "/rules.d")),
        }
    }
}

/// A GitHub repository, `owner/name`: each part 1 to 100 ASCII letters,
/// digits, `.`, `_` or `-`, not starting with `.`. Used as two URL path
/// segments.
///
/// Configuration form: a TOML string.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RepoName(Cow<'static, str>);

impl fmt::Debug for RepoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SECRET_VALUE)
    }
}

impl RepoName {
    /// Checks and copies a repository name.
    pub fn new(name: &str) -> Result<Self, ValueError> {
        let part = |p: &str| {
            (1..=100).contains(&p.len())
                && !p.starts_with('.')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        match name.split_once('/') {
            Some((owner, repo)) if part(owner) && part(repo) => {
                Ok(Self(Cow::Owned(name.to_owned())))
            }
            _ => Err(ValueError::InvalidRepo),
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for RepoName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(CheckedStr {
            expecting: "a repository name",
            check: Self::new,
        })
    }
}

/// Where release files are fetched from instead of GitHub: empty (the
/// default: GitHub Releases of `updates.repo`), or an `https://` URL or a
/// `file:///` directory URL (a mirror, an offline host), at most 512 bytes
/// of ASCII letters, digits and `-._~:/%@+`, so no query, fragment,
/// whitespace or quote. A trailing `/` is dropped.
///
/// Configuration form: a TOML string.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct BaseUrl(String);

impl fmt::Debug for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SECRET_VALUE)
    }
}

impl BaseUrl {
    /// The most bytes.
    pub const MAX_BYTES: usize = 512;

    /// Checks and copies a URL; the empty string is no URL.
    pub fn new(url: &str) -> Result<Self, ValueError> {
        if url.is_empty() {
            return Ok(Self::default());
        }
        let rest = url
            .strip_prefix("https://")
            .filter(|r| !r.starts_with(['/', '.', '-', ':', '@']))
            .or_else(|| url.strip_prefix("file:///"))
            .ok_or(ValueError::InvalidUrl)?;
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~:/%@+".contains(&b);
        if url.len() > Self::MAX_BYTES
            || rest.is_empty()
            || !rest.bytes().all(allowed)
            || rest.split('/').any(|part| part == "..")
        {
            return Err(ValueError::InvalidUrl);
        }
        Ok(Self(url.trim_end_matches('/').to_owned()))
    }

    /// The URL without a trailing `/`; `None` when not set.
    pub fn get(&self) -> Option<&str> {
        (!self.0.is_empty()).then_some(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for BaseUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(CheckedStr {
            expecting: "a URL",
            check: Self::new,
        })
    }
}

/// The trusted minisign public keys: 0 to [`PUBLIC_KEYS_MAX`] (2, for a
/// key rotation, ADR-0012) [`UpdateKey`]s. None: no release is accepted.
///
/// Configuration form: a TOML array of strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicKeys(Vec<UpdateKey>);

impl PublicKeys {
    /// The keys.
    pub fn keys(&self) -> &[UpdateKey] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PublicKeys {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Key(UpdateKey);

        impl<'de> Deserialize<'de> for Key {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_str(CheckedStr {
                    expecting: "a minisign public key",
                    check: |s| {
                        UpdateKey::new(s)
                            .map(Key)
                            .ok_or(ValueError::InvalidPublicKey)
                    },
                })
            }
        }

        struct Keys;

        impl<'de> Visitor<'de> for Keys {
            type Value = PublicKeys;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a list of at most {PUBLIC_KEYS_MAX} minisign public keys"
                )
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<PublicKeys, A::Error> {
                let mut keys = Vec::new();
                while let Some(Key(key)) = seq.next_element()? {
                    if keys.len() == PUBLIC_KEYS_MAX {
                        return Err(de::Error::custom(ValueError::TooMany {
                            max: PUBLIC_KEYS_MAX,
                        }));
                    }
                    keys.push(key);
                }
                Ok(PublicKeys(keys))
            }
        }

        d.deserialize_seq(Keys)
    }
}

/// `[updates]`: release checks and installs by `syte-ctl update`
/// and its daily timer (docs/architecture/UPDATES.md). The agent never
/// reads it: it makes no outbound connections.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesConfig {
    /// `enabled`: the timer (`update apply --auto`) checks for releases.
    /// Default `false`. Manual `update check` and `update apply` work
    /// without it.
    pub enabled: bool,
    /// `auto_apply`: with `enabled`, the timer also installs a verified
    /// newer release. Default `false`.
    pub auto_apply: bool,
    /// `channel`: `stable` or `beta`. Default `stable`.
    #[serde(deserialize_with = "channel")]
    pub channel: Channel,
    /// `repo`: the GitHub repository of the releases. Default
    /// `tifuck/Syte`.
    pub repo: RepoName,
    /// `base_url`: [`BaseUrl`]. Default empty (GitHub).
    pub base_url: BaseUrl,
    /// `public_keys`: [`PublicKeys`]. Default empty: the built-in release
    /// key (`update::RELEASE_PUBLIC_KEY`); configured keys replace it.
    pub public_keys: PublicKeys,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_apply: false,
            channel: Channel::Stable,
            repo: RepoName(Cow::Borrowed("tifuck/Syte")),
            base_url: BaseUrl::default(),
            public_keys: PublicKeys::default(),
        }
    }
}

/// When a change of a key takes effect (P1.4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reload {
    /// On reload (SIGHUP, `systemctl reload`).
    Applied,
    /// At the next start only; a reload keeps the running value and logs
    /// a warning that names the key.
    Restart,
}

/// One row of [`RELOAD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyReload {
    /// The key as a dotted path (`agent.log_level`).
    pub key: &'static str,
    /// When a change takes effect.
    pub reload: Reload,
    /// Why, in a few words.
    pub reason: &'static str,
}

/// Every key, in file order, with when a change takes effect and why. A
/// test fails when a key has no row or a row names no key.
pub const RELOAD: &[KeyReload] = &[
    KeyReload {
        key: "agent.state_dir",
        reload: Reload::Restart,
        reason: "the store and the host id stay open in it",
    },
    KeyReload {
        key: "agent.log_level",
        reload: Reload::Applied,
        reason: "the log filter is one atomic value",
    },
    KeyReload {
        key: "agent.udp_monitor",
        reload: Reload::Restart,
        reason: "the UDP monitor starts with the agent",
    },
    KeyReload {
        key: "agent.dns_queries",
        reload: Reload::Restart,
        reason: "the UDP monitor selects DNS parsing at start",
    },
    KeyReload {
        key: "agent.network_monitor",
        reload: Reload::Restart,
        reason: "socket monitoring starts with the agent",
    },
    KeyReload {
        key: "agent.network_accounting",
        reload: Reload::Restart,
        reason: "traffic measurement starts with the network worker",
    },
    KeyReload {
        key: "agent.network_detection",
        reload: Reload::Restart,
        reason: "live network detection starts with the network worker",
    },
    KeyReload {
        key: "agent.network_auth",
        reload: Reload::Restart,
        reason: "authentication correlation starts with the network worker",
    },
    KeyReload {
        key: "agent.network_packets",
        reload: Reload::Restart,
        reason: "packet metadata collection starts with the network worker",
    },
    KeyReload {
        key: "agent.network_baselines",
        reload: Reload::Restart,
        reason: "baseline learning starts with network detection",
    },
    KeyReload {
        key: "agent.scan_downloads",
        reload: Reload::Restart,
        reason: "download monitoring starts with the agent",
    },
    KeyReload {
        key: "agent.watch_user_persistence",
        reload: Reload::Restart,
        reason: "user persistence monitoring starts with the agent",
    },
    KeyReload {
        key: "store.retention_ms",
        reload: Reload::Restart,
        reason: STORE_REASON,
    },
    KeyReload {
        key: "store.audit_retention_ms",
        reload: Reload::Restart,
        reason: STORE_REASON,
    },
    KeyReload {
        key: "store.max_bytes",
        reload: Reload::Restart,
        reason: STORE_REASON,
    },
    KeyReload {
        key: "store.network_history_ms",
        reload: Reload::Restart,
        reason: STORE_REASON,
    },
    KeyReload {
        key: "pipeline.queue_capacity",
        reload: Reload::Restart,
        reason: "the queue is built once at start",
    },
    KeyReload {
        key: "pipeline.queue_bytes",
        reload: Reload::Restart,
        reason: "the queue is built once at start",
    },
    KeyReload {
        key: "control.socket_path",
        reload: Reload::Restart,
        reason: "the socket is bound once at start",
    },
    KeyReload {
        key: "control.admin_group",
        reload: Reload::Restart,
        reason: "the socket's group and the access decisions are set when it is bound",
    },
    KeyReload {
        key: "control.client_buffer_bytes",
        reload: Reload::Applied,
        reason: "applies to subscribers that attach after the reload",
    },
    KeyReload {
        key: "response.mode",
        reload: Reload::Applied,
        reason: "rule loading applies the current mode",
    },
    KeyReload {
        key: "response.pre_exec_list",
        reload: Reload::Applied,
        reason: PRE_EXEC_REASON,
    },
    KeyReload {
        key: "response.pre_exec_timeout_ms",
        reload: Reload::Applied,
        reason: PRE_EXEC_REASON,
    },
    KeyReload {
        key: "response.pre_exec_max_bytes",
        reload: Reload::Applied,
        reason: PRE_EXEC_REASON,
    },
    KeyReload {
        key: "rules.packaged_dir",
        reload: Reload::Applied,
        reason: "the rule loader (P3.1.6) reads the rule directories again on reload",
    },
    KeyReload {
        key: "rules.local_dir",
        reload: Reload::Applied,
        reason: "the rule loader (P3.1.6) reads the rule directories again on reload",
    },
    KeyReload {
        key: "updates.enabled",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
    KeyReload {
        key: "updates.auto_apply",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
    KeyReload {
        key: "updates.channel",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
    KeyReload {
        key: "updates.repo",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
    KeyReload {
        key: "updates.base_url",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
    KeyReload {
        key: "updates.public_keys",
        reload: Reload::Applied,
        reason: UPDATES_REASON,
    },
];

const STORE_REASON: &str = "the alerts thread takes the store limits when it starts";

const PRE_EXEC_REASON: &str = "the pre-exec policy is evaluated again with the reloaded IOC lists";

const UPDATES_REASON: &str = "read by syte-ctl update on every run, never by the agent";

/// What [`Change`] shows instead of the value of a secret key.
pub const SECRET_VALUE: &str = "(secret, not shown)";

/// A key whose value differs between two configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The key as a dotted path.
    pub key: &'static str,
    /// When the change takes effect.
    pub reload: Reload,
    /// The value in the first configuration, as text; [`SECRET_VALUE`]
    /// for a secret key.
    pub old: String,
    /// The value in the second configuration, the same way.
    pub new: String,
}

impl Config {
    /// When a change of `key` (a dotted path) takes effect; `None` for a
    /// name that is not a key.
    pub fn reload_of(key: &str) -> Option<Reload> {
        RELOAD
            .iter()
            .find(|row| row.key == key)
            .map(|row| row.reload)
    }

    /// Every key and its value as text, in file order.
    fn values(&self) -> [(&'static str, String); RELOAD.len()] {
        let (agent, pipeline, control) = (&self.agent, &self.pipeline, &self.control);
        let store = &self.store;
        let response = &self.response;
        let updates = &self.updates;
        let keys: Vec<&str> = updates
            .public_keys
            .keys()
            .iter()
            .map(UpdateKey::as_str)
            .collect();
        [
            ("agent.state_dir", agent.state_dir.to_string()),
            ("agent.log_level", agent.log_level.to_string()),
            ("agent.udp_monitor", agent.udp_monitor.to_string()),
            ("agent.dns_queries", agent.dns_queries.to_string()),
            ("agent.network_monitor", agent.network_monitor.to_string()),
            (
                "agent.network_accounting",
                agent.network_accounting.to_string(),
            ),
            (
                "agent.network_detection",
                agent.network_detection.to_string(),
            ),
            ("agent.network_auth", agent.network_auth.to_string()),
            ("agent.network_packets", agent.network_packets.to_string()),
            (
                "agent.network_baselines",
                agent.network_baselines.to_string(),
            ),
            ("agent.scan_downloads", agent.scan_downloads.to_string()),
            (
                "agent.watch_user_persistence",
                agent.watch_user_persistence.to_string(),
            ),
            ("store.retention_ms", store.retention_ms.get().to_string()),
            (
                "store.audit_retention_ms",
                store.audit_retention_ms.get().to_string(),
            ),
            ("store.max_bytes", store.max_bytes.get().to_string()),
            (
                "store.network_history_ms",
                store.network_history_ms.get().to_string(),
            ),
            (
                "pipeline.queue_capacity",
                pipeline.queue_capacity.get().to_string(),
            ),
            (
                "pipeline.queue_bytes",
                pipeline.queue_bytes.get().to_string(),
            ),
            (
                "control.socket_path",
                control.socket_path.path().to_string(),
            ),
            ("control.admin_group", control.admin_group.to_string()),
            (
                "control.client_buffer_bytes",
                control.client_buffer_bytes.get().to_string(),
            ),
            ("response.mode", response.mode.to_string()),
            ("response.pre_exec_list", response.pre_exec_list.clone()),
            (
                "response.pre_exec_timeout_ms",
                response.pre_exec_timeout_ms.to_string(),
            ),
            (
                "response.pre_exec_max_bytes",
                response.pre_exec_max_bytes.to_string(),
            ),
            ("rules.packaged_dir", self.rules.packaged_dir.to_string()),
            ("rules.local_dir", self.rules.local_dir.to_string()),
            ("updates.enabled", updates.enabled.to_string()),
            ("updates.auto_apply", updates.auto_apply.to_string()),
            ("updates.channel", updates.channel.to_string()),
            ("updates.repo", updates.repo.as_str().to_owned()),
            (
                "updates.base_url",
                updates.base_url.get().unwrap_or_default().to_owned(),
            ),
            ("updates.public_keys", format!("[{}]", keys.join(", "))),
        ]
    }

    /// The keys whose values differ from `self` to `other`, in file order,
    /// with both values as text. Values of secret keys are never shown.
    pub fn changes(&self, other: &Config) -> Vec<Change> {
        self.changes_with(other, SECRET_KEYS)
    }

    fn changes_with(&self, other: &Config, secrets: &[&str]) -> Vec<Change> {
        self.values()
            .into_iter()
            .zip(other.values())
            .filter(|((_, old), (_, new))| old != new)
            .map(|((key, old), (_, new))| {
                let path: Vec<Segment> =
                    key.split('.').map(|k| Segment::Key(k.to_owned())).collect();
                let (old, new) = if is_secret(&path, secrets) {
                    (SECRET_VALUE.to_owned(), SECRET_VALUE.to_owned())
                } else {
                    (old, new)
                };
                Change {
                    key,
                    reload: Self::reload_of(key).unwrap_or(Reload::Restart),
                    old,
                    new,
                }
            })
            .collect()
    }

    /// The configuration a reload with `file` leads to, with `self` the
    /// running configuration: the keys [`RELOAD`] marks
    /// [`Reload::Applied`] from `file`, every other key from `self`. The
    /// mix is checked across keys again: a reloadable path that overlaps
    /// the running value of a restart-only path is an error at the
    /// reloadable key, and nothing applies.
    pub fn reloaded(&self, file: &Config) -> Result<Config, ConfigError> {
        let mut next = self.clone();
        next.agent.log_level = file.agent.log_level;
        next.control.client_buffer_bytes = file.control.client_buffer_bytes;
        next.response = file.response.clone();
        next.rules = file.rules.clone();
        next.updates = file.updates.clone();
        if let Some((first, second)) = next.overlap() {
            let message = format!(
                "{}; `{first}` keeps its running value until the agent restarts",
                ValueError::Overlaps { other: first }
            );
            return Err(ConfigError {
                key: Some(second.into()),
                line: None,
                message: Some(bounded(&message, MESSAGE_MAX_BYTES)),
            });
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The field names a type's derived `Deserialize` accepts, read from
    /// the derive itself, so the list cannot drift from the type.
    fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
        #[derive(Debug)]
        struct Fields(&'static [&'static str]);

        impl fmt::Display for Fields {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:?}", self.0)
            }
        }

        impl std::error::Error for Fields {}

        impl de::Error for Fields {
            fn custom<M: fmt::Display>(_: M) -> Self {
                Self(&[])
            }
        }

        struct Probe;

        impl<'de> Deserializer<'de> for Probe {
            type Error = Fields;

            fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Fields> {
                Err(Fields(&[]))
            }

            fn deserialize_struct<V: Visitor<'de>>(
                self,
                _: &'static str,
                fields: &'static [&'static str],
                _: V,
            ) -> Result<V::Value, Fields> {
                Err(Fields(fields))
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map enum identifier ignored_any
            }
        }

        let Err(Fields(fields)) = T::deserialize(Probe) else {
            panic!("the probe never yields a value");
        };
        assert!(!fields.is_empty());
        fields
    }

    /// Every section and its keys, from the types.
    fn schema() -> Vec<(&'static str, &'static [&'static str])> {
        let sections = [
            ("agent", fields::<AgentConfig>()),
            ("store", fields::<StoreConfig>()),
            ("pipeline", fields::<PipelineConfig>()),
            ("control", fields::<ControlConfig>()),
            ("response", fields::<ResponseConfig>()),
            ("rules", fields::<RulesConfig>()),
            ("updates", fields::<UpdatesConfig>()),
        ];
        let names: Vec<_> = sections.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, fields::<Config>(), "a section is missing here");
        sections.to_vec()
    }

    fn parse_ok(text: &str) -> Config {
        Config::from_toml_str(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn parse_err(text: &str) -> ConfigError {
        match Config::from_toml_str(text) {
            Ok(config) => panic!("{text:?} parsed: {config:?}"),
            Err(e) => e,
        }
    }

    /// Checks an error's key, line and a part of its message.
    fn check_err(text: &str, key: Option<&str>, line: usize, message: &str) {
        let e = parse_err(text);
        assert_eq!((e.key(), e.line()), (key, Some(line)), "{text:?}: {e}");
        let text_form = e.to_string();
        assert!(text_form.contains(message), "{text:?}: {text_form}");
        assert!(
            text_form.starts_with(&format!("line {line}")),
            "{text_form}"
        );
    }

    const ALL_SET: &str = r#"
[agent]
state_dir = "/srv/state"
log_level = "debug"
udp_monitor = true
dns_queries = true
network_monitor = true
network_accounting = true
network_detection = true
network_auth = true
network_packets = true
network_baselines = true
scan_downloads = true
watch_user_persistence = true

[store]
retention_ms = 86_400_000
audit_retention_ms = 172_800_000
max_bytes = 33_554_432
network_history_ms = 60_000

[pipeline]
queue_capacity = 4_096
queue_bytes = 8_388_608

[control]
socket_path = "/run/am/ctl.sock"
admin_group = "secops"
client_buffer_bytes = 8388608

[response]
mode = "protect"
pre_exec_list = "local-demo-1"
pre_exec_timeout_ms = 0
pre_exec_max_bytes = 1_048_576

[rules]
packaged_dir = "/opt/am/rules"
local_dir = "/etc/am/rules.d"

[updates]
enabled = true
auto_apply = true
channel = "beta"
repo = "example/fork"
base_url = "https://example.com/releases/"
public_keys = ["RWRURVNUT05MWQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB", "RWRURVNUT05MMgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"]
"#;

    #[test]
    fn an_empty_document_is_the_defaults() {
        for text in ["", "\n\n", "# only a comment\n", " \t\r\n"] {
            assert_eq!(parse_ok(text), Config::default(), "{text:?}");
        }
        let sections: String = schema().iter().map(|(s, _)| format!("[{s}]\n")).collect();
        assert_eq!(parse_ok(&sections), Config::default());
    }

    #[test]
    fn dns_queries_require_udp_monitoring() {
        for udp in ["", "udp_monitor = false"] {
            check_err(
                &format!("[agent]\ndns_queries = true\n{udp}"),
                Some("agent.dns_queries"),
                2,
                "requires agent.udp_monitor",
            );
        }
        let udp = parse_ok("[agent]\nudp_monitor = true");
        assert!(!udp.agent().dns_queries);
    }

    #[test]
    fn network_collection_requires_affirmative_scope_and_bounded_retention() {
        for (key, value) in [
            ("agent.network_accounting", "true"),
            ("agent.network_detection", "true"),
            ("agent.network_packets", "true"),
            ("store.network_history_ms", "1"),
        ] {
            check_err(
                &format!("agent.udp_monitor = true\n{key} = {value}"),
                Some(key),
                2,
                "requires agent.network_monitor",
            );
        }
        let key = "store.network_history_ms";
        let text = |v| format!("agent.network_monitor = true\n{key} = {v}");
        check_err(&text(-1), Some(key), 2, "must not be negative");
        check_err(&text(604_800_001), Some(key), 2, "out of range");
        let config = parse_ok(&text(604_800_000));
        assert_eq!(
            config.store().network_history_ms.get(),
            NetworkHistoryMs::MAX
        );
        assert!(!config.agent().network_accounting && !config.agent().network_detection);
        assert!(!config.agent().udp_monitor && !config.agent().dns_queries);
    }

    #[test]
    fn network_auth_requires_separate_consent_and_detection() {
        check_err(
            "[agent]\nnetwork_monitor = true\nnetwork_auth = true",
            Some("agent.network_auth"),
            3,
            "requires agent.network_detection",
        );
        let base = "[agent]\nnetwork_monitor = true\nnetwork_detection = true";
        assert!(!parse_ok(base).agent().network_auth);
        parse_err(&format!("{base}\nnetwork_auth = 'true'"));
        assert!(
            parse_ok(&format!("{base}\nnetwork_auth = true"))
                .agent()
                .network_auth
        );
    }

    #[test]
    fn network_packets_and_baselines_are_independent_opt_ins() {
        let monitor = "agent.network_monitor = true";
        let detection = format!("{monitor}\nagent.network_detection = true");
        let history = "store.network_history_ms = 1";
        let packets = parse_ok(&format!("{monitor}\nagent.network_packets = true"));
        let agent = packets.agent();
        assert!(agent.network_packets);
        assert!(!agent.udp_monitor && !agent.dns_queries && !agent.network_accounting);
        assert!(!agent.network_detection && !agent.network_auth && !agent.network_baselines);
        assert_eq!(packets.store().network_history_ms.get(), 0);

        let key = "agent.network_baselines";
        check_err(
            &format!("{monitor}\n{key} = true\n{history}"),
            Some(key),
            2,
            "requires agent.network_detection",
        );
        for disabled in ["", "store.network_history_ms = 0"] {
            check_err(
                &format!("{detection}\n{key} = true\n{disabled}"),
                Some(key),
                3,
                "requires store.network_history_ms > 0",
            );
        }
        let base = format!("{detection}\n{history}");
        let old = parse_ok(&base);
        assert!(!old.agent().network_packets && !old.agent().network_baselines);
        let enabled = parse_ok(&format!("{base}\n{key} = true"));
        let agent = enabled.agent();
        assert!(agent.network_baselines);
        assert!(!agent.network_packets && !agent.network_accounting && !agent.network_auth);
        assert!(!agent.udp_monitor && !agent.dns_queries);
        for key in [key, "agent.network_packets"] {
            parse_err(&format!("{base}\n{key} = 'true'"));
        }
    }

    #[test]
    fn network_history_uses_bounded_toml_integers() {
        let text = |value: &str| {
            format!("[store]\nnetwork_history_ms = {value}\n[agent]\nnetwork_monitor = true")
        };
        for (value, expected) in [
            ("-0", 0),
            ("+1", 1),
            ("604_800_000", NetworkHistoryMs::MAX),
            ("0x240C_8400", NetworkHistoryMs::MAX),
            ("0o4403102000", NetworkHistoryMs::MAX),
            ("0b1_010", 10),
        ] {
            assert_eq!(
                parse_ok(&text(value)).store().network_history_ms.get(),
                expected
            );
        }
        for value in [
            "true",
            "\"1\"",
            "1.0",
            "01",
            "1__0",
            "1_",
            "0x_1",
            "0b2",
            "0o8",
            "0x240c8401",
        ] {
            parse_err(&text(value));
        }
    }

    // Hold prerequisites constant when comparing a single key with its default.
    fn single_change(section: &str, line: &str) -> (Config, Config) {
        let table = match line.split_once(" = ").unwrap().0 {
            "dns_queries" => "[agent]\nudp_monitor = true\n".to_owned(),
            "network_accounting" | "network_detection" | "network_packets" => {
                "[agent]\nnetwork_monitor = true\n".to_owned()
            }
            "network_auth" => {
                "[agent]\nnetwork_monitor = true\nnetwork_detection = true\n".to_owned()
            }
            "network_baselines" => {
                "[store]\nnetwork_history_ms = 1\n[agent]\nnetwork_monitor = true\nnetwork_detection = true\n".to_owned()
            }
            "network_history_ms" => "[agent]\nnetwork_monitor = true\n[store]\n".to_owned(),
            _ => format!("[{section}]\n"),
        };
        (parse_ok(&table), parse_ok(&format!("{table}{line}\n")))
    }

    #[test]
    fn every_key_is_read() {
        let config = parse_ok(ALL_SET);
        let agent = config.agent();
        assert_eq!(agent.state_dir.as_str(), "/srv/state");
        assert_eq!(agent.log_level, LogLevel::Debug);
        assert!(agent.udp_monitor && agent.dns_queries);
        assert!(agent.network_monitor && agent.network_accounting && agent.network_detection);
        assert!(agent.network_auth && agent.network_packets && agent.network_baselines);
        assert!(agent.scan_downloads && agent.watch_user_persistence);
        let store = config.store();
        assert_eq!(store.retention_ms.get(), 86_400_000);
        assert_eq!(store.audit_retention_ms.get(), 172_800_000);
        assert_eq!(store.max_bytes.get(), 32 << 20);
        assert_eq!(store.network_history_ms.get(), 60_000);
        assert_eq!(config.pipeline().queue_capacity.get(), 4096);
        assert_eq!(config.pipeline().queue_bytes.get(), 8 << 20);
        let control = config.control();
        assert_eq!(control.socket_path.path().as_str(), "/run/am/ctl.sock");
        assert_eq!(control.admin_group.as_str(), "secops");
        assert_eq!(control.client_buffer_bytes.get(), 8 << 20);
        assert_eq!(config.response().mode, Mode::Protect);
        assert_eq!(config.response().pre_exec_list, "local-demo-1");
        assert_eq!(config.response().pre_exec_timeout_ms, 0);
        assert_eq!(config.response().pre_exec_max_bytes, 1 << 20);
        assert_eq!(config.rules().packaged_dir.as_str(), "/opt/am/rules");
        assert_eq!(config.rules().local_dir.as_str(), "/etc/am/rules.d");
        let updates = config.updates();
        assert!(updates.enabled && updates.auto_apply);
        assert_eq!(updates.channel, Channel::Beta);
        assert_eq!(updates.repo.as_str(), "example/fork");
        assert_eq!(updates.base_url.get(), Some("https://example.com/releases"));
        assert_eq!(updates.public_keys.keys().len(), 2);

        let lines: Vec<&str> = ALL_SET.lines().filter(|l| l.contains(" = ")).collect();
        let keys: usize = schema().iter().map(|(_, keys)| keys.len()).sum();
        assert_eq!(lines.len(), keys, "ALL_SET sets every key");
        for line in lines {
            let (section, _) = schema()
                .into_iter()
                .find(|(_, keys)| keys.iter().any(|k| line.starts_with(&format!("{k} = "))))
                .unwrap();
            let (base, one) = single_change(section, line);
            assert_ne!(one, base, "{line}");
        }
        for &level in LogLevel::ALL {
            let config = parse_ok(&format!("[agent]\nlog_level = \"{level}\""));
            assert_eq!(config.agent().log_level, level);
        }
        for &mode in Mode::ALL {
            let config = parse_ok(&format!("[response]\nmode = \"{mode}\""));
            assert_eq!(config.response().mode, mode);
            assert!(config.response().pre_exec_list.is_empty());
        }
    }

    #[test]
    fn other_toml_forms_of_the_same_keys_are_read() {
        let dotted = parse_ok("response.mode = \"off\"\nagent.log_level = 'warn'\n");
        assert_eq!(dotted.response().mode, Mode::Off);
        assert_eq!(dotted.agent().log_level, LogLevel::Warn);
        let inline = parse_ok("pipeline = { queue_capacity = 0x800 }\n");
        assert_eq!(inline.pipeline().queue_capacity.get(), 2048);
    }

    #[test]
    fn unknown_keys_and_sections_name_the_key_and_line() {
        check_err("bogus = 1\n", Some("bogus"), 1, "unknown field `bogus`");
        check_err("\n\n[bogus]\n", Some("bogus"), 3, "unknown field `bogus`");
        check_err(
            "[agent]\n[agent.sub]\nx = 1\n",
            Some("agent.sub"),
            2,
            "unknown field",
        );
        for (section, keys) in schema() {
            let text = format!("# comment\n[{section}]\nbogus_key = 1\n");
            let key = format!("{section}.bogus_key");
            check_err(&text, Some(&key), 3, "unknown field `bogus_key`");
            let message = parse_err(&text).to_string();
            for key in keys {
                assert!(message.contains(&format!("`{key}`")), "{message}");
            }

            let dotted = format!("\n{section}.bogus_key = true\n");
            check_err(&dotted, Some(&key), 2, "unknown field `bogus_key`");
            let inline = format!("{section} = {{ bogus_key = 1 }}\n");
            check_err(&inline, Some(&key), 1, "unknown field `bogus_key`");
            // A misspelling, the case the rule exists for.
            let typo = format!("[{section}]\n{}x = 1\n", keys[0]);
            check_err(
                &typo,
                Some(&format!("{section}.{}x", keys[0])),
                2,
                "unknown field",
            );
        }
        check_err("[Agent]\n", Some("Agent"), 1, "unknown field `Agent`");
        check_err(
            "[agent]\n\"state dir\\u001b\" = 1\n",
            Some("agent.\"state dir\\u{1b}\""),
            2,
            "unknown field",
        );
        let e = parse_err("[agent]\n\"\\u001b[2J\" = 1\n");
        assert!(!e.to_string().chars().any(char::is_control), "{e}");
    }

    #[test]
    fn wrong_types_are_errors_that_name_the_key() {
        for (text, key, message) in [
            (
                "[agent]\nstate_dir = 5",
                "agent.state_dir",
                "expected an absolute path",
            ),
            (
                "[agent]\nstate_dir = [\"/x\"]",
                "agent.state_dir",
                "expected an absolute path",
            ),
            (
                "[agent]\nlog_level = true",
                "agent.log_level",
                "expected one of `error`",
            ),
            (
                "[agent]\nscan_downloads = 'true'",
                "agent.scan_downloads",
                "a boolean",
            ),
            (
                "[pipeline]\nqueue_capacity = \"4096\"",
                "pipeline.queue_capacity",
                "an integer",
            ),
            (
                "[pipeline]\nqueue_bytes = \"8 MiB\"",
                "pipeline.queue_bytes",
                "an integer",
            ),
            (
                "[pipeline]\nqueue_bytes = 8388608.0",
                "pipeline.queue_bytes",
                "an integer",
            ),
            (
                "[pipeline]\nqueue_capacity = 4096.0",
                "pipeline.queue_capacity",
                "an integer",
            ),
            (
                "[pipeline]\nqueue_capacity = true",
                "pipeline.queue_capacity",
                "an integer",
            ),
            (
                "[control]\nsocket_path = {}",
                "control.socket_path",
                "an absolute path",
            ),
            (
                "[control]\nadmin_group = 0",
                "control.admin_group",
                "expected a group name",
            ),
            (
                "[control]\nclient_buffer_bytes = 1979-05-27",
                "control.client_buffer_bytes",
                "an integer",
            ),
            (
                "[response]\nmode = 1",
                "response.mode",
                "expected one of `off`, `audit`, `protect`",
            ),
            (
                "[response]\npre_exec_list = [\"local-demo\"]",
                "response.pre_exec_list",
                "a string",
            ),
            (
                "[response]\npre_exec_timeout_ms = \"100\"",
                "response.pre_exec_timeout_ms",
                "an integer",
            ),
            (
                "[response]\npre_exec_max_bytes = 1.5",
                "response.pre_exec_max_bytes",
                "an integer",
            ),
            (
                "[rules]\nlocal_dir = false",
                "rules.local_dir",
                "an absolute path",
            ),
            (
                "[pipeline]\nqueue_capacity = 99999999999999999999",
                "pipeline.queue_capacity",
                "an integer",
            ),
            (
                "[updates]\nenabled = \"yes\"",
                "updates.enabled",
                "a boolean",
            ),
            (
                "[updates]\nchannel = \"nightly\"",
                "updates.channel",
                "expected one of `stable`, `beta`",
            ),
            ("[updates]\nrepo = \"x\"", "updates.repo", "owner/name"),
            ("[updates]\nrepo = \"a/b/c\"", "updates.repo", "owner/name"),
            (
                "[updates]\nbase_url = \"http://example.com\"",
                "updates.base_url",
                "not a URL",
            ),
            (
                "[updates]\nbase_url = \"https://example.com/a b\"",
                "updates.base_url",
                "not a URL",
            ),
            (
                "[updates]\nbase_url = \"file://relative\"",
                "updates.base_url",
                "not a URL",
            ),
            (
                "[updates]\npublic_keys = \"RWRURVNUT05MWQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\"",
                "updates.public_keys",
                "minisign public keys",
            ),
            (
                "[updates]\npublic_keys = [\"RWQ\"]",
                "updates.public_keys[0]",
                "not a minisign Ed25519 public key",
            ),
        ] {
            check_err(
                text,
                Some(key),
                if text.contains('\n') { 2 } else { 1 },
                message,
            );
        }
        check_err(
            "[agent]\nlog_level = \"yes\"",
            Some("agent.log_level"),
            2,
            "unknown name",
        );
        for (section, _) in schema() {
            for value in ["1", "\"x\"", "[]", "[\"/x\", \"info\"]"] {
                let text = format!("{section} = {value}");
                check_err(&text, Some(section), 1, "expected a table");
            }
            let text = format!("[[{section}]]\n");
            check_err(&text, Some(section), 1, "expected a table");
        }
    }

    #[test]
    fn duplicate_keys_and_syntax_errors_name_the_line() {
        check_err(
            "[agent]\nlog_level = \"info\"\nlog_level = \"warn\"\n",
            None,
            3,
            "duplicate key",
        );
        check_err("[agent]\n\n[agent]\n", None, 3, "duplicate key");
        check_err(
            "agent.log_level = \"info\"\n[agent]\nlog_level = \"warn\"\n",
            None,
            2,
            "",
        );
        check_err("[agent\n", None, 1, "");
        check_err("\n[agent]\nlog_level = \"info\n", None, 3, "");
        check_err("[response]\nmode = audit\n", None, 2, "");
    }

    #[test]
    fn the_size_limit_is_checked_before_parsing() {
        let fits = format!("#{}", " ".repeat(CONFIG_MAX_BYTES - 1));
        assert_eq!(parse_ok(&fits), Config::default());
        let over = format!("{fits} ");
        let e = parse_err(&over);
        assert_eq!((e.key(), e.line()), (None, None));
        assert_eq!(e.to_string(), "larger than 65536 bytes");
        let garbage = "[[[\u{0}".repeat(1 << 18);
        assert_eq!(parse_err(&garbage), e);
    }

    /// A stand-in for a section with a secret key (outputs arrive with
    /// P5.2.x), parsed by the same function as [`Config`].
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Secrets {
        #[serde(default)]
        outputs: Option<Outputs>,
        #[serde(default)]
        public: Option<u32>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Outputs {
        url: u32,
        #[serde(default)]
        name: Option<u32>,
    }

    #[test]
    fn errors_never_show_the_value_of_a_secret_key() {
        const SECRET: &str = "https://hooks.example.com/T0KEN-s3cr3t";
        let secrets = ["outputs.url"];
        let err = |text: &str| parse::<Secrets>(text, &secrets).unwrap_err();
        let (ok, _) =
            parse::<Secrets>("public = 3\n[outputs]\nurl = 1\nname = 2\n", &secrets).unwrap();
        let outputs = ok.outputs.unwrap();
        assert_eq!(
            (ok.public, outputs.url, outputs.name),
            (Some(3), 1, Some(2))
        );
        for (text, key, line) in [
            (format!("[outputs]\nurl = \"{SECRET}\"\n"), "outputs.url", 2),
            (format!("outputs.url = '{SECRET}'\n"), "outputs.url", 1),
            (
                format!("outputs = {{ url = [\"{SECRET}\"] }}\n"),
                "outputs.url",
                1,
            ),
            (format!("outputs = \"{SECRET}\"\n"), "outputs", 1),
            (
                format!("[outputs]\nurl = {{ x = \"{SECRET}\" }}\n"),
                "outputs.url",
                2,
            ),
        ] {
            let e = err(&text);
            assert_eq!(
                (e.key(), e.line(), e.message()),
                (Some(key), Some(line), None),
                "{text}"
            );
            assert_eq!(
                e.to_string(),
                format!("line {line}, key `{key}`: {REDACTED}")
            );
        }
        // Syntax errors name the line and the grammar, never the input.
        for text in [
            format!("[outputs]\nurl = \"{SECRET}\\q\"\n"),
            format!("[outputs]\nurl = \"{SECRET}\n"),
            format!("[outputs]\nurl = {SECRET}\n"),
        ] {
            let e = err(&text);
            assert_eq!((e.key(), e.line()), (None, Some(2)), "{text}");
            assert!(!e.to_string().contains("T0KEN"), "{e}");
        }
        // Keys next to a secret are not secret: their errors keep the
        // message, so the redaction above is what hides the value.
        let e = err(&format!("public = \"{SECRET}\"\n"));
        assert!(e.to_string().contains("T0KEN"), "{e}");
        let e = err(&format!("[outputs]\nurl = 1\nname = \"{SECRET}\"\n"));
        assert!(e.to_string().contains("T0KEN"), "{e}");
        let e = parse::<Secrets>(&format!("[outputs]\nurl = \"{SECRET}\"\n"), &[]).unwrap_err();
        assert!(e.to_string().contains("T0KEN"), "{e}");
    }

    #[test]
    fn update_source_errors_never_quote_the_location() {
        for (text, key) in [
            ("updates = 'file:///srv/mirror-x'", "updates"),
            ("updates.base_url = 'file://mirror-x'", "updates.base_url"),
            (
                "[updates]\nbase_url = 'https://example.com/mirror-x?x'",
                "updates.base_url",
            ),
            (
                "updates = { base_url = ['file:///srv/mirror-x'] }",
                "updates.base_url",
            ),
            ("updates.repo = 'mirror-x/a/b'", "updates.repo"),
        ] {
            let error = parse_err(text);
            assert_eq!(error.key(), Some(key));
            assert_eq!(error.message(), None);
            assert!(!format!("{error} {error:?}").contains("mirror-x"));
        }
        for text in [
            "[updates]\nbase_url = 'file:///srv/mirror-x",
            "[updates]\nbase_url = { 'mirror-x' = 1, 'mirror-x' = 2 }",
        ] {
            let error = parse_err(text);
            assert_eq!((error.key(), error.line()), (None, Some(2)));
            assert!(!format!("{error} {error:?}").contains("mirror-x"));
        }
    }

    #[test]
    fn update_field_errors_keep_only_the_expected_type() {
        let bad_key = ValueError::InvalidPublicKey.to_string();
        for (text, key, line, reason) in [
            (
                "[updates]\nenabled = \"file:///srv/private-mirror\"",
                "updates.enabled",
                2,
                "expected a boolean",
            ),
            (
                "updates.auto_apply = '''file:///srv/private-mirror\nextra'''",
                "updates.auto_apply",
                1,
                "expected a boolean",
            ),
            (
                "updates = { channel = 'private-mirror' }",
                "updates.channel",
                1,
                "expected one of `stable`, `beta`",
            ),
            (
                "updates.public_keys = 'file:///srv/private-mirror'",
                "updates.public_keys",
                1,
                "expected a list of at most 2 minisign public keys",
            ),
            (
                "[updates]\npublic_keys = [\n'''private-mirror\nextra'''\n]",
                "updates.public_keys[0]",
                3,
                bad_key.as_str(),
            ),
        ] {
            let error = parse_err(text);
            assert_eq!((error.key(), error.line()), (Some(key), Some(line)));
            assert_eq!(error.message(), Some(reason));
            assert!(!format!("{error} {error:?}").contains("private-mirror"));
        }
        let error = parse_err("[updates]\npublic_keys = ['''private-mirror\nextra");
        assert!(error.line().is_some());
        assert_eq!(error.message(), Some("invalid TOML syntax"));
        assert!(!format!("{error} {error:?}").contains("private-mirror"));
    }

    #[test]
    fn error_text_is_bounded() {
        let long_key = "k".repeat(10_000);
        let e = parse_err(&format!("[agent]\n{long_key} = 1\n"));
        assert!(e.key().unwrap().len() <= NAME_MAX_BYTES, "{e}");
        assert!(e.key().unwrap().ends_with('…'));
        assert!(e.message().unwrap().len() <= MESSAGE_MAX_BYTES, "{e}");
        let long_value = "v".repeat(60_000);
        let e = parse_err(&format!("[pipeline]\nqueue_capacity = \"{long_value}\"\n"));
        assert!(e.message().unwrap().len() <= MESSAGE_MAX_BYTES, "{e}");
        assert_eq!(bounded("abc", 3).as_ref(), "abc");
        assert_eq!(bounded("abcd", 3).as_ref(), "…");
        assert_eq!(bounded("abcdé", 6).as_ref(), "abcdé");
        assert_eq!(bounded("abcdéf", 6).as_ref(), "abc…");
        assert_eq!(bounded("a\nb", 10).as_ref(), "a\\nb");
        // The cut falls inside a character: back to its start.
        assert_eq!(bounded("€€€", 7).as_ref(), "€…");
        assert_eq!(bounded("a€€€", 8).as_ref(), "a€…");
    }

    /// A stand-in for sections with lists and tables of tables (none
    /// exist yet), parsed by the same function as [`Config`].
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Nested {
        #[serde(default)]
        items: Vec<Item>,
        #[serde(default)]
        named: std::collections::BTreeMap<String, Item>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Item {
        #[serde(default)]
        x: u32,
    }

    #[test]
    fn errors_inside_lists_name_the_index() {
        let (ok, _) = parse::<Nested>("items = [{ x = 1 }]\n[named.a]\nx = 2\n", &[]).unwrap();
        assert_eq!((ok.items.len(), ok.items[0].x, ok.named["a"].x), (1, 1, 2));
        let err = |text: &str| parse::<Nested>(text, &[]).unwrap_err();
        for (text, line) in [
            ("items = [{ x = 1 }, { x = 1, y = 2 }]\n", 1),
            ("[[items]]\nx = 1\n[[items]]\nx = 1\ny = 2\n", 5),
        ] {
            let e = err(text);
            assert_eq!(
                (e.key(), e.line()),
                (Some("items[1].y"), Some(line)),
                "{text}"
            );
        }
        let e = err("items = [{ x = 1 }, { x = 1 }, { x = \"a\" }]\n");
        assert_eq!(e.key(), Some("items[2].x"));
    }

    #[test]
    fn a_key_path_cut_at_the_limit_is_marked() {
        // `named.<k>` is exactly NAME_MAX_BYTES long; the error is one key
        // deeper, so the path is cut and says so.
        let k = "k".repeat(NAME_MAX_BYTES - "named.".len());
        let e = parse::<Nested>(&format!("[named.{k}]\nbogus = 1\n"), &[]).unwrap_err();
        let key = e.key().unwrap();
        assert!(key.len() <= NAME_MAX_BYTES, "{key}");
        assert!(key.starts_with("named.kkk") && key.ends_with('…'), "{key}");
        let k = "k".repeat(NAME_MAX_BYTES - "named..bogus".len());
        let e = parse::<Nested>(&format!("[named.{k}]\nbogus = 1\n"), &[]).unwrap_err();
        assert_eq!(e.key(), Some(format!("named.{k}.bogus").as_str()));
    }

    #[test]
    fn defaults_are_the_documented_values_and_valid() {
        let config = Config::default();
        let agent = config.agent();
        assert_eq!(agent.state_dir.as_str(), "/var/lib/syte");
        assert_eq!(agent.log_level, LogLevel::Info);
        assert!(!agent.udp_monitor && !agent.dns_queries);
        assert!(!agent.network_monitor && !agent.network_accounting && !agent.network_detection);
        assert!(!agent.network_auth && !agent.network_packets && !agent.network_baselines);
        assert!(!agent.scan_downloads && !agent.watch_user_persistence);
        let store = config.store();
        assert_eq!(store.retention_ms.get(), 90 * 86_400_000);
        assert_eq!(store.audit_retention_ms.get(), 365 * 86_400_000);
        assert_eq!(store.max_bytes.get(), 256 * 1024 * 1024);
        assert_eq!(store.network_history_ms.get(), 0);
        assert_eq!(config.pipeline().queue_capacity.get(), 16384);
        assert_eq!(config.pipeline().queue_bytes.get(), 24 * 1024 * 1024);
        let control = config.control();
        assert_eq!(control.socket_path.path().as_str(), "/run/syte/ctl.sock");
        assert_eq!(control.admin_group.as_str(), "syte");
        assert_eq!(control.client_buffer_bytes.get(), 2 * 1024 * 1024);
        assert_eq!(config.response().mode, Mode::Audit);
        assert!(config.response().pre_exec_list.is_empty());
        assert_eq!(config.response().pre_exec_timeout_ms, 100);
        assert_eq!(config.response().pre_exec_max_bytes, 64 << 20);
        let rules = config.rules();
        assert_eq!(rules.packaged_dir.as_str(), "/usr/share/syte/rules");
        assert_eq!(rules.local_dir.as_str(), "/etc/syte/rules.d");
        assert_eq!(CONFIG_PATH, "/etc/syte/agent.toml");
        let updates = config.updates();
        assert!(!updates.enabled && !updates.auto_apply);
        assert_eq!(updates.channel, Channel::Stable);
        assert_eq!(updates.repo.as_str(), "tifuck/Syte");
        assert_eq!(updates.base_url.get(), None);
        assert!(updates.public_keys.keys().is_empty());
        assert_eq!(
            RepoName::new(updates.repo.as_str()).as_ref(),
            Ok(&updates.repo)
        );

        for path in [
            &agent.state_dir,
            control.socket_path.path(),
            &rules.packaged_dir,
            &rules.local_dir,
        ] {
            assert_eq!(AbsPath::new(path.as_str()).as_ref(), Ok(path));
        }
        let socket = control.socket_path.path().as_str();
        assert_eq!(SocketPath::new(socket).as_ref(), Ok(&control.socket_path));
        let group = control.admin_group.as_str();
        assert_eq!(GroupName::new(group).as_ref(), Ok(&control.admin_group));
    }

    #[test]
    fn log_levels_have_the_documented_names() {
        let names: Vec<_> = LogLevel::ALL.iter().map(|l| l.as_str()).collect();
        assert_eq!(names, ["error", "warn", "info", "debug", "trace"]);
        assert_eq!(LogLevel::default(), LogLevel::Info);
    }

    #[test]
    fn paths_follow_the_rules() {
        let max = "/".repeat(AbsPath::MAX_BYTES);
        for good in [
            "/",
            "/var/lib/x",
            "/a/./b",
            "/a//b/",
            "/a/..b/c..",
            max.as_str(),
        ] {
            assert_eq!(
                AbsPath::new(good).map(|p| p.to_string()),
                Ok(good.to_owned())
            );
        }
        let long = "/".repeat(AbsPath::MAX_BYTES + 1);
        for (bad, err) in [
            ("", ValueError::Empty),
            ("var/lib/x", ValueError::Relative),
            ("./x", ValueError::Relative),
            ("~/x", ValueError::Relative),
            ("/var/../etc", ValueError::ParentComponent),
            ("/..", ValueError::ParentComponent),
            ("/var/lib/..", ValueError::ParentComponent),
            ("/var\0/x", ValueError::ControlCharacter),
            ("/var/x\n", ValueError::ControlCharacter),
            ("/var/\u{1b}[31m", ValueError::ControlCharacter),
            (long.as_str(), ValueError::TooLong { max: 4095 }),
        ] {
            assert_eq!(AbsPath::new(bad), Err(err), "{bad:?}");
        }
        let socket = format!("/{}", "s".repeat(SOCKET_PATH_MAX_BYTES - 1));
        assert!(SocketPath::new(&socket).is_ok());
        assert_eq!(
            SocketPath::new(&format!("{socket}s")),
            Err(ValueError::TooLong { max: 107 })
        );
        assert_eq!(SocketPath::new("run/x.sock"), Err(ValueError::Relative));
    }

    #[test]
    fn group_names_follow_the_rules() {
        let max = "g".repeat(GROUP_NAME_MAX_BYTES);
        for good in ["wheel", "_admin", "Adm-1.x_y", "a", max.as_str()] {
            assert_eq!(
                GroupName::new(good).map(|g| g.to_string()),
                Ok(good.to_owned())
            );
        }
        assert_eq!(GroupName::new(""), Err(ValueError::Empty));
        let long = "g".repeat(GROUP_NAME_MAX_BYTES + 1);
        for bad in [
            "1000",
            "-g",
            ".x",
            "a b",
            "a:b",
            "a/b",
            "é",
            "a\0",
            long.as_str(),
        ] {
            assert_eq!(
                GroupName::new(bad),
                Err(ValueError::InvalidGroupName),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn ranged_integers_check_their_bounds() {
        assert_eq!(QueueCapacity::new(1024).map(QueueCapacity::get), Ok(1024));
        assert_eq!(
            QueueCapacity::new(262_144).map(QueueCapacity::get),
            Ok(262_144)
        );
        let range = ValueError::OutOfRange {
            min: 1024,
            max: 262_144,
        };
        assert_eq!(QueueCapacity::new(1023), Err(range));
        assert_eq!(QueueCapacity::new(262_145), Err(range));
        assert_eq!(QueueCapacity::default(), QueueCapacity::DEFAULT);
        assert_eq!(QueueBytes::new(4 << 20).map(QueueBytes::get), Ok(4 << 20));
        assert_eq!(
            QueueBytes::new(256 << 20).map(QueueBytes::get),
            Ok(256 << 20)
        );
        let range = ValueError::OutOfRange {
            min: 4 << 20,
            max: 256 << 20,
        };
        assert_eq!(QueueBytes::new((4 << 20) - 1), Err(range));
        assert_eq!(QueueBytes::new((256 << 20) + 1), Err(range));
        assert_eq!(QueueBytes::default().get(), 24 << 20);
        assert!(ClientBufferBytes::new(1 << 20).is_ok());
        assert!(ClientBufferBytes::new(16 << 20).is_ok());
        assert!(ClientBufferBytes::new((1 << 20) - 1).is_err());
        assert!(ClientBufferBytes::new((16 << 20) + 1).is_err());
        assert_eq!(
            u64::from(ClientBufferBytes::MIN),
            crate::limits::LINE_MAX_BYTES as u64
        );
    }

    #[test]
    fn integers_are_checked_at_their_bounds() {
        for (section, key, min, max) in [
            ("store", "retention_ms", 86_400_000_i64, 315_360_000_000_i64),
            ("store", "audit_retention_ms", 86_400_000, 315_360_000_000),
            ("store", "max_bytes", 16 << 20, 64 << 30),
            ("pipeline", "queue_capacity", 1024, 262_144),
            ("pipeline", "queue_bytes", 4 << 20, 256 << 20),
            ("control", "client_buffer_bytes", 1 << 20, 16 << 20),
            ("response", "pre_exec_timeout_ms", 0, 250),
            ("response", "pre_exec_max_bytes", 1, 64 << 20),
        ] {
            let text = |value: i64| format!("[{section}]\n{key} = {value}\n");
            let path = format!("{section}.{key}");
            for good in [min, min + 1, max - 1, max] {
                parse_ok(&text(good));
            }
            let range = format!("out of range: expected {min} to {max}");
            if min > 0 {
                check_err(&text(0), Some(&path), 2, &range);
                check_err(&text(min - 1), Some(&path), 2, &range);
            }
            for bad in [max + 1, i64::MAX] {
                check_err(&text(bad), Some(&path), 2, &range);
            }
            for negative in [-1, i64::MIN] {
                check_err(&text(negative), Some(&path), 2, "must not be negative");
            }
        }
        let config = parse_ok(
            "[pipeline]\nqueue_capacity = 262144\n[control]\nclient_buffer_bytes = 1048576\n",
        );
        assert_eq!(
            config.pipeline().queue_capacity,
            QueueCapacity::new(262_144).unwrap()
        );
        assert_eq!(config.control().client_buffer_bytes.get(), 1 << 20);
    }

    #[test]
    fn pre_exec_list_is_empty_or_one_exact_local_id() {
        let text = |id: &str| format!("[response]\npre_exec_list = '{id}'\n");
        let longest = format!("local-{}", "a".repeat(42));
        for id in ["", "local-0", "local-a--b", &longest] {
            assert_eq!(parse_ok(&text(id)).response().pre_exec_list, id);
        }
        for id in [
            "local-",
            "local-a-",
            "local-A",
            "local-x_y",
            "local-ä",
            "demo",
            "local-*.ioc.txt",
            "local-a/b",
            "local-a,local-b",
            "local-a ",
            &format!("{longest}b"),
        ] {
            check_err(&text(id), Some("response.pre_exec_list"), 2, "`local-`");
        }
    }

    #[test]
    fn paths_are_checked_in_every_path_key() {
        for (section, key, max) in [
            ("agent", "state_dir", AbsPath::MAX_BYTES),
            ("control", "socket_path", SOCKET_PATH_MAX_BYTES),
            ("rules", "packaged_dir", AbsPath::MAX_BYTES),
            ("rules", "local_dir", AbsPath::MAX_BYTES),
        ] {
            let text = |value: &str| format!("[{section}]\n{key} = \"{value}\"\n");
            let path = format!("{section}.{key}");
            let longest = format!("/x/{}", "a".repeat(max - 3));
            parse_ok(&text(&longest));
            parse_ok(&text("/srv/other/./place/"));
            let too_long = format!("{longest}a");
            for (value, message) in [
                ("", "must not be empty"),
                ("relative/path", "must be an absolute path"),
                ("./x", "must be an absolute path"),
                ("/srv/../etc/shadow", "must not contain a `..` component"),
                ("/srv/x/..", "must not contain a `..` component"),
                ("/srv/x\\u0000y", "must not contain control characters"),
                ("/srv/x\\ny", "must not contain control characters"),
                (too_long.as_str(), &format!("longer than {max} bytes")),
            ] {
                check_err(&text(value), Some(&path), 2, message);
            }
        }
    }

    #[test]
    fn the_admin_group_is_checked() {
        let text = |value: &str| format!("[control]\nadmin_group = \"{value}\"\n");
        let longest = "g".repeat(GROUP_NAME_MAX_BYTES);
        let config = parse_ok(&text(&longest));
        assert_eq!(config.control().admin_group.as_str(), longest);
        let too_long = format!("{longest}g");
        check_err(
            &text(""),
            Some("control.admin_group"),
            2,
            "must not be empty",
        );
        for bad in [
            too_long.as_str(),
            "0",
            "-wheel",
            "wheel adm",
            "wh:eel",
            "wheel\\n",
        ] {
            check_err(
                &text(bad),
                Some("control.admin_group"),
                2,
                "not a group name",
            );
        }
    }

    #[test]
    fn paths_with_different_owners_must_not_overlap() {
        for (text, key, line, other) in [
            (
                "[agent]\nstate_dir = \"/etc/syte\"",
                "agent.state_dir",
                2,
                "rules.local_dir",
            ),
            (
                "[agent]\nstate_dir = \"/\"",
                "agent.state_dir",
                2,
                "control.socket_path",
            ),
            (
                "[rules]\nlocal_dir = \"/var/lib/syte/rules\"",
                "rules.local_dir",
                2,
                "agent.state_dir",
            ),
            (
                "[control]\nsocket_path = \"/var/lib/syte/ctl.sock\"",
                "control.socket_path",
                2,
                "agent.state_dir",
            ),
            (
                "[rules]\nlocal_dir = \"/usr/share/syte/rules/\"",
                "rules.local_dir",
                2,
                "rules.packaged_dir",
            ),
            (
                "[agent]\nstate_dir = \"/srv/x\"\n[rules]\npackaged_dir = \"/srv/./x\"",
                "rules.packaged_dir",
                4,
                "agent.state_dir",
            ),
            (
                "[rules]\npackaged_dir = \"/srv/x/y\"\n[agent]\nstate_dir = \"/srv/x\"",
                "rules.packaged_dir",
                2,
                "agent.state_dir",
            ),
        ] {
            check_err(text, Some(key), line, &format!("`{other}`"));
        }
        // Components, not text: a common text prefix is no overlap.
        parse_ok("[agent]\nstate_dir = \"/var/lib/syte2\"");
        parse_ok("[control]\nsocket_path = \"/var/lib/syte.sock\"");
        assert_eq!(Config::default().overlap(), None);
        assert_eq!(parse_ok(ALL_SET).overlap(), None);
    }

    /// Parses `text` within a time bound and checks the error is small.
    fn hostile(text: &str) {
        let start = std::time::Instant::now();
        let result = Config::from_toml_str(text);
        let elapsed = start.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        if let Err(e) = result {
            assert!(e.to_string().len() < 1024, "{e}");
            assert!(!e.to_string().chars().any(char::is_control), "{e}");
        }
    }

    #[test]
    fn hostile_documents_return_errors_quickly() {
        let fill = |unit: &str| unit.repeat(CONFIG_MAX_BYTES / unit.len() - 16);
        let documents = [
            format!("a = {}", fill("[")),
            format!("a = {}", fill("{a=")),
            format!("[agent]\nstate_dir = {}", fill("[")),
            format!("{}a = 1", fill("a.")),
            format!("[{}a]", fill("a.")),
            format!("[[{}a]]", fill("a.")),
            fill("[[x]]\n"),
            fill("[agent]\n"),
            fill("\"\\u0000\" = 1\n"),
            format!("[agent]\nstate_dir = \"/{}\"", fill("a")),
            format!("[agent]\nstate_dir = \"\"\"{}\"\"\"", fill("\\n")),
            format!("[agent]\n{}", fill("k = 1\n")),
            format!("{}{}", "a = [".repeat(70), "]".repeat(70)),
            format!(
                "[agent]\nstate_dir = {}{}",
                "{a = ".repeat(70),
                "}".repeat(70)
            ),
            format!("{}\n", "x".repeat(CONFIG_MAX_BYTES)),
            "\u{feff}[agent]\n".to_owned(),
            "\u{0}".to_owned(),
            "\r".to_owned(),
            "[agent]\r\nlog_level = \"info\"\r\n".to_owned(),
        ];
        for text in &documents {
            hostile(text);
        }
        // Pseudo-random text from a fixed seed: ASCII, TOML punctuation and
        // other Unicode.
        let alphabet: Vec<char> = "[]{}=.,\"'#\n \\abc019_-+:tfe\u{7f}\u{1b}é\u{2028}\u{10ffff}"
            .chars()
            .collect();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..64 {
            let text: String = (0..4096)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    alphabet[usize::try_from(seed % alphabet.len() as u64).unwrap()]
                })
                .collect();
            hostile(&text);
        }
        let mib = "\u{1b}[\"{".repeat(1 << 18);
        assert_eq!(parse_err(&mib).to_string(), "larger than 65536 bytes");
    }

    /// The default configuration file the packages install.
    const PACKAGED: &str = include_str!("../../../packaging/agent.toml");

    /// The packaged file's sections and commented-out keys, in file order,
    /// after checking that every line has one of the allowed forms.
    fn packaged_keys() -> Vec<(String, String)> {
        let mut section = String::new();
        let mut keys = Vec::new();
        let mut comment_before = false;
        for (n, line) in PACKAGED.lines().enumerate() {
            let n = n + 1;
            if line.is_empty() || line == "#" || line.starts_with("# ") {
                comment_before = line.starts_with("# ");
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.to_owned();
            } else if let Some((key, _)) = line.strip_prefix('#').and_then(|l| l.split_once(" = "))
            {
                assert!(!section.is_empty(), "line {n}: key before any section");
                assert!(comment_before, "line {n}: key without a comment line");
                keys.push((section.clone(), key.to_owned()));
            } else {
                panic!("line {n}: not a comment, a section or a commented-out key: {line:?}");
            }
            comment_before = false;
        }
        keys
    }

    #[test]
    fn the_packaged_file_is_the_defaults() {
        assert!(PACKAGED.len() <= CONFIG_MAX_BYTES);
        assert_eq!(parse_ok(PACKAGED), Config::default());
        // Every value shown is the default.
        let uncommented: String = PACKAGED
            .lines()
            .map(|line| match line.strip_prefix('#') {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_lowercase()) => rest,
                _ => line,
            })
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(uncommented, PACKAGED);
        assert_eq!(parse_ok(&uncommented), Config::default(), "{uncommented}");
    }

    #[test]
    fn the_packaged_file_lists_every_key_in_order() {
        let documented = packaged_keys();
        let known: Vec<(String, String)> = schema()
            .into_iter()
            .flat_map(|(section, keys)| {
                keys.iter()
                    .map(move |k| (section.to_owned(), (*k).to_owned()))
            })
            .collect();
        assert_eq!(documented, known);
        let headers: Vec<&str> = PACKAGED
            .lines()
            .filter_map(|l| l.strip_prefix('[').and_then(|l| l.strip_suffix(']')))
            .collect();
        let sections: Vec<&str> = schema().into_iter().map(|(s, _)| s).collect();
        assert_eq!(headers, sections);
    }

    /// Every key as a dotted path, in file order, from the types.
    fn dotted_keys() -> Vec<String> {
        schema()
            .into_iter()
            .flat_map(|(section, keys)| keys.iter().map(move |k| format!("{section}.{k}")))
            .collect()
    }

    #[test]
    fn every_key_has_exactly_one_reload_rule() {
        let rows: Vec<String> = RELOAD.iter().map(|row| row.key.to_owned()).collect();
        assert_eq!(rows, dotted_keys());
        assert!(RELOAD.iter().all(|row| !row.reason.is_empty()));
        let values: Vec<String> = Config::default()
            .values()
            .iter()
            .map(|(key, _)| (*key).to_owned())
            .collect();
        assert_eq!(values, dotted_keys());
        assert_eq!(Config::reload_of("agent.log_level"), Some(Reload::Applied));
        assert_eq!(
            Config::reload_of("pipeline.queue_capacity"),
            Some(Reload::Restart)
        );
        assert_eq!(Config::reload_of("agent"), None);
        assert_eq!(Config::reload_of("bogus.key"), None);
    }

    #[test]
    fn the_reload_classification_is_the_decided_one() {
        let applied: Vec<&str> = RELOAD
            .iter()
            .filter(|row| row.reload == Reload::Applied)
            .map(|row| row.key)
            .collect();
        assert_eq!(
            applied,
            [
                "agent.log_level",
                "control.client_buffer_bytes",
                "response.mode",
                "response.pre_exec_list",
                "response.pre_exec_timeout_ms",
                "response.pre_exec_max_bytes",
                "rules.packaged_dir",
                "rules.local_dir",
                "updates.enabled",
                "updates.auto_apply",
                "updates.channel",
                "updates.repo",
                "updates.base_url",
                "updates.public_keys",
            ]
        );
    }

    #[test]
    fn update_keys_are_bounded() {
        let key = "RWRURVNUT05MWQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
        let three = format!("[updates]\npublic_keys = [\"{key}\", \"{key}\", \"{key}\"]\n");
        check_err(&three, Some("updates.public_keys"), 2, "more than 2 items");
        let none = parse_ok("[updates]\npublic_keys = []\n");
        assert!(none.updates().public_keys.keys().is_empty());
        for good in [
            "https://example.com",
            "https://mirror.example.com:8443/a/b-1.2/",
            "file:///srv/mirror",
        ] {
            assert!(BaseUrl::new(good).is_ok(), "{good}");
        }
        for bad in [
            "https://",
            "https:///x",
            "file://host/x",
            "file:///",
            "https://example.com/?q=1",
            "https://example.com/#x",
            "https://example.com/../x",
            "https://example.com/\"x",
            "ftp://example.com",
        ] {
            assert_eq!(BaseUrl::new(bad), Err(ValueError::InvalidUrl), "{bad}");
        }
        assert!(BaseUrl::new(&format!("https://{}", "a".repeat(504))).is_ok());
        assert!(BaseUrl::new(&format!("https://{}", "a".repeat(505))).is_err());
        for bad in ["", "/", "a/", "/b", ".a/b", "a/.b", "a b/c", "a/b/c"] {
            assert_eq!(RepoName::new(bad), Err(ValueError::InvalidRepo), "{bad}");
        }
    }

    #[test]
    fn a_reload_takes_exactly_the_reloadable_keys_from_the_file() {
        let running = Config::default();
        for line in ALL_SET.lines().filter(|l| l.contains(" = ")) {
            let (section, _) = schema()
                .into_iter()
                .find(|(_, keys)| keys.iter().any(|k| line.starts_with(&format!("{k} = "))))
                .unwrap();
            let (running, file) = single_change(section, line);
            let key = format!("{section}.{}", line.split(" = ").next().unwrap());
            // Compare the real values first, then check the public report.
            let mut changes = running.changes_with(&file, &[]);
            assert_eq!(changes.len(), 1, "{line}: {changes:?}");
            assert_eq!(changes[0].key, key);
            assert_ne!(changes[0].old, changes[0].new);
            if matches!(key.as_str(), "updates.base_url" | "updates.repo") {
                changes[0].old = SECRET_VALUE.to_owned();
                changes[0].new = SECRET_VALUE.to_owned();
            }
            assert_eq!(running.changes(&file), changes);
            let next = running.reloaded(&file).unwrap();
            match Config::reload_of(&key).unwrap() {
                Reload::Applied => {
                    assert_eq!(changes[0].reload, Reload::Applied);
                    assert_eq!(next, file, "{line}");
                }
                Reload::Restart => {
                    assert_eq!(changes[0].reload, Reload::Restart);
                    assert_eq!(next, running, "{line}");
                }
            }
        }

        let file = parse_ok(ALL_SET);
        let next = running.reloaded(&file).unwrap();
        assert_eq!(next.agent().log_level, LogLevel::Debug);
        assert_eq!(next.control().client_buffer_bytes.get(), 8 << 20);
        assert_eq!(next.response().mode, Mode::Protect);
        assert_eq!(next.response(), file.response());
        let reset = next.reloaded(&running).unwrap();
        assert_eq!(reset.response(), running.response());
        assert_eq!(next.rules(), file.rules());
        assert_eq!(next.agent().state_dir, running.agent().state_dir);
        assert_eq!(next.store(), running.store());
        assert_eq!(next.pipeline(), running.pipeline());
        assert_eq!(next.control().socket_path, running.control().socket_path);
        assert_eq!(next.control().admin_group, running.control().admin_group);
        // A reload of the same file changes nothing.
        assert_eq!(running.reloaded(&running).unwrap(), running);
        assert_eq!(running.changes(&running), []);
    }

    #[test]
    fn changes_show_both_values_in_file_order() {
        let changes = Config::default().changes(&parse_ok(ALL_SET));
        let keys: Vec<&str> = changes.iter().map(|c| c.key).collect();
        assert_eq!(keys, RELOAD.iter().map(|r| r.key).collect::<Vec<_>>());
        let find = |key: &str| changes.iter().find(|c| c.key == key).unwrap().clone();
        assert_eq!(
            find("agent.log_level"),
            Change {
                key: "agent.log_level",
                reload: Reload::Applied,
                old: "info".to_owned(),
                new: "debug".to_owned(),
            }
        );
        assert_eq!(
            find("pipeline.queue_capacity"),
            Change {
                key: "pipeline.queue_capacity",
                reload: Reload::Restart,
                old: "16384".to_owned(),
                new: "4096".to_owned(),
            }
        );
        for (key, old, new) in [
            ("response.pre_exec_list", "", "local-demo-1"),
            ("response.pre_exec_timeout_ms", "100", "0"),
            ("response.pre_exec_max_bytes", "67108864", "1048576"),
        ] {
            let change = find(key);
            assert_eq!((change.old.as_str(), change.new.as_str()), (old, new));
        }
        let socket = find("control.socket_path");
        assert_eq!(
            (socket.old.as_str(), socket.new.as_str()),
            ("/run/syte/ctl.sock", "/run/am/ctl.sock")
        );
    }

    #[test]
    fn changes_never_show_the_value_of_a_secret_key() {
        let running = Config::default();
        let file = parse_ok("[agent]\nlog_level = \"debug\"\n[response]\nmode = \"off\"\n");
        for secrets in [&["agent.log_level"][..], &["agent"][..]] {
            let changes = running.changes_with(&file, secrets);
            assert_eq!(changes.len(), 2);
            assert_eq!(changes[0].key, "agent.log_level");
            assert_eq!(changes[0].old, SECRET_VALUE);
            assert_eq!(changes[0].new, SECRET_VALUE);
            assert!(!format!("{changes:?}").contains("debug"), "{changes:?}");
            assert_eq!(
                (changes[1].old.as_str(), changes[1].new.as_str()),
                ("audit", "off")
            );
        }
        let shown = running.changes_with(&file, &["agent.state_dir"]);
        assert_eq!(shown[0].new, "debug");
    }

    #[test]
    fn a_reloaded_path_must_not_overlap_a_running_restart_only_path() {
        let running = Config::default();
        // Valid alone: the file moves the state directory away, but the
        // state directory changes only on restart.
        let file = parse_ok(
            "[agent]\nstate_dir = \"/srv/state\"\n[rules]\nlocal_dir = \"/var/lib/syte/rules\"\n",
        );
        let e = running.reloaded(&file).unwrap_err();
        assert_eq!((e.key(), e.line()), (Some("rules.local_dir"), None));
        let text = e.to_string();
        assert!(
            text.starts_with("key `rules.local_dir`: must not be"),
            "{text}"
        );
        assert!(
            text.contains("`agent.state_dir` keeps its running value"),
            "{text}"
        );
        let file = parse_ok(
            "[control]\nsocket_path = \"/run/am/ctl.sock\"\n[rules]\npackaged_dir = \"/run/syte\"\n",
        );
        let e = running.reloaded(&file).unwrap_err();
        assert_eq!(e.key(), Some("rules.packaged_dir"));
        assert!(e.to_string().contains("`control.socket_path`"), "{e}");
    }
}
