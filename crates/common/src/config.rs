//! The agent configuration, `agent.toml` (OVERVIEW.md, configuration).
//!
//! [`Config::default`] is the configuration of an empty file. Every value
//! has a type that carries its rule, so a value that breaks it cannot be
//! built.

use std::borrow::Cow;
use std::fmt;
use std::path::Path;

use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};

use crate::limits::{GROUP_NAME_MAX_BYTES, PATH_MAX_BYTES, SOCKET_PATH_MAX_BYTES};
use crate::payload::closed_enum;
use crate::{Mode, ParseError};

/// The project's working name, the one place it is written: paths and the
/// admin group below derive from it. The rename (P0.1.3) changes this line.
macro_rules! name {
    () => {
        "antimalware"
    };
}

/// The project's working name, as used in paths and the default admin
/// group. The rename (P0.1.3) changes it in one place.
pub const NAME: &str = name!();

/// Where the configuration file is: `/etc/<name>/agent.toml`
/// (OVERVIEW.md, filesystem layout).
pub const CONFIG_PATH: &str = concat!("/etc/", name!(), "/agent.toml");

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

/// The agent configuration: one section per component. Built only by
/// [`Default`] and by parsing, so every value is valid.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "a TOML document")]
pub struct Config {
    agent: AgentConfig,
    pipeline: PipelineConfig,
    control: ControlConfig,
    response: ResponseConfig,
    rules: RulesConfig,
}

impl Config {
    /// The `[agent]` section.
    pub fn agent(&self) -> &AgentConfig {
        &self.agent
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
}

/// `[agent]`: the daemon as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "the [agent] table")]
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
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            state_dir: AbsPath::known(concat!("/var/lib/", name!())),
            log_level: LogLevel::default(),
        }
    }
}

/// `[pipeline]`: the event path from sensors to the engine (P1.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "the [pipeline] table")]
pub struct PipelineConfig {
    /// `queue_capacity`: [`QueueCapacity`], in events. Default 16384.
    pub queue_capacity: QueueCapacity,
}

/// `[control]`: the control socket (OVERVIEW.md, local IPC; P1.4.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "the [control] table")]
pub struct ControlConfig {
    /// `socket_path`: where the agent creates the socket (P1.4.4). Default
    /// `/run/<name>/ctl.sock`.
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
            socket_path: SocketPath(AbsPath::known(concat!("/run/", name!(), "/ctl.sock"))),
            admin_group: GroupName(Cow::Borrowed(name!())),
            client_buffer_bytes: ClientBufferBytes::default(),
        }
    }
}

/// `[response]`: what the agent does about alerts (RESPONSE.md).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "the [response] table")]
pub struct ResponseConfig {
    /// `mode`: the global response mode, `off`, `audit` or `protect`
    /// (RESPONSE.md, modes). Default `audit` (ADR-0006). Read by the
    /// response policy (P4.1.2) and reported by the agent.
    #[serde(deserialize_with = "mode")]
    pub mode: Mode,
}

/// `[rules]`: where detection content is loaded from (OVERVIEW.md,
/// filesystem layout).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, expecting = "the [rules] table")]
pub struct RulesConfig {
    /// `packaged_dir`: rule packs shipped with the package, lowest
    /// precedence. Default `/usr/share/<name>/rules`. Read by the rule
    /// loader (P3.1.2).
    pub packaged_dir: AbsPath,
    /// `local_dir`: local rule overrides and allowlists, highest
    /// precedence. Default `/etc/<name>/rules.d`. Read by the rule loader
    /// (P3.1.2).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_documented_values_and_valid() {
        let config = Config::default();
        let agent = config.agent();
        assert_eq!(agent.state_dir.as_str(), "/var/lib/antimalware");
        assert_eq!(agent.log_level, LogLevel::Info);
        assert_eq!(config.pipeline().queue_capacity.get(), 16384);
        let control = config.control();
        assert_eq!(
            control.socket_path.path().as_str(),
            "/run/antimalware/ctl.sock"
        );
        assert_eq!(control.admin_group.as_str(), "antimalware");
        assert_eq!(control.client_buffer_bytes.get(), 2 * 1024 * 1024);
        assert_eq!(config.response().mode, Mode::Audit);
        let rules = config.rules();
        assert_eq!(rules.packaged_dir.as_str(), "/usr/share/antimalware/rules");
        assert_eq!(rules.local_dir.as_str(), "/etc/antimalware/rules.d");
        assert_eq!(CONFIG_PATH, "/etc/antimalware/agent.toml");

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
        assert!(ClientBufferBytes::new(1 << 20).is_ok());
        assert!(ClientBufferBytes::new(16 << 20).is_ok());
        assert!(ClientBufferBytes::new((1 << 20) - 1).is_err());
        assert!(ClientBufferBytes::new((16 << 20) + 1).is_err());
        assert_eq!(
            u64::from(ClientBufferBytes::MIN),
            crate::limits::LINE_MAX_BYTES as u64
        );
    }
}
