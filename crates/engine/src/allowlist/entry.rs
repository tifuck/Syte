//! One allowlist entry: its scope, its value in the one byte form of
//! ALLOWLISTS.md section 3, and whether it matches an alert (section 4).

use std::fmt;

use antimalware_common::limits::{NAME_MAX_BYTES, PATH_MAX_BYTES};
use antimalware_common::{
    Alert, FileEvidence, PathText, ProcessEvidence, Sha256, UserId, WallTime,
};

use crate::alert::AGENT_RULE_PREFIX;
use crate::allowlist::{DIRECTORY_COMPONENTS_MIN, LINEAGE_MAX, LINEAGE_MIN, VALUE_MAX_BYTES};

/// Longest rule id an entry names, in bytes: the alert's rule id limit.
pub const RULE_ID_MAX_BYTES: usize = NAME_MAX_BYTES;

/// What an entry allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// An executable or file path, or a directory.
    Path,
    /// File content by SHA-256.
    Hash,
    /// A chain of executables ending with the alert's process.
    Lineage,
    /// A user id.
    User,
    /// A rule id.
    Rule,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 5] = [
        Self::Path,
        Self::Hash,
        Self::Lineage,
        Self::User,
        Self::Rule,
    ];

    /// The name the store and `ctl` use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Hash => "hash",
            Self::Lineage => "lineage",
            Self::User => "user",
            Self::Rule => "rule",
        }
    }

    /// The scope with this name, exactly.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scope| scope.as_str() == name)
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an entry is refused. No variant carries the value: it is hostile
/// input and may be long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryError {
    /// The scope is not one of [`Scope::ALL`].
    UnknownScope,
    /// The value or a part of it is over its byte limit.
    TooLong,
    /// A path does not start with `/`.
    NotAbsolute,
    /// A path has a NUL byte or an empty, `.` or `..` component, or ends
    /// with `/` where only an exact path is allowed.
    NotNormal,
    /// The path is `/` or a directory of fewer than
    /// [`DIRECTORY_COMPONENTS_MIN`] components.
    TooBroad,
    /// A hash is not 64 lowercase hex digits.
    BadHash,
    /// A user id is not a canonical decimal user id.
    BadUser,
    /// A user entry names the superuser.
    Superuser,
    /// A rule id is empty or has a byte outside printable ASCII or a space.
    BadRuleId,
    /// A rule id names an agent health alert (`agent:`).
    AgentRule,
    /// A lineage has fewer than [`LINEAGE_MIN`] or more than
    /// [`LINEAGE_MAX`] paths.
    LineageLength,
    /// An entry of scope `rule` also names a rule.
    RuleWithRuleScope,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownScope => "unknown scope",
            Self::TooLong => "value over its byte limit",
            Self::NotAbsolute => "path does not start with /",
            Self::NotNormal => "path has a NUL byte, an empty, . or .. component or a trailing /",
            Self::TooBroad => "path is / or a directory of fewer than two components",
            Self::BadHash => "hash is not 64 lowercase hex digits",
            Self::BadUser => "user is not a canonical decimal user id",
            Self::Superuser => "user is the superuser",
            Self::BadRuleId => "rule id is empty or not printable ASCII without space",
            Self::AgentRule => "rule id names an agent health alert",
            Self::LineageLength => "lineage needs 2 to 4 paths",
            Self::RuleWithRuleScope => "an entry of scope rule cannot also name a rule",
        })
    }
}

impl std::error::Error for EntryError {}

/// A validated value. Paths and rule ids keep their exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    /// An exact path, or a directory when it ends with `/`.
    Path(Box<[u8]>),
    /// A SHA-256 digest.
    Hash(Sha256),
    /// Executable paths, oldest first; the last is the alert's process.
    Lineage(Box<[Box<[u8]>]>),
    /// A user id, never the superuser.
    User(UserId),
    /// A rule id, never an `agent:` id.
    Rule(Box<[u8]>),
}

impl Value {
    /// Validates `bytes` as a value of `scope` (ALLOWLISTS.md section 3).
    pub fn parse(scope: Scope, bytes: &[u8]) -> Result<Self, EntryError> {
        if bytes.len() > VALUE_MAX_BYTES {
            return Err(EntryError::TooLong);
        }
        match scope {
            Scope::Path => path(bytes, true).map(Self::Path),
            Scope::Hash => hash(bytes).map(Self::Hash),
            Scope::Lineage => lineage(bytes).map(Self::Lineage),
            Scope::User => user(bytes).map(Self::User),
            Scope::Rule => rule_id(bytes).map(Self::Rule),
        }
    }

    /// The scope of this value.
    pub const fn scope(&self) -> Scope {
        match self {
            Self::Path(_) => Scope::Path,
            Self::Hash(_) => Scope::Hash,
            Self::Lineage(_) => Scope::Lineage,
            Self::User(_) => Scope::User,
            Self::Rule(_) => Scope::Rule,
        }
    }
}

/// An entry's id, as the store assigned it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(u64);

impl EntryId {
    /// Wraps a store id.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The store id.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// An allowlist entry as the engine matches it: id, value, optional rule
/// and expiry. Only [`Entry::parse`] builds one, so every entry is valid.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    id: EntryId,
    value: Value,
    rule: Option<Box<[u8]>>,
    expires: Option<WallTime>,
}

impl Entry {
    /// Validates an entry from its stored parts: the scope name, the value
    /// bytes, the rule it is narrowed to and its expiry.
    pub fn parse(
        id: EntryId,
        scope: &str,
        value: &[u8],
        rule: Option<&[u8]>,
        expires: Option<WallTime>,
    ) -> Result<Self, EntryError> {
        let scope = Scope::from_name(scope).ok_or(EntryError::UnknownScope)?;
        let value = Value::parse(scope, value)?;
        if rule.is_some() && scope == Scope::Rule {
            return Err(EntryError::RuleWithRuleScope);
        }
        let rule = rule.map(rule_id).transpose()?;
        Ok(Self {
            id,
            value,
            rule,
            expires,
        })
    }

    /// The id.
    pub const fn id(&self) -> EntryId {
        self.id
    }

    /// The value.
    pub const fn value(&self) -> &Value {
        &self.value
    }

    /// The rule the entry is narrowed to.
    pub fn rule(&self) -> Option<&[u8]> {
        self.rule.as_deref()
    }

    /// When the entry stops matching.
    pub const fn expires(&self) -> Option<WallTime> {
        self.expires
    }

    /// Whether the entry matches at `now`: no expiry, or `now` before it.
    /// At the expiry instant itself it no longer does.
    pub fn is_live(&self, now: WallTime) -> bool {
        self.expires.is_none_or(|expires| now < expires)
    }

    /// Whether the value and the rule match the alert (ALLOWLISTS.md
    /// section 4), ignoring expiry and the alerts that are never exempt.
    pub(crate) fn matches(&self, alert: &Alert) -> bool {
        if let Some(rule) = &self.rule
            && !text_is(&alert.rule_id, rule)
        {
            return false;
        }
        let evidence = &alert.evidence;
        match &self.value {
            Value::Path(path) => {
                let processes = evidence.processes.items();
                processes
                    .last()
                    .and_then(exe)
                    .is_some_and(|exe| path_matches(path, exe))
                    || every_file(alert, |file| {
                        clean(&file.path).is_some_and(|candidate| path_matches(path, candidate))
                    })
            }
            Value::Hash(digest) => every_file(alert, |file| file.sha256 == Some(*digest)),
            Value::Lineage(chain) => {
                let processes = evidence.processes.items();
                processes
                    .len()
                    .checked_sub(chain.len())
                    .and_then(|start| processes.get(start..))
                    .is_some_and(|tail| {
                        tail.iter()
                            .zip(chain.iter())
                            .all(|(process, want)| exe(process) == Some(&**want))
                    })
            }
            Value::User(id) => evidence.user.as_ref().and_then(|user| user.id) == Some(*id),
            Value::Rule(rule) => text_is(&alert.rule_id, rule),
        }
    }
}

/// Whether a text from the alert is exactly `bytes`, and complete.
fn text_is<const MAX: usize>(text: &antimalware_common::Text<MAX>, bytes: &[u8]) -> bool {
    !text.is_truncated() && text.as_bytes() == bytes
}

/// Whether the evidence has files, all of them, and `f` holds for each.
fn every_file(alert: &Alert, f: impl Fn(&FileEvidence) -> bool) -> bool {
    let files = &alert.evidence.files;
    !files.is_truncated() && !files.items().is_empty() && files.items().iter().all(f)
}

/// The process's executable path, if usable for matching.
fn exe(process: &ProcessEvidence) -> Option<&[u8]> {
    clean(process.snapshot.as_deref()?.exe.as_ref()?)
}

/// A path from the alert that may be compared: complete, absolute and
/// normal. Anything else never matches.
fn clean(path: &PathText) -> Option<&[u8]> {
    let bytes = path.as_bytes();
    let body = bytes.strip_prefix(b"/")?;
    (!path.is_truncated() && normal(body)).then_some(bytes)
}

/// Whether the components of `body` (a path without its leading `/`) are
/// all non-empty, not `.` or `..`, and free of NUL.
fn normal(body: &[u8]) -> bool {
    !body.contains(&0)
        && body
            .split(|&b| b == b'/')
            .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// An exact entry matches the same bytes; a directory entry every path
/// under it. A clean candidate never ends with `/`, so it is never equal to
/// a directory entry.
fn path_matches(entry: &[u8], path: &[u8]) -> bool {
    if entry.ends_with(b"/") {
        path.starts_with(entry)
    } else {
        path == entry
    }
}

/// A path value: exact, or with `directory` also a directory ending in `/`.
fn path(bytes: &[u8], directory: bool) -> Result<Box<[u8]>, EntryError> {
    if bytes.len() > PATH_MAX_BYTES {
        return Err(EntryError::TooLong);
    }
    let rest = bytes.strip_prefix(b"/").ok_or(EntryError::NotAbsolute)?;
    if rest.is_empty() {
        return Err(EntryError::TooBroad);
    }
    let (body, is_directory) = match rest.strip_suffix(b"/") {
        Some(body) if directory => (body, true),
        Some(_) => return Err(EntryError::NotNormal),
        None => (rest, false),
    };
    if !normal(body) {
        return Err(EntryError::NotNormal);
    }
    let components = body.split(|&b| b == b'/').count();
    if is_directory && components < DIRECTORY_COMPONENTS_MIN {
        return Err(EntryError::TooBroad);
    }
    Ok(bytes.into())
}

fn hash(bytes: &[u8]) -> Result<Sha256, EntryError> {
    let lower = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    if bytes.len() != 64 || !bytes.iter().all(lower) {
        return Err(EntryError::BadHash);
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(EntryError::BadHash)
}

fn lineage(bytes: &[u8]) -> Result<Box<[Box<[u8]>]>, EntryError> {
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if !(LINEAGE_MIN..=LINEAGE_MAX).contains(&parts.len()) {
        return Err(EntryError::LineageLength);
    }
    parts.into_iter().map(|part| path(part, false)).collect()
}

fn user(bytes: &[u8]) -> Result<UserId, EntryError> {
    let id: UserId = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(EntryError::BadUser)?;
    if id.is_superuser() {
        return Err(EntryError::Superuser);
    }
    Ok(id)
}

fn rule_id(bytes: &[u8]) -> Result<Box<[u8]>, EntryError> {
    if bytes.len() > RULE_ID_MAX_BYTES {
        return Err(EntryError::TooLong);
    }
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(EntryError::BadRuleId);
    }
    if bytes.starts_with(AGENT_RULE_PREFIX.as_bytes()) {
        return Err(EntryError::AgentRule);
    }
    Ok(bytes.into())
}
