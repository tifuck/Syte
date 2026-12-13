//! Versions: the agent's own version against a pack's `min_agent`
//! (PACKS.md 4.3), and the replace-or-refuse decision between packs
//! (PACKS.md 6.2).

use std::fmt;

use antimalware_common::Sha256;

/// A version core `MAJOR.MINOR.PATCH`: three decimal numbers without
/// leading zeros, each fitting in 64 bits.
pub(crate) fn parse_core(text: &str) -> Option<[u64; 3]> {
    let mut parts = text.split('.');
    let core = [
        parse_decimal(parts.next()?)?,
        parse_decimal(parts.next()?)?,
        parse_decimal(parts.next()?)?,
    ];
    parts.next().is_none().then_some(core)
}

/// A decimal number: `0`, or digits without a leading zero, fitting in
/// 64 bits.
pub(crate) fn parse_decimal(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let leading_zero = text.len() > 1 && text.starts_with('0');
    if digits && !leading_zero {
        text.parse().ok()
    } else {
        None
    }
}

/// The agent's own version, as `CARGO_PKG_VERSION` gives it:
/// `MAJOR.MINOR.PATCH`, optionally `-<pre-release>` and `+<build>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AgentVersion {
    core: [u64; 3],
    pre_release: bool,
}

impl AgentVersion {
    /// Parses a version. The build suffix is ignored; a pre-release suffix
    /// is remembered but not compared beyond its presence. Neither suffix
    /// may be empty.
    pub fn parse(text: &str) -> Option<Self> {
        let text = match text.split_once('+') {
            Some((_, "")) => return None,
            Some((version, _build)) => version,
            None => text,
        };
        let (core, pre_release) = match text.split_once('-') {
            Some((_, "")) => return None,
            Some((core, _pre)) => (core, true),
            None => (text, false),
        };
        Some(Self {
            core: parse_core(core)?,
            pre_release,
        })
    }

    /// The version of this build. The engine shares the workspace version
    /// with the agent, so this is the agent's version.
    pub fn current() -> Self {
        // Cargo only accepts semantic versions; a failure here would make
        // the agent read no pack, which is the safe side.
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self {
            core: [0, 0, 0],
            pre_release: true,
        })
    }

    /// `[MAJOR, MINOR, PATCH]`.
    pub const fn core(&self) -> [u64; 3] {
        self.core
    }

    /// Whether the version has a pre-release suffix.
    pub const fn is_pre_release(&self) -> bool {
        self.pre_release
    }

    /// Whether this agent reads a pack with `min_agent` `min` (PACKS.md
    /// 4.3): a greater core, or an equal core without a pre-release
    /// suffix.
    pub fn satisfies(&self, min: [u64; 3]) -> bool {
        self.core > min || (self.core == min && !self.pre_release)
    }
}

impl fmt::Display for AgentVersion {
    /// `MAJOR.MINOR.PATCH`, followed by ` (pre-release)` when it has a
    /// pre-release suffix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        if self.pre_release {
            f.write_str(" (pre-release)")?;
        }
        Ok(())
    }
}

/// Whether `text` is a pack id or channel: `^[a-z][a-z0-9-]{0,31}$`.
pub(crate) fn is_pack_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && text.len() <= 32
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// What identifies a pack for [`decide`]: its id, its version and the
/// SHA-256 of its manifest's exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackRecord {
    pack: Box<str>,
    version: u64,
    digest: Sha256,
}

impl PackRecord {
    /// A record, for example one the agent stored when it activated a
    /// pack. `None` when the id is not a pack id or the version is 0.
    /// A verified pack gives its own with
    /// [`VerifiedPack::record`](crate::pack::VerifiedPack::record).
    pub fn new(pack: &str, version: u64, digest: Sha256) -> Option<Self> {
        (is_pack_id(pack) && version > 0).then(|| Self {
            pack: pack.into(),
            version,
            digest,
        })
    }

    /// A record of a pack id and version that were already checked.
    pub(crate) fn from_parts(pack: &str, version: u64, digest: Sha256) -> Self {
        Self {
            pack: pack.into(),
            version,
            digest,
        }
    }

    /// The pack id.
    pub fn pack(&self) -> &str {
        &self.pack
    }

    /// The pack version.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The SHA-256 of the manifest.
    pub const fn digest(&self) -> Sha256 {
        self.digest
    }
}

/// Which case a caller of [`decide`] is in (PACKS.md 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// A pack from outside the agent's own history: the packaged pack, an
    /// updated pack found on disk, a fetched update. Never older.
    Install,
    /// Going back, after the active pack failed to load, to the pack the
    /// agent activated before it. `previous` is the record the agent
    /// stored then; only that exact pack passes.
    Rollback {
        /// The stored record of the previous pack.
        previous: &'a PackRecord,
    },
}

/// Why a candidate may not replace the active pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The candidate is another pack (another pack id).
    OtherPack,
    /// A rollback to a pack that is not exactly the stored previous one.
    NotThePrevious,
    /// The same version as the active pack with another manifest: two
    /// packs share a version.
    Conflict,
    /// An older version offered as an install.
    Older,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OtherPack => "another pack id",
            Self::NotThePrevious => "not the previous pack",
            Self::Conflict => "same version, different manifest",
            Self::Older => "older than the active pack",
        })
    }
}

/// What [`decide`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Activate the candidate.
    Replace,
    /// The candidate is the active pack: nothing to do.
    Same,
    /// Keep the active pack.
    Refuse(Refusal),
}

/// Whether `candidate` may replace `active` (PACKS.md 6.2). The rows of
/// the specification's table apply in order.
pub fn decide(
    active: Option<&PackRecord>,
    candidate: &PackRecord,
    request: Request<'_>,
) -> Decision {
    if let Some(active) = active
        && active.pack != candidate.pack
    {
        return Decision::Refuse(Refusal::OtherPack);
    }
    if let Request::Rollback { previous } = request
        && previous != candidate
    {
        return Decision::Refuse(Refusal::NotThePrevious);
    }
    let Some(active) = active else {
        return Decision::Replace;
    };
    if active.version == candidate.version {
        return if active.digest == candidate.digest {
            Decision::Same
        } else {
            Decision::Refuse(Refusal::Conflict)
        };
    }
    match request {
        Request::Install if candidate.version < active.version => Decision::Refuse(Refusal::Older),
        Request::Install | Request::Rollback { .. } => Decision::Replace,
    }
}
