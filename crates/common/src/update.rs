//! Release manifests of the portable bundles and their minisign
//! signatures (ADR-0012; `docs/architecture/UPDATES.md`). No I/O: bytes
//! in, a verified [`Manifest`] or an [`UpdateError`] out.
//!
//! # Order of checks
//!
//! 1. Sizes: the manifest at most [`MANIFEST_MAX_BYTES`], the signature at
//!    most [`SIGNATURE_MAX_BYTES`].
//! 2. The detached minisign Ed25519 signature (pre-hashed, the default of
//!    minisign 0.8 and later, or legacy, as `minisign -V` in
//!    `packaging/get-syte.sh` accepts) over the exact manifest bytes, with
//!    one of at most [`PUBLIC_KEYS_MAX`] trusted keys: the configured ones,
//!    or the built-in [`RELEASE_PUBLIC_KEY`] when none is configured
//!    ([`trusted_keys`]). No key: refused. Nothing of the manifest is read
//!    before this.
//! 3. The manifest text ([`MANIFEST_HEADER`], then `key: value` lines,
//!    every key exactly once, unknown keys refused).
//! 4. [`Manifest::assess`]: architecture, channel, minimum agent version
//!    and strictly newer version than the installed one.

use std::fmt;
use std::str::FromStr;

use crate::payload::closed_enum;
use crate::{ParseError, Sha256};

/// The first line of a release manifest.
pub const MANIFEST_HEADER: &str = "#syte-release-manifest 1";
/// Most bytes of a release manifest.
pub const MANIFEST_MAX_BYTES: usize = 64 << 10;
/// Most bytes of a minisign signature file.
pub const SIGNATURE_MAX_BYTES: usize = 4 << 10;
/// Most bytes of a bundle archive, as `packaging/get-syte.sh` allows.
pub const ARCHIVE_MAX_BYTES: u64 = 1 << 30;
/// Most trusted keys at once: the current one and, during a rotation, the
/// next (ADR-0012).
pub const PUBLIC_KEYS_MAX: usize = 2;
/// Most bytes of an archive file name.
pub const ARCHIVE_NAME_MAX_BYTES: usize = 128;
/// Most bytes of a release tag.
pub const TAG_MAX_BYTES: usize = 64;
/// The public key of the Syte release signing key (minisign Ed25519, key id
/// 5BA7CA55BA4FDB96), trusted when `updates.public_keys` is empty
/// (ADR-0012). `packaging/get-syte.sh` embeds the same key.
pub const RELEASE_PUBLIC_KEY: &str = "RWSW20+6VcqnW7CGuMiszYpKlpTtf1zNFXHzc7OozJr2eNJzb4krSDeY";

closed_enum! {
    /// A release channel.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    Channel {
        /// Releases for every host.
        #[default]
        Stable => "stable",
        /// Pre-releases for testing.
        Beta => "beta",
    }
}

closed_enum! {
    /// A machine architecture, as `uname -m` names it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Arch {
        /// 64-bit x86.
        X86_64 => "x86_64",
        /// 64-bit ARM.
        Aarch64 => "aarch64",
    }
}

impl Arch {
    /// The architecture this program was built for, if supported.
    pub fn current() -> Option<Self> {
        Self::from_name(std::env::consts::ARCH).ok()
    }
}

/// A release version: `MAJOR.MINOR.PATCH`, decimal without leading zeros
/// (as `install.sh` accepts them). Ordered numerically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    /// A version from its parts.
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl FromStr for Version {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let part = |p: &str| {
            let canonical = !p.is_empty()
                && p.len() <= 19
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'));
            canonical
                .then(|| p.parse::<u64>().ok())
                .flatten()
                .ok_or(ParseError::InvalidDecimal)
        };
        let mut parts = s.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseError::InvalidDecimal);
        };
        Ok(Self::new(part(major)?, part(minor)?, part(patch)?))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A trusted minisign public key: the base64 line of a `minisign.pub`
/// file (`RW...`), an Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateKey {
    text: Box<str>,
    key: minisign_verify::PublicKey,
}

impl UpdateKey {
    /// Decodes a key; `None` unless it is a minisign Ed25519 public key.
    pub fn new(text: &str) -> Option<Self> {
        // "RW" is the base64 of the Ed25519 algorithm id "Ed".
        if text.len() != 56 || !text.starts_with("RW") {
            return None;
        }
        let key = minisign_verify::PublicKey::from_base64(text).ok()?;
        Some(Self {
            text: text.into(),
            key,
        })
    }

    /// The key as configured.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// Only these exact reasons may appear in locally public update status.
/// In particular, never echo a legacy message, even if it starts with a
/// known reason. Callers validate the record before normalizing its error.
pub fn public_error(message: &str) -> &'static str {
    const REASONS: &[&str] = &[
        "update download failed",
        "update installation failed; check installed version and service state",
        "signature verification failed",
        "invalid release manifest",
        "unsupported architecture",
        "release channel mismatch",
        "downgrade refused",
        "installed version too old; upgrade by hand",
        "size or SHA-256 differs from the signed manifest; not unpacked",
        "cannot unpack the bundle",
        "bundle does not match the signed manifest",
        "cannot read installation metadata",
    ];
    REASONS
        .iter()
        .copied()
        .find(|&reason| reason == message)
        .unwrap_or("update failed; details unavailable")
}

/// Why a release was not accepted. The messages never quote downloaded
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// No trusted public key is configured: nothing is accepted.
    NoKeys,
    /// The manifest is larger than [`MANIFEST_MAX_BYTES`].
    ManifestTooLarge,
    /// The signature file is larger than [`SIGNATURE_MAX_BYTES`].
    SignatureTooLarge,
    /// The signature file is not a minisign Ed25519 signature.
    SignatureMalformed,
    /// No trusted key verifies the signature over the manifest.
    BadSignature,
    /// The signed manifest breaks the format: the reason.
    Malformed(&'static str),
    /// The release is for another architecture.
    ArchMismatch {
        /// The release's.
        release: Arch,
        /// This host's.
        host: Arch,
    },
    /// The release is on another channel than the configured one.
    ChannelMismatch {
        /// The release's.
        release: Channel,
        /// The configured one.
        configured: Channel,
    },
    /// The release is older than the installed version.
    Downgrade {
        /// The release.
        release: Version,
        /// The installed one.
        installed: Version,
    },
    /// The installed version is older than the release's minimum.
    TooOld {
        /// The release's minimum.
        min_agent: Version,
        /// The installed one.
        installed: Version,
    },
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoKeys => f.write_str(
                "no trusted public key configured (updates.public_keys): releases cannot be \
                 verified",
            ),
            Self::ManifestTooLarge => {
                write!(f, "release manifest larger than {MANIFEST_MAX_BYTES} bytes")
            }
            Self::SignatureTooLarge => {
                write!(f, "signature larger than {SIGNATURE_MAX_BYTES} bytes")
            }
            Self::SignatureMalformed => f.write_str("not a minisign Ed25519 signature"),
            Self::BadSignature => {
                f.write_str("signature verification failed: no trusted key signed this manifest")
            }
            Self::Malformed(why) => write!(f, "malformed release manifest: {why}"),
            Self::ArchMismatch { release, host } => {
                write!(f, "release is for {release}, this host is {host}")
            }
            Self::ChannelMismatch {
                release,
                configured,
            } => write!(
                f,
                "release is on channel {release}, configured {configured}"
            ),
            Self::Downgrade { release, installed } => write!(
                f,
                "release {release} is older than the installed {installed}; downgrade refused"
            ),
            Self::TooOld {
                min_agent,
                installed,
            } => write!(
                f,
                "release needs at least {min_agent} installed (installed {installed}); upgrade \
                 by hand"
            ),
        }
    }
}

impl std::error::Error for UpdateError {}

/// A signed release manifest, parsed and checked field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The release version.
    pub version: Version,
    /// The release tag: `v` and the version.
    pub tag: String,
    /// The channel.
    pub channel: Channel,
    /// The architecture of both bundles.
    pub arch: Arch,
    /// The oldest installed version that may update to this one.
    pub min_agent: Version,
    /// The command-line bundle.
    pub cli: Asset,
    /// The desktop bundle.
    pub desktop: Asset,
    /// The SHA-256 of the exec-sensor object embedded in the agent.
    pub exec_sensor_sha256: Sha256,
}

/// One bundle archive of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// The file name ([`archive_name_ok`]).
    pub archive: String,
    /// Its SHA-256.
    pub sha256: Sha256,
    /// Its exact size in bytes, 1 to [`ARCHIVE_MAX_BYTES`].
    pub size: u64,
}

/// What a verified release means for this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assessment {
    /// The release is the installed version.
    UpToDate,
    /// The release is newer and may be installed.
    Available,
}

/// A bundle archive name: 1 to [`ARCHIVE_NAME_MAX_BYTES`] bytes of ASCII
/// letters, digits, `.`, `_`, `+` and `-`, starting with a letter or
/// digit, without `..`, ending in `.tar.gz`. So no `/`, NUL, control character or
/// whitespace: the name is used as a URL segment and a file name.
pub fn archive_name_ok(name: &str) -> bool {
    (1..=ARCHIVE_NAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !name.contains("..")
        && name.len() > ".tar.gz".len()
        && name.ends_with(".tar.gz")
}

/// A release tag: 1 to [`TAG_MAX_BYTES`] bytes of ASCII letters, digits,
/// `.`, `_` and `-`, not starting with `.` or `-`.
fn tag_ok(tag: &str) -> bool {
    (1..=TAG_MAX_BYTES).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !tag.starts_with(['.', '-'])
        && !tag.contains("..")
}

/// The keys releases are verified with: `configured` when it holds any,
/// which then replace the built-in key (rotation, mirrors), else
/// [`RELEASE_PUBLIC_KEY`].
pub fn trusted_keys(configured: &[UpdateKey]) -> Vec<UpdateKey> {
    if configured.is_empty() {
        UpdateKey::new(RELEASE_PUBLIC_KEY).into_iter().collect()
    } else {
        configured.to_vec()
    }
}

/// Verifies `signature` over the exact bytes of `manifest` with one of
/// `keys`, then parses the manifest. See the module docs for the order.
pub fn verify_manifest(
    manifest: &[u8],
    signature: &[u8],
    keys: &[UpdateKey],
) -> Result<Manifest, UpdateError> {
    if keys.is_empty() {
        return Err(UpdateError::NoKeys);
    }
    if manifest.len() > MANIFEST_MAX_BYTES {
        return Err(UpdateError::ManifestTooLarge);
    }
    if signature.len() > SIGNATURE_MAX_BYTES {
        return Err(UpdateError::SignatureTooLarge);
    }
    let signature = std::str::from_utf8(signature)
        .ok()
        .and_then(|text| minisign_verify::Signature::decode(text).ok())
        .ok_or(UpdateError::SignatureMalformed)?;
    let trusted = keys
        .iter()
        .take(PUBLIC_KEYS_MAX)
        .any(|key| key.key.verify(manifest, &signature, true).is_ok());
    if !trusted {
        return Err(UpdateError::BadSignature);
    }
    parse(manifest)
}

/// The fields of the manifest text, in no fixed order, each exactly once.
const FIELDS: [&str; 12] = [
    "version",
    "tag",
    "channel",
    "arch",
    "min_agent",
    "cli_archive",
    "cli_sha256",
    "cli_size",
    "desktop_archive",
    "desktop_sha256",
    "desktop_size",
    "exec_sensor_sha256",
];

/// Parses manifest text that was already verified.
fn parse(bytes: &[u8]) -> Result<Manifest, UpdateError> {
    use UpdateError::Malformed;
    let text = std::str::from_utf8(bytes).map_err(|_| Malformed("not UTF-8"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or(Malformed("no final newline"))?;
    let mut lines = body.split('\n');
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err(Malformed("unknown format line"));
    }
    let mut values: [Option<&str>; FIELDS.len()] = [None; FIELDS.len()];
    for line in lines {
        let (key, value) = line
            .split_once(": ")
            .ok_or(Malformed("a line is not `key: value`"))?;
        let index = FIELDS
            .iter()
            .position(|k| *k == key)
            .ok_or(Malformed("unknown key"))?;
        if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Malformed("empty value or whitespace in a value"));
        }
        let slot = values.get_mut(index).ok_or(Malformed("unknown key"))?;
        if slot.replace(value).is_some() {
            return Err(Malformed("duplicate key"));
        }
    }
    let [
        Some(version),
        Some(tag),
        Some(channel),
        Some(arch),
        Some(min_agent),
        Some(cli_archive),
        Some(cli_sha256),
        Some(cli_size),
        Some(desktop_archive),
        Some(desktop_sha256),
        Some(desktop_size),
        Some(exec_sensor_sha256),
    ] = values
    else {
        return Err(Malformed("missing key"));
    };
    let version_text = version;
    let version = version.parse().map_err(|_| Malformed("invalid version"))?;
    let min_agent = min_agent
        .parse()
        .map_err(|_| Malformed("invalid min_agent"))?;
    if !tag_ok(tag) {
        return Err(Malformed("invalid tag"));
    }
    let channel = Channel::from_name(channel).map_err(|_| Malformed("unknown channel"))?;
    let arch = Arch::from_name(arch).map_err(|_| Malformed("unknown arch"))?;
    if tag.strip_prefix('v') != Some(version_text) {
        return Err(Malformed("tag is not v and the version"));
    }
    // As bundle.sh names them and get-syte.sh requires.
    let cli = asset(cli_archive, cli_sha256, cli_size)?;
    let desktop = asset(desktop_archive, desktop_sha256, desktop_size)?;
    for (asset, mode) in [(&cli, "cli"), (&desktop, "desktop")] {
        if !asset
            .archive
            .ends_with(&format!("-linux-{arch}-{mode}.tar.gz"))
        {
            return Err(Malformed(
                "archive name is not <name>-linux-<arch>-<mode>.tar.gz",
            ));
        }
    }
    Ok(Manifest {
        version,
        tag: tag.to_owned(),
        channel,
        arch,
        min_agent,
        cli,
        desktop,
        exec_sensor_sha256: sha256(exec_sensor_sha256)?,
    })
}

/// 64 lowercase hex digits.
fn sha256(text: &str) -> Result<Sha256, UpdateError> {
    let lower = text
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    lower
        .then(|| text.parse().ok())
        .flatten()
        .ok_or(UpdateError::Malformed("invalid SHA-256"))
}

fn asset(archive: &str, digest: &str, size: &str) -> Result<Asset, UpdateError> {
    if !archive_name_ok(archive) {
        return Err(UpdateError::Malformed("invalid archive name"));
    }
    let canonical = size.bytes().all(|b| b.is_ascii_digit()) && !size.starts_with('0');
    let size = canonical
        .then(|| size.parse::<u64>().ok())
        .flatten()
        .filter(|n| (1..=ARCHIVE_MAX_BYTES).contains(n))
        .ok_or(UpdateError::Malformed("invalid archive size"))?;
    Ok(Asset {
        archive: archive.to_owned(),
        sha256: sha256(digest)?,
        size,
    })
}

impl Manifest {
    /// Whether this host, at `installed` on `arch`, configured for
    /// `channel`, may install the release. A release equal to the
    /// installed version is [`Assessment::UpToDate`]; an older one is a
    /// refused downgrade.
    pub fn assess(
        &self,
        installed: Version,
        arch: Arch,
        channel: Channel,
    ) -> Result<Assessment, UpdateError> {
        if self.arch != arch {
            return Err(UpdateError::ArchMismatch {
                release: self.arch,
                host: arch,
            });
        }
        if self.channel != channel {
            return Err(UpdateError::ChannelMismatch {
                release: self.channel,
                configured: channel,
            });
        }
        if self.version == installed {
            return Ok(Assessment::UpToDate);
        }
        if self.version < installed {
            return Err(UpdateError::Downgrade {
                release: self.version,
                installed,
            });
        }
        if installed < self.min_agent {
            return Err(UpdateError::TooOld {
                min_agent: self.min_agent,
                installed,
            });
        }
        Ok(Assessment::Available)
    }
}

#[cfg(test)]
#[test]
fn public_error_never_echoes_legacy_text_or_matches_prefixes() {
    for reason in [
        "update download failed",
        "update installation failed; check installed version and service state",
        "downgrade refused",
    ] {
        assert_eq!(public_error(reason), reason);
        assert_eq!(
            public_error(&format!("{reason}: private detail")),
            "update failed; details unavailable"
        );
    }
    assert_eq!(
        public_error("arbitrary text"),
        "update failed; details unavailable"
    );
}

#[cfg(test)]
mod test_signer;
#[cfg(test)]
mod tests;
