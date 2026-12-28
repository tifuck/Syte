//! `update check`, `update status` and `update apply`: minisign-verified
//! releases of the portable bundles (docs/architecture/UPDATES.md).
//!
//! The agent makes no outbound connections; this command does, through
//! `/usr/bin/curl` started with posix_spawn(3) (`spawn.rs`): no HTTP or
//! TLS code in this program, the system's CA store, strict timeouts and
//! size limits, HTTPS only (or `file://` for a configured local mirror).
//!
//! Order, every step fail-closed: fetch the manifest and its `.minisig`
//! into a private directory (`0700`), verify the signature with a
//! configured key, or the built-in release key when none is configured,
//! before reading any field
//! ([`syte_common::update::verify_manifest`]), compare versions,
//! architecture and channel. `apply` then fetches one bundle, checks its
//! exact size and SHA-256 before unpacking it, checks the bundle's own
//! `release.manifest` against the signed one and runs the bundle's
//! `install.sh`. Manifest verification does not establish activation,
//! rollback or service health.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, Dir, Mode, OFlags, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use syte_common::update::{
    ARCHIVE_MAX_BYTES, Arch, Assessment, Asset, Channel, MANIFEST_MAX_BYTES, Manifest,
    SIGNATURE_MAX_BYTES, UpdateError, Version, public_error, trusted_keys, verify_manifest,
};
use syte_common::{CONFIG_PATH, Config, WallTime};
use syte_trusted_files::config_file;

use crate::conn::Failure;
use crate::{EXIT_CONFIG_INVALID, EXIT_CONFIG_UNREADABLE, EXIT_ERROR, EXIT_OK, spawn};

/// The signed release manifest, an asset of every release.
pub const MANIFEST_ASSET: &str = "release-manifest.txt";
/// Its detached minisign signature.
pub const SIGNATURE_ASSET: &str = "release-manifest.txt.minisig";
/// Where `update check` and `update apply` record the outcome; readable
/// by everyone (the desktop reads it unprivileged). Not in the agent's
/// state directory, which is root-only.
pub const STATUS_PATH: &str = "/var/lib/syte-update/status.json";
/// The portable installation's receipt: `<version> <mode> <boot>` first.
const RECEIPT: &str = "usr/lib/syte/portable.sha256";
/// The enrolled desktop user of a desktop installation.
const ENROLLMENT: &str = "usr/lib/syte/desktop-user";
const CURL: &str = "/usr/bin/curl";
const TAR: &str = "/usr/bin/tar";
const SH: &str = "/bin/sh";
const PATH_ENV: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// Most bytes of the status file and of a bundle's `release.manifest`.
const STATUS_MAX_BYTES: u64 = 64 << 10;
const BUNDLE_MANIFEST_MAX_BYTES: u64 = 1 << 20;
const DOWNLOAD_FAILED: &str = "update download failed";
const INSTALL_FAILED: &str =
    "update installation failed; check installed version and service state";
const METADATA_FAILED: &str = "cannot read installation metadata";
const UNPACK_FAILED: &str = "cannot unpack the bundle";
const BUNDLE_MISMATCH: &str = "bundle does not match the signed manifest";
/// Most bytes of an error accepted from a legacy record.
const ERROR_MAX_BYTES: usize = 512;
const SMALL_TIMEOUT: Duration = Duration::from_secs(60);
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(600);
const TAR_TIMEOUT: Duration = Duration::from_secs(120);

/// What `update` commands take besides their own flags.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Paths {
    /// `--config`: the configuration file; [`CONFIG_PATH`] when `None`.
    pub config: Option<PathBuf>,
    /// `--root`: a staged installation (`install.sh --stage`), for tests.
    pub root: Option<PathBuf>,
    /// `--status-file`: the status file; [`STATUS_PATH`] (under `--root`
    /// when given) when `None`.
    pub status_file: Option<PathBuf>,
}

impl Paths {
    fn under_root(&self, path: &str) -> PathBuf {
        let relative = path.trim_start_matches('/');
        self.root
            .as_deref()
            .unwrap_or(Path::new("/"))
            .join(relative)
    }

    fn status(&self) -> PathBuf {
        self.status_file
            .clone()
            .unwrap_or_else(|| self.under_root(STATUS_PATH))
    }
}

/// The recorded outcome of the last check, as `update status --json`
/// prints it and the desktop reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// The installed version.
    pub current_version: String,
    /// The newest verified release; `None` before a verified check.
    pub latest_version: Option<String>,
    /// A verified newer release may be installed.
    pub update_available: bool,
    /// `latest_version` comes from a manifest with a valid signature.
    pub verified: bool,
    /// The configured channel.
    pub channel: String,
    /// When the check ran (RFC 3339 UTC); `None`: never checked.
    pub checked_at: Option<String>,
    /// Why the last check or install failed.
    pub error: Option<String>,
}

impl Status {
    /// Checks a status read from the file: every field in its form.
    fn valid(&self) -> bool {
        let version = |v: &str| v.parse::<Version>().is_ok();
        version(&self.current_version)
            && self.latest_version.as_deref().is_none_or(version)
            && self.verified == self.latest_version.is_some()
            && (!self.verified || self.checked_at.is_some())
            && (!self.update_available || self.verified)
            && Channel::from_name(&self.channel).is_ok()
            && self.checked_at.as_deref().is_none_or(|t| {
                t.len() == 20
                    && t.ends_with('Z')
                    && t.bytes()
                        .all(|b| b.is_ascii_digit() || b"-:TZ".contains(&b))
            })
            && self.error.as_deref().is_none_or(|e| {
                !e.is_empty() && e.len() <= ERROR_MAX_BYTES && !e.chars().any(char::is_control)
            })
    }
}

/// The installed version: the portable receipt's, else this program's.
fn installed_version(paths: &Paths) -> Result<Version, Failure> {
    let receipt = paths.under_root(RECEIPT);
    let first = match read_bounded(&receipt, 4096) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return env!("CARGO_PKG_VERSION")
                .parse()
                .map_err(|_| fail("cannot read installed version"));
        }
        Err(_) => return Err(fail("cannot read installed version")),
    };
    let line = String::from_utf8_lossy(&first);
    line.split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| fail("cannot read installed version"))
}

/// A portable install needs both fields from the same complete receipt
/// header. Never substitute the running CLI's build version on this path.
fn installed_receipt(paths: &Paths) -> Option<(Version, bool)> {
    let bytes = read_bounded(&paths.under_root(RECEIPT), 4096).ok()?;
    let (header, _) = std::str::from_utf8(&bytes).ok()?.split_once('\n')?;
    let (version, rest) = header.split_once(' ')?;
    let (mode, boot) = rest.split_once(' ')?;
    let desktop = match mode {
        "cli" => false,
        "desktop" | "desktop-userns" => true,
        _ => return None,
    };
    let (inode, birth) = boot.split_once(':')?;
    if inode.is_empty()
        || !inode.bytes().all(|b| b.is_ascii_digit())
        || birth.trim().is_empty()
        || birth == "-"
        || birth.chars().any(char::is_control)
    {
        return None;
    }
    Some((version.parse().ok()?, desktop))
}

fn fail(message: &'static str) -> Failure {
    Failure::new(EXIT_ERROR, message.to_owned())
}

/// Reads at most `max` bytes of a regular file, not through a symlink.
fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("file too large"));
    }
    Ok(bytes)
}

fn load_config(paths: &Paths) -> Result<Config, Failure> {
    let path = paths.config.as_deref().unwrap_or(Path::new(CONFIG_PATH));
    match config_file::load(path, paths.config.is_some()) {
        Ok((config, _)) => Ok(config),
        Err(config_file::LoadError::Io(..)) => Err(Failure::new(
            EXIT_CONFIG_UNREADABLE,
            "configuration refused: cannot read update configuration; run as root".into(),
        )),
        Err(_) => Err(Failure::new(
            EXIT_CONFIG_INVALID,
            "configuration refused: invalid or unsafe update configuration".into(),
        )),
    }
}

/// Where release files come from.
enum Source {
    /// GitHub Releases of `owner/name`.
    GitHub(String),
    /// A configured `https://` or `file:///` base URL.
    Mirror(String),
}

impl Source {
    fn of(config: &Config) -> Self {
        let updates = config.updates();
        match updates.base_url.get() {
            Some(url) => Self::Mirror(url.to_owned()),
            None => Self::GitHub(updates.repo.as_str().to_owned()),
        }
    }

    /// The manifest and its signature: the latest release's.
    fn latest(&self, asset: &str) -> String {
        match self {
            Self::GitHub(repo) => {
                format!("https://github.com/{repo}/releases/latest/download/{asset}")
            }
            Self::Mirror(base) => format!("{base}/{asset}"),
        }
    }

    /// An archive of the verified release, by its tag, so a release
    /// published meanwhile cannot mix in.
    fn asset(&self, tag: &str, asset: &str) -> String {
        match self {
            Self::GitHub(repo) => {
                format!("https://github.com/{repo}/releases/download/{tag}/{asset}")
            }
            Self::Mirror(base) => format!("{base}/{asset}"),
        }
    }
}

/// A private directory (`0700`) removed with its content on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, Failure> {
        let base = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        for attempt in 0..16u32 {
            let path = base.join(format!(
                "syte-update-{}-{nanos:x}-{attempt}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
        Err(fail("cannot create a private directory"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs a fixed program with exactly `env`, stdin, stdout and stderr on
/// /dev/null, until it exits or `timeout` passes (then SIGKILL). With
/// `watch`, also stops it once that file grows past `limit` bytes.
fn run(
    program: &str,
    args: &[String],
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    timeout: Duration,
    watch: Option<(&Path, u64)>,
) -> bool {
    let Ok(mut child) = spawn::spawn(OsStr::new(program), args, env, None) else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {}
            Err(_) => return false,
        }
        let too_big = watch
            .is_some_and(|(path, limit)| fs::symlink_metadata(path).is_ok_and(|m| m.len() > limit));
        if too_big || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Downloads `url` into `out`, at most `max` bytes, with curl: HTTPS only
/// (and redirects too), or `file://` for a local mirror.
fn fetch(url: &str, out: &Path, max: u64, timeout: Duration) -> Result<Vec<u8>, Failure> {
    let proto = if url.starts_with("file:///") {
        "=file"
    } else {
        "=https"
    };
    let args: Vec<String> = [
        // No ~/.curlrc.
        "-q",
        "--silent",
        "--fail",
        "--location",
        "--max-redirs",
        "5",
        "--proto",
        proto,
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "20",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        "--max-time".to_owned(),
        timeout.as_secs().to_string(),
        "--max-filesize".to_owned(),
        max.to_string(),
        "--output".to_owned(),
        out.to_string_lossy().into_owned(),
        "--url".to_owned(),
        url.to_owned(),
    ])
    .collect();
    let mut env = vec![("PATH".into(), PATH_ENV.into())];
    for name in ["https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"] {
        if let Some(value) = std::env::var_os(name) {
            env.push((name.into(), value));
        }
    }
    if !run(
        CURL,
        &args,
        env,
        timeout + Duration::from_secs(10),
        Some((out, max)),
    ) {
        return Err(fail(DOWNLOAD_FAILED));
    }
    read_bounded(out, max).map_err(|_| fail(DOWNLOAD_FAILED))
}

/// A verified manifest, or why there is none.
struct Checked {
    installed: Version,
    channel: Channel,
    manifest: Result<Manifest, UpdateError>,
    assessment: Result<Assessment, UpdateError>,
}

/// Fetches and verifies the latest manifest. Download failures are `Err`;
/// verification and policy failures are in [`Checked`].
fn check_release(config: &Config, installed: Version, dir: &Path) -> Result<Checked, Failure> {
    let updates = config.updates();
    let channel = updates.channel;
    let arch = Arch::current().ok_or_else(|| fail("unsupported architecture"))?;
    let keys = trusted_keys(updates.public_keys.keys());
    let source = Source::of(config);
    let manifest = fetch(
        &source.latest(MANIFEST_ASSET),
        &dir.join(MANIFEST_ASSET),
        MANIFEST_MAX_BYTES as u64,
        SMALL_TIMEOUT,
    )?;
    let signature = fetch(
        &source.latest(SIGNATURE_ASSET),
        &dir.join(SIGNATURE_ASSET),
        SIGNATURE_MAX_BYTES as u64,
        SMALL_TIMEOUT,
    )?;
    let manifest = verify_manifest(&manifest, &signature, &keys);
    let assessment = manifest
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|m| m.assess(installed, arch, channel));
    Ok(Checked {
        installed,
        channel,
        manifest,
        assessment,
    })
}

fn now() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    // Whole seconds: `YYYY-MM-DDTHH:MM:SSZ`.
    let text = WallTime::from_unix_nanos(nanos).to_string();
    format!("{}Z", text.get(..19).unwrap_or(&text))
}

fn release_error(error: &UpdateError) -> &'static str {
    public_error(match error {
        UpdateError::NoKeys
        | UpdateError::SignatureTooLarge
        | UpdateError::SignatureMalformed
        | UpdateError::BadSignature => "signature verification failed",
        UpdateError::ManifestTooLarge | UpdateError::Malformed(_) => "invalid release manifest",
        UpdateError::ArchMismatch { .. } => "unsupported architecture",
        UpdateError::ChannelMismatch { .. } => "release channel mismatch",
        UpdateError::Downgrade { .. } => "downgrade refused",
        UpdateError::TooOld { .. } => "installed version too old; upgrade by hand",
    })
}

impl Status {
    fn of(checked: &Checked) -> Self {
        let verified = checked.manifest.as_ref().ok();
        Self {
            current_version: checked.installed.to_string(),
            latest_version: verified.map(|m| m.version.to_string()),
            update_available: checked.assessment == Ok(Assessment::Available),
            verified: verified.is_some(),
            channel: checked.channel.to_string(),
            checked_at: Some(now()),
            error: checked
                .assessment
                .as_ref()
                .err()
                .map(|e| release_error(e).to_owned()),
        }
    }

    fn failed(installed: Version, channel: Channel, error: &str) -> Self {
        Self {
            current_version: installed.to_string(),
            latest_version: None,
            update_available: false,
            verified: false,
            channel: channel.to_string(),
            checked_at: Some(now()),
            error: Some(public_error(error).to_owned()),
        }
    }

    // A verified manifest does not establish which version is installed.
    fn refresh_version(&mut self, installed: Version) {
        let latest = self.latest_version.as_deref().and_then(|v| v.parse().ok());
        self.update_available &= latest.is_some_and(|v: Version| v > installed);
        self.current_version = installed.to_string();
    }

    fn text(&self, last_observed: bool) -> String {
        let version = if last_observed {
            format!(
                "last observed     {} (no current receipt confirmation)",
                self.current_version
            )
        } else {
            format!("current version   {}", self.current_version)
        };
        let latest = match (&self.latest_version, self.verified) {
            (Some(v), true) => format!("{v} (recorded manifest signature verified)"),
            _ => "unknown".to_owned(),
        };
        let mut out = format!(
            "{version}\nlatest version    {latest}\nupdate available  {}\nchannel           {}\nchecked at        {}\n",
            if self.update_available { "yes" } else { "no" },
            self.channel,
            self.checked_at.as_deref().unwrap_or("never"),
        );
        if let Some(error) = &self.error {
            out.push_str(&format!("error             {error}\n"));
        }
        out
    }
}

/// A restrictive umask may be repaired only if that will expose nothing
/// but the new record. Even a stale temporary file can hold old diagnostics.
fn only_status(dir: &File, name: &OsStr) -> io::Result<bool> {
    let mut found = false;
    for entry in Dir::new(OwnedFd::from(dir.try_clone()?))? {
        let entry = entry?;
        let item = entry.file_name();
        if item == c"." || item == c".." {
            continue;
        }
        if found || item.to_bytes() != name.as_encoded_bytes() {
            return Ok(false);
        }
        found = true;
    }
    Ok(found)
}

/// Publish a `0644` status by rename in a directory owned by us and
/// closed to other writers. Never widen access to unrelated entries.
fn save_status(path: &Path, status: &Status) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match DirBuilder::new().mode(0o755).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(dir)?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "status directory is not a directory owned by this user and closed to writers",
        ));
    }
    // Opened without following a link: the mode change below reaches the
    // directory just checked, never a symlink put in its place.
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)?;
    let opened = handle.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err(io::Error::other(
            "status directory changed while it was checked",
        ));
    }
    let mut text = serde_json::to_string(status).map_err(io::Error::other)?;
    text.push('\n');
    // Replace the legacy record in the same directory we will make readable.
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let tmp = format!(".status-{}.tmp", std::process::id());
    let tmp = tmp.as_str();
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(openat(&handle, tmp, flags, Mode::from_raw_mode(0o644))?);
    let written = (|| -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        renameat(&handle, tmp, &handle, name)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = unlinkat(&handle, tmp, AtFlags::empty());
    }
    written?;
    if opened.mode() & 0o7777 != 0o755
        && opened.mode() & 0o7700 == 0o700
        && only_status(&handle, name)?
        && file.metadata()?.nlink() == 1
    {
        handle.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    handle.sync_all()
}

fn record(paths: &Paths, status: &Status) {
    if save_status(&paths.status(), status).is_err() {
        eprintln!("syte-ctl: update status not saved");
    }
}

fn print_status(status: &Status, json: bool, last_observed: bool) -> Result<(), Failure> {
    let text = if json {
        let mut text =
            serde_json::to_string(status).map_err(|_| fail("cannot write update status"))?;
        text.push('\n');
        text
    } else {
        status.text(last_observed)
    };
    crate::print(&text).map(|_| ()).map_err(|failure| {
        if failure.message.is_empty() {
            failure // A closed pipe ends quietly.
        } else {
            fail("cannot write update status")
        }
    })
}

fn recorded_check(
    config: &Config,
    paths: &Paths,
    installed: Version,
    dir: &Path,
) -> Result<(Checked, Status), Failure> {
    let checked = check_release(config, installed, dir).inspect_err(|failure| {
        let status = Status::failed(installed, config.updates().channel, &failure.message);
        record(paths, &status);
    })?;
    let status = Status::of(&checked);
    record(paths, &status);
    Ok((checked, status))
}

/// `update check`.
pub fn check(paths: &Paths, json: bool) -> Result<u8, Failure> {
    let config = load_config(paths)?;
    let dir = TempDir::new()?;
    let (_, status) = recorded_check(&config, paths, installed_version(paths)?, &dir.0)?;
    print_status(&status, json, false)?;
    Ok(if status.error.is_some() {
        EXIT_ERROR
    } else {
        EXIT_OK
    })
}

/// `update status`: the recorded status, or "never checked".
pub fn status(paths: &Paths, json: bool) -> Result<u8, Failure> {
    let mut last_observed = false;
    let status = match read_bounded(&paths.status(), STATUS_MAX_BYTES) {
        Ok(bytes) => {
            let mut saved = serde_json::from_slice::<Status>(&bytes)
                .ok()
                .filter(Status::valid)
                .ok_or_else(|| fail("not a valid update status"))?;
            saved.error = saved.error.as_deref().map(|e| public_error(e).to_owned());
            // A failed install may leave no complete receipt. Keep the last observed
            // version rather than reporting the CLI build as an installed update.
            let observed = if saved.error.as_deref() == Some(INSTALL_FAILED) {
                installed_receipt(paths).map(|(version, _)| version)
            } else {
                Some(installed_version(paths)?)
            };
            if let Some(version) = observed {
                saved.refresh_version(version);
            } else {
                last_observed = true;
            }
            saved
        }
        Err(error) => {
            let installed = installed_version(paths)?;
            if error.kind() != io::ErrorKind::NotFound {
                return Err(fail("cannot read update status"));
            }
            Status {
                current_version: installed.to_string(),
                latest_version: None,
                update_available: false,
                verified: false,
                channel: Channel::default().to_string(),
                checked_at: None,
                error: None,
            }
        }
    };
    print_status(&status, json, last_observed)?;
    Ok(EXIT_OK)
}

/// SHA-256 of a file, as lowercase hex.
fn sha256_file(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0; 64 << 10];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((syte_common::Sha256::from_bytes(digest).to_string(), size))
}

/// Downloads and checks one bundle, unpacks it and returns its directory
/// and the SHA-256 of its `release.manifest`.
fn unpack(
    source: &Source,
    manifest: &Manifest,
    asset: &Asset,
    dir: &Path,
) -> Result<(PathBuf, String), Failure> {
    let archive = dir.join(&asset.archive);
    fetch(
        &source.asset(&manifest.tag, &asset.archive),
        &archive,
        asset.size.min(ARCHIVE_MAX_BYTES),
        ARCHIVE_TIMEOUT,
    )
    .map(drop)?;
    let (digest, size) = sha256_file(&archive).map_err(|_| fail(UNPACK_FAILED))?;
    if size != asset.size || digest != asset.sha256.to_string() {
        return Err(fail(
            "size or SHA-256 differs from the signed manifest; not unpacked",
        ));
    }
    let out = dir.join("bundle");
    DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .map_err(|_| fail(UNPACK_FAILED))?;
    let args: Vec<String> = [
        "--extract",
        "--gzip",
        "--no-same-owner",
        "--same-permissions",
        "--file",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        archive.to_string_lossy().into_owned(),
        "--directory".to_owned(),
        out.to_string_lossy().into_owned(),
    ])
    .collect();
    let env = vec![
        ("PATH".into(), PATH_ENV.into()),
        ("LC_ALL".into(), "C".into()),
    ];
    if !run(TAR, &args, env, TAR_TIMEOUT, None) {
        return Err(fail(UNPACK_FAILED));
    }
    let name = asset
        .archive
        .strip_suffix(".tar.gz")
        .ok_or_else(|| fail(BUNDLE_MISMATCH))?;
    let entries: Vec<_> = fs::read_dir(&out)
        .and_then(|d| d.collect::<io::Result<Vec<_>>>())
        .map_err(|_| fail(UNPACK_FAILED))?;
    let bundle = out.join(name);
    let is_dir = fs::symlink_metadata(&bundle).is_ok_and(|m| m.is_dir());
    if entries.len() != 1 || !is_dir {
        return Err(fail(BUNDLE_MISMATCH));
    }
    let release = bundle.join("release.manifest");
    let text =
        read_bounded(&release, BUNDLE_MANIFEST_MAX_BYTES).map_err(|_| fail(BUNDLE_MISMATCH))?;
    let first = text.split(|&b| b == b'\n').next().unwrap_or_default();
    let fields: Vec<&[u8]> = first.split(|&b| b == b' ').collect();
    let version = manifest.version.to_string();
    let sensor = manifest.exec_sensor_sha256.to_string();
    let expected = [
        &b"portable-v1"[..],
        version.as_bytes(),
        manifest.arch.as_str().as_bytes(),
    ];
    if fields.len() != 6 || fields[..3] != expected[..] || fields[5] != sensor.as_bytes() {
        return Err(fail(BUNDLE_MISMATCH));
    }
    let (digest, _) = sha256_file(&release).map_err(|_| fail(BUNDLE_MISMATCH))?;
    Ok((bundle, digest))
}

/// The enrolled desktop user, as `install.sh` wrote it.
fn desktop_user(paths: &Paths) -> Result<String, Failure> {
    let path = paths.under_root(ENROLLMENT);
    let bytes = read_bounded(&path, 4096).map_err(|_| fail(METADATA_FAILED))?;
    let text = String::from_utf8_lossy(&bytes);
    text.split_whitespace()
        .next()
        .filter(|u| {
            (1..=32).contains(&u.len())
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && !u.starts_with('-')
        })
        .map(str::to_owned)
        .ok_or_else(|| fail(METADATA_FAILED))
}

/// Keep the installer's stdout and stderr on the null device, even on success.
fn install(bundle: &Path, args: &[String]) -> Result<(), Failure> {
    let script = "cd -- \"$1\" || exit 1; shift; exec /bin/sh ./install.sh \"$@\"";
    let mut argv = vec![
        "-c".to_owned(),
        script.to_owned(),
        "sh".to_owned(),
        bundle.to_string_lossy().into_owned(),
    ];
    argv.extend_from_slice(args);
    let env = vec![
        ("PATH".into(), PATH_ENV.into()),
        ("LC_ALL".into(), "C".into()),
    ];
    // The installer bounds its own steps. Never interrupt it from here.
    let mut child =
        spawn::spawn(OsStr::new(SH), &argv, env, None).map_err(|_| fail(INSTALL_FAILED))?;
    if !child.wait().is_ok_and(|status| status.success()) {
        return Err(fail(INSTALL_FAILED));
    }
    Ok(())
}

/// `update apply`: check, then install a verified newer release. With
/// `auto` (the timer): nothing unless `updates.enabled`; only a check
/// unless also `updates.auto_apply`; quiet when up to date.
pub fn apply(paths: &Paths, auto: bool, json: bool) -> Result<u8, Failure> {
    let config = load_config(paths)?;
    let updates = config.updates();
    if auto && !updates.enabled {
        return Ok(EXIT_OK);
    }
    let euid = rustix::process::geteuid().as_raw();
    if paths.root.is_none() && euid != 0 {
        return Err(fail("update apply replaces system files: run as root"));
    }
    // A retry must not replace an installation failure with an up-to-date
    // check against the CLI build when the portable receipt is missing.
    let install_enabled = !auto || updates.auto_apply;
    let installed = if install_enabled {
        installed_receipt(paths)
            .map(|(version, _)| version)
            .ok_or_else(|| fail(METADATA_FAILED))?
    } else {
        installed_version(paths)?
    };
    let dir = TempDir::new()?;
    let (checked, mut status) = recorded_check(&config, paths, installed, &dir.0)?;
    let manifest = match (&checked.manifest, &checked.assessment) {
        (Ok(manifest), Ok(Assessment::Available)) if install_enabled => manifest,
        (_, Ok(_)) => {
            if !auto {
                print_status(&status, json, false)?;
            }
            return Ok(EXIT_OK);
        }
        (_, Err(e)) => return Err(fail(release_error(e))),
    };
    let result = install_release(&config, paths, manifest, checked.installed, &dir.0);
    // A failed activation can leave a changed receipt. Conversely, a zero
    // exit alone does not confirm installation of the requested bundle.
    let receipt = installed_receipt(paths);
    if let Some((version, _)) = receipt {
        status.refresh_version(version);
    }
    let result = match result {
        Ok(desktop) if receipt != Some((manifest.version, desktop)) => Err(fail(INSTALL_FAILED)),
        other => other,
    };
    if let Err(failure) = &result {
        status.error = Some(public_error(&failure.message).to_owned());
    }
    record(paths, &status);
    result?;
    print_status(&status, json, false)?;
    Ok(EXIT_OK)
}

/// Return the requested installation mode (`true` for desktop).
fn install_release(
    config: &Config,
    paths: &Paths,
    manifest: &Manifest,
    installed: Version,
    dir: &Path,
) -> Result<bool, Failure> {
    let (_, desktop) = installed_receipt(paths)
        .filter(|(version, _)| *version == installed)
        .ok_or_else(|| fail(METADATA_FAILED))?;
    let asset = if desktop {
        &manifest.desktop
    } else {
        &manifest.cli
    };
    let (bundle, digest) = unpack(&Source::of(config), manifest, asset, dir)?;
    let mut args = Vec::new();
    if let Some(root) = &paths.root {
        args.extend(["--stage".to_owned(), root.to_string_lossy().into_owned()]);
    }
    if desktop {
        args.extend([
            "--desktop".to_owned(),
            "--user".to_owned(),
            desktop_user(paths)?,
        ]);
    } else {
        args.push("--cli".to_owned());
    }
    args.extend(["--sha256".to_owned(), digest]);
    install(&bundle, &args)?;
    Ok(desktop)
}
