//! Offline operator import. Only this utility calls the verifier. The daemon
//! reads an independently protected operator receipt and rechecks the data;
//! it never runs a child, follows a URL or treats a staged file as approval.

use std::io::Write;
use std::time::SystemTime;

use rustix::fs::{AtFlags, MemfdFlags, RenameFlags, memfd_create, openat, renameat_with, unlinkat};
use syte_common::Config;
use syte_common::limits::CONFIG_MAX_BYTES;
use syte_common::update::{SIGNATURE_MAX_BYTES, UpdateKey, Version, trusted_keys};
use syte_engine::ioc::network::{IMPORT_LIFETIME_NS, Publication, digest};

use super::*;

#[path = "../../../ctl/src/bin/session/spawn.rs"]
mod spawn;

const MANIFEST: &str = "network.d/indicators.manifest";
const SIGNATURE: &str = "network.d/indicators.manifest.minisig";
const NEXT: &str = ".network-indicators.next";
const INSTALLED: &str = "syte-network-installed-v1";
const WITHDRAWN: &str = "syte-network-withdrawn-v1";
const BAD: SourceError = SourceError::Approval;

#[derive(Clone, Copy)]
struct Floor {
    edition: u64,
    published: u64,
}

struct Manifest<'a> {
    floor: Floor,
    expires: u64,
    min_agent: Version,
    pins: Vec<Pin<'a>>,
}

impl<'a> Manifest<'a> {
    // Only parse after verifying the detached signature or the receipt pin.
    fn parse(text: &'a str) -> Result<Self, SourceError> {
        let mut lines = text.strip_suffix('\n').ok_or(BAD)?.split('\n');
        let ["syte-network-manifest-v1", edition, min_agent, start, end] =
            fields(lines.next().ok_or(BAD)?)?
        else {
            return Err(BAD);
        };
        let floor = Floor {
            edition: positive(edition)?,
            published: positive(start)?,
        };
        let expires = positive(end)?;
        if expires <= floor.published || expires - floor.published > IMPORT_LIFETIME_NS {
            return Err(SourceError::Indicators(network::LoadError::Time));
        }
        let mut pins = Vec::new();
        let mut remaining = network::MAX_BYTES;
        for line in lines {
            if pins.len() == network::MAX_LISTS {
                return Err(SourceError::Limit);
            }
            let [kind, source, terms, id, sha, size] = fields(line)?;
            if !matches!(kind, "ip" | "domain") {
                return Err(BAD);
            }
            let size = usize::try_from(positive(size)?).map_err(|_| SourceError::Limit)?;
            remaining = remaining.checked_sub(size).ok_or(SourceError::Limit)?;
            add_pin(
                &mut pins,
                [kind, source, terms, id, sha, start, end],
                Some(size),
            )?;
        }
        Ok(Self {
            floor,
            expires,
            min_agent: min_agent.parse().map_err(|_| BAD)?,
            pins,
        })
    }

    fn check(&self, now: WallTime) -> Result<(), SourceError> {
        if self.min_agent
            > env!("CARGO_PKG_VERSION")
                .parse::<Version>()
                .map_err(|_| BAD)?
        {
            return Err(BAD);
        }
        if now.as_unix_nanos() < self.floor.published {
            return Err(SourceError::Indicators(network::LoadError::Time));
        }
        if now.as_unix_nanos() >= self.expires {
            return Err(SourceError::Expired);
        }
        Ok(())
    }
}

struct Receipt<'a> {
    floor: Floor,
    active: Option<(Manifest<'a>, Publication)>,
}

fn receipt(bytes: &[u8]) -> Result<Receipt<'_>, SourceError> {
    let (head, body) = std::str::from_utf8(bytes)
        .map_err(|_| BAD)?
        .split_once('\n')
        .ok_or(BAD)?;
    match fields(head)? {
        [WITHDRAWN, edition, published] if body.is_empty() => Ok(Receipt {
            floor: Floor {
                edition: positive(edition)?,
                published: positive(published)?,
            },
            active: None,
        }),
        [INSTALLED, manifest, signer] => {
            let manifest = manifest.parse().map_err(|_| BAD)?;
            if digest(body.as_bytes()) != manifest {
                return Err(BAD);
            }
            let snapshot = Manifest::parse(body)?;
            let publication = Publication {
                edition: snapshot.floor.edition,
                manifest,
                signer: signer.parse().map_err(|_| BAD)?,
            };
            if snapshot.pins.is_empty() {
                return Err(BAD);
            }
            Ok(Receipt {
                floor: snapshot.floor,
                active: Some((snapshot, publication)),
            })
        }
        _ => Err(BAD),
    }
}

pub(super) fn load(
    files: &mut Files<'_>,
    bytes: &[u8],
    now: WallTime,
    dns: bool,
) -> Result<Option<Approved>, SourceError> {
    let (manifest, publication) = receipt(bytes)?.active.ok_or(SourceError::Withdrawn)?;
    if !dns && manifest.pins.iter().all(|p| p.kind == "domain") {
        return Ok(None);
    }
    manifest.check(now)?;
    files.index(manifest.pins, Some(publication), now, dns)
}

/// Result of an explicit offline operation. No raw data, labels or paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Highest accepted edition, retained even after withdrawal.
    pub edition: u64,
    /// Number of approved IP lists, not evidence of active monitoring.
    pub ip: usize,
    /// Number of approved DNS lists, gated again by the worker.
    pub domain: usize,
    /// Exclusive expiry, or `None` for a withdrawal.
    pub expires: Option<WallTime>,
}

/// Approve only the operator-reviewed manifest with this digest, or withdraw
/// the current import with `None`. Never replaces a manual v1 approval.
pub fn update(reviewed: Option<Sha256>) -> Result<Summary, SourceError> {
    if !rustix::process::geteuid().is_root() {
        return Err(SourceError::Unsafe);
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .map(WallTime::from_unix_nanos);
    replace(Files::new(Path::new("/"), 0), reviewed, now, verify)
}

// Use the same trust selection as release verification, never a key bundled
// with the candidate. The signature covers a separate network grammar.
fn verify(key: &UpdateKey, bytes: &[u8], signature: &[u8]) -> Result<bool, SourceError> {
    verify_with_bin(Path::new("/usr/bin/minisign"), key, bytes, signature)
}

pub(super) fn verify_with_bin(
    bin: &Path,
    key: &UpdateKey,
    bytes: &[u8],
    signature: &[u8],
) -> Result<bool, SourceError> {
    // Only this single-threaded admin process intentionally passes these
    // two descriptors. Verify the exact bounded copies, not reopened paths.
    fn copy(bytes: &[u8]) -> Result<File, SourceError> {
        let mut file =
            File::from(memfd_create(c"", MemfdFlags::empty()).map_err(|_| SourceError::Io)?);
        file.write_all(bytes).map_err(|_| SourceError::Io)?;
        if file.as_raw_fd() < 3 {
            return Err(SourceError::Unsafe);
        }
        Ok(file)
    }
    let message = copy(bytes)?;
    let sig = copy(signature)?;
    let args = [
        "-V".into(),
        "-P".into(),
        key.as_str().into(),
        "-m".into(),
        format!("/proc/self/fd/{}", message.as_raw_fd()),
        "-x".into(),
        format!("/proc/self/fd/{}", sig.as_raw_fd()),
    ];
    let mut child =
        spawn::spawn(bin.as_os_str(), &args, Vec::new(), None).map_err(|_| SourceError::Io)?;
    let start = Instant::now();
    let error = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.success()),
            Err(_) => break SourceError::Io,
            Ok(None) if start.elapsed() >= LOAD_TIME => break SourceError::Deadline,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(error)
}

pub(super) fn replace(
    mut files: Files<'_>,
    reviewed: Option<Sha256>,
    now: Option<WallTime>,
    verifier: impl Fn(&UpdateKey, &[u8], &[u8]) -> Result<bool, SourceError>,
) -> Result<Summary, SourceError> {
    let pin = files.pin_path("", true)?.ok_or(SourceError::Io)?;
    let dir = File::from(
        openat(
            &pin,
            ".",
            OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| SourceError::Io)?,
    );
    dir.try_lock().map_err(|_| SourceError::Io)?;
    let old = files.read(INDICATORS, APPROVAL_BYTES)?;
    let previous = old.as_deref().map(receipt).transpose()?.map(|r| r.floor);
    let mut active = None;
    let floor = if let Some(expected) = reviewed {
        let required =
            |files: &mut Files<'_>, name, limit| files.read(name, limit)?.ok_or(SourceError::Io);
        let config = required(&mut files, "agent.toml", CONFIG_MAX_BYTES)?;
        let config = Config::from_toml_str(std::str::from_utf8(&config).map_err(|_| BAD)?)
            .map_err(|_| BAD)?;
        let bytes = required(&mut files, MANIFEST, APPROVAL_BYTES)?;
        let signature = required(&mut files, SIGNATURE, SIGNATURE_MAX_BYTES)?;
        if expected != digest(&bytes) {
            return Err(BAD);
        }
        let mut signed_by = None;
        for key in trusted_keys(config.updates().public_keys.keys()) {
            if verifier(&key, &bytes, &signature)? {
                signed_by = Some(digest(key.as_str().as_bytes()));
                break;
            }
        }
        let signer = signed_by.ok_or(SourceError::Signature)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| BAD)?;
        let manifest = Manifest::parse(text)?;
        let now = now.ok_or(SourceError::Clock)?;
        manifest.check(now)?;
        let floor = manifest.floor;
        if previous
            .is_some_and(|old| floor.edition <= old.edition || floor.published < old.published)
        {
            return Err(SourceError::Downgrade);
        }
        if !manifest.pins.is_empty() {
            let domain = manifest.pins.iter().filter(|p| p.kind == "domain").count();
            let settings = config.agent();
            if !settings.network_monitor
                || !settings.network_detection
                || (domain > 0 && !(settings.udp_monitor && settings.dns_queries))
            {
                return Err(SourceError::Scope);
            }
            let publication = Publication {
                edition: floor.edition,
                manifest: expected,
                signer,
            };
            let approved = files
                .index(manifest.pins, Some(publication), now, true)?
                .ok_or(BAD)?;
            let summary = Summary {
                edition: floor.edition,
                ip: approved.count - domain,
                domain,
                expires: Some(approved.last_expiry),
            };
            active = Some((
                format!("{INSTALLED}\t{expected}\t{signer}\n{text}"),
                summary,
            ));
        }
        floor
    } else {
        previous.ok_or(BAD)?
    };
    let (body, summary) = active.unwrap_or_else(|| {
        (
            format!("{WITHDRAWN}\t{}\t{}\n", floor.edition, floor.published),
            Summary {
                edition: floor.edition,
                ip: 0,
                domain: 0,
                expires: None,
            },
        )
    });
    publish(&dir, &files, body.as_bytes(), previous.is_none())?;
    Ok(summary)
}

fn publish(dir: &File, files: &Files<'_>, body: &[u8], first: bool) -> Result<(), SourceError> {
    if body.len() > APPROVAL_BYTES {
        return Err(SourceError::Limit);
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = File::from(
        openat(dir, NEXT, flags, Mode::from_raw_mode(0o600)).map_err(|_| SourceError::Io)?,
    );
    let write = || -> Result<(), SourceError> {
        files.trusted(&file, false)?;
        (&file)
            .write_all(body)
            .and_then(|()| file.sync_all())
            .map_err(|_| SourceError::Io)?;
        files.verify()?;
        // On first import there was no approval descriptor to revalidate.
        let flags = if first {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        renameat_with(dir, NEXT, dir, INDICATORS, flags).map_err(|e| match e {
            Errno::EXIST => SourceError::Changed,
            _ => SourceError::Io,
        })
    };
    if let Err(error) = write() {
        let _ = unlinkat(dir, NEXT, AtFlags::empty());
        return Err(error);
    }
    dir.sync_all().map_err(|_| SourceError::Io)
}
