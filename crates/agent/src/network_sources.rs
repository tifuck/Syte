//! Independently approved, local-only inputs for the network worker.
//! Load off the event path. Only the operator's fixed approval files can
//! designate data, never the data directory, packet input or a peer.
//! See `crates/agent/NETWORK-SOURCES.md` for the file and reload contract.

use std::fs::File;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags, ResolveFlags, fstatfs, open, openat2};
use rustix::io::Errno;
use syte_common::{Sha256, WallTime};
use syte_engine::ioc::FileIdentity;
use syte_engine::ioc::limits::ID_MAX_BYTES;
use syte_engine::ioc::network::{self, Approval, NetworkIndicators};
use syte_engine::network_context::{self, ContextError, ContextPin, NetworkContext, PeerContext};

pub mod import;

const CONTEXT: &str = "network-context.approved";
const INDICATORS: &str = "network-indicators.approved";
const APPROVAL_BYTES: usize = 4096;
const LOAD_TIME: Duration = Duration::from_secs(1);

/// Effective permissions, not requested settings. All disabled by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scope {
    /// Allow offline display estimates only.
    pub context: bool,
    /// Allow live audit-only indicator matching.
    pub indicators: bool,
    /// Also allow domain lists. Requires indicators and active DNS collection.
    pub dns: bool,
}

/// Reasons to refuse a publication. No candidate text or paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    /// Absent or regressed UTC reading.
    Clock,
    /// All loaded indicator lists have expired.
    Expired,
    /// An operator or a signed replacement withdrew the publication.
    Withdrawn,
    /// Required data missing, unreadable or unsupported filesystem operation.
    Io,
    /// Unsupported mount, unsafe file, directory or link.
    Unsafe,
    /// File identity, size or contents changed during loading.
    Changed,
    /// Input exceeds its count or byte budget.
    Limit,
    /// Reload time budget exhausted.
    Deadline,
    /// Bad operator approval or source identity mismatch.
    Approval,
    /// No trusted update key verified the detached signature.
    Signature,
    /// Replayed edition or regressed publication time.
    Downgrade,
    /// The operator did not opt into all requested lists.
    Scope,
    /// Refused display data.
    Context(ContextError),
    /// Refused audit indicators.
    Indicators(network::LoadError),
}

impl SourceError {
    /// Fixed public diagnostics only; never include list names, paths or data.
    pub(crate) fn indicator_reason(self) -> &'static str {
        match self {
            Self::Clock => "clock_unavailable",
            Self::Expired => "source_expired",
            Self::Withdrawn => "source_withdrawn",
            Self::Indicators(network::LoadError::Time) => "invalid_validity",
            Self::Io => "source_unreadable",
            _ => "source_refused",
        }
    }
}

/// Independent load outcomes. Context cannot arm or disarm detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// True if an approved display generation was loaded.
    pub context: Result<bool, SourceError>,
    /// Loaded lists. Zero when disabled or no approvals apply.
    pub indicators: Result<usize, SourceError>,
}

struct Approved {
    set: NetworkIndicators,
    count: usize,
    first_expiry: WallTime,
    last_expiry: WallTime,
}

/// Owned by one worker. Borrow results only for the current lookup.
#[derive(Default)]
pub struct NetworkSources {
    context: NetworkContext,
    indicators: Option<Approved>,
    latest: Option<WallTime>,
}

impl NetworkSources {
    /// Drop both snapshots on pause, disable or loss of authority. Keep the
    /// UTC high-water mark so a rollback cannot revive an expired approval.
    pub fn revoke(&mut self) {
        self.context.clear();
        self.indicators = None;
    }

    /// Replace both snapshots from scratch at startup and reload. The caller
    /// must also invalidate derived state, including on refusal or removal.
    pub fn reload(&mut self, scope: Scope, now: Option<WallTime>) -> Report {
        self.reload_at(scope, now, Path::new("/"), 0)
    }

    fn reload_at(&mut self, scope: Scope, now: Option<WallTime>, root: &Path, uid: u32) -> Report {
        self.revoke();
        let clock = self.clock(now);
        let indicators = if scope.indicators {
            clock.and_then(|now| {
                let mut files = Files::new(root, uid);
                let Some(approved) = files.indicators(now, scope.dns)? else {
                    return Ok(0);
                };
                files.verify()?;
                let count = approved.count;
                self.indicators = Some(approved);
                Ok(count)
            })
        } else {
            Ok(0)
        };
        let context = if scope.context {
            clock.and_then(|now| {
                let mut files = Files::new(root, uid);
                let Some(ctx) = files.context(now)? else {
                    return Ok(false);
                };
                files.verify()?;
                self.context = ctx;
                Ok(true)
            })
        } else {
            Ok(false)
        };
        Report {
            context,
            indicators,
        }
    }

    fn clock(&mut self, now: Option<WallTime>) -> Result<WallTime, SourceError> {
        let Some(now) = now.filter(|t| t.as_unix_nanos() != 0 && Some(*t) >= self.latest) else {
            self.revoke();
            return Err(SourceError::Clock);
        };
        self.latest = Some(now);
        Ok(now)
    }

    /// Approximate display context only. Never score, store or cache the result.
    pub fn context(
        &mut self,
        peer: IpAddr,
        now: Option<WallTime>,
    ) -> Result<Option<PeerContext<'_>>, SourceError> {
        let now = self.clock(now)?;
        self.context
            .lookup(peer, Some(now))
            .map_err(SourceError::Context)
    }

    /// Health may mark partial or total expiry without reading the index.
    pub(crate) fn indicator_expiries(&self) -> Option<(WallTime, WallTime)> {
        self.indicators
            .as_ref()
            .map(|a| (a.first_expiry, a.last_expiry))
    }

    /// Pass the **same current UTC reading** to the engine lookup. Individual
    /// lists expire there; release the index after the last expiry. Neither
    /// absence nor an error permits fallback to an ordinary IOC list.
    pub fn indicators(
        &mut self,
        now: Option<WallTime>,
    ) -> Result<Option<&NetworkIndicators>, SourceError> {
        let now = self.clock(now)?;
        if self
            .indicators
            .as_ref()
            .is_some_and(|a| now >= a.last_expiry)
        {
            self.indicators = None;
            return Err(SourceError::Expired);
        }
        Ok(self.indicators.as_ref().map(|a| &a.set))
    }
}

struct Pin<'a> {
    kind: &'a str,
    id: &'a str,
    approval: Approval,
    size: Option<usize>,
}

fn positive(text: &str) -> Result<u64, SourceError> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SourceError::Approval);
    }
    text.parse().map_err(|_| SourceError::Approval)
}

fn fields<const N: usize>(line: &str) -> Result<[&str; N], SourceError> {
    let mut parts = line.split('\t');
    let mut out = [""; N];
    for field in &mut out {
        *field = parts.next().ok_or(SourceError::Approval)?;
    }
    parts
        .next()
        .is_none()
        .then_some(out)
        .ok_or(SourceError::Approval)
}

fn add_pin<'a>(
    pins: &mut Vec<Pin<'a>>,
    [kind, source, terms, id, digest, start, end]: [&'a str; 7],
    size: Option<usize>,
) -> Result<(), SourceError> {
    let bad = SourceError::Approval;
    match (kind, source, terms) {
        ("context", "operator-authored", "local-display-only") => {
            u32::try_from(positive(id)?).map_err(|_| bad)?;
        }
        ("ip" | "domain", "in-house", "MIT OR Apache-2.0")
            if id.starts_with("local-")
                && id.len() <= ID_MAX_BYTES
                && !id.ends_with('-')
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') => {}
        _ => return Err(bad),
    }
    if pins.iter().any(|p| p.id == id) {
        return Err(bad);
    }
    let approval = Approval {
        sha256: digest.parse::<Sha256>().map_err(|_| bad)?,
        published: WallTime::from_unix_nanos(positive(start)?),
        expires: WallTime::from_unix_nanos(positive(end)?),
    };
    pins.push(Pin {
        kind,
        id,
        approval,
        size,
    });
    Ok(())
}

fn approvals(bytes: &[u8]) -> Result<Vec<Pin<'_>>, SourceError> {
    let bad = SourceError::Approval;
    let text = std::str::from_utf8(bytes).map_err(|_| bad)?;
    let rows = text
        .strip_prefix("syte-network-approval-v1\n")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(bad)?;
    let mut pins: Vec<Pin<'_>> = Vec::new();
    for row in rows.split('\n') {
        if pins.len() == network::MAX_LISTS {
            return Err(SourceError::Limit);
        }
        add_pin(&mut pins, fields(row)?, None)?;
    }
    Ok(pins)
}

// Pins live through parsing and revalidation, not through subsequent lookups.
struct Files<'a> {
    root: &'a Path,
    uid: u32,
    started: Instant,
    pins: Vec<(String, File, FileIdentity)>,
}

impl<'a> Files<'a> {
    fn new(root: &'a Path, uid: u32) -> Self {
        Self {
            root,
            uid,
            started: Instant::now(),
            pins: Vec::new(),
        }
    }

    fn budget(&self) -> Result<(), SourceError> {
        if self.started.elapsed() >= LOAD_TIME {
            return Err(SourceError::Deadline);
        }
        Ok(())
    }

    fn trusted(&self, file: &File, directory: bool) -> Result<(), SourceError> {
        let meta = file.metadata().map_err(|_| SourceError::Io)?;
        if meta.uid() != self.uid
            || meta.mode() & 0o022 != 0
            || if directory {
                !meta.is_dir()
            } else {
                !meta.is_file() || meta.nlink() != 1
            }
        {
            return Err(SourceError::Unsafe);
        }
        Ok(())
    }

    // No mount crossings, including bind mounts, and no read-open of a
    // device or FIFO. Only absence of the approval file disables a source.
    fn pin(&self, name: &str) -> Result<Option<File>, SourceError> {
        self.pin_path(name, false)
    }

    fn pin_path(&self, name: &str, directory: bool) -> Result<Option<File>, SourceError> {
        self.budget()?;
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir =
            File::from(open(self.root, flags, Mode::empty()).map_err(|_| SourceError::Io)?);
        let magic = (fstatfs(&dir).map_err(|_| SourceError::Io)?.f_type as u64) & 0xffff_ffff;
        // ext2/3/4, XFS and Btrfs. Synthetic roots may use tmpfs or overlayfs.
        if !(matches!(magic, 0xef53 | 0x5846_5342 | 0x9123_683e)
            || cfg!(test) && matches!(magic, 0x0102_1994 | 0x794c_7630))
        {
            return Err(SourceError::Unsafe);
        }
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
        for part in ["etc", "syte"]
            .into_iter()
            .chain(name.split_terminator('/'))
        {
            self.trusted(&dir, true)?;
            dir = match openat2(&dir, part, flags, Mode::empty(), resolve) {
                Ok(fd) => File::from(fd),
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::XDEV | Errno::LOOP) => return Err(SourceError::Unsafe),
                Err(_) => return Err(SourceError::Io),
            };
        }
        self.trusted(&dir, directory)?;
        Ok(Some(dir))
    }

    fn read(&mut self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, SourceError> {
        let Some(pin) = self.pin(name)? else {
            return Ok(None);
        };
        let id = FileIdentity::of(&pin).map_err(|_| SourceError::Unsafe)?;
        let size = usize::try_from(id.size()).map_err(|_| SourceError::Limit)?;
        if size > limit {
            return Err(SourceError::Limit);
        }
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let link = format!("/proc/self/fd/{}", pin.as_raw_fd());
        let file = File::from(open(link, flags, Mode::empty()).map_err(|_| SourceError::Io)?);
        self.trusted(&file, false)?;
        if FileIdentity::of(&file).ok() != Some(id) {
            return Err(SourceError::Changed);
        }
        self.budget()?;
        let mut bytes = vec![0; size + 1];
        if rustix::io::read(&file, &mut bytes[..]).map_err(|_| SourceError::Io)? != size
            || FileIdentity::of(&file).ok() != Some(id)
        {
            return Err(SourceError::Changed);
        }
        self.budget()?;
        bytes.truncate(size);
        self.pins.push((name.to_owned(), pin, id));
        Ok(Some(bytes))
    }

    fn verify(&self) -> Result<(), SourceError> {
        // Recheck the approval last, after every candidate path.
        for (name, _, id) in self.pins.iter().rev() {
            let current = self.pin(name)?.ok_or(SourceError::Changed)?;
            if FileIdentity::of(&current).ok() != Some(*id) {
                return Err(SourceError::Changed);
            }
        }
        self.budget()
    }

    fn context(&mut self, now: WallTime) -> Result<Option<NetworkContext>, SourceError> {
        let Some(manifest) = self.read(CONTEXT, APPROVAL_BYTES)? else {
            return Ok(None);
        };
        let pins = approvals(&manifest)?;
        let [
            Pin {
                kind, id, approval, ..
            },
        ] = pins.as_slice()
        else {
            return Err(SourceError::Approval);
        };
        if *kind != "context" {
            return Err(SourceError::Approval);
        }
        let bytes = self
            .read("network.d/context.tsv", network_context::MAX_BYTES)?
            .ok_or(SourceError::Io)?;
        let header =
            format!("syte-network-context-v1\toperator-authored\tlocal-display-only\t{id}\t");
        if !bytes.starts_with(header.as_bytes()) {
            return Err(SourceError::Approval);
        }
        let pin = ContextPin {
            digest: approval.sha256,
            published: approval.published,
            expires: approval.expires,
        };
        let mut context = NetworkContext::default();
        context
            .replace(&bytes, pin, Some(now))
            .map_err(SourceError::Context)?;
        Ok(Some(context))
    }

    fn indicators(&mut self, now: WallTime, dns: bool) -> Result<Option<Approved>, SourceError> {
        let Some(manifest) = self.read(INDICATORS, APPROVAL_BYTES)? else {
            return Ok(None);
        };
        if manifest.starts_with(b"syte-network-approval-v1\n") {
            self.index(approvals(&manifest)?, None, now, dns)
        } else {
            import::load(self, &manifest, now, dns)
        }
    }

    fn index(
        &mut self,
        pins: Vec<Pin<'_>>,
        publication: Option<network::Publication>,
        now: WallTime,
        dns: bool,
    ) -> Result<Option<Approved>, SourceError> {
        let mut remaining = network::MAX_BYTES;
        let mut files = Vec::new();
        for pin in pins {
            let Pin {
                kind,
                id,
                approval,
                size,
            } = pin;
            match kind {
                "domain" if !dns => continue,
                "ip" | "domain" => {}
                _ => return Err(SourceError::Approval),
            }
            let name = if publication.is_some() {
                format!("network.d/{}.list", approval.sha256)
            } else {
                format!("network.d/{id}.list")
            };
            let bytes = self
                .read(&name, remaining.min(size.unwrap_or(remaining)))?
                .ok_or(SourceError::Io)?;
            remaining -= bytes.len();
            if size.is_some_and(|expected| expected != bytes.len()) {
                return Err(SourceError::Changed);
            }
            files.push((bytes, pin));
        }
        let expiries = files.iter().map(|(_, pin)| pin.approval.expires);
        let (Some(first_expiry), Some(last_expiry)) = (expiries.clone().min(), expiries.max())
        else {
            return Ok(None);
        };
        let inputs: Vec<_> = files
            .iter()
            .map(|(bytes, pin)| (bytes.as_slice(), pin.approval))
            .collect();
        let set = match publication {
            Some(import) => NetworkIndicators::load_import(&inputs, Some(now), import),
            None => NetworkIndicators::load(&inputs, Some(now)),
        }
        .map_err(|error| match error {
            network::LoadError::Time
                if now >= last_expiry && inputs.iter().all(|(_, p)| p.published < p.expires) =>
            {
                SourceError::Expired
            }
            _ => SourceError::Indicators(error),
        })?;
        for (bytes, pin) in &files {
            let header = format!("#ioc-list 1\n#type: {}\n#id: {}\n", pin.kind, pin.id);
            if !bytes.starts_with(header.as_bytes()) {
                return Err(SourceError::Approval);
            }
        }
        Ok(Some(Approved {
            set,
            count: files.len(),
            first_expiry,
            last_expiry,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use sha2::Digest;

    use super::*;
    use crate::test_support::TempDir;

    mod offline;

    const ALL: Scope = Scope {
        context: true,
        indicators: true,
        dns: true,
    };
    const EMPTY: Report = Report {
        context: Ok(false),
        indicators: Ok(0),
    };
    const LOADED: Report = Report {
        context: Ok(true),
        indicators: Ok(2),
    };
    const MAGIC: &str = "syte-network-approval-v1\n";
    const IP: &str = "network.d/local-ip.list";
    const DOMAIN: &str = "network.d/local-names.list";
    const DISPLAY: &str = "network.d/context.tsv";

    fn time(ns: u64) -> Option<WallTime> {
        Some(WallTime::from_unix_nanos(ns))
    }

    fn synthetic_peer() -> IpAddr {
        // First address beyond the excluded documentation range, as in the engine tests.
        Ipv4Addr::from_bits(Ipv4Addr::new(192, 0, 2, 255).to_bits() + 1).into()
    }

    fn sha(bytes: &str) -> Sha256 {
        Sha256::from_bytes(sha2::Sha256::digest(bytes).into())
    }

    fn list(kind: &str, id: &str, entry: &str) -> String {
        format!(
            "#ioc-list 1\n#type: {kind}\n#id: {id}\n#source: in-house\n#license: MIT OR Apache-2.0\n#date: 1970-01-01\n{entry}\n"
        )
    }

    fn ip_pin(text: &str) -> String {
        format!(
            "ip\tin-house\tMIT OR Apache-2.0\tlocal-ip\t{}\t100\t200\n",
            sha(text)
        )
    }

    struct Fixture(TempDir);

    impl Fixture {
        fn new() -> Self {
            let f = Self(TempDir::new("network-sources"));
            for dir in ["", "etc", "etc/syte", "etc/syte/network.d"] {
                let path = f.0.path().join(dir);
                fs::create_dir_all(&path).unwrap();
                fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
            }
            let ctx = format!(
                "syte-network-context-v1\toperator-authored\tlocal-display-only\t1\t100\t250\n{}/32\tEX\tExample Land\t64496\tExample Network\n",
                synthetic_peer()
            );
            let ip = list("ip", "local-ip", "192.0.2.0/24");
            let domain = list("domain", "local-names", "example.com");
            f.put(DISPLAY, &ctx);
            f.put(IP, &ip);
            f.put(DOMAIN, &domain);
            f.put(
                CONTEXT,
                &format!(
                    "{MAGIC}context\toperator-authored\tlocal-display-only\t1\t{}\t100\t250\n",
                    sha(&ctx)
                ),
            );
            f.put(
                INDICATORS,
                &format!(
                    "{MAGIC}{}domain\tin-house\tMIT OR Apache-2.0\tlocal-names\t{}\t100\t300\n",
                    ip_pin(&ip),
                    sha(&domain)
                ),
            );
            f
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0
                .path()
                .join(format!("etc/syte/{name}").trim_end_matches('/'))
        }

        fn put(&self, name: &str, text: &str) {
            fs::write(self.path(name), text).unwrap();
            fs::set_permissions(self.path(name), Permissions::from_mode(0o600)).unwrap();
        }

        fn uid(&self) -> u32 {
            self.0.path().metadata().unwrap().uid()
        }

        fn load(&self, sources: &mut NetworkSources, scope: Scope, ns: u64) -> Report {
            sources.reload_at(scope, time(ns), self.0.path(), self.uid())
        }
    }

    #[test]
    fn separate_opt_ins_removal_and_revocation() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        assert_eq!(s.reload(Scope::default(), None), EMPTY);
        assert_eq!(f.load(&mut s, ALL, 100), LOADED);
        let peer = synthetic_peer();
        let ctx = s.context(peer, time(110)).unwrap().unwrap();
        assert_eq!(
            (ctx.edition, ctx.organization, ctx.age_ns),
            (1, "Example Network", 10)
        );
        let name = "example.com".into();
        let set = s.indicators(time(110)).unwrap().unwrap();
        assert_eq!(
            set.lookup_domain(&name, time(110))
                .unwrap()
                .hit
                .unwrap()
                .list,
            "local-names"
        );
        let first = set.generation();
        fs::remove_file(f.path(DOMAIN)).unwrap();
        let scope = Scope {
            dns: false,
            context: false,
            ..ALL
        };
        assert_eq!(
            f.load(&mut s, scope, 111),
            Report {
                indicators: Ok(1),
                ..EMPTY
            }
        );
        assert_eq!(s.context(peer, time(111)), Ok(None));
        let set = s.indicators(time(111)).unwrap().unwrap();
        assert_ne!(set.generation(), first);
        assert_eq!(
            set.lookup_domain(&name, time(111)),
            Err(network::Gap::Absent)
        );
        assert_eq!(
            set.lookup_peer("192.0.2.1:80".parse().unwrap(), time(111))
                .unwrap()
                .hit
                .unwrap()
                .list,
            "local-ip"
        );
        s.revoke();
        assert!(s.indicators(time(112)).unwrap().is_none());
        let scope = Scope {
            indicators: false,
            ..ALL
        };
        assert_eq!(
            f.load(&mut s, scope, 113),
            Report {
                context: Ok(true),
                ..EMPTY
            }
        );
        assert!(s.indicators(time(113)).unwrap().is_none());
        for approval in [INDICATORS, CONTEXT] {
            fs::rename(f.path(approval), f.path("network.d").join(approval)).unwrap();
        }
        assert_eq!(f.load(&mut s, ALL, 114), EMPTY);
        assert_eq!(s.context(peer, time(114)), Ok(None));
    }

    #[test]
    fn failures_drop_the_affected_generation_without_crossing_scopes() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        assert_eq!(f.load(&mut s, ALL, 100), LOADED);
        let old = fs::read_to_string(f.path(DISPLAY)).unwrap();
        f.put(DISPLAY, &old.replace("Land", "Lands"));
        assert_eq!(
            f.load(&mut s, ALL, 101),
            Report {
                context: Err(SourceError::Context(ContextError::Digest)),
                ..LOADED
            }
        );
        assert_eq!(s.context(synthetic_peer(), time(101)), Ok(None));
        assert!(s.indicators(time(101)).unwrap().is_some());
        f.put(DISPLAY, &old);
        let changed = list("ip", "local-ip", "198.51.100.1");
        f.put(IP, &changed);
        assert_eq!(
            f.load(&mut s, ALL, 102),
            Report {
                indicators: Err(SourceError::Indicators(network::LoadError::Digest)),
                ..LOADED
            }
        );
        assert!(s.indicators(time(102)).unwrap().is_none());
        assert!(s.context(synthetic_peer(), time(102)).unwrap().is_some());
        f.put(INDICATORS, &format!("{MAGIC}{}", ip_pin(&changed)));
        assert_eq!(f.load(&mut s, ALL, 103).indicators, Ok(1));
        let set = s.indicators(time(103)).unwrap().unwrap();
        assert!(
            set.lookup_peer("192.0.2.1:80".parse().unwrap(), time(103))
                .unwrap()
                .hit
                .is_none()
        );
        fs::remove_file(f.path(IP)).unwrap();
        assert_eq!(f.load(&mut s, ALL, 104).indicators, Err(SourceError::Io));
        assert!(s.indicators(time(104)).unwrap().is_none());
    }

    #[test]
    fn match_time_expiry_and_clock_faults_never_resurrect_old_data() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        assert_eq!(
            f.load(&mut s, ALL, 99).indicators,
            Err(SourceError::Indicators(network::LoadError::Time))
        );
        assert_eq!(f.load(&mut s, ALL, 100), LOADED);
        assert_eq!(s.indicators(None).err(), Some(SourceError::Clock));
        assert_eq!(s.context(synthetic_peer(), time(100)), Ok(None));
        assert!(s.indicators(time(100)).unwrap().is_none());
        assert_eq!(f.load(&mut s, ALL, 110), LOADED);
        assert_eq!(
            f.load(&mut s, ALL, 109),
            Report {
                context: Err(SourceError::Clock),
                indicators: Err(SourceError::Clock)
            }
        );
        assert_eq!(f.load(&mut s, ALL, 110), LOADED);
        assert_eq!(s.indicator_expiries(), time(200).zip(time(300)));
        let set = s.indicators(time(200)).unwrap().unwrap();
        assert_eq!(
            set.lookup_peer("192.0.2.1:80".parse().unwrap(), time(200)),
            Err(network::Gap::Expired)
        );
        assert!(
            set.lookup_domain(&"example.com".into(), time(200))
                .unwrap()
                .hit
                .is_some()
        );
        assert_eq!(
            s.context(synthetic_peer(), time(250)),
            Err(SourceError::Context(ContextError::Expired))
        );
        assert_eq!(s.indicators(time(300)).err(), Some(SourceError::Expired));
        assert_eq!(s.indicator_expiries(), None);
        assert_eq!(
            f.load(&mut s, ALL, 300).indicators,
            Err(SourceError::Expired)
        );
        assert_eq!(s.indicators(time(299)).err(), Some(SourceError::Clock));
        s.revoke();
        assert_eq!(f.load(&mut s, ALL, 150).indicators, Err(SourceError::Clock));
        assert!(s.indicators(time(301)).unwrap().is_none());
        assert_eq!(f.load(&mut s, Scope::default(), 350), EMPTY);
        assert_eq!(f.load(&mut s, ALL, 330).context, Err(SourceError::Clock));
    }

    #[test]
    fn strict_authority_and_bound_source_identity() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        let row = ip_pin("text");
        for bad in [
            row.replace("in-house", "external"),
            row.replace("MIT OR Apache-2.0", "MIT"),
            row.replace("local-ip", "local-../ip"),
            row.replace("\t100", "\t0100"),
            row.replace("\t200", "\t0"),
            row.replace("\t200", "\t200\textra"),
            row.replace('\n', "\r\n"),
            row.repeat(2),
            row.trim_end().to_owned(),
            String::new(),
        ] {
            f.put(INDICATORS, &format!("{MAGIC}{bad}"));
            assert_eq!(
                f.load(&mut s, ALL, 100).indicators,
                Err(SourceError::Approval)
            );
        }
        for bytes in [
            list("ip", "local-other", "192.0.2.1"),
            list("domain", "local-ip", "example.com"),
        ] {
            f.put(IP, &bytes);
            f.put(INDICATORS, &format!("{MAGIC}{}", ip_pin(&bytes)));
            assert_eq!(
                f.load(&mut s, ALL, 100).indicators,
                Err(SourceError::Approval)
            );
        }
        let ctx = fs::read_to_string(f.path(CONTEXT)).unwrap();
        f.put(CONTEXT, &ctx.replace("\t1\t", "\t2\t"));
        assert_eq!(f.load(&mut s, ALL, 100).context, Err(SourceError::Approval));
    }

    #[test]
    fn reject_untrusted_directories_links_files_and_fifos() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        assert_eq!(
            s.reload_at(ALL, time(100), f.0.path(), f.uid() ^ 1).context,
            Err(SourceError::Unsafe)
        );
        for name in ["", "network.d", DISPLAY, CONTEXT] {
            let path = f.path(name);
            let previous = path.metadata().unwrap().permissions();
            fs::set_permissions(&path, Permissions::from_mode(0o777)).unwrap();
            assert_eq!(f.load(&mut s, ALL, 100).context, Err(SourceError::Unsafe));
            fs::set_permissions(&path, previous).unwrap();
            fs::rename(&path, f.0.path().join("actual")).unwrap();
            symlink(f.0.path().join("actual"), path.as_path()).unwrap();
            assert_eq!(f.load(&mut s, ALL, 100).context, Err(SourceError::Unsafe));
            fs::remove_file(&path).unwrap();
            fs::rename(f.0.path().join("actual"), path).unwrap();
        }
        fs::hard_link(f.path(IP), f.path("copy")).unwrap();
        assert_eq!(
            f.load(&mut s, ALL, 100).indicators,
            Err(SourceError::Unsafe)
        );
        fs::remove_file(f.path(CONTEXT)).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            f.path(CONTEXT),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(f.load(&mut s, ALL, 100).context, Err(SourceError::Unsafe));
    }

    #[test]
    fn refusal_on_limits_and_mid_load_replacement() {
        let f = Fixture::new();
        let mut s = NetworkSources::default();
        for name in [CONTEXT, DISPLAY] {
            let mut files = Files::new(f.0.path(), f.uid());
            assert!(files.context(time(100).unwrap()).unwrap().is_some());
            let bytes = fs::read_to_string(f.path(name)).unwrap();
            f.put("next", &bytes);
            fs::rename(f.path("next"), f.path(name)).unwrap();
            assert_eq!(files.verify(), Err(SourceError::Changed));
        }
        let mut manifest = MAGIC.to_owned();
        for i in 0..=network::MAX_LISTS {
            manifest.push_str(&ip_pin("list").replace("local-ip", &format!("local-{i}")));
        }
        assert_eq!(
            approvals(manifest.as_bytes()).err(),
            Some(SourceError::Limit)
        );
        let mut files = Files::new(f.0.path(), f.uid());
        files.started -= LOAD_TIME;
        assert_eq!(
            files.read(CONTEXT, APPROVAL_BYTES),
            Err(SourceError::Deadline)
        );
        fs::File::create(f.path(DOMAIN))
            .unwrap()
            .set_len(network::MAX_BYTES as u64)
            .unwrap();
        assert_eq!(f.load(&mut s, ALL, 100).indicators, Err(SourceError::Limit));
        f.put(CONTEXT, &"x".repeat(APPROVAL_BYTES + 1));
        assert_eq!(f.load(&mut s, ALL, 100).context, Err(SourceError::Limit));
    }
}
