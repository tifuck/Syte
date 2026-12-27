//! Optional notification-only home watches. An inotify name is a hint, not
//! a writer or inode identity. Report only a separately pinned observation
//! of the current slot, never a source name or a process.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{
    AtFlags, Mode, OFlags, ResolveFlags, StatxFlags, fstatfs, inotify, open, openat2, statx,
};
use rustix::io::Errno;
use syte_common::{
    CheckHistory, CheckScope, CheckTimes, Counter, EventKind, EventPayload, FileEvent, FileMeta,
    GroupId, Ident, MessageText, PathText, Sensor, SensorContext, SensorError, SensorEvent, UserId,
    WallTime,
};
use syte_engine::alert::AgentAlert;
use syte_engine::ioc::FileIdentity;

use super::file::FileHealth;
use crate::alerts::{boot_ns, health_clock};
use crate::control::access::{DB_LINE_MAX_BYTES, DB_MAX_BYTES};
use crate::pipeline::CounterSource;
use crate::runner::MAX_POLL_TIMEOUT;

const MAX_HOMES: usize = 32;
const REFRESH: Duration = Duration::from_secs(30);
const PASSWD_RETRY: Duration = Duration::from_secs(1);
const LOST: u32 = libc::IN_MOVE_SELF | libc::IN_DELETE_SELF | libc::IN_IGNORED | libc::IN_UNMOUNT;

#[derive(Debug, Default)]
struct Stats {
    downloads: AtomicU64,
    persistence: AtomicU64,
    downloads_checked: AtomicU64,
    persistence_checked: AtomicU64,
    missing: AtomicU64,
    unsupported: AtomicU64,
    limited: AtomicU64,
    passwd: AtomicU64,
    expired: AtomicU64,
    failed: AtomicU64,
    overflow: AtomicU64,
    late: AtomicU64,
    rejected: AtomicU64,
}

impl CounterSource for Stats {
    fn successes(&self, times: &mut CheckTimes) {
        // A new mark clears only its own scope, so merge the two resettable stamps here.
        let history = CheckHistory::default();
        history.record(
            CheckScope::ScanDownloads,
            self.downloads_checked.load(Acquire),
        );
        history.record(
            CheckScope::WatchUserPersistence,
            self.persistence_checked.load(Acquire),
        );
        times.include(&history);
    }

    fn counters(&self, out: &mut Vec<Counter>) {
        for (suffix, counter) in [
            ("downloads.watched", &self.downloads),
            ("persistence.watched", &self.persistence),
            ("roots.missing", &self.missing),
            ("roots.unsupported", &self.unsupported),
            ("homes.limited", &self.limited),
            ("passwd.failed", &self.passwd),
            ("roots.expired", &self.expired),
            ("failed", &self.failed),
            ("lost.overflow", &self.overflow),
            ("roots.late", &self.late),
            ("records.rejected", &self.rejected),
        ] {
            if let Ok(name) = Ident::new(&format!("sensor.home.{suffix}")) {
                out.push(Counter {
                    name,
                    value: counter.load(Relaxed),
                });
            }
        }
    }
}

struct Homes {
    name: Ident,
    scopes: Vec<Scope>,
    stats: Arc<Stats>,
    health: Arc<FileHealth>,
}

type Registration = (Box<dyn Sensor>, Arc<dyn CounterSource>, Arc<FileHealth>);

pub(super) fn sensor(downloads: bool, persistence: bool) -> Registration {
    let mut scopes = Vec::new();
    if downloads {
        scopes.push(Scope::Downloads);
    }
    if persistence {
        scopes.extend([Scope::Shell, Scope::Ssh, Scope::Autostart, Scope::Units]);
    }
    let stats = Arc::<Stats>::default();
    let health = Arc::<FileHealth>::default();
    let homes = Homes {
        name: Ident::new("home").unwrap_or_else(|_| unreachable!("literal sensor name")),
        scopes,
        stats: Arc::clone(&stats),
        health: Arc::clone(&health),
    };
    (Box::new(homes), stats, health)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scope {
    Downloads,
    Shell,
    Ssh,
    Autostart,
    Units,
}

fn leaf(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..")
        && name.len() <= 255
        && !name.contains(&b'/')
        && !name.contains(&0)
}

impl Scope {
    fn components(self) -> &'static [&'static str] {
        match self {
            Self::Downloads => &["Downloads"],
            Self::Shell => &[],
            Self::Ssh => &[".ssh"],
            Self::Autostart => &[".config", "autostart"],
            Self::Units => &[".config", "systemd", "user"],
        }
    }

    fn accepts(self, name: &[u8]) -> bool {
        leaf(name)
            && match self {
                Self::Downloads | Self::Units => true,
                Self::Shell => {
                    matches!(
                        name,
                        b".profile" | b".bashrc" | b".bash_profile" | b".zshrc"
                    )
                }
                Self::Ssh => matches!(name, b"authorized_keys" | b"authorized_keys2"),
                Self::Autostart => name.ends_with(b".desktop"),
            }
    }

    fn marked(self, stats: &Stats) {
        let checked = if self == Self::Downloads {
            &stats.downloads_checked
        } else {
            &stats.persistence_checked
        };
        checked.store(0, Release);
        self.gauge(stats).fetch_add(1, Relaxed);
    }

    fn gauge(self, stats: &Stats) -> &AtomicU64 {
        if self == Self::Downloads {
            &stats.downloads
        } else {
            &stats.persistence
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Home {
    user: String,
    uid: u32,
}

fn account(line: &[u8]) -> Option<Home> {
    if line.len() > DB_LINE_MAX_BYTES || line.contains(&0) {
        return None;
    }
    let mut fields = line.split(|&b| b == b':');
    let user = fields.next()?;
    let uid = fields.nth(1)?;
    let home = fields.nth(2)?;
    fields.next()?;
    if fields.next().is_some()
        || !leaf(user)
        || matches!(user.first(), Some(b'#' | b'+' | b'-'))
        || home.strip_prefix(b"/home/")? != user
        || uid.len() > 10
        || !uid.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let uid = std::str::from_utf8(uid).ok()?.parse().ok()?;
    (1000..60000).contains(&uid).then_some(Home {
        user: std::str::from_utf8(user).ok()?.to_owned(),
        uid,
    })
}

fn pin(parent: &File, name: &[u8], flags: OFlags) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OFlags::PATH | OFlags::CLOEXEC | flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn trusted(file: &File, uid: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn mount_id(file: &File) -> io::Result<u64> {
    let flags = StatxFlags::MNT_ID;
    let stat = statx(
        file,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        flags,
    )?;
    if stat.stx_mask & flags.bits() == 0 || stat.stx_mnt_id == 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(stat.stx_mnt_id)
}

/// Both pins must still be held: even the same inode can have a new covering mount.
pub(crate) fn same_mount(a: &File, b: &File) -> bool {
    matches!((mount_id(a), mount_id(b)), (Ok(left), Ok(right)) if left == right)
}

fn local_filesystem(magic: u64) -> bool {
    // ext2/3/4, Btrfs and XFS.
    matches!(magic, 0xef53 | 0x9123_683e | 0x5846_5342)
}

/// The only permitted mount crossing is the literal /home component.
/// All subsequent lookups use NO_XDEV relative to this descriptor.
pub(crate) fn pin_home_root(root: &File, system_uid: u32) -> io::Result<File> {
    trusted(root, system_uid)?;
    // A directory lookup must not trigger an automounter. Check the
    // terminal component first and require the same mount on the pin.
    let flags = AtFlags::SYMLINK_NOFOLLOW
        | AtFlags::from_bits_retain(libc::AT_NO_AUTOMOUNT as _)
        | AtFlags::STATX_DONT_SYNC;
    let before = statx(root, "home", flags, StatxFlags::MNT_ID)?;
    let automount = u64::from(libc::STATX_ATTR_AUTOMOUNT.cast_unsigned());
    if before.stx_attributes.bits() & automount != 0
        || before.stx_mask & StatxFlags::MNT_ID.bits() == 0
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // O_DIRECTORY can trigger autofs even with O_PATH. Check the pin instead.
    let base = File::from(openat2(
        root,
        "home",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    let magic = (fstatfs(&base)?.f_type as u64) & 0xffff_ffff;
    // Synthetic roots may live on tmpfs or overlayfs, never across a mount.
    let fixture =
        cfg!(test) && matches!(magic, 0x0102_1994 | 0x794c_7630) && same_mount(root, &base);
    if (!local_filesystem(magic) && !fixture) || mount_id(&base)? != before.stx_mnt_id {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if !base.metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    trusted(&base, system_uid)?;
    Ok(base)
}

fn passwd(root: &File) -> io::Result<File> {
    let etc = pin(root, b"etc", OFlags::DIRECTORY)?;
    trusted(&etc, 0)?;
    let file = pin(&etc, b"passwd", OFlags::empty())?;
    trusted(&file, 0)?;
    if file.metadata()?.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

struct Accounts {
    _pin: File,
    id: FileIdentity,
    homes: Vec<Home>,
    complete: bool,
}

fn users(bytes: &[u8], stats: &Stats) -> (Vec<Home>, bool) {
    let mut complete = true;
    let mut homes = Vec::<Home>::new();
    let mut seen = HashSet::new();
    for (index, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        if index == 65_536 {
            stats.limited.fetch_add(1, Relaxed);
            return (Vec::new(), false);
        }
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let Some(user) = line.split(|&b| b == b':').next().filter(|u| leaf(u)) else {
            continue;
        };
        if !seen.insert(user) {
            homes.retain(|h| h.user.as_bytes() != user);
        } else if let Some(home) = account(line) {
            if homes.len() < MAX_HOMES {
                homes.push(home);
            } else {
                complete = false;
                stats.limited.fetch_add(1, Relaxed);
            }
        }
    }
    (homes, complete)
}

impl Accounts {
    fn load(root: &File, stats: &Stats) -> Option<Self> {
        let file = passwd(root).ok()?;
        let id = FileIdentity::of(&file).ok()?;
        let size = usize::try_from(id.size()).ok()?;
        if size == 0 || size > DB_MAX_BYTES {
            return None;
        }
        let link = format!("/proc/self/fd/{}", file.as_raw_fd());
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let reader = File::from(open(link, flags, Mode::empty()).ok()?);
        let mut bytes = vec![0; size + 1];
        if FileIdentity::of(&reader).ok()? != id
            || rustix::io::read(&reader, &mut bytes[..]).ok()? != size
            || FileIdentity::of(&passwd(root).ok()?).ok()? != id
        {
            return None;
        }
        let (homes, complete) = users(&bytes[..size], stats);
        Some(Self {
            _pin: file,
            id,
            homes,
            complete,
        })
    }
}

// Keep each ancestor pinned: neither a renamed directory nor reuse of a
// previous inode number may silently transfer coverage to another path.
struct Watch {
    home: Home,
    scope: Scope,
    chain: Vec<File>,
}

impl Watch {
    fn resolve(root: &File, home: &Home, scope: Scope) -> io::Result<Self> {
        let base = pin_home_root(root, 0)?;
        let mut chain = vec![base];
        for part in std::iter::once(home.user.as_str()).chain(scope.components().iter().copied()) {
            let parent = chain.last().ok_or(io::ErrorKind::InvalidData)?;
            let next = pin(parent, part.as_bytes(), OFlags::DIRECTORY)?;
            trusted(&next, home.uid)?;
            chain.push(next);
        }
        Ok(Self {
            home: home.clone(),
            scope,
            chain,
        })
    }

    fn current(&self, root: &File) -> bool {
        Self::resolve(root, &self.home, self.scope).is_ok_and(|now| {
            self.chain.iter().zip(now.chain).all(|(old, new)| {
                same_mount(old, &new)
                    && matches!((old.metadata(), new.metadata()), (Ok(a), Ok(b))
                        if a.dev() == b.dev() && a.ino() == b.ino())
            })
        })
    }

    fn mark(&self, fd: &OwnedFd) -> io::Result<i32> {
        let dir = self.chain.last().ok_or(io::ErrorKind::InvalidData)?;
        let link = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let mask = libc::IN_ONLYDIR
            | libc::IN_MASK_CREATE
            | libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF
            | libc::IN_EXCL_UNLINK;
        let flags = inotify::WatchFlags::from_bits_retain(mask);
        Ok(inotify::add_watch(fd, link, flags)?)
    }

    fn observe(&self, root: &File, name: &[u8]) -> Option<FileEvent> {
        let dir = self.chain.last()?;
        let file = pin(dir, name, OFlags::empty()).ok()?;
        let mut path = format!("/home/{}/", self.home.user).into_bytes();
        for part in self.scope.components() {
            path.extend_from_slice(part.as_bytes());
            path.push(b'/');
        }
        path.extend_from_slice(name);
        let owner = (self.scope == Scope::Downloads).then_some(self.home.uid);
        let event = snapshot(root, 0, &path, &file, owner)?;
        self.current(root).then_some(event)
    }
}

fn snapshot(
    root: &File,
    system_uid: u32,
    path: &[u8],
    file: &File,
    download_uid: Option<u32>,
) -> Option<FileEvent> {
    let text = PathText::from_bytes(path);
    let id = FileIdentity::of(file).ok()?;
    let meta = file.metadata().ok()?;
    if text.is_truncated() || download_uid.is_some_and(|uid| meta.uid() != uid || meta.nlink() != 1)
    {
        return None;
    }
    let base = pin_home_root(root, system_uid).ok()?;
    let slot = pin(&base, path.strip_prefix(b"/home/")?, OFlags::empty()).ok()?;
    if !same_mount(file, &slot)
        || FileIdentity::of(&slot).ok()? != id
        || FileIdentity::of(file).ok()? != id
    {
        return None;
    }
    Some(FileEvent {
        path: text,
        id: Some(id.file_id()),
        meta: Some(FileMeta {
            mode: Some(meta.mode()),
            owner: Some(UserId::from_uid(meta.uid())),
            group: Some(GroupId::from_gid(meta.gid())),
            size: id.size(),
            mtime: WallTime::from_unix_nanos(id.mtime_ns().try_into().ok()?),
            ctime: WallTime::from_unix_nanos(id.ctime_ns().try_into().ok()?),
        }),
    })
}

#[derive(Default)]
struct Gaps {
    // One reported bit per expired or unsupported slot. No event names.
    lost: HashMap<(Home, Scope), bool>,
    retrying: bool,
    passwd_reported: bool,
}

impl Gaps {
    fn load_failed(&mut self, late: bool) -> bool {
        let retry = std::mem::replace(&mut self.retrying, true);
        (!late || retry) && !std::mem::replace(&mut self.passwd_reported, true)
    }

    fn note_loss(&mut self, home: Home, scope: Scope) {
        self.lost.entry((home, scope)).or_default();
    }

    // Judge losses only after attempting to restore the expired watches.
    // A passwd replacement can expire and restore all of them in one pass.
    fn refreshed(&mut self, homes: &[Home], watches: &HashMap<i32, Watch>) -> bool {
        self.retrying = false;
        self.passwd_reported = false;
        let mut alert = false;
        self.lost.retain(|(home, scope), reported| {
            if !homes.contains(home)
                || watches
                    .values()
                    .any(|w| w.home == *home && w.scope == *scope)
            {
                return false;
            }
            alert |= !*reported;
            *reported = true;
            true
        });
        alert
    }
}

// None means no eligible slots. A single missing slot vetoes its whole
// scope for this pass, even if we immediately replace the mark.
#[derive(Default)]
struct Rechecks {
    downloads: Option<bool>,
    persistence: Option<bool>,
}

impl Rechecks {
    fn existing(&mut self, watches: &HashMap<i32, Watch>, home: &Home, scope: Scope) -> bool {
        let found = watches
            .values()
            .any(|w| w.home == *home && w.scope == scope);
        let all = if scope == Scope::Downloads {
            &mut self.downloads
        } else {
            &mut self.persistence
        };
        *all.get_or_insert(true) &= found;
        found
    }

    fn any(&self) -> bool {
        self.downloads == Some(true) || self.persistence == Some(true)
    }

    fn record(self, stats: &Stats, now: u64) {
        if self.downloads == Some(true) {
            stats.downloads_checked.fetch_max(now, Release);
        }
        if self.persistence == Some(true) {
            stats.persistence_checked.fetch_max(now, Release);
        }
    }
}

struct Group {
    gaps: Gaps,
    root: File,
    fd: OwnedFd,
    watches: HashMap<i32, Watch>,
    accounts: Option<Accounts>,
}

impl Group {
    fn new() -> io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = File::from(open("/", flags, Mode::empty())?);
        trusted(&root, 0)?;
        Ok(Self {
            gaps: Gaps::default(),
            root,
            fd: inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?,
            watches: HashMap::new(),
            accounts: None,
        })
    }

    fn expire(&mut self, wd: i32, stats: &Stats) -> io::Result<()> {
        if let Some(watch) = self.watches.remove(&wd) {
            watch.scope.gauge(stats).fetch_sub(1, Relaxed);
            self.gaps.note_loss(watch.home, watch.scope);
            stats.expired.fetch_add(1, Relaxed);
            match inotify::remove_watch(&self.fd, wd) {
                Ok(()) | Err(Errno::INVAL) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    // A missing or replaced passwd invalidates the whole generation. Never
    // carry its watch descriptors or queued names into a new account map.
    fn validate_accounts(&mut self, stats: &Stats) -> io::Result<bool> {
        let Some(accounts) = &self.accounts else {
            return Ok(false);
        };
        let current = passwd(&self.root)
            .ok()
            .and_then(|f| FileIdentity::of(&f).ok());
        if current == Some(accounts.id) {
            return Ok(true);
        }
        self.invalidate(stats)?;
        Ok(false)
    }

    fn invalidate(&mut self, stats: &Stats) -> io::Result<()> {
        self.accounts = None;
        stats.passwd.fetch_add(1, Relaxed);
        let expired: Vec<_> = self.watches.keys().copied().collect();
        for wd in expired {
            self.expire(wd, stats)?;
        }
        Ok(())
    }

    fn refresh_due(&self, age: Duration) -> bool {
        age >= REFRESH || (self.accounts.is_none() && age >= PASSWD_RETRY)
    }

    fn refresh(&mut self, sensor: &Homes, ctx: SensorContext<'_>, late: bool) -> io::Result<()> {
        let stats = &sensor.stats;
        let Some(accounts) = Accounts::load(&self.root, stats) else {
            if self.gaps.load_failed(late) {
                sensor.health.raise(AgentAlert::SensorFailed);
            }
            return self.invalidate(stats);
        };
        if self
            .accounts
            .as_ref()
            .is_some_and(|old| old.id != accounts.id)
        {
            self.invalidate(stats)?;
        }
        let stale: Vec<_> = self
            .watches
            .iter()
            .filter(|(_, watch)| {
                !accounts.homes.contains(&watch.home) || !watch.current(&self.root)
            })
            .map(|(&wd, _)| wd)
            .collect();
        for wd in stale {
            self.expire(wd, stats)?;
        }
        // Only watches whose entire pinned chain matched survived the stale pass.
        let mut rechecks = Rechecks::default();
        for home in &accounts.homes {
            for &scope in &sensor.scopes {
                if ctx.stop_requested() {
                    return Ok(());
                }
                if rechecks.existing(&self.watches, home, scope) {
                    continue;
                }
                let new = Watch::resolve(&self.root, home, scope)
                    .and_then(|watch| watch.mark(&self.fd).map(|wd| (wd, watch)));
                match new {
                    Ok((wd, watch)) => {
                        if self.watches.insert(wd, watch).is_some() {
                            return Err(io::Error::other("ambiguous home watch"));
                        }
                        scope.marked(stats);
                        if late {
                            stats.late.fetch_add(1, Relaxed);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        stats.missing.fetch_add(1, Relaxed);
                    }
                    Err(_) => {
                        self.gaps.note_loss(home.clone(), scope);
                        stats.unsupported.fetch_add(1, Relaxed);
                    }
                }
            }
        }
        if self.gaps.refreshed(&accounts.homes, &self.watches) {
            sensor.health.raise(AgentAlert::SensorFailed);
        }
        let complete = accounts.complete && self.accounts.is_some() && rechecks.any();
        self.accounts = Some(accounts);
        if complete && self.validate_accounts(stats)? && !ctx.stop_requested() {
            rechecks.record(stats, boot_ns());
        }
        Ok(())
    }

    fn deliver(
        &mut self,
        mut bytes: &[u8],
        stats: &Stats,
        health: &FileHealth,
        ctx: SensorContext<'_>,
    ) -> io::Result<bool> {
        let (ts_mono_ns, ts_wall) = health_clock();
        self.validate_accounts(stats)?;
        while !bytes.is_empty() && !ctx.stop_requested() {
            let (wd, mask, name) = record(&mut bytes).ok_or(io::ErrorKind::InvalidData)?;
            ctx.seen(1);
            if mask & libc::IN_Q_OVERFLOW != 0 {
                health.raise(AgentAlert::QueueLoss);
                if stats.overflow.fetch_add(1, Relaxed) == 0 {
                    log::warn!("home sensor: inotify queue overflow; events lost");
                }
            } else if mask & LOST != 0 {
                self.expire(wd, stats)?;
            } else if let Some(payload) = change(mask)
                && let Some(watch) = self.watches.get(&wd)
                && watch.scope.accepts(name)
            {
                if !watch.current(&self.root) {
                    self.expire(wd, stats)?;
                } else if let Some(file) = watch.observe(&self.root, name)
                    && self.validate_accounts(stats)?
                {
                    if !ctx.emit(SensorEvent {
                        ts_mono_ns,
                        ts_wall,
                        proc: None,
                        payload: payload(file),
                    }) {
                        return Ok(false);
                    }
                    continue;
                }
                stats.rejected.fetch_add(1, Relaxed);
            }
            ctx.filtered(1);
        }
        Ok(true)
    }
}

// An attribute change cannot prove completion, even after an earlier
// close: the inode may have been reopened for writing in the meantime.
fn change(mask: u32) -> Option<fn(FileEvent) -> EventPayload> {
    match mask {
        libc::IN_CLOSE_WRITE => Some(EventPayload::FileWriteClose),
        libc::IN_MOVED_TO => Some(EventPayload::FileCreate),
        _ => None,
    }
}

// One bounded read per poll. Parse native-endian inotify_event fields
// without casting unaligned input or interpreting the rename cookie.
fn record<'a>(bytes: &mut &'a [u8]) -> Option<(i32, u32, &'a [u8])> {
    let (header, rest) = bytes.split_at_checked(16)?;
    let wd = i32::from_ne_bytes(header[..4].try_into().ok()?);
    let mask = u32::from_ne_bytes(header[4..8].try_into().ok()?);
    let len = u32::from_ne_bytes(header[12..].try_into().ok()?);
    let (field, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
    let name = if field.is_empty() {
        field
    } else {
        let end = field.iter().position(|b| *b == 0)?;
        if field[end..].iter().any(|b| *b != 0) {
            return None;
        }
        &field[..end]
    };
    *bytes = rest;
    Some((wd, mask, name))
}

impl Homes {
    fn observe(&self, ctx: SensorContext<'_>) -> io::Result<()> {
        let mut group = Group::new()?;
        let timeout = Timespec::try_from(MAX_POLL_TIMEOUT).map_err(io::Error::other)?;
        let mut buffer = [0; 4096];
        let mut refreshed = None;
        let mut checked = Instant::now();
        while !ctx.stop_requested() {
            // Also notice new accounts when no existing home is active.
            if checked.elapsed() >= PASSWD_RETRY {
                group.validate_accounts(&self.stats)?;
                checked = Instant::now();
            }
            if refreshed.is_none_or(|last: Instant| group.refresh_due(last.elapsed())) {
                group.refresh(self, ctx, refreshed.is_some())?;
                refreshed = Some(Instant::now());
            }
            match poll(&mut [PollFd::new(&group.fd, PollFlags::IN)], Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
            match rustix::io::read(&group.fd, &mut buffer[..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) if !group.deliver(&buffer[..n], &self.stats, &self.health, ctx)? => break,
                Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

// Clear stale coverage even when the runner catches a sensor panic.
struct Coverage<'a> {
    stats: &'a Stats,
    health: &'a FileHealth,
    clean: bool,
}

impl Drop for Coverage<'_> {
    fn drop(&mut self) {
        self.stats.downloads.store(0, Relaxed);
        self.stats.persistence.store(0, Relaxed);
        if !self.clean {
            self.stats.failed.fetch_add(1, Relaxed);
            self.health.raise(AgentAlert::SensorFailed);
        }
    }
}

impl Sensor for Homes {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &[EventKind::FileWriteClose, EventKind::FileCreate]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut coverage = Coverage {
            stats: &self.stats,
            health: &self.health,
            clean: false,
        };
        let result = self.observe(ctx);
        coverage.clean = result.is_ok();
        result.map_err(|e| SensorError::Failed(MessageText::from(format!("home: {e}").as_str())))
    }
}

#[cfg(test)]
mod tests;
