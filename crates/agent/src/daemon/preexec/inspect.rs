//! Analysis worker only. A candidate is neither a permission answer nor an alert.

use std::cell::RefCell;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rustix::fs::{
    AtFlags, Mode, OFlags, ResolveFlags, StatxFlags, flistxattr, fstat, fstatfs, open, openat2,
    readlinkat_raw, statx,
};
use syte_common::{Config, NameText, PathText, ResponseConfig};
use syte_engine::ioc::{
    FileHasher, FileIdentity, FileVerdict, HashLimits, IocSet, ListInfo, ListType, NotChecked,
    VerdictCache, check_file,
};
use syte_engine::rules::{Level, PackStatus, Source};
use syte_response::preexec::{Limiter, actor, eligible};
use syte_store::ExecIntent;

use super::kernel::Permission;
use super::stats::Stats;
use crate::alerts::{AlertClient, PreExecPermit, health_clock};
use crate::control::scan::{Finding, Matched};
use crate::rules::Rules;

pub(super) struct Candidate {
    pub(super) permit: PreExecPermit,
    pub(super) identity: FileIdentity,
    pub(super) finding: Finding,
}

pub(super) struct Inspector {
    policy: ResponseConfig,
    ioc: Option<Arc<IocSet>>,
    alerts: AlertClient,
    cache: Arc<VerdictCache>,
    stats: Arc<Stats>,
    hasher: FileHasher,
}

// The single worker survives reloads. Replacing its inspector must not
// replenish the rolling budget.
thread_local! {
    static LIMITER: RefCell<Limiter> = RefCell::new(Limiter::default());
}

impl Inspector {
    pub(super) fn new(
        config: Arc<Config>,
        rules: Arc<Rules>,
        alerts: AlertClient,
        cache: Arc<VerdictCache>,
        stats: Arc<Stats>,
    ) -> Self {
        let policy = config.response().clone();
        let healthy = rules.mode() == syte_common::Mode::Protect
            && rules.pack().is_some()
            && !rules.pack_refused()
            && !rules.has_skipped_local()
            && rules.set().pack() == PackStatus::Loaded
            && !rules
                .set()
                .diagnostics()
                .iter()
                .any(|d| d.level() == Level::Error);
        Self {
            policy,
            ioc: healthy.then(|| Arc::clone(rules.ioc())),
            alerts,
            cache,
            stats,
            hasher: FileHasher::new(),
        }
    }

    pub(super) fn inspect(&mut self, event: &Permission, deadline: Instant) -> Option<Candidate> {
        let set = self.ioc.as_ref()?;
        if !enabled(&self.policy) || Instant::now() >= deadline {
            return None;
        }
        let file = &event.file;
        let Ok(identity) = FileIdentity::of(file) else {
            return skip(&self.stats.errors);
        };
        let limits = limits(&self.policy, identity.size(), deadline, &self.stats)?;
        let guarded = || actor(event.pid, event.pidfd.as_ref()?, deadline);
        let Some((process, uid)) = guarded() else {
            return skip(&self.stats.protected);
        };
        let Some(path) = target(file, identity, uid) else {
            return skip(&self.stats.protected);
        };
        if Instant::now() >= deadline {
            return None;
        }
        let verdict = check_file(file, set, &self.cache, &mut self.hasher, &limits);
        let (hit, cached) = match verdict {
            FileVerdict::Clean { cached, .. } => (None, cached),
            FileVerdict::KnownBad { hit, cached, .. } => (Some(hit), cached),
            // The responder owns timeout accounting, including late results.
            FileVerdict::NotChecked(NotChecked::BudgetExceeded { .. }) => return None,
            FileVerdict::NotChecked(NotChecked::TooLarge { .. }) => {
                return skip(&self.stats.missed);
            }
            FileVerdict::NotChecked(_) => return skip(&self.stats.errors),
        };
        if cached {
            self.stats.cached.fetch_add(1, Ordering::Relaxed);
        }
        let hit = hit?;
        if !selected(&self.policy, hit.list()) || Instant::now() >= deadline {
            return None;
        }
        if target(file, identity, uid).as_ref() != Some(&path) {
            return skip(&self.stats.errors);
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if !LIMITER.with_borrow_mut(|limiter| limiter.admit(now)) {
            return skip(&self.stats.protected);
        }
        let finding = Finding {
            path,
            file_id: identity.file_id(),
            digest: hit.digest(),
            matched: Matched::Ioc(Arc::clone(set)),
            at: health_clock(),
        };
        let intent = ExecIntent {
            at: finding.at.1,
            process,
            file_id: finding.file_id,
            path: finding.path.clone(),
            digest: finding.digest,
            list: NameText::from(hit.list().id()),
        };
        let Some(permit) = self.alerts.preexec(intent, deadline) else {
            return skip(&self.stats.audit_failed);
        };
        // Dropping the unclaimed permit cancels the intent on any late change.
        if guarded() != Some((process, uid)) {
            return skip(&self.stats.protected);
        }
        if target(file, identity, uid).as_ref() != Some(&finding.path) {
            return skip(&self.stats.errors);
        }
        (Instant::now() < deadline).then_some(Candidate {
            permit,
            identity,
            finding,
        })
    }
}

fn skip<T>(counter: &AtomicU64) -> Option<T> {
    counter.fetch_add(1, Ordering::Relaxed);
    None
}

fn enabled(policy: &ResponseConfig) -> bool {
    policy.mode == syte_common::Mode::Protect
        && !policy.pre_exec_list.is_empty()
        && (1..=250).contains(&policy.pre_exec_timeout_ms)
        && (1..=64 << 20).contains(&policy.pre_exec_max_bytes)
}

// check_file consults the cache before the hash limits. Even a cached
// digest must not turn an over-cap permission request into a denial.
fn limits(
    policy: &ResponseConfig,
    size: u64,
    deadline: Instant,
    stats: &Stats,
) -> Option<HashLimits> {
    let max_bytes = policy.pre_exec_max_bytes;
    if size > max_bytes {
        return skip(&stats.missed);
    }
    Some(HashLimits {
        max_bytes,
        deadline: Some(deadline),
    })
}

fn selected(policy: &ResponseConfig, list: &ListInfo) -> bool {
    list.source() == Source::Local
        && list.list_type() == ListType::Sha256
        && eligible(policy, list.id(), list.confidence(), list.severity())
}

fn ordinary(uid: u32, owner: u32, group: u32, mode: u32, links: u64) -> bool {
    (1000..60000).contains(&uid)
        && owner == uid
        && group == uid
        && links == 1
        && mode & 0o500 == 0o500
        && mode & 0o7022 == 0
}

fn child(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/var/tmp/")?;
    if name.len() > 255
        || !name.as_bytes().first()?.is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return None;
    }
    // The process guard sees the old executable, not the incoming name.
    let lower = name.to_ascii_lowercase();
    let protected = [
        "syte",
        "systemd",
        "ssh",
        "dropbear",
        "sudo",
        "su-",
        "pkexec",
        "polkit",
        "login",
        "dbus",
        "gpg-agent",
        "helper",
        "agent",
        "scan",
        "mosh",
        "doas",
        "runuser",
        "askpass",
        "getty",
        "session",
        "cron",
        "init",
        "keyring",
        "screen",
        "journald",
        "udevd",
        "tmux",
    ];
    (!matches!(lower.as_str(), "su" | "x") && !protected.iter().any(|s| lower.contains(s)))
        .then_some(name)
}

fn mount(file: &File) -> Option<u64> {
    let flags = StatxFlags::MNT_ID;
    let st = statx(
        file,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        flags,
    )
    .ok()?;
    (st.stx_mask & flags.bits() != 0 && st.stx_mnt_id != 0).then_some(st.stx_mnt_id)
}

/// The only path evidence is the kernel's link for this open descriptor.
/// Use numeric self to avoid following a symlink while pinning the link.
fn target(file: &File, identity: FileIdentity, uid: u32) -> Option<PathText> {
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.ino() == 0
        || meta.len() == 0
        || !ordinary(uid, meta.uid(), meta.gid(), meta.mode(), meta.nlink())
        // Reject capabilities, ACLs, labels and unknown attribute state.
        || flistxattr(file, &mut [0_u8; 1][..]) != Ok(0)
    {
        return None;
    }
    let pin = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = pin | OFlags::DIRECTORY;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    let proc = open("/proc", directory, Mode::empty()).ok()?;
    if fstatfs(&proc).ok()?.f_type != 0x9fa0 {
        return None;
    }
    let link = format!("{}/fd/{}", std::process::id(), file.as_raw_fd());
    let link = openat2(&proc, link, pin, Mode::empty(), resolve).ok()?;
    let mut buf = [0; 9 + 255 + 1];
    let len = readlinkat_raw(&link, "", &mut buf[..]).ok()?;
    let path = std::str::from_utf8(buf.get(..len)?).ok()?;
    let name = child(path)?;

    // A directory mark follows renames. Verify the current root, ancestry
    // and exact slot using metadata-only pins, never reopening file content.
    let mut dir = open("/", directory, Mode::empty()).ok()?;
    let magic = (fstatfs(&dir).ok()?.f_type as u64) & 0xffff_ffff;
    if !matches!(magic, 0xef53 | 0x5846_5342 | 0x9123_683e) {
        return None;
    }
    for part in ["var", "tmp"] {
        let parent = fstat(&dir).ok()?;
        if parent.st_uid != 0 || parent.st_mode & 0o022 != 0 {
            return None;
        }
        dir = openat2(&dir, part, directory, Mode::empty(), resolve).ok()?;
    }
    let tmp = fstat(&dir).ok()?;
    if tmp.st_uid != 0 || tmp.st_mode & 0o7777 != 0o1777 {
        return None;
    }
    let slot = File::from(openat2(&dir, name, pin, Mode::empty(), resolve).ok()?);
    (mount(&slot)? == mount(file)?
        && FileIdentity::of(&slot).ok()? == identity
        && FileIdentity::of(file).ok()? == identity)
        .then(|| PathText::from(path))
}

#[cfg(test)]
mod tests;
