//! Local policy changes over the control socket (P5.1.9): `rules.set`,
//! `rules.reset` and `config.reload`.
//!
//! # Threads
//!
//! The control thread never touches a file or compiles rules: it puts the
//! request on the [`Desk`] (one at a time; another one is `busy`) and
//! wakes the main thread, which already runs reloads. The main thread
//! takes it ([`Desk::take`]), runs [`execute`] and hands the answer back
//! ([`Desk::finish`]), which wakes the control thread. The control thread
//! waits at most [`POLICY_WAIT`] for it; after that the client gets `busy`
//! saying the outcome is unknown, and the answer, when it comes, is
//! dropped.
//!
//! # Managed override files (RULES.md 9.5)
//!
//! `rules.set` writes `ctl-<id>.rules.yaml` in the local rule directory
//! (`rules.local_dir`), `rules.reset` removes it. The agent writes,
//! rewrites and removes only files of exactly that name that begin with
//! [`MANAGED_HEADER`]; hand-written override files are never touched. A
//! change is refused, with nothing written:
//!
//! - for an id outside `[A-Za-z0-9._:-]` (at most 200 bytes, not starting
//!   with `.`), for a rule the running set does not have (`rules.set`) or
//!   a `deprecated` one;
//! - when another local file overrides the rule (a second override would
//!   be R036), naming that file;
//! - when the directory is missing, not a directory, a symbolic link,
//!   owned by another user than root or the agent's, or writable by group
//!   or others, and when the managed name is a symbolic link, not a
//!   regular file, or a file without the header;
//! - when the rule loader, run on the local files as they would be after
//!   the change ([`rules::load_changed`]), refuses the generation, skips
//!   the managed file or does not apply the override as asked.
//!
//! Then the file is written as a hidden temporary file in the same
//! directory (`.ctl-<id>.rules.yaml.tmp`, which the loader skips),
//! synced and renamed over the managed name (or the managed file is
//! removed), the directory is synced, and the configuration is reloaded
//! as SIGHUP does. A refused reload leaves the file in place: the answer
//! says so, and the change applies at the next reload or start that
//! accepts the files.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use antimalware_common::{
    BootId, Config, ErrorCode, Ident, MessageText, Mode, NameText, PolicyChanged, Severity,
};
use antimalware_engine::rules::{Level, Status};

use crate::control::tap::Hub;
use crate::logger;
use crate::reload::{ConfigState, Outcome};
use crate::rules::{self, LocalChange, Rules};

/// How long the control thread waits for the main thread's answer.
pub const POLICY_WAIT: Duration = Duration::from_secs(30);

/// The first line of every file the agent manages in `rules.d`.
pub const MANAGED_HEADER: &str = "# Managed by ctl rules set and reset; do not edit.\n";

/// Longest rule id the agent writes a file for.
const ID_MAX_BYTES: usize = 200;

/// A policy change, as the control thread checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRequest {
    /// `rules.set`.
    RulesSet {
        /// The rule id.
        rule: String,
        /// The mode to write.
        mode: Option<Mode>,
        /// The severity to write.
        severity: Option<Severity>,
        /// The peer's uid, for the file's comment and the log.
        by: u32,
    },
    /// `rules.reset`.
    RulesReset {
        /// The rule id.
        rule: String,
        /// The peer's uid.
        by: u32,
    },
    /// `config.reload`.
    Reload {
        /// The peer's uid.
        by: u32,
    },
}

/// The answer: the outcome, or an error code and message.
pub type PolicyAnswer = Result<PolicyChanged, (ErrorCode, String)>;

#[derive(Debug, Default)]
struct DeskState {
    next: u64,
    queued: Option<(u64, PolicyRequest)>,
    running: bool,
    done: Option<(u64, PolicyAnswer)>,
    abandoned: Option<u64>,
}

/// One policy change at a time between the control thread and the main
/// thread (module docs).
pub struct Desk {
    state: Mutex<DeskState>,
    hub: Arc<Hub>,
    wake_main: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Desk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Desk").finish_non_exhaustive()
    }
}

impl Desk {
    /// A desk whose answers wake `hub`'s control thread; `wake_main`
    /// wakes the main thread for a submitted change.
    pub fn new(hub: Arc<Hub>, wake_main: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::new(DeskState::default()),
            hub,
            wake_main: Box::new(wake_main),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DeskState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `request` and wakes the main thread; its ticket, or `None`
    /// while another change is queued or running.
    pub fn submit(&self, request: PolicyRequest) -> Option<u64> {
        let ticket = {
            let mut state = self.lock();
            if state.queued.is_some() || state.running {
                return None;
            }
            state.next += 1;
            let ticket = state.next;
            state.queued = Some((ticket, request));
            ticket
        };
        (self.wake_main)();
        Some(ticket)
    }

    /// The queued change, for the main thread.
    pub fn take(&self) -> Option<(u64, PolicyRequest)> {
        let mut state = self.lock();
        let job = state.queued.take();
        state.running = job.is_some();
        job
    }

    /// The main thread's answer to `ticket`; wakes the control thread.
    pub fn finish(&self, ticket: u64, answer: PolicyAnswer) {
        {
            let mut state = self.lock();
            state.running = false;
            if state.abandoned == Some(ticket) {
                return;
            }
            state.done = Some((ticket, answer));
        }
        self.hub.waker().wake();
    }

    /// The answer to `ticket`, once, if it is there.
    pub fn answer(&self, ticket: u64) -> Option<PolicyAnswer> {
        let mut state = self.lock();
        match state.done.take() {
            Some((done, answer)) if done == ticket => Some(answer),
            other => {
                state.done = other;
                None
            }
        }
    }

    /// The control thread stopped waiting for `ticket`: its answer, when
    /// it comes, is dropped.
    pub fn abandon(&self, ticket: u64) {
        let mut state = self.lock();
        state.abandoned = Some(ticket);
        if state.done.as_ref().is_some_and(|(done, _)| *done == ticket) {
            state.done = None;
        }
    }
}

/// The managed file's name for `rule`.
pub fn managed_name(rule: &str) -> String {
    format!("ctl-{rule}.rules.yaml")
}

/// Whether the agent writes a file for this id (module docs).
pub fn valid_id(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() <= ID_MAX_BYTES
        && !rule.starts_with('.')
        && rule
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The managed file's content for `rule`.
pub fn managed_content(
    rule: &str,
    mode: Option<Mode>,
    severity: Option<Severity>,
    by: u32,
) -> String {
    let mut text = format!("{MANAGED_HEADER}format: 1\noverride: \"{rule}\"\n");
    if let Some(mode) = mode {
        text.push_str(&format!("mode: {mode}\n"));
    }
    if let Some(severity) = severity {
        text.push_str(&format!("severity: {severity}\n"));
    }
    text.push_str(&format!("comment: \"set with ctl by uid {by}\"\n"));
    text
}

fn refused(code: ErrorCode, message: impl Into<String>) -> (ErrorCode, String) {
    (code, message.into())
}

/// Runs `request` on the main thread (module docs). `reload` reloads the
/// configuration as SIGHUP does and returns what it did.
pub fn execute(
    request: PolicyRequest,
    state: &ConfigState,
    boot_id: BootId,
    passwd: &Path,
    reload: impl FnOnce() -> Outcome,
) -> PolicyAnswer {
    let (rule, change) = match request {
        PolicyRequest::Reload { by } => {
            log::info!("config.reload requested by uid {by}");
            return Ok(answer(state, boot_id, None, reload()));
        }
        PolicyRequest::RulesSet {
            rule,
            mode,
            severity,
            by,
        } => {
            let content = managed_content(&rule, mode, severity, by);
            log::info!(
                "rules.set {} by uid {by}: checking the change",
                logger::escape(&rule)
            );
            (rule, Some((content, mode, severity)))
        }
        PolicyRequest::RulesReset { rule, by } => {
            log::info!(
                "rules.reset {} by uid {by}: checking the change",
                logger::escape(&rule)
            );
            (rule, None)
        }
    };
    if !valid_id(&rule) {
        return Err(refused(
            ErrorCode::InvalidRequest,
            "invalid rule id: letters, digits, `.`, `_`, `:` and `-` only, at most 200 bytes",
        ));
    }
    let config = state.current();
    let running = state.rules();
    let name = managed_name(&rule);
    let known = running
        .set()
        .rules()
        .iter()
        .find(|r| r.id().as_str() == rule);
    if change.is_some() {
        match known {
            None => {
                return Err(refused(
                    ErrorCode::NotFound,
                    format!("no loaded rule has the id {rule}"),
                ));
            }
            Some(r) if r.status() == Status::Deprecated => {
                return Err(refused(
                    ErrorCode::InvalidRequest,
                    format!("rule {rule} is deprecated: it stays off whatever an override says"),
                ));
            }
            Some(_) => {}
        }
    }
    let other = running
        .set()
        .overrides()
        .iter()
        .find(|o| o.rule_id().as_str() == rule && o.path() != name);
    if let Some(other) = other {
        return Err(refused(
            ErrorCode::InvalidRequest,
            format!(
                "rule {rule} is overridden by the hand-written file {}; edit or remove that file",
                logger::escape(other.path())
            ),
        ));
    }
    let dir = config.rules().local_dir.as_path();
    let existing = check_place(dir, &name)?;
    let bytes = change.as_ref().map(|(content, ..)| content.as_bytes());
    if existing.as_deref() == bytes {
        log::info!("rules: {name} already as asked; reloading");
        let outcome = reload();
        return Ok(answer(state, boot_id, Some((&name, "unchanged")), outcome));
    }
    check_candidate(&config, &running, passwd, &rule, &name, change.as_ref())?;
    let what = match bytes {
        Some(bytes) => write_atomic(dir, &name, bytes).map(|()| "written"),
        None => fs::remove_file(dir.join(&name))
            .and_then(|()| sync_dir(dir))
            .map(|()| "removed"),
    };
    let what = what.map_err(|e| {
        log::error!("rules: cannot change {name}: {e}");
        refused(
            ErrorCode::Internal,
            format!("cannot change {name} in the local rule directory: {e}"),
        )
    })?;
    log::info!("rules: {name} {what}; reloading");
    let outcome = reload();
    Ok(answer(state, boot_id, Some((&name, what)), outcome))
}

fn answer(
    state: &ConfigState,
    boot_id: BootId,
    file: Option<(&str, &str)>,
    outcome: Outcome,
) -> PolicyChanged {
    let (generation, _, _) = state.published();
    let (reloaded, refused) = match outcome {
        Outcome::Reloaded { .. } => (true, None),
        Outcome::Refused(why) => (false, Some(MessageText::from(why.as_str()))),
    };
    PolicyChanged {
        boot_id,
        file: file.map(|(name, _)| NameText::from(name)),
        file_change: file.and_then(|(_, what)| Ident::new(what).ok()),
        reloaded,
        refused,
        generation,
    }
}

/// Checks the directory and the managed name (module docs); the managed
/// file's bytes if it exists.
fn check_place(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, (ErrorCode, String)> {
    let shown = logger::escape(&dir.to_string_lossy());
    let unavailable = |why: String| {
        refused(
            ErrorCode::Unavailable,
            format!("local rule directory {shown}: {why}"),
        )
    };
    let euid = rustix::process::geteuid().as_raw();
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(unavailable(
                "does not exist; create it (root, 0755)".to_owned(),
            ));
        }
        Err(e) => return Err(unavailable(e.to_string())),
    };
    if meta.file_type().is_symlink() {
        return Err(unavailable("a symbolic link; not followed".to_owned()));
    }
    if !meta.is_dir() {
        return Err(unavailable("not a directory".to_owned()));
    }
    owned_safely(&meta, euid).map_err(unavailable)?;
    let path = dir.join(name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unavailable(format!("{name}: {e}"))),
    };
    let invalid = |why: &str| {
        refused(
            ErrorCode::InvalidRequest,
            format!("{shown}/{name}: {why}; not changed"),
        )
    };
    if meta.file_type().is_symlink() {
        return Err(invalid("a symbolic link"));
    }
    if !meta.is_file() {
        return Err(invalid("not a regular file"));
    }
    owned_safely(&meta, euid).map_err(|why| invalid(&why))?;
    let bytes = fs::read(&path).map_err(|e| unavailable(format!("{name}: {e}")))?;
    if !bytes.starts_with(MANAGED_HEADER.as_bytes()) {
        return Err(invalid("not written by ctl (no managed header)"));
    }
    Ok(Some(bytes))
}

fn owned_safely(meta: &fs::Metadata, euid: u32) -> Result<(), String> {
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(format!(
            "owned by uid {}; must be owned by root or the agent's user",
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "mode {:04o} is writable by group or others",
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Loads the rules as they would be after the change and checks that the
/// managed file loads and does what was asked.
fn check_candidate(
    config: &Config,
    running: &Rules,
    passwd: &Path,
    rule: &str,
    name: &str,
    change: Option<&(String, Option<Mode>, Option<Severity>)>,
) -> Result<(), (ErrorCode, String)> {
    let local = LocalChange {
        name,
        bytes: change.map(|(content, ..)| content.as_bytes()),
    };
    let candidate =
        rules::load_changed(config, Some(running), passwd, Some(&local)).map_err(|e| {
            refused(
                ErrorCode::InvalidRequest,
                format!("the rules would not load after the change: {}", e.reason),
            )
        })?;
    let set = candidate.set();
    if set.skipped_files().iter().any(|path| &**path == name) {
        let why = set
            .diagnostics()
            .iter()
            .find(|d| d.path() == name && d.level() == Level::Error)
            .map_or_else(|| "skipped".to_owned(), ToString::to_string);
        return Err(refused(
            ErrorCode::InvalidRequest,
            format!("the override would not load: {why}"),
        ));
    }
    let applied = set
        .overrides()
        .iter()
        .find(|o| o.rule_id().as_str() == rule);
    let as_asked = match (change, applied) {
        (Some((_, mode, severity)), Some(o)) => {
            o.path() == name && o.mode() == *mode && o.severity() == *severity
        }
        (Some(_), None) => false,
        (None, applied) => applied.is_none_or(|o| o.path() != name),
    };
    if !as_asked {
        return Err(refused(
            ErrorCode::InvalidRequest,
            format!("the override in {name} would not take effect as asked"),
        ));
    }
    Ok(())
}

/// Writes `bytes` to `dir/name` through a hidden temporary file, synced
/// and renamed into place; mode 0644.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    match fs::symlink_metadata(&tmp) {
        Ok(meta) if meta.is_file() => fs::remove_file(&tmp)?,
        Ok(_) => {
            return Err(io::Error::other(format!(
                ".{name}.tmp is in the way and not a regular file"
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let written = (|| {
        let mut file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, dir.join(name))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written?;
    sync_dir(dir)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests;
