//! The rule loader (P3.1.6): reads the packaged pack and the local rule
//! directory, verifies the pack and builds one generation of behavior
//! rules, IOC lists (P3.3.7) and YARA rules (P3.3.9). The reloader
//! publishes it with the running configuration
//! ([`ConfigState::rules`](crate::reload::ConfigState::rules)).
//!
//! Design: docs/architecture/OVERVIEW.md, "Loading detection content";
//! formats and failure policy: PACKS.md (section 8) and RULES.md (2.3,
//! 11.3). The engine does no file I/O; this module reads the files.
//!
//! # Reading
//!
//! Both directories are hostile input. [`walk`] reads them without
//! following a symbolic link anywhere below the configured path, checks
//! type, owner and mode on each open descriptor and caps depth, entries,
//! bytes per file and bytes in all (the bounds below). The pack root's
//! entries are read three levels deep (`behavior/<tactic>/<ID>.yaml`);
//! `rules.d` one level, and only regular files named `*.rules.yaml`
//! or `*.ioc.txt` without a leading dot. The IOC walk runs after the
//! pack bytes are dropped, under separate bounds (`ioc::LOCAL_BOUNDS`).
//!
//! # Sequence
//!
//! Walk both directories, verify the pack ([`verify_pack`]), [`decide`]
//! against the running pack, then compile YARA and behavior rules and
//! parse pack lists from the same [`VerifiedPack`]. Local behavior files
//! and overrides participate in [`load_compiled_rules`]; local IOC lists
//! in the engine's IOC set builder. A walk finding, failed verification,
//! refusal by `decide` or invalid pack content refuses the entire pack
//! (PACKS.md 8, step 6). FIM parsing follows in P3.4.1.
//!
//! # Start and reload
//!
//! At start a refused pack leaves only local behavior rules and IOC lists.
//! On reload a refused pack refuses the whole reload while a pack is
//! active, so the running configuration and generation stay; with no
//! active pack the reload goes on as at start. Skipped local files never
//! refuse anything.
//! A generation-wide compiler error refuses the entire candidate.
//!
//! # Health signal
//!
//! A refused pack is an error line with every finding; a skipped local
//! entry or file a warning. [`Rules::counters`] and the reloader's
//! counters carry the state to `ctl status`. Every logged text from the
//! files is escaped by the logger, and one load logs at most
//! [`LOG_LINES_MAX`] findings.

use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use syte_common::{
    BootId, CheckHistory, CheckScope, CheckTimes, Config, Counter, Ident, List, Mode,
    RULE_PAGE_SIZE, RuleInfo, RuleList, RuleOverrides, RulePack, RuleSource, RuleStatus,
    RulesConfig, Text, TitleText,
};
use syte_engine::ioc::IocSet;
use syte_engine::pack::limits::{
    CONTENT_FILE_MAX_BYTES, FILES_MAX, MANIFEST_MAX_BYTES, PACK_MAX_BYTES,
};
use syte_engine::pack::{
    AgentVersion, ContentKind, Decision, MANIFEST_NAME, PackEntry, PackRecord, Request,
    VerifiedPack, decide, verify_pack,
};
use syte_engine::rules::limits::FILE_MAX_BYTES;
use syte_engine::rules::{
    CompiledRules, Diagnostic, Level, PackStatus, Rule, RuleFile, RuleSet, Source, Status,
    load_compiled_rules,
};
use syte_engine::yara::{self, YaraRules};

use crate::logger;

pub mod homes;
pub(crate) mod ioc;
pub(crate) mod walk;

use walk::{Bounds, Tree, Want};

/// The pack's bounds: three levels, twice the inventory limit in entries
/// (room for directories and documentation), the pack size limit in bytes.
pub(crate) const PACK_BOUNDS: Bounds = Bounds {
    depth: 3,
    entries: 2 * FILES_MAX,
    total_bytes: PACK_MAX_BYTES,
    list_irregular: true,
};

/// The bounds of `rules.d`: no subdirectories, 8192 entries, 64 MiB.
pub(crate) const LOCAL_BOUNDS: Bounds = Bounds {
    depth: 1,
    entries: 8192,
    total_bytes: 64 << 20,
    list_irregular: false,
};

/// Most findings and diagnostics one load logs; the rest is counted in one
/// line.
pub const LOG_LINES_MAX: usize = 100;

/// The suffix of local rule files (RULES.md 2.3).
const LOCAL_SUFFIX: &str = ".rules.yaml";

/// The immutable generation, its compilation inputs and source metadata.
#[derive(Debug)]
pub struct Rules {
    generation: CompiledRules,
    active_count: u64,
    ioc: Arc<IocSet>,
    ioc_local_skipped: usize,
    yara: Option<Arc<YaraRules>>,
    mode: Mode,
    homes: homes::Homes,
    home_diagnostics: homes::Diagnostics,
    pack: Option<PackRecord>,
    local_skipped: usize,
    pack_refusal: Option<String>,
    successes: CheckHistory,
}

/// Refusal of the whole candidate, not necessarily of the pack itself.
#[derive(Debug)]
pub struct LoadError {
    /// Explanation for the startup or reload error log.
    pub reason: String,
    /// Whether this attempt also refused the configured pack.
    pub pack_refused: bool,
    /// Home lookup findings even though no new generation was published.
    pub home_diagnostics: homes::Diagnostics,
}

impl Rules {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        let homes = homes::Homes::default();
        Self {
            generation: load_compiled_rules(&[], Mode::Audit, &homes.paths()).unwrap(),
            active_count: 0,
            mode: Mode::Audit,
            homes,
            home_diagnostics: homes::Diagnostics::default(),
            pack: None,
            local_skipped: 0,
            pack_refusal: None,
            ioc: Arc::new(IocSet::empty()),
            ioc_local_skipped: 0,
            successes: CheckHistory::default(),
            yara: None,
        }
    }

    pub(crate) fn record_success(&self, scope: CheckScope, boot_ns: u64) {
        self.successes.record(scope, boot_ns);
    }

    pub(crate) fn successes(&self, times: &mut CheckTimes) {
        times.include(&self.successes);
    }

    /// Only the accepted publication, never a candidate or a status read.
    pub(crate) fn record_publication(&self, now: SystemTime) {
        // Date quality covers loaded local IP headers, including empty
        // lists. Skipped files belong to detector health, not this check.
        let current = matches!(
            ioc::ip_quality(&self.ioc, now),
            [(_, 1..), (_, 0), (_, 0), (_, 0)]
        );
        let boot_ns = crate::alerts::boot_ns();
        self.record_success(CheckScope::Configuration, boot_ns);
        if self.pack.is_some() {
            self.record_success(CheckScope::RulePack, boot_ns);
        }
        if current {
            self.record_success(CheckScope::IpListDates, boot_ns);
        }
    }

    /// Matchers and effective per-rule settings for this generation.
    pub fn generation(&self) -> &CompiledRules {
        &self.generation
    }

    /// Behavior rules enabled after status and override resolution. Compute
    /// once at publication, never by walking rules on the control thread.
    pub(crate) fn active_count(&self) -> u64 {
        self.active_count
    }

    /// The IOC set loaded with the rule set: the pack's lists (if the pack
    /// is active) and the local lists. Its generation is new for every
    /// load; the verdict cache quotes it.
    pub const fn ioc(&self) -> &Arc<IocSet> {
        &self.ioc
    }

    /// Local IOC list entries and files skipped: walk findings plus lists
    /// the set builder skipped.
    pub const fn ioc_local_skipped(&self) -> usize {
        self.ioc_local_skipped
    }

    /// Either local loader skipped input: raise one local-rules health signal.
    pub(crate) fn has_skipped_local(&self) -> bool {
        self.local_skipped != 0 || self.ioc_local_skipped != 0
    }

    /// Compiled pack rules for this snapshot, absent when there are no YARA rules.
    pub fn yara(&self) -> Option<&Arc<YaraRules>> {
        self.yara.as_ref()
    }

    /// The global response mode used to compile this generation.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Findings from the home lookup for this generation.
    pub fn home_diagnostics(&self) -> &homes::Diagnostics {
        &self.home_diagnostics
    }

    /// The rule set owned by the matchers.
    pub fn set(&self) -> &RuleSet {
        self.generation.set()
    }

    /// The record of the active pack; `None` when the set has no pack.
    pub fn pack(&self) -> Option<&PackRecord> {
        self.pack.as_ref()
    }

    /// Local entries and files skipped: walk findings in `rules.d` plus
    /// files the rule parser skipped.
    pub const fn local_skipped(&self) -> usize {
        self.local_skipped
    }

    /// Whether the configured pack was refused when this set was built.
    pub const fn pack_refused(&self) -> bool {
        self.pack_refusal.is_some()
    }

    /// Index the immutable load-order slice directly, including at a large
    /// offset. Never enumerate other pages, diagnostics or override files.
    pub(crate) fn page(&self, boot_id: BootId, generation: u64, offset: u32) -> RuleList {
        let count = |n| u32::try_from(n).unwrap_or(u32::MAX);
        let all = self.set().rules();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let remaining = all.get(start..).unwrap_or_default();
        let page = remaining
            .iter()
            .take(RULE_PAGE_SIZE)
            .map(|rule| self.info(rule));
        let next_offset = (remaining.len() > RULE_PAGE_SIZE)
            .then(|| offset.saturating_add(count(RULE_PAGE_SIZE)));
        RuleList {
            boot_id,
            generation,
            configured_mode: self.mode(),
            pack: self.pack().map(|record| RulePack {
                id: Text::from(record.pack()),
                version: record.version(),
                manifest_sha256: record.digest(),
            }),
            pack_refused: self.pack_refused(),
            local_skipped: count(self.local_skipped()),
            diagnostics: count(self.set().diagnostics().len()),
            overrides: count(self.set().overrides().len()),
            total: count(all.len()),
            offset,
            next_offset,
            rules: List::from_items(page),
        }
    }

    fn info(&self, rule: &Rule) -> RuleInfo {
        let overrides = self
            .set()
            .override_for(rule.id())
            .map(|item| RuleOverrides {
                mode: item.mode(),
                severity: item.severity(),
                min_confidence: item.min_confidence(),
                response_replaced: item.response().is_some(),
            });
        let policy_mode = self.set().effective_mode(rule, self.mode());
        RuleInfo {
            id: Text::from(rule.id().as_str()),
            title: TitleText::from(rule.title()),
            description: Text::from(rule.description()),
            status: match rule.status() {
                Status::Stable => RuleStatus::Stable,
                Status::Experimental => RuleStatus::Experimental,
                Status::Disabled => RuleStatus::Disabled,
                Status::Deprecated => RuleStatus::Deprecated,
            },
            source: match rule.source() {
                Source::PackagedPack => RuleSource::Packaged,
                Source::UpdatedPack => RuleSource::Updated,
                Source::Local => RuleSource::Local,
            },
            techniques: List::from_items(rule.attack().iter().copied()),
            base_severity: rule.severity(),
            severity: overrides
                .as_ref()
                .and_then(|o| o.severity)
                .unwrap_or(rule.severity()),
            overrides,
            policy_mode,
            effective_mode: runtime_mode(policy_mode),
        }
    }

    /// Content counts for this generation, outside the bounded pipeline list.
    pub(crate) fn content_counters(&self) -> Option<List<Counter, 5>> {
        if self.ioc.lists().is_empty() && self.ioc_local_skipped == 0 && self.yara.is_none() {
            return None;
        }
        let counts = [
            ("ioc.lists", self.ioc.lists().len()),
            ("ioc.sha256", self.ioc.sha256_len()),
            ("ioc.ip", self.ioc.ip_len()),
            ("ioc.local_skipped", self.ioc_local_skipped),
            (
                "yara.rules",
                self.yara.as_ref().map_or(0, |rules| rules.rule_count()),
            ),
        ];
        Some(content_counts(counts))
    }

    /// Local IP list dates evaluated at status time, including zero counts.
    pub(crate) fn ip_quality(&self, now: SystemTime) -> List<Counter, 4> {
        content_counts(ioc::ip_quality(&self.ioc, now))
    }

    /// The counters `status` lists for this set: `rules.loaded`,
    /// `rules.overrides`, `rules.local_skipped` and, with a pack,
    /// `rules.pack.<id>.version`.
    pub fn counters(&self) -> Vec<Counter> {
        let mut counters = vec![
            ("rules.loaded".to_owned(), len(self.set().rules().len())),
            (
                "rules.overrides".to_owned(),
                len(self.set().overrides().len()),
            ),
            ("rules.local_skipped".to_owned(), len(self.local_skipped)),
        ];
        if let Some(pack) = &self.pack {
            counters.push((
                format!("rules.pack.{}.version", pack.pack()),
                pack.version(),
            ));
        }
        counters
            .into_iter()
            .filter_map(|(name, value)| {
                Some(Counter {
                    name: Ident::new(&name).ok()?,
                    value,
                })
            })
            .collect()
    }
}

/// LiveRules evaluates and reports matches but has no action executor.
pub(crate) fn runtime_mode(mode: Mode) -> Mode {
    match mode {
        Mode::Off => Mode::Off,
        Mode::Audit | Mode::Protect => Mode::Audit,
    }
}

fn content_counts<const N: usize>(counts: [(&str, usize); N]) -> List<Counter, N> {
    List::from_items(counts.into_iter().filter_map(|(name, n)| {
        Some(Counter {
            name: Ident::new(name).ok()?,
            value: len(n),
        })
    }))
}

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn shown(path: &Path) -> String {
    logger::escape(&path.to_string_lossy())
}

fn log_summary(rules: &Rules) {
    let rules_of = |source: Source| {
        rules
            .set()
            .rules()
            .iter()
            .filter(|r| r.source() == source)
            .count()
    };
    let pack = rules.pack.as_ref().map_or_else(
        || "no pack".to_owned(),
        |p| {
            format!(
                "pack {} version {} (manifest SHA-256 {}, {} rules)",
                p.pack(),
                p.version(),
                p.digest(),
                rules_of(Source::PackagedPack)
            )
        },
    );
    log::info!(
        "rules loaded: {pack}, {} local rules, {} overrides, {} local files skipped",
        rules_of(Source::Local),
        rules.set().overrides().len(),
        rules.local_skipped
    );
    let lists = rules.ioc.lists();
    let local = lists.iter().filter(|l| l.source() == Source::Local).count();
    log::info!(
        "IOC lists loaded: {} pack lists, {local} local lists, {} SHA-256 digests, {} IP \
         networks, {} local files skipped (generation {})",
        lists.len() - local,
        rules.ioc.sha256_len(),
        rules.ioc.ip_len(),
        rules.ioc_local_skipped,
        rules.ioc.generation()
    );
    if let Some(yara) = rules.yara() {
        log::info!(
            "YARA rules loaded: {} rules (generation {})",
            yara.rule_count(),
            yara.generation()
        );
    }
}

/// Log lines of one load, capped at [`LOG_LINES_MAX`].
#[derive(Default)]
struct Report {
    lines: usize,
}

impl Report {
    fn line(&mut self, level: log::Level, text: std::fmt::Arguments<'_>) {
        if self.lines < LOG_LINES_MAX {
            log::log!(level, "{text}");
        }
        self.lines += 1;
    }

    /// Pack errors are errors; local skips and other findings are warnings.
    fn diagnostics(&mut self, diagnostics: &[Diagnostic], dirs: &RulesConfig) {
        for diag in diagnostics {
            // Pack paths are `<tactic>/<ID>.yaml`; local paths are names.
            let in_pack = diag.path().contains('/');
            let (level, dir) = match (in_pack, diag.level()) {
                (true, Level::Error) => (
                    log::Level::Error,
                    format!("rule pack {}/behavior", shown(dirs.packaged_dir.as_path())),
                ),
                (true, _) => (
                    log::Level::Warn,
                    format!("rule pack {}/behavior", shown(dirs.packaged_dir.as_path())),
                ),
                (false, _) => (
                    log::Level::Warn,
                    format!("local rules {}", shown(dirs.local_dir.as_path())),
                ),
            };
            self.line(level, format_args!("{dir}: {diag}"));
        }
    }

    /// The diagnostics of an IOC load. Errors in pack lists are errors,
    /// everything else a warning.
    fn ioc_diagnostics(&mut self, lists: &ioc::Lists, dirs: &RulesConfig) {
        for diag in lists.load.diagnostics() {
            let in_pack = ioc::in_pack(diag.path());
            let level = if in_pack && diag.level() == Level::Error {
                log::Level::Error
            } else {
                log::Level::Warn
            };
            if in_pack {
                let dir = shown(dirs.packaged_dir.as_path());
                self.line(level, format_args!("rule pack {dir}/ioc: {diag}"));
            } else {
                self.line(level, format_args!("local IOC lists: {diag}"));
            }
        }
    }

    /// One line per list in the built set: id, type, entries, file.
    fn ioc_lists(&mut self, lists: &ioc::Lists) {
        for list in lists.load.set().lists() {
            self.line(
                log::Level::Info,
                format_args!(
                    "IOC list {} ({}, {} entries): {}",
                    list.id(),
                    list.list_type().as_str(),
                    lists.entries_of(list.path()),
                    list.path()
                ),
            );
        }
    }

    fn end(self) {
        if self.lines > LOG_LINES_MAX {
            let more = self.lines - LOG_LINES_MAX;
            log::warn!("rules: {more} more findings not logged");
        }
    }
}

/// What `want` says for a pack entry: documentation is listed, the
/// manifest and content files are read up to their caps.
fn pack_want(path: &str) -> Want {
    if path.ends_with(".md") {
        Want::List
    } else if path == MANIFEST_NAME {
        Want::Read(len(MANIFEST_MAX_BYTES))
    } else {
        Want::Read(CONTENT_FILE_MAX_BYTES)
    }
}

/// What `want` says for an entry of `rules.d` (RULES.md 2.3).
fn local_want(path: &str) -> Want {
    if path.starts_with('.') || path.ends_with(ioc::SUFFIX) {
        Want::Hidden
    } else if path.ends_with(LOCAL_SUFFIX) {
        Want::Read(len(FILE_MAX_BYTES))
    } else {
        Want::Skip
    }
}

/// One file of `rules.d` as a policy change would leave it
/// (`policy` module docs): `bytes` replaces the file named `name`
/// (a name of the directory, not a path), `None` removes it.
#[derive(Debug, Clone, Copy)]
pub struct LocalChange<'a> {
    /// The file name.
    pub name: &'a str,
    /// Its new content; `None`: removed.
    pub bytes: Option<&'a [u8]>,
}

/// Build one candidate outside the publication lock. Only the last published
/// generation supplies a pack baseline and a fallback home snapshot.
pub(crate) fn load(
    config: &Config,
    running: Option<&Rules>,
    passwd: &Path,
) -> Result<Rules, LoadError> {
    load_changed(config, running, passwd, None)
}

/// [`load`] with the local files as `change` would leave them, read from
/// disk otherwise: how a policy change is checked before it is written.
pub(crate) fn load_changed(
    config: &Config,
    running: Option<&Rules>,
    passwd: &Path,
    change: Option<&LocalChange<'_>>,
) -> Result<Rules, LoadError> {
    let dirs = config.rules();
    let mode = config.response().mode;
    let active = running.and_then(Rules::pack);
    let previous = running.map(|rules| rules.homes.clone()).unwrap_or_default();
    let (homes, home_diagnostics) = previous.load(passwd);
    if home_diagnostics.failure.is_some() {
        let action = if home_diagnostics.fallback {
            "using the root-only fallback"
        } else {
            "keeping the last good home list"
        };
        log::warn!("rules: home list read failed; {action}");
    }
    let mut report = Report::default();
    let pack = walk::walk(dirs.packaged_dir.as_path(), PACK_BOUNDS, &pack_want);
    let mut local = walk::walk(dirs.local_dir.as_path(), LOCAL_BOUNDS, &local_want);
    if missing(&local) {
        log::info!(
            "local rules {}: no such directory; no local rules",
            shown(dirs.local_dir.as_path())
        );
        local.findings.clear();
    }
    if let Some(change) = change {
        local.findings.retain(|f| f.path != change.name);
        local.items.retain(|item| item.path != change.name);
        if let Some(bytes) = change.bytes {
            local.items.push(walk::Item {
                path: change.name.to_owned(),
                bytes: Some(bytes.to_vec()),
            });
            local
                .items
                .sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        }
    }
    for finding in &local.findings {
        report.line(
            log::Level::Warn,
            format_args!(
                "local rules {}: {finding}; skipped",
                shown(dirs.local_dir.as_path())
            ),
        );
    }
    let local_files: Vec<_> = local
        .items
        .iter()
        .filter_map(|item| {
            Some(RuleFile {
                source: Source::Local,
                path: &item.path,
                bytes: item.bytes.as_deref()?,
            })
        })
        .collect();
    let paths = homes.paths();
    let compile = |files: &[RuleFile<'_>]| load_compiled_rules(files, mode, &paths);
    let verified = verify(&pack, active, dirs, &mut report).and_then(|verified| {
        let yara = compile_yara(&verified, dirs, &mut report)?;
        Ok((verified, yara))
    });
    let mut pending = ioc::Pending::default();
    let (mut generation, mut content) = match verified {
        Ok((verified, yara)) => {
            let mut files = verified.rule_files(Source::PackagedPack);
            files.extend_from_slice(&local_files);
            let generation = compile(&files);
            let record = verified.record();
            // Preserve the behavior compiler's local fallback and its source
            // diagnostics, even when the fallback itself is refused.
            let pack_failed = match &generation {
                Ok(generation) => generation.set().pack() == PackStatus::Failed,
                Err(failure) => failure.failed_pack.is_some(),
            };
            if pack_failed {
                let why = format!(
                    "pack {} version {}: a rule file of the pack is invalid",
                    record.pack(),
                    record.version()
                );
                (generation, Err(why))
            } else {
                pending = ioc::Pending::pack(
                    verified
                        .files_of(ContentKind::Ioc)
                        .map(|file| (file.relative_path(), file.bytes())),
                );
                (generation, Ok((record, yara)))
            }
        }
        Err(why) => (compile(&local_files), Err(why)),
    };
    // All pack consumers now own their results. Do not overlap the raw
    // pack bytes with the second walk's local list buffers.
    drop(pack);
    // One list at a time: each is parsed and its bytes released before the
    // walk reads the next (IOC-LISTS.md 6).
    let local_dir = dirs.local_dir.as_str();
    let mut local_ioc = walk::walk_each(
        dirs.local_dir.as_path(),
        ioc::LOCAL_BOUNDS,
        &ioc::want,
        &mut |item| pending.local(local_dir, item),
    );
    if missing(&local_ioc) {
        local_ioc.findings.clear();
    }
    for finding in &local_ioc.findings {
        report.line(
            log::Level::Warn,
            format_args!(
                "local IOC lists {}: {finding}; skipped",
                shown(dirs.local_dir.as_path())
            ),
        );
    }
    let lists = pending.finish();
    report.ioc_diagnostics(&lists, dirs);
    if lists.load.pack() == PackStatus::Failed
        && let Ok((record, _)) = &content
    {
        content = Err(format!(
            "pack {} version {}: an IOC list of the pack is invalid",
            record.pack(),
            record.version()
        ));
        // The IOC builder already kept just the locals. Re-resolve local
        // overrides without pack rules, but never mask a compiler failure.
        if generation.is_ok() && active.is_none() {
            generation = compile(&local_files);
        }
    }
    let (record, yara, refusal) = match content {
        Ok((record, yara)) => (Some(record), yara, None),
        Err(why) => (None, None, Some(why)),
    };
    let generation = match generation {
        Ok(generation) => generation,
        Err(failure) => {
            if let Some(diagnostics) = &failure.failed_pack {
                report.diagnostics(diagnostics, dirs);
            }
            report.end();
            let mut reason = format!("rule generation compilation failed: {:?}", failure.error);
            if let Some(why) = &refusal {
                let dir = shown(dirs.packaged_dir.as_path());
                reason = format!("rule pack {dir}: refused: {why}; {reason}");
            }
            return Err(LoadError {
                reason,
                pack_refused: refusal.is_some(),
                home_diagnostics,
            });
        }
    };
    let set = generation.set();
    report.diagnostics(set.diagnostics(), dirs);
    if refusal.is_none() || active.is_none() {
        report.ioc_lists(&lists);
    }
    report.end();
    if let Some(why) = &refusal {
        let dir = shown(dirs.packaged_dir.as_path());
        if active.is_some() {
            return Err(LoadError {
                reason: format!("rule pack {dir}: refused: {why}"),
                pack_refused: true,
                home_diagnostics,
            });
        }
        log::error!(
            "rule pack {dir}: refused: {why}; no pack rules loaded, running with the local \
             rules only"
        );
    }
    let local_skipped = local.findings.len() + set.skipped_files().len();
    let ioc_local_skipped = local_ioc.findings.len() + lists.load.skipped_files().len();
    let ioc = Arc::new(lists.load.into_set());
    let active_count = set
        .rules()
        .iter()
        .filter(|rule| set.effective_mode(rule, mode) != Mode::Off)
        .count();
    let rules = Rules {
        local_skipped,
        ioc_local_skipped,
        successes: CheckHistory::default(),
        active_count: len(active_count),
        generation: generation.with_ioc(Arc::clone(&ioc)),
        ioc,
        yara,
        mode,
        homes,
        home_diagnostics,
        pack: record,
        pack_refusal: refusal,
    };
    log_summary(&rules);
    Ok(rules)
}

/// Whether the walk found no root: a missing local directory is no
/// finding.
fn missing(tree: &Tree) -> bool {
    matches!(
        tree.findings.as_slice(),
        [walk::Finding { path, problem: walk::Problem::Missing }] if path.is_empty()
    )
}

/// Only verified sources, with names relative to `yara/` (YARA.md 2).
fn compile_yara(
    verified: &VerifiedPack<'_>,
    dirs: &RulesConfig,
    report: &mut Report,
) -> Result<Option<Arc<YaraRules>>, String> {
    let sources: Vec<_> = verified
        .files_of(ContentKind::Yara)
        .map(|file| yara::RuleSource {
            name: file.relative_path(),
            bytes: file.bytes(),
        })
        .collect();
    if sources.is_empty() {
        return Ok(None);
    }
    let rules = yara::compile(&sources).map_err(|error| {
        let dir = shown(dirs.packaged_dir.as_path());
        for diag in error.diagnostics() {
            report.line(
                log::Level::Error,
                format_args!("rule pack {dir}/yara: {diag}"),
            );
        }
        report.lines += error.dropped_findings();
        let record = verified.record();
        format!(
            "pack {} version {}: {error}",
            record.pack(),
            record.version()
        )
    })?;
    Ok((rules.rule_count() != 0).then(|| Arc::new(rules)))
}

/// Verify the walked bytes and check the pack against `active` (PACKS.md 8).
fn verify<'a>(
    pack: &'a Tree,
    active: Option<&PackRecord>,
    dirs: &RulesConfig,
    report: &mut Report,
) -> Result<VerifiedPack<'a>, String> {
    let dir = shown(dirs.packaged_dir.as_path());
    for finding in &pack.findings {
        report.line(
            log::Level::Error,
            format_args!("rule pack {dir}: {finding}"),
        );
    }
    let manifest = pack
        .items
        .iter()
        .find(|item| item.path == MANIFEST_NAME)
        .and_then(|item| item.bytes.as_deref());
    let entries: Vec<PackEntry<'_>> = pack
        .items
        .iter()
        .map(|item| PackEntry {
            path: &item.path,
            bytes: item.bytes.as_deref(),
        })
        .collect();
    let verified = verify_pack(manifest, &entries, AgentVersion::current());
    let verified: VerifiedPack<'_> = match verified {
        Ok(verified) if pack.findings.is_empty() => verified,
        Ok(_) => {
            return Err(format!(
                "{} finding(s) reading the directory",
                pack.findings.len()
            ));
        }
        Err(e) => {
            for diag in e.diagnostics() {
                report.line(log::Level::Error, format_args!("rule pack {dir}: {diag}"));
            }
            return Err(e.to_string());
        }
    };
    let record = verified.record();
    if let Decision::Refuse(refusal) = decide(active, &record, Request::Install) {
        return Err(format!(
            "pack {} version {}: {refusal}",
            record.pack(),
            record.version()
        ));
    }
    Ok(verified)
}

#[cfg(test)]
#[test]
fn a_pack_record_dates_publication_not_detector_use() {
    use syte_trusted_files::config_file::Origin;

    let mut rules = Rules::empty();
    rules.pack = PackRecord::new("default", 1, syte_common::Sha256::from_bytes([0; 32]));
    let mut times = CheckTimes::default();
    rules.successes(&mut times);
    assert_eq!(times, CheckTimes::default());
    let state = crate::reload::ConfigState::new(Config::default(), Origin::File, rules);
    let times = state.status_with_successes().3;
    let now = crate::alerts::boot_ns();
    assert!(times.age_s(CheckScope::RulePack, now).is_some());
    assert_eq!(times.age_s(CheckScope::Detectors, now), None);
    assert_eq!(times, state.status_with_successes().3);
}

#[cfg(test)]
#[test]
fn local_ip_dates_cover_published_headers_not_entries_or_skipped_files() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    let tmp = crate::test_support::TempDir::new("ip-checks");
    let local = tmp.path().join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, fs::Permissions::from_mode(0o700)).unwrap();
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {:?}\nlocal_dir = {local:?}",
        tmp.path().join("pack")
    ))
    .unwrap();
    let put = |name: &str, text: &str| {
        let path = local.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let check = |date: &str, net: &str| {
        let text = format!(
            "#ioc-list 1\n#type: ip\n#id: local-net\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n#date: {date}\n{net}\n"
        );
        put("net.ioc.txt", &text);
        let rules = load(&config, None, &tmp.path().join("passwd")).unwrap();
        rules.record_publication(UNIX_EPOCH + Duration::from_secs(1_711_756_800));
        let mut times = CheckTimes::default();
        rules.successes(&mut times);
        let now = crate::alerts::boot_ns();
        assert_eq!(times.age_s(CheckScope::RulePack, now), None);
        times.age_s(CheckScope::IpListDates, now).is_some()
    };
    let net = "192.0.2.0/24";
    assert!(check("2024-02-29", net)); // Exactly 30 days before March 30 UTC.
    assert!(!check("2024-02-28", net));
    assert!(!check("2024-03-31", net));
    assert!(!check("2024-02-30", net));
    assert!(!check("2024-02-28", ""));
    assert!(check("2024-03-30", ""));
    put("bad.ioc.txt", "invalid");
    assert!(!check("2024-02-28", net));
    assert!(check("2024-03-30", net));
}

#[cfg(test)]
#[test]
fn status_separates_public_yara_from_total_definitions() {
    use syte_trusted_files::config_file::Origin;

    use crate::reload::ConfigState;

    for (extra, public) in [("", 0), ("rule visible { condition: helper }", 1)] {
        let text = format!("private rule helper {{ condition: true }}\n{extra}");
        let mut rules = Rules::empty();
        let set = yara::compile(&[yara::RuleSource {
            name: "sample.yar",
            bytes: text.as_bytes(),
        }])
        .unwrap();
        rules.yara = Some(Arc::new(set));
        let state = ConfigState::new(Config::default(), Origin::File, rules);
        let (counts, health, _) = state.status_counters();
        assert!(
            counts
                .iter()
                .any(|c| { c.name.as_str() == "yara.public_rules" && c.value == public })
        );
        let content = health.content.unwrap();
        assert!(
            content
                .items()
                .iter()
                .any(|c| { c.name.as_str() == "yara.rules" && c.value == public + 1 })
        );
    }
}

#[cfg(test)]
mod tests;
