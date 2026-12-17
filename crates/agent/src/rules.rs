//! The rule loader (P3.1.6): reads the packaged pack and the local rule
//! directory, verifies the pack, builds the rule set and hands it to the
//! reloader, which publishes it with the running configuration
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
//! without a leading dot.
//!
//! # Sequence
//!
//! Walk both directories, verify the pack ([`verify_pack`]), [`decide`]
//! against the running pack, then [`load_compiled_rules`] with the pack's
//! behavior files and the local files, from the bytes already read. The
//! pack is refused when its walk has a finding, verification fails,
//! `decide` refuses it or a pack rule is invalid. The IOC (P3.3.7) and FIM
//! (P3.4.1) loaders take their files from the same [`VerifiedPack`] in
//! `load`; the pack activates only if every kind loads
//! (PACKS.md 8, step 6).
//!
//! # Start and reload
//!
//! At start a refused pack leaves the agent running with the local rules
//! only. On reload a refused pack refuses
//! the whole reload while a pack is active, so the running configuration
//! and rule set stay; with no active pack the reload goes on with the
//! local rules, as at start. Skipped local files never refuse anything.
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

use antimalware_common::{
    BootId, Config, Counter, Ident, List, Mode, RULE_PAGE_SIZE, RuleInfo, RuleList, RuleOverrides,
    RulePack, RuleSource, RuleStatus, RulesConfig, Text, TitleText,
};
use antimalware_engine::pack::limits::{
    CONTENT_FILE_MAX_BYTES, FILES_MAX, MANIFEST_MAX_BYTES, PACK_MAX_BYTES,
};
use antimalware_engine::pack::{
    AgentVersion, Decision, MANIFEST_NAME, PackEntry, PackRecord, Request, VerifiedPack, decide,
    verify_pack,
};
use antimalware_engine::rules::limits::FILE_MAX_BYTES;
use antimalware_engine::rules::{
    CompiledRules, Level, PackStatus, Rule, RuleFile, RuleSet, Source, Status, load_compiled_rules,
};

use crate::logger;

pub mod homes;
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
    mode: Mode,
    homes: homes::Homes,
    home_diagnostics: homes::Diagnostics,
    pack: Option<PackRecord>,
    local_skipped: usize,
    pack_refusal: Option<String>,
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
            mode: Mode::Audit,
            homes,
            home_diagnostics: homes::Diagnostics::default(),
            pack: None,
            local_skipped: 0,
            pack_refusal: None,
        }
    }

    /// Matchers and effective per-rule settings for this generation.
    pub fn generation(&self) -> &CompiledRules {
        &self.generation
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
    fn diagnostics(&mut self, set: &RuleSet, dirs: &RulesConfig) {
        for diag in set.diagnostics() {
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
    if path.starts_with('.') {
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
    if matches!(
        local.findings.as_slice(),
        [walk::Finding { path, problem: walk::Problem::Missing }] if path.is_empty()
    ) {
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
    let (mut files, mut record, mut refusal) = match verify(&pack, active, dirs, &mut report) {
        Ok(verified) => (
            verified.rule_files(Source::PackagedPack),
            Some(verified.record()),
            None,
        ),
        Err(why) => (Vec::new(), None, Some(why)),
    };
    files.extend(local.items.iter().filter_map(|item| {
        Some(RuleFile {
            source: Source::Local,
            path: &item.path,
            bytes: item.bytes.as_deref()?,
        })
    }));
    let generation = match load_compiled_rules(&files, mode, &homes.paths()) {
        Ok(generation) => generation,
        Err(error) => {
            report.end();
            let mut reason = format!("rule generation compilation failed: {error:?}");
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
    report.diagnostics(set, dirs);
    report.end();
    // A failed pack already yielded a complete local-only generation.
    if set.pack() == PackStatus::Failed
        && let Some(pack) = record.take()
    {
        refusal = Some(format!(
            "pack {} version {}: a rule file of the pack is invalid",
            pack.pack(),
            pack.version()
        ));
    }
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
    let rules = Rules {
        local_skipped: local.findings.len() + set.skipped_files().len(),
        generation,
        mode,
        homes,
        home_diagnostics,
        pack: record,
        pack_refusal: refusal,
    };
    log_summary(&rules);
    Ok(rules)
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
mod tests;
