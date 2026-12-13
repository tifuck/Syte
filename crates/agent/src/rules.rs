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
//! against the running pack, then [`load_rule_set`] with the pack's
//! behavior files and the local files, from the bytes already read. The
//! pack is refused when its walk has a finding, verification fails,
//! `decide` refuses it or a pack rule is invalid. The IOC (P3.3.7) and FIM
//! (P3.4.1) loaders take their files from the same [`VerifiedPack`] in
//! [`verify_and_build`]; the pack activates only if every kind loads
//! (PACKS.md 8, step 6).
//!
//! # Start and reload
//!
//! At start a refused pack leaves the agent running with the local rules
//! only ([`load_at_start`]). On reload ([`reload`]) a refused pack refuses
//! the whole reload while a pack is active, so the running configuration
//! and rule set stay; with no active pack the reload goes on with the
//! local rules, as at start. Skipped local files never refuse anything.
//!
//! # Health signal
//!
//! A refused pack is an error line with every finding; a skipped local
//! entry or file a warning. [`Rules::counters`] and the reloader's
//! counters carry the state to `ctl status`. Every logged text from the
//! files is escaped by the logger, and one load logs at most
//! [`LOG_LINES_MAX`] findings.

use std::path::Path;

use antimalware_common::{Counter, Ident, RulesConfig};
use antimalware_engine::pack::limits::{
    CONTENT_FILE_MAX_BYTES, FILES_MAX, MANIFEST_MAX_BYTES, PACK_MAX_BYTES,
};
use antimalware_engine::pack::{
    AgentVersion, Decision, MANIFEST_NAME, PackEntry, PackRecord, Request, VerifiedPack, decide,
    verify_pack,
};
use antimalware_engine::rules::limits::FILE_MAX_BYTES;
use antimalware_engine::rules::{Level, PackStatus, RuleFile, RuleSet, Source, load_rule_set};

use crate::logger;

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

/// The rule set the agent runs with, and where it came from.
#[derive(Debug, Clone)]
pub struct Rules {
    set: RuleSet,
    pack: Option<PackRecord>,
    local_skipped: usize,
    pack_refused: bool,
}

impl Rules {
    /// No rules: no pack, no local files.
    pub fn empty() -> Self {
        Self {
            set: load_rule_set(&[]),
            pack: None,
            local_skipped: 0,
            pack_refused: false,
        }
    }

    /// The rule set.
    pub fn set(&self) -> &RuleSet {
        &self.set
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
        self.pack_refused
    }

    /// The counters `status` lists for this set: `rules.loaded`,
    /// `rules.overrides`, `rules.local_skipped` and, with a pack,
    /// `rules.pack.<id>.version`.
    pub fn counters(&self) -> Vec<Counter> {
        let mut counters = vec![
            ("rules.loaded".to_owned(), len(self.set.rules().len())),
            (
                "rules.overrides".to_owned(),
                len(self.set.overrides().len()),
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

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Loads the rules at start: never fails; a refused pack leaves the local
/// rules only (RULES.md 11.3).
pub fn load_at_start(dirs: &RulesConfig) -> Rules {
    let (rules, refused) = load(dirs, None);
    if let Some(why) = refused {
        log::error!(
            "rule pack {}: refused: {why}; no pack rules loaded, running with the local rules \
             only",
            shown(dirs.packaged_dir.as_path())
        );
    }
    log_summary(&rules);
    rules
}

/// Loads the rules for a reload, with `running` the published set. `Err`
/// with the reason when the pack is refused while `running` has a pack:
/// the reload must keep the running set.
pub fn reload(dirs: &RulesConfig, running: &Rules) -> Result<Rules, String> {
    let (rules, refused) = load(dirs, running.pack());
    if let Some(why) = refused {
        let shown = shown(dirs.packaged_dir.as_path());
        if running.pack.is_some() {
            return Err(format!("rule pack {shown}: refused: {why}"));
        }
        log::error!(
            "rule pack {shown}: refused: {why}; no pack rules loaded, running with the local \
             rules only"
        );
    }
    log_summary(&rules);
    Ok(rules)
}

fn shown(path: &Path) -> String {
    logger::escape(&path.to_string_lossy())
}

fn log_summary(rules: &Rules) {
    let rules_of = |source: Source| {
        rules
            .set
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
        rules.set.overrides().len(),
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

    /// The rule diagnostics of `set`; with `pack_only`, those of pack files
    /// only. Errors in pack files are errors, everything else (local files
    /// skipped, warnings) is a warning.
    fn diagnostics(&mut self, set: &RuleSet, pack_only: bool, dirs: &RulesConfig) {
        for diag in set.diagnostics() {
            // Pack paths are `<tactic>/<ID>.yaml`; local paths are names.
            let in_pack = diag.path().contains('/');
            if pack_only && !in_pack {
                continue;
            }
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
        if let Some(more) = self.lines.checked_sub(LOG_LINES_MAX).filter(|&n| n > 0) {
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

/// Reads both directories and builds the rules: the full set, or the local
/// rules only with the reason the pack was refused.
fn load(dirs: &RulesConfig, active: Option<&PackRecord>) -> (Rules, Option<String>) {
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
    for finding in &local.findings {
        report.line(
            log::Level::Warn,
            format_args!(
                "local rules {}: {}: {}; skipped",
                shown(dirs.local_dir.as_path()),
                finding.path,
                finding.problem
            ),
        );
    }
    let local_files: Vec<RuleFile<'_>> = local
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

    let outcome = verify_and_build(&pack, &local_files, active, dirs, &mut report);
    let (set, record, refused) = match outcome {
        Ok((set, record)) => (set, Some(record), None),
        Err(why) => (load_rule_set(&local_files), None, Some(why)),
    };
    report.diagnostics(&set, false, dirs);
    report.end();
    let rules = Rules {
        local_skipped: local.findings.len() + set.skipped_files().len(),
        pack_refused: refused.is_some(),
        set,
        pack: record,
    };
    (rules, refused)
}

/// Verifies the walked pack, decides it against `active` and builds the
/// rule set with the local files (PACKS.md 8). `Err` says why the pack is
/// refused; its findings are logged.
///
/// The IOC (P3.3.7) and FIM (P3.4.1) loaders parse
/// `verified.files_of(..)` here, and the pack is refused unless every
/// kind loads.
fn verify_and_build(
    pack: &Tree,
    local: &[RuleFile<'_>],
    active: Option<&PackRecord>,
    dirs: &RulesConfig,
    report: &mut Report,
) -> Result<(RuleSet, PackRecord), String> {
    let dir = shown(dirs.packaged_dir.as_path());
    for finding in &pack.findings {
        report.line(
            log::Level::Error,
            format_args!("rule pack {dir}: {}: {}", finding.path, finding.problem),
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
    let mut files = verified.rule_files(Source::PackagedPack);
    files.extend_from_slice(local);
    let set = load_rule_set(&files);
    if set.pack() == PackStatus::Failed {
        report.diagnostics(&set, true, dirs);
        return Err(format!(
            "pack {} version {}: a rule file of the pack is invalid",
            record.pack(),
            record.version()
        ));
    }
    Ok((set, record))
}

#[cfg(test)]
mod tests;
