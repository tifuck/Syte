//! The rule set: every file of the active pack and of `rules.d`, checked
//! together under the failure policy of RULES.md 11.3.
//!
//! Local files are checked in passes until every loaded override fits its
//! rule, so a file rejected late holds no id or total (order rule and
//! bound: [`load_rule_set`]).
//!
//! A pure function over files the caller has read: this crate does no file
//! I/O. The caller (the agent) lists the directories, skips symlinks and
//! directories with W001, and passes the regular files.

use std::collections::{HashMap, HashSet};

use syte_common::Mode;

mod compiled;
pub use compiled::{CompileFailure, load_compiled_rules};

use crate::rules::compile::{Budget, Homes};
use crate::rules::diag::{Code, Diagnostic, Diagnostics, Level, excerpt};
use crate::rules::limits::{
    FINDINGS_PER_FILE_MAX, LITERAL_BYTES_TOTAL_MAX, LOADED_RULES_MAX, LOCAL_DOCUMENTS_MAX, Limit,
    PACK_RULES_MAX, REGEX_COMPILED_TOTAL_MAX_BYTES,
};
use crate::rules::model::{Document, Override, Rule, RuleId, Source, Status};
use crate::rules::parse::{check_action, parse_documents};

/// One rule file as read by the caller.
#[derive(Debug, Clone, Copy)]
pub struct RuleFile<'a> {
    /// Where the file comes from.
    pub source: Source,
    /// The path relative to the source's rules root: for packs
    /// `<tactic-dir>/<ID>.yaml`, for `rules.d` the file name.
    pub path: &'a str,
    /// The file's content.
    pub bytes: &'a [u8],
}

/// What happened to the pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackStatus {
    /// No pack file was given.
    Absent,
    /// Every pack rule loaded.
    Loaded,
    /// An error in a pack file, or a pack total over its limit: no pack
    /// rule loaded (11.3). The caller keeps the previous set or rolls the
    /// update back, and raises a critical health alert.
    Failed,
}

/// The loaded rules and overrides, with every finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
    overrides: Vec<Override>,
    override_index: HashMap<Box<str>, usize>,
    diagnostics: Vec<Diagnostic>,
    pack: PackStatus,
    skipped: Vec<Box<str>>,
}

impl RuleSet {
    /// The loaded rules: the pack's, then the local ones, in path order.
    /// Ids are unique.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The loaded overrides, at most one per rule id. An override may
    /// name an unknown id (W003); its actions fit the rule it names.
    pub fn overrides(&self) -> &[Override] {
        &self.overrides
    }

    /// The loaded override naming `id`, if any.
    pub fn override_for(&self, id: &RuleId) -> Option<&Override> {
        let index = *self.override_index.get(id.as_str())?;
        self.overrides.get(index)
    }

    /// The effective mode of `rule` under the global mode `global`
    /// (RULES.md 9.3): [`effective_mode`] with the mode of the override
    /// naming the rule. A rule whose effective mode is `off` is not
    /// evaluated and keeps no state.
    pub fn effective_mode(&self, rule: &Rule, global: Mode) -> Mode {
        let override_mode = self.override_for(rule.id()).and_then(Override::mode);
        effective_mode(override_mode, rule.status(), global)
    }

    /// Every finding of every file, in load order.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Whether the pack loaded.
    pub const fn pack(&self) -> PackStatus {
        self.pack
    }

    /// The paths of local files skipped with all their documents because
    /// of an error (each one is a health alert, 11.3).
    pub fn skipped_files(&self) -> &[Box<str>] {
        &self.skipped
    }
}

/// The effective mode of a rule (RULES.md 9.3): `off` for a
/// `deprecated` rule, else the override's mode if it names one, else
/// `off` for `disabled`, the global mode capped at `audit` for
/// `experimental`, and the global mode for `stable`.
pub fn effective_mode(override_mode: Option<Mode>, status: Status, global: Mode) -> Mode {
    match (status, override_mode) {
        (Status::Deprecated, _) => Mode::Off,
        (_, Some(mode)) => mode,
        (Status::Disabled, None) => Mode::Off,
        (Status::Experimental, None) => match global {
            Mode::Protect => Mode::Audit,
            other => other,
        },
        (Status::Stable, None) => global,
    }
}

/// Whether a file is one the loader reads: no hidden component and the
/// source's suffix (2.3). Other files are skipped without a finding.
fn wanted(file: &RuleFile<'_>) -> bool {
    let suffix = if file.source.is_pack() {
        ".yaml"
    } else {
        ".rules.yaml"
    };
    file.path.ends_with(suffix) && !file.path.split('/').any(|part| part.starts_with('.'))
}

/// Running totals checked against the global limits.
#[derive(Default, Clone, Copy)]
struct Totals {
    rules: usize,
    regex_bytes: usize,
    literal_bytes: usize,
    expanded: Budget,
}

impl Totals {
    fn add(self, rule: &Rule) -> Self {
        Self {
            rules: self.rules + 1,
            expanded: self.expanded,
            regex_bytes: self.regex_bytes.saturating_add(rule.regex_bytes()),
            literal_bytes: self.literal_bytes.saturating_add(rule.literal_bytes()),
        }
    }

    /// The first global limit these totals exceed.
    fn exceeded(self, max_rules: usize, rules_limit: Limit) -> Option<Limit> {
        if self.rules > max_rules {
            Some(rules_limit)
        } else if self.rules > LOADED_RULES_MAX {
            Some(Limit::LoadedRules)
        } else if self.regex_bytes > REGEX_COMPILED_TOTAL_MAX_BYTES {
            Some(Limit::RegexCompiledTotal)
        } else if self.literal_bytes > LITERAL_BYTES_TOTAL_MAX {
            Some(Limit::LiteralBytesTotal)
        } else {
            None
        }
    }
}

fn global_limit(diags: &mut Diagnostics, limit: Limit, what: &str) {
    diags.push(
        Code::R037,
        None,
        None,
        "",
        format!(
            "{what} over the limit `{}` ({})",
            limit.name(),
            limit.value()
        ),
    );
}

/// A local file parsed with the regex budget it was given.
struct Parsed {
    budget: usize,
    documents: Vec<Document>,
    diags: Vec<Diagnostic>,
    errors: usize,
}

impl Parsed {
    fn new(file: &RuleFile<'_>, budget: usize) -> Self {
        let mut diags = Diagnostics::new(file.path);
        let documents = parse_documents(file.source, file.path, file.bytes, budget, &mut diags);
        let errors = diags.errors();
        Self {
            budget,
            documents,
            diags: diags.into_parts().0,
            errors,
        }
    }
}

/// The parse findings followed by the load checks. Parse warnings must
/// leave room for the first error that explains why the file was skipped.
fn findings(
    mut parse: Vec<Diagnostic>,
    more: Option<Diagnostics>,
) -> impl Iterator<Item = Diagnostic> {
    if parse.len() == FINDINGS_PER_FILE_MAX
        && more.as_ref().is_some_and(|d| d.errors() > 0)
        && parse.iter().all(|d| d.level() == Level::Warning)
    {
        parse.pop();
    }
    parse
        .into_iter()
        .chain(more.into_iter().flat_map(|d| d.into_parts().0))
        .take(FINDINGS_PER_FILE_MAX)
}

/// What a pass decided for a local file.
enum Outcome {
    /// A path with a directory: W001, not read.
    Directory,
    /// An error of its own or of a check against the files before it,
    /// with the findings of those checks.
    Skipped(Diagnostics),
    /// Loads, unless its overrides do not fit their rules.
    Loaded,
    /// Rejected in an earlier pass for an incompatible override (R033)
    /// or a matcher construction failure.
    Rejected,
}

/// One pass over the local files in path order, on top of the pack: each
/// file is checked on its own, then its ids, overrides and totals against
/// the files this pass loaded before it. Files with findings in `rejected`
/// are left out. Returns each file's outcome and the R033 findings of the
/// loaded files whose overrides do not fit the rules this pass loads.
fn local_pass<'a>(
    files: &[&RuleFile<'_>],
    parsed: &'a mut [Option<Parsed>],
    rejected: &[Option<Diagnostics>],
    pack_ids: &HashMap<&str, &Rule>,
    pack_totals: Totals,
    homes: Option<&Homes<'_>>,
) -> (Vec<Outcome>, Vec<(usize, Diagnostics)>) {
    let mut outcomes = Vec::with_capacity(files.len());
    let mut loaded: Vec<(usize, &'a Parsed)> = Vec::new();
    let mut ids: HashMap<&'a str, &'a Rule> = HashMap::new();
    let mut override_ids: HashSet<&'a str> = HashSet::new();
    let mut totals = pack_totals;
    let mut local_documents = 0usize;
    for (index, (file, slot)) in files.iter().zip(parsed.iter_mut()).enumerate() {
        if file.path.contains('/') {
            outcomes.push(Outcome::Directory);
            continue;
        }
        if rejected[index].is_some() {
            outcomes.push(Outcome::Rejected);
            continue;
        }
        let budget = REGEX_COMPILED_TOTAL_MAX_BYTES.saturating_sub(totals.regex_bytes);
        slot.take_if(|p| p.budget != budget);
        let parsed: &'a Parsed = slot.get_or_insert_with(|| Parsed::new(file, budget));
        let mut diags = Diagnostics::new(file.path);
        let mut ok = parsed.errors == 0;
        let mut file_ids: HashSet<&str> = HashSet::new();
        let mut file_overrides: HashSet<&str> = HashSet::new();
        let mut file_totals = totals;
        for document in &parsed.documents {
            match document {
                Document::Rule(rule) => {
                    let id = rule.id().as_str();
                    if pack_ids.contains_key(id) || ids.contains_key(id) || !file_ids.insert(id) {
                        diags.push(
                            Code::R014,
                            Some(rule.position()),
                            Some(id),
                            "id",
                            format!(
                                "duplicate id {}: ids are unique across all sources",
                                excerpt(id)
                            ),
                        );
                        ok = false;
                    }
                    file_totals = file_totals.add(rule);
                    if ok
                        && let Some(homes) = homes
                        && let Err(error) = file_totals.expanded.check_rule(rule, homes)
                    {
                        compiled::diagnose(&mut diags, rule, None, &error);
                        ok = false;
                    }
                }
                Document::Override(item) => {
                    let id = item.rule_id().as_str();
                    if override_ids.contains(id) || !file_overrides.insert(id) {
                        diags.push(
                            Code::R036,
                            Some(item.position()),
                            Some(id),
                            "override",
                            format!(
                                "a second override for {}: at most one per rule",
                                excerpt(id)
                            ),
                        );
                        ok = false;
                    }
                }
            }
        }
        if ok {
            if local_documents + parsed.documents.len() > LOCAL_DOCUMENTS_MAX {
                global_limit(
                    &mut diags,
                    Limit::LocalDocuments,
                    "local rules plus overrides are",
                );
                ok = false;
            } else if let Some(limit) = file_totals.exceeded(LOADED_RULES_MAX, Limit::LoadedRules) {
                global_limit(&mut diags, limit, "the loaded rules are");
                ok = false;
            }
        }
        if !ok {
            outcomes.push(Outcome::Skipped(diags));
            continue;
        }
        local_documents += parsed.documents.len();
        totals = file_totals;
        for document in &parsed.documents {
            match document {
                Document::Rule(rule) => {
                    ids.insert(rule.id().as_str(), rule);
                }
                Document::Override(item) => {
                    override_ids.insert(item.rule_id().as_str());
                }
            }
        }
        loaded.push((index, parsed));
        outcomes.push(Outcome::Loaded);
    }

    // Overrides against the rules they name: their actions must fit the
    // rule (9.1). An unknown rule is a warning, given at the end.
    let mut bad = Vec::new();
    for (index, file) in loaded {
        let mut diags = Diagnostics::new(files[index].path);
        for document in &file.documents {
            let Document::Override(item) = document else {
                continue;
            };
            let id = item.rule_id().as_str();
            let rule = ids.get(id).or_else(|| pack_ids.get(id));
            let (Some(rule), Some(actions)) = (rule, item.response()) else {
                continue;
            };
            for (n, action) in actions.iter().enumerate() {
                if let Err(message) = check_action(action, rule.form()) {
                    diags.push(
                        Code::R033,
                        Some(item.position()),
                        Some(id),
                        &format!("response[{n}]"),
                        message,
                    );
                }
            }
        }
        if diags.errors() > 0 {
            bad.push((index, diags));
        }
    }
    (outcomes, bad)
}

/// Loads a rule set from files under the failure policy of RULES.md 11.3:
/// the pack loads all or nothing, a local file with an error is skipped
/// with all its documents.
///
/// Pack files are those of the updated pack if any is given, else those
/// of the packaged pack (2.3: the updated pack replaces it as a whole).
/// Files are read in byte order of their paths; files without the
/// source's suffix (`.yaml`, `.rules.yaml`) or with a hidden path
/// component are skipped. A local path with a directory is skipped with
/// W001 (2.3: directories inside `rules.d` are skipped).
///
/// Local files are checked in passes. A pass reads them in path order on
/// top of the pack and skips a file with an error of its own, an id or
/// override that a file before it already loaded (R014, R036), or a total
/// over its limit (R037). It then checks the overrides of the loaded files
/// against the rules it loaded (R033). A file that fails that check is
/// rejected for good and the pass runs again without it, so a rejected
/// file holds no id, override, total or regex budget. Files that fail in
/// the same pass are rejected together, whichever is found first. Each
/// further pass rejects at least one more file: there is at most one
/// pass more than there are local files. A pass is linear in the documents; a file
/// is parsed again only when the regex budget left for it changed.
pub fn load_rule_set(files: &[RuleFile<'_>]) -> RuleSet {
    let mut assembly = prepare(files, None);
    let outcomes = assembly.resolve(None);
    finish(assembly, outcomes)
}

struct Assembly<'a> {
    local_files: Vec<&'a RuleFile<'a>>,
    parsed: Vec<Option<Parsed>>,
    rejected: Vec<Option<Diagnostics>>,
    pack_rules: Vec<Rule>,
    totals: Totals,
    pack: PackStatus,
    diagnostics: Vec<Diagnostic>,
}

fn prepare<'a>(files: &'a [RuleFile<'a>], homes: Option<&Homes<'_>>) -> Assembly<'a> {
    let has_update = files.iter().any(|f| f.source == Source::UpdatedPack);
    let pack_source = if has_update {
        Source::UpdatedPack
    } else {
        Source::PackagedPack
    };
    let mut pack_files: Vec<&RuleFile<'_>> = files
        .iter()
        .filter(|f| f.source == pack_source && wanted(f))
        .collect();
    let mut local_files: Vec<&RuleFile<'_>> = files
        .iter()
        .filter(|f| f.source == Source::Local && wanted(f))
        .collect();
    pack_files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    local_files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

    let mut diagnostics = Vec::new();
    let mut ids: HashSet<Box<str>> = HashSet::new();
    let mut totals = Totals::default();

    // The pack: all or nothing.
    let mut pack_rules = Vec::new();
    let mut pack_failed = false;
    for file in &pack_files {
        let mut diags = Diagnostics::new(file.path);
        let budget = REGEX_COMPILED_TOTAL_MAX_BYTES.saturating_sub(totals.regex_bytes);
        let documents = parse_documents(file.source, file.path, file.bytes, budget, &mut diags);
        pack_failed |= diags.errors() > 0;
        for document in documents {
            // `parse_documents` rejects overrides in packs.
            let Document::Rule(rule) = document else {
                continue;
            };
            if !ids.insert(rule.id().as_str().into()) {
                diags.push(
                    Code::R014,
                    Some(rule.position()),
                    Some(rule.id().as_str()),
                    "id",
                    format!("duplicate id {} in the pack", excerpt(rule.id().as_str())),
                );
                pack_failed = true;
                continue;
            }
            totals = totals.add(&rule);
            if let Some(homes) = homes
                && let Err(error) = totals.expanded.check_rule(&rule, homes)
            {
                compiled::diagnose(&mut diags, &rule, None, &error);
                pack_failed = true;
            }
            pack_rules.push(rule);
        }
        let exceeded = totals.exceeded(PACK_RULES_MAX, Limit::RulesPerPack);
        if let Some(limit) = exceeded {
            global_limit(&mut diags, limit, "the pack is");
            pack_failed = true;
        }
        diagnostics.extend(diags.into_parts().0);
        if exceeded.is_some() {
            // The pack has failed; reading more of it adds nothing.
            break;
        }
    }
    let pack = match (pack_files.is_empty(), pack_failed) {
        (true, _) => PackStatus::Absent,
        (false, false) => PackStatus::Loaded,
        (false, true) => PackStatus::Failed,
    };
    if pack_failed {
        pack_rules.clear();
        totals = Totals::default();
    }

    Assembly {
        parsed: local_files.iter().map(|_| None).collect(),
        rejected: local_files.iter().map(|_| None).collect(),
        local_files,
        pack_rules,
        totals,
        pack,
        diagnostics,
    }
}

impl Assembly<'_> {
    // Local files: each on its own, in passes until no override fails.
    fn resolve(&mut self, homes: Option<&Homes<'_>>) -> Vec<Outcome> {
        let pack_ids = self
            .pack_rules
            .iter()
            .map(|rule| (rule.id().as_str(), rule))
            .collect();
        loop {
            let (outcomes, bad) = local_pass(
                &self.local_files,
                &mut self.parsed,
                &self.rejected,
                &pack_ids,
                self.totals,
                homes,
            );
            if bad.is_empty() {
                return outcomes;
            }
            for (index, diags) in bad {
                self.rejected[index] = Some(diags);
            }
        }
    }
}

fn finish(assembly: Assembly<'_>, outcomes: Vec<Outcome>) -> RuleSet {
    let Assembly {
        local_files,
        parsed,
        rejected,
        pack_rules,
        pack,
        mut diagnostics,
        ..
    } = assembly;
    let mut rules = pack_rules;
    let mut overrides = Vec::new();
    let mut skipped: Vec<Box<str>> = Vec::new();
    let mut late_skipped: Vec<Box<str>> = Vec::new();
    let mut local_diags = Vec::new();
    let files = local_files.iter().zip(parsed).zip(outcomes).zip(rejected);
    for (((file, slot), outcome), late) in files {
        if let Outcome::Directory = outcome {
            let mut diags = Diagnostics::new(file.path);
            diags.push(
                Code::W001,
                None,
                None,
                "",
                "directories inside `rules.d` are not read".to_owned(),
            );
            diagnostics.extend(diags.into_parts().0);
            continue;
        }
        // Every file but a directory was parsed before its outcome.
        let Some(parsed) = slot else {
            continue;
        };
        match outcome {
            Outcome::Skipped(more) => {
                skipped.push(file.path.into());
                diagnostics.extend(findings(parsed.diags, Some(more)));
            }
            Outcome::Rejected => {
                late_skipped.push(file.path.into());
                local_diags.push(findings(parsed.diags, late));
            }
            Outcome::Loaded | Outcome::Directory => {
                for document in parsed.documents {
                    match document {
                        Document::Rule(rule) => rules.push(rule),
                        Document::Override(item) => overrides.push((item, file.path)),
                    }
                }
                local_diags.push(findings(parsed.diags, None));
            }
        }
    }
    skipped.extend(late_skipped);
    for diags in local_diags {
        diagnostics.extend(diags);
    }
    let status: HashMap<&str, Status> = rules
        .iter()
        .map(|r| (r.id().as_str(), r.status()))
        .collect();
    for (item, path) in &overrides {
        let id = item.rule_id().as_str();
        let (code, message) = match status.get(id) {
            None => (
                Code::W003,
                format!("override names an unknown rule id {}", excerpt(id)),
            ),
            Some(Status::Deprecated) => (
                Code::W004,
                format!("rule {} is deprecated and stays off", excerpt(id)),
            ),
            Some(_) => continue,
        };
        let mut diags = Diagnostics::new(path);
        diags.push(code, Some(item.position()), Some(id), "override", message);
        diagnostics.extend(diags.into_parts().0);
    }

    let overrides: Vec<Override> = overrides.into_iter().map(|(o, _)| o).collect();
    let override_index = overrides
        .iter()
        .enumerate()
        .map(|(index, item)| (item.rule_id().as_str().into(), index))
        .collect();
    RuleSet {
        rules,
        overrides,
        override_index,
        diagnostics,
        pack,
        skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_fail_only_over_their_limits() {
        let at = Totals {
            rules: LOADED_RULES_MAX,
            expanded: Budget::default(),
            regex_bytes: REGEX_COMPILED_TOTAL_MAX_BYTES,
            literal_bytes: LITERAL_BYTES_TOTAL_MAX,
        };
        assert_eq!(at.exceeded(LOADED_RULES_MAX, Limit::LoadedRules), None);
        let over = |t: Totals| t.exceeded(LOADED_RULES_MAX, Limit::LoadedRules);
        assert_eq!(
            over(Totals {
                rules: LOADED_RULES_MAX + 1,
                ..at
            }),
            Some(Limit::LoadedRules)
        );
        assert_eq!(
            over(Totals {
                regex_bytes: REGEX_COMPILED_TOTAL_MAX_BYTES + 1,
                ..at
            }),
            Some(Limit::RegexCompiledTotal)
        );
        assert_eq!(
            over(Totals {
                literal_bytes: LITERAL_BYTES_TOTAL_MAX + 1,
                ..at
            }),
            Some(Limit::LiteralBytesTotal)
        );
        assert_eq!(
            at.exceeded(PACK_RULES_MAX, Limit::RulesPerPack),
            Some(Limit::RulesPerPack)
        );
    }
}
