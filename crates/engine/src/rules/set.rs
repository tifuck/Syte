//! The rule set: every file of the active pack and of `rules.d`, checked
//! together under the failure policy of RULES.md 11.3.
//!
//! A pure function over files the caller has read: this crate does no file
//! I/O. The caller (the agent) lists the directories, skips symlinks and
//! directories with W001, and passes the regular files.

use std::collections::{HashMap, HashSet};

use crate::rules::diag::{Code, Diagnostic, Diagnostics, excerpt};
use crate::rules::limits::{
    LITERAL_BYTES_TOTAL_MAX, LOADED_RULES_MAX, LOCAL_DOCUMENTS_MAX, Limit, PACK_RULES_MAX,
    REGEX_COMPILED_TOTAL_MAX_BYTES,
};
use crate::rules::model::{Document, Override, Rule, Source, Status};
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
}

impl Totals {
    fn add(self, rule: &Rule) -> Self {
        Self {
            rules: self.rules + 1,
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

/// A local file that parsed without errors, waiting for the cross-file
/// checks.
struct Local<'a> {
    path: &'a str,
    rules: Vec<Rule>,
    overrides: Vec<Override>,
    diags: Diagnostics,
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
pub fn load_rule_set(files: &[RuleFile<'_>]) -> RuleSet {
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
        ids.clear();
        totals = Totals::default();
    }

    // Local files: each on its own, in path order.
    let mut skipped: Vec<Box<str>> = Vec::new();
    let mut accepted: Vec<Local<'_>> = Vec::new();
    let mut override_ids: HashSet<Box<str>> = HashSet::new();
    let mut local_documents = 0usize;
    for file in &local_files {
        if file.path.contains('/') {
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
        let mut diags = Diagnostics::new(file.path);
        let budget = REGEX_COMPILED_TOTAL_MAX_BYTES.saturating_sub(totals.regex_bytes);
        let documents = parse_documents(file.source, file.path, file.bytes, budget, &mut diags);
        let mut ok = diags.errors() == 0;
        let mut rules = Vec::new();
        let mut overrides = Vec::new();
        let mut file_ids: HashSet<&str> = HashSet::new();
        let mut file_overrides: HashSet<Box<str>> = HashSet::new();
        let mut file_totals = totals;
        for document in &documents {
            match document {
                Document::Rule(rule) => {
                    let id = rule.id().as_str();
                    if ids.contains(id) || !file_ids.insert(id) {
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
                }
                Document::Override(item) => {
                    let id = item.rule_id().as_str();
                    if override_ids.contains(id) || !file_overrides.insert(id.into()) {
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
            if local_documents + documents.len() > LOCAL_DOCUMENTS_MAX {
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
            skipped.push(file.path.into());
            diagnostics.extend(diags.into_parts().0);
            continue;
        }
        local_documents += documents.len();
        totals = file_totals;
        for document in documents {
            match document {
                Document::Rule(rule) => {
                    ids.insert(rule.id().as_str().into());
                    rules.push(rule);
                }
                Document::Override(item) => {
                    override_ids.insert(item.rule_id().as_str().into());
                    overrides.push(item);
                }
            }
        }
        accepted.push(Local {
            path: file.path,
            rules,
            overrides,
            diags,
        });
    }

    // Overrides against the rules they name: their actions must fit the
    // rule (9.1); an unknown or deprecated rule is a warning.
    let by_id: HashMap<String, Rule> = pack_rules
        .iter()
        .chain(accepted.iter().flat_map(|l| l.rules.iter()))
        .map(|rule| (rule.id().as_str().to_owned(), rule.clone()))
        .collect();
    let mut rejected: HashSet<usize> = HashSet::new();
    for (index, local) in accepted.iter_mut().enumerate() {
        for item in &local.overrides {
            let (Some(rule), Some(actions)) = (by_id.get(item.rule_id().as_str()), item.response())
            else {
                continue;
            };
            for (n, action) in actions.iter().enumerate() {
                if let Err(message) = check_action(action, rule.form()) {
                    local.diags.push(
                        Code::R033,
                        Some(item.position()),
                        Some(item.rule_id().as_str()),
                        &format!("response[{n}]"),
                        message,
                    );
                    rejected.insert(index);
                }
            }
        }
    }
    let mut rules = pack_rules;
    let mut overrides = Vec::new();
    let mut local_diags = Vec::new();
    for (index, local) in accepted.into_iter().enumerate() {
        if rejected.contains(&index) {
            skipped.push(local.path.into());
        } else {
            rules.extend(local.rules);
            overrides.extend(local.overrides.into_iter().map(|o| (o, local.path)));
        }
        local_diags.push(local.diags);
    }
    for diags in local_diags {
        diagnostics.extend(diags.into_parts().0);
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

    RuleSet {
        rules,
        overrides: overrides.into_iter().map(|(o, _)| o).collect(),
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
