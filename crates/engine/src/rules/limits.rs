//! Every limit of the rule format (RULES.md section 10), in one place.
//!
//! The parser enforces the limits on a single file and rule; the rule set
//! loader ([`load_rule_set`](crate::rules::load_rule_set)) enforces the
//! source totals. Compilation checks expansion and shared matcher limits;
//! the stateful evaluator checks the state bounds of section 7.7 (P3.1.4).

use std::time::Duration;

use syte_common::limits::{ALERT_ATTACK_MAX, TITLE_MAX_BYTES as ALERT_TITLE_MAX_BYTES};

/// Largest rule file, in bytes.
pub const FILE_MAX_BYTES: usize = 1 << 20;

/// Most YAML documents in one local file.
pub const DOCUMENTS_PER_FILE_MAX: usize = 256;

/// Most YAML documents in one pack file: one rule per file.
pub const DOCUMENTS_PER_PACK_FILE_MAX: usize = 1;

/// Deepest nesting of YAML collections (mappings and sequences).
pub const NESTING_MAX: usize = 16;

/// Longest YAML scalar, in bytes.
pub const SCALAR_MAX_BYTES: usize = 8192;

/// Most rules in one pack.
pub const PACK_RULES_MAX: usize = 4096;

/// Most local rule and override documents, over all local files.
pub const LOCAL_DOCUMENTS_MAX: usize = 4096;

/// Most rules loaded from all sources together.
pub const LOADED_RULES_MAX: usize = 8192;

/// Longest rule id, in bytes: `LOCAL-` plus 40.
pub const ID_MAX_BYTES: usize = 46;

/// Longest text after `LOCAL-` in a local rule id, in bytes.
pub const LOCAL_ID_TEXT_MAX_BYTES: usize = 40;

/// Longest `title`, in bytes: the alert title limit.
pub const TITLE_MAX_BYTES: usize = ALERT_TITLE_MAX_BYTES;

/// Longest `description`, in bytes.
pub const DESCRIPTION_MAX_BYTES: usize = 4096;

/// Most `false_positives` entries.
pub const FALSE_POSITIVES_MAX: usize = 16;

/// Most `references` entries.
pub const REFERENCES_MAX: usize = 8;

/// Longest `false_positives` or `references` entry, and longest override
/// `comment`, in bytes.
pub const PROSE_ENTRY_MAX_BYTES: usize = 512;

/// Most ATT&CK ids in `attack`: the alert limit.
pub const ATTACK_MAX: usize = ALERT_ATTACK_MAX;

/// Most field conditions in one rule, over all its steps.
pub const FIELD_CONDITIONS_MAX: usize = 64;

/// Most combinators (`all`, `any`, `none`) on one path of a condition.
pub const COMBINATOR_DEPTH_MAX: usize = 4;

/// Most values in one list of operator values.
pub const LIST_VALUES_MAX: usize = 256;

/// Most text patterns in one rule (`eq`, `prefix`, `suffix`, `contains`,
/// `glob` and `regex` values on text, path and args fields), before `~`
/// expansion.
pub const TEXT_PATTERNS_MAX: usize = 512;

/// Most globs in one rule.
pub const GLOBS_MAX: usize = 256;

/// Most regexes in one rule.
pub const REGEXES_MAX: usize = 32;

/// Longest regex pattern, in bytes.
pub const REGEX_PATTERN_MAX_BYTES: usize = 1024;

/// Largest compiled regex, in bytes: the `RegexSetBuilder::size_limit` it
/// needs alone.
pub const REGEX_COMPILED_MAX_BYTES: usize = 256 << 10;

/// Largest compiled size of all regexes of all loaded rules, in bytes.
pub const REGEX_COMPILED_TOTAL_MAX_BYTES: usize = 32 << 20;

/// Most literal pattern bytes of all loaded rules after `~` expansion. The
/// loader checks the bytes before expansion, which can only be fewer; the
/// compiler (P3.1.3) checks them after expansion.
pub const LITERAL_BYTES_TOTAL_MAX: usize = 16 << 20;

/// Most home inputs before deduplication (the passwd line bound, 5.6).
pub const HOME_INPUTS_MAX: usize = 65_536;

/// Most home directories a `~` expands to (5.6; P3.1.3).
pub const HOME_DIRS_MAX: usize = 4096;

/// Expanded pattern-to-kind links, including empty patterns and off rules.
pub const MATCHER_INPUTS_MAX: usize = 1 << 20;

/// Aggregate construction budget for enabled matchers (not an RSS bound).
pub const MATCHER_BYTES_MAX: usize = 64 << 20;

/// Sub-budget for all byte RegexSet builders, including generated globs.
pub const MATCHER_REGEX_BYTES_MAX: usize = REGEX_COMPILED_TOTAL_MAX_BYTES;

/// Fewest steps in a sequence.
pub const SEQUENCE_STEPS_MIN: usize = 2;

/// Most steps in a sequence.
pub const SEQUENCE_STEPS_MAX: usize = 8;

/// Most `by` fields.
pub const BY_FIELDS_MAX: usize = 4;

/// Most `ref` operators in one sequence step.
pub const REFS_PER_STEP_MAX: usize = 4;

/// Shortest sequence or threshold window.
pub const WINDOW_MIN: Duration = Duration::from_secs(1);

/// Longest sequence or threshold window.
pub const WINDOW_MAX: Duration = Duration::from_secs(3600);

/// Smallest threshold `count`.
pub const COUNT_MIN: u16 = 2;

/// Largest threshold `count`.
pub const COUNT_MAX: u16 = 256;

/// Most response actions in one rule or override.
pub const ACTIONS_MAX: usize = 4;

/// Shortest `block_ip` `expiry`.
pub const EXPIRY_MIN: Duration = Duration::from_secs(60);

/// Longest `block_ip` `expiry`.
pub const EXPIRY_MAX: Duration = Duration::from_secs(30 * 86_400);

/// `block_ip` `expiry` when the action does not set one.
pub const EXPIRY_DEFAULT: Duration = Duration::from_secs(3600);

/// Most sequence partial matches of one rule (7.7; P3.1.4).
pub const SEQUENCE_PARTIALS_PER_RULE_MAX: usize = 4096;

/// Most sequence partial matches of all rules (7.7; P3.1.4).
pub const SEQUENCE_PARTIALS_MAX: usize = 16384;

/// Most threshold groups of one rule (7.7; P3.1.4).
pub const THRESHOLD_GROUPS_PER_RULE_MAX: usize = 1024;

/// Most threshold groups of all rules (7.7; P3.1.4).
pub const THRESHOLD_GROUPS_MAX: usize = 4096;

/// Most findings reported for one file (11.1). Further findings are
/// counted, not kept.
pub const FINDINGS_PER_FILE_MAX: usize = 100;

/// Most bytes of an offending value a message quotes (11.1).
pub const EXCERPT_MAX_BYTES: usize = 64;

/// The limits of RULES.md section 10, one per row of its table. A finding
/// for an exceeded limit names it with [`Limit::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    /// [`FILE_MAX_BYTES`].
    FileSize,
    /// [`DOCUMENTS_PER_FILE_MAX`], [`DOCUMENTS_PER_PACK_FILE_MAX`].
    DocumentsPerFile,
    /// [`NESTING_MAX`].
    Nesting,
    /// [`SCALAR_MAX_BYTES`].
    ScalarLength,
    /// [`PACK_RULES_MAX`].
    RulesPerPack,
    /// [`LOCAL_DOCUMENTS_MAX`].
    LocalDocuments,
    /// [`LOADED_RULES_MAX`].
    LoadedRules,
    /// [`ID_MAX_BYTES`].
    Id,
    /// [`TITLE_MAX_BYTES`], [`DESCRIPTION_MAX_BYTES`].
    TitleDescription,
    /// [`FALSE_POSITIVES_MAX`], [`REFERENCES_MAX`], [`PROSE_ENTRY_MAX_BYTES`].
    FalsePositivesReferences,
    /// [`ATTACK_MAX`].
    Attack,
    /// [`FIELD_CONDITIONS_MAX`].
    FieldConditions,
    /// [`COMBINATOR_DEPTH_MAX`].
    CombinatorDepth,
    /// [`LIST_VALUES_MAX`].
    ListValues,
    /// [`TEXT_PATTERNS_MAX`].
    TextPatterns,
    /// [`GLOBS_MAX`].
    Globs,
    /// [`REGEXES_MAX`].
    Regexes,
    /// [`REGEX_PATTERN_MAX_BYTES`].
    RegexLength,
    /// [`REGEX_COMPILED_MAX_BYTES`].
    RegexCompiledSize,
    /// [`REGEX_COMPILED_TOTAL_MAX_BYTES`].
    RegexCompiledTotal,
    /// [`LITERAL_BYTES_TOTAL_MAX`].
    LiteralBytesTotal,
    /// [`HOME_INPUTS_MAX`].
    HomeInputs,
    /// [`HOME_DIRS_MAX`].
    HomeDirs,
    /// [`MATCHER_INPUTS_MAX`].
    MatcherInputs,
    /// [`MATCHER_BYTES_MAX`].
    MatcherBytes,
    /// [`MATCHER_REGEX_BYTES_MAX`].
    MatcherRegexBytes,
    /// [`SEQUENCE_STEPS_MIN`], [`SEQUENCE_STEPS_MAX`].
    SequenceSteps,
    /// [`BY_FIELDS_MAX`].
    ByFields,
    /// [`REFS_PER_STEP_MAX`].
    RefsPerStep,
    /// [`WINDOW_MIN`], [`WINDOW_MAX`].
    Window,
    /// [`COUNT_MIN`], [`COUNT_MAX`].
    Count,
    /// [`ACTIONS_MAX`].
    Actions,
    /// [`EXPIRY_MIN`], [`EXPIRY_MAX`].
    Expiry,
    /// The state bounds of section 7.7.
    State,
}

impl Limit {
    /// Every limit, in the order of the specification's table.
    pub const ALL: &'static [Limit] = &[
        Self::FileSize,
        Self::DocumentsPerFile,
        Self::Nesting,
        Self::ScalarLength,
        Self::RulesPerPack,
        Self::LocalDocuments,
        Self::LoadedRules,
        Self::Id,
        Self::TitleDescription,
        Self::FalsePositivesReferences,
        Self::Attack,
        Self::FieldConditions,
        Self::CombinatorDepth,
        Self::ListValues,
        Self::TextPatterns,
        Self::Globs,
        Self::Regexes,
        Self::RegexLength,
        Self::RegexCompiledSize,
        Self::RegexCompiledTotal,
        Self::LiteralBytesTotal,
        Self::HomeInputs,
        Self::HomeDirs,
        Self::MatcherInputs,
        Self::MatcherBytes,
        Self::MatcherRegexBytes,
        Self::SequenceSteps,
        Self::ByFields,
        Self::RefsPerStep,
        Self::Window,
        Self::Count,
        Self::Actions,
        Self::Expiry,
        Self::State,
    ];

    /// The limit's name: its row label in the specification's table.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FileSize => "Rule file size",
            Self::DocumentsPerFile => "Documents per file",
            Self::Nesting => "Collection nesting",
            Self::ScalarLength => "Scalar length",
            Self::RulesPerPack => "Rules per pack",
            Self::LocalDocuments => "Local rules plus overrides",
            Self::LoadedRules => "Loaded rules in total",
            Self::Id => "`id`",
            Self::TitleDescription => "`title`, `description`",
            Self::FalsePositivesReferences => "`false_positives`, `references`",
            Self::Attack => "`attack`",
            Self::FieldConditions => "Field conditions per rule (all steps)",
            Self::CombinatorDepth => "Combinator depth",
            Self::ListValues => "Values in one list",
            Self::TextPatterns => "Text patterns per rule",
            Self::Globs => "Globs per rule",
            Self::Regexes => "Regexes per rule",
            Self::RegexLength => "Regex pattern length",
            Self::RegexCompiledSize => "Compiled size per regex",
            Self::RegexCompiledTotal => "Compiled regex size, all rules",
            Self::LiteralBytesTotal => "Literal pattern bytes after `~` expansion, all rules",
            Self::HomeInputs => "Home inputs before deduplication",
            Self::HomeDirs => "Home directories in `~` expansion",
            Self::MatcherInputs => "Matcher links, all rules",
            Self::MatcherBytes => "Matcher construction, enabled rules",
            Self::MatcherRegexBytes => "RegexSet reservations, enabled rules",
            Self::SequenceSteps => "Sequence steps",
            Self::ByFields => "`by` fields",
            Self::RefsPerStep => "References per step",
            Self::Window => "Window",
            Self::Count => "Threshold `count`",
            Self::Actions => "Actions per rule",
            Self::Expiry => "`block_ip` `expiry`",
            Self::State => "State",
        }
    }

    /// The value as the specification's table writes it, computed from the
    /// constants, so a test can compare the two.
    pub fn value(self) -> String {
        match self {
            Self::FileSize => mib(FILE_MAX_BYTES),
            Self::DocumentsPerFile => {
                format!("{DOCUMENTS_PER_FILE_MAX} (packs: {DOCUMENTS_PER_PACK_FILE_MAX})")
            }
            Self::Nesting => NESTING_MAX.to_string(),
            Self::ScalarLength => format!("{SCALAR_MAX_BYTES} bytes"),
            Self::RulesPerPack => PACK_RULES_MAX.to_string(),
            Self::LocalDocuments => LOCAL_DOCUMENTS_MAX.to_string(),
            Self::LoadedRules => LOADED_RULES_MAX.to_string(),
            Self::Id => format!("{ID_MAX_BYTES} bytes"),
            Self::TitleDescription => {
                format!("{TITLE_MAX_BYTES}, {DESCRIPTION_MAX_BYTES} bytes")
            }
            Self::FalsePositivesReferences => format!(
                "{FALSE_POSITIVES_MAX} and {REFERENCES_MAX} entries of {PROSE_ENTRY_MAX_BYTES} bytes"
            ),
            Self::Attack => ATTACK_MAX.to_string(),
            Self::FieldConditions => FIELD_CONDITIONS_MAX.to_string(),
            Self::CombinatorDepth => COMBINATOR_DEPTH_MAX.to_string(),
            Self::ListValues => LIST_VALUES_MAX.to_string(),
            Self::TextPatterns => TEXT_PATTERNS_MAX.to_string(),
            Self::Globs => GLOBS_MAX.to_string(),
            Self::Regexes => REGEXES_MAX.to_string(),
            Self::RegexLength => format!("{REGEX_PATTERN_MAX_BYTES} bytes"),
            Self::RegexCompiledSize => {
                format!("{} KiB (`size_limit`)", REGEX_COMPILED_MAX_BYTES >> 10)
            }
            Self::RegexCompiledTotal => mib(REGEX_COMPILED_TOTAL_MAX_BYTES),
            Self::LiteralBytesTotal => mib(LITERAL_BYTES_TOTAL_MAX),
            Self::HomeInputs => HOME_INPUTS_MAX.to_string(),
            Self::HomeDirs => HOME_DIRS_MAX.to_string(),
            Self::MatcherInputs => MATCHER_INPUTS_MAX.to_string(),
            Self::MatcherBytes => mib(MATCHER_BYTES_MAX),
            Self::MatcherRegexBytes => mib(MATCHER_REGEX_BYTES_MAX),
            Self::SequenceSteps => format!("{SEQUENCE_STEPS_MIN} to {SEQUENCE_STEPS_MAX}"),
            Self::ByFields => format!("0 to {BY_FIELDS_MAX}"),
            Self::RefsPerStep => REFS_PER_STEP_MAX.to_string(),
            Self::Window => format!(
                "{}s to {}h",
                WINDOW_MIN.as_secs(),
                WINDOW_MAX.as_secs() / 3600
            ),
            Self::Count => format!("{COUNT_MIN} to {COUNT_MAX}"),
            Self::Actions => ACTIONS_MAX.to_string(),
            Self::Expiry => format!(
                "{}m to {}d",
                EXPIRY_MIN.as_secs() / 60,
                EXPIRY_MAX.as_secs() / 86_400
            ),
            Self::State => "7.7".to_owned(),
        }
    }
}

fn mib(bytes: usize) -> String {
    format!("{} MiB", bytes >> 20)
}
