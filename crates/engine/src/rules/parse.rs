//! The schema of rule and override documents (RULES.md sections 3 to 9):
//! turns the YAML tree of one file into validated [`Document`]s and
//! reports every finding with its code, position and key path.
//!
//! Recovery: a wrong key or value is reported and its subtree skipped, so
//! one mistake gives one finding; other keys of the same document are
//! still checked. A document with any error is dropped.

use std::collections::HashSet;
use std::time::Duration;

use antimalware_common::{
    ActionKind, Category, Confidence, EventKind, Mode, Severity, TechniqueId,
};

use crate::rules::diag::{Code, Diagnostics, Position, escape, excerpt};
use crate::rules::fields::{AUTH_KINDS, FILE_KINDS, Field, RULE_KINDS, ValueClass, reserved};
use crate::rules::glob::{parse_glob, split_home};
use crate::rules::limits::{
    ACTIONS_MAX, ATTACK_MAX, BY_FIELDS_MAX, COMBINATOR_DEPTH_MAX, COUNT_MAX, COUNT_MIN,
    DESCRIPTION_MAX_BYTES, DOCUMENTS_PER_FILE_MAX, DOCUMENTS_PER_PACK_FILE_MAX, EXPIRY_DEFAULT,
    EXPIRY_MAX, EXPIRY_MIN, FALSE_POSITIVES_MAX, FIELD_CONDITIONS_MAX, GLOBS_MAX, LIST_VALUES_MAX,
    LOCAL_ID_TEXT_MAX_BYTES, Limit, PROSE_ENTRY_MAX_BYTES, REFERENCES_MAX, REFS_PER_STEP_MAX,
    REGEX_COMPILED_MAX_BYTES, REGEXES_MAX, SEQUENCE_STEPS_MAX, SEQUENCE_STEPS_MIN,
    TEXT_PATTERNS_MAX, TITLE_MAX_BYTES, WINDOW_MAX, WINDOW_MIN,
};
use crate::rules::literal::{
    CidrError, EXPIRY_UNITS, WINDOW_UNITS, enum_names, parse_cidr, parse_duration, parse_enum,
    parse_int, parse_ip,
};
use crate::rules::model::{
    Action, Alias, Compare, Condition, Document, Entry, FieldTest, Form, GlobOp, KindSet, Op,
    Override, RegexPattern, Rule, RuleClass, RuleId, Sequence, Single, Source, Status, Step,
    StepRef, Target, TextMatch, TextOp, TextPattern, Threshold, Values,
};
use crate::rules::pattern::compile_regex;
use crate::rules::yaml::{self, Node, Value};

/// Reads one file into its valid documents, reporting into `diags`.
/// `regex_budget` is what is left of
/// [`REGEX_COMPILED_TOTAL_MAX_BYTES`](crate::rules::limits::REGEX_COMPILED_TOTAL_MAX_BYTES)
/// for this file: once the file's regexes reach it, the rule set cannot
/// load them anyway, so the parser reports R037 and compiles no more. This
/// bounds the compile work one file can cause.
pub(crate) fn parse_documents(
    source: Source,
    path: &str,
    bytes: &[u8],
    regex_budget: usize,
    diags: &mut Diagnostics,
) -> Vec<Document> {
    let max_documents = if source.is_pack() {
        DOCUMENTS_PER_PACK_FILE_MAX
    } else {
        DOCUMENTS_PER_FILE_MAX
    };
    let read = yaml::read(bytes, max_documents, diags);
    let mut parser = Parser {
        source,
        path,
        diags,
        rule_id: None,
        keys: Vec::new(),
        counts: Counts::default(),
        regex_budget,
        file_regex_bytes: 0,
        budget_reported: false,
    };
    let mut documents = Vec::new();
    for doc in &read {
        if let Some(document) = parser.document(doc) {
            documents.push(document);
        }
    }
    documents
}

const RULE_KEYS: &[&str] = &[
    "format",
    "id",
    "title",
    "description",
    "false_positives",
    "references",
    "attack",
    "severity",
    "confidence",
    "category",
    "class",
    "status",
    "event",
    "match",
    "sequence",
    "threshold",
    "response",
];
const OVERRIDE_KEYS: &[&str] = &[
    "format",
    "override",
    "mode",
    "severity",
    "min_confidence",
    "response",
    "comment",
];
const SEQUENCE_KEYS: &[&str] = &["window", "by", "steps"];
const STEP_KEYS: &[&str] = &["as", "event", "match"];
const THRESHOLD_KEYS: &[&str] = &["event", "match", "by", "window", "count", "distinct"];
const ACTION_KEYS: &[&str] = &["action", "target", "tree", "expiry", "step"];
const OPERATORS: &[&str] = &[
    "eq",
    "prefix",
    "suffix",
    "contains",
    "glob",
    "regex",
    "lt",
    "le",
    "gt",
    "ge",
    "any_bits",
    "all_bits",
    "cidr",
    "exists",
    "truncated",
    "nocase",
    "ref",
];
/// Words an alias may not be: namespaces and combinators (7.1).
const RESERVED_ALIASES: &[&str] = &[
    "event", "process", "target", "exit", "cred", "rename", "memfd", "file", "net", "auth",
    "kernel", "all", "any", "none",
];

/// The tactics of RULES.md 2.4: id code and pack directory.
const TACTICS: &[(&str, &str)] = &[
    ("INIT", "initial-access"),
    ("EXEC", "execution"),
    ("PERSIST", "persistence"),
    ("PRIV", "privilege-escalation"),
    ("EVADE", "defense-evasion"),
    ("CRED", "credential-access"),
    ("DISC", "discovery"),
    ("LATMOV", "lateral-movement"),
    ("COLLECT", "collection"),
    ("C2", "command-and-control"),
    ("EXFIL", "exfiltration"),
    ("IMPACT", "impact"),
];

/// The pack directory of a well-formed `LNX-` id, or `None` if `id` is not
/// one.
pub(crate) fn pack_id_dir(id: &str) -> Option<&'static str> {
    let rest = id.strip_prefix("LNX-")?;
    let (tactic, number) = rest.split_once('-')?;
    let dir = TACTICS.iter().find(|(code, _)| *code == tactic)?.1;
    (number.len() == 4 && number.bytes().all(|b| b.is_ascii_digit())).then_some(dir)
}

/// Whether `id` is a well-formed `LOCAL-` id.
pub(crate) fn is_local_id(id: &str) -> bool {
    id.strip_prefix("LOCAL-").is_some_and(|text| {
        !text.is_empty()
            && text.len() <= LOCAL_ID_TEXT_MAX_BYTES
            && text
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Per-rule counters for the limits of section 10.
#[derive(Default)]
struct Counts {
    decisions: usize,
    fields: usize,
    texts: usize,
    globs: usize,
    regexes: usize,
    regex_bytes: usize,
    literal_bytes: usize,
    reported: HashSet<Limit>,
}

/// Where a condition is: the kinds of its rule or step, and for a
/// sequence step the earlier steps `ref` may name.
struct Scope<'s> {
    kinds: KindSet,
    step: Option<StepScope<'s>>,
}

struct StepScope<'s> {
    earlier: &'s [Step],
    refs: usize,
}

/// What a `response` list is checked against.
#[derive(Clone, Copy)]
enum ResponseScope<'f> {
    /// A rule's response: targets and steps are checked against its form.
    Rule(&'f Form),
    /// An override's response: checked against the rule it names when the
    /// rule set is loaded.
    Override,
}

/// A scalar operand with its position.
struct Lit<'n> {
    text: &'n str,
    plain: bool,
    pos: Position,
}

struct Parser<'a> {
    source: Source,
    path: &'a str,
    diags: &'a mut Diagnostics,
    rule_id: Option<String>,
    keys: Vec<String>,
    counts: Counts,
    regex_budget: usize,
    file_regex_bytes: usize,
    budget_reported: bool,
}

fn get<'n>(entries: &'n [yaml::Entry], key: &str) -> Option<&'n yaml::Entry> {
    entries.iter().find(|entry| entry.key == key)
}

impl Parser<'_> {
    fn key_path(&self) -> String {
        let mut path = String::new();
        for key in &self.keys {
            if !path.is_empty() && !key.starts_with('[') {
                path.push('.');
            }
            path.push_str(key);
        }
        path
    }

    fn push_key(&mut self, key: &str) {
        self.keys.push(escape(key, 64));
    }

    fn push_index(&mut self, index: usize) {
        self.keys.push(format!("[{index}]"));
    }

    fn pop(&mut self) {
        self.keys.pop();
    }

    fn report(&mut self, code: Code, pos: Position, message: String) {
        let key_path = self.key_path();
        self.diags
            .push(code, Some(pos), self.rule_id.as_deref(), &key_path, message);
    }

    /// Reports an exceeded per-rule limit once per rule.
    fn limit(&mut self, code: Code, limit: Limit, pos: Position) {
        if self.counts.reported.insert(limit) {
            self.report(
                code,
                pos,
                format!("over the limit `{}` ({})", limit.name(), limit.value()),
            );
        }
    }

    fn unknown_keys(&mut self, entries: &[yaml::Entry], allowed: &[&str], what: &str) {
        for entry in entries {
            if allowed.contains(&entry.key.as_str()) {
                continue;
            }
            self.push_key(&entry.key);
            let message = format!("unknown key {} in {what}", excerpt(&entry.key));
            self.report(Code::R009, entry.key_pos, message);
            self.pop();
        }
    }

    fn missing(&mut self, key: &str, pos: Position, what: &str) {
        self.report(
            Code::R010,
            pos,
            format!("required key `{key}` missing in {what}"),
        );
    }

    fn map<'n>(&mut self, node: &'n Node, what: &str) -> Option<&'n [yaml::Entry]> {
        match &node.value {
            Value::Map(entries) => Some(entries),
            _ => {
                let message = format!("{what} must be a map, not {}", node.kind_name());
                self.report(Code::R011, node.pos, message);
                None
            }
        }
    }

    fn seq<'n>(&mut self, node: &'n Node, what: &str) -> Option<&'n [Node]> {
        match &node.value {
            Value::Seq(items) => Some(items),
            _ => {
                let message = format!("{what} must be a list, not {}", node.kind_name());
                self.report(Code::R011, node.pos, message);
                None
            }
        }
    }

    fn text<'n>(&mut self, node: &'n Node, what: &str) -> Option<&'n str> {
        match &node.value {
            Value::Scalar { text, .. } => Some(text),
            _ => {
                let message = format!("{what} must be text, not {}", node.kind_name());
                self.report(Code::R011, node.pos, message);
                None
            }
        }
    }

    fn bool(&mut self, node: &Node, code: Code, what: &str) -> Option<bool> {
        match &node.value {
            Value::Scalar { text, plain: true } if text == "true" => Some(true),
            Value::Scalar { text, plain: true } if text == "false" => Some(false),
            _ => {
                let message = format!("{what} must be `true` or `false`");
                self.report(code, node.pos, message);
                None
            }
        }
    }

    /// A text value or a list of text values (`event`, operator values).
    fn lits<'n>(&mut self, node: &'n Node, what: &str) -> Option<Vec<Lit<'n>>> {
        match &node.value {
            Value::Scalar { text, plain } => Some(vec![Lit {
                text,
                plain: *plain,
                pos: node.pos,
            }]),
            Value::Seq(items) => {
                if items.is_empty() {
                    let message = format!("{what}: an empty list is not allowed");
                    self.report(Code::R012, node.pos, message);
                    return None;
                }
                if items.len() > LIST_VALUES_MAX {
                    self.report(
                        Code::R027,
                        node.pos,
                        format!(
                            "{} values, over the limit `{}` ({})",
                            items.len(),
                            Limit::ListValues.name(),
                            Limit::ListValues.value()
                        ),
                    );
                    return None;
                }
                let mut lits = Vec::with_capacity(items.len());
                let mut ok = true;
                for (index, item) in items.iter().enumerate() {
                    match &item.value {
                        Value::Scalar { text, plain } => lits.push(Lit {
                            text,
                            plain: *plain,
                            pos: item.pos,
                        }),
                        _ => {
                            self.push_index(index);
                            let message = format!(
                                "{what}: list items must be scalars, not {}",
                                item.kind_name()
                            );
                            self.report(Code::R011, item.pos, message);
                            self.pop();
                            ok = false;
                        }
                    }
                }
                ok.then_some(lits)
            }
            Value::Map(_) => {
                let message = format!("{what} must be a scalar or a list of scalars, not a map");
                self.report(Code::R011, node.pos, message);
                None
            }
        }
    }

    /// Prose: 1 to `max` bytes; `multiline` allows LF and tab, otherwise
    /// no control character at all.
    fn prose(
        &mut self,
        node: &Node,
        what: &str,
        max: usize,
        limit: Limit,
        multiline: bool,
    ) -> Option<Box<str>> {
        let text = self.text(node, what)?;
        if text.is_empty() || text.len() > max {
            let message = format!(
                "{what} of {} bytes: must be 1 to {max} bytes (limit `{}`)",
                text.len(),
                limit.name()
            );
            self.report(Code::R012, node.pos, message);
            return None;
        }
        if text
            .chars()
            .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t')))
        {
            let message = if multiline {
                format!("{what} contains a control character other than LF and tab")
            } else {
                format!("{what} must be one line without control characters")
            };
            self.report(Code::R012, node.pos, message);
            return None;
        }
        Some(text.into())
    }

    fn enum_key<T>(
        &mut self,
        node: &Node,
        what: &str,
        names: &[&str],
        parse: impl Fn(&str) -> Option<T>,
    ) -> Option<T> {
        let text = self.text(node, what)?;
        let value = parse(text);
        if value.is_none() {
            let message = format!(
                "{what} {} is not one of: {}",
                excerpt(text),
                names.join(", ")
            );
            self.report(Code::R012, node.pos, message);
        }
        value
    }

    fn document(&mut self, doc: &yaml::Document) -> Option<Document> {
        self.rule_id = None;
        self.keys.clear();
        self.counts = Counts::default();
        let errors = self.diags.errors();
        // The YAML reader reported an empty document already.
        let root = doc.root.as_ref()?;
        let entries = self.map(root, "a document")?;
        let id = get(entries, "id");
        let target = get(entries, "override");
        if id.is_some() == target.is_some() {
            let message = if id.is_some() {
                "a document has `id` (a rule) or `override` (an override), not both"
            } else {
                "a document needs `id` (a rule) or `override` (an override)"
            };
            self.report(Code::R006, doc.pos, message.to_owned());
            return None;
        }
        if !self.format(entries, doc.pos) {
            return None;
        }
        let document = if target.is_some() {
            if self.source.is_pack() {
                self.report(
                    Code::R006,
                    doc.pos,
                    "override documents are only valid in local files".to_owned(),
                );
                return None;
            }
            self.override_document(entries, doc.pos)
                .map(Document::Override)
        } else {
            self.rule(entries, doc.pos).map(Document::Rule)
        };
        if self.diags.errors() == errors {
            document
        } else {
            None
        }
    }

    /// Checks `format`; `false` stops checking the document (11.4: a newer
    /// format is reported once, not as many unknown keys).
    fn format(&mut self, entries: &[yaml::Entry], doc_pos: Position) -> bool {
        let Some(entry) = get(entries, "format") else {
            self.report(
                Code::R007,
                doc_pos,
                "`format` missing: write `format: 1`".to_owned(),
            );
            return true;
        };
        self.push_key("format");
        let result = match &entry.value.value {
            Value::Scalar { text, plain: true } => match parse_int(text) {
                Some(1) => true,
                Some(_) => {
                    let message = format!(
                        "`format` {} is not supported: this parser reads format 1",
                        excerpt(text)
                    );
                    self.report(Code::R008, entry.value.pos, message);
                    false
                }
                None => {
                    let message = format!("`format` {} is not an integer", excerpt(text));
                    self.report(Code::R007, entry.value.pos, message);
                    true
                }
            },
            _ => {
                self.report(
                    Code::R007,
                    entry.value.pos,
                    "`format` must be an integer".to_owned(),
                );
                true
            }
        };
        self.pop();
        result
    }

    /// Checks a rule id against 2.4 and, for packs, the file layout (2.3).
    fn rule_id(&mut self, node: &Node) -> Option<RuleId> {
        let text = self.text(node, "`id`")?;
        let pack_dir = pack_id_dir(text);
        let local = is_local_id(text);
        let message = if pack_dir.is_none() && !local {
            format!(
                "malformed id {}: expected `LNX-<TACTIC>-<NNNN>` or `LOCAL-<TEXT>`",
                excerpt(text)
            )
        } else if self.source.is_pack() && local {
            format!(
                "`LOCAL-` id {} in a pack: pack rules use `LNX-` ids",
                excerpt(text)
            )
        } else if !self.source.is_pack() && pack_dir.is_some() {
            format!(
                "`LNX-` id {} in a local file: local rules use `LOCAL-` ids; change a pack rule with an override",
                excerpt(text)
            )
        } else if let Some(dir) = pack_dir.filter(|_| self.source.is_pack()) {
            let expected = format!("{dir}/{text}.yaml");
            if self.path == expected {
                String::new()
            } else {
                format!(
                    "pack file {} must be `<tactic-dir>/<ID>.yaml`: {}",
                    excerpt(self.path),
                    excerpt(&expected)
                )
            }
        } else {
            String::new()
        };
        if message.is_empty() {
            Some(RuleId(text.into()))
        } else {
            self.report(Code::R013, node.pos, message);
            None
        }
    }

    fn rule(&mut self, entries: &[yaml::Entry], doc_pos: Position) -> Option<Rule> {
        let what = "a rule";
        let id = get(entries, "id").and_then(|entry| {
            self.push_key("id");
            let id = self.rule_id(&entry.value);
            self.pop();
            id
        });
        if let Some(id) = &id {
            self.rule_id = Some(id.as_str().to_owned());
        }
        for entry in entries {
            if entry.key == "mode" {
                self.push_key("mode");
                self.report(
                    Code::R035,
                    entry.key_pos,
                    "a rule cannot set its own mode: use a local override".to_owned(),
                );
                self.pop();
            }
        }
        self.unknown_keys_except(entries, RULE_KEYS, "mode", what);

        let title = self.required(entries, "title", doc_pos, what, |p, node| {
            p.prose(
                node,
                "`title`",
                TITLE_MAX_BYTES,
                Limit::TitleDescription,
                false,
            )
        });
        let description = self.required(entries, "description", doc_pos, what, |p, node| {
            p.prose(
                node,
                "`description`",
                DESCRIPTION_MAX_BYTES,
                Limit::TitleDescription,
                true,
            )
        });
        let false_positives =
            self.required(entries, "false_positives", doc_pos, what, |p, node| {
                p.prose_list(
                    node,
                    "`false_positives`",
                    1,
                    FALSE_POSITIVES_MAX,
                    |p, item| {
                        p.prose(
                            item,
                            "a `false_positives` entry",
                            PROSE_ENTRY_MAX_BYTES,
                            Limit::FalsePositivesReferences,
                            true,
                        )
                    },
                )
            });
        let references = self
            .optional(entries, "references", |p, node| {
                p.prose_list(node, "`references`", 0, REFERENCES_MAX, |p, item| {
                    p.reference(item)
                })
            })
            .unwrap_or_default();
        let attack = self
            .optional(entries, "attack", |p, node| p.attack(node))
            .unwrap_or_default();
        let severity = self.required(entries, "severity", doc_pos, what, |p, node| {
            p.enum_key(
                node,
                "`severity`",
                &names(Severity::ALL, |s| s.as_str()),
                |t| Severity::from_name(t).ok(),
            )
        });
        let confidence = self.required(entries, "confidence", doc_pos, what, |p, node| {
            p.enum_key(
                node,
                "`confidence`",
                &names(Confidence::ALL, |c| c.as_str()),
                |t| Confidence::from_name(t).ok(),
            )
        });
        let category = self.optional(entries, "category", |p, node| {
            p.enum_key(
                node,
                "`category`",
                &names(Category::ALL, |c| c.as_str()),
                |t| Category::from_name(t).ok(),
            )
        });
        let class = self.optional(entries, "class", |p, node| {
            p.enum_key(node, "`class`", &["standard", "sensitive"], |t| match t {
                "standard" => Some(RuleClass::Standard),
                "sensitive" => Some(RuleClass::Sensitive),
                _ => None,
            })
        });
        let status = self.optional(entries, "status", |p, node| {
            p.enum_key(
                node,
                "`status`",
                &["stable", "experimental", "disabled", "deprecated"],
                |t| match t {
                    "stable" => Some(Status::Stable),
                    "experimental" => Some(Status::Experimental),
                    "disabled" => Some(Status::Disabled),
                    "deprecated" => Some(Status::Deprecated),
                    _ => None,
                },
            )
        });

        let form = self.form(entries, doc_pos);
        let response = match (&form, get(entries, "response")) {
            (_, None) => Some(Vec::new()),
            (Some(form), Some(entry)) => {
                self.push_key("response");
                let response = self.response(&entry.value, ResponseScope::Rule(form));
                self.pop();
                response
            }
            // Without a valid form the targets cannot be checked; the
            // form's errors already invalidate the rule.
            (None, Some(_)) => None,
        };

        Some(Rule {
            id: id?,
            title: title?,
            description: description?,
            false_positives: false_positives?,
            references,
            attack,
            severity: severity?,
            confidence: confidence?,
            category: category.unwrap_or(Category::Behavior),
            class: class.unwrap_or_default(),
            status: status.unwrap_or_default(),
            form: form?,
            response: response?,
            source: self.source,
            path: self.path.into(),
            position: doc_pos,
            regex_bytes: self.counts.regex_bytes,
            literal_bytes: self.counts.literal_bytes,
        })
    }

    fn unknown_keys_except(
        &mut self,
        entries: &[yaml::Entry],
        allowed: &[&str],
        except: &str,
        what: &str,
    ) {
        for entry in entries {
            if entry.key == except || allowed.contains(&entry.key.as_str()) {
                continue;
            }
            self.push_key(&entry.key);
            let message = format!("unknown key {} in {what}", excerpt(&entry.key));
            self.report(Code::R009, entry.key_pos, message);
            self.pop();
        }
    }

    /// A required key: R010 when missing, else `check` on its value.
    fn required<T>(
        &mut self,
        entries: &[yaml::Entry],
        key: &str,
        pos: Position,
        what: &str,
        check: impl FnOnce(&mut Self, &Node) -> Option<T>,
    ) -> Option<T> {
        let Some(entry) = get(entries, key) else {
            self.missing(key, pos, what);
            return None;
        };
        self.push_key(key);
        let value = check(self, &entry.value);
        self.pop();
        value
    }

    /// An optional key: `None` when absent or invalid (the error is
    /// reported, so the document is dropped anyway).
    fn optional<T>(
        &mut self,
        entries: &[yaml::Entry],
        key: &str,
        check: impl FnOnce(&mut Self, &Node) -> Option<T>,
    ) -> Option<T> {
        let entry = get(entries, key)?;
        self.push_key(key);
        let value = check(self, &entry.value);
        self.pop();
        value
    }

    fn prose_list(
        &mut self,
        node: &Node,
        what: &str,
        min: usize,
        max: usize,
        mut item: impl FnMut(&mut Self, &Node) -> Option<Box<str>>,
    ) -> Option<Vec<Box<str>>> {
        let items = self.seq(node, what)?;
        if items.len() < min || items.len() > max {
            let message = format!(
                "{what} has {} entries: must be {min} to {max} (limit `{}`)",
                items.len(),
                Limit::FalsePositivesReferences.name()
            );
            self.report(Code::R012, node.pos, message);
            return None;
        }
        let mut out = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, node) in items.iter().enumerate() {
            self.push_index(index);
            match item(self, node) {
                Some(text) => out.push(text),
                None => ok = false,
            }
            self.pop();
        }
        ok.then_some(out)
    }

    fn reference(&mut self, node: &Node) -> Option<Box<str>> {
        let text = self.text(node, "a reference")?;
        let ok = text.len() > "https://".len()
            && text.len() <= PROSE_ENTRY_MAX_BYTES
            && text.starts_with("https://")
            && !text.chars().any(|c| c.is_whitespace() || c.is_control());
        if !ok {
            let message = format!(
                "reference {} must be an `https://` URL of at most {PROSE_ENTRY_MAX_BYTES} bytes",
                excerpt(text)
            );
            self.report(Code::R012, node.pos, message);
            return None;
        }
        Some(text.into())
    }

    fn attack(&mut self, node: &Node) -> Option<Vec<TechniqueId>> {
        let items = self.seq(node, "`attack`")?;
        if items.len() > ATTACK_MAX {
            let message = format!(
                "`attack` has {} entries, over the limit `{}` ({})",
                items.len(),
                Limit::Attack.name(),
                Limit::Attack.value()
            );
            self.report(Code::R012, node.pos, message);
            return None;
        }
        let mut ids = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, item) in items.iter().enumerate() {
            self.push_index(index);
            if let Some(text) = self.text(item, "an ATT&CK id") {
                match text.parse::<TechniqueId>() {
                    Ok(id) if ids.contains(&id) => {
                        self.report(
                            Code::R015,
                            item.pos,
                            format!("ATT&CK id {} listed twice", excerpt(text)),
                        );
                        ok = false;
                    }
                    Ok(id) => ids.push(id),
                    Err(_) => {
                        let message = format!(
                            "malformed ATT&CK id {}: expected `T` and four digits, optionally `.` and three digits",
                            excerpt(text)
                        );
                        self.report(Code::R015, item.pos, message);
                        ok = false;
                    }
                }
            } else {
                ok = false;
            }
            self.pop();
        }
        ok.then_some(ids)
    }

    /// `event` (one kind or a list of kinds), R017 for bad names.
    fn kinds(&mut self, node: &Node) -> Option<KindSet> {
        let lits = self.lits(node, "`event`")?;
        let mut kinds = KindSet::EMPTY;
        let mut ok = true;
        for lit in lits {
            match lit.text.parse::<EventKind>() {
                Ok(EventKind::AlertRaise) => {
                    self.report(
                        Code::R017,
                        lit.pos,
                        "rules cannot match `alert.raise`".to_owned(),
                    );
                    ok = false;
                }
                Ok(kind) if kinds.contains(kind) => {
                    self.report(Code::R017, lit.pos, format!("kind `{kind}` listed twice"));
                    ok = false;
                }
                Ok(kind) => kinds = kinds.with(kind),
                Err(_) => {
                    self.report(
                        Code::R017,
                        lit.pos,
                        format!("unknown event kind {}", excerpt(lit.text)),
                    );
                    ok = false;
                }
            }
        }
        ok.then_some(kinds)
    }

    /// The rule's form: exactly one of `event`, `sequence`, `threshold`.
    fn form(&mut self, entries: &[yaml::Entry], doc_pos: Position) -> Option<Form> {
        let present: Vec<&yaml::Entry> = entries
            .iter()
            .filter(|e| matches!(e.key.as_str(), "event" | "sequence" | "threshold"))
            .collect();
        let [entry] = present.as_slice() else {
            if let Some(second) = present.get(1) {
                self.push_key(&second.key);
                self.report(
                    Code::R016,
                    second.key_pos,
                    "a rule has exactly one of `event`, `sequence` and `threshold`".to_owned(),
                );
                self.pop();
            } else {
                self.report(
                    Code::R016,
                    doc_pos,
                    "a rule needs one of `event`, `sequence` and `threshold`".to_owned(),
                );
            }
            return None;
        };
        let condition = get(entries, "match");
        if entry.key != "event"
            && let Some(condition) = condition
        {
            self.push_key("match");
            let message = format!("top-level `match` is not allowed beside `{}`", entry.key);
            self.report(Code::R016, condition.key_pos, message);
            self.pop();
            return None;
        }
        self.push_key(&entry.key);
        let form = match entry.key.as_str() {
            "event" => {
                let kinds = self.kinds(&entry.value);
                self.pop();
                let kinds = kinds?;
                let condition = match condition {
                    None => None,
                    Some(c) => {
                        self.push_key("match");
                        let mut scope = Scope { kinds, step: None };
                        let condition = self.condition(&c.value, &mut scope, 0);
                        self.pop();
                        Some(condition?)
                    }
                };
                return Some(Form::Single(Single { kinds, condition }));
            }
            "sequence" => self.sequence(&entry.value).map(Form::Sequence),
            _ => self.threshold(&entry.value).map(Form::Threshold),
        };
        self.pop();
        form
    }

    fn sequence(&mut self, node: &Node) -> Option<Sequence> {
        let what = "`sequence`";
        let entries = self.map(node, what)?;
        self.unknown_keys(entries, SEQUENCE_KEYS, what);
        let steps = self.required(entries, "steps", node.pos, what, |p, node| p.steps(node));
        let all_kinds = steps.as_ref().map(|steps: &Vec<Step>| {
            steps
                .iter()
                .fold(KindSet::EMPTY, |all, s| all.union(s.kinds))
        });
        let by = self.required(entries, "by", node.pos, what, |p, node| {
            p.by(node, all_kinds)
        });
        let window = self.required(entries, "window", node.pos, what, |p, node| p.window(node));
        Some(Sequence {
            window: window?,
            by: by?,
            steps: steps?,
        })
    }

    fn steps(&mut self, node: &Node) -> Option<Vec<Step>> {
        let items = self.seq(node, "`steps`")?;
        if !(SEQUENCE_STEPS_MIN..=SEQUENCE_STEPS_MAX).contains(&items.len()) {
            let message = format!(
                "{} steps: a sequence has {} (limit `{}`)",
                items.len(),
                Limit::SequenceSteps.value(),
                Limit::SequenceSteps.name()
            );
            self.report(Code::R028, node.pos, message);
            return None;
        }
        let mut steps: Vec<Step> = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, item) in items.iter().enumerate() {
            self.push_index(index);
            match self.step(item, &steps) {
                Some(step) => steps.push(step),
                None => {
                    ok = false;
                    // Keep later steps' `ref`s from cascading: a broken step
                    // still takes its place, with no kinds.
                    steps.push(Step {
                        alias: None,
                        kinds: KindSet::EMPTY,
                        condition: None,
                    });
                }
            }
            self.pop();
        }
        ok.then_some(steps)
    }

    fn step(&mut self, node: &Node, earlier: &[Step]) -> Option<Step> {
        let what = "a sequence step";
        let entries = self.map(node, what)?;
        self.unknown_keys(entries, STEP_KEYS, what);
        let alias = match get(entries, "as") {
            None => Some(None),
            Some(entry) => {
                self.push_key("as");
                let alias = self.alias(&entry.value, earlier);
                self.pop();
                alias.map(Some)
            }
        };
        let kinds = self.required(entries, "event", node.pos, what, |p, node| p.kinds(node))?;
        let condition = match get(entries, "match") {
            None => Some(None),
            Some(entry) => {
                self.push_key("match");
                let mut scope = Scope {
                    kinds,
                    step: Some(StepScope { earlier, refs: 0 }),
                };
                let condition = self.condition(&entry.value, &mut scope, 0);
                self.pop();
                condition.map(Some)
            }
        };
        Some(Step {
            alias: alias?,
            kinds,
            condition: condition?,
        })
    }

    fn alias(&mut self, node: &Node, earlier: &[Step]) -> Option<Alias> {
        let text = self.text(node, "an alias")?;
        let well_formed = text.len() <= 32
            && text.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        let message = if !well_formed {
            format!(
                "alias {} must match `^[a-z][a-z0-9_]{{0,31}}$`",
                excerpt(text)
            )
        } else if RESERVED_ALIASES.contains(&text) {
            format!("alias `{text}` is a reserved word")
        } else if earlier
            .iter()
            .any(|step| step.alias.as_ref().is_some_and(|a| a.as_str() == text))
        {
            format!("alias `{text}` is used by an earlier step")
        } else {
            return Some(Alias(text.into()));
        };
        self.report(Code::R028, node.pos, message);
        None
    }

    /// `by`: fields on every kind of `kinds`, of an allowed class (7.2).
    /// `kinds` is `None` when the steps were invalid: the fields are then
    /// only looked up.
    fn by(&mut self, node: &Node, kinds: Option<KindSet>) -> Option<Vec<Field>> {
        let items = self.seq(node, "`by`")?;
        if items.len() > BY_FIELDS_MAX {
            let message = format!(
                "{} `by` fields, over the limit `{}` ({})",
                items.len(),
                Limit::ByFields.name(),
                Limit::ByFields.value()
            );
            self.report(Code::R030, node.pos, message);
            return None;
        }
        let mut fields = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, item) in items.iter().enumerate() {
            self.push_index(index);
            match self.grouping_field(item, kinds, Code::R030, "a `by` field") {
                Some(field) => fields.push(field),
                None => ok = false,
            }
            self.pop();
        }
        ok.then_some(fields)
    }

    /// A `by` or `distinct` field: known, of a 7.2 class, on every kind.
    fn grouping_field(
        &mut self,
        node: &Node,
        kinds: Option<KindSet>,
        code: Code,
        what: &str,
    ) -> Option<Field> {
        let name = self.text(node, what)?;
        let field = self.field_name(name, node.pos)?;
        let class = field.class();
        if !class.by_allowed() {
            let message = format!(
                "{what} cannot be `{}` (class `{}`): allowed are proc_key, file_id, int, uid, gid, port, ip, enum, bool and text of at most 256 bytes",
                field.name(),
                class.name()
            );
            self.report(code, node.pos, message);
            return None;
        }
        if let Some(kinds) = kinds
            && !kinds.is_subset(field.kinds())
        {
            let message = format!(
                "{what} `{}` does not exist on every kind of the rule",
                field.name()
            );
            self.report(code, node.pos, message);
            return None;
        }
        Some(field)
    }

    /// Looks up a field name: R019 for a reserved field, R018 otherwise.
    fn field_name(&mut self, name: &str, pos: Position) -> Option<Field> {
        if let Some(field) = Field::from_name(name) {
            return Some(field);
        }
        if let Some(task) = reserved(name) {
            let message = format!(
                "field `{name}` is not available in this agent build (it arrives with {task})"
            );
            self.report(Code::R019, pos, message);
        } else {
            self.report(
                Code::R018,
                pos,
                format!("unknown field name {}", excerpt(name)),
            );
        }
        None
    }

    fn window(&mut self, node: &Node) -> Option<Duration> {
        self.duration(
            node,
            "`window`",
            WINDOW_UNITS,
            WINDOW_MIN,
            WINDOW_MAX,
            Limit::Window,
            "ms, s, m or h",
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "two call sites with distinct limits"
    )]
    fn duration(
        &mut self,
        node: &Node,
        what: &str,
        units: &[(&str, u64)],
        min: Duration,
        max: Duration,
        limit: Limit,
        unit_names: &str,
    ) -> Option<Duration> {
        let text = self.text(node, what)?;
        let message = match parse_duration(text, units) {
            Some(d) if (min..=max).contains(&d) => return Some(d),
            Some(_) => format!(
                "{what} {} is out of range: {} (limit `{}`)",
                excerpt(text),
                limit.value(),
                limit.name()
            ),
            None => format!(
                "{what} {} must be a positive integer and a unit ({unit_names})",
                excerpt(text)
            ),
        };
        self.report(Code::R031, node.pos, message);
        None
    }

    fn threshold(&mut self, node: &Node) -> Option<Threshold> {
        let what = "`threshold`";
        let entries = self.map(node, what)?;
        self.unknown_keys(entries, THRESHOLD_KEYS, what);
        let kinds = self.required(entries, "event", node.pos, what, |p, node| p.kinds(node));
        let condition = match (get(entries, "match"), kinds) {
            (None, _) => Some(None),
            (Some(entry), Some(kinds)) => {
                self.push_key("match");
                let mut scope = Scope { kinds, step: None };
                let condition = self.condition(&entry.value, &mut scope, 0);
                self.pop();
                condition.map(Some)
            }
            (Some(_), None) => None,
        };
        let by = self.required(entries, "by", node.pos, what, |p, node| p.by(node, kinds));
        let window = self.required(entries, "window", node.pos, what, |p, node| p.window(node));
        let count = self.required(entries, "count", node.pos, what, |p, node| p.count(node));
        let distinct = match get(entries, "distinct") {
            None => Some(None),
            Some(entry) => {
                self.push_key("distinct");
                let field = self.grouping_field(&entry.value, kinds, Code::R032, "`distinct`");
                self.pop();
                field.map(Some)
            }
        };
        Some(Threshold {
            kinds: kinds?,
            condition: condition?,
            by: by?,
            window: window?,
            count: count?,
            distinct: distinct?,
        })
    }

    fn count(&mut self, node: &Node) -> Option<u16> {
        let value = match &node.value {
            Value::Scalar { text, plain: true } => parse_int(text),
            Value::Scalar { .. } => None,
            _ => {
                self.report(
                    Code::R011,
                    node.pos,
                    format!("`count` must be an integer, not {}", node.kind_name()),
                );
                return None;
            }
        };
        match value.and_then(|v| u16::try_from(v).ok()) {
            Some(count) if (COUNT_MIN..=COUNT_MAX).contains(&count) => Some(count),
            _ => {
                let message = format!(
                    "`count` must be an integer from {} (limit `{}`)",
                    Limit::Count.value(),
                    Limit::Count.name()
                );
                self.report(Code::R032, node.pos, message);
                None
            }
        }
    }

    /// A condition map (5.1). `depth` counts the combinators above it.
    fn condition(&mut self, node: &Node, scope: &mut Scope<'_>, depth: usize) -> Option<Condition> {
        let entries = self.map(node, "a condition")?;
        if entries.is_empty() {
            self.report(
                Code::R026,
                node.pos,
                "an empty condition map is not allowed; omit `match` instead".to_owned(),
            );
            return None;
        }
        let mut out = Vec::with_capacity(entries.len());
        let mut ok = true;
        for entry in entries {
            self.push_key(&entry.key);
            let parsed = match entry.key.as_str() {
                combinator @ ("all" | "any" | "none") => self
                    .combinator(&entry.value, entry.key_pos, scope, depth)
                    .map(|maps| match combinator {
                        "all" => Entry::All(maps),
                        "any" => Entry::Any(maps),
                        _ => Entry::None(maps),
                    }),
                name => self
                    .field_test(name, entry.key_pos, &entry.value, scope)
                    .map(Entry::Field),
            };
            self.pop();
            match parsed {
                Some(parsed) => out.push(parsed),
                None => ok = false,
            }
        }
        let slot = self.counts.decisions;
        self.counts.decisions += 1 + out.len();
        ok.then_some(Condition { slot, entries: out })
    }

    fn combinator(
        &mut self,
        node: &Node,
        key_pos: Position,
        scope: &mut Scope<'_>,
        depth: usize,
    ) -> Option<Vec<Condition>> {
        if depth >= COMBINATOR_DEPTH_MAX {
            let message = format!(
                "combinators nested more than {COMBINATOR_DEPTH_MAX} deep (limit `{}`)",
                Limit::CombinatorDepth.name()
            );
            self.report(Code::R026, key_pos, message);
            return None;
        }
        let items = self.seq(node, "a combinator")?;
        if items.is_empty() {
            self.report(
                Code::R026,
                node.pos,
                "a combinator needs a non-empty list of condition maps".to_owned(),
            );
            return None;
        }
        let mut maps = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, item) in items.iter().enumerate() {
            self.push_index(index);
            match self.condition(item, scope, depth + 1) {
                Some(map) => maps.push(map),
                None => ok = false,
            }
            self.pop();
        }
        ok.then_some(maps)
    }

    fn field_test(
        &mut self,
        name: &str,
        key_pos: Position,
        node: &Node,
        scope: &mut Scope<'_>,
    ) -> Option<FieldTest> {
        self.counts.fields += 1;
        if self.counts.fields > FIELD_CONDITIONS_MAX {
            self.limit(Code::R027, Limit::FieldConditions, key_pos);
            return None;
        }
        let field = self.field_name(name, key_pos)?;
        let defined = field.kinds().intersection(scope.kinds);
        if defined.is_empty() {
            let message = format!("field `{name}` does not exist on any kind of this rule or step");
            self.report(Code::R020, key_pos, message);
            return None;
        }
        if defined != scope.kinds {
            let absent: Vec<&str> = scope
                .kinds
                .iter()
                .filter(|&k| !defined.contains(k))
                .map(|k| k.as_str())
                .collect();
            let message = format!("field `{name}` is absent on: {}", absent.join(", "));
            self.report(Code::W002, key_pos, message);
        }
        let ops = match &node.value {
            Value::Scalar { .. } | Value::Seq(_) => {
                if !op_applies("eq", field.class()) {
                    let message = format!(
                        "field `{name}` (class `{}`) has no literal values: use `exists`{}",
                        field.class().name(),
                        if field.class().ref_allowed() {
                            " or `ref`"
                        } else {
                            ""
                        }
                    );
                    self.report(Code::R021, node.pos, message);
                    return None;
                }
                let lits = self.lits(node, "a value")?;
                vec![self.eq(field, lits, false)?]
            }
            Value::Map(entries) => self.operators(field, node.pos, entries, scope)?,
        };
        Some(FieldTest {
            index: self.counts.fields - 1,
            field,
            ops,
        })
    }

    /// An operator map (5.2): every operator holds.
    fn operators(
        &mut self,
        field: Field,
        pos: Position,
        entries: &[yaml::Entry],
        scope: &mut Scope<'_>,
    ) -> Option<Vec<Op>> {
        let class = field.class();
        if entries.is_empty() {
            self.report(
                Code::R012,
                pos,
                "an empty operator map is not allowed".to_owned(),
            );
            return None;
        }
        self.unknown_keys(entries, OPERATORS, "an operator map");
        let mut ok = entries.iter().all(|e| OPERATORS.contains(&e.key.as_str()));
        let mut nocase = false;
        if let Some(entry) = get(entries, "nocase") {
            self.push_key("nocase");
            let modifies = entries.iter().any(|e| {
                matches!(
                    e.key.as_str(),
                    "eq" | "prefix" | "suffix" | "contains" | "glob"
                )
            });
            if !class.is_textual() {
                self.report(
                    Code::R021,
                    entry.key_pos,
                    format!("`nocase` does not apply to class `{}`", class.name()),
                );
                ok = false;
            } else if get(entries, "regex").is_some() {
                self.report(
                    Code::R021,
                    entry.key_pos,
                    "`nocase` cannot be used with `regex`: write `(?i)` in the regex".to_owned(),
                );
                ok = false;
            } else if !modifies {
                self.report(Code::R021, entry.key_pos, "`nocase` modifies `eq`, `prefix`, `suffix`, `contains` or `glob` and cannot stand alone".to_owned());
                ok = false;
            } else {
                match self.bool(&entry.value, Code::R011, "`nocase`") {
                    Some(value) => nocase = value,
                    None => ok = false,
                }
            }
            self.pop();
        }
        let mut ops = Vec::with_capacity(entries.len());
        for entry in entries {
            let op = entry.key.as_str();
            if op == "nocase" || !OPERATORS.contains(&op) {
                continue;
            }
            self.push_key(op);
            let parsed = if op_applies(op, class) {
                self.operator(field, op, &entry.value, nocase, scope)
            } else {
                let message = format!(
                    "operator `{op}` is not valid for field `{}` (class `{}`)",
                    field.name(),
                    class.name()
                );
                self.report(Code::R021, entry.key_pos, message);
                None
            };
            self.pop();
            match parsed {
                Some(parsed) => ops.push(parsed),
                None => ok = false,
            }
        }
        ok.then_some(ops)
    }

    fn operator(
        &mut self,
        field: Field,
        op: &str,
        node: &Node,
        nocase: bool,
        scope: &mut Scope<'_>,
    ) -> Option<Op> {
        let class = field.class();
        match op {
            "eq" => {
                let lits = self.lits(node, "`eq`")?;
                self.eq(field, lits, nocase)
            }
            "prefix" | "suffix" | "contains" => {
                let kind = match op {
                    "prefix" => TextMatch::Prefix,
                    "suffix" => TextMatch::Suffix,
                    _ => TextMatch::Contains,
                };
                let lits = self.lits(node, op)?;
                let patterns = self.text_patterns(class, kind, &lits)?;
                Some(Op::Text(TextOp {
                    kind,
                    nocase,
                    patterns,
                }))
            }
            "glob" => {
                let lits = self.lits(node, "`glob`")?;
                self.globs(class, &lits, nocase)
            }
            "regex" => {
                let lits = self.lits(node, "`regex`")?;
                self.regexes(&lits)
            }
            "lt" | "le" | "gt" | "ge" => {
                let cmp = match op {
                    "lt" => Compare::Lt,
                    "le" => Compare::Le,
                    "gt" => Compare::Gt,
                    _ => Compare::Ge,
                };
                let lits = self.lits(node, op)?;
                Some(Op::Compare(cmp, self.ints(class, &lits)?))
            }
            "any_bits" | "all_bits" => {
                let value = self.single_int(class, node, op)?;
                Some(if op == "any_bits" {
                    Op::AnyBits(value)
                } else {
                    Op::AllBits(value)
                })
            }
            "cidr" => {
                let lits = self.lits(node, "`cidr`")?;
                let mut nets = Vec::with_capacity(lits.len());
                let mut ok = true;
                for lit in &lits {
                    match parse_cidr(lit.text) {
                        Ok(net) => nets.push(net),
                        Err(err) => {
                            let message = match err {
                                CidrError::HostBits => {
                                    format!("network {} has host bits set", excerpt(lit.text))
                                }
                                CidrError::Form => format!(
                                    "bad network {}: expected an address, `/` and a prefix length",
                                    excerpt(lit.text)
                                ),
                            };
                            self.report(Code::R022, lit.pos, message);
                            ok = false;
                        }
                    }
                }
                ok.then_some(Op::Cidr(nets))
            }
            "exists" => self.bool(node, Code::R011, "`exists`").map(Op::Exists),
            "truncated" => self
                .bool(node, Code::R011, "`truncated`")
                .map(Op::Truncated),
            _ => self.step_ref(field, node, scope).map(Op::Ref),
        }
    }

    /// `eq` with typed literals for the field's class.
    fn eq(&mut self, field: Field, lits: Vec<Lit<'_>>, nocase: bool) -> Option<Op> {
        let class = field.class();
        let mut ok = true;
        let values = match class {
            ValueClass::Text(_) | ValueClass::Path | ValueClass::Args => {
                let patterns = self.text_patterns(class, TextMatch::Eq, &lits)?;
                return Some(Op::Text(TextOp {
                    kind: TextMatch::Eq,
                    nocase,
                    patterns,
                }));
            }
            ValueClass::Int(_) | ValueClass::Uid | ValueClass::Gid | ValueClass::Port => {
                Values::Int(self.ints(class, &lits)?)
            }
            ValueClass::Bool => {
                let mut values = Vec::with_capacity(lits.len());
                for lit in &lits {
                    match (lit.text, lit.plain) {
                        ("true", true) => values.push(true),
                        ("false", true) => values.push(false),
                        _ => {
                            self.report(
                                Code::R011,
                                lit.pos,
                                format!("field `{}` takes `true` or `false`", field.name()),
                            );
                            ok = false;
                        }
                    }
                }
                Values::Bool(values)
            }
            ValueClass::Enum(domain) => {
                let mut values = Vec::with_capacity(lits.len());
                for lit in &lits {
                    match parse_enum(domain, lit.text) {
                        Some(value) => values.push(value),
                        None => {
                            let message = format!(
                                "{} is not a name of field `{}`: {}{}",
                                excerpt(lit.text),
                                field.name(),
                                enum_names(domain).join(", "),
                                if matches!(field, Field::NetProtocol | Field::AuthService) {
                                    ", or another name of 1 to 64 of [a-z0-9._-]"
                                } else {
                                    ""
                                }
                            );
                            self.report(Code::R012, lit.pos, message);
                            ok = false;
                        }
                    }
                }
                Values::Enum(values)
            }
            ValueClass::Ip => {
                let mut values = Vec::with_capacity(lits.len());
                for lit in &lits {
                    match parse_ip(lit.text) {
                        Some(ip) => values.push(ip),
                        None => {
                            let message = format!("bad IP address {}", excerpt(lit.text));
                            self.report(Code::R022, lit.pos, message);
                            ok = false;
                        }
                    }
                }
                Values::Ip(values)
            }
            // `op_applies` keeps `eq` away from these classes.
            ValueClass::FileId | ValueClass::ProcKey => return None,
        };
        ok.then_some(Op::Eq(values))
    }

    /// Counts a text pattern against the per-rule limits; `false` when a
    /// limit is exceeded (reported once).
    fn count_text(&mut self, pos: Position, bytes: usize) -> bool {
        self.counts.texts += 1;
        self.counts.literal_bytes = self.counts.literal_bytes.saturating_add(bytes);
        if self.counts.texts > TEXT_PATTERNS_MAX {
            self.limit(Code::R027, Limit::TextPatterns, pos);
            return false;
        }
        true
    }

    fn text_patterns(
        &mut self,
        class: ValueClass,
        kind: TextMatch,
        lits: &[Lit<'_>],
    ) -> Option<Vec<TextPattern>> {
        let max = class.max_bytes().unwrap_or(0);
        let home_allowed =
            class == ValueClass::Path && matches!(kind, TextMatch::Eq | TextMatch::Prefix);
        let mut patterns = Vec::with_capacity(lits.len());
        let mut ok = true;
        for lit in lits {
            if !self.count_text(lit.pos, lit.text.len()) {
                return None;
            }
            if lit.text.len() > max {
                let message = format!(
                    "pattern of {} bytes is longer than the field's limit of {max} bytes and can never match",
                    lit.text.len()
                );
                self.report(Code::R022, lit.pos, message);
                ok = false;
                continue;
            }
            let pattern = if home_allowed {
                match split_home(lit.text) {
                    Ok(Some(rest)) => TextPattern {
                        home: true,
                        rest: rest.into(),
                    },
                    Ok(None) => TextPattern {
                        home: false,
                        rest: lit.text.into(),
                    },
                    Err(err) => {
                        self.report(err.code, lit.pos, err.message);
                        ok = false;
                        continue;
                    }
                }
            } else {
                TextPattern {
                    home: false,
                    rest: lit.text.into(),
                }
            };
            patterns.push(pattern);
        }
        ok.then_some(patterns)
    }

    fn globs(&mut self, class: ValueClass, lits: &[Lit<'_>], nocase: bool) -> Option<Op> {
        let mut globs = Vec::with_capacity(lits.len());
        let mut ok = true;
        for lit in lits {
            if !self.count_text(lit.pos, lit.text.len()) {
                return None;
            }
            self.counts.globs += 1;
            if self.counts.globs > GLOBS_MAX {
                self.limit(Code::R027, Limit::Globs, lit.pos);
                return None;
            }
            match parse_glob(lit.text, class) {
                Ok(glob) => globs.push(glob),
                Err(err) => {
                    self.report(err.code, lit.pos, err.message);
                    ok = false;
                }
            }
        }
        ok.then_some(Op::Glob(GlobOp { nocase, globs }))
    }

    fn regexes(&mut self, lits: &[Lit<'_>]) -> Option<Op> {
        let mut regexes: Vec<RegexPattern> = Vec::with_capacity(lits.len());
        let mut ok = true;
        for lit in lits {
            // Count before compiling, so an over-limit rule costs no
            // compile time.
            self.counts.texts += 1;
            if self.counts.texts > TEXT_PATTERNS_MAX {
                self.limit(Code::R027, Limit::TextPatterns, lit.pos);
                return None;
            }
            self.counts.regexes += 1;
            if self.counts.regexes > REGEXES_MAX {
                self.limit(Code::R027, Limit::Regexes, lit.pos);
                return None;
            }
            if self.file_regex_bytes > self.regex_budget {
                if !self.budget_reported {
                    self.budget_reported = true;
                    let message = format!(
                        "the regexes of this file compile to more than the limit `{}` ({}); no more are compiled",
                        Limit::RegexCompiledTotal.name(),
                        Limit::RegexCompiledTotal.value()
                    );
                    self.report(Code::R037, lit.pos, message);
                }
                return None;
            }
            match compile_regex(lit.text) {
                Ok(regex) => {
                    self.counts.regex_bytes =
                        self.counts.regex_bytes.saturating_add(regex.compiled_bytes);
                    self.file_regex_bytes =
                        self.file_regex_bytes.saturating_add(regex.compiled_bytes);
                    regexes.push(regex);
                }
                Err(err) => {
                    // A pattern that hit the size limit cost a full-size
                    // compile: count it, so failures cannot add up without
                    // bound either.
                    if err.too_big {
                        self.file_regex_bytes = self
                            .file_regex_bytes
                            .saturating_add(REGEX_COMPILED_MAX_BYTES);
                    }
                    self.report(Code::R025, lit.pos, err.message);
                    ok = false;
                }
            }
        }
        ok.then_some(Op::Regex(regexes))
    }

    /// Integer literals within the class's width (5.3).
    fn ints(&mut self, class: ValueClass, lits: &[Lit<'_>]) -> Option<Vec<u64>> {
        let max = class.int_max().unwrap_or(0);
        let mut values = Vec::with_capacity(lits.len());
        let mut ok = true;
        for lit in lits {
            if !lit.plain {
                self.report(
                    Code::R011,
                    lit.pos,
                    format!("an integer cannot be quoted: {}", excerpt(lit.text)),
                );
                ok = false;
                continue;
            }
            match parse_int(lit.text) {
                Some(value) if value <= max => values.push(value),
                Some(_) => {
                    let message = format!(
                        "{} does not fit the field (at most {max})",
                        excerpt(lit.text)
                    );
                    self.report(Code::R022, lit.pos, message);
                    ok = false;
                }
                None => {
                    let message = format!(
                        "bad integer {}: decimal without a leading zero, `0x` hex or `0o` octal",
                        excerpt(lit.text)
                    );
                    self.report(Code::R022, lit.pos, message);
                    ok = false;
                }
            }
        }
        ok.then_some(values)
    }

    fn single_int(&mut self, class: ValueClass, node: &Node, op: &str) -> Option<u64> {
        match &node.value {
            Value::Scalar { text, plain } => {
                let lit = Lit {
                    text,
                    plain: *plain,
                    pos: node.pos,
                };
                self.ints(class, &[lit]).and_then(|v| v.first().copied())
            }
            _ => {
                self.report(
                    Code::R011,
                    node.pos,
                    format!("`{op}` takes exactly one integer"),
                );
                None
            }
        }
    }

    /// `ref: <alias>.<field>` (7.4).
    fn step_ref(&mut self, field: Field, node: &Node, scope: &mut Scope<'_>) -> Option<StepRef> {
        let Some(step) = scope.step.as_mut() else {
            self.report(
                Code::R021,
                node.pos,
                "`ref` is only valid in sequence steps".to_owned(),
            );
            return None;
        };
        let earlier = step.earlier;
        step.refs += 1;
        if step.refs > REFS_PER_STEP_MAX {
            let message = format!(
                "more than {REFS_PER_STEP_MAX} references in one step (limit `{}`)",
                Limit::RefsPerStep.name()
            );
            self.report(Code::R029, node.pos, message);
            return None;
        }
        let text = match &node.value {
            Value::Scalar { text, .. } => text,
            _ => {
                self.report(
                    Code::R011,
                    node.pos,
                    "`ref` takes one `<alias>.<field>`".to_owned(),
                );
                return None;
            }
        };
        let Some((alias, name)) = text.split_once('.') else {
            let message = format!("`ref` {} must be `<alias>.<field>`", excerpt(text));
            self.report(Code::R029, node.pos, message);
            return None;
        };
        let Some((index, target)) = earlier
            .iter()
            .enumerate()
            .find(|(_, s)| s.alias.as_ref().is_some_and(|a| a.as_str() == alias))
        else {
            let message = format!(
                "`ref` names {}, which is not the alias of an earlier step",
                excerpt(alias)
            );
            self.report(Code::R029, node.pos, message);
            return None;
        };
        let other = self.field_name(name, node.pos)?;
        if !target.kinds.is_subset(other.kinds()) {
            let message = format!("field `{name}` does not exist on every kind of step `{alias}`");
            self.report(Code::R029, node.pos, message);
            return None;
        }
        if !other.class().ref_allowed() || !field.class().same_class(other.class()) {
            let message = format!(
                "`ref` compares `{}` (class `{}`) with `{name}` (class `{}`): the classes must match and allow `ref`",
                field.name(),
                field.class().name(),
                other.class().name()
            );
            self.report(Code::R029, node.pos, message);
            return None;
        }
        Some(StepRef {
            step: index,
            alias: Alias(alias.into()),
            field: other,
        })
    }

    /// A `response` list (9.1).
    fn response(&mut self, node: &Node, scope: ResponseScope<'_>) -> Option<Vec<Action>> {
        let items = self.seq(node, "`response`")?;
        if items.len() > ACTIONS_MAX {
            let message = format!(
                "{} actions, over the limit `{}` ({})",
                items.len(),
                Limit::Actions.name(),
                Limit::Actions.value()
            );
            self.report(Code::R027, node.pos, message);
            return None;
        }
        let mut actions: Vec<Action> = Vec::with_capacity(items.len());
        let mut ok = true;
        for (index, item) in items.iter().enumerate() {
            self.push_index(index);
            match self.action(item, scope) {
                Some(action) if actions.iter().any(|a| a.kind == action.kind) => {
                    let message = format!("action `{}` listed twice", action.kind);
                    self.report(Code::R033, item.pos, message);
                    ok = false;
                }
                Some(action) => actions.push(action),
                None => ok = false,
            }
            self.pop();
        }
        ok.then_some(actions)
    }

    fn action(&mut self, node: &Node, scope: ResponseScope<'_>) -> Option<Action> {
        let what = "an action";
        let entries = self.map(node, what)?;
        self.unknown_keys(entries, ACTION_KEYS, what);
        let entry = get(entries, "action").or_else(|| {
            self.missing("action", node.pos, what);
            None
        })?;
        self.push_key("action");
        let kind = self.action_kind(&entry.value);
        self.pop();
        let kind = kind?;
        let mut ok = entries
            .iter()
            .all(|e| ACTION_KEYS.contains(&e.key.as_str()));

        let mut tree = false;
        let mut expiry = None;
        for (key, applies) in [
            (
                "tree",
                matches!(kind, ActionKind::Kill | ActionKind::Suspend),
            ),
            ("expiry", kind == ActionKind::BlockIp),
        ] {
            let Some(entry) = get(entries, key) else {
                continue;
            };
            self.push_key(key);
            if !applies {
                self.report(
                    Code::R033,
                    entry.key_pos,
                    format!("`{key}` is not a parameter of `{kind}`"),
                );
                ok = false;
            } else if key == "tree" {
                match self.bool(&entry.value, Code::R033, "`tree`") {
                    Some(value) => tree = value,
                    None => ok = false,
                }
            } else {
                expiry = self.duration(
                    &entry.value,
                    "`expiry`",
                    EXPIRY_UNITS,
                    EXPIRY_MIN,
                    EXPIRY_MAX,
                    Limit::Expiry,
                    "m, h or d",
                );
                ok &= expiry.is_some();
            }
            self.pop();
        }
        if kind == ActionKind::BlockIp && expiry.is_none() {
            expiry = Some(EXPIRY_DEFAULT);
        }

        let step = match get(entries, "step") {
            None => None,
            Some(entry) => {
                self.push_key("step");
                let step = self.action_step(&entry.value, scope);
                self.pop();
                ok &= step.is_some();
                step
            }
        };

        let target = match get(entries, "target") {
            None => Some(default_target(kind)),
            Some(entry) => {
                self.push_key("target");
                let target = self.target_name(kind, &entry.value);
                self.pop();
                target
            }
        };
        let action = Action {
            kind,
            target: target?,
            tree,
            expiry,
            step,
        };
        if ok
            && let ResponseScope::Rule(form) = scope
            && let Err(message) = check_action(&action, form)
        {
            self.report(Code::R033, node.pos, message);
            return None;
        }
        ok.then_some(action)
    }

    fn action_kind(&mut self, node: &Node) -> Option<ActionKind> {
        let text = self.text(node, "`action`")?;
        let message = match ActionKind::from_name(text) {
            Ok(ActionKind::Kill) if self.source.is_pack() => {
                self.report(
                    Code::R034,
                    node.pos,
                    "`kill` is not allowed in a pack rule (ADR-0006): an operator adds it in a local override".to_owned(),
                );
                return None;
            }
            Ok(kind) => return Some(kind),
            Err(_) if text == "isolate" => {
                "`isolate` is reserved until host isolation lands (P6.7.4)".to_owned()
            }
            Err(_) => format!(
                "unknown action {}: expected kill, suspend, quarantine, block_exec or block_ip",
                excerpt(text)
            ),
        };
        self.report(Code::R033, node.pos, message);
        None
    }

    fn action_step(&mut self, node: &Node, scope: ResponseScope<'_>) -> Option<Alias> {
        let text = self.text(node, "`step`")?;
        let known = match scope {
            ResponseScope::Rule(Form::Sequence(sequence)) => sequence
                .steps
                .iter()
                .any(|s| s.alias.as_ref().is_some_and(|a| a.as_str() == text)),
            ResponseScope::Rule(_) => {
                self.report(
                    Code::R033,
                    node.pos,
                    "`step` is only valid in sequence rules".to_owned(),
                );
                return None;
            }
            // Checked against the rule when the set is loaded.
            ResponseScope::Override => text.len() <= 32 && !text.is_empty(),
        };
        if known {
            Some(Alias(text.into()))
        } else {
            self.report(
                Code::R033,
                node.pos,
                format!("`step` {} is not a step alias", excerpt(text)),
            );
            None
        }
    }

    fn target_name(&mut self, kind: ActionKind, node: &Node) -> Option<Target> {
        let text = self.text(node, "`target`")?;
        let target = match (kind, text) {
            (ActionKind::Kill | ActionKind::Suspend, "process") => Target::Process,
            (ActionKind::Quarantine | ActionKind::BlockExec, "file") => Target::File,
            (ActionKind::Quarantine | ActionKind::BlockExec, "exe") => Target::Exe,
            (ActionKind::BlockIp, "net.remote.ip") => Target::RemoteIp,
            (ActionKind::BlockIp, "auth.source") => Target::AuthSource,
            (ActionKind::BlockIp, "process.login_ip") => Target::LoginIp,
            _ => {
                let allowed = match kind {
                    ActionKind::Kill | ActionKind::Suspend => "process",
                    ActionKind::Quarantine | ActionKind::BlockExec => "file or exe",
                    ActionKind::BlockIp => "net.remote.ip, auth.source or process.login_ip",
                };
                let message = format!("{} is not a target of `{kind}`: {allowed}", excerpt(text));
                self.report(Code::R033, node.pos, message);
                return None;
            }
        };
        Some(target)
    }

    fn override_document(
        &mut self,
        entries: &[yaml::Entry],
        doc_pos: Position,
    ) -> Option<Override> {
        let what = "an override";
        self.unknown_keys(entries, OVERRIDE_KEYS, what);
        let rule_id = get(entries, "override").and_then(|entry| {
            self.push_key("override");
            let id = self.text(&entry.value, "`override`").and_then(|text| {
                if pack_id_dir(text).is_some() || is_local_id(text) {
                    Some(RuleId(text.into()))
                } else {
                    let message = format!(
                        "malformed id {}: expected `LNX-<TACTIC>-<NNNN>` or `LOCAL-<TEXT>`",
                        excerpt(text)
                    );
                    self.report(Code::R013, entry.value.pos, message);
                    None
                }
            });
            self.pop();
            id
        });
        if let Some(id) = &rule_id {
            self.rule_id = Some(id.as_str().to_owned());
        }
        let mode = self.optional(entries, "mode", |p, node| {
            p.enum_key(node, "`mode`", &names(Mode::ALL, |m| m.as_str()), |t| {
                Mode::from_name(t).ok()
            })
        });
        let severity = self.optional(entries, "severity", |p, node| {
            p.enum_key(
                node,
                "`severity`",
                &names(Severity::ALL, |s| s.as_str()),
                |t| Severity::from_name(t).ok(),
            )
        });
        let min_confidence = self.optional(entries, "min_confidence", |p, node| {
            p.enum_key(
                node,
                "`min_confidence`",
                &names(Confidence::ALL, |c| c.as_str()),
                |t| Confidence::from_name(t).ok(),
            )
        });
        let response = self.optional(entries, "response", |p, node| {
            p.response(node, ResponseScope::Override)
        });
        let comment = self.optional(entries, "comment", |p, node| {
            p.prose(
                node,
                "`comment`",
                PROSE_ENTRY_MAX_BYTES,
                Limit::FalsePositivesReferences,
                true,
            )
        });
        if !["mode", "severity", "min_confidence", "response"]
            .iter()
            .any(|key| get(entries, key).is_some())
        {
            self.report(
                Code::R036,
                doc_pos,
                "an override needs at least one of `mode`, `severity`, `min_confidence` and `response`".to_owned(),
            );
        }
        Some(Override {
            rule_id: rule_id?,
            mode,
            severity,
            min_confidence,
            response,
            comment,
            path: self.path.into(),
            position: doc_pos,
        })
    }
}

fn names<T: Copy>(all: &[T], name: impl Fn(T) -> &'static str) -> Vec<&'static str> {
    all.iter().map(|&v| name(v)).collect()
}

/// Whether operator `op` applies to fields of `class` (5.4).
fn op_applies(op: &str, class: ValueClass) -> bool {
    match op {
        "eq" => !matches!(class, ValueClass::FileId | ValueClass::ProcKey),
        "prefix" | "suffix" | "contains" | "glob" | "regex" | "truncated" | "nocase" => {
            class.is_textual()
        }
        "lt" | "le" | "gt" | "ge" => matches!(
            class,
            ValueClass::Int(_) | ValueClass::Uid | ValueClass::Gid | ValueClass::Port
        ),
        "any_bits" | "all_bits" => matches!(class, ValueClass::Int(_)),
        "cidr" => class == ValueClass::Ip,
        "exists" => true,
        "ref" => class.ref_allowed(),
        _ => false,
    }
}

fn default_target(kind: ActionKind) -> Target {
    match kind {
        ActionKind::Kill | ActionKind::Suspend => Target::Process,
        ActionKind::Quarantine | ActionKind::BlockExec => Target::FileElseExe,
        ActionKind::BlockIp => Target::IpByKind,
    }
}

/// Checks an action's step and target against a rule's form (9.1): the
/// step names one of its aliases, and the target exists on every kind of
/// the selected event.
pub(crate) fn check_action(action: &Action, form: &Form) -> Result<(), String> {
    let kinds = match (form, &action.step) {
        (Form::Single(single), None) => single.kinds,
        (Form::Threshold(threshold), None) => threshold.kinds,
        (Form::Sequence(sequence), None) => {
            sequence.steps.last().map_or(KindSet::EMPTY, |s| s.kinds)
        }
        (Form::Sequence(sequence), Some(alias)) => match sequence.step_index(alias) {
            Some(index) => sequence
                .steps
                .get(index)
                .map_or(KindSet::EMPTY, |s| s.kinds),
            None => {
                return Err(format!(
                    "`step` `{}` is not a step alias of the rule",
                    alias.as_str()
                ));
            }
        },
        (_, Some(_)) => return Err("`step` is only valid in sequence rules".to_owned()),
    };
    let (needed, name) = match action.target {
        Target::File => (FILE_KINDS, "file"),
        Target::RemoteIp => (Field::NetRemoteIp.kinds(), "net.remote.ip"),
        Target::AuthSource => (AUTH_KINDS, "auth.source"),
        Target::Process
        | Target::Exe
        | Target::FileElseExe
        | Target::LoginIp
        | Target::IpByKind => (RULE_KINDS, ""),
    };
    if kinds.is_subset(needed) {
        Ok(())
    } else {
        Err(format!(
            "target `{name}` of `{}` does not exist on every kind of the selected event",
            action.kind
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::pattern::compile_regex;

    fn rule(regexes: &str) -> String {
        format!(
            "format: 1\nid: LOCAL-T\ntitle: T\ndescription: D\nfalse_positives: [none]\nseverity: low\nconfidence: low\nevent: process.exec\nmatch:\n  process.cmdline: {{regex: {regexes}}}\n"
        )
    }

    /// The findings of parsing `text` with a regex budget of `budget`.
    fn findings(text: &str, budget: usize) -> Vec<(Code, u32, u32)> {
        let mut diags = Diagnostics::new("t.rules.yaml");
        parse_documents(
            Source::Local,
            "t.rules.yaml",
            text.as_bytes(),
            budget,
            &mut diags,
        );
        diags
            .into_parts()
            .0
            .iter()
            .map(|d| {
                let p = d.position().unwrap_or(Position::new(0, 0));
                (d.code(), p.line(), p.column())
            })
            .collect()
    }

    #[test]
    fn the_regex_budget_stops_compiling_only_once_exceeded() {
        let one = compile_regex("a").unwrap().compiled_bytes();
        assert_eq!(compile_regex("b").unwrap().compiled_bytes(), one);
        let text = rule("[a, b, c]");
        // Exactly used up before the last pattern: it still compiles.
        assert_eq!(findings(&text, 2 * one), []);
        // Exceeded before the last pattern: R037 at that pattern, once.
        assert_eq!(findings(&text, 2 * one - 1), [(Code::R037, 10, 35)]);
        assert_eq!(findings(&text, one - 1), [(Code::R037, 10, 32)]);
    }
}
