//! The rule model: what the parser hands the evaluator (P3.1.3, P3.1.4).
//!
//! Every value here was validated by the parser; there is no public way to
//! build one except [`parse_file`](crate::rules::parse_file) and
//! [`load_rule_set`](crate::rules::load_rule_set). Fields are private and
//! read through accessors, so a rule the evaluator receives is always one
//! the specification allows: its fields exist on its kinds, its operators
//! fit their fields' classes, its literals are typed, its globs and
//! regexes are valid, and its limits hold.

use std::net::IpAddr;
use std::time::Duration;

use syte_common::{
    ActionKind, AuthService, Category, Confidence, Direction, EventKind, Fileless, Mode, Outcome,
    Protocol, Severity, SocketFamily, StdioKind, TechniqueId,
};

use crate::rules::diag::Position;
use crate::rules::fields::Field;

/// A set of event kinds (never `alert.raise`).
///
/// One bit per kind in declaration order; a 33rd kind fails the constant
/// evaluation of the kind sets at compile time, not at run time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KindSet(u32);

impl KindSet {
    /// The empty set.
    pub const EMPTY: KindSet = KindSet(0);

    const fn bit(kind: EventKind) -> u32 {
        1 << (kind as u32)
    }

    pub(crate) const fn of(kinds: &[EventKind]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < kinds.len() {
            bits |= Self::bit(kinds[i]);
            i += 1;
        }
        Self(bits)
    }

    pub(crate) const fn with(self, kind: EventKind) -> Self {
        Self(self.0 | Self::bit(kind))
    }

    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether `kind` is in the set.
    pub const fn contains(self, kind: EventKind) -> bool {
        self.0 & Self::bit(kind) != 0
    }

    /// Whether every kind of `self` is in `other`.
    pub const fn is_subset(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// How many kinds the set holds.
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// The kinds, in the order of [`EventKind::ALL`].
    pub fn iter(self) -> impl Iterator<Item = EventKind> {
        EventKind::ALL
            .iter()
            .copied()
            .filter(move |&kind| self.contains(kind))
    }
}

/// Where a rule file comes from (RULES.md 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The pack installed with the package.
    PackagedPack,
    /// An updated pack (P6.7.3); it replaces the packaged pack as a whole.
    UpdatedPack,
    /// A local file in `rules.d`.
    Local,
}

impl Source {
    /// Whether the source is a pack (packaged or updated).
    pub const fn is_pack(self) -> bool {
        matches!(self, Self::PackagedPack | Self::UpdatedPack)
    }
}

/// A rule id: `LNX-<TACTIC>-<NNNN>` in packs, `LOCAL-<TEXT>` locally
/// (RULES.md 2.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(pub(crate) Box<str>);

impl RuleId {
    /// The id text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a pack id (`LNX-`).
    pub fn is_pack(&self) -> bool {
        self.0.starts_with("LNX-")
    }
}

/// `class` of a rule (RULES.md 3.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RuleClass {
    /// Alerts may be suppressed by learning.
    #[default]
    Standard,
    /// Alerts are never auto-suppressed by learning.
    Sensitive,
}

/// `status` of a rule (RULES.md 3.2, 9.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Status {
    /// Runs at the global mode.
    #[default]
    Stable,
    /// Runs, capped at `audit` unless an override names a mode.
    Experimental,
    /// Off until an override enables it.
    Disabled,
    /// Off; kept to reserve the id.
    Deprecated,
}

/// A validated behavior rule (RULES.md section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub(crate) id: RuleId,
    pub(crate) title: Box<str>,
    pub(crate) description: Box<str>,
    pub(crate) false_positives: Vec<Box<str>>,
    pub(crate) references: Vec<Box<str>>,
    pub(crate) attack: Vec<TechniqueId>,
    pub(crate) severity: Severity,
    pub(crate) confidence: Confidence,
    pub(crate) category: Category,
    pub(crate) class: RuleClass,
    pub(crate) status: Status,
    pub(crate) form: Form,
    pub(crate) response: Vec<Action>,
    pub(crate) source: Source,
    pub(crate) path: Box<str>,
    pub(crate) position: Position,
    pub(crate) regex_bytes: usize,
    pub(crate) literal_bytes: usize,
}

impl Rule {
    /// The id.
    pub fn id(&self) -> &RuleId {
        &self.id
    }

    /// The alert title, as written.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// What the rule detects and why.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Known benign triggers.
    pub fn false_positives(&self) -> &[Box<str>] {
        &self.false_positives
    }

    /// `https://` references.
    pub fn references(&self) -> &[Box<str>] {
        &self.references
    }

    /// ATT&CK techniques, distinct.
    pub fn attack(&self) -> &[TechniqueId] {
        &self.attack
    }

    /// The alert severity (an override may replace it).
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// The alert confidence.
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// The alert category.
    pub const fn category(&self) -> Category {
        self.category
    }

    /// `class` as written. Rules of severity `high` or `critical` are
    /// treated as sensitive whatever it says (RULES.md 3.2).
    pub const fn class(&self) -> RuleClass {
        self.class
    }

    /// `status`.
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Single event, sequence or threshold.
    pub fn form(&self) -> &Form {
        &self.form
    }

    /// The actions for `protect` mode; empty means detect only.
    pub fn response(&self) -> &[Action] {
        &self.response
    }

    /// Where the rule was loaded from.
    pub const fn source(&self) -> Source {
        self.source
    }

    /// The file's path, as given to the parser.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Where the rule's document starts in its file.
    pub const fn position(&self) -> Position {
        self.position
    }

    /// The compiled size of the rule's regexes, in bytes, as counted
    /// against the total limit.
    pub const fn regex_bytes(&self) -> usize {
        self.regex_bytes
    }

    /// The bytes of the rule's literal patterns before `~` expansion.
    pub const fn literal_bytes(&self) -> usize {
        self.literal_bytes
    }
}

/// The three rule forms (RULES.md 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Form {
    /// `event` plus an optional `match`.
    Single(Single),
    /// Ordered steps within a window (7.1).
    Sequence(Sequence),
    /// A condition counted within a window (7.6).
    Threshold(Threshold),
}

impl Form {
    /// Every kind the rule must see: the evaluator enters the rule in each
    /// of these buckets.
    pub fn kinds(&self) -> KindSet {
        match self {
            Self::Single(single) => single.kinds,
            Self::Sequence(sequence) => sequence
                .steps
                .iter()
                .fold(KindSet::EMPTY, |all, step| all.union(step.kinds)),
            Self::Threshold(threshold) => threshold.kinds,
        }
    }
}

/// A single-event rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Single {
    pub(crate) kinds: KindSet,
    pub(crate) condition: Option<Condition>,
}

impl Single {
    /// The kinds the rule applies to.
    pub const fn kinds(&self) -> KindSet {
        self.kinds
    }

    /// The condition; `None` is always true.
    pub fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }
}

/// A sequence rule (RULES.md 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequence {
    pub(crate) window: Duration,
    pub(crate) by: Vec<Field>,
    pub(crate) steps: Vec<Step>,
}

impl Sequence {
    /// The window, 1 s to 1 h.
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// The correlation fields; each exists on every kind of every step.
    pub fn by(&self) -> &[Field] {
        &self.by
    }

    /// The steps, 2 to 8, in order.
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// The index of the step with this alias.
    pub fn step_index(&self, alias: &Alias) -> Option<usize> {
        self.steps
            .iter()
            .position(|step| step.alias.as_ref() == Some(alias))
    }
}

/// One step of a sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub(crate) alias: Option<Alias>,
    pub(crate) kinds: KindSet,
    pub(crate) condition: Option<Condition>,
}

impl Step {
    /// The step's alias (`as`).
    pub fn alias(&self) -> Option<&Alias> {
        self.alias.as_ref()
    }

    /// The kinds of the step.
    pub const fn kinds(&self) -> KindSet {
        self.kinds
    }

    /// The step's condition; `None` is always true.
    pub fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }
}

/// A step alias: `^[a-z][a-z0-9_]{0,31}$`, not a reserved word, unique in
/// its rule (RULES.md 7.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Alias(pub(crate) Box<str>);

impl Alias {
    /// The alias text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A threshold rule (RULES.md 7.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threshold {
    pub(crate) kinds: KindSet,
    pub(crate) condition: Option<Condition>,
    pub(crate) by: Vec<Field>,
    pub(crate) window: Duration,
    pub(crate) count: u16,
    pub(crate) distinct: Option<Field>,
}

impl Threshold {
    /// The kinds counted.
    pub const fn kinds(&self) -> KindSet {
        self.kinds
    }

    /// The condition; `None` is always true.
    pub fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    /// The group fields.
    pub fn by(&self) -> &[Field] {
        &self.by
    }

    /// The window, 1 s to 1 h.
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// Events (or distinct values) needed, 2 to 256.
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// The field whose distinct values are counted.
    pub const fn distinct(&self) -> Option<Field> {
        self.distinct
    }
}

/// A condition map: true when every entry is true (RULES.md 5.1). Never
/// empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    // Rule-local decision slots: this map, then its entries in source order.
    pub(crate) slot: usize,
    pub(crate) entries: Vec<Entry>,
}

impl Condition {
    /// The entries, all of which must hold.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

/// One entry of a condition map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A field condition.
    Field(FieldTest),
    /// `all`: every map is true. Never empty.
    All(Vec<Condition>),
    /// `any`: at least one map is true. Never empty.
    Any(Vec<Condition>),
    /// `none`: no map is true. Never empty.
    None(Vec<Condition>),
}

/// A field and the operators that must all hold on it (RULES.md 5.2). A
/// scalar or list value is one `eq` operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTest {
    pub(crate) index: usize,
    pub(crate) field: Field,
    pub(crate) ops: Vec<Op>,
}

impl FieldTest {
    /// Zero-based depth-first source index among all field tests in this rule.
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Source indices paired with operators before filtering or reordering.
    pub fn indexed_ops(&self) -> impl DoubleEndedIterator<Item = (usize, &Op)> {
        self.ops.iter().enumerate()
    }

    /// The field.
    pub const fn field(&self) -> Field {
        self.field
    }

    /// The operators, at least one; every one holds.
    pub fn ops(&self) -> &[Op] {
        &self.ops
    }
}

/// One operator of a field condition (RULES.md 5.4), with its typed
/// operands. Lists mean "any of" and are never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `eq`, `prefix`, `suffix`, `contains` on a `text`, `path` or `args`
    /// field, with the `nocase` modifier.
    Text(TextOp),
    /// `glob` on a `text`, `path` or `args` field, with `nocase`.
    Glob(GlobOp),
    /// `regex` on a `text`, `path` or `args` field.
    Regex(Vec<RegexPattern>),
    /// `eq` on any other class but `file_id` and `proc_key`.
    Eq(Values),
    /// `lt`, `le`, `gt`, `ge` on `int`, `uid`, `gid` or `port`.
    Compare(Compare, Vec<u64>),
    /// `any_bits` on `int`: value AND mask is not 0.
    AnyBits(u64),
    /// `all_bits` on `int`: value AND mask equals mask.
    AllBits(u64),
    /// `cidr` on `ip`.
    Cidr(Vec<Cidr>),
    /// `exists`: `true` when the field has a value.
    Exists(bool),
    /// `truncated` on a `text`, `path` or `args` field.
    Truncated(bool),
    /// `ref`, in sequence steps only: equals a field of an earlier step.
    Ref(StepRef),
}

/// Which text comparison a [`TextOp`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextMatch {
    /// The value equals the pattern.
    Eq,
    /// The value starts with the pattern.
    Prefix,
    /// The value ends with the pattern.
    Suffix,
    /// The pattern occurs in the value.
    Contains,
}

/// A literal text comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextOp {
    pub(crate) kind: TextMatch,
    pub(crate) nocase: bool,
    pub(crate) patterns: Vec<TextPattern>,
}

impl TextOp {
    /// The comparison.
    pub const fn kind(&self) -> TextMatch {
        self.kind
    }

    /// Whether ASCII letters compare without case.
    pub const fn nocase(&self) -> bool {
        self.nocase
    }

    /// The patterns, any of which may match.
    pub fn patterns(&self) -> &[TextPattern] {
        &self.patterns
    }
}

/// A literal pattern. A home pattern (RULES.md 5.6) stands for one
/// pattern per home directory: the directory followed by [`rest`].
/// Only `eq` and `prefix` patterns of `path` fields can be home patterns.
///
/// [`rest`]: TextPattern::rest
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextPattern {
    pub(crate) home: bool,
    pub(crate) rest: Box<str>,
}

impl TextPattern {
    /// Whether the pattern starts with `~` standing for a home directory.
    pub const fn is_home(&self) -> bool {
        self.home
    }

    /// The pattern after the `~` of a home pattern (empty or starting with
    /// `/`); the whole pattern otherwise.
    pub fn rest(&self) -> &str {
        &self.rest
    }
}

/// `glob` patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobOp {
    pub(crate) nocase: bool,
    pub(crate) globs: Vec<Glob>,
}

impl GlobOp {
    /// Whether ASCII letters compare without case.
    pub const fn nocase(&self) -> bool {
        self.nocase
    }

    /// The globs, any of which may match.
    pub fn globs(&self) -> &[Glob] {
        &self.globs
    }
}

/// A glob in the dialect of RULES.md 5.5, parsed into tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    pub(crate) source: Box<str>,
    pub(crate) home: bool,
    pub(crate) tokens: Vec<GlobToken>,
}

impl Glob {
    /// The glob as written.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the glob starts with a `~` standing for every home
    /// directory (5.6); the tokens then follow the home directory.
    pub const fn is_home(&self) -> bool {
        self.home
    }

    /// The tokens, matched against the whole value.
    pub fn tokens(&self) -> &[GlobToken] {
        &self.tokens
    }

    /// Whether the glob ends in `/**`: on a truncated value it is tested on
    /// the kept bytes (5.5).
    pub fn ends_with_any_below(&self) -> bool {
        matches!(self.tokens.last(), Some(GlobToken::AnyBelow))
    }
}

/// One token of a [`Glob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobToken {
    /// Bytes that match themselves (escapes resolved).
    Literal(Box<[u8]>),
    /// `*`: zero or more bytes, none of them `/`.
    Star,
    /// `?`: one byte other than `/`.
    Question,
    /// `/**/`: `/`, or `/` plus one or more whole components plus `/`.
    AnyDirs,
    /// A final `/**`: `/` followed by one or more bytes.
    AnyBelow,
    /// `[...]`: one byte in the set; `[!...]` one byte not in it and not
    /// `/`. Ranges are inclusive and ASCII.
    Set {
        /// Whether the set is negated (`[!...]`).
        negated: bool,
        /// Inclusive byte ranges; a single byte is a range of one.
        ranges: Box<[(u8, u8)]>,
    },
}

/// A regex pattern (RULES.md 5.9) that builds alone as the shared
/// matcher's byte `RegexSet` within [`REGEX_COMPILED_MAX_BYTES`].
///
/// The source is kept, not the compiled form: the evaluator compiles all
/// patterns of one field into a `RegexSet`, so a compiled single regex
/// would be thrown away.
///
/// [`REGEX_COMPILED_MAX_BYTES`]: crate::rules::limits::REGEX_COMPILED_MAX_BYTES
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexPattern {
    pub(crate) source: Box<str>,
    pub(crate) end_anchored: bool,
    pub(crate) compiled_bytes: usize,
}

impl RegexPattern {
    /// The pattern as written.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the pattern contains an end-of-text assertion (`$` without
    /// the `m` flag, or `\z`): such a regex is false on a truncated value.
    pub const fn is_end_anchored(&self) -> bool {
        self.end_anchored
    }

    /// The compiled size counted against the limits, in bytes.
    pub const fn compiled_bytes(&self) -> usize {
        self.compiled_bytes
    }
}

/// Typed `eq` literals for non-text classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Values {
    /// `int`, `uid`, `gid` and `port` values (uid and gid as POSIX ids),
    /// each within the field's width.
    Int(Vec<u64>),
    /// `bool` values.
    Bool(Vec<bool>),
    /// Enum names of the field's domain.
    Enum(Vec<EnumValue>),
    /// IP addresses; IPv4-mapped IPv6 literals are stored as IPv4 (5.7).
    Ip(Vec<IpAddr>),
}

/// A value of an enum field, typed by its domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnumValue {
    /// `event.kind`.
    Kind(EventKind),
    /// `process.stdin`, `process.stdout`, `process.stderr`.
    Stdio(StdioKind),
    /// `process.fileless`.
    Fileless(Fileless),
    /// `net.protocol` (open).
    Protocol(Protocol),
    /// `net.direction`.
    Direction(Direction),
    /// `net.raw.family`.
    Family(SocketFamily),
    /// `auth.service` (open).
    Service(AuthService),
    /// `auth.outcome`.
    Outcome(Outcome),
}

/// An integer comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compare {
    /// `lt`.
    Lt,
    /// `le`.
    Le,
    /// `gt`.
    Gt,
    /// `ge`.
    Ge,
}

/// A network: an address with zero host bits and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub(crate) addr: IpAddr,
    pub(crate) prefix: u8,
}

impl Cidr {
    /// The network address.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length: 0 to 32 for IPv4, 0 to 128 for IPv6.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }
}

/// A `ref` to a field of an earlier step (RULES.md 7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRef {
    pub(crate) step: usize,
    pub(crate) alias: Alias,
    pub(crate) field: Field,
}

impl StepRef {
    /// The index of the earlier step.
    pub const fn step(&self) -> usize {
        self.step
    }

    /// The earlier step's alias.
    pub fn alias(&self) -> &Alias {
        &self.alias
    }

    /// The field of the earlier step's event; same class as the field it
    /// is compared with.
    pub const fn field(&self) -> Field {
        self.field
    }
}

/// What an action acts on (RULES.md 9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// The acting process of the selected event.
    Process,
    /// `file.id` and `file.path` of the selected event.
    File,
    /// `process.exe_id` and `process.exe` of the selected event.
    Exe,
    /// The default of `quarantine` and `block_exec`: `File` on file kinds,
    /// else `Exe`.
    FileElseExe,
    /// `net.remote.ip`.
    RemoteIp,
    /// `auth.source`.
    AuthSource,
    /// `process.login_ip`.
    LoginIp,
    /// The default of `block_ip`: `net.remote.ip` on the kinds that have
    /// it, `auth.source` on auth kinds, else `process.login_ip`.
    IpByKind,
}

/// A response action (RULES.md 9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub(crate) kind: ActionKind,
    pub(crate) target: Target,
    pub(crate) tree: bool,
    pub(crate) expiry: Option<Duration>,
    pub(crate) step: Option<Alias>,
}

impl Action {
    /// The action.
    pub const fn kind(&self) -> ActionKind {
        self.kind
    }

    /// The target, valid on the selected event's kinds.
    pub const fn target(&self) -> Target {
        self.target
    }

    /// `tree` of `kill` and `suspend`: include descendants.
    pub const fn tree(&self) -> bool {
        self.tree
    }

    /// `expiry` of `block_ip` (default 1 h); `None` for other actions.
    pub const fn expiry(&self) -> Option<Duration> {
        self.expiry
    }

    /// In a sequence, the step whose event supplies the target; `None`
    /// means the last step.
    pub fn step(&self) -> Option<&Alias> {
        self.step.as_ref()
    }
}

/// An override document (RULES.md 9.4). Its actions are checked against
/// the rule it names by [`load_rule_set`](crate::rules::load_rule_set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    pub(crate) rule_id: RuleId,
    pub(crate) mode: Option<Mode>,
    pub(crate) severity: Option<Severity>,
    pub(crate) min_confidence: Option<Confidence>,
    pub(crate) response: Option<Vec<Action>>,
    pub(crate) comment: Option<Box<str>>,
    pub(crate) path: Box<str>,
    pub(crate) position: Position,
}

impl Override {
    /// The id of the rule it changes.
    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    /// The rule's mode, replacing the status-derived mode (9.3).
    pub const fn mode(&self) -> Option<Mode> {
        self.mode
    }

    /// Replaces the rule's severity.
    pub const fn severity(&self) -> Option<Severity> {
        self.severity
    }

    /// RESPONSE.md condition 2 for this rule.
    pub const fn min_confidence(&self) -> Option<Confidence> {
        self.min_confidence
    }

    /// Replaces the rule's response; may contain `kill`.
    pub fn response(&self) -> Option<&[Action]> {
        self.response.as_deref()
    }

    /// Why, for `ctl`.
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// The file's path, as given to the parser.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Where the document starts in its file.
    pub const fn position(&self) -> Position {
        self.position
    }
}

/// One valid document of a rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Document {
    /// A rule.
    Rule(Rule),
    /// An override.
    Override(Override),
}
