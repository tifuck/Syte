//! The list parser (IOC-LISTS.md sections 2 to 5): one file of bytes into
//! a header, entries and findings, without copying lines.

use std::collections::HashMap;
use std::net::IpAddr;

use syte_common::{Confidence, Severity};

use crate::ioc::diag::{Code, Diagnostic, Diagnostics};
use crate::ioc::limits::{
    DESCRIPTION_MAX_BYTES, ENTRIES_PER_LIST_MAX, FILE_MAX_BYTES, ID_MAX_BYTES, LABEL_MAX_BYTES,
    LABELS_PER_LIST_MAX, LINE_MAX_BYTES, Limit, SOURCE_MAX_BYTES,
};
use crate::rules::Source;
use crate::rules::diag::excerpt;

/// The magic first line of a list of this format version.
const MAGIC: &str = "#ioc-list 1";

/// The suffix of every list file (IOC-LISTS.md 2.2).
pub(crate) const SUFFIX: &str = ".ioc.txt";

/// The ADR-0009 content allowlist for pack lists (IOC-LISTS.md 5).
const PACK_LICENSES: &[&str] = &[
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Apache-2.0",
    "ISC",
    "CC0-1.0",
    "CC-BY-4.0",
];

/// The licence of in-house content (ADR-0009).
pub(super) const IN_HOUSE_LICENSE: &str = "MIT OR Apache-2.0";

/// Label index meaning "no label".
pub(crate) const NO_LABEL: u32 = u32::MAX;

/// The type of indicator a list holds (`type` in the header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListType {
    /// `sha256`: SHA-256 digests of file content.
    Sha256,
    /// `ip`: IPv4 and IPv6 addresses and networks.
    Ip,
}

impl ListType {
    /// The name as the header writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Ip => "ip",
        }
    }
}

/// Where a list's indicators come from (`source` in the header).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Origin {
    /// `in-house`: written by this project or the operator.
    InHouse,
    /// The `https://` URL the list was taken from.
    Url(Box<str>),
}

/// A list's header: what a match reports about the list it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListInfo {
    id: Box<str>,
    list_type: ListType,
    source: Source,
    path: Box<str>,
    origin: Origin,
    license: Box<str>,
    description: Option<Box<str>>,
    date: Option<Box<str>>,
    severity: Severity,
    confidence: Confidence,
}

impl ListInfo {
    /// The list id, unique among the loaded lists.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The type of indicator.
    pub const fn list_type(&self) -> ListType {
        self.list_type
    }

    /// Where the file was loaded from.
    pub const fn source(&self) -> Source {
        self.source
    }

    /// The file's path, as given to the parser.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Where the indicators come from (`source` header).
    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The SPDX licence expression, for attribution and `ctl`.
    pub fn license(&self) -> &str {
        &self.license
    }

    /// The `description`, if given.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The `date` (`YYYY-MM-DD`), if given.
    pub fn date(&self) -> Option<&str> {
        self.date.as_deref()
    }

    /// The severity hint for alerts from this list (default `high`).
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// The confidence hint for alerts from this list (default `medium`).
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }
}

/// An IP network: the address with zero host bits and the prefix length.
/// IPv4-mapped IPv6 networks are stored as IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Net {
    V4(u32, u8),
    V6(u128, u8),
}

/// One SHA-256 entry: the digest and an index into the list's labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HashEntry {
    pub(crate) digest: [u8; 32],
    pub(crate) label: u32,
}

/// One IP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpEntry {
    pub(crate) net: Net,
    pub(crate) label: u32,
}

/// The entries of a list, sorted and without duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum Entries {
    /// The header was invalid; no entries were read.
    #[default]
    None,
    Sha256(Vec<HashEntry>),
    Ip(Vec<IpEntry>),
}

impl Entries {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha256(v) => v.len(),
            Self::Ip(v) => v.len(),
        }
    }
}

/// The result of [`parse_list`]: the list and every finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedList {
    pub(crate) info: Option<ListInfo>,
    pub(crate) entries: Entries,
    pub(crate) labels: Vec<Box<str>>,
    pub(crate) path: Box<str>,
    pub(crate) source: Source,
    diagnostics: Vec<Diagnostic>,
    errors: usize,
    dropped: usize,
}

impl ParsedList {
    /// The header, when every required key is present and valid.
    pub fn info(&self) -> Option<&ListInfo> {
        self.info.as_ref()
    }

    /// Where the file was loaded from.
    pub const fn source(&self) -> Source {
        self.source
    }

    /// The file's path, as given to the parser.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The number of valid entries, after removing duplicates.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the list has no valid entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The findings, at most
    /// [`FINDINGS_PER_FILE_MAX`](crate::ioc::limits::FINDINGS_PER_FILE_MAX).
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Whether the file has any error, including findings past the cap.
    /// A list with an error never loads (IOC-LISTS.md 2.3).
    pub const fn has_errors(&self) -> bool {
        self.errors > 0
    }

    /// Findings past the cap, counted but not kept.
    pub const fn dropped_findings(&self) -> usize {
        self.dropped
    }

    /// Adds a finding found after parsing (by the set builder).
    pub(crate) fn push(&mut self, diagnostic: Diagnostic) {
        if diagnostic.level() == crate::rules::Level::Error {
            self.errors += 1;
        }
        self.diagnostics.push(diagnostic);
    }

    /// Takes the findings out, leaving the list without them.
    pub(crate) fn take_diagnostics(&mut self) -> Vec<Diagnostic> {
        std::mem::take(&mut self.diagnostics)
    }
}

/// Parses one IOC list file from `source`. `path` is relative to the
/// source's directory (`<id>.ioc.txt` in a pack, checked against the id)
/// and is quoted in findings as given.
///
/// Pure and bounded: the size limit is checked before anything else, lines
/// are slices of `bytes` (an over-long line is reported, not copied), a
/// hash entry costs no allocation, and findings are capped. Checks of one
/// file only; ids that repeat across files and the totals are
/// [`IocSetBuilder`](crate::ioc::IocSetBuilder)'s.
pub fn parse_list(source: Source, path: &str, bytes: &[u8]) -> ParsedList {
    let mut diags = Diagnostics::new(path);
    let mut labels = Labels::default();
    let (info, entries) = parse(source, path, bytes, &mut diags, &mut labels);
    let (diagnostics, errors, dropped) = diags.into_parts();
    ParsedList {
        info: if errors == 0 { info } else { None },
        entries,
        labels: labels.list,
        path: path.into(),
        source,
        diagnostics,
        errors,
        dropped,
    }
}

/// The distinct labels of one list, interned by text.
#[derive(Default)]
struct Labels {
    list: Vec<Box<str>>,
    index: HashMap<Box<str>, u32>,
}

impl Labels {
    /// The index of `label`, adding it if new; `None` when the list
    /// already has the most distinct labels allowed.
    fn intern(&mut self, label: &str) -> Option<u32> {
        if let Some(&index) = self.index.get(label) {
            return Some(index);
        }
        if self.list.len() >= LABELS_PER_LIST_MAX {
            return None;
        }
        let index = u32::try_from(self.list.len()).ok()?;
        self.list.push(label.into());
        self.index.insert(label.into(), index);
        Some(index)
    }
}

/// The lines of a file: 1-based number and content without the LF or
/// CR LF terminator. Never copies.
struct Lines<'a> {
    rest: &'a [u8],
    number: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = (usize, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        self.number += 1;
        let (line, rest) = match self.rest.iter().position(|&b| b == b'\n') {
            Some(end) => (
                self.rest.get(..end).unwrap_or_default(),
                self.rest.get(end + 1..).unwrap_or_default(),
            ),
            None => (self.rest, &[][..]),
        };
        self.rest = rest;
        Some((self.number, line.strip_suffix(b"\r").unwrap_or(line)))
    }
}

/// The 1-based column, in characters, of byte offset `at` in `line`.
fn column(line: &str, at: usize) -> usize {
    line.get(..at).map_or(at, |s| s.chars().count()) + 1
}

/// Checks one line's bytes: length, control characters, UTF-8. Reports
/// the problem and returns `None`, or returns the text.
fn check_line<'a>(number: usize, line: &'a [u8], diags: &mut Diagnostics) -> Option<&'a str> {
    if line.len() > LINE_MAX_BYTES {
        diags.at(
            Code::I002,
            number,
            1,
            format!(
                "line is {} bytes, over the limit `{}` ({})",
                line.len(),
                Limit::Line.name(),
                Limit::Line.value()
            ),
        );
        return None;
    }
    let bad = line.iter().position(|&b| b < 0x20 && b != b'\t');
    let text = match std::str::from_utf8(line) {
        Ok(text) => text,
        Err(err) => {
            let valid = err.valid_up_to();
            let prefix = std::str::from_utf8(line.get(..valid).unwrap_or_default());
            let col = prefix.map_or(valid, |p| p.chars().count()) + 1;
            if bad.is_none_or(|b| b > valid) {
                diags.at(Code::I001, number, col, "not valid UTF-8".to_owned());
                return None;
            }
            // A control character comes first; report it below.
            prefix.unwrap_or_default()
        }
    };
    if let Some(at) = bad {
        let what = match line.get(at) {
            Some(0) => "a NUL".to_owned(),
            Some(b'\r') => "a lone CR".to_owned(),
            Some(b) => format!("the control character 0x{b:02x}"),
            None => String::new(),
        };
        diags.at(
            Code::I001,
            number,
            column(text, at.min(text.len())),
            format!("{what}: control characters other than tab are not allowed"),
        );
        return None;
    }
    Some(text)
}

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// A raw header value with its line and the column of the value.
#[derive(Clone, Copy)]
struct Value<'a> {
    text: &'a str,
    line: usize,
    column: usize,
}

/// The header keys, in the order of IOC-LISTS.md section 3.
const KEYS: [&str; 8] = [
    "type",
    "id",
    "source",
    "license",
    "description",
    "date",
    "severity",
    "confidence",
];

/// The header lines read so far, one slot per key of [`KEYS`].
#[derive(Default)]
struct Header<'a> {
    values: [Option<Value<'a>>; 8],
}

impl<'a> Header<'a> {
    fn get(&self, key: &str) -> Option<Value<'a>> {
        let index = KEYS.iter().position(|k| *k == key)?;
        self.values.get(index).copied().flatten()
    }

    /// Reads one header line (`#` and a lowercase letter, trimmed).
    fn read(&mut self, number: usize, line: &'a str, raw: &'a str, diags: &mut Diagnostics) {
        let body = line.get(1..).unwrap_or_default();
        let key_len = body
            .bytes()
            .position(|b| !b.is_ascii_lowercase() && b != b'_')
            .unwrap_or(body.len());
        let key = body.get(..key_len).unwrap_or_default();
        let Some(rest) = body.get(key_len..).and_then(|r| r.strip_prefix(':')) else {
            diags.at(
                Code::I005,
                number,
                column(raw, raw.len() - raw.trim_start_matches([' ', '\t']).len()),
                format!(
                    "malformed header line {}: expected `#key: value`",
                    excerpt(line)
                ),
            );
            return;
        };
        let value = trim(rest);
        let value_at = raw.trim_end_matches([' ', '\t']).len() - value.len();
        let Some(index) = KEYS.iter().position(|k| *k == key) else {
            diags.at(
                Code::I005,
                number,
                2,
                format!("unknown header key {}", excerpt(key)),
            );
            return;
        };
        if value.is_empty() {
            diags.at(
                Code::I005,
                number,
                2,
                format!("header key `{key}` without a value"),
            );
            return;
        }
        match self.values.get_mut(index) {
            Some(Some(first)) => diags.at(
                Code::I005,
                number,
                2,
                format!(
                    "duplicate header key `{key}` (first on line {})",
                    first.line
                ),
            ),
            Some(slot) => {
                *slot = Some(Value {
                    text: value,
                    line: number,
                    column: column(raw, value_at),
                });
            }
            None => {}
        }
    }
}

/// The parse proper. Returns the header (when the required keys are
/// valid) and the entries.
fn parse(
    source: Source,
    path: &str,
    bytes: &[u8],
    diags: &mut Diagnostics,
    labels: &mut Labels,
) -> (Option<ListInfo>, Entries) {
    if bytes.len() > FILE_MAX_BYTES {
        diags.push(
            Code::I001,
            None,
            format!(
                "file is {} bytes, over the limit `{}` ({})",
                bytes.len(),
                Limit::FileSize.name(),
                Limit::FileSize.value()
            ),
        );
        return (None, Entries::None);
    }
    if bytes.starts_with(b"\xef\xbb\xbf") {
        diags.at(Code::I001, 1, 1, "byte order mark at the start".to_owned());
        return (None, Entries::None);
    }
    let mut lines = Lines {
        rest: bytes,
        number: 0,
    }
    .peekable();

    // Line 1: the magic line.
    let Some((_, first)) = lines.next() else {
        diags.at(
            Code::I003,
            1,
            1,
            "empty file: no `#ioc-list 1` line".to_owned(),
        );
        return (None, Entries::None);
    };
    let Some(first) = check_line(1, first, diags) else {
        return (None, Entries::None);
    };
    let magic = trim(first);
    if magic != MAGIC {
        match magic.strip_prefix("#ioc-list ") {
            Some(version) if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) => {
                diags.at(
                    Code::I004,
                    1,
                    11,
                    format!(
                        "format version {} not supported; this parser reads 1",
                        excerpt(version)
                    ),
                );
            }
            _ => diags.at(
                Code::I003,
                1,
                1,
                format!(
                    "the first line {} is not `#ioc-list 1`: not an IOC list",
                    excerpt(magic)
                ),
            ),
        }
        return (None, Entries::None);
    }

    let header = read_header(&mut lines, diags);
    let Some(header) = check_header(source, path, &header, diags) else {
        return (None, Entries::None);
    };

    // The body.
    let mut body = Body::new(header.list_type);
    for (number, raw) in lines {
        let Some(text) = check_line(number, raw, diags) else {
            continue;
        };
        let line = trim(text);
        if line.is_empty() {
            continue;
        }
        if is_header_line(line.as_bytes()) {
            diags.at(
                Code::I005,
                number,
                column(text, text.len() - text.trim_start_matches([' ', '\t']).len()),
                format!(
                    "header line {} after the header: the header is the block of `#key: value` lines from line 2",
                    excerpt(line)
                ),
            );
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let offset = text.len() - text.trim_start_matches([' ', '\t']).len();
        if !body.entry(number, text, offset, line, labels, diags) {
            break;
        }
    }
    let entries = body.finish(diags);
    if entries.len() == 0 && diags.errors() == 0 {
        diags.push(Code::I103, None, "the list has no entries".to_owned());
    }
    (header.info, entries)
}

// The header: `#` and a lowercase letter, from line 2, contiguous.
fn read_header<'a>(
    lines: &mut std::iter::Peekable<Lines<'a>>,
    diags: &mut Diagnostics,
) -> Header<'a> {
    let mut header = Header::default();
    while let Some(&(number, raw)) = lines.peek() {
        if !is_header_line(trim_bytes(raw)) {
            break;
        }
        lines.next();
        if let Some(text) = check_line(number, raw, diags) {
            header.read(number, trim(text), text, diags);
        }
    }
    header
}

/// Strict, separately approved network input. The ordinary parser still
/// rejects domain lists. Never include raw input in a network diagnostic.
pub(super) struct NetworkFile<'a> {
    pub id: &'a str,
    pub ip: bool,
    pub entries: Vec<&'a str>,
}

pub(super) fn network_file<'a>(bytes: &'a [u8], day: &str) -> Option<NetworkFile<'a>> {
    let mut diags = Diagnostics::new("");
    let mut lines = Lines {
        rest: bytes,
        number: 0,
    }
    .peekable();
    if trim(check_line(1, lines.next()?.1, &mut diags)?) != MAGIC || bytes.ends_with(b"\r") {
        return None;
    }
    let header = read_header(&mut lines, &mut diags);
    let id = header.get("id")?.text;
    let ip = match header.get("type")?.text {
        "ip" => true,
        "domain" => false,
        _ => return None,
    };
    if diags.errors() != 0
        || check_id(Source::Local, "", id).is_err()
        || header.get("source")?.text != "in-house"
        || header.get("license")?.text != IN_HOUSE_LICENSE
        || header.get("date")?.text != day
        || header.values.iter().flatten().count() != 5
    {
        return None;
    }
    let mut entries = Vec::new();
    for (number, raw) in lines {
        let line = trim(check_line(number, raw, &mut diags)?);
        if is_header_line(line.as_bytes()) {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, [' ', '\t']);
        entries.push(parts.next()?);
        if let Some(label) = parts.next() {
            check_label(trim(label)).ok()?;
        }
    }
    (!entries.is_empty()).then_some(NetworkFile { id, ip, entries })
}

fn trim_bytes(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(line.len());
    line.get(start..).unwrap_or_default()
}

/// `#` directly followed by a lowercase ASCII letter.
fn is_header_line(line: &[u8]) -> bool {
    matches!(line, [b'#', c, ..] if c.is_ascii_lowercase())
}

/// The checked header: the info when every value is valid, and the type
/// to parse entries as when the type is known.
struct Checked {
    list_type: ListType,
    info: Option<ListInfo>,
}

/// Checks the header values once the header has ended. Returns `None`
/// when the entries cannot be read (type missing, unknown or reserved).
fn check_header(
    source: Source,
    path: &str,
    header: &Header<'_>,
    diags: &mut Diagnostics,
) -> Option<Checked> {
    let missing: Vec<&str> = ["type", "id", "source", "license"]
        .into_iter()
        .filter(|k| header.get(k).is_none())
        .collect();
    if !missing.is_empty() {
        diags.at(
            Code::I006,
            1,
            1,
            format!("required header keys missing: `{}`", missing.join("`, `")),
        );
    }

    let mut ok = missing.is_empty();
    let id = header
        .get("id")
        .and_then(|v| match check_id(source, path, v.text) {
            Ok(()) => {
                diags.set_list_id(v.text);
                Some(v.text)
            }
            Err(message) => {
                diags.at(Code::I007, v.line, v.column, message);
                None
            }
        });
    ok &= id.is_some();

    let origin = header.get("source").and_then(|v| {
        let origin = check_origin(v.text);
        if origin.is_none() {
            diags.at(
                Code::I007,
                v.line,
                v.column,
                format!(
                    "`source` {} is neither `in-house` nor an `https://` URL of at most {SOURCE_MAX_BYTES} printable bytes",
                    excerpt(v.text)
                ),
            );
        }
        origin
    });
    ok &= origin.is_some();

    let license = header.get("license").and_then(|v| {
        let in_house = origin == Some(Origin::InHouse);
        match check_license(v.text, source.is_pack(), in_house) {
            Ok(()) => Some(v.text),
            Err(message) => {
                diags.at(Code::I010, v.line, v.column, message);
                None
            }
        }
    });
    ok &= license.is_some();

    let description = header.get("description").and_then(|v| {
        if v.text.len() > DESCRIPTION_MAX_BYTES {
            diags.at(
                Code::I007,
                v.line,
                v.column,
                format!(
                    "`description` is {} bytes, over the limit `{}` ({})",
                    v.text.len(),
                    Limit::Description.name(),
                    Limit::Description.value()
                ),
            );
            ok = false;
            None
        } else {
            Some(v.text)
        }
    });

    let date = header.get("date").and_then(|v| {
        if is_date(v.text) {
            Some(v.text)
        } else {
            diags.at(
                Code::I007,
                v.line,
                v.column,
                format!("`date` {} is not `YYYY-MM-DD`", excerpt(v.text)),
            );
            ok = false;
            None
        }
    });

    let severity = match header.get("severity") {
        None => Severity::High,
        Some(v) => Severity::from_name(v.text).unwrap_or_else(|_| {
            diags.at(
                Code::I007,
                v.line,
                v.column,
                format!("unknown `severity` {}", excerpt(v.text)),
            );
            ok = false;
            Severity::High
        }),
    };
    let confidence = match header.get("confidence") {
        None => Confidence::Medium,
        Some(v) => Confidence::from_name(v.text).unwrap_or_else(|_| {
            diags.at(
                Code::I007,
                v.line,
                v.column,
                format!("unknown `confidence` {}", excerpt(v.text)),
            );
            ok = false;
            Confidence::Medium
        }),
    };

    // The type last: without it the entries cannot be read.
    let value = header.get("type")?;
    let list_type = match value.text {
        "sha256" => ListType::Sha256,
        "ip" => ListType::Ip,
        "domain" => {
            diags.at(
                Code::I009,
                value.line,
                value.column,
                "list type `domain` is reserved and not supported yet (DNS telemetry, P6.7.2); the list is not loaded".to_owned(),
            );
            return None;
        }
        other => {
            diags.at(
                Code::I008,
                value.line,
                value.column,
                format!(
                    "unknown list type {}: expected `sha256` or `ip`",
                    excerpt(other)
                ),
            );
            return None;
        }
    };
    let info = match (ok, id, origin, license) {
        (true, Some(id), Some(origin), Some(license)) => Some(ListInfo {
            id: id.into(),
            list_type,
            source,
            path: path.into(),
            origin,
            license: license.into(),
            description: description.map(Into::into),
            date: date.map(Into::into),
            severity,
            confidence,
        }),
        _ => None,
    };
    Some(Checked { list_type, info })
}

/// A list id: syntax, length, the `local-` rule and, in a pack, the file
/// name.
fn check_id(source: Source, path: &str, id: &str) -> Result<(), String> {
    let valid = !id.is_empty()
        && id.len() <= ID_MAX_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-');
    if !valid {
        return Err(format!(
            "malformed list id {}: 1 to {ID_MAX_BYTES} bytes of `a-z`, `0-9` and `-`, starting and ending with a letter or digit",
            excerpt(id)
        ));
    }
    let local = id.starts_with("local-");
    match source {
        Source::Local if !local => Err(format!(
            "local list id {} must start with `local-`",
            excerpt(id)
        )),
        Source::PackagedPack | Source::UpdatedPack if local => Err(format!(
            "pack list id {} must not start with `local-`",
            excerpt(id)
        )),
        Source::PackagedPack | Source::UpdatedPack if path != format!("{id}{SUFFIX}") => Err(
            format!("pack file {} must be named `{id}{SUFFIX}`", excerpt(path)),
        ),
        _ => Ok(()),
    }
}

fn check_origin(text: &str) -> Option<Origin> {
    if text == "in-house" {
        return Some(Origin::InHouse);
    }
    let rest = text.strip_prefix("https://")?;
    let valid = !rest.is_empty()
        && text.len() <= SOURCE_MAX_BYTES
        && text.bytes().all(|b| b.is_ascii_graphic());
    valid.then(|| Origin::Url(text.into()))
}

/// Checks an SPDX expression of the supported form (IOC-LISTS.md 5) and,
/// for pack lists, the ADR-0009 content policy.
fn check_license(expr: &str, pack: bool, in_house: bool) -> Result<(), String> {
    let shown = excerpt(expr);
    if expr.contains(['(', ')']) || expr.split(' ').any(|t| t == "WITH") {
        return Err(format!(
            "licence {shown}: parentheses and `WITH` are not supported"
        ));
    }
    let tokens: Vec<&str> = expr.split(' ').collect();
    for (n, token) in tokens.iter().enumerate() {
        let is_op = matches!(*token, "AND" | "OR");
        let want_op = n % 2 == 1;
        if is_op != want_op || (!is_op && !is_license_id(token)) {
            return Err(format!(
                "licence {shown} is not an SPDX expression of ids joined by ` AND ` and ` OR `"
            ));
        }
    }
    if tokens.len().is_multiple_of(2) {
        return Err(format!("licence {shown} ends with an operator"));
    }
    if !pack {
        return Ok(());
    }
    if in_house && expr != IN_HOUSE_LICENSE {
        return Err(format!(
            "in-house pack list under {shown}: in-house content is `{IN_HOUSE_LICENSE}` (ADR-0009)"
        ));
    }
    let allowed = expr
        .split(" OR ")
        .any(|term| term.split(" AND ").all(|id| PACK_LICENSES.contains(&id)));
    if allowed {
        return Ok(());
    }
    let gpl = tokens
        .iter()
        .any(|t| t.starts_with("GPL-") || t.starts_with("LGPL-") || t.starts_with("AGPL-"));
    if gpl {
        Err(format!(
            "licence {shown}: GPL content goes only in a separate optional pack (ADR-0009), which is not supported yet"
        ))
    } else {
        Err(format!(
            "licence {shown} is not on the ADR-0009 content allowlist for packs ({})",
            PACK_LICENSES.join(", ")
        ))
    }
}

fn is_license_id(token: &str) -> bool {
    let core = token.strip_suffix('+').unwrap_or(token);
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// `YYYY-MM-DD` with a month 01 to 12 and a day 01 to 31.
fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |r: std::ops::Range<usize>| {
        b.get(r)
            .filter(|d| d.iter().all(u8::is_ascii_digit))
            .map(|d| d.iter().fold(0u32, |n, &c| n * 10 + u32::from(c - b'0')))
    };
    let (Some(_), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    b.len() == 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
}

/// The value of one hex digit.
const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 64 hex digits, any case, as 32 bytes.
pub(crate) fn decode_sha256(text: &[u8]) -> Option<[u8; 32]> {
    let (pairs, rest) = text.as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *byte = (hex(hi)? << 4) | hex(lo)?;
    }
    Some(out)
}

/// The network mask of an IPv4 prefix.
pub(crate) const fn mask4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// The network mask of an IPv6 prefix.
pub(crate) const fn mask6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// An IP entry's indicator: an address or a network (IOC-LISTS.md 4.3).
pub(super) fn parse_net(token: &str) -> Result<Net, String> {
    let (addr_text, prefix_text) = match token.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (token, None),
    };
    if addr_text.contains('%') {
        return Err(format!("{}: zone ids are not allowed", excerpt(addr_text)));
    }
    let Ok(addr) = addr_text.parse::<IpAddr>() else {
        let hint = if token.contains(',') {
            "; CSV is not supported, separate a label with a space"
        } else {
            ""
        };
        return Err(format!("not an IP address: {}{hint}", excerpt(addr_text)));
    };
    let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        None => max,
        Some(text) => parse_prefix(text, max).ok_or_else(|| {
            format!(
                "prefix length {} is not a decimal from 0 to {max} without leading zeros",
                excerpt(text)
            )
        })?,
    };
    let host_bits = || {
        format!(
            "{}: host bits are set; write the network address, or the address alone for one host",
            excerpt(token)
        )
    };
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            if bits & !mask4(prefix) != 0 {
                return Err(host_bits());
            }
            Ok(Net::V4(bits, prefix))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            if bits & !mask6(prefix) != 0 {
                return Err(host_bits());
            }
            match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => Ok(Net::V4(u32::from(v4), prefix - 96)),
                _ => Ok(Net::V6(bits, prefix)),
            }
        }
    }
}

fn parse_prefix(text: &str, max: u8) -> Option<u8> {
    let valid = !text.is_empty()
        && text.len() <= 3
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    let value: u8 = if valid {
        text.parse().ok()?
    } else {
        return None;
    };
    (value <= max).then_some(value)
}

/// Entries as they are read, with their line for duplicate warnings.
enum Pending {
    Sha256(Vec<([u8; 32], u32, u32)>),
    Ip(Vec<(Net, u32, u32)>),
}

struct Body {
    pending: Pending,
    count: usize,
}

impl Body {
    fn new(list_type: ListType) -> Self {
        Self {
            pending: match list_type {
                ListType::Sha256 => Pending::Sha256(Vec::new()),
                ListType::Ip => Pending::Ip(Vec::new()),
            },
            count: 0,
        }
    }

    /// Reads one entry line. `text` is the whole line, `offset` where the
    /// trimmed `line` starts in it. Returns `false` when the list is full
    /// and reading must stop.
    fn entry(
        &mut self,
        number: usize,
        text: &str,
        offset: usize,
        line: &str,
        labels: &mut Labels,
        diags: &mut Diagnostics,
    ) -> bool {
        if self.count >= ENTRIES_PER_LIST_MAX {
            diags.at(
                Code::I015,
                number,
                column(text, offset),
                format!(
                    "more entries than the limit `{}` ({}); the rest of the file is not read",
                    Limit::EntriesPerList.name(),
                    Limit::EntriesPerList.value()
                ),
            );
            return false;
        }
        let (indicator, label_text) = match line.find([' ', '\t']) {
            Some(at) => {
                let rest = line.get(at..).unwrap_or_default();
                let label = rest.trim_start_matches([' ', '\t']);
                let label_offset = offset + line.len() - label.len();
                (
                    line.get(..at).unwrap_or_default(),
                    Some((label, label_offset)).filter(|(l, _)| !l.is_empty()),
                )
            }
            None => (line, None),
        };
        let line_number = u32::try_from(number).unwrap_or(u32::MAX);
        let label = match label_text {
            None => NO_LABEL,
            Some((label, label_offset)) => {
                let label_at = column(text, label_offset);
                if let Err(message) = check_label(label) {
                    diags.at(Code::I013, number, label_at, message);
                    return true;
                }
                let Some(index) = labels.intern(label) else {
                    diags.at(
                        Code::I015,
                        number,
                        label_at,
                        format!(
                            "more distinct labels than the limit `{}` ({}); the rest of the file is not read",
                            Limit::LabelsPerList.name(),
                            Limit::LabelsPerList.value()
                        ),
                    );
                    return false;
                };
                index
            }
        };
        let indicator_at = column(text, offset);
        match &mut self.pending {
            Pending::Sha256(list) => match decode_sha256(indicator.as_bytes()) {
                Some(digest) => list.push((digest, label, line_number)),
                None => {
                    diags.at(Code::I011, number, indicator_at, sha256_message(indicator));
                    return true;
                }
            },
            Pending::Ip(list) => match parse_net(indicator) {
                Ok(net) => {
                    let broad = match net {
                        Net::V4(_, p) => p < 8,
                        Net::V6(_, p) => p < 16,
                    };
                    if broad {
                        diags.at(
                            Code::I104,
                            number,
                            indicator_at,
                            format!(
                                "network {} covers a very large part of the address space",
                                excerpt(indicator)
                            ),
                        );
                    }
                    list.push((net, label, line_number));
                }
                Err(message) => {
                    diags.at(Code::I012, number, indicator_at, message);
                    return true;
                }
            },
        }
        self.count += 1;
        true
    }

    /// Sorts, warns about duplicates (in line order) and removes them,
    /// keeping the first entry.
    fn finish(self, diags: &mut Diagnostics) -> Entries {
        fn dedup<K: Ord + Copy>(
            mut list: Vec<(K, u32, u32)>,
            what: &str,
            diags: &mut Diagnostics,
        ) -> Vec<(K, u32)> {
            list.sort_unstable_by_key(|&(key, _, line)| (key, line));
            let mut duplicates = Vec::new();
            let mut out: Vec<(K, u32)> = Vec::with_capacity(list.len());
            let mut first_line = 0;
            for (key, label, line) in list {
                match out.last() {
                    Some(&(last, _)) if last == key => duplicates.push((line, first_line)),
                    _ => {
                        out.push((key, label));
                        first_line = line;
                    }
                }
            }
            duplicates.sort_unstable();
            for (line, first) in duplicates {
                diags.at(
                    Code::I102,
                    usize::try_from(line).unwrap_or(usize::MAX),
                    1,
                    format!("{what} already listed on line {first}; this entry is ignored"),
                );
            }
            out
        }
        match self.pending {
            Pending::Sha256(list) => Entries::Sha256(
                dedup(list, "digest", diags)
                    .into_iter()
                    .map(|(digest, label)| HashEntry { digest, label })
                    .collect(),
            ),
            Pending::Ip(list) => Entries::Ip(
                dedup(list, "network", diags)
                    .into_iter()
                    .map(|(net, label)| IpEntry { net, label })
                    .collect(),
            ),
        }
    }
}

fn check_label(label: &str) -> Result<(), String> {
    if label.len() > LABEL_MAX_BYTES {
        return Err(format!(
            "label {} is {} bytes, over the limit `{}` ({})",
            excerpt(label),
            label.len(),
            Limit::Label.name(),
            Limit::Label.value()
        ));
    }
    if label.contains('#') {
        return Err(format!(
            "label {} contains `#`: entries have no inline comments",
            excerpt(label)
        ));
    }
    if !label.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(format!(
            "label {} has a character outside printable ASCII",
            excerpt(label)
        ));
    }
    Ok(())
}

fn sha256_message(indicator: &str) -> String {
    let all_hex = indicator.bytes().all(|b| hex(b).is_some());
    match (all_hex, indicator.len()) {
        (true, 32) => "an MD5 digest (32 hex digits): only SHA-256 is supported".to_owned(),
        (true, 40) => "a SHA-1 digest (40 hex digits): only SHA-256 is supported".to_owned(),
        _ if indicator.contains(',') => format!(
            "not 64 hex digits: {}; CSV is not supported, separate a label with a space",
            excerpt(indicator)
        ),
        _ => format!("not 64 hex digits: {}", excerpt(indicator)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_and_masks() {
        assert_eq!(parse_prefix("0", 32), Some(0));
        assert_eq!(parse_prefix("32", 32), Some(32));
        assert_eq!(parse_prefix("33", 32), None);
        assert_eq!(parse_prefix("128", 128), Some(128));
        assert_eq!(parse_prefix("129", 128), None);
        for bad in ["", "01", "+1", "1000", " 1"] {
            assert_eq!(parse_prefix(bad, 128), None, "{bad:?}");
        }
        assert_eq!(mask4(0), 0);
        assert_eq!(mask4(32), u32::MAX);
        assert_eq!(mask4(24), 0xffff_ff00);
        assert_eq!(mask6(0), 0);
        assert_eq!(mask6(128), u128::MAX);
    }

    #[test]
    fn licences() {
        for ok in [
            "MIT",
            "CC0-1.0",
            "MIT OR Apache-2.0",
            "MIT AND ISC",
            "GPL-2.0-only OR MIT",
        ] {
            assert_eq!(check_license(ok, true, false), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "MIT OR",
            "OR MIT",
            "MIT  OR ISC",
            "(MIT)",
            "Apache-2.0 WITH x",
            "mit or isc",
        ] {
            assert!(check_license(bad, false, false).is_err(), "{bad:?}");
        }
        assert!(
            check_license("GPL-2.0-only", true, false)
                .unwrap_err()
                .contains("optional pack")
        );
        assert!(check_license("GPL-2.0-only", false, false).is_ok());
        assert!(check_license("LicenseRef-mine", false, false).is_ok());
        assert!(check_license("MIT AND GPL-3.0-or-later", true, false).is_err());
        assert!(check_license("MIT", true, true).is_err());
        assert!(check_license("MIT OR Apache-2.0", true, true).is_ok());
    }

    #[test]
    fn dates() {
        assert!(is_date("2026-12-12"));
        for bad in [
            "2026-13-01",
            "2026-00-01",
            "2026-01-32",
            "2026-1-01",
            "20261201",
            "2026-12-12x",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn lines_strip_terminators_without_copying() {
        let lines: Vec<_> = Lines {
            rest: b"a\r\nb\n\nc",
            number: 0,
        }
        .collect();
        assert_eq!(lines, vec![(1, &b"a"[..]), (2, b"b"), (3, b""), (4, b"c")]);
    }
}
