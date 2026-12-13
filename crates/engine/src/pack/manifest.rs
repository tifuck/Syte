//! The manifest parser (PACKS.md sections 3 to 5): the manifest's bytes
//! into its header and inventory lines, with findings. No file is read.

use std::collections::HashSet;

use crate::pack::diag::{Code, Diagnostics, excerpt};
use crate::pack::limits::{
    CONTENT_FILE_MAX_BYTES, FILES_MAX, LINE_MAX_BYTES, Limit, MANIFEST_MAX_BYTES, PACK_MAX_BYTES,
    PATH_MAX_BYTES,
};
use crate::pack::version::{AgentVersion, is_pack_id, parse_core, parse_decimal};
use crate::rules::Position;

/// The manifest's file name in the pack root.
pub const MANIFEST_NAME: &str = "pack.manifest";

/// The file name reserved for the manifest's signature (P6.7.3).
pub const SIGNATURE_NAME: &str = "pack.manifest.minisig";

/// The magic first line of a manifest of this format version.
const MAGIC: &str = "#pack-manifest 1";

/// The magic line up to its version.
const MAGIC_PREFIX: &str = "#pack-manifest ";

/// A content kind of a pack (PACKS.md 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentKind {
    /// Behavior rules (RULES.md).
    Behavior,
    /// IOC lists (IOC-LISTS.md).
    Ioc,
    /// FIM watchlists (FIM-WATCHLISTS.md).
    Fim,
    /// YARA rules (P3.3.2).
    Yara,
}

impl ContentKind {
    /// Every kind, in the order of the specification.
    pub const ALL: [ContentKind; 4] = [Self::Behavior, Self::Ioc, Self::Fim, Self::Yara];

    /// The kind's name, which is also its directory in the pack root.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Behavior => "behavior",
            Self::Ioc => "ioc",
            Self::Fim => "fim",
            Self::Yara => "yara",
        }
    }

    /// The suffix of the kind's files.
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Behavior | Self::Fim => ".yaml",
            Self::Ioc => ".ioc.txt",
            Self::Yara => ".yar",
        }
    }

    /// The number of path components of the kind's files.
    pub const fn depth(self) -> usize {
        match self {
            Self::Behavior => 3,
            Self::Ioc | Self::Fim | Self::Yara => 2,
        }
    }

    /// The content format version this agent reads for the kind, if any
    /// (PACKS.md 4.2): the rule parser and the IOC list parser read 1, the
    /// watchlist format is 1 (its parser is P3.4.1), and YARA content is
    /// not read yet (P3.3.2 sets it).
    pub const fn supported_format(self) -> Option<u32> {
        match self {
            Self::Behavior | Self::Ioc | Self::Fim => Some(1),
            Self::Yara => None,
        }
    }

    /// The header key of the kind's format version.
    const fn format_key(self) -> &'static str {
        match self {
            Self::Behavior => "format_behavior",
            Self::Ioc => "format_ioc",
            Self::Fim => "format_fim",
            Self::Yara => "format_yara",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The header of a valid manifest (PACKS.md 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pack: Box<str>,
    channel: Option<Box<str>>,
    version: u64,
    min_agent: [u64; 3],
    created: Box<str>,
    formats: [Option<u32>; 4],
}

impl Manifest {
    /// The pack id.
    pub fn pack(&self) -> &str {
        &self.pack
    }

    /// The update channel, if the manifest names one.
    pub fn channel(&self) -> Option<&str> {
        self.channel.as_deref()
    }

    /// The pack version, at least 1.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The oldest agent version that reads the pack.
    pub const fn min_agent(&self) -> [u64; 3] {
        self.min_agent
    }

    /// `created`, `YYYY-MM-DD`; informational.
    pub fn created(&self) -> &str {
        &self.created
    }

    /// The format version of `kind`; `Some` exactly for the kinds the
    /// inventory lists.
    pub const fn format(&self, kind: ContentKind) -> Option<u32> {
        self.formats[kind.index()]
    }
}

/// The header keys, in the order of PACKS.md 4.1.
const KEYS: [&str; 9] = [
    "pack",
    "channel",
    "version",
    "min_agent",
    "created",
    "format_behavior",
    "format_ioc",
    "format_fim",
    "format_yara",
];

/// The keys every manifest has.
const REQUIRED: [&str; 4] = ["pack", "version", "min_agent", "created"];

/// A header value with its line and the column it starts at.
#[derive(Clone, Copy)]
struct Value<'m> {
    text: &'m str,
    line: usize,
    column: usize,
}

impl Value<'_> {
    fn position(self) -> Option<Position> {
        Some(Position::new(self.line, self.column))
    }
}

/// One well-formed inventory line.
#[derive(Debug)]
pub(crate) struct Item<'m> {
    pub(crate) line: usize,
    pub(crate) digest: [u8; 32],
    pub(crate) size: u64,
    pub(crate) size_column: usize,
    pub(crate) path: &'m str,
    pub(crate) path_column: usize,
    pub(crate) kind: ContentKind,
}

/// What the parser read: the manifest when the header is valid, the
/// well-formed inventory lines, and every path the inventory names.
pub(crate) struct Parsed<'m> {
    pub(crate) manifest: Option<Manifest>,
    pub(crate) items: Vec<Item<'m>>,
    pub(crate) listed: HashSet<&'m str>,
}

fn at(line: usize, column: usize) -> Option<Position> {
    Some(Position::new(line, column))
}

/// `#` directly followed by a lowercase ASCII letter.
fn is_header_line(line: &str) -> bool {
    matches!(line.as_bytes(), [b'#', c, ..] if c.is_ascii_lowercase())
}

/// Reads the manifest. Returns `None` after P001, P002 or P003, which make
/// the rest meaningless; every finding is in `diags`.
pub(crate) fn parse<'m>(
    bytes: &'m [u8],
    agent: AgentVersion,
    diags: &mut Diagnostics,
) -> Option<Parsed<'m>> {
    let text = check_bytes(bytes, diags)?;
    let mut lines = text.split('\n').enumerate().map(|(i, l)| (i + 1, l));

    // Line 1: the magic line.
    let first = lines.next().map_or("", |(_, l)| l);
    if first != MAGIC {
        match first.strip_prefix(MAGIC_PREFIX) {
            Some(version) if parse_decimal(version).is_some() => diags.push(
                Code::P003,
                MANIFEST_NAME,
                at(1, MAGIC_PREFIX.len() + 1),
                format!(
                    "manifest format version {} is not supported: this agent reads 1",
                    excerpt(version)
                ),
            ),
            _ => diags.push(
                Code::P002,
                MANIFEST_NAME,
                at(1, 1),
                format!(
                    "the first line {} is not `{MAGIC}`: not a pack manifest",
                    excerpt(first)
                ),
            ),
        }
        return None;
    }

    // The header: `#` and a lowercase letter, from line 2, contiguous.
    let mut lines = lines.peekable();
    let mut values: [Option<Value<'m>>; 9] = [None; 9];
    while let Some(&(number, line)) = lines.peek() {
        if !is_header_line(line) {
            break;
        }
        lines.next();
        read_header_line(number, line, &mut values, diags);
    }
    let get = |key: &str| KEYS.iter().position(|k| *k == key).and_then(|i| values[i]);
    let header_errors = diags.errors();
    let header = check_header(&get, agent, diags);

    // The inventory.
    let mut inventory = Inventory::default();
    for (number, line) in lines {
        if line.is_empty() || line == "#" || line.starts_with("# ") {
            continue;
        }
        if is_header_line(line) {
            diags.push(
                Code::P004,
                MANIFEST_NAME,
                at(number, 1),
                format!(
                    "header line {} after the header: the header is the block of `#key: value` lines from line 2",
                    excerpt(line)
                ),
            );
            continue;
        }
        if !inventory.line(number, line, diags) {
            break;
        }
    }
    if inventory.count == 0 {
        diags.push(
            Code::P010,
            MANIFEST_NAME,
            None,
            "no inventory line: a pack lists its content files".to_owned(),
        );
    }
    let formats = check_formats(&get, &inventory.first_of_kind, diags);

    let manifest = match header {
        Some((pack, version, min_agent, created)) if diags.errors() == header_errors => {
            Some(Manifest {
                pack: pack.into(),
                channel: get("channel").map(|v| v.text.into()),
                version,
                min_agent,
                created: created.into(),
                formats,
            })
        }
        _ => None,
    };
    Some(Parsed {
        manifest,
        items: inventory.items,
        listed: inventory.listed,
    })
}

/// The manifest's text if it passes P001: at most its size limit, every
/// line at most its length limit, only printable ASCII and LF.
fn check_bytes<'m>(bytes: &'m [u8], diags: &mut Diagnostics) -> Option<&'m str> {
    if bytes.len() > MANIFEST_MAX_BYTES {
        diags.push(
            Code::P001,
            MANIFEST_NAME,
            None,
            format!(
                "the manifest is {} bytes, over the limit {}",
                bytes.len(),
                Limit::ManifestSize.quoted()
            ),
        );
        return None;
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    for (index, line) in body.split(|&b| b == b'\n').enumerate() {
        if line.len() > LINE_MAX_BYTES {
            diags.push(
                Code::P001,
                MANIFEST_NAME,
                at(index + 1, LINE_MAX_BYTES + 1),
                format!(
                    "line is {} bytes, over the limit {}",
                    line.len(),
                    Limit::Line.quoted()
                ),
            );
            return None;
        }
        if let Some(column) = line.iter().position(|b| !(b' '..=b'~').contains(b)) {
            let byte = line.get(column).copied().unwrap_or_default();
            diags.push(
                Code::P001,
                MANIFEST_NAME,
                at(index + 1, column + 1),
                format!("byte 0x{byte:02x}: only printable ASCII and LF are allowed"),
            );
            return None;
        }
    }
    // Every byte is ASCII now.
    std::str::from_utf8(body).ok()
}

/// Reads one header line into `values`.
fn read_header_line<'m>(
    number: usize,
    line: &'m str,
    values: &mut [Option<Value<'m>>; 9],
    diags: &mut Diagnostics,
) {
    let body = line.get(1..).unwrap_or_default();
    let key_len = body
        .bytes()
        .position(|b| !b.is_ascii_lowercase() && b != b'_')
        .unwrap_or(body.len());
    let key = body.get(..key_len).unwrap_or_default();
    let value = body.get(key_len..).and_then(|r| r.strip_prefix(": "));
    let Some(value) = value.filter(|v| !v.is_empty() && !v.starts_with(' ') && !v.ends_with(' '))
    else {
        diags.push(
            Code::P004,
            MANIFEST_NAME,
            at(number, 1),
            format!(
                "malformed header line {}: expected `#key: value`",
                excerpt(line)
            ),
        );
        return;
    };
    let Some(slot) = KEYS
        .iter()
        .position(|k| *k == key)
        .and_then(|i| values.get_mut(i))
    else {
        diags.push(
            Code::P004,
            MANIFEST_NAME,
            at(number, 2),
            format!("unknown header key {}", excerpt(key)),
        );
        return;
    };
    if let Some(first) = slot {
        diags.push(
            Code::P004,
            MANIFEST_NAME,
            at(number, 2),
            format!(
                "duplicate header key `{key}` (first on line {})",
                first.line
            ),
        );
        return;
    }
    *slot = Some(Value {
        text: value,
        line: number,
        column: key_len + 4,
    });
}

/// Checks the header keys of PACKS.md 4.1 but the format versions:
/// P005, P006 and P009. Returns pack, version, `min_agent` and `created`
/// when all four are present and valid.
fn check_header<'m>(
    get: &impl Fn(&str) -> Option<Value<'m>>,
    agent: AgentVersion,
    diags: &mut Diagnostics,
) -> Option<(&'m str, u64, [u64; 3], &'m str)> {
    let missing: Vec<&str> = REQUIRED.into_iter().filter(|k| get(k).is_none()).collect();
    if !missing.is_empty() {
        diags.push(
            Code::P005,
            MANIFEST_NAME,
            at(1, 1),
            format!("required header keys missing: `{}`", missing.join("`, `")),
        );
    }
    let mut bad = |value: Value<'_>, what: &str| {
        diags.push(
            Code::P006,
            MANIFEST_NAME,
            value.position(),
            format!("{} is not {what}", excerpt(value.text)),
        );
    };
    let pack = get("pack").filter(|v| {
        let ok = is_pack_id(v.text);
        if !ok {
            bad(*v, "a pack id (`^[a-z][a-z0-9-]{0,31}$`)");
        }
        ok
    });
    if let Some(v) = get("channel")
        && !is_pack_id(v.text)
    {
        bad(v, "a channel (`^[a-z][a-z0-9-]{0,31}$`)");
    }
    let version = get("version").and_then(|v| {
        let version = parse_decimal(v.text).filter(|&n| n > 0);
        if version.is_none() {
            bad(v, "a pack version (an integer from 1, no leading zero)");
        }
        version
    });
    let created = get("created").filter(|v| {
        let ok = is_date(v.text);
        if !ok {
            bad(*v, "a date `YYYY-MM-DD`");
        }
        ok
    });
    let min_agent = get("min_agent").and_then(|v| {
        let core = parse_core(v.text);
        if core.is_none() {
            bad(v, "a version `MAJOR.MINOR.PATCH` without suffix");
        }
        core.map(|core| (core, v))
    });
    if let Some((core, v)) = min_agent
        && !agent.satisfies(core)
    {
        diags.push(
            Code::P009,
            MANIFEST_NAME,
            v.position(),
            format!(
                "the pack needs agent version {} or later; this agent is {agent}",
                v.text
            ),
        );
    }
    Some((
        pack?.text,
        version?,
        min_agent.map(|(core, _)| core)?,
        created?.text,
    ))
}

/// Checks the content format versions against the kinds the inventory
/// lists (P006, P007, P008). Returns the valid ones.
fn check_formats<'m>(
    get: &impl Fn(&str) -> Option<Value<'m>>,
    first_of_kind: &[Option<usize>; 4],
    diags: &mut Diagnostics,
) -> [Option<u32>; 4] {
    let mut formats = [None; 4];
    for kind in ContentKind::ALL {
        let key = kind.format_key();
        let name = kind.name();
        let listed = first_of_kind[kind.index()];
        let Some(value) = get(key) else {
            if let Some(line) = listed {
                diags.push(
                    Code::P007,
                    MANIFEST_NAME,
                    at(line, 1),
                    format!("the inventory lists `{name}` files but `{key}` is missing"),
                );
            }
            continue;
        };
        let Some(format) = parse_decimal(value.text)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
        else {
            diags.push(
                Code::P006,
                MANIFEST_NAME,
                value.position(),
                format!(
                    "{} is not a format version (an integer from 1)",
                    excerpt(value.text)
                ),
            );
            continue;
        };
        if listed.is_none() {
            diags.push(
                Code::P007,
                MANIFEST_NAME,
                at(value.line, 2),
                format!("`{key}` is given but the inventory lists no `{name}` file"),
            );
        } else if kind.supported_format() == Some(format) {
            formats[kind.index()] = Some(format);
        } else {
            let reads = kind
                .supported_format()
                .map_or_else(|| "none yet".to_owned(), |n| n.to_string());
            diags.push(
                Code::P008,
                MANIFEST_NAME,
                value.position(),
                format!("`{name}` format {format} is not supported: this agent reads {reads}"),
            );
        }
    }
    formats
}

/// `YYYY-MM-DD` with a month from 01 to 12 and a day from 01 to 31.
fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    let number = |range: std::ops::Range<usize>| {
        let digits = b.get(range)?;
        digits.iter().all(u8::is_ascii_digit).then(|| {
            digits
                .iter()
                .fold(0u32, |n, d| n * 10 + u32::from(d - b'0'))
        })
    };
    b.len() == 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && number(0..4).is_some()
        && number(5..7).is_some_and(|m| (1..=12).contains(&m))
        && number(8..10).is_some_and(|d| (1..=31).contains(&d))
}

/// The inventory as read so far.
#[derive(Default)]
struct Inventory<'m> {
    count: usize,
    items: Vec<Item<'m>>,
    listed: HashSet<&'m str>,
    previous: Option<&'m str>,
    total: u64,
    over_total: bool,
    first_of_kind: [Option<usize>; 4],
}

impl<'m> Inventory<'m> {
    /// Reads one inventory line. `false` stops reading the inventory
    /// (P018 for the file count).
    fn line(&mut self, number: usize, line: &'m str, diags: &mut Diagnostics) -> bool {
        self.count += 1;
        if self.count > FILES_MAX {
            diags.push(
                Code::P018,
                MANIFEST_NAME,
                at(number, 1),
                format!(
                    "more than {FILES_MAX} files, over the limit {}",
                    Limit::Files.quoted()
                ),
            );
            return false;
        }
        let mut parts = line.splitn(3, ' ');
        let digest_text = parts.next().unwrap_or_default();
        let (Some(size_text), Some(path)) = (parts.next(), parts.next()) else {
            diags.push(
                Code::P010,
                MANIFEST_NAME,
                at(number, 1),
                format!(
                    "inventory line {} is not `<sha256> <size> <path>`",
                    excerpt(line)
                ),
            );
            return true;
        };
        let size_column = digest_text.len() + 2;
        let path_column = size_column + size_text.len() + 1;

        let digest = parse_digest(digest_text);
        if digest.is_none() {
            diags.push(
                Code::P010,
                MANIFEST_NAME,
                at(number, 1),
                format!(
                    "digest {} is not 64 lowercase hex digits",
                    excerpt(digest_text)
                ),
            );
        }
        let size = parse_decimal(size_text);
        match size {
            None => diags.push(
                Code::P010,
                MANIFEST_NAME,
                at(number, size_column),
                format!("size {} is not a decimal byte count", excerpt(size_text)),
            ),
            Some(size) if size > CONTENT_FILE_MAX_BYTES => diags.push(
                Code::P018,
                MANIFEST_NAME,
                at(number, size_column),
                format!(
                    "file is {size} bytes, over the limit {}",
                    Limit::ContentFile.quoted()
                ),
            ),
            Some(_) => {}
        }
        self.total = self.total.saturating_add(size.unwrap_or_default());
        if self.total > PACK_MAX_BYTES && !self.over_total {
            self.over_total = true;
            diags.push(
                Code::P018,
                MANIFEST_NAME,
                at(number, size_column),
                format!(
                    "the listed files reach {} bytes here, over the limit {}",
                    self.total,
                    Limit::PackSize.quoted()
                ),
            );
        }

        let kind = match check_path(path) {
            Ok(kind) => Some(kind),
            Err(message) => {
                diags.push(
                    Code::P011,
                    MANIFEST_NAME,
                    at(number, path_column),
                    format!("path {}: {message}", excerpt(path)),
                );
                None
            }
        };
        if !self.listed.insert(path) {
            diags.push(
                Code::P012,
                MANIFEST_NAME,
                at(number, path_column),
                format!("path {} is listed twice", excerpt(path)),
            );
        } else if let Some(previous) = self.previous
            && path < previous
        {
            diags.push(
                Code::P013,
                MANIFEST_NAME,
                at(number, path_column),
                format!(
                    "path {} sorts before {} on the line above: sort the inventory by path in byte order",
                    excerpt(path),
                    excerpt(previous)
                ),
            );
        }
        self.previous = Some(path);

        if let Some(kind) = kind {
            self.first_of_kind[kind.index()].get_or_insert(number);
        }
        if let (Some(digest), Some(size), Some(kind)) = (digest, size, kind) {
            self.items.push(Item {
                line: number,
                digest,
                size,
                size_column,
                path,
                path_column,
                kind,
            });
        }
        true
    }
}

/// 64 lowercase hex digits.
fn parse_digest(text: &str) -> Option<[u8; 32]> {
    let lower = text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !lower {
        return None;
    }
    text.parse::<antimalware_common::Sha256>()
        .ok()
        .map(|d| *d.as_bytes())
}

/// The kind of an inventory path, or why it is not one (PACKS.md 5.2).
fn check_path(path: &str) -> Result<ContentKind, String> {
    if path.len() > PATH_MAX_BYTES {
        return Err(format!(
            "{} bytes, over the limit {}",
            path.len(),
            Limit::Path.quoted()
        ));
    }
    let mut depth = 0;
    for part in path.split('/') {
        depth += 1;
        if part.is_empty() {
            return Err("empty component: a leading, trailing or double `/`".to_owned());
        }
        if part.starts_with('.') {
            return Err("a component starting with `.` (`.`, `..` or hidden)".to_owned());
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return Err("a character other than `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`".to_owned());
        }
    }
    let first = path.split('/').next().unwrap_or_default();
    let Some(kind) = ContentKind::ALL.into_iter().find(|k| k.name() == first) else {
        return Err("not in a kind directory: `behavior/`, `ioc/`, `fim/` or `yara/`".to_owned());
    };
    if depth != kind.depth() {
        return Err(format!(
            "a `{}` file has {} path components",
            kind.name(),
            kind.depth()
        ));
    }
    let name = path.rsplit('/').next().unwrap_or_default();
    if name.len() <= kind.suffix().len() || !name.ends_with(kind.suffix()) {
        return Err(format!(
            "a `{}` file name ends in `{}`",
            kind.name(),
            kind.suffix()
        ));
    }
    Ok(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_need_real_months_and_days() {
        for good in ["2026-12-13", "0000-01-01", "9999-12-31"] {
            assert!(is_date(good), "{good}");
        }
        for bad in [
            "2026-13-01",
            "2026-00-10",
            "2026-01-00",
            "2026-01-32",
            "2026-1-01",
            "2026/01/01",
            "2026-01-011",
            "202a-01-01",
            "2026-01-0x",
            "",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn paths_follow_the_kind_rules() {
        assert_eq!(
            check_path("behavior/execution/LNX-EXEC-0001.yaml"),
            Ok(ContentKind::Behavior)
        );
        assert_eq!(check_path("ioc/a.ioc.txt"), Ok(ContentKind::Ioc));
        assert_eq!(check_path("fim/system.yaml"), Ok(ContentKind::Fim));
        assert_eq!(check_path("yara/x.yar"), Ok(ContentKind::Yara));
        for bad in [
            "/fim/a.yaml",
            "fim//a.yaml",
            "fim/a.yaml/",
            "fim/../a.yaml",
            "fim/./a.yaml",
            "fim/.a.yaml",
            "fim/a b.yaml",
            "fim/\u{e9}.yaml",
            "other/a.yaml",
            "fim/a.txt",
            "fim/.yaml",
            "fim/sub/a.yaml",
            "behavior/a.yaml",
            "behavior/x/y/a.yaml",
            "ioc/a.yaml",
            "a.yaml",
            "",
        ] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
        let long = format!("fim/{}.yaml", "a".repeat(PATH_MAX_BYTES - 9));
        assert_eq!(long.len(), PATH_MAX_BYTES);
        assert_eq!(check_path(&long), Ok(ContentKind::Fim));
        let longer = format!("fim/{}.yaml", "a".repeat(PATH_MAX_BYTES - 8));
        assert!(check_path(&longer).is_err());
    }

    #[test]
    fn digests_are_lowercase_hex() {
        let hex = "0123456789abcdef".repeat(4);
        assert_eq!(parse_digest(&hex).map(|d| d[0]), Some(0x01));
        assert!(parse_digest(&hex.to_uppercase()).is_none());
        assert!(parse_digest(&hex[1..]).is_none());
        assert!(parse_digest(&format!("{hex}0")).is_none());
        assert!(parse_digest(&format!("g{}", &hex[1..])).is_none());
    }
}
