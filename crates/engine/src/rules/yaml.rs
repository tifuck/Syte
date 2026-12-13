//! The YAML subset of RULES.md 2.1: reads a rule file as a stream of
//! events (saphyr-parser) and builds a small tree of mappings, sequences
//! and scalar texts with their positions, rejecting every forbidden feature
//! on the way.
//!
//! Nothing here types a value: scalars stay text, and the schema
//! (`parse.rs`) decides what a scalar means. Aliases are never expanded;
//! anchors, aliases, tags, merge keys, directives, complex keys, null
//! values and duplicate keys are errors, as are scalars over
//! [`SCALAR_MAX_BYTES`] and nesting over [`NESTING_MAX`].
//!
//! Bounds: the caller checks the file size first. saphyr-parser parses with
//! an explicit state stack, not recursion, and caps flow nesting itself;
//! this reader stops at the first collection deeper than [`NESTING_MAX`],
//! so a deep input costs time linear in the bytes read up to that point.
//! The tree holds at most the file's text plus a node per event.

use std::collections::HashSet;

use saphyr_parser::{Event, Marker, Parser, ScalarStyle, Span};

use crate::rules::diag::{Code, Diagnostics, Position, escape, excerpt};
use crate::rules::limits::{
    EXCERPT_MAX_BYTES, FILE_MAX_BYTES, Limit, NESTING_MAX, SCALAR_MAX_BYTES,
};

/// A YAML node with the position of its first character.
#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) pos: Position,
    pub(crate) value: Value,
}

#[derive(Debug)]
pub(crate) enum Value {
    /// A scalar's text; `plain` is false for quoted and block scalars.
    Scalar {
        text: String,
        plain: bool,
    },
    Seq(Vec<Node>),
    Map(Vec<Entry>),
}

/// One mapping entry. Keys are scalars; their text is unique in the map.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) key: String,
    pub(crate) key_pos: Position,
    pub(crate) value: Node,
}

impl Node {
    pub(crate) fn kind_name(&self) -> &'static str {
        match self.value {
            Value::Scalar { .. } => "a scalar",
            Value::Seq(_) => "a list",
            Value::Map(_) => "a map",
        }
    }
}

/// One document of a file. `root` is `None` when the document is empty.
/// A document is only returned when no error was found in it.
#[derive(Debug)]
pub(crate) struct Document {
    pub(crate) pos: Position,
    pub(crate) root: Option<Node>,
}

/// Checks the bytes of a file (R001) and reads its documents, at most
/// `max_documents` of them (R005 beyond). Returns the documents without
/// errors; every error is in `diags`.
pub(crate) fn read(bytes: &[u8], max_documents: usize, diags: &mut Diagnostics) -> Vec<Document> {
    let Some(text) = check_bytes(bytes, diags) else {
        return Vec::new();
    };
    Reader::new(text, max_documents, diags).run()
}

/// The text of a file that passes R001: at most [`FILE_MAX_BYTES`], UTF-8,
/// no byte order mark, no control character but tab, LF and CR.
fn check_bytes<'a>(bytes: &'a [u8], diags: &mut Diagnostics) -> Option<&'a str> {
    if bytes.len() > FILE_MAX_BYTES {
        diags.push(
            Code::R001,
            None,
            None,
            "",
            format!(
                "file is {} bytes, over the limit `{}` ({})",
                bytes.len(),
                Limit::FileSize.name(),
                Limit::FileSize.value()
            ),
        );
        return None;
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            let at = err.valid_up_to();
            diags.push(
                Code::R001,
                Some(position_of(bytes, at)),
                None,
                "",
                "file is not valid UTF-8".to_owned(),
            );
            return None;
        }
    };
    for (at, c) in text.char_indices() {
        let what = match c {
            '\u{feff}' => "a byte order mark",
            '\t' | '\n' | '\r' => continue,
            '\0'..='\u{1f}' => "a control character",
            _ => continue,
        };
        diags.push(
            Code::R001,
            Some(position_of(bytes, at)),
            None,
            "",
            format!("file contains {what} ({})", escape(&c.to_string(), 8)),
        );
        return None;
    }
    Some(text)
}

/// The line and column of byte `at`, counting LF as the line end and
/// columns in characters (continuation bytes are not counted).
fn position_of(bytes: &[u8], at: usize) -> Position {
    let before = bytes.get(..at).unwrap_or(bytes);
    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
    let start = before
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |nl| nl + 1);
    let column = before
        .get(start..)
        .unwrap_or_default()
        .iter()
        .filter(|&&b| b & 0xc0 != 0x80)
        .count()
        + 1;
    Position::new(line, column)
}

fn pos(marker: &Marker) -> Position {
    Position::new(marker.line(), marker.col() + 1)
}

/// An open collection.
enum Frame {
    Seq {
        pos: Position,
        items: Vec<Node>,
    },
    Map {
        pos: Position,
        entries: Vec<Entry>,
        /// The key read and waiting for its value: its text (`None` when
        /// the key was not a scalar, already reported) and position.
        key: Option<(Option<String>, Position)>,
    },
}

struct Reader<'a> {
    text: &'a str,
    /// Byte offset of each character, when the text is not ASCII (saphyr
    /// markers count characters).
    char_offsets: Option<Vec<usize>>,
    max_documents: usize,
    diags: &'a mut Diagnostics,
    documents: Vec<Document>,
    stack: Vec<Frame>,
    /// The document being read: its position, its root once complete, and
    /// the error count when it started.
    current: Option<(Position, Option<Node>, usize)>,
    count: usize,
    /// The end of the last event: text between it and the next event holds
    /// no node, only indicators, whitespace and comments.
    last_end: Marker,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, max_documents: usize, diags: &'a mut Diagnostics) -> Self {
        let char_offsets =
            (!text.is_ascii()).then(|| text.char_indices().map(|(i, _)| i).collect());
        Self {
            text,
            char_offsets,
            max_documents,
            diags,
            documents: Vec::new(),
            stack: Vec::new(),
            current: None,
            count: 0,
            last_end: Marker::new(0, 1, 0),
        }
    }

    fn error(&mut self, code: Code, at: Option<Position>, message: String) {
        self.diags.push(code, at, None, "", message);
    }

    fn run(mut self) -> Vec<Document> {
        let mut parser = Parser::new_from_str(self.text);
        loop {
            let (event, span) = match parser.next_event() {
                None => break,
                Some(Ok(next)) => next,
                Some(Err(err)) => {
                    let message = format!(
                        "YAML syntax error: {}",
                        escape(err.info(), EXCERPT_MAX_BYTES)
                    );
                    self.error(Code::R002, Some(pos(err.marker())), message);
                    break;
                }
            };
            if !self.event(event, span) {
                break;
            }
            if span.end.index() > self.last_end.index() {
                self.last_end = span.end;
            }
        }
        if self.count == 0 && self.diags.errors() == 0 {
            self.error(
                Code::R006,
                Some(Position::new(1, 1)),
                "file holds no document".to_owned(),
            );
        }
        self.documents
    }

    /// Handles one event; `false` stops reading the file.
    fn event(&mut self, event: Event<'_>, span: Span) -> bool {
        let at = pos(&span.start);
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => true,
            Event::DocumentStart(_) => {
                let errors = self.diags.errors();
                self.check_directives(span.start);
                self.count += 1;
                if self.count > self.max_documents {
                    let message = format!(
                        "more than {} documents in this file, over the limit `{}` ({})",
                        self.max_documents,
                        Limit::DocumentsPerFile.name(),
                        Limit::DocumentsPerFile.value()
                    );
                    self.error(Code::R005, Some(at), message);
                    return false;
                }
                self.current = Some((at, None, errors));
                true
            }
            Event::DocumentEnd => {
                if let Some((doc_pos, root, errors)) = self.current.take()
                    && self.diags.errors() == errors
                {
                    self.documents.push(Document { pos: doc_pos, root });
                }
                true
            }
            Event::Alias(_) => {
                self.error(
                    Code::R003,
                    Some(at),
                    "aliases (`*name`) are not allowed".to_owned(),
                );
                self.complete(Node {
                    pos: at,
                    value: Value::Scalar {
                        text: String::new(),
                        plain: false,
                    },
                });
                true
            }
            Event::Scalar(text, style, anchor, tag) => {
                self.check_properties(at, anchor, tag.is_some());
                let plain = style == ScalarStyle::Plain;
                let is_key = matches!(self.stack.last(), Some(Frame::Map { key: None, .. }));
                let mut text = text.into_owned();
                if text.len() > SCALAR_MAX_BYTES {
                    let message = format!(
                        "scalar of {} bytes, over the limit `{}` ({})",
                        text.len(),
                        Limit::ScalarLength.name(),
                        Limit::ScalarLength.value()
                    );
                    self.error(Code::R005, Some(at), message);
                    text = String::new();
                } else if plain && matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL") {
                    if self.stack.is_empty() && text.is_empty() {
                        self.error(Code::R006, Some(at), "empty document".to_owned());
                    } else {
                        let message = if text.is_empty() {
                            "empty value: null values are not allowed".to_owned()
                        } else {
                            format!("null value {} is not allowed", excerpt(&text))
                        };
                        self.error(Code::R003, Some(at), message);
                    }
                } else if is_key && plain && text == "<<" {
                    self.error(
                        Code::R003,
                        Some(at),
                        "merge keys (`<<`) are not allowed".to_owned(),
                    );
                }
                if is_key {
                    self.check_explicit_key(span.start, at);
                }
                self.complete(Node {
                    pos: at,
                    value: Value::Scalar { text, plain },
                });
                true
            }
            Event::SequenceStart(anchor, ref tag) | Event::MappingStart(anchor, ref tag) => {
                self.check_properties(at, anchor, tag.is_some());
                if matches!(self.stack.last(), Some(Frame::Map { key: None, .. })) {
                    self.error(
                        Code::R003,
                        Some(at),
                        "complex keys are not allowed: a key must be a scalar".to_owned(),
                    );
                } else if self.slice(span.start, span.end).contains('?') {
                    // A single-pair mapping in a flow sequence starts at its `?`.
                    self.error(
                        Code::R003,
                        Some(at),
                        "complex keys (`? `) are not allowed".to_owned(),
                    );
                }
                if self.stack.len() >= NESTING_MAX {
                    let message = format!(
                        "collections nested more than {NESTING_MAX} deep, over the limit `{}` ({})",
                        Limit::Nesting.name(),
                        Limit::Nesting.value()
                    );
                    self.error(Code::R005, Some(at), message);
                    return false;
                }
                self.stack
                    .push(if matches!(event, Event::SequenceStart(..)) {
                        Frame::Seq {
                            pos: at,
                            items: Vec::new(),
                        }
                    } else {
                        Frame::Map {
                            pos: at,
                            entries: Vec::new(),
                            key: None,
                        }
                    });
                true
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let node = match self.stack.pop() {
                    Some(Frame::Seq { pos, items }) => Node {
                        pos,
                        value: Value::Seq(items),
                    },
                    Some(Frame::Map { pos, entries, .. }) => {
                        self.check_duplicates(&entries);
                        Node {
                            pos,
                            value: Value::Map(entries),
                        }
                    }
                    // The parser balances starts and ends; stop if not.
                    None => return false,
                };
                self.complete(node);
                true
            }
        }
    }

    fn check_properties(&mut self, at: Position, anchor: usize, tagged: bool) {
        if anchor != 0 {
            self.error(
                Code::R003,
                Some(at),
                "anchors (`&name`) are not allowed".to_owned(),
            );
        }
        if tagged {
            self.error(
                Code::R003,
                Some(at),
                "tags (`!...`) are not allowed".to_owned(),
            );
        }
    }

    /// Adds a complete node to the open collection or the document.
    fn complete(&mut self, node: Node) {
        match self.stack.last_mut() {
            None => {
                if let Some((_, root, _)) = &mut self.current {
                    *root = match node.value {
                        Value::Scalar { ref text, plain } if plain && text.is_empty() => None,
                        _ => Some(node),
                    };
                }
            }
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map { entries, key, .. }) => match key.take() {
                None => {
                    let text = match node.value {
                        Value::Scalar { text, .. } => Some(text),
                        _ => None,
                    };
                    *key = Some((text, node.pos));
                }
                Some((Some(text), key_pos)) => entries.push(Entry {
                    key: text,
                    key_pos,
                    value: node,
                }),
                Some((None, _)) => {}
            },
        }
    }

    fn check_duplicates(&mut self, entries: &[Entry]) {
        let mut seen = HashSet::with_capacity(entries.len());
        let mut duplicates = Vec::new();
        for entry in entries {
            if !seen.insert(entry.key.as_str()) {
                duplicates.push((entry.key_pos, excerpt(&entry.key)));
            }
        }
        for (at, key) in duplicates {
            self.error(Code::R004, Some(at), format!("duplicate key {key}"));
        }
    }

    /// The text between the end of the last event and `to`: indicators,
    /// whitespace and comments only.
    fn gap(&self, to: Marker) -> &'a str {
        self.slice(self.last_end, to)
    }

    /// The text from `from` to `to`.
    fn slice(&self, from: Marker, to: Marker) -> &'a str {
        let byte = |index: usize| match &self.char_offsets {
            None => index.min(self.text.len()),
            Some(offsets) => offsets.get(index).copied().unwrap_or(self.text.len()),
        };
        self.text
            .get(byte(from.index())..byte(to.index()))
            .unwrap_or_default()
    }

    /// The gap's lines with comments removed, each with its line number
    /// and whether it starts at column 1.
    fn gap_lines(&self, to: Marker) -> impl Iterator<Item = (usize, bool, &'a str)> {
        let first_line = self.last_end.line();
        let first_at_start = self.last_end.col() == 0;
        self.gap(to).split('\n').enumerate().map(move |(i, line)| {
            let code = line.split('#').next().unwrap_or_default();
            (first_line + i, i > 0 || first_at_start, code)
        })
    }

    /// A `?` before a key is the explicit (complex) key indicator.
    fn check_explicit_key(&mut self, start: Marker, at: Position) {
        if self.gap_lines(start).any(|(_, _, code)| code.contains('?')) {
            self.error(
                Code::R003,
                Some(at),
                "complex keys (`? `) are not allowed".to_owned(),
            );
        }
    }

    /// A line starting with `%` before a document start is a directive.
    fn check_directives(&mut self, start: Marker) {
        let found: Vec<usize> = self
            .gap_lines(start)
            .filter(|&(_, at_start, code)| at_start && code.starts_with('%'))
            .map(|(line, _, _)| line)
            .collect();
        for line in found {
            self.error(
                Code::R003,
                Some(Position::new(line, 1)),
                "directives (`%YAML`, `%TAG`) are not allowed".to_owned(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::diag::Diagnostic;

    fn read_str(text: &str) -> (Vec<Document>, Vec<Diagnostic>) {
        let mut diags = Diagnostics::new("t.rules.yaml");
        let read = read(text.as_bytes(), 256, &mut diags);
        (read, diags.into_parts().0)
    }

    fn codes(text: &str) -> Vec<(Code, u32, u32)> {
        read_str(text)
            .1
            .iter()
            .map(|d| {
                let p = d.position().unwrap_or(Position::new(0, 0));
                (d.code(), p.line(), p.column())
            })
            .collect()
    }

    #[test]
    fn reads_the_allowed_subset() {
        let (read, diags) = read_str(concat!(
            "# comment\n",
            "a: plain\n",
            "b: 'single'\n",
            "c: \"double\"\n",
            "d: |\n  literal\n",
            "e: >\n  folded\n",
            "f: [x, y]\n",
            "g: {glob: \"/tmp/**\"}\n",
            "h:\n  - 1\n  - k: v\n",
            "...\n",
            "---\n",
            "z: 1\n",
        ));
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(read.len(), 2);
        let Some(Node {
            value: Value::Map(entries),
            ..
        }) = &read[0].root
        else {
            panic!("not a map");
        };
        let keys: Vec<_> = entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["a", "b", "c", "d", "e", "f", "g", "h"]);
        assert_eq!(entries[1].key_pos, Position::new(3, 1));
        assert_eq!(entries[1].value.pos, Position::new(3, 4));
        match &entries[3].value.value {
            Value::Scalar { text, plain } => {
                assert_eq!((text.as_str(), *plain), ("literal\n", false))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejects_forbidden_features() {
        for (text, line, column) in [
            ("a: &x 1\n", 1, 4),
            ("a: &x 1\nb: *x\n", 2, 4),
            ("a: !!str 1\n", 1, 4),
            ("a: !foo 1\n", 1, 4),
            ("a: ! 1\n", 1, 4),
            ("a: !<tag:yaml.org,2002:str> 1\n", 1, 4),
            ("<<: {a: 1}\n", 1, 1),
            ("%YAML 1.2\n---\na: 1\n", 1, 1),
            ("%TAG !e! tag:example.com,2000:\n---\na: 1\n", 1, 1),
            ("? a\n: 1\n", 1, 3),
            ("b: 1\n? a\n: 1\n", 2, 3),
            ("x:\n  ?   # c\n    a\n  : 1\n", 3, 5),
            ("{? a : 1}\n", 1, 4),
            ("[? a : 1]\n", 1, 2),
            ("? [a]\n: 1\n", 1, 3),
            ("{[a]: 1}\n", 1, 2),
            ("a:\n", 1, 2),
            ("a: ~\n", 1, 4),
            ("a: null\n", 1, 4),
            ("a: NULL\n", 1, 4),
            ("a: [1, null]\n", 1, 8),
            ("~: 1\n", 1, 1),
        ] {
            let found = codes(text);
            assert!(
                found.contains(&(Code::R003, line, column)),
                "{text:?}: {found:?}"
            );
            assert!(read_str(text).0.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn forbidden_features_are_found_in_every_position() {
        // Anchors and tags on collections, keys and list items; aliases as
        // keys; nulls in lists and flow maps; merge keys inside lists.
        for (text, expected) in [
            ("a: &x [1]\n", vec![(1, 4)]),
            ("a: &x {b: 1}\n", vec![(1, 4)]),
            ("a: !!seq [1]\n", vec![(1, 4)]),
            ("a: !!map\n  b: 1\n", vec![(1, 4)]),
            ("a:\n  &x b: 1\n", vec![(2, 3)]),
            ("&x a: 1\n", vec![(1, 1)]),
            ("!!str a: 1\n", vec![(1, 1)]),
            ("a: &x 1\n*x : 2\n", vec![(1, 4), (2, 1)]),
            ("a:\n  - &x 1\n", vec![(2, 5)]),
            ("a:\n  - !t 1\n", vec![(2, 5)]),
            ("- \n- a\n", vec![(1, 3)]),
            ("{a, b: 1}\n", vec![(1, 3)]),
            ("a: [~]\n", vec![(1, 5)]),
            ("a: {b: null}\n", vec![(1, 8)]),
            ("- - ~\n", vec![(1, 5)]),
            ("- <<: {a: 1}\n", vec![(1, 3)]),
            ("a: &x {b: 1}\nc:\n  <<: *x\n", vec![(1, 4), (3, 3), (3, 7)]),
            ("a: {? [x] : 1}\n", vec![(1, 7)]),
        ] {
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(line, column)| (Code::R003, line, column))
                .collect();
            assert_eq!(codes(text), expected, "{text:?}");
            assert!(read_str(text).0.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn quoted_nulls_and_merge_keys_are_text() {
        let (read, diags) = read_str("a: \"null\"\n'<<': '~'\nb: '' \n");
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(read.len(), 1);
    }

    #[test]
    fn question_marks_in_values_are_not_keys() {
        let (read, diags) = read_str("a: what?\nb: \"? x\"\nc: [?x]\n# ? comment\nd: 1 # ?\n");
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(read.len(), 1);
    }

    #[test]
    fn directives_are_found_on_any_line_before_a_document() {
        assert_eq!(codes("# c\n%YAML 1.2\n---\na: 1\n"), [(Code::R003, 2, 1)]);
        assert_eq!(
            codes("a: 1\n...\n%YAML 1.2\n---\nb: 1\n"),
            [(Code::R003, 3, 1)]
        );
    }

    #[test]
    fn percent_inside_scalars_is_not_a_directive() {
        let (read, diags) = read_str("a: \"x\n  %y\"\nb: |\n  %z\nc: |\n\n  %w\n");
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(read.len(), 1);
    }

    #[test]
    fn rejects_duplicate_keys_at_any_level() {
        assert_eq!(codes("a: 1\nb: 2\na: 3\n"), [(Code::R004, 3, 1)]);
        assert_eq!(codes("m:\n  x: 1\n  x: 2\n"), [(Code::R004, 3, 3)]);
        assert_eq!(codes("m: {x: 1, x: 2}\n"), [(Code::R004, 1, 11)]);
        // Same text, different style: still the same key.
        assert_eq!(codes("a: 1\n'a': 2\n"), [(Code::R004, 2, 1)]);
    }

    #[test]
    fn rejects_bad_bytes() {
        assert_eq!(codes("\u{feff}a: 1\n"), [(Code::R001, 1, 1)]);
        assert_eq!(codes("a: 1\nb: \u{feff}\n"), [(Code::R001, 2, 4)]);
        assert_eq!(codes("a: 1\nb: x\0\n"), [(Code::R001, 2, 5)]);
        assert_eq!(codes("a: \u{1b}[31m\n"), [(Code::R001, 1, 4)]);
        let mut diags = Diagnostics::new("t");
        assert!(read(b"a: 1\nb: \xff\n", 256, &mut diags).is_empty());
        let (list, _) = diags.into_parts();
        assert_eq!(list[0].code(), Code::R001);
        assert_eq!(list[0].position(), Some(Position::new(2, 4)));
    }

    #[test]
    fn accepts_crlf_and_tabs_in_scalars() {
        let (read, diags) = read_str("a: 1\r\nb: \"x\ty\"\r\n");
        assert!(diags.is_empty(), "{diags:?}");
        assert_eq!(read.len(), 1);
    }

    #[test]
    fn positions_count_characters() {
        assert_eq!(codes("\u{e9}: x\0\n"), [(Code::R001, 1, 5)]);
        assert_eq!(codes("\u{e9}: 1\nb: &x 2\n"), [(Code::R003, 2, 4)]);
        assert_eq!(codes("\u{e9}\u{e9}: &x 2\n"), [(Code::R003, 1, 5)]);
    }

    #[test]
    fn rejects_empty_documents() {
        assert_eq!(codes(""), [(Code::R006, 1, 1)]);
        assert_eq!(codes("# only a comment\n"), [(Code::R006, 1, 1)]);
        assert_eq!(codes("---\n...\n"), [(Code::R006, 2, 1)]);
        assert_eq!(codes("a: 1\n---\n---\nb: 1\n"), [(Code::R006, 3, 1)]);
    }

    #[test]
    fn syntax_errors_stop_the_file() {
        let found = codes("a: [1, 2\nb: 3\n");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Code::R002);
    }

    #[test]
    fn nesting_limit() {
        let ok = format!("{}1{}", "[".repeat(NESTING_MAX), "]".repeat(NESTING_MAX));
        assert!(codes(&ok).is_empty());
        let deep = format!(
            "{}1{}",
            "[".repeat(NESTING_MAX + 1),
            "]".repeat(NESTING_MAX + 1)
        );
        let found = read_str(&deep).1;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].code(), Code::R005);
        assert!(found[0].message().contains("Collection nesting"));
        let block: String = (0..=NESTING_MAX)
            .map(|i| format!("{}k:\n", "  ".repeat(i)))
            .collect();
        assert_eq!(
            codes(&format!("{block}{}v\n", "  ".repeat(NESTING_MAX + 1)))[0].0,
            Code::R005
        );
    }

    #[test]
    fn scalar_limit() {
        let ok = format!("a: {}\n", "x".repeat(SCALAR_MAX_BYTES));
        assert!(codes(&ok).is_empty());
        let long = format!("a: {}\n", "x".repeat(SCALAR_MAX_BYTES + 1));
        let found = read_str(&long).1;
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].code(), found[0].position()),
            (Code::R005, Some(Position::new(1, 4)))
        );
        assert!(found[0].message().contains("Scalar length"));
    }

    #[test]
    fn document_limit() {
        let docs = |n: usize| (0..n).map(|i| format!("---\na: {i}\n")).collect::<String>();
        let mut diags = Diagnostics::new("t");
        assert_eq!(read(docs(3).as_bytes(), 3, &mut diags).len(), 3);
        assert_eq!(diags.errors(), 0);
        read(docs(4).as_bytes(), 3, &mut diags);
        assert_eq!(diags.errors(), 1);
        let (list, _) = diags.into_parts();
        assert_eq!(list[0].code(), Code::R005);
        assert_eq!(list[0].position(), Some(Position::new(7, 1)));
        assert!(list[0].message().contains("Documents per file"));
    }

    #[test]
    fn file_size_limit() {
        let mut diags = Diagnostics::new("t");
        let mut text = "a: 1\n".to_owned();
        text.push_str(&" ".repeat(FILE_MAX_BYTES - text.len()));
        assert_eq!(read(text.as_bytes(), 1, &mut diags).len(), 1);
        text.push(' ');
        assert!(read(text.as_bytes(), 1, &mut diags).is_empty());
        let (list, _) = diags.into_parts();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].code(), list[0].position()), (Code::R001, None));
        assert!(list[0].message().contains("Rule file size"));
    }
}
