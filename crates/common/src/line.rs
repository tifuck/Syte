//! JSON lines framing: one bounded message per line.
//!
//! This module does no I/O. The agent and its clients read and write the
//! socket; they hand this module bytes and get bytes back.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::error::Category;
use serde_json::ser::Formatter;

use crate::limits::LINE_MAX_BYTES;
use crate::{Event, EventKind, LineError, RequestId};

/// The version of the event and control-message schema.
///
/// Every line carries it as `v`, so each line is self-describing: a JSON
/// lines file can hold lines written before and after an agent upgrade,
/// and a client learns the agent's version from any line it reads. The line
/// header (`v`, `id`, `type`, `body`) and the framing stay the same in
/// every version, so a reader can always find `v` and `id` and answer.
///
/// Reader rule: a reader decodes the versions it was built for, today only
/// this one. A line with any other `v`, lower (an older writer) or higher
/// (a newer writer), is [`LineError::UnsupportedVersion`] with the version
/// found; the reader never guesses. On the control socket the agent
/// answers `unsupported_version` and a client reports the mismatch; a
/// file reader skips and counts the line. A reader that must read older
/// files later keeps a decoder per older version it supports.
///
/// Additive changes keep the version; readers built for it cope:
///
/// - a new optional field: readers of events, responses and stream lines
///   ignore unknown fields;
/// - a new event kind or a new value of a closed enum: readers skip and
///   count that one event ([`Decoded::Skipped`]);
/// - a new value of an open enum, error code or end reason: kept as
///   `Other`;
/// - a new line type: readers skip and count the line;
/// - a new request type: an older agent answers `unknown_request`;
/// - a new optional request field: an older agent answers
///   `invalid_request` (request bodies reject unknown fields), and the
///   client may retry without it;
/// - a higher limit for a value readers truncate (`Text`, `List`).
///
/// Breaking changes bump it: removing or renaming a field, type, kind or
/// value; changing a field's type, unit or meaning; making a field required
/// or adding a required one; any other change of a limit.
pub const SCHEMA_VERSION: u32 = 1;

/// Writes compact JSON like serde_json's default formatter, but also escapes
/// U+0085 (next line), U+2028 (line separator) and U+2029 (paragraph
/// separator), which some line readers treat as line breaks. serde_json
/// already escapes every control character below U+0020, including `\n` and
/// `\r`, so an encoded message never contains a line break.
struct LineFormatter;

impl Formatter for LineFormatter {
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut rest = fragment;
        while let Some(at) = rest.find(['\u{85}', '\u{2028}', '\u{2029}']) {
            let (head, tail) = rest.split_at(at);
            writer.write_all(head.as_bytes())?;
            let Some(c) = tail.chars().next() else {
                break;
            };
            write!(writer, "\\u{:04x}", u32::from(c))?;
            rest = tail.get(c.len_utf8()..).unwrap_or_default();
        }
        writer.write_all(rest.as_bytes())
    }
}

/// Encodes `value` as one line: compact JSON, then `\n`. Fails with
/// [`LineError::TooLong`] if the JSON is longer than `max` bytes, so a
/// writer never sends a line its reader must reject.
pub(crate) fn encode<T: Serialize + ?Sized>(value: &T, max: usize) -> Result<Vec<u8>, LineError> {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, LineFormatter);
    value
        .serialize(&mut serializer)
        .map_err(|_| LineError::InvalidBody)?;
    if out.len() > max {
        return Err(LineError::TooLong);
    }
    out.push(b'\n');
    Ok(out)
}

/// The checks every line passes before JSON parsing: at most `max` bytes,
/// valid UTF-8, not blank.
pub(crate) fn check_line(line: &[u8], max: usize) -> Result<&str, LineError> {
    if line.len() > max {
        return Err(LineError::TooLong);
    }
    let text = std::str::from_utf8(line).map_err(|_| LineError::InvalidUtf8)?;
    if text.trim_ascii().is_empty() {
        return Err(LineError::Empty);
    }
    Ok(text)
}

/// Maps a serde_json error to its category, dropping the message (which can
/// quote the input). A data error, valid JSON of the wrong shape, becomes
/// `data`.
pub(crate) fn json_error(error: &serde_json::Error, data: LineError) -> LineError {
    match error.classify() {
        Category::Eof => LineError::Truncated,
        Category::Syntax | Category::Io => LineError::Syntax,
        Category::Data => data,
    }
}

/// One line: `{"v":<version>,"id":"<request id>","type":"<name>",
/// "body":<body>}`, fields in that order, `id` omitted when `None`.
pub(crate) struct Line<'a, B: ?Sized> {
    pub(crate) id: Option<RequestId>,
    pub(crate) ty: &'a str,
    pub(crate) body: &'a B,
}

impl<B: Serialize + ?Sized> Serialize for Line<'_, B> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Line", 3 + usize::from(self.id.is_some()))?;
        st.serialize_field("v", &SCHEMA_VERSION)?;
        if let Some(id) = &self.id {
            st.serialize_field("id", id)?;
        }
        st.serialize_field("type", self.ty)?;
        st.serialize_field("body", self.body)?;
        st.end()
    }
}

/// The header of a line: what every reader reads first, whatever the type.
/// Unknown fields, `body` included, are skipped here.
#[derive(Deserialize)]
pub(crate) struct Header<'a> {
    pub(crate) v: u64,
    #[serde(default)]
    pub(crate) id: Option<RequestId>,
    #[serde(rename = "type", borrow)]
    pub(crate) ty: Cow<'a, str>,
}

impl Header<'_> {
    /// Accepts only [`SCHEMA_VERSION`].
    pub(crate) fn check_version(&self) -> Result<(), LineError> {
        if self.v == u64::from(SCHEMA_VERSION) {
            Ok(())
        } else {
            Err(LineError::UnsupportedVersion { found: self.v })
        }
    }
}

/// Checks a line and reads its header. The whole line is parsed, so any
/// JSON syntax error surfaces here.
pub(crate) fn read_header(line: &[u8], max: usize) -> Result<(&str, Header<'_>), LineError> {
    let text = check_line(line, max)?;
    let mut de = serde_json::Deserializer::from_str(text);
    let header = object(&mut de)
        .and_then(|header| de.end().map(|()| header))
        .map_err(|e| json_error(&e, LineError::InvalidHeader))?;
    Ok((text, header))
}

/// Decodes the `body` field of a line whose header was read. The body
/// must be a JSON object; every other field is skipped.
pub(crate) fn read_body<'a, B: Deserialize<'a>>(text: &'a str) -> Result<B, serde_json::Error> {
    #[derive(Deserialize)]
    #[serde(bound = "B: Deserialize<'de>")]
    struct BodyField<B> {
        #[serde(deserialize_with = "object")]
        body: B,
    }
    serde_json::from_str::<BodyField<B>>(text).map(|line| line.body)
}

/// Deserializes `B` from a JSON object only. Derived struct impls also
/// accept an array of the fields in order; a body never is one.
fn object<'de, D: Deserializer<'de>, B: Deserialize<'de>>(d: D) -> Result<B, D::Error> {
    struct ObjectVisitor<B>(PhantomData<B>);

    impl<'de, B: Deserialize<'de>> Visitor<'de> for ObjectVisitor<B> {
        type Value = B;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<B, A::Error> {
            B::deserialize(MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(ObjectVisitor(PhantomData))
}

/// The result of decoding a well-formed line of this schema version: a
/// message, or a line this reader cannot interpret and skips.
///
/// A skipped line is not an error: the stream or file stays usable. Count
/// skipped lines by [`SkipReason`] and go on. Lines that are not
/// well-formed, or of another schema version, are [`LineError`]s instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded<T> {
    /// A message this reader understands.
    Message(T),
    /// A line to skip and count.
    Skipped(Skipped),
}

/// A skipped line: which request it belongs to, if any, and why it was
/// skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skipped {
    /// The `id` of the line.
    pub id: Option<RequestId>,
    /// Why it was skipped.
    pub reason: SkipReason,
}

/// Why a well-formed line was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// A line `type` this reader does not know (a newer writer's).
    UnknownType,
    /// An event whose `kind` this reader does not know (a newer
    /// writer's).
    UnknownKind,
    /// An event of a known kind whose fields do not decode: a closed-enum
    /// value from a newer writer, or a bad value. The two cannot be told
    /// apart without trusting the writer, and either way the event cannot
    /// be used.
    UndecodableEvent,
}

/// The type name of a line that carries one event.
pub(crate) const EVENT: &str = "event";

/// The `kind` of an event object, whatever its other fields hold.
#[derive(Deserialize)]
pub(crate) struct KindProbe<'a> {
    #[serde(borrow)]
    pub(crate) kind: Cow<'a, str>,
}

/// A body that holds an event somewhere: where its `kind` is.
pub(crate) trait EventBody<'a>: Deserialize<'a> {
    /// The body with only the event's `kind` decoded.
    type Probe: Deserialize<'a>;

    /// The event's `kind` in the probe.
    fn kind(probe: &Self::Probe) -> &str;
}

impl<'a> EventBody<'a> for Event {
    type Probe = KindProbe<'a>;

    fn kind(probe: &Self::Probe) -> &str {
        &probe.kind
    }
}

/// Decodes a body that holds an event. A body that is missing or not an
/// object is [`LineError::InvalidBody`]; an object that does not decode is
/// skipped, as [`SkipReason::UnknownKind`] if its event's `kind` is a
/// string this reader does not know and as
/// [`SkipReason::UndecodableEvent`] otherwise.
pub(crate) fn read_event_body<'a, B: EventBody<'a>>(
    text: &'a str,
) -> Result<Result<B, SkipReason>, LineError> {
    let error = match read_body::<B>(text) {
        Ok(body) => return Ok(Ok(body)),
        Err(error) => error,
    };
    if error.classify() != Category::Data || read_body::<IgnoredAny>(text).is_err() {
        return Err(json_error(&error, LineError::InvalidBody));
    }
    let unknown = read_body::<B::Probe>(text)
        .is_ok_and(|probe| B::kind(&probe).parse::<EventKind>().is_err());
    Ok(Err(if unknown {
        SkipReason::UnknownKind
    } else {
        SkipReason::UndecodableEvent
    }))
}

/// Encodes an event as one line of a JSON lines file:
/// `{"v":1,"type":"event","body":<Event>}` and `\n`. Fails only if the
/// line would be longer than [`LINE_MAX_BYTES`], which the limits on event
/// values rule out.
pub fn encode_event_line(event: &Event) -> Result<Vec<u8>, LineError> {
    let line = Line {
        id: None,
        ty: EVENT,
        body: event,
    };
    encode(&line, LINE_MAX_BYTES)
}

/// Decodes one line of a JSON lines file, given without its terminator
/// (a trailing `\n` or `\r\n` is accepted as JSON whitespace but counts
/// against the limit).
///
/// A line of another `type` or an event this reader cannot interpret is
/// [`Decoded::Skipped`]; skip it, count it and read on.
pub fn decode_event_line(line: &[u8]) -> Result<Decoded<Event>, LineError> {
    let (text, header) = read_header(line, LINE_MAX_BYTES)?;
    header.check_version()?;
    let skipped = |reason| {
        Decoded::Skipped(Skipped {
            id: header.id,
            reason,
        })
    };
    if header.ty != EVENT {
        return Ok(skipped(SkipReason::UnknownType));
    }
    Ok(match read_event_body(text)? {
        Ok(event) => Decoded::Message(event),
        Err(reason) => skipped(reason),
    })
}

/// Splits a byte stream into lines without unbounded buffering.
///
/// Push the bytes read from a socket, then pop lines until `pop` returns
/// `None`. A line ends at `\n`; a `\r` right before the `\n` is removed too,
/// so `\r\n` also ends a line, and any other `\r` stays in the line. Neither
/// is counted against the limit.
///
/// A line longer than the limit is reported once as
/// [`LineError::TooLong`], in its place among the other lines; its bytes are
/// dropped as they arrive and reading resumes after its `\n`. Memory: when
/// every line is popped before the next push, the splitter holds at most
/// the limit plus one byte plus the bytes of one push, whether or not a
/// newline ever arrives.
///
/// The agent splits requests with
/// [`REQUEST_LINE_MAX_BYTES`](crate::limits::REQUEST_LINE_MAX_BYTES),
/// clients split the agent's lines with
/// [`LINE_MAX_BYTES`](crate::limits::LINE_MAX_BYTES).
#[derive(Debug, Clone)]
pub struct LineSplitter {
    /// Bytes not popped yet: complete lines in `start..partial`, then the
    /// start of an unfinished line.
    buf: Vec<u8>,
    /// Where the next complete line starts.
    start: usize,
    /// Where the unfinished line starts: one past the last `\n` in `buf`.
    partial: usize,
    max: usize,
    /// Dropping the rest of an over-long line until its `\n`.
    discarding: bool,
    /// An over-long line was dropped and not reported yet.
    too_long: bool,
}

impl LineSplitter {
    /// A splitter for lines of at most `max` bytes, terminator excluded.
    pub const fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            partial: 0,
            max,
            discarding: false,
            too_long: false,
        }
    }

    /// Adds bytes read from the stream.
    pub fn push(&mut self, data: &[u8]) {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.partial -= self.start;
            self.start = 0;
        }
        let mut data = data;
        if self.discarding {
            let Some(end) = data.iter().position(|&b| b == b'\n') else {
                return;
            };
            self.discarding = false;
            data = data.get(end + 1..).unwrap_or_default();
        }
        let old_len = self.buf.len();
        self.buf.extend_from_slice(data);
        if let Some(last) = data.iter().rposition(|&b| b == b'\n') {
            self.partial = old_len + last + 1;
        }
        // One more byte than the limit may be the `\r` of a `\r\n`.
        if self.buf.len() - self.partial > self.max + 1 {
            self.buf.truncate(self.partial);
            self.discarding = true;
            self.too_long = true;
        }
    }

    /// The next complete line, without its terminator, or the report of an
    /// over-long line; `None` when no complete line is left.
    pub fn pop(&mut self) -> Option<Result<&[u8], LineError>> {
        let lines = self.buf.get(self.start..self.partial).unwrap_or_default();
        let Some(len) = lines.iter().position(|&b| b == b'\n') else {
            if self.too_long {
                self.too_long = false;
                return Some(Err(LineError::TooLong));
            }
            return None;
        };
        let begin = self.start;
        self.start += len + 1;
        let line = self.buf.get(begin..begin + len).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        Some(if line.len() > self.max {
            Err(LineError::TooLong)
        } else {
            Ok(line)
        })
    }

    /// Whether bytes of an unfinished line are held: at the end of the
    /// stream, the peer stopped in the middle of a line.
    pub fn has_partial(&self) -> bool {
        self.buf.len() > self.partial || self.discarding
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        EventId, EventPayload, FileEvent, MonoTime, PathText, ProcessKey, ProcessRef, WallTime,
    };

    pub(crate) fn sample_event(path: &str) -> Event {
        Event {
            event_id: EventId::new(7),
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            host_id: "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap(),
            ts_mono_ns: MonoTime::from_nanos(100),
            ts_wall: WallTime::from_unix_nanos(200),
            proc: Some(ProcessRef::new(ProcessKey::new(1, 1))),
            payload: EventPayload::FileCreate(FileEvent {
                path: PathText::from(path),
                id: None,
                meta: None,
            }),
        }
    }

    pub(crate) const SAMPLE_EVENT: &str = concat!(
        r#"{"event_id":"7","boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""ts_mono_ns":"100","ts_wall":"200","kind":"file.create","#,
        r#""proc":{"key":{"pid":1,"start_ns":"1"}},"payload":{"path":"/tmp/x"}}"#
    );

    fn event_line(body: &str) -> String {
        format!(r#"{{"v":1,"type":"event","body":{body}}}"#)
    }

    #[test]
    fn event_line_has_the_pinned_wire_form() {
        let event = sample_event("/tmp/x");
        let line = encode_event_line(&event).unwrap();
        assert_eq!(
            String::from_utf8(line.clone()).unwrap(),
            event_line(SAMPLE_EVENT) + "\n"
        );
        assert_eq!(
            decode_event_line(&line[..line.len() - 1]),
            Ok(Decoded::Message(event.clone()))
        );
        // The terminator is JSON whitespace, so a line passed with it decodes.
        assert_eq!(decode_event_line(&line), Ok(Decoded::Message(event)));
    }

    #[test]
    fn event_values_with_line_breaks_stay_on_one_line() {
        let event = sample_event("/tmp/a\nb\rc\u{2028}d\u{2029}e\u{85}f");
        let line = encode_event_line(&event).unwrap();
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        assert!(!line.contains(&b'\r'));
        let text = String::from_utf8(line.clone()).unwrap();
        assert!(
            text.contains(r#""path":"/tmp/a\nb\rc\u2028d\u2029e\u0085f""#),
            "{text}"
        );
        let mut splitter = LineSplitter::new(LINE_MAX_BYTES);
        splitter.push(&line);
        splitter.push(&line);
        for _ in 0..2 {
            let one = splitter.pop().unwrap().unwrap();
            assert_eq!(decode_event_line(one), Ok(Decoded::Message(event.clone())));
        }
        assert_eq!(splitter.pop(), None);
    }

    #[test]
    fn event_line_decoding_rejects_malformed_lines() {
        let good = event_line(SAMPLE_EVENT);
        let long = format!("{}{}", " ".repeat(LINE_MAX_BYTES), good);
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let deep_body = event_line(&format!(
            r#"{{"x":{}{}}}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        ));
        for (line, error) in [
            (long.as_str(), LineError::TooLong),
            ("", LineError::Empty),
            (" \t", LineError::Empty),
            ("not json", LineError::Syntax),
            ("{\"v\":1,}", LineError::Syntax),
            (&good[..good.len() - 1], LineError::Truncated),
            ("{", LineError::Truncated),
            (deep.as_str(), LineError::InvalidHeader),
            ("[]", LineError::InvalidHeader),
            (r#"[1,"event",{}]"#, LineError::InvalidHeader),
            (r#"{"v":1,"type":"event","body":{}} {}"#, LineError::Syntax),
            ("1", LineError::InvalidHeader),
            ("\"event\"", LineError::InvalidHeader),
            ("null", LineError::InvalidHeader),
        ] {
            assert_eq!(decode_event_line(line.as_bytes()), Err(error), "{line:.80}");
        }
        // Nesting far past serde_json's recursion limit (128) inside a
        // skipped value: no stack overflow, the event is skipped.
        assert_eq!(
            decode_event_line(deep_body.as_bytes()),
            skipped(None, SkipReason::UndecodableEvent)
        );
        assert_eq!(
            decode_event_line(b"{\"v\":1,\"type\":\"ev\xffent\"}"),
            Err(LineError::InvalidUtf8)
        );
    }

    #[test]
    fn event_line_decoding_checks_the_header_and_body() {
        let header_cases = [
            r#"{"type":"event","body":{}}"#.to_owned(),
            r#"{"v":"1","type":"event","body":{}}"#.to_owned(),
            r#"{"v":1.0,"type":"event","body":{}}"#.to_owned(),
            r#"{"v":-1,"type":"event","body":{}}"#.to_owned(),
            r#"{"v":18446744073709551616,"type":"event","body":{}}"#.to_owned(),
            r#"{"v":null,"type":"event","body":{}}"#.to_owned(),
            r#"{"v":1,"body":{}}"#.to_owned(),
            r#"{"v":1,"type":1,"body":{}}"#.to_owned(),
            r#"{"v":1,"v":1,"type":"event","body":{}}"#.to_owned(),
        ];
        for line in &header_cases {
            assert_eq!(
                decode_event_line(line.as_bytes()),
                Err(LineError::InvalidHeader),
                "{line}"
            );
        }
        for (v, found) in [("0", 0), ("2", 2), ("18446744073709551615", u64::MAX)] {
            let line = event_line(SAMPLE_EVENT).replacen("1", v, 1);
            assert_eq!(
                decode_event_line(line.as_bytes()),
                Err(LineError::UnsupportedVersion { found }),
                "{line}"
            );
        }
        for line in [
            r#"{"v":1,"type":"event"}"#.to_owned(),
            r#"{"v":1,"type":"event","body":null}"#.to_owned(),
            r#"{"v":1,"type":"event","body":[]}"#.to_owned(),
            r#"{"v":1,"type":"event","body":"x"}"#.to_owned(),
        ] {
            assert_eq!(
                decode_event_line(line.as_bytes()),
                Err(LineError::InvalidBody),
                "{line}"
            );
        }
        // Unknown fields are skipped, in any order.
        let line = format!(
            r#"{{"body":{},"future":[1,{{"a":null}}],"type":"event","v":1}}"#,
            SAMPLE_EVENT.replacen('{', r#"{"new":true,"#, 1)
        );
        assert_eq!(
            decode_event_line(line.as_bytes()),
            Ok(Decoded::Message(sample_event("/tmp/x")))
        );
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Sample {
        text: String,
    }

    #[test]
    fn encoded_lines_never_contain_a_line_break() {
        let text = "a\nb\rc\r\nd\u{85}e\u{2028}f\u{2029}g\u{b}h\u{c}i\u{1c}j\u{1e}k\0l";
        let sample = Sample { text: text.into() };
        let line = encode(&sample, 1000).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let body = &line[..line.len() - 1];
        let body_text = std::str::from_utf8(body).unwrap();
        assert!(
            !body.contains(&b'\n') && !body.contains(&b'\r'),
            "{body_text}"
        );
        for c in ['\u{85}', '\u{2028}', '\u{2029}'] {
            assert!(!body_text.contains(c), "{body_text}");
        }
        assert_eq!(
            body_text,
            r#"{"text":"a\nb\rc\r\nd\u0085e\u2028f\u2029g\u000bh\fi\u001cj\u001ek\u0000l"}"#
        );
        assert_eq!(str::lines(body_text).count(), 1);
        assert_eq!(serde_json::from_slice::<Sample>(body).unwrap(), sample);
        // A key goes through the same escaping.
        let map: std::collections::BTreeMap<&str, u8> = [("k\u{2028}\n", 1)].into();
        assert_eq!(encode(&map, 100).unwrap(), b"{\"k\\u2028\\n\":1}\n");
    }

    #[test]
    fn encoding_respects_the_limit() {
        let sample = Sample {
            text: "x".repeat(10),
        };
        // {"text":"xxxxxxxxxx"} is 21 bytes.
        assert_eq!(encode(&sample, 21).unwrap().len(), 22);
        assert_eq!(encode(&sample, 20), Err(LineError::TooLong));
    }

    #[test]
    fn line_checks() {
        assert_eq!(check_line(b"{}", 2), Ok("{}"));
        assert_eq!(check_line(b"{} ", 2), Err(LineError::TooLong));
        assert_eq!(check_line(b"", 10), Err(LineError::Empty));
        assert_eq!(check_line(b" \t\r", 10), Err(LineError::Empty));
        assert_eq!(
            check_line(b"{\"a\":\"\xff\"}", 10),
            Err(LineError::InvalidUtf8)
        );
    }

    fn pop_all(s: &mut LineSplitter) -> Vec<Result<Vec<u8>, LineError>> {
        std::iter::from_fn(|| s.pop().map(|r| r.map(<[u8]>::to_vec))).collect()
    }

    fn ok(line: &str) -> Result<Vec<u8>, LineError> {
        Ok(line.as_bytes().to_vec())
    }

    #[test]
    fn splitter_joins_partial_lines_across_pushes() {
        let mut s = LineSplitter::new(16);
        s.push(b"{\"a\"");
        assert!(pop_all(&mut s).is_empty());
        assert!(s.has_partial());
        s.push(b":1}");
        assert!(pop_all(&mut s).is_empty());
        s.push(b"\n{\"b\":");
        assert_eq!(pop_all(&mut s), [ok(r#"{"a":1}"#)]);
        s.push(b"2}\n");
        assert_eq!(pop_all(&mut s), [ok(r#"{"b":2}"#)]);
        assert!(!s.has_partial());
        assert_eq!(s.pop(), None);
    }

    #[test]
    fn splitter_returns_several_lines_from_one_push() {
        let mut s = LineSplitter::new(16);
        s.push(b"a\nbb\n\nccc\nd");
        assert_eq!(pop_all(&mut s), [ok("a"), ok("bb"), ok(""), ok("ccc")]);
        assert!(s.has_partial());
        s.push(b"\n");
        assert_eq!(pop_all(&mut s), [ok("d")]);
    }

    #[test]
    fn splitter_strips_one_cr_before_lf_only() {
        let mut s = LineSplitter::new(16);
        s.push(b"a\r\nb\rc\nd\r\r\ne\r");
        assert_eq!(pop_all(&mut s), [ok("a"), ok("b\rc"), ok("d\r")]);
        s.push(b"\n");
        assert_eq!(pop_all(&mut s), [ok("e")]);
        // A line of exactly the limit fits with either terminator.
        let mut s = LineSplitter::new(3);
        s.push(b"abc\r");
        s.push(b"\nabc\n");
        assert_eq!(pop_all(&mut s), [ok("abc"), ok("abc")]);
    }

    #[test]
    fn splitter_reports_an_over_long_line_once_and_resyncs() {
        // Over-long within one push.
        let mut s = LineSplitter::new(4);
        s.push(b"ok\ntoolong\nnext\n");
        assert_eq!(
            pop_all(&mut s),
            [ok("ok"), Err(LineError::TooLong), ok("next")]
        );

        // Over-long across pushes: reported once, rest dropped until `\n`.
        let mut s = LineSplitter::new(4);
        s.push(b"ok\nabc");
        assert_eq!(pop_all(&mut s), [ok("ok")]);
        s.push(b"defgh");
        assert_eq!(pop_all(&mut s), [Err(LineError::TooLong)]);
        s.push(b"ijk");
        assert!(pop_all(&mut s).is_empty());
        assert!(s.has_partial());
        s.push(b"lmn\ngood\npar");
        assert_eq!(pop_all(&mut s), [ok("good")]);
        s.push(b"t\n");
        assert_eq!(pop_all(&mut s), [ok("part")]);
        assert!(!s.has_partial());
    }

    #[test]
    fn splitter_memory_stays_bounded_without_newlines() {
        let max = 1024;
        let mut s = LineSplitter::new(max);
        let chunk = [b'x'; 4096];
        for _ in 0..1000 {
            s.push(&chunk);
            while s.pop().is_some() {}
            assert!(s.buf.len() <= max + 1 + chunk.len(), "{}", s.buf.len());
            assert!(s.buf.capacity() <= 2 * (max + 1 + chunk.len()));
        }
        s.push(b"\n{}\n");
        assert_eq!(pop_all(&mut s), [ok("{}")]);
    }

    #[test]
    fn splitter_memory_stays_bounded_with_many_short_lines() {
        let mut s = LineSplitter::new(16);
        for i in 0..1000 {
            s.push(b"abc\nde");
            s.push(b"f\n");
            assert_eq!(pop_all(&mut s), [ok("abc"), ok("def")], "{i}");
            // Popped lines are dropped at the next push.
            assert!(s.buf.len() <= 16 + 1 + 6, "{i}: {}", s.buf.len());
        }
    }

    fn skipped(id: Option<RequestId>, reason: SkipReason) -> Result<Decoded<Event>, LineError> {
        Ok(Decoded::Skipped(Skipped { id, reason }))
    }

    #[test]
    fn unknown_kinds_and_values_are_skipped_not_errors() {
        use SkipReason::{UndecodableEvent, UnknownKind, UnknownType};
        let cases = [
            (
                SAMPLE_EVENT.replace("file.create", "usb.attach"),
                UnknownKind,
            ),
            (
                SAMPLE_EVENT.replace("file.create", "File.Create"),
                UnknownKind,
            ),
            (
                SAMPLE_EVENT.replace(
                    r#""payload":{"path":"/tmp/x"}"#,
                    r#""payload":{"anything":[1]}"#,
                ),
                UndecodableEvent,
            ),
            (SAMPLE_EVENT.replace(r#""7""#, "7"), UndecodableEvent),
            (
                SAMPLE_EVENT.replace(r#""kind":"file.create","#, ""),
                UndecodableEvent,
            ),
            (
                SAMPLE_EVENT.replace(r#""file.create""#, "5"),
                UndecodableEvent,
            ),
            ("{}".to_owned(), UndecodableEvent),
        ];
        for (body, reason) in &cases {
            let line = event_line(body);
            assert_eq!(
                decode_event_line(line.as_bytes()),
                skipped(None, *reason),
                "{line}"
            );
        }

        // A closed-enum value from a newer writer: an alert severity.
        let alert = concat!(
            r#"{"rule_id":"R","title":"T","category":"anomaly","severity":"urgent","#,
            r#""confidence":"low","count":1,"evidence":{}}"#
        );
        let body = SAMPLE_EVENT
            .replace("file.create", "alert.raise")
            .replace(r#"{"path":"/tmp/x"}"#, alert);
        let line = event_line(&body);
        assert_eq!(
            decode_event_line(line.as_bytes()),
            skipped(None, UndecodableEvent)
        );
        let line = event_line(&body.replace("urgent", "high"));
        assert!(matches!(
            decode_event_line(line.as_bytes()),
            Ok(Decoded::Message(_))
        ));

        // Another line type, with its id kept.
        let line = r#"{"v":1,"id":"9","type":"health","body":{"x":1}}"#;
        assert_eq!(
            decode_event_line(line.as_bytes()),
            skipped(Some(RequestId::new(9)), UnknownType)
        );
        let line = event_line(SAMPLE_EVENT).replace(r#""type":"event""#, r#""type":"status""#);
        assert_eq!(
            decode_event_line(line.as_bytes()),
            skipped(None, UnknownType)
        );
        // Version and shape are checked before the type and the kind.
        let line = r#"{"v":2,"type":"health","body":{}}"#;
        assert_eq!(
            decode_event_line(line.as_bytes()),
            Err(LineError::UnsupportedVersion { found: 2 })
        );
        let line = r#"{"v":1,"id":9,"type":"health","body":{}}"#;
        assert_eq!(
            decode_event_line(line.as_bytes()),
            Err(LineError::InvalidHeader)
        );
    }

    #[test]
    fn a_stream_survives_skipped_and_bad_lines() {
        let good = encode_event_line(&sample_event("/tmp/x")).unwrap();
        let unknown = event_line(&SAMPLE_EVENT.replace("file.create", "usb.attach")) + "\n";
        let mut splitter = LineSplitter::new(LINE_MAX_BYTES);
        splitter.push(&good);
        splitter.push(unknown.as_bytes());
        splitter.push(b"{not json\n");
        splitter.push(&good);
        let (mut events, mut skipped, mut errors) = (0, 0, 0);
        while let Some(line) = splitter.pop() {
            match line.and_then(decode_event_line) {
                Ok(Decoded::Message(_)) => events += 1,
                Ok(Decoded::Skipped(_)) => skipped += 1,
                Err(_) => errors += 1,
            }
        }
        assert_eq!((events, skipped, errors), (2, 1, 1));
    }
}
