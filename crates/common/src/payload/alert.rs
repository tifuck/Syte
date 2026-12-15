//! The alert payload (DETECTION.md, alert model).

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    ALERT_ATTACK_MAX, ALERT_CONNECTIONS_MAX, ALERT_EVENTS_MAX, ALERT_FILES_MAX,
    ALERT_KEY_PARTS_MAX, ALERT_PROCESSES_MAX,
};
use crate::{
    Argv, BinaryProvenance, Connection, EventKey, FileId, Ident, List, NameText, ParseError,
    PathText, ProcessKey, ProcessSnapshot, Sha256, TitleText, User, WallTime, wire,
};

closed_enum! {
    /// How bad an alert is. Ordered: `Info < Low < Medium < High < Critical`,
    /// which is the declaration order and the order of [`Severity::ALL`].
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a decode
    /// error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    Severity {
        /// Informational; no action needed.
        Info => "info",
        /// Low.
        Low => "low",
        /// Medium.
        Medium => "medium",
        /// High.
        High => "high",
        /// Critical.
        Critical => "critical",
    }
}

closed_enum! {
    /// How sure the rule is that the alert is a true positive. Ordered:
    /// `Low < Medium < High`, which is the declaration order and the order
    /// of [`Confidence::ALL`]. Automatic response needs `High` by default
    /// (RESPONSE.md).
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a decode
    /// error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    Confidence {
        /// Low.
        Low => "low",
        /// Medium.
        Medium => "medium",
        /// High.
        High => "high",
    }
}

closed_enum! {
    /// What kind of finding an alert is. No order.
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a decode
    /// error. `pua` is a v1 category (P6.5.4) defined now, so that older
    /// readers do not reject those alerts later.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Category {
        /// Known bad content (IOC hash, YARA rule).
        Malware => "malware",
        /// Suspicious behavior (behavior rules).
        Behavior => "behavior",
        /// A change to a watched file or system state (FIM, package
        /// verification).
        Integrity => "integrity",
        /// Something new or unusual (first-seen, provenance).
        Anomaly => "anomaly",
        /// Potentially unwanted software and hacktools (v1, P6.5.4).
        Pua => "pua",
    }
}

/// A MITRE ATT&CK technique id: `T` and four digits, optionally `.` and a
/// three-digit sub-technique, for example `T1059` or `T1059.004`.
///
/// Only the shape is checked, not that the technique exists. Text and wire
/// form: exactly that string; lowercase `t`, other digit counts and
/// surrounding text are [`ParseError::InvalidTechniqueId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TechniqueId {
    technique: u16,
    sub: Option<u16>,
}

impl TechniqueId {
    /// Builds an id from the technique number (0 to 9999) and an optional
    /// sub-technique number (0 to 999).
    pub const fn new(technique: u16, sub: Option<u16>) -> Result<Self, ParseError> {
        let sub_ok = match sub {
            Some(sub) => sub <= 999,
            None => true,
        };
        if technique <= 9999 && sub_ok {
            Ok(Self { technique, sub })
        } else {
            Err(ParseError::InvalidTechniqueId)
        }
    }

    /// The technique number (`1059` in `T1059.004`).
    pub const fn technique(self) -> u16 {
        self.technique
    }

    /// The sub-technique number (`4` in `T1059.004`).
    pub const fn sub(self) -> Option<u16> {
        self.sub
    }
}

/// Parses exactly `len` ASCII digits.
fn digits(s: &str, len: usize) -> Result<u16, ParseError> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidTechniqueId);
    }
    s.parse().map_err(|_| ParseError::InvalidTechniqueId)
}

impl fmt::Display for TechniqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "T{:04}", self.technique)?;
        match self.sub {
            Some(sub) => write!(f, ".{sub:03}"),
            None => Ok(()),
        }
    }
}

impl FromStr for TechniqueId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let rest = s.strip_prefix('T').ok_or(ParseError::InvalidTechniqueId)?;
        let (technique, sub) = match rest.split_once('.') {
            Some((technique, sub)) => (technique, Some(digits(sub, 3)?)),
            None => (rest, None),
        };
        Self::new(digits(technique, 4)?, sub)
    }
}

impl Serialize for TechniqueId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TechniqueId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "an ATT&CK technique id", str::parse)
    }
}

/// Payload of `alert.raise`: a rule matched. The event's own key identifies
/// the alert; its process is the one the alert is about.
///
/// The payload is bounded and self-contained enough for outputs that never
/// see the raw events (webhooks, email): it carries references to the cited
/// events and processes plus a bounded copy of the facts an analyst needs.
/// The full cited events and process tree are kept next to the alert by the
/// store (P1.4.5), which joins them by the keys in [`Evidence`].
///
/// Wire form: `{"rule_id":<Text>,"title":<Text>,"category":"behavior",
/// "severity":"high","confidence":"medium","attack":["T1059.004"],
/// "count":1,"evidence":<Evidence>}`, all required except that a missing
/// `attack` decodes as empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// The id of the rule that matched, for example `LNX-PERSIST-0004`.
    pub rule_id: NameText,
    /// The rule's title.
    pub title: TitleText,
    /// What kind of finding this is.
    pub category: Category,
    /// How bad it is.
    pub severity: Severity,
    /// How sure the rule is.
    pub confidence: Confidence,
    /// ATT&CK techniques, at most [`ALERT_ATTACK_MAX`].
    #[serde(default)]
    pub attack: List<TechniqueId, ALERT_ATTACK_MAX>,
    /// How many matches this alert stands for: 1 when raised; dedupe (same
    /// rule, process and object within a window, P3.2.1) raises it instead of
    /// raising a new alert.
    pub count: NonZeroU32,
    /// What the alert cites.
    pub evidence: Evidence,
}

/// What an alert cites (DETECTION.md, alert model: event ids, the process
/// tree from the session leader down, user and login origin, files,
/// connections), plus what dedupe keeps current: when the alert first and
/// last matched and the key repeats merge on (RULES.md 8.3). Every list is
/// bounded; binary provenance is on each process.
///
/// Wire form: `{"events":[<EventKey>,...],"processes":[...],"user":<User>,
/// "login_ip":"<ip>","files":[...],"connections":[<Connection>,...],
/// "target":<ProcessEvidence>,"first_seen":"<ns>","last_seen":"<ns>",
/// "dedupe":<DedupeKey>}`. Lists are always written and a missing list
/// decodes as empty; the other fields are omitted when not known. The last
/// four were added after the first release of this form (P3.2.1): a reader
/// that ignores unknown fields reads the rest unchanged, and an alert
/// written without `first_seen` and `last_seen` first and last matched
/// at its event's `ts_wall`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The events that matched, in order.
    #[serde(default)]
    pub events: List<EventKey, ALERT_EVENTS_MAX>,
    /// The process chain, from the session leader (or the oldest known
    /// ancestor) down to the process the alert is about.
    #[serde(default)]
    pub processes: List<ProcessEvidence, ALERT_PROCESSES_MAX>,
    /// The user behind the activity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    /// Where that user logged in from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_ip: Option<IpAddr>,
    /// Files involved.
    #[serde(default)]
    pub files: List<FileEvidence, ALERT_FILES_MAX>,
    /// Connections involved.
    #[serde(default)]
    pub connections: List<Connection, ALERT_CONNECTIONS_MAX>,
    /// The second process of the alert's event, when it has one: the
    /// target of `process.ptrace` or `process.vm_write`, the child of
    /// `process.fork`, the target of `file.sensitive_read`. Not part of
    /// `processes`, which is the chain of the acting process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Box<ProcessEvidence>>,
    /// When the alert first matched (wall clock). `None` in alerts written
    /// before dedupe existed: their event's `ts_wall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<WallTime>,
    /// When the alert last matched (wall clock); dedupe moves it with each
    /// repeat. `None` as for `first_seen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<WallTime>,
    /// The key repeats of this alert merge on, besides the rule id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe: Option<Box<DedupeKey>>,
}

/// One process in an alert's evidence: its key, its snapshot, its command
/// line and its binary provenance, as the process tree knew them.
///
/// Wire form: `{"key":<ProcessKey>,"snapshot":<ProcessSnapshot>,
/// "argv":<Argv>,"provenance":<BinaryProvenance>}`; `key` required, the
/// others omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvidence {
    /// The process.
    pub key: ProcessKey,
    /// Its state, shared with the events that carried it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_arc"
    )]
    pub snapshot: Option<Arc<ProcessSnapshot>>,
    /// Its command line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Argv>,
    /// Where its executable comes from (P3.6.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<BinaryProvenance>,
}

/// One file in an alert's evidence.
///
/// Wire form: `{"path":<Text>,"id":<FileId>,"sha256":"<hex>"}`; `path`
/// required, the others omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileEvidence {
    /// The file's path.
    pub path: PathText,
    /// The file's identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
    /// The content hash, when one was computed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256>,
}

/// The dedupe key of an alert besides its rule id (RULES.md 8.3): repeats
/// of the same rule with an equal key inside the dedupe window are one
/// alert with a count. It also tells a reader what the alert is about.
///
/// `process` is the acting process for single-event and sequence matches
/// and `None` where the process is not part of the key (threshold
/// matches, alerts without a process). `object` holds the parts of the
/// object RULES.md 8.3 names for the event's kind, or a threshold's `by`
/// values; an absent part is left out, so it may be empty.
///
/// Wire form: `{"process":<ProcessKey>,"object":[<KeyPart>,...]}`;
/// `process` omitted when `None`, `object` always written and empty when
/// missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DedupeKey {
    /// The acting process, when it is part of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessKey>,
    /// The object, at most [`ALERT_KEY_PARTS_MAX`] parts.
    #[serde(default)]
    pub object: List<KeyPart, ALERT_KEY_PARTS_MAX>,
}

/// One part of a dedupe object: a field name of RULES.md section 4 and the
/// field's value as text.
///
/// The value is the field's wire form without JSON quoting: decimal
/// integers, ports and user ids, a file id as `<volume>:<object>`, an IP
/// address in its text form, an enum name, a process key as
/// `<pid>@<start_ns>`, and text values with their exact bytes. Keys compare
/// by these bytes, so every producer must use this form.
///
/// Wire form: `{"field":"file.id","value":<Text>}`, both required.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyPart {
    /// The field, for example `net.remote.ip`.
    pub field: Ident,
    /// Its value.
    pub value: PathText,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::limits::{
        ARGV_MAX_ARGS, ARGV_MAX_BYTES, NAME_MAX_BYTES, PATH_MAX_BYTES, TITLE_MAX_BYTES,
    };
    use crate::{BootId, Container, EventId, Protocol, Text};

    #[test]
    fn severity_and_confidence_names_and_order_are_stable() {
        let severities = [
            (Severity::Info, "info"),
            (Severity::Low, "low"),
            (Severity::Medium, "medium"),
            (Severity::High, "high"),
            (Severity::Critical, "critical"),
        ];
        assert_eq!(Severity::ALL, severities.map(|(value, _)| value));
        for (value, name) in severities {
            assert_eq!(value.as_str(), name);
            assert_eq!(Severity::from_name(name), Ok(value));
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(serde_json::from_str::<Severity>(&json).unwrap(), value);
        }
        assert!(severities.windows(2).all(|w| w[0].0 < w[1].0));

        let confidences = [
            (Confidence::Low, "low"),
            (Confidence::Medium, "medium"),
            (Confidence::High, "high"),
        ];
        assert_eq!(Confidence::ALL, confidences.map(|(value, _)| value));
        for (value, name) in confidences {
            assert_eq!(value.as_str(), name);
            assert_eq!(Confidence::from_name(name), Ok(value));
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(serde_json::from_str::<Confidence>(&json).unwrap(), value);
        }
        assert!(confidences.windows(2).all(|w| w[0].0 < w[1].0));

        let categories = [
            (Category::Malware, "malware"),
            (Category::Behavior, "behavior"),
            (Category::Integrity, "integrity"),
            (Category::Anomaly, "anomaly"),
            (Category::Pua, "pua"),
        ];
        assert_eq!(Category::ALL, categories.map(|(value, _)| value));
        for (value, name) in categories {
            assert_eq!(value.as_str(), name);
            assert_eq!(value.to_string(), name);
            assert_eq!(Category::from_name(name), Ok(value));
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(serde_json::from_str::<Category>(&json).unwrap(), value);
        }
        for bad in [r#""High""#, r#""severe""#, "3", "null", r#"{"high":null}"#] {
            assert!(serde_json::from_str::<Severity>(bad).is_err(), "{bad}");
            assert!(serde_json::from_str::<Confidence>(bad).is_err(), "{bad}");
            assert!(serde_json::from_str::<Category>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<Confidence>(r#""critical""#).is_err());
    }

    #[test]
    fn technique_ids_accept_only_the_attack_shape() {
        for (text, technique, sub) in [
            ("T1059", 1059, None),
            ("T1059.004", 1059, Some(4)),
            ("T0000", 0, None),
            ("T9999.999", 9999, Some(999)),
        ] {
            let id: TechniqueId = text.parse().unwrap();
            assert_eq!((id.technique(), id.sub()), (technique, sub));
            assert_eq!(id.to_string(), text);
            let json = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(&id).unwrap(), json);
            assert_eq!(serde_json::from_str::<TechniqueId>(&json).unwrap(), id);
        }
        for bad in [
            "",
            "T",
            "1059",
            "t1059",
            "T105",
            "T10590",
            "T1059.",
            "T1059.04",
            "T1059.0004",
            "T1059.004.001",
            "T+059",
            "T1059.+04",
            " T1059",
            "T1059 ",
            "TA0001",
            "T\u{0661}059",
        ] {
            assert_eq!(
                bad.parse::<TechniqueId>(),
                Err(ParseError::InvalidTechniqueId),
                "{bad:?}"
            );
        }
        assert_eq!(
            TechniqueId::new(10_000, None),
            Err(ParseError::InvalidTechniqueId)
        );
        assert_eq!(
            TechniqueId::new(1059, Some(1000)),
            Err(ParseError::InvalidTechniqueId)
        );
        assert!(serde_json::from_str::<TechniqueId>("1059").is_err());
    }

    fn sample() -> Alert {
        let boot = BootId::from_bytes([1; 16]);
        Alert {
            rule_id: NameText::from("LNX-EXEC-0007"),
            title: TitleText::from("Downloaded file executed within 60 seconds"),
            category: Category::Behavior,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            attack: ["T1105", "T1059.004"]
                .iter()
                .map(|t| t.parse().unwrap())
                .collect(),
            count: NonZeroU32::MIN,
            evidence: Evidence {
                events: [1, 2]
                    .into_iter()
                    .map(|id| EventKey {
                        boot_id: boot,
                        event_id: EventId::new(id),
                    })
                    .collect(),
                processes: List::from_items([ProcessEvidence {
                    key: ProcessKey::new(10, 11),
                    snapshot: Some(Arc::new(ProcessSnapshot {
                        name: Some(NameText::from("x")),
                        ..ProcessSnapshot::default()
                    })),
                    argv: Some(Argv::from_args(["./x"])),
                    provenance: Some(BinaryProvenance {
                        label: crate::Provenance::Unknown,
                        package: None,
                    }),
                }]),
                user: None,
                login_ip: Some("198.51.100.4".parse().unwrap()),
                files: List::from_items([FileEvidence {
                    path: PathText::from("/tmp/x"),
                    id: Some(FileId::new(1, 2)),
                    sha256: Some(Sha256::from_bytes([0; 32])),
                }]),
                connections: List::from_items([Connection {
                    protocol: Protocol::Tcp,
                    direction: None,
                    local: None,
                    remote: Some("203.0.113.9:80".parse().unwrap()),
                }]),
                target: None,
                first_seen: None,
                last_seen: None,
                dedupe: None,
            },
        }
    }

    fn dedupe_sample() -> DedupeKey {
        DedupeKey {
            process: Some(ProcessKey::new(10, 11)),
            object: List::from_items([
                KeyPart {
                    field: Ident::new("net.remote.ip").unwrap(),
                    value: PathText::from("203.0.113.9"),
                },
                KeyPart {
                    field: Ident::new("net.remote.port").unwrap(),
                    value: PathText::from("80"),
                },
            ]),
        }
    }

    #[test]
    fn evidence_additions_have_the_pinned_wire_form() {
        let mut alert = sample();
        alert.count = NonZeroU32::new(7).unwrap();
        alert.evidence.target = Some(Box::new(ProcessEvidence {
            key: ProcessKey::new(20, 21),
            snapshot: None,
            argv: None,
            provenance: None,
        }));
        alert.evidence.first_seen = Some(WallTime::from_unix_nanos(1_000));
        alert.evidence.last_seen = Some(WallTime::from_unix_nanos(u64::MAX));
        alert.evidence.dedupe = Some(Box::new(dedupe_sample()));
        let old = serde_json::to_string(&sample()).unwrap();
        let tail = concat!(
            r#","target":{"key":{"pid":20,"start_ns":"21"}},"#,
            r#""first_seen":"1000","last_seen":"18446744073709551615","#,
            r#""dedupe":{"process":{"pid":10,"start_ns":"11"},"object":["#,
            r#"{"field":"net.remote.ip","value":"203.0.113.9"},"#,
            r#"{"field":"net.remote.port","value":"80"}]}}}"#
        );
        let json = old
            .replace(r#""count":1"#, r#""count":7"#)
            .strip_suffix("}}")
            .unwrap()
            .to_owned()
            + tail;
        assert_eq!(serde_json::to_string(&alert).unwrap(), json);
        assert_eq!(serde_json::from_str::<Alert>(&json).unwrap(), alert);

        // The form written before the additions decodes with none of them,
        // and a reader that does not know them still reads the rest.
        let back: Alert = serde_json::from_str(&old).unwrap();
        assert_eq!(back, sample());
        assert_eq!(
            (back.evidence.target, back.evidence.first_seen),
            (None, None)
        );
        assert_eq!(
            (back.evidence.last_seen, back.evidence.dedupe),
            (None, None)
        );
    }

    #[test]
    fn a_dedupe_key_without_process_or_object_is_explicit() {
        let empty = DedupeKey::default();
        assert_eq!(serde_json::to_string(&empty).unwrap(), r#"{"object":[]}"#);
        assert_eq!(serde_json::from_str::<DedupeKey>("{}").unwrap(), empty);
        assert_ne!(empty, dedupe_sample());
        let mut other_port = dedupe_sample();
        other_port.object = List::from_items([dedupe_sample().object.items()[0].clone()]);
        assert_ne!(
            other_port,
            dedupe_sample(),
            "an absent part is a different key"
        );
    }

    #[test]
    fn rejects_malformed_evidence_additions() {
        let mut alert = sample();
        alert.evidence.first_seen = Some(WallTime::from_unix_nanos(5));
        alert.evidence.dedupe = Some(Box::new(dedupe_sample()));
        let good = serde_json::to_string(&alert).unwrap();
        assert!(serde_json::from_str::<Alert>(&good).is_ok());
        for bad in [
            good.replace(r#""first_seen":"5""#, r#""first_seen":5"#),
            good.replace(r#""first_seen":"5""#, r#""first_seen":"-5""#),
            good.replace(r#""field":"net.remote.ip""#, r#""field":"Net.Remote""#),
            good.replace(r#""field":"net.remote.ip""#, r#""field":"""#),
            good.replace(r#""field":"net.remote.ip","#, ""),
            good.replace(r#","value":"80""#, ""),
            good.replace(r#""value":"80""#, r#""value":80"#),
            good.replace(
                r#""process":{"pid":10,"start_ns":"11"},"#,
                r#""process":7,"#,
            ),
            good.replace(r#""dedupe":{"#, r#""dedupe":"x","y":{"#),
        ] {
            assert!(serde_json::from_str::<Alert>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dedupe_objects_are_bounded() {
        let part = KeyPart {
            field: Ident::new("auth.source").unwrap(),
            value: PathText::from("192.0.2.1"),
        };
        let key = DedupeKey {
            process: None,
            object: List::from_items(vec![part; ALERT_KEY_PARTS_MAX + 1]),
        };
        assert_eq!(key.object.items().len(), ALERT_KEY_PARTS_MAX);
        assert!(key.object.is_truncated());
        let json = serde_json::to_string(&key).unwrap();
        assert!(json.starts_with(r#"{"object":{"items":["#), "{json}");
        assert_eq!(serde_json::from_str::<DedupeKey>(&json).unwrap(), key);
    }

    #[test]
    fn alert_has_the_pinned_wire_form() {
        let boot = "01010101-0101-0101-0101-010101010101";
        let json = [
            r#"{"rule_id":"LNX-EXEC-0007","#,
            r#""title":"Downloaded file executed within 60 seconds","#,
            r#""category":"behavior","severity":"medium","confidence":"medium","#,
            r#""attack":["T1105","T1059.004"],"count":1,"evidence":{"events":["#,
            &format!(r#"{{"boot_id":"{boot}","event_id":"1"}},"#),
            &format!(r#"{{"boot_id":"{boot}","event_id":"2"}}],"#),
            r#""processes":[{"key":{"pid":10,"start_ns":"11"},"snapshot":{"name":"x"},"#,
            r#""argv":["./x"],"provenance":{"label":"unknown"}}],"#,
            r#""login_ip":"198.51.100.4","#,
            r#""files":[{"path":"/tmp/x","id":"1:2","sha256":""#,
            &"0".repeat(64),
            r#""}],"connections":[{"protocol":"tcp","remote":"203.0.113.9:80"}]}}"#,
        ]
        .concat();
        let alert = sample();
        assert_eq!(serde_json::to_string(&alert).unwrap(), json);
        assert_eq!(serde_json::from_str::<Alert>(&json).unwrap(), alert);
    }

    #[test]
    fn minimal_alert_decodes_missing_lists_as_empty() {
        let json = concat!(
            r#"{"rule_id":"R","title":"T","category":"anomaly","severity":"info","#,
            r#""confidence":"low","count":3,"evidence":{},"future":true}"#
        );
        let alert: Alert = serde_json::from_str(json).unwrap();
        assert!(alert.attack.items().is_empty());
        assert_eq!(alert.evidence, Evidence::default());
        assert_eq!(alert.count.get(), 3);
        assert_eq!(
            serde_json::to_string(&alert.evidence).unwrap(),
            r#"{"events":[],"processes":[],"files":[],"connections":[]}"#
        );
    }

    #[test]
    fn rejects_malformed_alerts() {
        let good = serde_json::to_string(&sample()).unwrap();
        for bad in [
            good.replace(r#""count":1"#, r#""count":0"#),
            good.replace(r#""count":1"#, r#""count":-1"#),
            good.replace(r#""count":1"#, r#""count":"1""#),
            good.replace(r#""T1105""#, r#""t1105""#),
            good.replace(r#""severity":"medium""#, r#""severity":"urgent""#),
            good.replace(r#""category":"behavior""#, r#""category":"spam""#),
            good.replace(r#""confidence":"medium""#, r#""confidence":"critical""#),
            good.replace(r#""rule_id":"LNX-EXEC-0007","#, ""),
            good.replace(r#""event_id":"1""#, r#""event_id":1"#),
            good.replace(r#""sha256":"00"#, r#""sha256":"0"#),
            good.replace(r#""login_ip":"198.51.100.4""#, r#""login_ip":"host""#),
            String::from("[]"),
        ] {
            assert!(serde_json::from_str::<Alert>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn alert_lists_are_bounded() {
        let many = vec!["T1059"; ALERT_ATTACK_MAX + 3].join("\",\"");
        let json = serde_json::to_string(&sample())
            .unwrap()
            .replace(r#"["T1105","T1059.004"]"#, &format!("[\"{many}\"]"));
        let alert: Alert = serde_json::from_str(&json).unwrap();
        assert_eq!(alert.attack.items().len(), ALERT_ATTACK_MAX);
        assert!(alert.attack.is_truncated());
        let again = serde_json::to_string(&alert).unwrap();
        assert!(again.contains(r#""attack":{"items":["T1059""#), "{again}");
        assert_eq!(serde_json::from_str::<Alert>(&again).unwrap(), alert);
    }

    /// The largest alert the limits allow, with every text at its limit and
    /// not valid UTF-8 (hex doubles its size), and the largest process
    /// snapshot: the bound outputs and the store must accept.
    pub(crate) fn largest_alert() -> (Alert, Arc<ProcessSnapshot>) {
        fn bad_text<const MAX: usize>() -> Text<MAX> {
            Text::from_bytes(&vec![0xff; MAX])
        }
        let snapshot = Arc::new(ProcessSnapshot {
            parent: Some(ProcessKey::new(u32::MAX, u64::MAX)),
            name: Some(bad_text::<NAME_MAX_BYTES>()),
            exe: Some(bad_text::<PATH_MAX_BYTES>()),
            exe_id: Some(FileId::new(u64::MAX, u128::MAX)),
            creds: None,
            session_id: Some(u32::MAX),
            tty: Some(bad_text::<NAME_MAX_BYTES>()),
            has_tty: Some(true),
            login_ip: Some("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
            cgroup_id: Some(u64::MAX),
            container: Some(Container {
                id: bad_text::<NAME_MAX_BYTES>(),
                runtime: Some(bad_text::<NAME_MAX_BYTES>()),
            }),
        });
        let arg = vec![0xff_u8; ARGV_MAX_BYTES / ARGV_MAX_ARGS];
        let argv = Argv::from_args(vec![arg; ARGV_MAX_ARGS]);
        let mut alert = sample();
        alert.rule_id = bad_text::<NAME_MAX_BYTES>();
        alert.title = bad_text::<TITLE_MAX_BYTES>();
        alert.attack = List::from_items(vec![TechniqueId::new(9999, Some(999)).unwrap(); 99]);
        alert.evidence.events = List::from_items(vec![alert.evidence.events.items()[0]; 99]);
        alert.evidence.processes = List::from_items((0..99).map(|_| ProcessEvidence {
            key: ProcessKey::new(u32::MAX, u64::MAX),
            snapshot: Some(Arc::clone(&snapshot)),
            argv: Some(argv.clone()),
            provenance: Some(BinaryProvenance {
                label: crate::Provenance::PackagedModified,
                package: Some(bad_text::<NAME_MAX_BYTES>()),
            }),
        }));
        alert.evidence.files = List::from_items((0..99).map(|_| FileEvidence {
            path: bad_text::<PATH_MAX_BYTES>(),
            id: Some(FileId::new(u64::MAX, u128::MAX)),
            sha256: Some(Sha256::from_bytes([0xff; 32])),
        }));
        alert.evidence.connections =
            List::from_items(vec![alert.evidence.connections.items()[0].clone(); 99]);
        alert.evidence.target = Some(Box::new(alert.evidence.processes.items()[0].clone()));
        alert.evidence.first_seen = Some(WallTime::from_unix_nanos(u64::MAX));
        alert.evidence.last_seen = Some(WallTime::from_unix_nanos(u64::MAX));
        alert.evidence.dedupe = Some(Box::new(DedupeKey {
            process: Some(ProcessKey::new(u32::MAX, u64::MAX)),
            object: List::from_items((0..99).map(|_| KeyPart {
                field: Ident::new(&"a".repeat(crate::limits::OTHER_NAME_MAX_BYTES)).unwrap(),
                value: bad_text::<PATH_MAX_BYTES>(),
            })),
        }));
        (alert, snapshot)
    }

    #[test]
    fn largest_alert_stays_under_one_mebibyte() {
        let (alert, _) = largest_alert();
        let size = serde_json::to_string(&alert).unwrap().len();
        println!("largest alert payload: {size} bytes of JSON");
        assert!(size < 1 << 20, "{size}");
    }
}
