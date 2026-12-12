//! Binary provenance: where the executable of a process comes from
//! (DETECTION.md, binary provenance).

use serde::{Deserialize, Serialize};

use crate::NameText;
use crate::payload::closed_enum;

closed_enum! {
    /// The provenance label of an executable, as the resolver (P3.6.2) sets
    /// it from the OS package database. Rules filter on it to cut noise from
    /// packaged binaries and to look harder at unknown ones.
    ///
    /// Only these four labels exist. Facts that lead to a label, such as a
    /// file written recently or one in a user-writable directory, are inputs
    /// to `unknown`, not labels of their own.
    ///
    /// Wire form: the lowercase name. Closed set, like severity: an unknown
    /// label is a decode error, so a reader older than the writer skips and
    /// counts that event. A platform whose trust facts do not fit these four
    /// (code signing on Windows or macOS, P8 and P9) adds a label as an
    /// additive change.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Provenance {
        /// Owned by an installed OS package and unchanged from what the
        /// package installed.
        PackagedUnmodified => "packaged_unmodified",
        /// Owned by an installed OS package, but its content or metadata
        /// differ from the package's record.
        PackagedModified => "packaged_modified",
        /// Not owned by a package, but known on this host (P3.6.2 fixes the
        /// criteria).
        LocalKnown => "local_known",
        /// None of the above.
        Unknown => "unknown",
    }
}

/// The binary provenance of a process: its label and, for packaged
/// binaries, the owning package.
///
/// The process tree (P1.3.4) keeps it per process and alerts carry it in
/// their evidence ([`ProcessEvidence`](crate::ProcessEvidence)); events do
/// not, because the resolver runs in the engine, after the sensors.
///
/// Wire form: `{"label":"packaged_unmodified","package":<Text>}`; `package`
/// omitted when there is none or it is not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BinaryProvenance {
    /// The label.
    pub label: Provenance,
    /// The owning package's name, for example `coreutils`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<NameText>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ParseError;

    #[test]
    fn labels_have_the_documented_names() {
        let expected = [
            (Provenance::PackagedUnmodified, "packaged_unmodified"),
            (Provenance::PackagedModified, "packaged_modified"),
            (Provenance::LocalKnown, "local_known"),
            (Provenance::Unknown, "unknown"),
        ];
        assert_eq!(Provenance::ALL.len(), expected.len());
        for (&label, (value, name)) in Provenance::ALL.iter().zip(expected) {
            assert_eq!(label, value);
            assert_eq!(label.as_str(), name);
            assert_eq!(label.to_string(), name);
            assert_eq!(Provenance::from_name(name), Ok(label));
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&label).unwrap(), json);
            assert_eq!(serde_json::from_str::<Provenance>(&json).unwrap(), label);
        }
        for bad in ["", "Unknown", "packaged", "signed", "unknown "] {
            assert_eq!(
                Provenance::from_name(bad),
                Err(ParseError::UnknownName),
                "{bad:?}"
            );
        }
        for bad in [r#""recent""#, "0", "null", r#"{"unknown":null}"#] {
            assert!(serde_json::from_str::<Provenance>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn provenance_has_the_pinned_wire_form() {
        let packaged = BinaryProvenance {
            label: Provenance::PackagedUnmodified,
            package: Some(NameText::from("coreutils")),
        };
        let json = r#"{"label":"packaged_unmodified","package":"coreutils"}"#;
        assert_eq!(serde_json::to_string(&packaged).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<BinaryProvenance>(json).unwrap(),
            packaged
        );
        let unknown = BinaryProvenance {
            label: Provenance::Unknown,
            package: None,
        };
        assert_eq!(
            serde_json::to_string(&unknown).unwrap(),
            r#"{"label":"unknown"}"#
        );
        assert_eq!(
            serde_json::from_str::<BinaryProvenance>(
                r#"{"label":"unknown","package":null,"future":1}"#
            )
            .unwrap(),
            unknown
        );
        for bad in [
            "{}",
            r#"{"package":"x"}"#,
            r#"{"label":"Unknown"}"#,
            r#"{"label":"unknown","package":7}"#,
            "[]",
        ] {
            assert!(
                serde_json::from_str::<BinaryProvenance>(bad).is_err(),
                "{bad}"
            );
        }
    }
}
