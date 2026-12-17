//! The bus interface of the helper: names, the frozen target, outcome bytes
//! and the reasons the helper journals. Pure data, no I/O.

use std::fmt;

use antimalware_common::{BootId, Cursor, EventId, EventKey};

/// The well-known name the helper owns on the system bus.
pub const BUS_NAME: &str = "org.antimalware.AlertAck1";

/// The helper's only object.
pub const OBJECT_PATH: &str = "/org/antimalware/AlertAck1";

/// The helper's only interface: `Prepare` and `Commit`.
pub const INTERFACE: &str = "org.antimalware.AlertAck1";

/// The polkit action the helper checks, never one a caller names.
pub const ACTION_ID: &str = "org.antimalware.alerts.ack";

/// The largest call body the helper looks at; larger ones are rejected
/// before any argument is copied.
pub const BODY_MAX_BYTES: usize = 256;

/// The longest canonical alert key: a 36-byte UUID, `/` and at most 20
/// decimal digits.
pub const KEY_MAX_BYTES: usize = 57;

/// The size of a readiness token.
pub const TOKEN_BYTES: usize = 32;

/// A single-use readiness token: opaque random bytes, in memory only.
pub type Token = [u8; TOKEN_BYTES];

/// The only body `Prepare` accepts: key, cursor, serving agent boot id.
pub const PREPARE_SIGNATURE: &str = "(sss)";

/// The only body `Commit` accepts: the token.
pub const COMMIT_SIGNATURE: &str = "(ay)";

/// Introspection data of the interface. GIO rejects calls of other
/// methods or signatures before the helper sees them; the helper checks
/// again.
pub const INTROSPECTION: &str = r#"<node>
  <interface name="org.antimalware.AlertAck1">
    <method name="Prepare">
      <arg name="key" type="s" direction="in"/>
      <arg name="if_cursor" type="s" direction="in"/>
      <arg name="if_agent_boot_id" type="s" direction="in"/>
      <arg name="outcome" type="y" direction="out"/>
      <arg name="token" type="ay" direction="out"/>
    </method>
    <method name="Commit">
      <arg name="token" type="ay" direction="in"/>
      <arg name="outcome" type="y" direction="out"/>
    </method>
  </interface>
</node>"#;

/// What one acknowledgement is about, frozen at `Prepare`: the alert key,
/// the reviewed alert line's own cursor and the boot id of the agent that
/// served the review. Never changed afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The alert.
    pub key: EventKey,
    /// The `cursor` of the reviewed `alert` line (never a page cursor).
    pub cursor: Cursor,
    /// The serving agent's `Status.boot_id` (not the key's boot id).
    pub agent_boot_id: BootId,
}

impl Target {
    /// Parses the three `Prepare` strings. Only canonical forms pass: a
    /// lowercase hyphenated UUID, `/` and an unpadded decimal `u64`; a
    /// [`Cursor`]; a lowercase hyphenated UUID. `None` for anything else.
    pub fn parse(key: &str, cursor: &str, agent_boot_id: &str) -> Option<Self> {
        if key.len() > KEY_MAX_BYTES {
            return None;
        }
        let (boot, event) = key.split_once('/')?;
        let event_id = EventId::new(event.parse().ok()?);
        if event_id.to_string() != event {
            return None;
        }
        Some(Self {
            key: EventKey {
                boot_id: canonical_uuid(boot)?,
                event_id,
            },
            cursor: Cursor::new(cursor).ok()?,
            agent_boot_id: canonical_uuid(agent_boot_id)?,
        })
    }
}

fn canonical_uuid(text: &str) -> Option<BootId> {
    let id: BootId = text.parse().ok()?;
    (id.to_string() == text).then_some(id)
}

/// The one byte a call returns. `Prepare` returns [`Outcome::Ready`] with a
/// token or a terminal outcome without one; `Commit` returns a terminal
/// outcome. Values are stable: a client maps unknown bytes to
/// [`Outcome::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Outcome {
    /// `Prepare` only: authorized; the token may be committed once, within
    /// the commit deadline. Not a success.
    Ready = 1,
    /// A complete matching agent answer: the alert is acknowledged.
    Acknowledged = 2,
    /// Cancelled before `Commit`: the requester went away, or the
    /// administrator dismissed the authentication. Nothing was written.
    Cancelled = 3,
    /// Policy refused or authentication failed. Nothing was written.
    Denied = 4,
    /// The authority, the agent or the helper could not serve the action,
    /// or a deadline passed, all before anything reached the agent.
    /// Nothing was written.
    Unavailable = 5,
    /// The agent refused the request without writing (not found, invalid,
    /// permission, an incompatible agent). Review again.
    Refused = 6,
    /// The agent refused because the reviewed revision or the serving
    /// agent changed. Nothing was written. Review again.
    Stale = 7,
    /// The helper rejected the call itself: bad input, an ineligible
    /// caller, no matching grant, another sender's grant, an early or
    /// replayed `Commit`. Nothing reached the agent.
    Rejected = 8,
    /// The request may have reached the agent and its answer is missing,
    /// incomplete or uncertain: review the alert's state and history.
    /// Never retry automatically.
    Unknown = 9,
}

impl Outcome {
    /// Every outcome, in byte order.
    pub const ALL: [Self; 9] = [
        Self::Ready,
        Self::Acknowledged,
        Self::Cancelled,
        Self::Denied,
        Self::Unavailable,
        Self::Refused,
        Self::Stale,
        Self::Rejected,
        Self::Unknown,
    ];

    /// The wire byte.
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The outcome of a wire byte; `None` for a byte this version does not
    /// know (a client treats it as [`Outcome::Unknown`]).
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.byte() == byte)
    }

    /// The journal name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Acknowledged => "acknowledged",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Unavailable => "unavailable",
            Self::Refused => "refused",
            Self::Stale => "stale",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }
}

/// Why an outcome happened, for the helper's journal record only. Never
/// sent to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Both authorization checks passed; a token was issued.
    Authorized,
    /// The agent answered with the acknowledged alert.
    Acknowledged,
    /// A malformed body, signature, descriptor or argument.
    InvalidInput,
    /// Another action is pending.
    Busy,
    /// The requester is root or not in the admin group.
    NotEligible,
    /// The bus could not name the requester's uid.
    NoRequesterUid,
    /// No authority owns its name.
    NoAuthority,
    /// The pinned authority went away or was replaced.
    AuthorityLost,
    /// The authority call failed or answered something unreadable.
    AuthorityError,
    /// Policy says no.
    PolicyRefused,
    /// Policy grants without a fresh challenge, or retains the grant.
    PolicyWeakened,
    /// The authority wanted a challenge but had no authentication agent.
    NoAuthenticationAgent,
    /// The administrator dismissed the authentication dialog.
    Dismissed,
    /// The system random source failed: no token.
    NoRandom,
    /// The requester's bus connection closed.
    RequesterGone,
    /// A deadline passed.
    Expired,
    /// `Commit` before the grant.
    Early,
    /// `Commit` from a sender that does not hold the grant.
    WrongSender,
    /// `Commit` with another token: the grant is consumed.
    Mismatch,
    /// `Commit` without a grant.
    NoGrant,
    /// `Commit` with a token already consumed.
    Replay,
    /// The agent worker could not start.
    NoWorker,
    /// The request line could not be built.
    Encode,
    /// No agent socket, or nothing listens on it.
    AgentUnreachable,
    /// The socket, its directories or its peer are not root's.
    AgentUntrusted,
    /// The agent's backlog is full, or it refused the connection as busy
    /// before reading the request.
    AgentBusy,
    /// The agent refused the request without writing.
    AgentRefused,
    /// The agent found the revision or the serving agent changed.
    AgentStale,
    /// The agent closed the connection or failed after the request.
    AgentLost,
    /// No complete answer within the agent deadline.
    AgentTimeout,
    /// An unreadable, unexpected or incomplete answer.
    AgentMalformed,
    /// An answer for another alert or another acknowledging user.
    AgentMismatch,
    /// `busy`, `unavailable`, `internal` or an unknown code after the
    /// request was sent.
    AgentFailed,
}

impl Reason {
    /// The journal name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::Acknowledged => "acknowledged",
            Self::InvalidInput => "invalid_input",
            Self::Busy => "busy",
            Self::NotEligible => "not_eligible",
            Self::NoRequesterUid => "no_requester_uid",
            Self::NoAuthority => "no_authority",
            Self::AuthorityLost => "authority_lost",
            Self::AuthorityError => "authority_error",
            Self::PolicyRefused => "policy_refused",
            Self::PolicyWeakened => "policy_weakened",
            Self::NoAuthenticationAgent => "no_authentication_agent",
            Self::Dismissed => "dismissed",
            Self::NoRandom => "no_random",
            Self::RequesterGone => "requester_gone",
            Self::Expired => "expired",
            Self::Early => "early",
            Self::WrongSender => "wrong_sender",
            Self::Mismatch => "mismatch",
            Self::NoGrant => "no_grant",
            Self::Replay => "replay",
            Self::NoWorker => "no_worker",
            Self::Encode => "encode",
            Self::AgentUnreachable => "agent_unreachable",
            Self::AgentUntrusted => "agent_untrusted",
            Self::AgentBusy => "agent_busy",
            Self::AgentRefused => "agent_refused",
            Self::AgentStale => "agent_stale",
            Self::AgentLost => "agent_lost",
            Self::AgentTimeout => "agent_timeout",
            Self::AgentMalformed => "agent_malformed",
            Self::AgentMismatch => "agent_mismatch",
            Self::AgentFailed => "agent_failed",
        }
    }
}

/// One bounded journal record: the bus-resolved requester uid (when
/// known), the canonical alert key (when valid), the outcome and why. No
/// token, sender name, evidence, raw error or message text. Neither uid
/// identifies the administrator who authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The requester's uid from `GetConnectionUnixUser`.
    pub uid: Option<u32>,
    /// The alert.
    pub key: Option<EventKey>,
    /// What the caller was told.
    pub outcome: Outcome,
    /// Why.
    pub reason: Reason,
}

impl Record {
    /// A record.
    pub const fn new(
        uid: Option<u32>,
        key: Option<EventKey>,
        outcome: Outcome,
        reason: Reason,
    ) -> Self {
        Self {
            uid,
            key,
            outcome,
            reason,
        }
    }
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("requester_uid=")?;
        match self.uid {
            Some(uid) => write!(f, "{uid}")?,
            None => f.write_str("-")?,
        }
        f.write_str(" alert=")?;
        match self.key {
            Some(key) => write!(f, "{key}")?,
            None => f.write_str("-")?,
        }
        write!(
            f,
            " outcome={} reason={}",
            self.outcome.name(),
            self.reason.name()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    const AGENT: &str = "11111111-2222-4333-8444-555555555555";

    #[test]
    fn only_canonical_targets_parse() {
        let key = format!("{BOOT}/42");
        let target = Target::parse(&key, "c42", AGENT).unwrap();
        assert_eq!(target.key.to_string(), key);
        assert_eq!(target.cursor.as_str(), "c42");
        assert_eq!(target.agent_boot_id.to_string(), AGENT);
        let max = format!("{BOOT}/{}", u64::MAX);
        assert_eq!(max.len(), KEY_MAX_BYTES);
        assert!(Target::parse(&max, "c", AGENT).is_some());
        let long_cursor = "x".repeat(128);
        assert!(Target::parse(&key, &long_cursor, AGENT).is_some());
        let upper = BOOT.to_uppercase();
        for (key, cursor, agent) in [
            (format!("{upper}/42"), "c42", AGENT),
            (format!("{BOOT}/042"), "c42", AGENT),
            (format!("{BOOT}/+42"), "c42", AGENT),
            (format!("{BOOT}/-1"), "c42", AGENT),
            (format!("{BOOT}/18446744073709551616"), "c42", AGENT),
            (format!("{BOOT}/"), "c42", AGENT),
            (format!("{BOOT}42"), "c42", AGENT),
            (format!("{BOOT}/42/1"), "c42", AGENT),
            (format!(" {BOOT}/42"), "c42", AGENT),
            (key.clone(), "", AGENT),
            (key.clone(), "c 42", AGENT),
            (key.clone(), "c\u{e9}", AGENT),
            (key.clone(), &"x".repeat(129), AGENT),
            (key.clone(), "c42", &upper),
            (key.clone(), "c42", "11111111222243338444555555555555"),
            (key.clone(), "c42", ""),
        ] {
            assert!(
                Target::parse(&key, cursor, agent).is_none(),
                "{key:?} {cursor:?} {agent:?}"
            );
        }
    }

    #[test]
    fn outcome_bytes_are_distinct_and_stable() {
        let bytes: Vec<u8> = Outcome::ALL.iter().map(|o| o.byte()).collect();
        assert_eq!(bytes, (1..=9).collect::<Vec<u8>>());
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::from_byte(outcome.byte()), Some(outcome));
        }
        assert_eq!(Outcome::from_byte(0), None);
        assert_eq!(Outcome::from_byte(10), None);
    }

    #[test]
    fn records_hold_no_secret_or_free_text() {
        let key = Target::parse(&format!("{BOOT}/7"), "c7", AGENT)
            .unwrap()
            .key;
        let record = Record::new(
            Some(1000),
            Some(key),
            Outcome::Denied,
            Reason::PolicyRefused,
        );
        assert_eq!(
            record.to_string(),
            format!("requester_uid=1000 alert={BOOT}/7 outcome=denied reason=policy_refused")
        );
        let none = Record::new(None, None, Outcome::Rejected, Reason::InvalidInput);
        assert_eq!(
            none.to_string(),
            "requester_uid=- alert=- outcome=rejected reason=invalid_input"
        );
    }
}
