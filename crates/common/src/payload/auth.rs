//! Authentication payloads.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{NameText, User};

open_enum! {
    /// The service that reported an authentication event.
    ///
    /// Wire form: the lowercase name. Open set: a sensor may report another
    /// service by name (a display manager, `cron`), and a reader that does
    /// not know the name keeps it in [`AuthService::Other`] instead of
    /// failing.
    AuthService {
        /// The SSH server.
        Sshd => "sshd",
        /// `sudo`.
        Sudo => "sudo",
        /// `su`.
        Su => "su",
        /// Console login (`login`).
        Login => "login",
    }
}

closed_enum! {
    /// Whether an authentication attempt succeeded.
    ///
    /// Wire form: the lowercase name. Closed set: an unknown name is a
    /// decode error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    Outcome {
        /// Authentication succeeded.
        Success => "success",
        /// Authentication failed or was refused.
        Failure => "failure",
    }
}

/// Payload of `auth.login`, `auth.sudo` and `auth.su`: one authentication
/// attempt as the service's log reports it.
///
/// The event's process is the service process that reported it (for example
/// the `sshd` session process), when known. Linking the session to the
/// processes it starts is P2.4.2.
///
/// Wire form: `{"service":"sshd","outcome":"failure","user":<User>,
/// "target_user":<User>,"source":"192.0.2.7","session":<Text>,"tty":<Text>}`;
/// `service` and `outcome` required, the others omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuthEvent {
    /// The reporting service.
    pub service: AuthService,
    /// Success or failure.
    pub outcome: Outcome,
    /// The account that logged in or tried to, or that ran `sudo` or `su`.
    /// A failed login can name an account that does not exist, so the id
    /// may be missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    /// For `sudo` and `su`: the account switched to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_user: Option<User>,
    /// The remote address the attempt came from (SSH).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// The login session id as the source reports it (for example the
    /// systemd-logind session). Opaque text; not the kernel session id of
    /// the process snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<NameText>,
    /// The terminal, for example `pts/1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<NameText>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UserId;

    #[test]
    fn auth_payload_has_the_pinned_wire_form() {
        let event = AuthEvent {
            service: AuthService::Sudo,
            outcome: Outcome::Success,
            user: Some(User {
                id: Some(UserId::from_uid(1000)),
                name: Some(NameText::from("alice")),
            }),
            target_user: Some(User {
                id: None,
                name: Some(NameText::from("root")),
            }),
            source: None,
            session: Some(NameText::from("3")),
            tty: Some(NameText::from("pts/1")),
        };
        let json = concat!(
            r#"{"service":"sudo","outcome":"success","#,
            r#""user":{"id":"1000","name":"alice"},"target_user":{"name":"root"},"#,
            r#""session":"3","tty":"pts/1"}"#
        );
        assert_eq!(serde_json::to_string(&event).unwrap(), json);
        assert_eq!(serde_json::from_str::<AuthEvent>(json).unwrap(), event);

        let failure = AuthEvent {
            service: AuthService::from_name("sshd-session").unwrap(),
            outcome: Outcome::Failure,
            user: None,
            target_user: None,
            source: Some("2001:db8::7".parse().unwrap()),
            session: None,
            tty: None,
        };
        let json = r#"{"service":"sshd-session","outcome":"failure","source":"2001:db8::7"}"#;
        assert_eq!(serde_json::to_string(&failure).unwrap(), json);
        assert_eq!(serde_json::from_str::<AuthEvent>(json).unwrap(), failure);
    }

    #[test]
    fn rejects_malformed_auth_payloads() {
        for bad in [
            "{}",
            r#"{"service":"sshd"}"#,
            r#"{"service":"sshd","outcome":"maybe"}"#,
            r#"{"service":"SSHD","outcome":"success"}"#,
            r#"{"service":"sshd","outcome":"success","source":"192.0.2.1:22"}"#,
            r#"{"service":"sshd","outcome":"success","user":"root"}"#,
            "null",
        ] {
            assert!(serde_json::from_str::<AuthEvent>(bad).is_err(), "{bad}");
        }
    }
}
