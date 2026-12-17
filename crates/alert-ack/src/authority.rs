//! How the helper reads polkit's `CheckAuthorization` answers. Two checks
//! of the identical tuple: first without interaction, which must ask for a
//! challenge, then once with `AllowUserInteraction`, which must authorize
//! without a challenge, dismissal, temporary grant or retention.

use antimalware_common::EventKey;

use crate::protocol::{Outcome, Reason};

/// `CheckAuthorization` flags of the first check.
pub const NO_INTERACTION: u32 = 0;

/// `CheckAuthorization` flags of the second check: `AllowUserInteraction`.
pub const ALLOW_USER_INTERACTION: u32 = 1;

/// The detail key polkit sets when the administrator dismissed the dialog.
pub const DISMISSED: &str = "polkit.dismissed";

/// The detail key of a temporary authorization (a retained grant).
pub const TEMPORARY: &str = "polkit.temporary_authorization_id";

/// The detail key saying the grant is retained after the challenge.
pub const RETAINED: &str = "polkit.retains_authorization_after_challenge";

/// The fields of a `CheckAuthorization` answer the helper uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthReply {
    /// `is_authorized`.
    pub authorized: bool,
    /// `is_challenge`.
    pub challenge: bool,
    /// [`DISMISSED`] is `"true"`.
    pub dismissed: bool,
    /// [`TEMPORARY`] is present.
    pub temporary: bool,
    /// [`RETAINED`] is present.
    pub retained: bool,
}

/// The `polkit.message` detail: fixed text and the validated key only.
pub fn message(key: &EventKey) -> String {
    format!("Authenticate as an administrator to acknowledge local alert {key}.")
}

/// The first, noninteractive check: only a challenge may continue. An
/// existing or retained grant means a policy weaker than the contract.
/// `None` is a failed call.
pub fn silent(reply: Option<&AuthReply>) -> Result<(), (Outcome, Reason)> {
    let Some(reply) = reply else {
        return Err((Outcome::Unavailable, Reason::AuthorityError));
    };
    if reply.authorized || reply.temporary || reply.retained {
        return Err((Outcome::Denied, Reason::PolicyWeakened));
    }
    if !reply.challenge {
        return Err((Outcome::Denied, Reason::PolicyRefused));
    }
    Ok(())
}

/// The second, interactive check: only an authorized answer without a
/// challenge, dismissal, temporary grant or retention may continue.
/// Dismissal is read from its detail only, never inferred from an error.
pub fn interactive(reply: Option<&AuthReply>) -> Result<(), (Outcome, Reason)> {
    let Some(reply) = reply else {
        return Err((Outcome::Unavailable, Reason::AuthorityError));
    };
    if reply.dismissed {
        return Err((Outcome::Cancelled, Reason::Dismissed));
    }
    if reply.authorized && (reply.temporary || reply.retained) {
        return Err((Outcome::Denied, Reason::PolicyWeakened));
    }
    if reply.authorized && !reply.challenge {
        return Ok(());
    }
    if reply.challenge {
        return Err((Outcome::Unavailable, Reason::NoAuthenticationAgent));
    }
    Err((Outcome::Denied, Reason::PolicyRefused))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(authorized: bool, challenge: bool) -> AuthReply {
        AuthReply {
            authorized,
            challenge,
            ..AuthReply::default()
        }
    }

    #[test]
    fn the_first_check_must_ask_for_a_challenge() {
        assert_eq!(silent(Some(&reply(false, true))), Ok(()));
        let weak = Err((Outcome::Denied, Reason::PolicyWeakened));
        assert_eq!(silent(Some(&reply(true, false))), weak);
        let retained = AuthReply {
            retained: true,
            ..reply(false, true)
        };
        assert_eq!(silent(Some(&retained)), weak);
        let temporary = AuthReply {
            temporary: true,
            ..reply(false, true)
        };
        assert_eq!(silent(Some(&temporary)), weak);
        assert_eq!(
            silent(Some(&reply(false, false))),
            Err((Outcome::Denied, Reason::PolicyRefused))
        );
        assert_eq!(
            silent(None),
            Err((Outcome::Unavailable, Reason::AuthorityError))
        );
    }

    #[test]
    fn the_second_check_must_authorize_freshly() {
        assert_eq!(interactive(Some(&reply(true, false))), Ok(()));
        let dismissed = AuthReply {
            dismissed: true,
            ..reply(false, false)
        };
        assert_eq!(
            interactive(Some(&dismissed)),
            Err((Outcome::Cancelled, Reason::Dismissed))
        );
        for weak in [
            AuthReply {
                temporary: true,
                ..reply(true, false)
            },
            AuthReply {
                retained: true,
                ..reply(true, false)
            },
        ] {
            assert_eq!(
                interactive(Some(&weak)),
                Err((Outcome::Denied, Reason::PolicyWeakened))
            );
        }
        assert_eq!(
            interactive(Some(&reply(false, true))),
            Err((Outcome::Unavailable, Reason::NoAuthenticationAgent))
        );
        assert_eq!(
            interactive(Some(&reply(false, false))),
            Err((Outcome::Denied, Reason::PolicyRefused))
        );
        assert_eq!(
            interactive(None),
            Err((Outcome::Unavailable, Reason::AuthorityError))
        );
    }

    #[test]
    fn the_message_is_fixed_text_and_the_key() {
        let key = EventKey {
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            event_id: antimalware_common::EventId::new(9),
        };
        assert_eq!(
            message(&key),
            "Authenticate as an administrator to acknowledge local alert \
             0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/9."
        );
    }
}
