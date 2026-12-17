//! The helper's one-action state machine, free of I/O so every transition
//! is tested without a bus, an authority or an agent.
//!
//! One action at a time, globally: `Idle`, then `Authorizing` (requester
//! uid, authority owner, the silent check, the interactive check), then
//! `Ready` with a single-use token bound to the requester's unique name and
//! uid, the pinned authority, the frozen [`Target`] and a deadline, then
//! `Committing` while the agent request runs, then `Idle`. Competing
//! `Prepare` calls get `busy`; nothing queues. Every asynchronous answer
//! carries the generation it was asked for, and an answer for another
//! generation or phase is ignored, so a late callback never reaches the
//! next action. The token is consumed, and the state left, before any
//! agent I/O.

use std::mem;
use std::time::{Duration, Instant};

use crate::authority::{self, AuthReply};
use crate::protocol::{Outcome, Reason, Record, Target, Token};

/// From `Prepare` until the grant: requester lookup, both checks and the
/// administrator's authentication.
pub const AUTHORIZATION_DEADLINE: Duration = Duration::from_secs(60);

/// From the grant until `Commit` consumes it.
pub const COMMIT_DEADLINE: Duration = Duration::from_secs(2);

/// One action's generation number.
pub type Gen = usize;

/// What the bus layer must ask next. Its answer goes back to the machine
/// with the same generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// `GetConnectionUnixUser(sender)` at the bus: [`Machine::uid_resolved`].
    ResolveUid {
        /// The action.
        action: Gen,
        /// The requester's unique name, from the bus.
        sender: String,
    },
    /// `GetNameOwner("org.freedesktop.PolicyKit1")`:
    /// [`Machine::authority_resolved`].
    ResolveAuthority {
        /// The action.
        action: Gen,
    },
    /// `CheckAuthorization` at the pinned owner: [`Machine::checked`].
    Check(Check),
}

/// One `CheckAuthorization` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The action.
    pub action: Gen,
    /// The pinned unique name of the authority.
    pub authority: String,
    /// The `system-bus-name` subject: the requester's unique name.
    pub subject: String,
    /// The `polkit.message` detail.
    pub message: String,
    /// `AllowUserInteraction` (the second check) or none (the first).
    pub interactive: bool,
    /// The cancellation id, unique per action.
    pub cancel_id: String,
    /// When the action expires; the call's own timeout ends there.
    pub deadline: Instant,
}

impl Check {
    /// The `CheckAuthorization` flags.
    pub const fn flags(&self) -> u32 {
        if self.interactive {
            authority::ALLOW_USER_INTERACTION
        } else {
            authority::NO_INTERACTION
        }
    }
}

/// `CancelCheckAuthorization` for a check still outstanding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancel {
    /// The pinned unique name of the authority.
    pub authority: String,
    /// The outstanding check's cancellation id.
    pub cancel_id: String,
}

/// An action's preparation ended: answer the pending `Prepare` of `action`
/// (if any) with `record.outcome` and `token`, journal `record` and send
/// `cancel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finish {
    /// The action.
    pub action: Gen,
    /// The journal record and outcome.
    pub record: Record,
    /// The token, with [`Outcome::Ready`] only.
    pub token: Option<Token>,
    /// A check to cancel.
    pub cancel: Option<Cancel>,
}

/// What happens after an asynchronous answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The answer was for another generation or phase.
    Ignore,
    /// Ask this next.
    Next(Effect),
    /// The preparation ended.
    Finish(Finish),
}

/// A consumed grant: send the conditional `alerts.ack` for `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatch {
    /// The frozen target.
    pub target: Target,
    /// The requester's uid, for the journal.
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Uid,
    Authority,
    Silent,
    Interactive,
}

#[derive(Debug)]
struct Pending {
    action: Gen,
    sender: String,
    uid: Option<u32>,
    target: Target,
    deadline: Instant,
    authority: Option<String>,
    phase: Phase,
}

#[derive(Debug)]
struct Grant {
    action: Gen,
    sender: String,
    uid: u32,
    authority: String,
    target: Target,
    token: Token,
    deadline: Instant,
}

#[derive(Debug)]
enum State {
    Idle,
    Authorizing(Pending),
    Ready(Grant),
    Committing,
}

/// The state machine (module docs).
#[derive(Debug)]
pub struct Machine {
    last: Gen,
    state: State,
    /// The last consumed token, to tell a replay from a missing grant.
    consumed: Option<Token>,
}

impl Default for Machine {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine {
    /// An idle machine.
    pub const fn new() -> Self {
        Self {
            last: 0,
            state: State::Idle,
            consumed: None,
        }
    }

    /// Whether no action is pending.
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    /// `Prepare` from `sender` (the bus's unique name). `target` is `None`
    /// when the arguments were invalid. `Err` is answered at once.
    pub fn prepare(
        &mut self,
        now: Instant,
        sender: &str,
        target: Option<Target>,
    ) -> Result<Effect, Record> {
        let Some(target) = target.filter(|_| is_unique(sender)) else {
            return Err(Record::new(
                None,
                None,
                Outcome::Rejected,
                Reason::InvalidInput,
            ));
        };
        if !self.is_idle() {
            return Err(Record::new(
                None,
                Some(target.key),
                Outcome::Unavailable,
                Reason::Busy,
            ));
        }
        self.last = self.last.wrapping_add(1);
        let action = self.last;
        self.state = State::Authorizing(Pending {
            action,
            sender: sender.to_owned(),
            uid: None,
            target,
            deadline: now + AUTHORIZATION_DEADLINE,
            authority: None,
            phase: Phase::Uid,
        });
        Ok(Effect::ResolveUid {
            action,
            sender: sender.to_owned(),
        })
    }

    fn pending(&mut self, action: Gen, phases: &[Phase]) -> Option<&mut Pending> {
        match &mut self.state {
            State::Authorizing(p) if p.action == action && phases.contains(&p.phase) => Some(p),
            _ => None,
        }
    }

    /// The requester's uid (`None`: the bus could not say). `eligible`
    /// checks current admin group membership; root is never eligible.
    pub fn uid_resolved(
        &mut self,
        action: Gen,
        now: Instant,
        uid: Option<u32>,
        eligible: impl FnOnce(u32) -> bool,
    ) -> Step {
        let Some(p) = self.pending(action, &[Phase::Uid]) else {
            return Step::Ignore;
        };
        let failure = if now >= p.deadline {
            (Outcome::Unavailable, Reason::Expired)
        } else if let Some(uid) = uid {
            p.uid = Some(uid);
            if uid != 0 && eligible(uid) {
                p.phase = Phase::Authority;
                return Step::Next(Effect::ResolveAuthority { action });
            }
            (Outcome::Rejected, Reason::NotEligible)
        } else {
            (Outcome::Unavailable, Reason::NoRequesterUid)
        };
        Step::Finish(self.end(failure, false))
    }

    /// The authority's current unique owner (`None`: no owner).
    pub fn authority_resolved(&mut self, action: Gen, now: Instant, owner: Option<String>) -> Step {
        let Some(p) = self.pending(action, &[Phase::Authority]) else {
            return Step::Ignore;
        };
        let failure = if now >= p.deadline {
            (Outcome::Unavailable, Reason::Expired)
        } else if let Some(owner) = owner.filter(|o| is_unique(o)) {
            p.authority = Some(owner.clone());
            p.phase = Phase::Silent;
            return Step::Next(Effect::Check(check(p, owner, false)));
        } else {
            (Outcome::Unavailable, Reason::NoAuthority)
        };
        Step::Finish(self.end(failure, false))
    }

    /// A `CheckAuthorization` answer (`None`: the call failed). `random`
    /// makes the token after the second check passed; `None` fails closed.
    pub fn checked(
        &mut self,
        action: Gen,
        now: Instant,
        reply: Option<AuthReply>,
        random: impl FnOnce() -> Option<Token>,
    ) -> Step {
        let Some(p) = self.pending(action, &[Phase::Silent, Phase::Interactive]) else {
            return Step::Ignore;
        };
        if now >= p.deadline {
            return Step::Finish(self.end((Outcome::Unavailable, Reason::Expired), false));
        }
        if p.phase == Phase::Silent {
            return match authority::silent(reply.as_ref()) {
                Ok(()) => {
                    p.phase = Phase::Interactive;
                    let owner = p.authority.clone().unwrap_or_default();
                    Step::Next(Effect::Check(check(p, owner, true)))
                }
                Err(failure) => Step::Finish(self.end(failure, false)),
            };
        }
        if let Err(failure) = authority::interactive(reply.as_ref()) {
            return Step::Finish(self.end(failure, false));
        }
        let Some(token) = random() else {
            return Step::Finish(self.end((Outcome::Unavailable, Reason::NoRandom), false));
        };
        let State::Authorizing(p) = mem::replace(&mut self.state, State::Idle) else {
            return Step::Ignore;
        };
        let (Some(uid), Some(authority)) = (p.uid, p.authority) else {
            return Step::Finish(Finish {
                action,
                record: Record::new(
                    p.uid,
                    Some(p.target.key),
                    Outcome::Unavailable,
                    Reason::AuthorityError,
                ),
                token: None,
                cancel: None,
            });
        };
        let record = Record::new(
            Some(uid),
            Some(p.target.key),
            Outcome::Ready,
            Reason::Authorized,
        );
        self.state = State::Ready(Grant {
            action,
            sender: p.sender,
            uid,
            authority,
            target: p.target,
            token,
            deadline: now + COMMIT_DEADLINE,
        });
        Step::Finish(Finish {
            action,
            record,
            token: Some(token),
            cancel: None,
        })
    }

    /// `Commit(token)` from `sender`. On `Ok` the grant is consumed, the
    /// machine waits in `Committing` until [`committed`](Self::committed),
    /// and the caller sends the agent request. `Err` is answered at once and
    /// nothing reaches the agent. Another sender's call leaves the grant
    /// alone; the holder's call with another token consumes it.
    pub fn commit(
        &mut self,
        now: Instant,
        sender: &str,
        token: &[u8],
        eligible: impl FnOnce(u32) -> bool,
    ) -> Result<Dispatch, Record> {
        let reject = |key, reason| Record::new(None, key, Outcome::Rejected, reason);
        match &self.state {
            State::Idle => {
                let replay = self.consumed.is_some_and(|c| same_token(&c, token));
                return Err(reject(
                    None,
                    if replay {
                        Reason::Replay
                    } else {
                        Reason::NoGrant
                    },
                ));
            }
            State::Committing => return Err(reject(None, Reason::Replay)),
            State::Authorizing(p) => {
                let reason = if p.sender == sender {
                    Reason::Early
                } else {
                    Reason::WrongSender
                };
                return Err(reject(Some(p.target.key), reason));
            }
            State::Ready(g) if g.sender != sender => {
                return Err(reject(Some(g.target.key), Reason::WrongSender));
            }
            State::Ready(_) => {}
        }
        let State::Ready(grant) = mem::replace(&mut self.state, State::Idle) else {
            return Err(reject(None, Reason::NoGrant));
        };
        self.consumed = Some(grant.token);
        let failure = if !same_token(&grant.token, token) {
            (Outcome::Rejected, Reason::Mismatch)
        } else if now >= grant.deadline {
            (Outcome::Unavailable, Reason::Expired)
        } else if !eligible(grant.uid) {
            (Outcome::Rejected, Reason::NotEligible)
        } else {
            self.state = State::Committing;
            return Ok(Dispatch {
                target: grant.target,
                uid: grant.uid,
            });
        };
        Err(Record::new(
            Some(grant.uid),
            Some(grant.target.key),
            failure.0,
            failure.1,
        ))
    }

    /// The agent request of the dispatched action ended.
    pub fn committed(&mut self) {
        if matches!(self.state, State::Committing) {
            self.state = State::Idle;
        }
    }

    /// The bus says `name` disconnected: its preparation or grant ends as
    /// cancelled, and an outstanding check is cancelled.
    pub fn requester_gone(&mut self, name: &str) -> Option<Finish> {
        let ours = match &self.state {
            State::Authorizing(p) => p.sender == name,
            State::Ready(g) => g.sender == name,
            State::Idle | State::Committing => false,
        };
        ours.then(|| self.end((Outcome::Cancelled, Reason::RequesterGone), true))
    }

    /// The authority's name changed owner from `old`: a preparation or grant
    /// pinned to `old` ends. Nothing to cancel at an owner that is gone.
    pub fn authority_lost(&mut self, old: &str) -> Option<Finish> {
        let ours = match &self.state {
            State::Authorizing(p) => p.authority.as_deref() == Some(old),
            State::Ready(g) => g.authority == old,
            State::Idle | State::Committing => false,
        };
        ours.then(|| self.end((Outcome::Unavailable, Reason::AuthorityLost), false))
    }

    /// A deadline timer fired: ends a preparation or grant past its
    /// deadline, cancelling an outstanding check.
    pub fn expire(&mut self, now: Instant) -> Option<Finish> {
        let due = match &self.state {
            State::Authorizing(p) => now >= p.deadline,
            State::Ready(g) => now >= g.deadline,
            State::Idle | State::Committing => false,
        };
        due.then(|| self.end((Outcome::Unavailable, Reason::Expired), true))
    }

    /// Ends the preparation or grant and goes idle.
    fn end(&mut self, (outcome, reason): (Outcome, Reason), cancel: bool) -> Finish {
        match mem::replace(&mut self.state, State::Idle) {
            State::Authorizing(p) => {
                let outstanding = matches!(p.phase, Phase::Silent | Phase::Interactive);
                let cancel = p
                    .authority
                    .filter(|_| cancel && outstanding)
                    .map(|authority| Cancel {
                        authority,
                        cancel_id: cancel_id(p.action),
                    });
                Finish {
                    action: p.action,
                    record: Record::new(p.uid, Some(p.target.key), outcome, reason),
                    token: None,
                    cancel,
                }
            }
            State::Ready(g) => Finish {
                action: g.action,
                record: Record::new(Some(g.uid), Some(g.target.key), outcome, reason),
                token: None,
                cancel: None,
            },
            other => {
                self.state = other;
                Finish {
                    action: 0,
                    record: Record::new(None, None, outcome, reason),
                    token: None,
                    cancel: None,
                }
            }
        }
    }
}

fn check(p: &Pending, authority: String, interactive: bool) -> Check {
    Check {
        action: p.action,
        authority,
        subject: p.sender.clone(),
        message: authority::message(&p.target.key),
        interactive,
        cancel_id: cancel_id(p.action),
        deadline: p.deadline,
    }
}

/// The cancellation id of an action's checks: unique per action of this
/// helper connection, which polkit requires per caller.
pub fn cancel_id(action: Gen) -> String {
    format!("antimalware-alert-ack-{action}")
}

/// A bus unique name (`:1.42`), as the bus sets in the sender field.
fn is_unique(name: &str) -> bool {
    name.len() > 1 && name.len() <= 255 && name.starts_with(':') && !name.contains('\0')
}

/// Compares without an early exit on the first differing byte.
fn same_token(token: &Token, other: &[u8]) -> bool {
    token.len() == other.len()
        && token
            .iter()
            .zip(other)
            .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests;
