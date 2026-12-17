use super::*;

const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const AGENT: &str = "11111111-2222-4333-8444-555555555555";
const ME: &str = ":1.42";
const OTHER: &str = ":1.43";
const POLKIT: &str = ":1.7";
const TOKEN: Token = [7; 32];

fn target(event: u64) -> Target {
    Target::parse(&format!("{BOOT}/{event}"), &format!("c{event}"), AGENT).unwrap()
}

fn yes(_: u32) -> bool {
    true
}

fn no(_: u32) -> bool {
    false
}

fn challenge() -> Option<AuthReply> {
    Some(AuthReply {
        challenge: true,
        ..AuthReply::default()
    })
}

fn granted() -> Option<AuthReply> {
    Some(AuthReply {
        authorized: true,
        ..AuthReply::default()
    })
}

fn finish(step: Step) -> Finish {
    match step {
        Step::Finish(f) => f,
        other => panic!("expected Finish, got {other:?}"),
    }
}

fn effect(step: Step) -> Effect {
    match step {
        Step::Next(e) => e,
        other => panic!("expected Next, got {other:?}"),
    }
}

fn check_of(step: Step) -> Check {
    match effect(step) {
        Effect::Check(c) => c,
        other => panic!("expected Check, got {other:?}"),
    }
}

/// Runs a preparation by `sender` up to the interactive check: the
/// machine, the generation, the interactive check.
fn to_interactive(m: &mut Machine, now: Instant, sender: &str) -> (Gen, Check) {
    let Ok(Effect::ResolveUid {
        action,
        sender: asked,
    }) = m.prepare(now, sender, Some(target(9)))
    else {
        panic!("prepare refused");
    };
    assert_eq!(asked, sender);
    assert_eq!(
        effect(m.uid_resolved(action, now, Some(1000), yes)),
        Effect::ResolveAuthority { action }
    );
    let silent = check_of(m.authority_resolved(action, now, Some(POLKIT.to_owned())));
    assert!(!silent.interactive);
    assert_eq!(silent.flags(), 0);
    let interactive = check_of(m.checked(action, now, challenge(), || None));
    (action, interactive)
}

fn to_ready(m: &mut Machine, now: Instant) -> Gen {
    let (action, _) = to_interactive(m, now, ME);
    let f = finish(m.checked(action, now, granted(), || Some(TOKEN)));
    assert_eq!(f.record.outcome, Outcome::Ready);
    action
}

#[test]
fn one_authorized_action_dispatches_the_frozen_target_once() {
    let now = Instant::now();
    let mut m = Machine::new();
    let (action, check) = to_interactive(&mut m, now, ME);
    assert_eq!(
        check,
        Check {
            action,
            authority: POLKIT.to_owned(),
            subject: ME.to_owned(),
            message: format!(
                "Authenticate as an administrator to acknowledge local alert {BOOT}/9."
            ),
            interactive: true,
            cancel_id: cancel_id(action),
            deadline: now + AUTHORIZATION_DEADLINE,
        }
    );
    assert_eq!(check.flags(), 1);
    let ready = finish(m.checked(action, now, granted(), || Some(TOKEN)));
    assert_eq!(
        ready,
        Finish {
            action,
            record: Record::new(
                Some(1000),
                Some(target(9).key),
                Outcome::Ready,
                Reason::Authorized
            ),
            token: Some(TOKEN),
            cancel: None,
        }
    );
    let dispatch = m.commit(now, ME, &TOKEN, yes).unwrap();
    assert_eq!(
        dispatch,
        Dispatch {
            target: target(9),
            uid: 1000
        }
    );
    // Consumed before agent I/O: a concurrent or repeated commit fails.
    assert_eq!(
        m.commit(now, ME, &TOKEN, yes).unwrap_err().reason,
        Reason::Replay
    );
    assert_eq!(
        m.prepare(now, ME, Some(target(9))).unwrap_err().reason,
        Reason::Busy
    );
    m.committed();
    assert!(m.is_idle());
    let replay = m.commit(now, ME, &TOKEN, yes).unwrap_err();
    assert_eq!(
        (replay.outcome, replay.reason),
        (Outcome::Rejected, Reason::Replay)
    );
    let none = m.commit(now, ME, &[8; 32], yes).unwrap_err();
    assert_eq!(
        (none.outcome, none.reason),
        (Outcome::Rejected, Reason::NoGrant)
    );
}

#[test]
fn invalid_input_and_competing_preparations_are_refused() {
    let now = Instant::now();
    let mut m = Machine::new();
    let bad = m.prepare(now, ME, None).unwrap_err();
    assert_eq!(
        (bad.outcome, bad.reason),
        (Outcome::Rejected, Reason::InvalidInput)
    );
    for sender in ["", ":", "org.example.Name", "1.42"] {
        let bad = m.prepare(now, sender, Some(target(1))).unwrap_err();
        assert_eq!(bad.reason, Reason::InvalidInput, "{sender:?}");
    }
    assert!(m.is_idle());
    let Ok(Effect::ResolveUid { action, .. }) = m.prepare(now, ME, Some(target(1))) else {
        panic!("prepare refused");
    };
    let busy = m.prepare(now, OTHER, Some(target(2))).unwrap_err();
    assert_eq!(
        (busy.outcome, busy.reason, busy.key),
        (Outcome::Unavailable, Reason::Busy, Some(target(2).key))
    );
    // The first action is unaffected.
    assert_eq!(
        effect(m.uid_resolved(action, now, Some(1000), yes)),
        Effect::ResolveAuthority { action }
    );
}

#[test]
fn only_eligible_non_root_requesters_get_a_check() {
    let now = Instant::now();
    for (uid, eligible, outcome, reason) in [
        (
            Some(0),
            yes as fn(u32) -> bool,
            Outcome::Rejected,
            Reason::NotEligible,
        ),
        (Some(1000), no, Outcome::Rejected, Reason::NotEligible),
        (None, yes, Outcome::Unavailable, Reason::NoRequesterUid),
    ] {
        let mut m = Machine::new();
        let Ok(Effect::ResolveUid { action, .. }) = m.prepare(now, ME, Some(target(1))) else {
            panic!("prepare refused");
        };
        let f = finish(m.uid_resolved(action, now, uid, eligible));
        assert_eq!((f.record.outcome, f.record.reason), (outcome, reason));
        assert_eq!(f.cancel, None);
        assert!(m.is_idle());
    }
}

#[test]
fn a_missing_authority_is_unavailable() {
    let now = Instant::now();
    for owner in [
        None,
        Some(String::new()),
        Some("org.freedesktop.PolicyKit1".to_owned()),
    ] {
        let mut m = Machine::new();
        let Ok(Effect::ResolveUid { action, .. }) = m.prepare(now, ME, Some(target(1))) else {
            panic!("prepare refused");
        };
        m.uid_resolved(action, now, Some(1000), yes);
        let f = finish(m.authority_resolved(action, now, owner));
        assert_eq!(f.record.reason, Reason::NoAuthority);
        assert_eq!(f.record.outcome, Outcome::Unavailable);
    }
}

#[test]
fn authorization_results_map_to_distinct_outcomes() {
    let now = Instant::now();
    let weak = Some(AuthReply {
        authorized: true,
        ..AuthReply::default()
    });
    // First check.
    for (reply, outcome, reason) in [
        (weak, Outcome::Denied, Reason::PolicyWeakened),
        (
            Some(AuthReply::default()),
            Outcome::Denied,
            Reason::PolicyRefused,
        ),
        (None, Outcome::Unavailable, Reason::AuthorityError),
    ] {
        let mut m = Machine::new();
        let Ok(Effect::ResolveUid { action, .. }) = m.prepare(now, ME, Some(target(1))) else {
            panic!("prepare refused");
        };
        m.uid_resolved(action, now, Some(1000), yes);
        m.authority_resolved(action, now, Some(POLKIT.to_owned()));
        let f = finish(m.checked(action, now, reply, || Some(TOKEN)));
        assert_eq!((f.record.outcome, f.record.reason), (outcome, reason));
        assert_eq!(f.token, None);
        assert!(m.is_idle());
    }
    // Second check.
    for (reply, outcome, reason) in [
        (
            Some(AuthReply {
                dismissed: true,
                ..AuthReply::default()
            }),
            Outcome::Cancelled,
            Reason::Dismissed,
        ),
        (
            Some(AuthReply::default()),
            Outcome::Denied,
            Reason::PolicyRefused,
        ),
        (
            challenge(),
            Outcome::Unavailable,
            Reason::NoAuthenticationAgent,
        ),
        (
            Some(AuthReply {
                authorized: true,
                retained: true,
                ..AuthReply::default()
            }),
            Outcome::Denied,
            Reason::PolicyWeakened,
        ),
        (None, Outcome::Unavailable, Reason::AuthorityError),
    ] {
        let mut m = Machine::new();
        let (action, _) = to_interactive(&mut m, now, ME);
        let f = finish(m.checked(action, now, reply, || Some(TOKEN)));
        assert_eq!((f.record.outcome, f.record.reason), (outcome, reason));
        assert_eq!(f.token, None);
        assert!(m.commit(now, ME, &TOKEN, yes).is_err());
    }
}

#[test]
fn no_random_source_means_no_token() {
    let now = Instant::now();
    let mut m = Machine::new();
    let (action, _) = to_interactive(&mut m, now, ME);
    let f = finish(m.checked(action, now, granted(), || None));
    assert_eq!(
        (f.record.outcome, f.record.reason, f.token),
        (Outcome::Unavailable, Reason::NoRandom, None)
    );
    assert!(m.is_idle());
}

#[test]
fn a_requester_that_disconnects_cancels_and_late_answers_are_ignored() {
    let now = Instant::now();
    let mut m = Machine::new();
    let (action, _) = to_interactive(&mut m, now, ME);
    assert_eq!(m.requester_gone(OTHER), None);
    let f = m.requester_gone(ME).unwrap();
    assert_eq!(
        (f.record.outcome, f.record.reason),
        (Outcome::Cancelled, Reason::RequesterGone)
    );
    assert_eq!(
        f.cancel,
        Some(Cancel {
            authority: POLKIT.to_owned(),
            cancel_id: cancel_id(action),
        })
    );
    // The late grant of the cancelled check reaches nothing, even the
    // next action of the same sender and target.
    assert_eq!(
        m.checked(action, now, granted(), || Some(TOKEN)),
        Step::Ignore
    );
    let (next, _) = to_interactive(&mut m, now, ME);
    assert_ne!(next, action);
    assert_eq!(
        m.checked(action, now, granted(), || Some(TOKEN)),
        Step::Ignore
    );
    assert_eq!(
        m.commit(now, ME, &TOKEN, yes).unwrap_err().reason,
        Reason::Early
    );
}

#[test]
fn a_ready_grant_dies_with_its_requester() {
    let now = Instant::now();
    let mut m = Machine::new();
    to_ready(&mut m, now);
    let f = m.requester_gone(ME).unwrap();
    assert_eq!(
        (f.record.outcome, f.record.reason, f.cancel),
        (Outcome::Cancelled, Reason::RequesterGone, None)
    );
    assert_eq!(
        m.commit(now, ME, &TOKEN, yes).unwrap_err().reason,
        Reason::NoGrant
    );
}

#[test]
fn losing_the_pinned_authority_invalidates_without_a_cancel() {
    let now = Instant::now();
    let mut m = Machine::new();
    to_interactive(&mut m, now, ME);
    assert_eq!(m.authority_lost(":1.99"), None);
    let f = m.authority_lost(POLKIT).unwrap();
    assert_eq!(
        (f.record.outcome, f.record.reason, f.cancel),
        (Outcome::Unavailable, Reason::AuthorityLost, None)
    );
    to_ready(&mut m, now);
    let f = m.authority_lost(POLKIT).unwrap();
    assert_eq!(f.record.reason, Reason::AuthorityLost);
    assert_eq!(
        m.commit(now, ME, &TOKEN, yes).unwrap_err().reason,
        Reason::NoGrant
    );
}

#[test]
fn deadlines_end_preparations_and_grants() {
    let now = Instant::now();
    let mut m = Machine::new();
    let (action, _) = to_interactive(&mut m, now, ME);
    assert_eq!(
        m.expire(now + AUTHORIZATION_DEADLINE - Duration::from_millis(1)),
        None
    );
    let f = m.expire(now + AUTHORIZATION_DEADLINE).unwrap();
    assert_eq!(
        (f.record.outcome, f.record.reason),
        (Outcome::Unavailable, Reason::Expired)
    );
    assert_eq!(f.cancel.unwrap().cancel_id, cancel_id(action));

    // An answer after the deadline but before the timer.
    let (action, _) = to_interactive(&mut m, now, ME);
    let f = finish(
        m.checked(action, now + AUTHORIZATION_DEADLINE, granted(), || {
            Some(TOKEN)
        }),
    );
    assert_eq!((f.record.reason, f.token), (Reason::Expired, None));

    to_ready(&mut m, now);
    assert_eq!(
        m.expire(now + COMMIT_DEADLINE - Duration::from_millis(1)),
        None
    );
    let f = m.expire(now + COMMIT_DEADLINE).unwrap();
    assert_eq!((f.record.reason, f.cancel), (Reason::Expired, None));
    assert_eq!(
        m.commit(now, ME, &TOKEN, yes).unwrap_err().reason,
        Reason::NoGrant
    );

    // A commit after the deadline but before the timer.
    to_ready(&mut m, now);
    let late = m
        .commit(now + COMMIT_DEADLINE, ME, &TOKEN, yes)
        .unwrap_err();
    assert_eq!(
        (late.outcome, late.reason),
        (Outcome::Unavailable, Reason::Expired)
    );
    assert!(m.is_idle());
}

#[test]
fn early_and_foreign_commits_never_dispatch() {
    let now = Instant::now();
    let mut m = Machine::new();
    let (action, _) = to_interactive(&mut m, now, ME);
    let early = m.commit(now, ME, &TOKEN, yes).unwrap_err();
    assert_eq!(
        (early.outcome, early.reason),
        (Outcome::Rejected, Reason::Early)
    );
    assert_eq!(
        m.commit(now, OTHER, &TOKEN, yes).unwrap_err().reason,
        Reason::WrongSender
    );
    // Not queued: the grant still needs its own commit.
    finish(m.checked(action, now, granted(), || Some(TOKEN)));
    // Another sender cannot use or burn the grant, even with the token.
    let foreign = m.commit(now, OTHER, &TOKEN, yes).unwrap_err();
    assert_eq!(
        (foreign.outcome, foreign.reason),
        (Outcome::Rejected, Reason::WrongSender)
    );
    assert!(m.commit(now, ME, &TOKEN, yes).is_ok());
}

#[test]
fn a_wrong_token_or_lost_membership_burns_the_grant() {
    let now = Instant::now();
    for (token, eligible, outcome, reason) in [
        (
            [8; 32].to_vec(),
            yes as fn(u32) -> bool,
            Outcome::Rejected,
            Reason::Mismatch,
        ),
        (
            TOKEN[..31].to_vec(),
            yes,
            Outcome::Rejected,
            Reason::Mismatch,
        ),
        (Vec::new(), yes, Outcome::Rejected, Reason::Mismatch),
        (TOKEN.to_vec(), no, Outcome::Rejected, Reason::NotEligible),
    ] {
        let mut m = Machine::new();
        to_ready(&mut m, now);
        let f = m.commit(now, ME, &token, eligible).unwrap_err();
        assert_eq!(
            (f.outcome, f.reason, f.uid, f.key),
            (outcome, reason, Some(1000), Some(target(9).key))
        );
        assert!(m.is_idle());
        assert!(m.commit(now, ME, &TOKEN, yes).is_err());
    }
}

#[test]
fn tokens_compare_whole() {
    assert!(same_token(&TOKEN, &TOKEN));
    let mut last = TOKEN;
    last[31] = 0;
    assert!(!same_token(&TOKEN, &last));
    assert!(!same_token(&TOKEN, &TOKEN[..31]));
    assert!(!same_token(&TOKEN, &[7; 33]));
}
