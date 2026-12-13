//! The grouping keys of an alert (INCIDENTS.md section 2): its process
//! chain and its login session leader, from the alert alone.

use antimalware_common::{Alert, Event, ProcessKey, ProcessSnapshot};

/// What an alert can be grouped by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Keys {
    /// The process chain, oldest first, ending with the alert's process;
    /// empty for an alert without a process.
    pub(super) chain: Vec<ProcessKey>,
    /// The leader of the alert process's login session.
    pub(super) session: Option<ProcessKey>,
}

/// The keys of `alert`, whose payload is `payload`. The chain is the
/// evidence's, with the event's process appended when the evidence does
/// not end with it (an empty or foreign chain); at most 33 entries.
pub(super) fn of(alert: &Event, payload: &Alert) -> Keys {
    let mut chain: Vec<(ProcessKey, Option<&ProcessSnapshot>)> = payload
        .evidence
        .processes
        .items()
        .iter()
        .map(|p| (p.key, p.snapshot.as_deref()))
        .collect();
    if let Some(proc) = &alert.proc {
        match chain.last_mut() {
            Some((key, snapshot)) if *key == proc.key => {
                *snapshot = snapshot.or(proc.snapshot.as_deref());
            }
            _ => chain.push((proc.key, proc.snapshot.as_deref())),
        }
    }
    let session = chain
        .last()
        .and_then(|(_, snapshot)| leader(&chain, *snapshot));
    Keys {
        chain: chain.into_iter().map(|(key, _)| key).collect(),
        session,
    }
}

/// The login session leader in `chain` of the process whose snapshot is
/// `own`: the entry whose pid is the session id and whose own snapshot
/// names the same session, with a tty or a login address.
fn leader(
    chain: &[(ProcessKey, Option<&ProcessSnapshot>)],
    own: Option<&ProcessSnapshot>,
) -> Option<ProcessKey> {
    let sid = own?.session_id?;
    chain.iter().find_map(|(key, snapshot)| {
        let snapshot = (*snapshot)?;
        let login = snapshot.tty.is_some() || snapshot.login_ip.is_some();
        (key.pid() == sid && snapshot.session_id == Some(sid) && login).then_some(*key)
    })
}
