//! One outbound TCP peer from an alert, never an address supplied by a client.
//! Recovery uses the original effect receipt, not the current process or route.

mod guard;
mod nft;
mod runner;

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Instant;

use syte_common::{
    ActionOutcome, Direction, Event, Evidence, ManualAction, ManualReceipt, ManualTarget,
    ProcessKey, Protocol, RespondParams,
};

use crate::refused;

fn peer(evidence: &Evidence) -> Option<IpAddr> {
    let [connection] = evidence.connections.items() else {
        return None;
    };
    let remote = connection.remote?;
    if evidence.connections.is_truncated()
        || connection.protocol != Protocol::Tcp
        || connection.direction != Some(Direction::Outbound)
        || matches!(remote.port(), 0 | 22)
        || matches!(remote, SocketAddr::V6(a) if a.scope_id() != 0 || a.flowinfo() != 0)
        || connection.local.is_some_and(|local| {
            local.is_ipv4() != remote.is_ipv4() || local.ip() == remote.ip() || local.port() == 22
        })
        || evidence.login_ip.map(|ip| ip.to_canonical()) == Some(remote.ip())
        || !guard::public(remote.ip())
    {
        return None;
    }
    Some(remote.ip())
}

fn subject(params: &RespondParams, event: &Event) -> Option<IpAddr> {
    let evidence = &event.alert()?.evidence;
    // A sequence can cite another process's connection. Only the single
    // contributing event binds this peer unambiguously to the subject.
    let [source] = evidence.events.items() else {
        return None;
    };
    let ip = peer(evidence)?;
    if event.key() != params.alert
        || evidence.events.is_truncated()
        || source.boot_id != event.boot_id
        || source.event_id >= event.event_id
        || event.proc.as_ref()?.snapshot.as_ref().is_some_and(|s| {
            s.container.is_some() || s.login_ip.map(|p| p.to_canonical()) == Some(ip)
        })
    {
        return None;
    }
    Some(ip)
}

fn recovery(params: &RespondParams, receipt: &ManualReceipt) -> Option<IpAddr> {
    let ManualTarget::Address { ip } = &receipt.target else {
        return None;
    };
    (params.action == ManualAction::Unblock
        && receipt.action == ManualAction::BlockIp
        && receipt.seq != 0
        && params.receipt == Some(receipt.seq)
        && params.alert == receipt.alert
        && guard::public(*ip))
    .then_some(*ip)
}

pub(super) fn prepare(
    params: &RespondParams,
    alert: Option<&Event>,
    receipt: Option<&ManualReceipt>,
    operator_pid: u32,
    state_dir: &Path,
    deadline: Instant,
) -> Result<ManualTarget, ActionOutcome> {
    let invalid = || refused("network_evidence");
    if params.force || operator_pid <= 1 || Instant::now() >= deadline {
        return Err(invalid());
    }
    let ip = match (params.action, receipt) {
        (ManualAction::BlockIp, None) if params.receipt.is_none() => {
            let event = alert.ok_or_else(invalid)?;
            let ip = subject(params, event).ok_or_else(invalid)?;
            let actor = event.proc.as_ref().ok_or_else(invalid)?;
            if !guard::host_process(actor.key) {
                return Err(refused("network_namespace"));
            }
            ip
        }
        (ManualAction::Unblock, Some(receipt)) => {
            let ip = recovery(params, receipt).ok_or_else(invalid)?;
            if alert.is_some_and(|event| subject(params, event) != Some(ip)) {
                return Err(invalid());
            }
            ip
        }
        _ => return Err(invalid()),
    };
    nft::check(params, ip, operator_pid, state_dir, None, deadline)?;
    Ok(ManualTarget::Address { ip })
}

pub(super) fn execute(
    params: &RespondParams,
    target: &ManualTarget,
    operator_pid: u32,
    state_dir: &Path,
    seq: u64,
    deadline: Instant,
    actor: Option<ProcessKey>,
) -> ActionOutcome {
    let ManualTarget::Address { ip } = target else {
        return refused("network_evidence");
    };
    if params.apply.is_none_or(|k| k.event_id.get() == 0)
        || seq == 0
        || params.force
        || operator_pid <= 1
        || !guard::public(*ip)
        || !matches!(
            (params.action, params.receipt, actor),
            (ManualAction::BlockIp, None, Some(_)) | (ManualAction::Unblock, Some(1..), None)
        )
    {
        return refused("network_evidence");
    }
    match nft::check(
        params,
        *ip,
        operator_pid,
        state_dir,
        Some((seq, actor)),
        deadline,
    ) {
        Ok(()) => ActionOutcome::Done,
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syte_common::{BootId, Connection, EventId, EventKey, List};

    fn example() -> IpAddr {
        IpAddr::from([1, 2, 3, 4])
    }

    #[test]
    fn only_one_complete_outbound_tcp_peer() {
        let mut c = Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            remote: Some(SocketAddr::new(example(), 443)),
            local: None,
        };
        let check = |connections: Vec<Connection>| {
            peer(&Evidence {
                connections: List::from_items(connections),
                ..Evidence::default()
            })
        };
        assert_eq!(check(vec![c.clone()]), Some(example()));
        assert_eq!(check(vec![]), None);
        assert_eq!(check(vec![c.clone(), c.clone()]), None);
        c.direction = Some(Direction::Inbound);
        assert_eq!(check(vec![c.clone()]), None);
        c.direction = Some(Direction::Outbound);
        c.protocol = Protocol::Udp;
        assert_eq!(check(vec![c.clone()]), None);
        c.protocol = Protocol::Tcp;
        c.remote = Some(SocketAddr::new(example(), 22));
        assert_eq!(check(vec![c.clone()]), None);
        c.remote = None;
        assert_eq!(check(vec![c]), None);
    }

    #[test]
    fn receipt_binds_alert_original_action_and_sequence() {
        let params = RespondParams {
            action: ManualAction::Unblock,
            alert: EventKey {
                boot_id: BootId::from_bytes([2; 16]),
                event_id: EventId::new(9),
            },
            receipt: Some(13),
            apply: None,
            force: false,
        };
        let mut receipt = ManualReceipt {
            action: ManualAction::BlockIp,
            seq: 13,
            alert: params.alert,
            target: ManualTarget::Address { ip: example() },
        };
        assert_eq!(recovery(&params, &receipt), Some(example()));
        receipt.seq = 14;
        assert_eq!(recovery(&params, &receipt), None);
        receipt.seq = 13;
        receipt.action = ManualAction::Unblock;
        assert_eq!(recovery(&params, &receipt), None);
        receipt.action = ManualAction::BlockIp;
        receipt.alert.event_id = EventId::new(8);
        assert_eq!(recovery(&params, &receipt), None);
    }
}
