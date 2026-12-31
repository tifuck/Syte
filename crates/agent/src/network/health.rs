//! What each network source can currently show, from its own evidence. A
//! socket hook says nothing about packet capture, nor the reverse. An
//! attached hook or an empty loss count is not proof of completeness.

use std::fmt;
use std::sync::Arc;

use syte_common::{
    Counter, CoverageCheck, Ident, List, NetPhase, NetworkCoverage, NetworkGaps, Protocol,
};
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::exec::sensor::{tcp::TcpStatus, udp};

use super::Input;
use crate::pipeline::CounterSource;

/// Sources whose last admission dates a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    Tcp,
    Listen,
    Accept,
    Udp,
    Traffic,
    Dns,
}

impl Source {
    pub(super) const COUNT: usize = 6;

    pub(super) fn of(input: &Input) -> [Option<Self>; 3] {
        let Input::Fact(f, ..) = input else {
            return [Some(Self::Dns), None, None];
        };
        let protocol = if f.connection.protocol == Protocol::Udp {
            Self::Udp
        } else {
            Self::Tcp
        };
        let operation = match f.phase {
            NetPhase::Listen => Some(Self::Listen),
            NetPhase::Accept => Some(Self::Accept),
            _ => None,
        };
        [
            Some(protocol),
            operation,
            f.traffic.is_some().then_some(Self::Traffic),
        ]
    }
}

/// One finding. `state` is a state and its reason, as in `status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Health {
    pub name: &'static str,
    pub state: (&'static str, &'static str),
    pub source: Option<Source>,
}

const LOSS: (&str, &str) = ("degraded", "loss_since_start");
const ATTACHED: (&str, &str) = ("live", "attached");
const PARTIAL: (&str, &str) = ("degraded", "partial_hooks");

/// Refine the policy rows with source evidence. Policy wins where it already
/// decides the state (off or paused), and other rows are kept as they are.
pub(super) fn overlay(
    page: &NetworkCoverage,
    requested: &NetworkCoverage,
    health: &[Health],
    seen: &[u64; Source::COUNT],
    now: u64,
) -> List<CoverageCheck, 16> {
    let build = |h: &Health| {
        let last = h.source.map_or(0, |s| seen[s as usize]);
        Some(CoverageCheck {
            name: Ident::new(h.name).ok()?,
            state: Ident::new(h.state.0).ok()?,
            reason: Ident::new(h.state.1).ok()?,
            required: false,
            last_success_age_s: (last != 0).then(|| {
                u32::try_from(now.saturating_sub(last) / 1_000_000_000).unwrap_or(u32::MAX)
            }),
        })
    };
    let wanted = |name: &str| match name {
        "network_monitor" => requested.enabled,
        "udp_monitor" => requested.udp,
        "dns_queries" => requested.dns,
        "network_accounting" => requested.accounting,
        "network_detection" => requested.detection,
        "network_history" => requested.history_ms != 0,
        _ => false,
    };
    let mut rows: Vec<CoverageCheck> = page
        .checks
        .items()
        .iter()
        .cloned()
        .map(|mut row| {
            let (state, reason) = match row.state.as_str() {
                "off" if wanted(row.name.as_str()) => ("restart_required", "still_off"),
                "unknown" | "unavailable" => {
                    let found = health.iter().find(|h| h.name == row.name.as_str());
                    return found.and_then(build).unwrap_or(row);
                }
                _ => return row,
            };
            if let (Ok(state), Ok(reason)) = (Ident::new(state), Ident::new(reason)) {
                (row.state, row.reason) = (state, reason);
            }
            row
        })
        .collect();
    if page.enabled && !page.paused {
        for h in health {
            if rows.iter().all(|row| row.name.as_str() != h.name) {
                rows.extend(build(h));
            }
        }
    }
    List::from_items(rows)
}

/// Running totals in the order tracking, ring, invalid, queue, dns.
pub(super) type Totals = [u64; 5];

fn sum<const N: usize>(values: [u64; N]) -> u64 {
    values.into_iter().fold(0, u64::saturating_add)
}

/// Every measured loss once, by what it cost. Deliberate exclusions
/// (`filtered`, `excluded`) are status counters, not losses.
pub(super) fn totals(tcp: &TcpStatus, udp: &udp::Snapshot, dns: u64) -> Totals {
    [
        sum([
            tcp.tracking_refused,
            tcp.missed,
            tcp.unresolved_at_detach.unwrap_or(0),
            udp.worker,
        ]),
        sum([tcp.ring_lost, tcp.event_lost, udp.ring_lost]),
        sum([
            tcp.invalid,
            tcp.malformed,
            tcp.field_error,
            udp.unreadable,
            udp.malformed,
            udp.unrepresented,
        ]),
        sum([tcp.sink_refused, udp.rejected]),
        dns,
    ]
}

/// The increase since `before`. A zero is reported only while the sources
/// that would count it are attached; otherwise the count stays unknown.
pub(super) fn gaps(before: &Totals, now: &Totals, measured: bool, dns: bool) -> NetworkGaps {
    let delta = |i: usize, measured: bool| {
        let n = now[i].saturating_sub(before[i]);
        (measured || n != 0).then_some(n)
    };
    NetworkGaps {
        tracking: delta(0, measured),
        ring: delta(1, measured),
        invalid: delta(2, measured),
        queue: delta(3, measured),
        dns: delta(4, dns),
        ..NetworkGaps::default()
    }
}

/// What the feed knows about the sources at one moment.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Sample {
    /// The process sensor is registered, attached now, or was attached.
    pub registered: bool,
    pub attached: bool,
    pub was_attached: bool,
    /// Host credentials and namespaces allow UDP attribution.
    pub host: bool,
    pub accounting: bool,
    pub udp: bool,
    pub dns: bool,
    /// The packet worker currently has a verified socket.
    pub capture: bool,
    pub dns_lost: bool,
    pub sends_complete: bool,
    pub tcp: TcpStatus,
    pub packets: udp::Snapshot,
}

const UDP_HOOKS: u64 = (1 << udp::HOOKS.len()) - 1;
/// `udp4_send` and `udp6_send` in [`udp::HOOKS`].
pub(super) const UDP_SENDS: u64 = 1 << 2 | 1 << 7;
// The receive hook follows its send hook.
const UDP_TRANSFERS: u64 = UDP_SENDS | UDP_SENDS << 1;

pub(super) fn checks(s: &Sample) -> Vec<Health> {
    let missing = if !s.registered {
        ("unavailable", "sensor_unavailable")
    } else if s.attached || !s.was_attached {
        ("unavailable", "not_attached")
    } else {
        ("unavailable", "sensor_stopped")
    };
    let t = &s.tcp;
    let u = &s.packets;
    let tcp_lost = sum([
        t.tracking_refused,
        t.missed,
        t.ring_lost,
        t.event_lost,
        t.invalid,
        t.malformed,
        t.field_error,
        t.sink_refused,
        t.count_read_failed,
        t.backlog_unknown,
    ]) != 0;
    let udp_lost = sum([
        u.ring_lost,
        u.unreadable,
        u.worker,
        u.malformed,
        u.rejected,
        u.unrepresented,
        u.count_read_failed,
        u.backlog_unknown,
    ]) != 0;
    let hook = |on: bool, lost: bool| match (on, lost) {
        (false, _) => missing,
        (true, true) => LOSS,
        (true, false) => ATTACHED,
    };
    let row = |name, state, source| Health {
        name,
        state,
        source,
    };
    let mut rows = vec![
        row(
            "network_monitor",
            hook(t.state, tcp_lost),
            Some(Source::Tcp),
        ),
        row(
            "tcp_listen",
            hook(t.state && t.listen, tcp_lost),
            Some(Source::Listen),
        ),
        row(
            "tcp_accept",
            hook(t.state && t.accept, tcp_lost),
            Some(Source::Accept),
        ),
    ];
    if s.udp {
        let state = if !s.host {
            ("unavailable", "host_unverified")
        } else if u.attached != 0 && u.attached != UDP_HOOKS {
            PARTIAL
        } else {
            hook(u.attached != 0, udp_lost)
        };
        rows.push(row("udp_monitor", state, Some(Source::Udp)));
    }
    if s.accounting {
        let tcp = [t.state && t.send_sample, t.state && t.recv_sample];
        let udp = !s.udp || (s.host && u.attached & UDP_TRANSFERS == UDP_TRANSFERS);
        let some = tcp.contains(&true) || (s.udp && s.host && u.attached & UDP_TRANSFERS != 0);
        let state = match (tcp == [true; 2] && udp, some) {
            (true, _) => hook(true, tcp_lost || (s.udp && udp_lost)),
            (false, true) => PARTIAL,
            (false, false) => missing,
        };
        rows.push(row("network_accounting", state, Some(Source::Traffic)));
    }
    if s.dns {
        // Names come from packets. Socket sends can only add their caller.
        let state = match (s.capture, s.dns_lost) {
            (false, _) => ("paused", "capture_suspended"),
            (true, true) => LOSS,
            (true, false) => ("live", "capture_active"),
        };
        rows.push(row("dns_queries", state, Some(Source::Dns)));
        let caller = if s.capture && s.sends_complete {
            ("live", "sends_complete")
        } else {
            ("unknown", "sends_incomplete")
        };
        rows.push(row("dns_requester", caller, None));
    }
    rows
}

/// Socket sensor totals for `status`, added only with `network_monitor`.
/// Its counter list is nearly full, so these stay few; `network.list` has the
/// state of each hook.
pub(crate) struct SocketCounters(pub Arc<ExecCounters>);

impl fmt::Debug for SocketCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketCounters").finish_non_exhaustive()
    }
}

impl CounterSource for SocketCounters {
    fn counters(&self, out: &mut Vec<Counter>) {
        let (tcp, udp) = (self.0.tcp_status(), self.0.udp());
        let [tracking, ring, invalid, refused, _] = totals(&tcp, &udp, 0);
        for (name, value) in [
            ("network.socket.tcp.attached", tcp.state.into()),
            ("network.socket.udp.hooks", udp.attached.count_ones().into()),
            (
                "network.socket.delivered",
                tcp.delivered.saturating_add(udp.forwarded),
            ),
            ("network.socket.lost", ring),
            ("network.socket.missed", tracking.saturating_add(invalid)),
            ("network.socket.refused", refused),
        ] {
            if let Ok(name) = Ident::new(name) {
                out.push(Counter { name, value });
            }
        }
    }
}
