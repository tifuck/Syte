//! What each network source can currently show, from its own evidence. A
//! socket hook says nothing about packet capture, nor the reverse. An
//! attached hook or an empty loss count is not proof of completeness.

use std::fmt;
use std::sync::{Arc, Mutex};

use syte_common::{
    BootId, Counter, CoverageCheck, Ident, List, NetPhase, NetworkCoverage, NetworkGaps,
    NetworkPage, NetworkParams, Protocol,
};
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::exec::sensor::{tcp::TcpStatus, udp};

use super::{Hooks, Input, LIVE_NS, Network, Requested, Scope, health_clock, lock};
use crate::pipeline::CounterSource;

/// Dates of admissions and successful retained reads, by source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    Tcp,
    Listen,
    Accept,
    Udp,
    Traffic,
    Dns,
    History,
}

impl Source {
    pub(super) const COUNT: usize = 7;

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
    pub state: State,
    pub source: Option<Source>,
}

const LOSS: (&str, &str) = ("degraded", "loss_since_start");
const ATTACHED: (&str, &str) = ("live", "attached");
const PARTIAL: (&str, &str) = ("degraded", "partial_hooks");

/// No reporter metadata or cumulative counter. Only a successful queue
/// admission can supply an age, and only within the current policy window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AuthStatus {
    #[default]
    Missing,
    Waiting,
    Unstructured,
    QueueFull,
    Stopped,
    Admitted(u64),
}

#[derive(Default)]
pub(crate) struct AuthHealth(Mutex<AuthStatus>);

impl AuthHealth {
    pub(crate) fn set(&self, state: AuthStatus) {
        *lock(&self.0) = state;
    }

    pub(crate) fn status(&self, since: u64) -> AuthStatus {
        match *lock(&self.0) {
            AuthStatus::Admitted(at) if at == 0 || at < since => AuthStatus::Waiting,
            other => other,
        }
    }
}

fn auth_check(
    requested: bool,
    status: Option<AuthStatus>,
    paused: bool,
    no_detector: bool,
    now: u64,
) -> Option<CoverageCheck> {
    let mut age = None;
    let (state, reason) = match status {
        None if requested => ("restart_required", "still_off"),
        None => ("off", "disabled"),
        Some(_) if paused => ("paused", "collection_paused"),
        Some(_) if no_detector => ("unavailable", "no_detector"),
        Some(AuthStatus::Missing) => ("unavailable", "sensor_unavailable"),
        Some(AuthStatus::Stopped) => ("unavailable", "auth_source_unavailable"),
        Some(AuthStatus::Unstructured) => ("unavailable", "structured_auth_unavailable"),
        Some(AuthStatus::QueueFull) => ("degraded", "queue_full"),
        Some(AuthStatus::Waiting) => ("unknown", "awaiting_verified_auth"),
        Some(AuthStatus::Admitted(at)) => match now.checked_sub(at) {
            Some(delta) if delta < LIVE_NS => {
                age = u32::try_from(delta / super::SECOND).ok();
                ("live", "verified_auth_admitted")
            }
            _ => ("unknown", "no_recent_auth"),
        },
    };
    Some(CoverageCheck {
        name: Ident::new("network_auth").ok()?,
        state: Ident::new(state).ok()?,
        reason: Ident::new(reason).ok()?,
        required: false,
        last_success_age_s: age,
    })
}

/// Refine the policy rows with source evidence. Policy wins where it already
/// decides the state (off or paused), and other rows are kept as they are.
pub(super) fn overlay(
    page: &NetworkCoverage,
    policy: &Requested,
    auth: Option<AuthStatus>,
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
    let requested = &policy.coverage;
    let wanted = |name: &str| match name {
        "network_monitor" => requested.enabled,
        "udp_monitor" => requested.udp,
        "dns_queries" => requested.dns,
        "network_accounting" => requested.accounting,
        "network_detection" | "network_indicators" => requested.detection,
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
    let no_detector = rows
        .iter()
        .any(|c| c.name.as_str() == "network_detection" && c.state.as_str() == "unavailable");
    rows.extend(auth_check(policy.auth, auth, page.paused, no_detector, now));
    if policy.packets
        && !rows
            .iter()
            .any(|row| row.name.as_str() == "network_packets")
    {
        rows.extend(build(&Health {
            name: "network_packets",
            state: if page.paused {
                ("paused", "collection_paused")
            } else {
                ("restart_required", "still_off")
            },
            source: None,
        }));
    }
    List::from_items(rows)
}

type State = (&'static str, &'static str);

/// Sampled from the alert path without acquiring the policy lock (which
/// precedes the network scope lock). No queue or sensor proves a check.
pub(crate) struct OutputSample {
    pub poll: u64,
    pub lost: bool,
    pub indicators: State,
    pub store_available: bool,
    pub store_lost: bool,
    pub purge_failed: bool,
}

pub(super) type Outputs = Box<
    dyn Fn() -> Option<OutputSample>
        + Send
        + Sync
        + std::panic::RefUnwindSafe
        + std::panic::UnwindSafe,
>;

impl Network {
    /// No worker, queues, or permits are needed for a policy-only reply.
    pub(crate) fn disabled_page(
        boot_id: BootId,
        params: NetworkParams,
        requested: &Requested,
    ) -> Option<NetworkPage> {
        let (at, wall) = health_clock();
        let mut coverage = Scope::new(Requested::default(), at).coverage(&Hooks::default());
        coverage.checks = overlay(
            &coverage,
            requested,
            None,
            &[],
            &[0; Source::COUNT],
            at.as_nanos(),
        );
        let page = NetworkPage {
            boot_id,
            at,
            wall,
            generation: 0,
            next_before: None,
            records: List::new(),
            traffic: List::new(),
            totals: None,
            dns: List::new(),
            context: None,
            activity: None,
            packets: None,
            coverage,
            gaps: NetworkGaps {
                cursor_lost: params.before.is_some(),
                ..NetworkGaps::default()
            },
        };
        page.valid_for(&params).then_some(page)
    }

    pub(crate) fn monitor_outputs(&self, outputs: Outputs) {
        let _ = self.0.outputs.set(outputs);
    }

    pub(crate) fn history_failed(&self, generation: u64, reason: &'static str) {
        if let Ok(scope) = self.0.scope.read()
            && scope.active()
            && scope.generation == generation
            && scope.settings.history_ms != 0
        {
            lock(&self.0.inbox).history_error = Some(reason);
        }
    }
}

impl super::Headers {
    pub(super) fn packet_health(
        self,
        scope: &Scope,
        health: &mut Vec<Health>,
        now: u64,
        reply: Option<(&mut NetworkPage, &mut super::Permit)>,
    ) {
        if !scope.active() || !scope.packets {
            return;
        }
        let state = match self.window {
            None => ("unavailable", "capture_unverified"),
            Some(w) if now >= w.expires() || w.checked.as_nanos() > now => {
                ("stale", "capture_expired")
            }
            Some(w) => {
                let state = if w.loss() {
                    ("degraded", "packet_loss")
                } else if w.partial {
                    ("degraded", "partial_topology")
                } else {
                    ("live", "fixed_headers")
                };
                if let Some((page, permit)) = reply {
                    permit.packet_epoch = Some(self.epoch);
                    permit.expires = permit.expires.min(w.expires());
                    page.packets = Some(w);
                }
                state
            }
        };
        health.push(Health {
            name: "network_packets",
            state,
            source: None,
        });
    }
}

impl Network {
    /// Diagnostics also reach `status` when a failed durable read prevents
    /// `network.list` from returning a page. Never fetch records here.
    pub(crate) fn output_checks(&self) -> Vec<CoverageCheck> {
        let Ok(scope) = self.0.scope.read() else {
            return Vec::new();
        };
        let headers = lock(&self.0.headers).clone();
        let now = health_clock().0.as_nanos();
        let coverage = scope.coverage(&self.0.hooks);
        let mut health = Vec::new();
        if scope.active() {
            if let Some((_, sample)) = *lock(&self.0.health) {
                health = checks(&sample);
            }
            let store_loss = lock(&self.0.journal).store_loss();
            self.consumers(&scope, &mut health, now, store_loss);
        }
        headers.packet_health(&scope, &mut health, now, None);
        let seen = lock(&self.0.inbox).seen;
        overlay(
            &coverage,
            &scope.requested,
            scope.auth_status(),
            &health,
            &seen,
            now,
        )
        .items()
        .iter()
        .filter(|c| {
            matches!(
                c.name.as_str(),
                "network_monitor"
                    | "network_detection"
                    | "network_indicators"
                    | "network_auth"
                    | "network_packets"
                    | "network_history"
            )
        })
        .cloned()
        .collect()
    }

    fn consumers(
        &self,
        scope: &Scope,
        health: &mut Vec<Health>,
        now: u64,
        store_loss: Option<u64>,
    ) -> bool {
        let report = self.0.outputs.get().and_then(|sample| sample());
        let disconnected = self.0.outputs.get().is_some() && report.is_none();
        let mut row = |name, state| {
            health.push(Health {
                name,
                state,
                source: None,
            })
        };
        if scope.settings.detection {
            if disconnected || lock(&self.0.activity).is_none() {
                row("network_detection", ("unavailable", "no_detector"));
                row("network_indicators", ("unavailable", "no_detector"));
            } else if let Some(r) = &report {
                // A detector poll is a heartbeat, not evidence of a successful
                // evaluation. In particular, idle also publishes its losses.
                let state = if r.lost {
                    LOSS
                } else if r.poll == 0 || r.poll < scope.since.as_nanos() {
                    ("unknown", "awaiting_detector")
                } else if now.saturating_sub(r.poll) > LIVE_NS {
                    ("unknown", "no_recent_poll")
                } else {
                    ("live", "detector_poll")
                };
                row("network_detection", state);
                row("network_indicators", r.indicators);
            }
        }
        if scope.settings.history_ms != 0
            && self.0.hooks.store.is_some()
            && self.0.hooks.history.is_some()
        {
            let inbox = lock(&self.0.inbox);
            let read = inbox.seen[Source::History as usize];
            let state = if disconnected || report.as_ref().is_some_and(|r| !r.store_available) {
                ("unavailable", "store_stopped")
            } else if let Some(reason) = inbox.history_error {
                ("unavailable", reason)
            } else if report.as_ref().is_some_and(|r| r.purge_failed) {
                ("degraded", "history_prune_failed")
            } else if store_loss.or(inbox.gaps.store).is_some_and(|n| n > 0)
                || report.as_ref().is_some_and(|r| r.store_lost)
            {
                LOSS
            } else if read == 0 {
                ("unknown", "awaiting_history_read")
            } else if now.saturating_sub(read) > LIVE_NS {
                ("unknown", "no_recent_read")
            } else {
                ("live", "history_read")
            };
            health.push(Health {
                name: "network_history",
                state,
                source: Some(Source::History),
            });
            return state.0 == "live" && report.is_some();
        }
        false
    }

    pub(super) fn outputs(
        &self,
        scope: &Scope,
        health: &mut Vec<Health>,
        page: &mut NetworkPage,
        sample: Option<(u64, Sample)>,
        read: bool,
    ) {
        if !scope.active() {
            return;
        }
        let now = page.at.as_nanos();
        let measured_store = self.consumers(scope, health, now, page.gaps.store);
        let Some((when, s)) = sample else { return };
        if when < scope.since.as_nanos()
            || now.saturating_sub(when) > LIVE_NS
            || !s.registered
            || !s.attached
            || !s.tcp.state
            || s.tcp.revoked
            || s.tcp.count_read_failed != 0
            || s.tcp.backlog_unknown != 0
            || (scope.settings.udp
                && (!scope.udp()
                    || !s.host
                    || s.packets.revoked
                    || s.packets.attached == 0
                    || s.packets
                        .complete_through()
                        .is_none_or(|at| now.saturating_sub(at) > LIVE_NS)
                    || s.packets.count_read_failed != 0
                    || s.packets.backlog_unknown != 0))
        {
            return;
        }
        // The journal, windows and store owner count omissions from zero
        // in separate places. Their sparse counters were merged by page().
        // Do not persist a sampled zero across detachment or revocation.
        page.gaps.history.get_or_insert(0);
        if scope.settings.accounting
            && s.accounting
            && s.tcp.send_sample
            && s.tcp.recv_sample
            && (!scope.udp() || s.packets.attached & UDP_TRANSFERS == UDP_TRANSFERS)
        {
            page.gaps.traffic.get_or_insert(0);
        }
        if read && measured_store {
            page.gaps.store.get_or_insert(0);
        }
    }
}

/// Running totals in the order tracking, ring, invalid, queue, dns.
pub(super) type Totals = [u64; 5];

fn sum<const N: usize>(values: [u64; N]) -> u64 {
    values.into_iter().fold(0, u64::saturating_add)
}

/// Raw omissions by stage, including records rejected by the common
/// schema. Use `measured` to classify them before publishing losses.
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

/// Unsupported endpoints (including multicast and broadcast) are valid
/// operations outside the common schema. Keep their count alongside kernel
/// exclusions, never in invalid or ring losses. Split before summing so a
/// saturated exclusion count cannot hide even one actual loss.
pub(super) fn measured(tcp: &TcpStatus, mut udp: udp::Snapshot, dns: u64) -> (Totals, u64) {
    let excluded = udp
        .excluded
        .saturating_add(std::mem::take(&mut udp.unrepresented));
    (totals(tcp, &udp, dns), excluded)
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
    pub capture_partial: bool,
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
            (true, false) if s.capture_partial => ("degraded", "partial_topology"),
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
/// Keep the three counter slots for counts. TCP state attachment is the
/// `network_monitor` coverage check on both `status` and `network.list`.
pub(crate) struct SocketCounters(pub Arc<ExecCounters>);

impl fmt::Debug for SocketCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketCounters").finish_non_exhaustive()
    }
}

impl CounterSource for SocketCounters {
    fn counters(&self, out: &mut Vec<Counter>) {
        let (tcp, udp) = (self.0.tcp_status(), self.0.udp());
        let (losses, excluded) = measured(&tcp, udp, 0);
        for (name, value) in [
            (
                "network.socket.delivered",
                tcp.delivered.saturating_add(udp.forwarded),
            ),
            ("network.socket.lost", sum(losses)),
            ("network.socket.udp_excluded", excluded),
        ] {
            if let Ok(name) = Ident::new(name) {
                out.push(Counter { name, value });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Retained;
    use syte_common::Config;

    const ALL: &str = "[agent]\nnetwork_monitor = true\nnetwork_detection = true\nnetwork_auth = true\nnetwork_accounting = true\nudp_monitor = true\ndns_queries = true\n[store]\nnetwork_history_ms = 60000";
    const BOOT: BootId = BootId::from_bytes([9; 16]);

    #[test]
    fn udp_exclusions_do_not_hide_or_invent_losses() {
        let mut s = Sample {
            registered: true,
            attached: true,
            host: true,
            udp: true,
            packets: udp::Snapshot {
                attached: UDP_HOOKS,
                excluded: 11,
                unrepresented: 17,
                ..Default::default()
            },
            ..Default::default()
        };
        let state = |s: &Sample| {
            checks(s)
                .into_iter()
                .find(|c| c.name == "udp_monitor")
                .unwrap()
                .state
        };
        assert_eq!(state(&s), ATTACHED);
        assert_eq!(measured(&s.tcp, s.packets, 0), ([0; 5], 28));
        s.packets.unrepresented = u64::MAX;
        s.packets.malformed = 1;
        s.packets.unreadable = 2;
        s.packets.ring_lost = 4;
        s.packets.rejected = 8;
        assert_eq!(state(&s), LOSS);
        assert_eq!(measured(&s.tcp, s.packets, 0), ([0, 4, 3, 8, 0], u64::MAX));
    }

    #[test]
    fn requested_only_has_no_active_policy_or_measured_gaps() {
        let requested = Requested::from(&Config::from_toml_str(ALL).unwrap());
        let page = Network::disabled_page(BOOT, NetworkParams::default(), &requested).unwrap();
        assert!(
            !page.coverage.enabled && !page.coverage.detection && page.coverage.history_ms == 0
        );
        assert_eq!(page.gaps, NetworkGaps::default());
        assert!(
            page.coverage
                .checks
                .items()
                .iter()
                .all(|c| c.state.as_str() == "restart_required")
        );
    }

    #[test]
    fn packet_scope_is_independent_bounded_and_revocable() {
        use syte_common::{Direction, PacketPeer};
        let on =
            Config::from_toml_str("[agent]\nnetwork_monitor=true\nnetwork_packets=true").unwrap();
        let off = Config::from_toml_str("agent.network_monitor=true").unwrap();
        let net = Network::new(BOOT, &on, Hooks::default(), health_clock().0);
        let state = || {
            net.output_checks()
                .into_iter()
                .find(|c| c.name.as_str() == "network_packets")
                .map(|c| c.state.to_string())
        };
        let snapshot = || net.snapshot(Default::default(), None).unwrap();
        assert_eq!(state().as_deref(), Some("unavailable"));
        let row = PacketPeer {
            peer: "192.0.2.2".parse().unwrap(),
            ifindex: 1,
            direction: Direction::Inbound,
            protocol: 1,
            icmp: Some([0, 0]),
            count: 1,
        };
        let generation = net.generation();
        let mut samples = vec![
            Some(row),
            None,
            Some(PacketPeer {
                protocol: 17,
                icmp: None,
                ..row
            }),
        ];
        samples.extend((1..=65).map(|ifindex| Some(PacketPeer { ifindex, ..row })));
        assert!(net.record_packets(generation, health_clock().0, 3, true, &samples));
        let (page, permit) = snapshot();
        assert_eq!(state().as_deref(), Some("degraded"));
        let w = page.packets.unwrap();
        assert_eq!(w.peers.items().len(), 64);
        assert_eq!(w.peers.items()[0].count, 2);
        assert_eq!((w.kernel_dropped, w.rejected, w.omitted), (3, 2, 1));
        net.packet_failed();
        assert!(permit.while_current(|| ()).is_none());
        assert!(snapshot().0.packets.is_none());
        assert!(net.record_packets(generation, health_clock().0, 0, false, &[]));
        assert_eq!(state().as_deref(), Some("live"));
        let (_, permit) = snapshot();
        assert!(net.pause(true));
        assert!(!net.packets_enabled());
        assert_eq!(state().as_deref(), Some("paused"));
        assert!(permit.while_current(|| ()).is_none());
        assert!(net.pause(false));
        assert!(net.packets_enabled());
        assert!(!net.record_packets(generation, health_clock().0, 0, false, &[Some(row)]));
        assert!(net.record_packets(net.generation(), health_clock().0, 0, false, &[Some(row)]));
        let (_, permit) = snapshot();
        assert!(net.narrows(&off) && net.restrict(&off));
        assert!(snapshot().0.packets.is_none() && permit.while_current(|| ()).is_none());
        assert!(!net.restrict(&on) && !net.packets_enabled());
        assert_eq!(state().as_deref(), Some("restart_required"));
    }

    #[test]
    fn auth_age_requires_recent_admission_and_uninterrupted_consent() {
        let config = Config::from_toml_str(ALL).unwrap();
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        let hooks = Hooks {
            detection: Some(tx),
            ..Default::default()
        };
        let net = Network::new(BOOT, &config, hooks, health_clock().0);
        let health = net.auth_health().unwrap();
        let check = |state: &str, reason: &str| {
            let (page, permit) = net.snapshot(Default::default(), None).unwrap();
            let rows = &page.coverage.checks;
            assert!(page.valid() && !rows.is_truncated());
            let mut auth = rows
                .items()
                .iter()
                .filter(|r| r.name.as_str() == "network_auth");
            let row = auth.next().unwrap();
            assert!(auth.next().is_none() && !row.required);
            assert_eq!((row.state.as_str(), row.reason.as_str()), (state, reason));
            assert_eq!(row.last_success_age_s.is_some(), state == "live");
            assert!(
                net.output_checks()
                    .iter()
                    .any(|c| c.name == row.name && c.state == row.state)
            );
            permit
        };
        check("unavailable", "sensor_unavailable");
        health.set(AuthStatus::Waiting);
        let waiting = check("unknown", "awaiting_verified_auth");
        health.set(AuthStatus::Unstructured);
        assert!(waiting.while_current(|| ()).is_none());
        check("unavailable", "structured_auth_unavailable");
        health.set(AuthStatus::QueueFull);
        check("degraded", "queue_full");
        let at = health_clock().0.as_nanos();
        health.set(AuthStatus::Admitted(at));
        let permit = check("live", "verified_auth_admitted");
        assert_eq!(permit.expires, at + LIVE_NS);
        assert!(permit.while_current(|| ()).is_some());
        for now in [at - 1, at + LIVE_NS] {
            let row = auth_check(true, Some(AuthStatus::Admitted(at)), false, false, now).unwrap();
            assert_eq!(row.state.as_str(), "unknown");
            assert_eq!(row.last_success_age_s, None);
        }
        assert_eq!(health.status(at + 1), AuthStatus::Waiting);
        health.set(AuthStatus::Stopped);
        assert!(permit.while_current(|| ()).is_none());
        check("unavailable", "auth_source_unavailable");
        assert!(net.pause(true));
        check("paused", "collection_paused");
        assert!(net.pause(false));
        health.set(AuthStatus::Admitted(health_clock().0.as_nanos()));
        let permit = check("live", "verified_auth_admitted");
        let off =
            Config::from_toml_str(&ALL.replace("network_auth = true", "network_auth = false"))
                .unwrap();
        let generation = net.generation();
        assert!(net.narrows(&off) && net.restrict(&off));
        assert_eq!(
            net.generation(),
            generation,
            "unrelated socket evidence stays valid"
        );
        assert!(permit.while_current(|| ()).is_none());
        assert!(net.auth_health().is_none());
        health.set(AuthStatus::Admitted(health_clock().0.as_nanos()));
        check("off", "disabled");
        assert!(!net.restrict(&config));
        check("restart_required", "still_off");
    }

    #[test]
    fn only_current_measured_paths_report_zero_and_losses_survive_detachment() {
        use std::sync::mpsc;
        let config = Config::from_toml_str(ALL).unwrap();
        let (store, _writes) = mpsc::sync_channel(1);
        let (history, _reads) = mpsc::sync_channel(1);
        let (detection, _live) = mpsc::sync_channel(1);
        let hooks = Hooks {
            store: Some(store),
            history: Some(history),
            detection: Some(detection),
        };
        let net = Network::new(BOOT, &config, hooks, health_clock().0);
        assert!(net.set_udp_verified(true));
        let read = || {
            let rows = Retained {
                records: List::new(),
                next_before: None,
                cursor_lost: false,
            };
            let (page, _) = net
                .snapshot(Default::default(), Some((net.generation(), rows)))
                .unwrap();
            assert!(page.valid() && !page.coverage.checks.is_truncated());
            (page.gaps.history, page.gaps.traffic, page.gaps.store)
        };
        let sample = Sample {
            registered: true,
            attached: true,
            accounting: true,
            host: true,
            udp: true,
            dns: true,
            tcp: TcpStatus {
                state: true,
                listen: true,
                accept: true,
                send_sample: true,
                recv_sample: true,
                ..Default::default()
            },
            packets: udp::Snapshot {
                attached: UDP_HOOKS,
                drained: Some(health_clock().0.as_nanos()),
                sampled: Some(health_clock().0.as_nanos()),
                ..Default::default()
            },
            ..Default::default()
        };
        let publish = |s| *lock(&net.0.health) = Some((health_clock().0.as_nanos(), s));
        assert_eq!(read(), (None, None, None));
        publish(sample);
        assert_eq!(read(), (Some(0), Some(0), None));
        net.monitor_outputs(Box::new(|| {
            Some(OutputSample {
                poll: 0,
                lost: false,
                indicators: ("off", "no_approved_lists"),
                store_available: true,
                store_lost: false,
                purge_failed: false,
            })
        }));
        assert_eq!(read(), (Some(0), Some(0), Some(0)));
        let memory = net.page(Default::default()).unwrap();
        assert_eq!(memory.gaps.store, None);
        let monitor = |c: &CoverageCheck| c.name.as_str() == "network_monitor";
        let status = net.output_checks();
        let check = status.iter().find(|c| monitor(c)).unwrap();
        assert_eq!(check.state.as_str(), "live");
        assert!(memory.coverage.checks.items().contains(check));
        let names: std::collections::HashSet<_> = memory
            .coverage
            .checks
            .items()
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names.len(), memory.coverage.checks.items().len());
        assert!(
            names.len() < 16 // room for a separate failed-purge check
                && names.contains("network_auth")
                && names.contains("network_indicators")
                && names.contains("dns_requester")
        );
        publish(Sample {
            tcp: TcpStatus {
                recv_sample: false,
                ..sample.tcp
            },
            ..sample
        });
        assert_eq!(read(), (Some(0), None, Some(0)));
        publish(Sample {
            packets: udp::Snapshot {
                sampled: None,
                ..sample.packets
            },
            ..sample
        });
        assert_eq!(read(), (None, None, None));
        publish(Sample {
            packets: udp::Snapshot {
                count_read_failed: 1,
                ..sample.packets
            },
            ..sample
        });
        assert_eq!(read(), (None, None, None));
        net.gaps(NetworkGaps {
            history: Some(2),
            traffic: Some(3),
            store: Some(4),
            ..Default::default()
        });
        publish(sample);
        assert_eq!(read(), (Some(2), Some(3), Some(4)));
        publish(Sample::default());
        assert_eq!(read(), (Some(2), Some(3), Some(4)));
        assert!(net.restrict(&Config::default()));
        assert_eq!(
            net.page(Default::default()).unwrap().gaps,
            NetworkGaps::default()
        );
    }
}
