//! A single validated page. Only the record list follows the cursor.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use syte_common::{
    BootId, Connection, Direction, NameText, NetPhase, NetworkPage, NetworkRecord, PeerSource,
    ProcessKey, Protocol, SocketKey, Traffic,
};

use super::{reported, text};
use crate::args::NetworkFilter;

impl NetworkFilter {
    fn actor(&self, boot: BootId, process: Option<ProcessKey>) -> bool {
        self.process
            .is_none_or(|key| process.map(|p| (boot, p)) == Some(key))
    }

    fn matches(&self, boot: BootId, process: Option<ProcessKey>, c: &Connection) -> bool {
        self.actor(boot, process)
            && self.protocol.as_ref().is_none_or(|p| p == &c.protocol)
            && self.direction.is_none_or(|d| Some(d) == c.direction)
    }
}

fn actor(boot: BootId, process: Option<ProcessKey>) -> String {
    reported(process.map(|p| format!("{boot}/{p}")))
}

fn endpoints(c: &Connection, source: Option<PeerSource>, socket: Option<SocketKey>) -> String {
    let source = if c.protocol == Protocol::Udp && c.remote.is_some() {
        format!(" peer_source={}", reported(source))
    } else {
        String::new()
    };
    format!(
        "{} direction={} local={} peer={}{source} netns={} lifetime={}",
        c.protocol,
        reported(c.direction),
        reported(c.local),
        reported(c.remote),
        reported(socket.map(|s| s.netns)),
        reported(socket.map(|s| s.lifetime)),
    )
}

fn counts(t: Traffic) -> String {
    format!(
        "source={} sent_bytes={} received_bytes={} sent_packets={} received_packets={}",
        t.source,
        reported(t.sent),
        reported(t.received),
        reported(t.sent_packets),
        reported(t.received_packets),
    )
}

fn record(out: &mut String, row: &NetworkRecord) {
    let f = &row.fact;
    let _ = writeln!(
        out,
        "  {} {} boot={} seq={} at_ns={} {}",
        f.wall,
        f.phase,
        row.boot_id,
        row.seq,
        f.at.as_nanos(),
        endpoints(&f.connection, f.peer_source, f.socket),
    );
    let _ = write!(
        out,
        "    actor={} process={} exe_id={} cgroup={} ifindex={}",
        f.actor,
        actor(row.boot_id, f.process),
        reported(row.executable),
        reported(f.cgroup),
        reported(f.ifindex),
    );
    if let Some(event) = row.event {
        let _ = write!(out, " event={event}");
    }
    if let Some(start) = f.started {
        let start = start.as_nanos();
        let _ = write!(
            out,
            " started_ns={start} duration_ns={}",
            reported(f.at.as_nanos().checked_sub(start))
        );
    } else if matches!(
        f.phase,
        NetPhase::Established | NetPhase::Failed | NetPhase::Closed | NetPhase::UdpClose
    ) {
        out.push_str(" duration_ns=unknown");
    }
    if matches!(f.phase, NetPhase::Failed | NetPhase::Closed) {
        let _ = write!(out, " errno={}", reported(f.errno));
    }
    if let Some(t) = f.traffic {
        let _ = write!(out, "\n    {}", counts(t));
    }
    out.push('\n');
}

fn rate(bytes: Option<u128>, ns: u64) -> String {
    reported(bytes.and_then(|bytes| {
        let per_second = (bytes * 1_000_000_000).checked_div(u128::from(ns))?;
        Some(if bytes > 0 && per_second == 0 {
            "<1".into()
        } else {
            per_second.to_string()
        })
    }))
}

// At most 64 u64 deltas per direction. Missing counts never add zero.
#[derive(Default)]
struct Measured {
    bytes: u128,
    buckets: usize,
}

impl Measured {
    fn add(&mut self, bytes: Option<u64>) {
        if let Some(n) = bytes {
            self.bytes += u128::from(n);
            self.buckets += 1;
        }
    }

    fn bar(&self, peak: u128) -> String {
        if self.buckets == 0 {
            return "unknown".into();
        }
        let columns = (self.bytes * 10).div_ceil(peak.max(1));
        let bar = "#".repeat(usize::try_from(columns).unwrap_or(0));
        format!("{} [{bar:<10}]", self.bytes)
    }
}

#[derive(Default)]
struct Totals {
    up: Measured,
    down: Measured,
    buckets: usize,
}

impl Totals {
    fn add(&mut self, t: Traffic) {
        self.up.add(t.sent);
        self.down.add(t.received);
        self.buckets += 1;
    }
}

#[derive(Default)]
struct Caller {
    totals: Totals,
    intervals: BTreeMap<(u64, u64), Totals>,
}

fn traffic(out: &mut String, page: &NetworkPage, filter: &NetworkFilter) {
    let rows = page.traffic.items();
    let selected: Vec<_> = rows
        .iter()
        .filter(|b| filter.matches(page.boot_id, b.process, &b.connection))
        .collect();
    let _ = writeln!(
        out,
        "Traffic: {}/{} current-run buckets (sampled deltas, not wire totals; whole B/s)",
        selected.len(),
        rows.len()
    );
    let mut callers = BTreeMap::<_, Caller>::new();
    for b in selected {
        let ns = b.end.as_nanos() - b.start.as_nanos();
        let _ = writeln!(
            out,
            "  start_ns={} end_ns={} {}\n    caller={} exe_id={} {} up_B/s={} down_B/s={}",
            b.start.as_nanos(),
            b.end.as_nanos(),
            endpoints(&b.connection, b.peer_source, b.socket),
            actor(page.boot_id, b.process),
            reported(b.executable),
            counts(b.traffic),
            rate(b.traffic.sent.map(u128::from), ns),
            rate(b.traffic.received.map(u128::from), ns),
        );
        // Only syscall buckets can have a caller. Never join a socket to a record.
        if let Some(key) = b.process {
            let label = format!(
                "caller={}/{key} exe_id={} netns={}",
                page.boot_id,
                reported(b.executable),
                reported(b.socket.map(|s| s.netns))
            );
            let caller = callers.entry(label).or_default();
            caller.totals.add(b.traffic);
            caller
                .intervals
                .entry((b.start.as_nanos(), b.end.as_nanos()))
                .or_default()
                .add(b.traffic);
        }
    }
    if callers.is_empty() {
        return;
    }
    let peak = callers
        .values()
        .map(|c| c.totals.up.bytes.max(c.totals.down.bytes))
        .max()
        .unwrap_or(0);
    out.push_str("Caller totals (lower bounds from shown syscall deltas only; measured buckets / shown; bars relative to peak bytes)\n");
    for (label, caller) in callers {
        let t = caller.totals;
        let _ = writeln!(
            out,
            "  {label} up_bytes={} ({}/{}) down_bytes={} ({}/{})",
            t.up.bar(peak),
            t.up.buckets,
            t.buckets,
            t.down.bar(peak),
            t.down.buckets,
            t.buckets
        );
        // Do not average across gaps, or use a record timestamp as a baseline.
        for ((start, end), t) in caller.intervals {
            let per_second = |m: &Measured| rate((m.buckets > 0).then_some(m.bytes), end - start);
            let _ = writeln!(
                out,
                "    start_ns={start} end_ns={end} up_B/s={} down_B/s={} measured_up={}/{} measured_down={}/{}",
                per_second(&t.up),
                per_second(&t.down),
                t.up.buckets,
                t.buckets,
                t.down.buckets,
                t.buckets
            );
        }
    }
}

fn running_totals(out: &mut String, page: &NetworkPage, filter: &NetworkFilter) {
    if !page.coverage.accounting {
        out.push_str("Running totals: accounting is off (opt-in: agent.network_accounting)\n");
        return;
    }
    let Some(rows) = &page.totals else {
        out.push_str("Running totals: unavailable, not reported by this agent\n");
        return;
    };
    if filter.direction.is_some() {
        out.push_str("Running totals omitted: no connection or operation direction to filter\n");
        return;
    }
    if filter.protocol == Some(Protocol::Udp) && !page.coverage.udp {
        out.push_str("Running totals: UDP is off (opt-in: agent.udp_monitor)\n");
        return;
    }
    let rows = rows.items();
    let selected: Vec<_> = rows
        .iter()
        .filter(|t| {
            filter.actor(page.boot_id, t.process)
                && filter.protocol.as_ref().is_none_or(|p| p == &t.protocol)
        })
        .collect();
    let _ = writeln!(
        out,
        "Running totals: {}/{} groups in this accounting scope (sampled bytes; check coverage and gaps)\n\
         Syscall bytes are lower bounds on bytes accepted or copied by successful calls, not wire totals.\n\
         Do not add sources, buckets or pages. Unassigned means no verified caller.",
        selected.len(),
        rows.len()
    );
    if rows.is_empty() {
        out.push_str("  no byte measurements reported yet\n");
    }
    for t in selected {
        let caller = t.process.map_or_else(
            || "unassigned".to_owned(),
            |key| format!("{}/{key}", page.boot_id),
        );
        let note = if t.incomplete {
            " incomplete=true (unmeasured direction, eviction or saturation)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  protocol={} source={} caller={caller} exe_id={} netns={} since_ns={} last_ns={} up_bytes={} down_bytes={}{note}",
            t.protocol,
            t.source,
            reported(t.executable),
            t.netns,
            t.since.as_nanos(),
            t.last.as_nanos(),
            reported(t.sent),
            reported(t.received),
        );
    }
}

fn activity(out: &mut String, page: &NetworkPage, filter: &NetworkFilter) {
    if !page.coverage.detection {
        out.push_str("Activity: not available, detection is off\n");
        return;
    }
    let Some(rows) = &page.activity else {
        out.push_str("Activity: unavailable, not reported by this agent\n");
        return;
    };
    let rows = rows.items();
    let selected: Vec<_> = rows
        .iter()
        .filter(|a| {
            filter.actor(page.boot_id, Some(a.process))
                && filter.protocol.as_ref().is_none_or(|p| p == &a.protocol)
                && filter.direction != Some(Direction::Inbound)
        })
        .collect();
    let _ = writeln!(
        out,
        "Activity: {}/{} informational, not alerts or verdicts (outbound; in memory up to 30 min, this run only)\n\
         first_peer: first contact by this process and namespace in that memory, not ever on this host.\n\
         periodic: similar intervals, as polling and keepalives also produce.",
        selected.len(),
        rows.len()
    );
    if rows.is_empty() {
        out.push_str("  none seen; check coverage and gaps\n");
    }
    for a in selected {
        let source = match a.protocol {
            Protocol::Udp => format!(" peer_source={}", reported(a.peer_source)),
            _ => String::new(),
        };
        let _ = write!(
            out,
            "  {} {} at_ns={} {} peer={}{source} netns={}\n    process={} exe_id={}",
            a.wall,
            a.kind,
            a.at.as_nanos(),
            a.protocol,
            a.peer,
            a.netns,
            actor(page.boot_id, Some(a.process)),
            reported(a.executable),
        );
        if let (Some(start), Some(interval), Some(samples)) = (a.started, a.interval_ns, a.samples)
        {
            let _ = write!(
                out,
                " started_ns={} interval_ns={interval} samples={samples}",
                start.as_nanos()
            );
        }
        if a.omitted > 0 || a.incomplete {
            let least = if a.incomplete { ">=" } else { "" };
            let _ = write!(out, " omitted_for_process={least}{}", a.omitted);
        }
        out.push('\n');
    }
}

fn packets(out: &mut String, page: &NetworkPage, filter: &NetworkFilter) {
    let Some(window) = &page.packets else { return };
    let _ = writeln!(
        out,
        "Host packets: since_ns={} checked_ns={} expires_ns={} partial_topology={} kernel_dropped={} rejected={} omitted={}\n\
         Fixed unicast headers only; measured host copies, not wire totals or proof of delivery. No caller attribution.",
        window.since.as_nanos(),
        window.checked.as_nanos(),
        window.expires(),
        window.partial,
        window.kernel_dropped,
        window.rejected,
        window.omitted
    );
    if filter.process.is_some() {
        out.push_str("  Omitted under process filter\n");
    } else if window.peers.items().is_empty() {
        out.push_str("  No packet groups measured in this window\n");
    } else {
        for row in window.peers.items() {
            if filter.direction.is_some_and(|d| d != row.direction)
                || filter.protocol.as_ref().is_some_and(|p| {
                    !matches!((p, row.protocol), (Protocol::Tcp, 6) | (Protocol::Udp, 17))
                })
            {
                continue;
            }
            let name = match row.protocol {
                1 => "ICMP",
                58 => "ICMPv6",
                6 => "TCP",
                17 => "UDP",
                _ => "IP",
            };
            let _ = write!(
                out,
                "  {name} protocol={} {} peer={} ifindex={} packets={}",
                row.protocol, row.direction, row.peer, row.ifindex, row.count
            );
            if let Some([kind, code]) = row.icmp {
                let _ = write!(out, " type={kind} code={code}");
            }
            out.push('\n');
        }
    }
}

fn dns(out: &mut String, page: &NetworkPage, filter: &NetworkFilter) {
    if filter.protocol.is_some() || filter.direction.is_some() {
        out.push_str("DNS omitted: no protocol or direction field to filter\n");
        return;
    }
    let rows = page.dns.items();
    let selected: Vec<_> = rows
        .iter()
        .filter(|d| filter.actor(page.boot_id, d.requester))
        .collect();
    let _ = writeln!(
        out,
        "DNS: {}/{} current-run observations (query endpoints; no visit inferred; encrypted DNS not covered)",
        selected.len(),
        rows.len()
    );
    for d in selected {
        let kind = if d.answer.is_some() {
            "answer"
        } else {
            "question"
        };
        let _ = write!(
            out,
            "  {kind} at_ns={} local={} remote={} netns={} requester={} name={} qtype={}",
            d.at.as_nanos(),
            d.local,
            d.remote,
            reported(d.netns),
            actor(page.boot_id, d.requester),
            text(&d.question),
            d.qtype
        );
        if let (Some(ip), Some(ttl), Some(end)) = (d.answer, d.ttl_s, d.expires) {
            let _ = write!(
                out,
                " answer={ip} ttl_s={ttl} expires_ns={}",
                end.as_nanos()
            );
        }
        out.push('\n');
    }
}

fn context(out: &mut String, page: &NetworkPage, records: &[&NetworkRecord]) {
    out.push_str("Offline context: unknown unless listed (display only; ASN organization is not service identity)\n");
    let Some(rows) = &page.context else { return };
    let peers: HashSet<_> = records
        .iter()
        .filter_map(|r| r.fact.connection.remote.map(|a| a.ip().to_canonical()))
        .collect();
    let label = |s: &NameText| format!("\"{}\"", text(s).replace('"', "\\\""));
    for c in rows.items().iter().filter(|c| peers.contains(&c.peer)) {
        let _ = writeln!(
            out,
            "  peer={} prefix={}/{} country={} code={} ASN={} organization={} source={} generation={} published={} expires={}",
            c.peer,
            c.prefix,
            c.prefix_len,
            reported(c.country.as_ref().map(label)),
            reported(c.country_code.as_ref().map(label)),
            reported(c.asn),
            reported(c.organization.as_ref().map(label)),
            label(&c.source),
            c.generation,
            c.published,
            c.expires
        );
    }
}

pub fn network(page: &NetworkPage, filter: &NetworkFilter) -> String {
    let c = &page.coverage;
    let g = &page.gaps;
    let mut out = format!(
        "Network boot={} generation={} at_ns={} wall={} (CLOCK_BOOTTIME ns within each boot)\n\
         Policy (not coverage): enabled={} udp={} dns={} accounting={} detection={} history_ms={} paused={}\n",
        page.boot_id,
        page.generation,
        page.at.as_nanos(),
        page.wall,
        c.enabled,
        c.udp,
        c.dns,
        c.accounting,
        c.detection,
        c.history_ms,
        c.paused,
    );
    if c.checks.items().is_empty() {
        out.push_str("Coverage: unknown\n");
    }
    for check in c.checks.items() {
        let _ = writeln!(
            out,
            "Coverage: {} state={} reason={} required={} last_success_age_s={}",
            check.name,
            check.state,
            check.reason,
            check.required,
            reported(check.last_success_age_s)
        );
    }
    let _ = writeln!(
        out,
        "Gaps: tracking={} ring={} invalid={} queue={} history={} traffic={} dns={} store={} activity={} cursor_lost={}",
        reported(g.tracking),
        reported(g.ring),
        reported(g.invalid),
        reported(g.queue),
        reported(g.history),
        reported(g.traffic),
        reported(g.dns),
        reported(g.store),
        reported(g.activity),
        g.cursor_lost
    );
    if g.cursor_lost {
        out.push_str("Continuation lost: discard previous pages and restart without --before\n");
    }
    if !c.enabled || c.paused {
        out.push_str("No evidence accessible; discard previous pages\n");
        return out;
    }
    let rows = page.records.items();
    let selected: Vec<_> = rows
        .iter()
        .filter(|r| filter.matches(r.boot_id, r.fact.process, &r.fact.connection))
        .collect();
    let _ = writeln!(
        out,
        "Records: {}/{} (not current holders; missing outcomes unknown; originator does not establish sender)\n\
         Socket counters are cumulative; syscall counts are deltas. Neither measures wire traffic.",
        selected.len(),
        rows.len()
    );
    for row in &selected {
        record(&mut out, row);
    }
    context(&mut out, page, &selected);
    if c.accounting {
        traffic(&mut out, page, filter);
    }
    running_totals(&mut out, page, filter);
    packets(&mut out, page, filter);
    activity(&mut out, page, filter);
    if c.dns {
        dns(&mut out, page, filter);
    }
    if let Some(next) = page.next_before {
        let _ = writeln!(
            out,
            "Older records: --before {next} (same boot and generation only)"
        );
    }
    out
}
