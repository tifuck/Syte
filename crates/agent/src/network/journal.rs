//! Current-run record ring and transient DNS. Sequence numbers are never
//! recycled within a boot, including on privacy resets.

use std::collections::HashSet;

use syte_common::NETWORK_PAGE_SIZE;

use super::traffic::Windows;
use super::*;

const ROWS: usize = 1024;

#[derive(Default)]
pub(super) struct Journal {
    seq: u64,
    records: VecDeque<Arc<NetworkRecord>>,
    seen: HashSet<NetworkFact>,
    udp_second: u64,
    udp_rows: usize,
    dns: VecDeque<Arc<DnsEvidence>>,
    windows: Windows,
    gaps: NetworkGaps,
    checked: u64,
    dns_until: Option<u64>,
}

fn stamp(fact: &NetworkFact) -> NetworkFact {
    // Two deliveries of one measurement can be converted to wall time at
    // slightly different instants. Only BOOTTIME identifies the observation.
    NetworkFact {
        wall: WallTime::from_unix_nanos(0),
        ..fact.clone()
    }
}

fn dns_end(d: &DnsEvidence) -> u64 {
    let end = d.at.as_nanos().saturating_add(MEMORY_NS);
    d.expires.map_or(end, |v| v.as_nanos().min(end))
}

fn wall_end(scope: &Scope, fact: &NetworkFact) -> Option<u64> {
    let ms = scope.settings.history_ms;
    (ms != 0).then(|| {
        fact.wall
            .as_unix_nanos()
            .saturating_add(u64::from(ms) * 1_000_000)
    })
}

fn retained(scope: &Scope, fact: &NetworkFact, (at, wall): (MonoTime, WallTime)) -> bool {
    at.as_nanos()
        .checked_sub(fact.at.as_nanos())
        .is_some_and(|age| age < MEMORY_NS)
        && wall_end(scope, fact).is_none_or(|end| fact.wall <= wall && wall.as_unix_nanos() < end)
}

impl Journal {
    pub(super) fn clear(&mut self) {
        *self = Self {
            seq: self.seq,
            ..Self::default()
        };
    }

    fn prune(&mut self, scope: &Scope, now: (MonoTime, WallTime)) {
        self.checked = now.0.as_nanos();
        self.records.retain(|row| {
            if retained(scope, &row.fact, now) {
                return true;
            }
            self.seen.remove(&stamp(&row.fact));
            false
        });
        self.dns.retain(|d| dns_end(d) > self.checked);
        self.dns_until = self.dns.iter().map(|d| dns_end(d)).min();
        self.windows.expire(now.0);
    }

    pub(super) fn expire(&mut self, scope: &Scope, now: (MonoTime, WallTime)) {
        if now.0.as_nanos().saturating_sub(self.checked) >= SECOND
            || self.dns_until.is_some_and(|end| now.0.as_nanos() >= end)
        {
            self.prune(scope, now);
        }
    }

    fn make_room(&mut self) {
        if self.records.len() < ROWS {
            return;
        }
        // A queued store ticket is weak. A burst of per-call samples should
        // not evict every pending transition before the store can consume it.
        // Prefer removing a sample in the older half of the ring; the newest
        // half stays intact for the live detector.
        let victim = self
            .records
            .iter()
            .take(ROWS / 2)
            .position(|r| {
                matches!(
                    r.fact.phase,
                    NetPhase::Transfer | NetPhase::UdpSend | NetPhase::UdpReceive
                )
            })
            .unwrap_or(0);
        if let Some(old) = self.records.remove(victim) {
            self.seen.remove(&stamp(&old.fact));
            bump(&mut self.gaps.history);
        }
    }

    // TCP samples are live evidence only. Keep the transitions, including
    // their original counters. Allow a page of UDP operations per second
    // before reserving the durable queue for boundaries and counting losses.
    fn durable(&mut self, f: &NetworkFact, at: MonoTime) -> bool {
        if f.connection.protocol == Protocol::Tcp {
            return f.phase != NetPhase::Transfer;
        }
        if matches!(
            f.phase,
            NetPhase::UdpSend | NetPhase::UdpReceive | NetPhase::Transfer
        ) {
            let second = at.as_nanos() / SECOND;
            if self.udp_second != second {
                self.udp_second = second;
                self.udp_rows = 0;
            }
            if self.udp_rows == NETWORK_PAGE_SIZE {
                bump(&mut self.gaps.store);
                return false;
            }
            self.udp_rows += 1;
        }
        true
    }

    pub(super) fn record(
        &mut self,
        shared: &Arc<Shared>,
        scope: &Scope,
        input: Input,
        now: (MonoTime, WallTime),
    ) {
        let mut permit = Permit::new(shared, scope);
        let live = match input {
            Input::Dns(d) => {
                if !d.valid_at(now.0) {
                    bump(&mut self.gaps.dns);
                    return;
                }
                if self.dns.len() == NETWORK_PAGE_SIZE {
                    self.dns.pop_front();
                    bump(&mut self.gaps.dns);
                }
                let end = dns_end(&d);
                self.dns_until = Some(self.dns_until.unwrap_or(end).min(end));
                permit.expires = end.min(d.at.as_nanos().saturating_add(LIVE_NS));
                let row = Arc::new(d);
                let value = Arc::downgrade(&row);
                self.dns.push_back(row);
                Live::Dns(Ticket { value, permit })
            }
            Input::Fact(fact, event, executable) => {
                if !retained(scope, &fact, now) {
                    bump(&mut self.gaps.history);
                    return;
                }
                let Some(seq) = self.seq.checked_add(1) else {
                    bump(&mut self.gaps.history);
                    return;
                };
                let row = Arc::new(NetworkRecord {
                    boot_id: shared.boot,
                    seq,
                    fact,
                    event,
                    executable,
                });
                if !row.valid() {
                    bump(&mut self.gaps.invalid);
                    return;
                }
                if !self.seen.insert(stamp(&row.fact)) {
                    return;
                }
                self.seq = seq;
                self.make_room();
                if scope.settings.accounting {
                    self.windows.record(&row, scope.since, &mut self.gaps);
                }
                permit.expires = row.fact.at.as_nanos().saturating_add(MEMORY_NS);
                permit.wall_expires = wall_end(scope, &row.fact);
                let value = Arc::downgrade(&row);
                if scope.settings.history_ms != 0 && self.durable(&row.fact, now.0) {
                    let ticket = Ticket {
                        value: value.clone(),
                        permit: permit.clone(),
                    };
                    if shared
                        .hooks
                        .store
                        .as_ref()
                        .is_none_or(|tx| tx.try_send(ticket).is_err())
                    {
                        bump(&mut self.gaps.store);
                    }
                }
                permit.expires = row.fact.at.as_nanos().saturating_add(LIVE_NS);
                self.records.push_back(row);
                Live::Fact(Ticket { value, permit })
            }
        };
        if !scope.settings.detection {
            return;
        }
        let deadline = match &live {
            Live::Fact(ticket) => ticket.permit.expires,
            Live::Dns(ticket) => ticket.permit.expires,
        };
        if now.0.as_nanos() >= deadline
            || shared
                .hooks
                .detection
                .as_ref()
                .is_none_or(|tx| tx.try_send(live).is_err())
        {
            bump(&mut self.gaps.queue);
        }
    }

    fn recent(&self, params: NetworkParams) -> Retained {
        let mut rows = self.records.iter().rev();
        let mut cursor_lost = false;
        if let Some(before) = params.before {
            // Every issued cursor had an older row. Missing either the anchor
            // or all its predecessors is not evidence of end of history.
            cursor_lost = !rows.any(|row| row.seq == before) || rows.len() == 0;
        }
        let records = List::from_items(
            rows.by_ref()
                .take(usize::from(params.limit))
                .map(|row| row.as_ref().clone()),
        );
        let next_before = if rows.len() != 0 {
            records.items().last().map(|row| row.seq)
        } else {
            None
        };
        Retained {
            records,
            next_before,
            cursor_lost,
        }
    }

    pub(super) fn page(
        &mut self,
        shared: &Arc<Shared>,
        scope: &Scope,
        params: NetworkParams,
        mut gaps: NetworkGaps,
        now: (MonoTime, WallTime),
        history: Option<Retained>,
    ) -> Option<(NetworkPage, Permit)> {
        let (at, wall) = now;
        self.prune(scope, now);
        merge(&mut gaps, self.gaps);
        let mut permit = Permit::new(shared, scope);
        let memory = history.is_none();
        let Retained {
            records,
            next_before,
            cursor_lost,
        } = history.unwrap_or_else(|| self.recent(params));
        gaps.cursor_lost = cursor_lost;
        for row in records.items() {
            if memory {
                permit.expires = permit
                    .expires
                    .min(row.fact.at.as_nanos().saturating_add(MEMORY_NS));
            }
            if let Some(end) = wall_end(scope, &row.fact) {
                permit.wall_expires = Some(permit.wall_expires.unwrap_or(end).min(end));
            }
        }
        let dns = List::from_items(self.dns.iter().rev().map(|row| {
            permit.expires = permit.expires.min(dns_end(row));
            row.as_ref().clone()
        }));
        let page = NetworkPage {
            boot_id: shared.boot,
            at,
            wall,
            generation: scope.generation,
            next_before,
            records,
            traffic: self.windows.snapshot(at),
            totals: (scope.active() && scope.settings.accounting && scope.names.is_none())
                .then(|| self.windows.totals()),
            dns,
            context: None,
            activity: None,
            coverage: scope.coverage(&shared.hooks),
            gaps,
        };
        page.valid_for(&params).then_some((page, permit))
    }
}
