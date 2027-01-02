//! Optional, host-only packet observations. Legacy packets have no process
//! attribution. Separately gated DNS evidence can use verified UDP sends.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    CheckHistory, CheckScope, CheckTimes, Counter, Ident, List, MonoTime, UdpObservation,
};

use crate::pipeline::CounterSource;

use self::dns::Scope;
use self::packet::Packet;

pub(crate) mod dns;
mod filter;
pub(super) mod host;
mod packet;
mod socket;

const RECENT: usize = 64;
const BATCH: usize = 128;
const INTERVAL: Duration = Duration::from_millis(100);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

enum Failure {
    Capture,
    Recheck,
    Statistics,
}

#[derive(Default)]
pub(crate) struct Datagrams {
    active: AtomicU64,
    partial: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
    kernel_dropped: AtomicU64,
    recheck_discarded: AtomicU64,
    other_discarded: AtomicU64,
    stats_failed: AtomicU64,
    pauses: AtomicU64,
    invalid: AtomicU64,
    enabled: AtomicU64,
    queries: AtomicU64,
    history: CheckHistory,
    stop: AtomicBool,
    /// Fixed at construction, also when the scope narrows later.
    answers: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    // Startup ceiling, never raised on reload. No socket opens without the
    // daemon's UDP opt-in and start() also requires the DNS question opt-in.
    scope: Scope,
    legacy_epoch: u64,
    published: Option<Arc<List<UdpObservation, RECENT>>>,
    queue: VecDeque<UdpObservation>,
    dns: dns::Tracker,
}

impl State {
    fn revoke_legacy(&mut self) {
        self.legacy_epoch = self.legacy_epoch.saturating_add(1);
        self.published = None;
    }

    fn expire(&mut self, now: u64) {
        let mut expired = false;
        for p in &mut self.queue {
            if now.saturating_sub(p.at.as_nanos()) >= dns::RETENTION && p.query.take().is_some() {
                expired = true;
            }
        }
        if expired {
            self.revoke_legacy();
        }
    }
}

/// The sampler must not keep packets or names alive after revocation.
#[derive(Clone, Debug)]
pub(crate) struct LegacyCache {
    epoch: u64,
    rows: Weak<List<UdpObservation, RECENT>>,
}

impl LegacyCache {
    pub(crate) fn current(&self, source: &Datagrams) -> Option<List<UdpObservation, RECENT>> {
        let rows = (*self.rows.upgrade()?).clone();
        (source.legacy_epoch() == Some(self.epoch)).then_some(rows)
    }
}

impl fmt::Debug for Datagrams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Datagrams").finish_non_exhaustive()
    }
}

impl CounterSource for Datagrams {
    fn counters(&self, out: &mut Vec<Counter>) {
        let active = self.active.load(Ordering::Acquire);
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        // Derive the total from the same samples even across a worker update.
        let kernel = load(&self.kernel_dropped);
        let recheck = load(&self.recheck_discarded);
        let other = load(&self.other_discarded);
        let dropped = kernel.saturating_add(recheck).saturating_add(other);
        for (name, value) in [
            ("network.udp.active", active),
            ("network.udp.partial", load(&self.partial)),
            ("network.udp.sent", load(&self.sent)),
            ("network.udp.received", load(&self.received)),
            ("network.udp.dropped", dropped),
            ("network.udp.kernel_dropped", kernel),
            ("network.udp.recheck_discarded", recheck),
            ("network.udp.other_discarded", other),
            ("network.udp.stats_failed", load(&self.stats_failed)),
            ("network.udp.pauses", load(&self.pauses)),
            ("network.udp.invalid", load(&self.invalid)),
            ("network.dns.enabled", load(&self.enabled)),
            ("network.dns.queries", load(&self.queries)),
        ] {
            if let Ok(name) = Ident::new(name) {
                out.push(Counter { name, value });
            }
        }
        // Only where answers are collected. `network.list` has the rest.
        if self.answers {
            let state = self.state();
            let matched = state.dns.counts.matched;
            drop(state);
            for (name, value) in [
                ("network.dns.matched", matched),
                ("network.dns.lost", self.dns_losses()),
            ] {
                if let Ok(name) = Ident::new(name) {
                    out.push(Counter { name, value });
                }
            }
        }
    }

    fn successes(&self, times: &mut CheckTimes) {
        times.include(&self.history);
    }
}

// Only the capture worker writes these totals.
fn add(counter: &AtomicU64, delta: u64) {
    if delta != 0 {
        let current = counter.load(Ordering::Relaxed);
        counter.store(current.saturating_add(delta), Ordering::Relaxed);
    }
}

fn record_checks(
    rechecked: bool,
    admitted_question: bool,
    clock: impl FnOnce() -> u64,
    mut record: impl FnMut(CheckScope, u64),
) {
    if rechecked {
        let now = clock();
        record(CheckScope::UdpMonitor, now);
        if admitted_question {
            record(CheckScope::DnsQueries, now);
        }
    }
}

impl Datagrams {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn activate_legacy(&self, packet: Option<UdpObservation>) {
        let mut state = self.state();
        state.queue.extend(packet);
        self.active.store(1, Ordering::Release);
    }

    /// A captured question and a later idle check, without a socket.
    #[cfg(test)]
    pub(crate) fn asked(&self, at: MonoTime, local: &str, remote: &str, query: &[u8]) {
        let packet = UdpObservation {
            at,
            outbound: true,
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            bytes: u32::try_from(query.len()).unwrap(),
            query: None,
        };
        let mut state = self.state();
        state.dns.record(&packet, dns::parse(query, false));
        state.dns.checked(crate::alerts::boot_ns());
    }

    /// A verified capture window for answers, without a socket.
    #[cfg(test)]
    pub(crate) fn activate_dns(&self, netns: u64) {
        self.state().dns.reset(Some(netns), 1);
        self.active.store(1, Ordering::Release);
    }

    #[cfg(test)]
    fn recent(&self) -> Vec<UdpObservation> {
        let mut state = self.state();
        state.expire(crate::alerts::boot_ns());
        state.queue.iter().cloned().collect()
    }

    /// Only reduce scope. Discard queued evidence before the locked socket
    /// is replaced. Restoring collection requires a fresh worker on restart.
    pub(crate) fn restrict(&self, udp_monitor: bool, dns_queries: bool, answers: bool) {
        if !udp_monitor {
            self.clear();
            return;
        }
        let scope = if !dns_queries {
            Scope::Off
        } else if answers {
            Scope::Answers
        } else {
            Scope::Questions
        };
        let mut state = self.state();
        if state.scope > scope {
            state.scope = scope;
            self.pause_locked(&mut state);
        }
    }

    fn record(&self, state: &mut State, observation: Option<Packet>) -> bool {
        let Some(Ok(packet::Parsed {
            observation: packet,
            dns,
        })) = observation
        else {
            if let Some(Err(frame)) = observation {
                state.dns.invalidate(frame);
            }
            self.invalid.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        state.dns.record(&packet, dns);
        let count = if packet.outbound {
            &self.sent
        } else {
            &self.received
        };
        count.fetch_add(1, Ordering::Relaxed);
        let question = packet.query.is_some();
        if question {
            self.queries.fetch_add(1, Ordering::Relaxed);
        }
        if state.queue.len() == RECENT
            && state
                .queue
                .pop_back()
                .is_some_and(|old| old.query.is_some())
        {
            // No longer in the queue to invalidate cached copies at expiry.
            state.revoke_legacy();
        }
        state.queue.push_front(packet);
        question
    }

    // Statistics reset on read. Preserve both outcomes even when one read
    // fails. Only losses on the isolated DNS queue can invalidate matches.
    fn account(&self, (main, dns): (io::Result<u64>, io::Result<u64>)) -> io::Result<u64> {
        match (main, dns) {
            (Ok(n), dns) => {
                add(&self.kernel_dropped, n);
                dns
            }
            (Err(e), Ok(n)) => {
                add(&self.kernel_dropped, n);
                Err(e)
            }
            (Err(e), Err(_)) => {
                add(&self.stats_failed, 1);
                Err(e)
            }
        }
    }

    fn publish(
        &self,
        packets: impl Iterator<Item = Option<Packet>>,
        drops: u64,
        scope: Scope,
        checked: u64,
    ) -> bool {
        add(&self.kernel_dropped, drops);
        let mut state = self.state();
        if self.stop.load(Ordering::Relaxed) || state.scope != scope {
            add(&self.other_discarded, packets.count() as u64);
            return false;
        }
        if drops != 0 {
            state.dns.lost(checked, drops);
        }
        let mut question = false;
        for packet in packets {
            question |= self.record(&mut state, packet);
        }
        state.dns.checked(checked);
        state.expire(checked);
        question
    }

    fn pause(&self) {
        self.pause_locked(&mut self.state());
    }

    fn pause_locked(&self, state: &mut State) {
        self.enabled.store(0, Ordering::Relaxed);
        self.partial.store(0, Ordering::Relaxed);
        self.active.store(0, Ordering::Release);
        // A sampler may still hold a prior copy even if this queue is empty.
        state.revoke_legacy();
        state.queue.clear();
        state.dns.reset(None, 0);
    }

    fn failed(
        &self,
        pending: &mut Vec<Option<Packet>>,
        failure: Failure,
        kernel_drops: io::Result<u64>,
        retry: Duration,
    ) -> (Duration, bool) {
        // Count and report one outage, not every unsuccessful open during
        // it. Only unpublished packets and actual socket losses are drops.
        let first = retry == FIRST_RETRY || self.active.load(Ordering::Relaxed) != 0;
        if first {
            self.pauses.fetch_add(1, Ordering::Relaxed);
        }
        // Count failed statistics reads separately, never as packets. The
        // last read before close can itself fail after a failed batch read.
        let discarded = match failure {
            Failure::Capture => &self.other_discarded,
            Failure::Recheck => &self.recheck_discarded,
            Failure::Statistics => {
                add(&self.stats_failed, 1);
                &self.other_discarded
            }
        };
        match kernel_drops {
            Ok(n) => add(&self.kernel_dropped, n),
            Err(_) => add(&self.stats_failed, 1),
        }
        add(discarded, pending.len() as u64);
        self.pause();
        pending.clear();
        ((retry * 2).min(MAX_RETRY), first)
    }

    fn clear(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.pause();
    }

    // A quiet socket need not leave the next packet waiting a whole tick
    // before the address check. A readiness wake consumes the next batch's
    // budget even on a spurious wake. Never shorten a busy batch's cooldown.
    fn wait_for_batch(
        &self,
        until: Instant,
        busy: bool,
        readable: impl FnOnce(Duration) -> io::Result<bool>,
    ) -> io::Result<bool> {
        let left = until.saturating_duration_since(Instant::now());
        if !busy && !left.is_zero() && !self.stop.load(Ordering::Relaxed) {
            match readable(left) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.wait(until);
        Ok(false)
    }

    fn wait(&self, until: Instant) {
        while !self.stop.load(Ordering::Relaxed) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            thread::park_timeout(left);
        }
    }
}

// The live network worker, not an observations client, owns this stream.
impl Datagrams {
    /// Stamp legacy observations atomically, including active empty samples.
    /// Do not retain or serve a cached copy after legacy_epoch() changes.
    pub(crate) fn legacy_snapshot(&self) -> Option<(u64, Vec<UdpObservation>)> {
        let mut state = self.state();
        let epoch = self.active_epoch(&mut state)?;
        Some((epoch, state.queue.iter().cloned().collect()))
    }

    /// Keep only the fitted prefix of the last published sample. The worker
    /// can revoke it even when no client ever requests another observation.
    pub(crate) fn cache_legacy(
        &self,
        epoch: u64,
        rows: List<UdpObservation, RECENT>,
    ) -> Option<LegacyCache> {
        let mut state = self.state();
        if self.active_epoch(&mut state)? != epoch {
            return None;
        }
        let published = state.published.insert(Arc::new(rows));
        Some(LegacyCache {
            epoch,
            rows: Arc::downgrade(published),
        })
    }

    pub(crate) fn legacy_epoch(&self) -> Option<u64> {
        self.active_epoch(&mut self.state())
    }

    fn active_epoch(&self, state: &mut State) -> Option<u64> {
        state.expire(crate::alerts::boot_ns());
        (self.active.load(Ordering::Acquire) == 1
            && !self.stop.load(Ordering::Relaxed)
            && state.legacy_epoch != u64::MAX)
            .then_some(state.legacy_epoch)
    }

    /// Construct only under a separate, affirmative network monitoring opt-in.
    /// start() still enforces the legacy DNS flag before opening a socket.
    pub(crate) fn with_dns_answers() -> Self {
        Self {
            state: Mutex::new(State {
                scope: Scope::Answers,
                ..State::default()
            }),
            answers: true,
            ..Self::default()
        }
    }

    pub(crate) fn observe_dns_send(&self, send: dns::DnsSend) {
        self.state().dns.send(send);
    }

    pub(crate) fn observe_dns_receive(&self, fact: &syte_common::NetworkFact) {
        self.state().dns.receive(fact);
    }

    /// Call on lost or incomplete send metadata before consuming more rows.
    pub(crate) fn dns_gap(&self) {
        self.state().dns.gap(crate::alerts::boot_ns());
    }

    pub(crate) fn partial(&self) -> bool {
        self.partial.load(Ordering::Relaxed) != 0
    }

    pub(crate) fn dns_epoch(&self) -> Option<u64> {
        self.state().dns.epoch()
    }

    /// Coverage losses, not a count of negative, unsupported or unsolicited replies.
    pub(crate) fn dns_losses(&self) -> u64 {
        let state = self.state();
        let c = &state.dns.counts;
        [
            c.refused_questions,
            c.ambiguous,
            c.expired,
            c.dropped,
            c.gaps,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    /// Single consumer. Pass the CLOCK_BOOTTIME watermark through which all
    /// send metadata is accounted for, not the latest timestamp seen. None
    /// emits rows without caller attribution. Invalidate cached rows on epoch
    /// mismatch (including None), policy change or row expiry.
    pub(crate) fn drain_dns(
        &self,
        sends_through: Option<MonoTime>,
    ) -> Option<(u64, Vec<dns::DnsEvidence>)> {
        let mut state = self.state();
        Some((
            state.dns.epoch()?,
            state.dns.drain(crate::alerts::boot_ns(), sends_through),
        ))
    }
}

pub(super) struct Worker {
    stats: Arc<Datagrams>,
    thread: JoinHandle<()>,
}

impl Worker {
    pub(super) fn shutdown(self, deadline: Instant) -> bool {
        self.stats.clear();
        self.thread.thread().unpark();
        while !self.thread.is_finished() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            thread::sleep(left.min(Duration::from_millis(5)));
        }
        self.thread.join().is_ok()
    }
}

// The caller checks opt-in and initial namespaces before any socket setup.
pub(super) fn start(stats: Arc<Datagrams>, dns_queries: bool) -> io::Result<Worker> {
    if cfg!(any(test, feature = "test-hooks"))
        || !rustix::process::getuid().is_root()
        || !rustix::process::geteuid().is_root()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stats.restrict(true, dns_queries, true);
    let shared = Arc::clone(&stats);
    let thread = thread::Builder::new().name("udp".into()).spawn(move || {
        let result = std::panic::catch_unwind(|| monitor(&shared));
        shared.clear();
        if result.is_err() {
            log::error!("UDP monitoring stopped unexpectedly");
        }
    })?;
    Ok(Worker { stats, thread })
}

// A locked filter must never outlive its address snapshot. Discard the
// uncertain batch, old history and socket before retrying from scratch.
fn monitor(stats: &Datagrams) {
    let mut retry = FIRST_RETRY;
    let mut pending = Vec::with_capacity(BATCH);
    while !stats.stop.load(Ordering::Relaxed) {
        let scope = stats.state().scope;
        let (error, failure, drops) = match socket::Capture::open(scope) {
            Err(error) => (error, Failure::Capture, Ok(0)),
            Ok(socket) => {
                let mut state = stats.state();
                if stats.stop.load(Ordering::Relaxed) || state.scope != scope {
                    continue;
                }
                let started = Instant::now();
                state.dns.reset(socket.netns, crate::alerts::boot_ns());
                stats
                    .enabled
                    .store(u64::from(scope != Scope::Off), Ordering::Relaxed);
                let gap = socket.partial();
                stats
                    .partial
                    .store(u64::from(gap.is_some()), Ordering::Relaxed);
                stats.active.store(1, Ordering::Release);
                drop(state);
                if let Some(reason) = gap {
                    log::warn!("UDP capture limited to verified local endpoints: {reason}");
                }
                let Err((error, failure)) = collect(stats, &socket, scope, &mut pending) else {
                    match stats.account(socket.drops()) {
                        Ok(n) => add(&stats.kernel_dropped, n),
                        Err(_) => add(&stats.stats_failed, 1),
                    }
                    continue;
                };
                if started.elapsed() >= MAX_RETRY {
                    retry = FIRST_RETRY;
                }
                (error, failure, stats.account(socket.drops()))
            }
        };
        let (next, first) = stats.failed(&mut pending, failure, drops, retry);
        if first {
            log::warn!("UDP monitoring paused: {}; retrying", host::reason(&error));
        }
        stats.wait(Instant::now() + retry);
        retry = next;
    }
}

#[derive(Default)]
struct Batch {
    empty: bool,
    dns_empty: bool,
    dns_seen: bool,
    dns_unreadable: bool,
}

impl Batch {
    // Packet timestamps are read times. Without a recent empty DNS queue
    // we cannot bound delay or rule out a queued conflicting reply.
    fn dns_gap(&self, last_empty: &mut u64, start: u64, now: u64) -> bool {
        let stale = now.saturating_sub(*last_empty) > dns::SEND_SKEW;
        if self.dns_empty {
            *last_empty = start;
        }
        self.dns_unreadable || !self.dns_empty || (self.dns_seen && stale)
    }
}

// Both queues share the original read budget, including invalid packets.
// Reserve at least half for ordinary traffic. The DNS queue's empty read is
// independent of how far the ordinary socket is behind.
fn read_batch(
    pending: &mut Vec<Option<Packet>>,
    scope: Scope,
    woken: bool,
    mut receive: impl FnMut(bool) -> io::Result<Option<Packet>>,
    readable: impl FnOnce(Duration) -> io::Result<bool>,
) -> io::Result<Batch> {
    let split = scope == Scope::Answers;
    let mut batch = Batch {
        dns_empty: !split,
        ..Batch::default()
    };
    let mut tail = woken.then_some(readable);
    for attempt in 0..BATCH {
        let dns = !batch.dns_empty && attempt < BATCH / 2;
        match receive(dns) {
            Ok(packet) => {
                batch.dns_seen |= dns;
                // Only a missing tuple can hide conflicts on arbitrary flows.
                // Readable rejections are applied in order after revalidation.
                batch.dns_unreadable |= dns && packet.is_none();
                pending.push(packet);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if dns {
                    batch.dns_empty = true;
                    continue;
                }
                // An idle wake can race a short burst. Give its tail one
                // bounded chance to join the same recheck, rather than
                // leaving it unverified for a full busy cooldown.
                if batch.dns_empty
                    && (!split || attempt + 1 < BATCH / 2)
                    && !pending.is_empty()
                    && let Some(ready) = tail.take()
                {
                    match ready(Duration::from_micros(200)) {
                        Ok(true) => {
                            batch.dns_empty = !split;
                            continue;
                        }
                        Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                        _ => {}
                    }
                }
                batch.empty = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(batch)
}

fn collect(
    stats: &Datagrams,
    socket: &socket::Capture,
    scope: Scope,
    pending: &mut Vec<Option<Packet>>,
) -> Result<(), (io::Error, Failure)> {
    let mut checked = Instant::now();
    let mut last_empty = crate::alerts::boot_ns();
    let mut woken = false;
    while !stats.stop.load(Ordering::Relaxed) && stats.state().scope == scope {
        let start = Instant::now();
        let batch_start = crate::alerts::boot_ns();
        let batch = read_batch(
            pending,
            scope,
            woken,
            |dns| socket.receive(dns),
            |left| socket.readable(left),
        )
        .map_err(|e| (e, Failure::Capture))?;
        if scope == Scope::Answers
            && batch.dns_gap(&mut last_empty, batch_start, crate::alerts::boot_ns())
        {
            stats.dns_gap();
        }
        let busy = woken || !batch.empty || !pending.is_empty();
        let recheck = !pending.is_empty() || checked.elapsed() >= Duration::from_secs(1);
        // Readiness cannot order a packet against a topology change. Even
        // an unrelated address change invalidates the locked filter snapshot;
        // failed() must count and discard the entire unpublished batch.
        if recheck {
            socket.revalidate().map_err(|e| (e, Failure::Recheck))?;
            checked = Instant::now();
        }
        let drops = stats
            .account(socket.drops())
            .map_err(|e| (e, Failure::Statistics))?;
        let question = stats.publish(pending.drain(..), drops, scope, batch_start);
        record_checks(recheck, question, crate::alerts::boot_ns, |scope, now| {
            stats.history.record(scope, now);
        });
        woken = stats
            .wait_for_batch(start + INTERVAL, busy, |left| socket.readable(left))
            .map_err(|e| (e, Failure::Capture))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
