//! Optional, host-only packet observations. No process attribution, delivery
//! inference or connection to the event pipeline beyond status counters.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{CheckHistory, CheckScope, CheckTimes, Counter, Ident, UdpObservation};

use crate::pipeline::CounterSource;

mod filter;
mod host;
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
    queue: Mutex<VecDeque<UdpObservation>>,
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
    pub(crate) fn recent(&self) -> Vec<UdpObservation> {
        let queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.iter().cloned().collect()
    }

    fn record(&self, observation: Option<UdpObservation>) -> bool {
        let Some(packet) = observation else {
            self.invalid.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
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
        if queue.len() == RECENT {
            queue.pop_back();
        }
        queue.push_front(packet);
        question
    }

    fn publish(&self, packets: impl Iterator<Item = Option<UdpObservation>>, drops: u64) -> bool {
        add(&self.kernel_dropped, drops);
        let mut question = false;
        for packet in packets {
            question |= self.record(packet);
        }
        question
    }

    fn pause(&self) {
        self.enabled.store(0, Ordering::Relaxed);
        self.active.store(0, Ordering::Release);
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn failed(
        &self,
        pending: &mut Vec<Option<UdpObservation>>,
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
    let shared = Arc::clone(&stats);
    let thread = thread::Builder::new().name("udp".into()).spawn(move || {
        let result = std::panic::catch_unwind(|| monitor(&shared, dns_queries));
        shared.clear();
        if result.is_err() {
            log::error!("UDP monitoring stopped unexpectedly");
        }
    })?;
    Ok(Worker { stats, thread })
}

// A locked filter must never outlive its address snapshot. Discard the
// uncertain batch, old history and socket before retrying from scratch.
fn monitor(stats: &Datagrams, dns: bool) {
    let mut retry = FIRST_RETRY;
    let mut pending = Vec::with_capacity(BATCH);
    while !stats.stop.load(Ordering::Relaxed) {
        let (error, failure, drops) = match socket::Capture::open(dns) {
            Err(error) => (error, Failure::Capture, Ok(0)),
            Ok(socket) => {
                if stats.stop.load(Ordering::Relaxed) {
                    return;
                }
                let started = Instant::now();
                stats.enabled.store(u64::from(dns), Ordering::Relaxed);
                stats.active.store(1, Ordering::Release);
                let Err((error, failure)) = collect(stats, &socket, dns, &mut pending) else {
                    return;
                };
                if started.elapsed() >= MAX_RETRY {
                    retry = FIRST_RETRY;
                }
                (error, failure, socket.drops())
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

fn collect(
    stats: &Datagrams,
    socket: &socket::Capture,
    dns_queries: bool,
    pending: &mut Vec<Option<UdpObservation>>,
) -> Result<(), (io::Error, Failure)> {
    let mut checked = Instant::now();
    while !stats.stop.load(Ordering::Relaxed) {
        let start = Instant::now();
        // Nonblocking reads, including invalid packets, share the same budget.
        // The bounded socket queue sheds excess traffic; PACKET_STATISTICS
        // returns and resets its drop count, not a cumulative total.
        for _ in 0..BATCH {
            match socket.receive(dns_queries) {
                Ok(packet) => pending.push(packet),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err((e, Failure::Capture)),
            }
        }
        let recheck = !pending.is_empty() || checked.elapsed() >= Duration::from_secs(1);
        if recheck {
            socket.revalidate().map_err(|e| (e, Failure::Recheck))?;
            checked = Instant::now();
        }
        let drops = socket.drops().map_err(|e| (e, Failure::Statistics))?;
        let question = stats.publish(pending.drain(..), drops);
        record_checks(recheck, question, crate::alerts::boot_ns, |scope, now| {
            stats.history.record(scope, now);
        });
        stats.wait(start + INTERVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
