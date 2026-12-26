//! Optional, host-only packet observations. No process attribution, delivery
//! inference or connection to the event pipeline beyond status counters.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{Counter, Ident, UdpObservation};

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

#[derive(Default)]
pub(crate) struct Datagrams {
    active: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    pauses: AtomicU64,
    invalid: AtomicU64,
    enabled: AtomicU64,
    queries: AtomicU64,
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
        for (name, total) in [
            ("network.udp.active", &self.active),
            ("network.udp.sent", &self.sent),
            ("network.udp.received", &self.received),
            ("network.udp.dropped", &self.dropped),
            ("network.udp.pauses", &self.pauses),
            ("network.udp.invalid", &self.invalid),
            ("network.dns.enabled", &self.enabled),
            ("network.dns.queries", &self.queries),
        ] {
            if let Ok(name) = Ident::new(name) {
                out.push(Counter {
                    name,
                    value: total.load(Ordering::Relaxed),
                });
            }
        }
    }
}

impl Datagrams {
    pub(crate) fn recent(&self) -> Vec<UdpObservation> {
        let queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.iter().cloned().collect()
    }

    fn record(&self, observation: Option<UdpObservation>) {
        let Some(packet) = observation else {
            self.invalid.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if self.stop.load(Ordering::Relaxed) {
            return;
        }
        let count = if packet.outbound {
            &self.sent
        } else {
            &self.received
        };
        count.fetch_add(1, Ordering::Relaxed);
        if packet.query.is_some() {
            self.queries.fetch_add(1, Ordering::Relaxed);
        }
        if queue.len() == RECENT {
            queue.pop_back();
        }
        queue.push_front(packet);
    }

    fn publish(&self, packets: impl Iterator<Item = Option<UdpObservation>>, drops: u64) {
        self.dropped.fetch_add(drops, Ordering::Relaxed);
        for packet in packets {
            self.record(packet);
        }
    }

    fn pause(&self) {
        self.active.store(0, Ordering::Relaxed);
        self.enabled.store(0, Ordering::Relaxed);
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn failed(
        &self,
        pending: &mut Vec<Option<UdpObservation>>,
        kernel_drops: u64,
        retry: Duration,
    ) -> (Duration, bool) {
        // Count and report one outage, not every unsuccessful open during
        // it. Only unpublished packets and actual socket losses are drops.
        let first = retry == FIRST_RETRY || self.active.load(Ordering::Relaxed) != 0;
        if first {
            self.pauses.fetch_add(1, Ordering::Relaxed);
        }
        self.pause();
        let lost = kernel_drops.saturating_add(pending.len() as u64);
        pending.clear();
        self.dropped.fetch_add(lost, Ordering::Relaxed);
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
        let (error, drops) = match socket::Capture::open(dns) {
            Err(error) => (error, 0),
            Ok(socket) => {
                if stats.stop.load(Ordering::Relaxed) {
                    return;
                }
                let started = Instant::now();
                stats.enabled.store(u64::from(dns), Ordering::Relaxed);
                stats.active.store(1, Ordering::Relaxed);
                let Err(error) = collect(stats, &socket, dns, &mut pending) else {
                    return;
                };
                if started.elapsed() >= MAX_RETRY {
                    retry = FIRST_RETRY;
                }
                (error, socket.drops().unwrap_or_default())
            }
        };
        let (next, first) = stats.failed(&mut pending, drops, retry);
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
) -> io::Result<()> {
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
                Err(e) => return Err(e),
            }
        }
        if !pending.is_empty() || checked.elapsed() >= Duration::from_secs(1) {
            socket.revalidate()?;
            checked = Instant::now();
        }
        let drops = socket.drops()?;
        stats.publish(pending.drain(..), drops);
        stats.wait(start + INTERVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
