use std::sync::atomic::{AtomicU64, Ordering};

use syte_common::{Counter, Ident};

use crate::pipeline::CounterSource;

#[derive(Debug, Default)]
pub(super) struct Stats {
    pub(super) configured: AtomicU64,
    pub(super) armed: AtomicU64,
    pub(super) seen: AtomicU64,
    pub(super) allowed: AtomicU64,
    pub(super) denied: AtomicU64,
    pub(super) timed_out: AtomicU64,
    pub(super) saturated: AtomicU64,
    pub(super) missed: AtomicU64,
    pub(super) cached: AtomicU64,
    pub(super) protected: AtomicU64,
    pub(super) audit_failed: AtomicU64,
    pub(super) errors: AtomicU64,
}

impl CounterSource for Stats {
    fn counters(&self, out: &mut Vec<Counter>) {
        for (name, total) in [
            ("preexec.configured", &self.configured),
            ("preexec.armed", &self.armed),
            ("preexec.seen", &self.seen),
            ("preexec.allowed", &self.allowed),
            ("preexec.denied", &self.denied),
            ("preexec.timed_out", &self.timed_out),
            ("preexec.saturated", &self.saturated),
            ("preexec.missed", &self.missed),
            ("preexec.cached", &self.cached),
            ("preexec.protected", &self.protected),
            ("preexec.audit_failed", &self.audit_failed),
            ("preexec.errors", &self.errors),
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
