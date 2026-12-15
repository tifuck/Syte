//! `--reconnect` for the read-only streams (`events tail`, `alerts
//! tail`): the wait between attempts, the check for a reader of stdout
//! that went away, and what a new `events tail` subscription says about
//! the events between the two streams.
//!
//! Only these streams reconnect: they change nothing in the agent, so
//! asking again is safe. One-shot requests and `alerts ack` never retry,
//! and neither does the first contact: a stopped agent, a denied socket
//! or a busy agent there exit with their codes as without `--reconnect`.

use std::io;
use std::time::{Duration, Instant};

use antimalware_common::{BootId, EventId, Subscribed};
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::EXIT_OK;
use crate::conn::Failure;

/// The wait after the first lost connection.
pub const BACKOFF_FIRST: Duration = Duration::from_millis(100);

/// The longest wait between two attempts: the wait doubles up to this.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// How long a quiet stream waits for a line before it checks that the
/// reader of stdout is still there.
pub const IDLE_CHECK: Duration = Duration::from_secs(1);

/// The waits between reconnection attempts: [`BACKOFF_FIRST`], doubling
/// up to [`BACKOFF_MAX`], back to the first after a stream was live.
pub struct Backoff {
    next: Duration,
}

impl Backoff {
    pub fn new() -> Self {
        Self {
            next: BACKOFF_FIRST,
        }
    }

    /// After a stream was live again.
    pub fn reset(&mut self) {
        self.next = BACKOFF_FIRST;
    }

    /// The next wait, which doubles the one after it.
    pub fn step(&mut self) -> Duration {
        let delay = self.next;
        self.next = delay.saturating_mul(2).min(BACKOFF_MAX);
        delay
    }

    /// Waits [`step`](Self::step). Ends early with a quiet exit 0 when
    /// the reader of stdout goes away (`ctl events tail --reconnect |
    /// head` with the agent stopped), so `ctl` never waits for an agent
    /// nobody reads. SIGINT and SIGTERM keep their default action and end
    /// the wait with the process.
    pub fn wait(&mut self) -> Result<(), Failure> {
        let deadline = Instant::now() + self.step();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if output_closed(left) {
                return Err(Failure::quiet(EXIT_OK));
            }
            if Instant::now() >= deadline {
                return Ok(());
            }
        }
    }
}

/// Whether the reader of stdout is gone (a pipe without a reader, a
/// socket or terminal that hung up, a closed descriptor), waiting at most
/// `limit` for it. A file or a working pipe never reports this: the wait
/// takes `limit`, or less when a signal interrupts it.
pub fn output_closed(limit: Duration) -> bool {
    let stdout = io::stdout();
    let mut fds = [PollFd::new(&stdout, PollFlags::empty())];
    let timeout = Timespec {
        tv_sec: i64::try_from(limit.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(limit.subsec_nanos()),
    };
    match poll(&mut fds, Some(&timeout)) {
        Ok(_) => fds.iter().any(|fd| {
            fd.revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
        }),
        Err(_) => false,
    }
}

/// Where an `events tail` stream stands: its agent run and the first
/// event id it has not accounted for (the acknowledgement's
/// `next_event_id`, then one past each event printed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub boot_id: BootId,
    pub next: EventId,
    /// A `lost` line came after the last event printed: some ids from
    /// `next` on were already reported as dropped.
    pub lost_after: bool,
}

impl Mark {
    /// The mark after printing the event `event_id` of `boot_id`.
    pub fn after(boot_id: BootId, event_id: EventId) -> Self {
        Self {
            boot_id,
            next: EventId::new(event_id.get().saturating_add(1)),
            lost_after: false,
        }
    }
}

/// The notice for a new `events tail` subscription after a lost one:
/// `previous` is where the old stream stood (`None`: it never told), `ack`
/// the new acknowledgement (`None`: the agent sent none), `filtered`
/// whether `--kind` was given. Within one agent run the notice names the
/// exact id range not received. It never claims an exact count: the
/// agent's health alerts take ids from the same counter and never reach
/// `events.tail` (`stage.rs` of the agent), so the range bounds the
/// events missed from above. The bound is given only without a kind
/// filter and without a `lost` since the last event. Event ids count per
/// agent run, so nothing is bounded across a restart.
pub fn events_gap(previous: Option<Mark>, ack: Option<&Subscribed>, filtered: bool) -> String {
    let Some((boot_id, next)) = ack.and_then(|a| a.next_event_id.map(|n| (a.boot_id, n))) else {
        return "reconnected; the agent did not acknowledge the subscription, so which events \
                were missed is unknown"
            .to_owned();
    };
    let Some(previous) = previous else {
        return format!(
            "reconnected (agent boot id {boot_id}); events before id {} of this run were not \
             received; their number is unknown",
            next.get()
        );
    };
    if previous.boot_id != boot_id {
        return format!(
            "reconnected: the agent restarted (boot id {}, now {boot_id}); events of the \
             previous run from id {} on and events of this run before id {} were not received; \
             their number is unknown",
            previous.boot_id,
            previous.next.get(),
            next.get()
        );
    }
    let (from, to) = (previous.next.get(), next.get());
    if to <= from {
        return "reconnected to the same agent run; no events were missed".to_owned();
    }
    let ids = if to - from == 1 {
        format!("id {from}")
    } else {
        format!("ids {from} to {}", to - 1)
    };
    if filtered {
        format!(
            "reconnected to the same agent run; events with {ids} were not received; how many \
             of them --kind selects is unknown"
        )
    } else if previous.lost_after {
        format!(
            "reconnected to the same agent run; events with {ids} were not received (the \
             dropped events reported above are among them)"
        )
    } else {
        let most = match to - from {
            1 => "1 event".to_owned(),
            n => format!("{n} events"),
        };
        format!(
            "reconnected to the same agent run; events with {ids} were not received: at most \
             {most} (ids also number the agent's health alerts, which this stream never carries)"
        )
    }
}

#[cfg(test)]
mod tests;
