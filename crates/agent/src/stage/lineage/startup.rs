//! One startup walk. The exec callback, the worker and the consumer share
//! only the handoff, never a tree. No filesystem work under the lock.

use std::io;
use std::panic;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use syte_sensor_linux::procfs::{self, SeedRecord, SeedSnapshot};

use crate::queue::Queue;

#[derive(Default)]
enum Phase {
    #[default]
    Waiting,
    Attached,
    Published(Vec<SeedRecord>, bool, bool),
    Draining,
    Cancelled,
}

#[derive(Default)]
pub(crate) struct Startup {
    phase: Mutex<Phase>,
    ready: Condvar,
    queue: OnceLock<Weak<Queue>>,
}

impl Startup {
    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn attached(&self) {
        let mut phase = self.lock();
        if matches!(*phase, Phase::Waiting) {
            *phase = Phase::Attached;
            self.ready.notify_one();
        }
    }

    fn wake(&self) {
        if let Some(queue) = self.queue.get().and_then(Weak::upgrade) {
            queue.wake();
        }
    }

    pub(crate) fn cancel(&self) {
        let previous = std::mem::replace(&mut *self.lock(), Phase::Cancelled);
        self.ready.notify_one();
        if !matches!(previous, Phase::Cancelled | Phase::Draining) {
            self.wake();
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        matches!(*self.lock(), Phase::Cancelled)
    }

    fn walk(&self, root: PathBuf) -> io::Result<Option<SeedSnapshot>> {
        let phase = self
            .ready
            .wait_while(self.lock(), |p| matches!(p, Phase::Waiting))
            .unwrap_or_else(PoisonError::into_inner);
        if !matches!(*phase, Phase::Attached) {
            return Ok(None);
        }
        drop(phase);
        procfs::walk_seed(&root, || self.cancelled())
    }

    pub(super) fn publish(&self, snapshot: SeedSnapshot) {
        // Skipped identities and unresolved parent keys leave a gap even
        // without a walk limit. Optional image and stdio fields are not keys.
        let c = snapshot.counters;
        let identity_gap = c.seen != c.read
            || c.exited != 0
            || c.reused != 0
            || c.denied != 0
            || c.malformed != 0
            || c.failed != 0
            || c.processes_cut != 0
            || c.parents_unresolved != 0;
        let mut phase = self.lock();
        if matches!(*phase, Phase::Attached) {
            *phase = Phase::Published(snapshot.processes, snapshot.limit.is_some(), identity_gap);
            drop(phase);
            self.wake();
        }
    }

    /// None until publication, then exactly one move into the consumer.
    /// Return records, the existing incomplete flag and any identity gap.
    pub(super) fn take(&self) -> Option<(Vec<SeedRecord>, bool, bool)> {
        let mut phase = self.lock();
        match &mut *phase {
            Phase::Published(records, limited, identity_gap) => {
                let result = (std::mem::take(records), *limited, *identity_gap);
                *phase = Phase::Draining;
                Some(result)
            }
            Phase::Cancelled => Some((Vec::new(), true, true)),
            _ => None,
        }
    }

    pub(crate) fn start(self: Arc<Self>, root: PathBuf, queue: &Arc<Queue>) -> Option<Worker> {
        let _ = self.queue.set(Arc::downgrade(queue));
        // A fast sensor can fail before the pipeline has returned its queue.
        if self.cancelled() {
            self.wake();
            return None;
        }
        let (done, ended) = mpsc::channel::<()>();
        let startup = Arc::clone(&self);
        let spawned = thread::Builder::new()
            .name("process-seed".to_owned())
            .spawn(move || {
                let _done = done;
                match panic::catch_unwind(|| startup.walk(root)) {
                    Ok(Ok(Some(snapshot))) => {
                        if let Some(limit) = snapshot.limit {
                            log::warn!("startup process walk reached {limit:?} limit");
                        }
                        let c = snapshot.counters;
                        if [
                            c.denied,
                            c.malformed,
                            c.failed,
                            c.files_denied,
                            c.files_malformed,
                            c.files_failed,
                            c.stdio_denied,
                            c.stdio_unknown,
                        ]
                        .into_iter()
                        .any(|count| count != 0)
                        {
                            log::warn!("startup process walk had read gaps: {c:?}");
                        }
                        startup.publish(snapshot);
                    }
                    result => {
                        startup.cancel();
                        match result {
                            Ok(Err(e)) => log::warn!("startup process walk failed: {e}"),
                            Err(_) => log::error!("startup process walk panicked"),
                            _ => {}
                        }
                    }
                }
            });
        match spawned {
            Ok(thread) => Some(Worker {
                startup: self,
                thread,
                ended,
            }),
            Err(e) => {
                self.cancel();
                log::warn!("cannot start process walk: {e}");
                None
            }
        }
    }
}

pub(crate) struct Worker {
    pub(crate) startup: Arc<Startup>,
    thread: JoinHandle<()>,
    ended: Receiver<()>,
}

impl Worker {
    pub(crate) fn join(self, deadline: Instant) -> bool {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => self.thread.join().is_ok(),
            Err(RecvTimeoutError::Timeout) => {
                log::error!("startup process walk did not finish within the shutdown deadline");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::Taken;
    use crate::test_support::{TempDir, WAIT, recv_within, within};

    #[test]
    fn publication_before_the_first_wait_latches_just_one_wake() {
        let tmp = TempDir::new("seed-empty");
        let queue = Arc::new(Queue::new(4, 0));
        let startup = Arc::<Startup>::default();
        startup.attached();
        let worker = Arc::clone(&startup)
            .start(tmp.path().to_owned(), &queue)
            .unwrap();
        assert!(worker.join(Instant::now() + WAIT));
        queue.close();
        assert!(matches!(queue.take(None), Some(Taken::Wake)));
        assert!(queue.take(None).is_none());
        assert_eq!(startup.take(), Some((Vec::new(), false, false)));
        assert!(startup.take().is_none());
    }

    #[test]
    fn a_stalled_read_cannot_extend_the_shutdown_deadline() {
        let (release, stalled) = mpsc::sync_channel(1);
        let (done, ended) = mpsc::channel();
        let worker = Worker {
            startup: Arc::default(),
            thread: thread::spawn(move || {
                recv_within(&stalled, "release stalled worker");
                drop(done);
            }),
            ended,
        };
        worker.startup.cancel();
        assert!(!within("seed deadline", move || worker.join(Instant::now())));
        release.send(()).unwrap();
    }
}
