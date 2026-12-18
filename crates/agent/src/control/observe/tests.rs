use std::path::Path;

use syte_common::{ProcessInfo, ProcessList};
use syte_sensor_linux::procfs::parse::parse_stat;

use super::*;
use crate::test_support::{TempDir, WAIT, wait_until};

const BOOT: BootId = BootId::from_bytes([3; 16]);

fn hub_with(keys: impl IntoIterator<Item = ProcessKey>, incomplete: bool) -> Arc<Hub> {
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let processes = keys.into_iter().map(|key| ProcessInfo {
        key,
        parent: None,
        name: None,
        exe: None,
        uid: None,
        tty: None,
        has_tty: None,
        observed_ns: MonoTime::from_nanos(1),
    });
    assert!(hub.publish_processes(ProcessList {
        boot_id: BOOT,
        seeding: false,
        incomplete,
        processes: List::from_items(processes),
    }));
    hub
}

/// A deadline no test sample reaches.
fn far() -> Instant {
    Instant::now() + WAIT
}

fn own_key() -> ProcessKey {
    let bytes = std::fs::read("/proc/self/stat").unwrap();
    let stat = parse_stat(&bytes).unwrap();
    ProcessKey::new(stat.pid, stat.start_ns().unwrap())
}

#[test]
fn larger_lists_rotate_in_windows_and_missing_reads_are_gaps() {
    let tmp = TempDir::new("observe-rotate");
    let keys: Vec<_> = (1..=130).map(|pid| ProcessKey::new(pid, 7)).collect();
    let observer = Observer::new(hub_with(keys, false), tmp.path().to_path_buf());
    let (sample, next) = observer.sample(0, far()).unwrap();
    assert_eq!(sample.boot_id, BOOT);
    assert_eq!((sample.eligible, sample.offered, next), (130, 128, 128));
    assert!(sample.processes.items().is_empty());
    assert_eq!(sample.gaps.missing, 128);
    assert!(sample.incomplete, "fewer offered than eligible, and gaps");
    let (sample, next) = observer.sample(next, far()).unwrap();
    assert_eq!((sample.offered, next), (128, 126));
    let (_, next) = observer.sample(500, far()).unwrap();
    assert_eq!(next, 128, "a start past the list begins again");
}

#[test]
fn a_real_process_is_sampled_with_its_key_and_executable() {
    let observer = Observer::new(hub_with([own_key()], false), "/proc".into());
    let (sample, next) = observer.sample(0, far()).unwrap();
    assert_eq!((sample.eligible, sample.offered, next), (1, 1, 0));
    let [own] = sample.processes.items() else {
        panic!("{sample:?}");
    };
    assert_eq!(own.key, own_key());
    assert!(own.rss_bytes > 0);
    let exe = own.executable.as_ref().expect("own executable");
    let path = std::env::current_exe().unwrap();
    assert_eq!(Path::new(exe.path.as_str().unwrap()), path);
    assert!(sample.observed_ns.as_nanos() > 0);
}

#[test]
fn a_list_flagged_incomplete_stays_incomplete_even_when_clean() {
    let observer = Observer::new(hub_with([], true), "/proc".into());
    let (sample, _) = observer.sample(0, far()).unwrap();
    assert_eq!((sample.eligible, sample.offered), (0, 0));
    assert!(sample.incomplete);
    let observer = Observer::new(
        Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
        "/proc".into(),
    );
    assert!(
        observer.sample(0, far()).is_none(),
        "no live list, no sample"
    );
}

#[test]
fn cancellation_discards_the_sample_and_keeps_the_old_one_stale() {
    let observer = Observer::new(hub_with([own_key()], false), "/proc".into());
    let (fresh, _) = observer.sample(0, far()).unwrap();
    lock(&observer.state).sample = Some(Arc::new(fresh));
    assert!(!observer.current(false).unwrap().stale);
    assert!(observer.sample(0, Instant::now()).is_none(), "late");
    assert!(observer.current(true).unwrap().stale, "late");
    observer.stop.store(true, Ordering::Relaxed);
    assert!(observer.sample(0, far()).is_none());
    lock(&observer.state).missed = true;
    let old = observer.current(false).unwrap();
    assert!(old.stale);
    assert_eq!(old.processes.items().len(), 1, "never replaced by nothing");
}

#[test]
fn one_sample_in_flight_for_every_client_and_at_most_one_per_interval() {
    let hub = hub_with([own_key()], false);
    let (observer, thread) = Observer::start(Arc::clone(&hub), "/proc".into()).unwrap();
    assert!(
        observer.current(false).is_none(),
        "nothing before the first sample"
    );
    let now = Instant::now();
    let Ticket::Wait {
        finished: ticket,
        until,
    } = observer.request(now)
    else {
        panic!("the first request starts a sample");
    };
    assert_eq!(until, now + DEADLINE);
    assert_eq!(
        observer.request(now + DEADLINE / 2),
        Ticket::Wait {
            finished: ticket,
            until
        },
        "shared, with the first request's deadline"
    );
    wait_until("the sample", || observer.finished_since(ticket));
    let sample = observer.current(false).unwrap();
    assert!(!sample.stale);
    assert!(Duration::from_nanos(sample.age_ns) < WAIT);
    assert_eq!(observer.request(Instant::now()), Ticket::Ready, "rate");
    assert_eq!(lock(&observer.state).finished, ticket + 1);
    assert!(matches!(
        observer.request(now + INTERVAL),
        Ticket::Wait { finished, .. } if finished == ticket + 1
    ));
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn a_stalled_sample_is_not_waited_for_past_its_deadline_and_never_published() {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    let tmp = TempDir::new("observe-stall");
    let dir = tmp.path().join("4242");
    std::fs::create_dir(&dir).unwrap();
    // Opening a FIFO for reading blocks until a writer comes: a read
    // stuck in the kernel, which no deadline check can interrupt.
    let fifo = dir.join("stat");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
    let hub = hub_with([ProcessKey::new(4242, 7)], false);
    let (observer, thread) = Observer::start(hub, tmp.path().to_path_buf()).unwrap();
    let source = Observer::new(hub_with([own_key()], false), "/proc".into());
    let (old, _) = source.sample(0, far()).unwrap();
    lock(&observer.state).sample = Some(Arc::new(old.clone()));

    let asked = Instant::now();
    let Ticket::Wait { finished, until } = observer.request(asked) else {
        panic!("the first request starts a sample");
    };
    wait_until("the worker takes the sample", || {
        !lock(&observer.state).wanted
    });
    assert_eq!(
        observer.request(asked + DEADLINE / 2),
        Ticket::Wait { finished, until },
        "one sample in flight"
    );
    // Past its deadline every reader is answered at once from the cache,
    // and no second sample starts, also an interval later.
    for later in [until, until + INTERVAL] {
        assert_eq!(observer.request(later), Ticket::Late);
    }
    let stale = observer.current(true).unwrap();
    assert!(stale.stale);
    assert_eq!(stale.observed_ns, old.observed_ns);

    // The read returns after the deadline: its sample is discarded.
    wait_until("the deadline passes", || Instant::now() >= until);
    std::fs::write(&fifo, b"x").unwrap();
    wait_until("the late sample ends", || observer.finished_since(finished));
    {
        let state = lock(&observer.state);
        assert!(state.missed && !state.running);
        let kept = state.sample.as_ref().unwrap();
        assert_eq!(kept.observed_ns, old.observed_ns, "never published");
    }
    assert!(observer.current(false).unwrap().stale);
    // Once it ended, the next request starts a new sample.
    std::fs::remove_file(&fifo).unwrap();
    let Ticket::Wait { finished, .. } = observer.request(asked + INTERVAL) else {
        panic!("a new sample");
    };
    wait_until("the new sample", || observer.finished_since(finished));
    assert!(thread.shutdown(Instant::now() + WAIT));
}
