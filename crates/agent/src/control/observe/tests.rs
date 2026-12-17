use std::path::Path;

use antimalware_common::{ProcessInfo, ProcessList};
use antimalware_sensor_linux::procfs::parse::parse_stat;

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
    let (sample, next) = observer.sample(0).unwrap();
    assert_eq!(sample.boot_id, BOOT);
    assert_eq!((sample.eligible, sample.offered, next), (130, 128, 128));
    assert!(sample.processes.items().is_empty());
    assert_eq!(sample.gaps.missing, 128);
    assert!(sample.incomplete, "fewer offered than eligible, and gaps");
    let (sample, next) = observer.sample(next).unwrap();
    assert_eq!((sample.offered, next), (128, 126));
    let (_, next) = observer.sample(500).unwrap();
    assert_eq!(next, 128, "a start past the list begins again");
}

#[test]
fn a_real_process_is_sampled_with_its_key_and_executable() {
    let observer = Observer::new(hub_with([own_key()], false), "/proc".into());
    let (sample, next) = observer.sample(0).unwrap();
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
    let (sample, _) = observer.sample(0).unwrap();
    assert_eq!((sample.eligible, sample.offered), (0, 0));
    assert!(sample.incomplete);
    let observer = Observer::new(
        Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
        "/proc".into(),
    );
    assert!(observer.sample(0).is_none(), "no live list, no sample");
}

#[test]
fn cancellation_discards_the_sample_and_keeps_the_old_one_stale() {
    let observer = Observer::new(hub_with([own_key()], false), "/proc".into());
    let (fresh, _) = observer.sample(0).unwrap();
    lock(&observer.state).sample = Some(Arc::new(fresh));
    assert!(!observer.current(false).unwrap().stale);
    assert!(observer.current(true).unwrap().stale, "late");
    observer.stop.store(true, Ordering::Relaxed);
    assert!(observer.sample(0).is_none());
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
    let Ticket::Wait(ticket) = observer.request(now) else {
        panic!("the first request starts a sample");
    };
    assert_eq!(observer.request(now), Ticket::Wait(ticket), "shared");
    wait_until("the sample", || observer.finished_since(ticket));
    let sample = observer.current(false).unwrap();
    assert!(!sample.stale);
    assert!(Duration::from_nanos(sample.age_ns) < WAIT);
    assert_eq!(observer.request(Instant::now()), Ticket::Ready, "rate");
    assert_eq!(lock(&observer.state).finished, ticket + 1);
    assert!(matches!(
        observer.request(now + INTERVAL),
        Ticket::Wait(t) if t == ticket + 1
    ));
    assert!(thread.shutdown(Instant::now() + WAIT));
}
