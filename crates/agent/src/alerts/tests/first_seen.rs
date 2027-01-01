//! `process.first_seen.exe` from exec events to stored alerts. Events and
//! paths are made up; nothing is executed.

use syte_common::{Category, Container, FileId, Fileless, PathText};
use syte_store::{EXE_PATHS_MAX, ExeObservation, ExePath};

use super::*;
use crate::alerts::first_seen::{CLOCK_MIN_NS, LEARNING_NS, PENDING_BYTES_MAX, PENDING_MAX, Stats};

const HOUR: u64 = 3600;

/// One rule per value of the signal, and one that also matches without it.
fn local_rules() -> String {
    [
        ("NEW", "process.first_seen.exe: true"),
        ("KNOWN", "process.first_seen.exe: false"),
        ("ABSENT", "process.first_seen.exe: {exists: false}"),
        (
            "EITHER",
            "any:\n    - process.first_seen.exe: true\n    - process.exe: {suffix: /either}",
        ),
    ]
    .map(|(id, condition)| {
        format!(
            "format: 1\nid: LOCAL-{id}\ntitle: T\ndescription: D\n\
             false_positives: [none known]\ncategory: anomaly\nseverity: low\n\
             confidence: low\nevent: process.exec\nmatch:\n  {condition}\nresponse: []\n"
        )
    })
    .join("---\n")
}

/// An exec of `path`, `at` seconds after the test's epoch on both clocks.
fn exec(path: &str, at: u64) -> SensorEvent {
    let id = path.bytes().fold(7_u128, |id, b| {
        id.wrapping_mul(131).wrapping_add(u128::from(b))
    });
    let mut event = bash(1 << 22, None, "unit");
    event.ts_mono_ns = mono(at);
    event.ts_wall = wall(at);
    set(&mut event, |s| {
        s.exe = Some(PathText::from(path));
        s.exe_id = Some(FileId::new(1, id));
    });
    event
}

fn set(event: &mut SensorEvent, change: impl FnOnce(&mut ProcessSnapshot)) {
    let proc = event.proc.as_mut().unwrap();
    let mut snapshot = (**proc.snapshot.as_ref().unwrap()).clone();
    change(&mut snapshot);
    proc.snapshot = Some(Arc::new(snapshot));
}

/// The live consumer over a service with a store.
struct Live {
    tmp: TempDir,
    state: PathBuf,
    config: Arc<ConfigState>,
    service: AlertService,
    rules: LiveRules,
    ids: EventStamper,
    flags: HealthFlags,
}

impl Live {
    fn new(label: &str) -> Self {
        Self::with_store(label, |_| {})
    }

    fn with_store(label: &str, fill: impl FnOnce(&mut Store)) -> Self {
        let tmp = TempDir::new(label);
        let config = live_config(&tmp, &local_rules());
        fill(&mut Store::open(&tmp.path().join("state")).unwrap());
        Self::start(tmp, config, 1)
    }

    fn start(tmp: TempDir, config: Arc<ConfigState>, boot: u8) -> Self {
        let state = tmp.path().join("state");
        let (service, path) = AlertService::start(&state, limits()).unwrap();
        let (rules, _) = LiveRules::new(Arc::clone(&config), Some(path), Arc::default());
        Self {
            tmp,
            state,
            config,
            service,
            rules,
            ids: EventStamper::new(BootId::from_bytes([boot; 16]), HOST),
            flags: HealthFlags::default(),
        }
    }

    fn path(&mut self) -> &mut AlertPath {
        match &mut self.rules.output {
            Ok(path) => path,
            Err(_) => panic!("no store"),
        }
    }

    fn consume(&mut self, event: SensorEvent) -> EventKey {
        let event = self.ids.stamp(event).unwrap();
        let mut tree = ProcessTree::new(8, 1 << 20);
        tree.observe(&event);
        let key = event.key();
        self.rules
            .consume_stamped(event, Some(&tree), &self.flags, &mut self.ids);
        key
    }

    /// Polls as the stage does until nothing is on its way, without the wait
    /// for more paths.
    fn settle(&mut self) {
        let first_seen = &mut self.path().first_seen;
        first_seen.flush_at = first_seen.flush_at.map(|_| Instant::now());
        let deadline = Instant::now() + WAIT;
        while let Some(wait) = self.rules.health(&self.flags, &mut self.ids) {
            assert!(Instant::now() < deadline, "still pending");
            thread::sleep(wait.min(Duration::from_millis(5)));
        }
    }

    fn run(&mut self, path: &str, at: u64) -> EventKey {
        let key = self.consume(exec(path, at));
        self.settle();
        key
    }

    fn count(&self, name: &str) -> u64 {
        counter(&self.service.stats(), &format!("alerts.first_seen_{name}"))
    }

    fn checked(&self) -> bool {
        let mut times = syte_common::CheckTimes::default();
        self.service.stats().successes(&mut times);
        times.age_s(CheckScope::FirstSeen, boot_ns()).is_some()
    }

    fn stop(mut self) -> (TempDir, Arc<ConfigState>) {
        self.rules.finish(&self.flags, &mut self.ids);
        assert!(self.service.shutdown(Instant::now() + WAIT));
        (self.tmp, self.config)
    }

    fn restart(self, boot: u8) -> Self {
        let (tmp, config) = self.stop();
        Self::start(tmp, config, boot)
    }

    /// The first cited event and count of each stored alert of `rule`, oldest
    /// first.
    fn alerts(&self, rule: &str) -> Vec<(EventKey, u32)> {
        // Requests are served in order: every write before is done.
        let pending = self.service.client(None).request(list_all()).unwrap();
        let ClientAnswer::List(Ok(page)) = answer(&pending) else {
            panic!("list answer");
        };
        let mut alerts: Vec<StoredAlert> = page.alerts.into_iter().map(|l| l.alert).collect();
        alerts.sort_by_key(|alert| alert.seq);
        alerts
            .iter()
            .filter(|alert| rule_of(alert) == format!("LOCAL-{rule}").as_bytes())
            .map(|alert| {
                let events = &alert.alert().unwrap().evidence.events;
                (events.items()[0], count_of(alert))
            })
            .collect()
    }
}

#[test]
fn a_new_path_raises_once_after_learning_and_stays_known_across_restarts() {
    let mut live = Live::new("seen-learn");
    // Learning: absent for a path not stored yet, false for a stored one.
    let first = live.run("/opt/a", 0);
    live.run("/opt/b", 23 * HOUR);
    assert_eq!(live.alerts("ABSENT")[0], (first, 1));
    assert!(live.checked());
    assert!(live.alerts("KNOWN").is_empty());
    let again = live.run("/opt/a", 24 * HOUR - 1);
    assert_eq!(live.alerts("KNOWN"), [(again, 1)]);
    assert!(live.alerts("NEW").is_empty());
    assert_eq!((live.count("paths"), live.count("learning")), (2, 1));

    // Over 24 hours after the first stored exec. Two execs before the store
    // answers are one new path, and it cites the first.
    let new = live.consume(exec("/opt/c", 24 * HOUR));
    live.consume(exec("/opt/c", 24 * HOUR + 1));
    assert!(live.alerts("NEW").is_empty(), "not before the store has it");
    live.settle();
    assert_eq!(live.alerts("NEW"), [(new, 1)]);
    live.run("/opt/c", 24 * HOUR + 2);
    live.run("/opt/b", 25 * HOUR);
    assert_eq!(live.alerts("NEW"), [(new, 1)]);
    assert_eq!((live.count("new"), live.count("learning")), (1, 0));

    // Another boot: the event clock starts over, the store decides.
    let mut live = live.restart(2);
    assert_eq!((live.count("paths"), live.count("learning")), (3, 0));
    let boot = |path: &str, at| SensorEvent {
        ts_mono_ns: mono(at),
        ..exec(path, 26 * HOUR + at)
    };
    assert!(!live.checked(), "loading the baseline is not a path check");
    live.consume(boot("/opt/c", 1));
    assert_eq!(live.path().first_seen.wait(), None);
    assert!(live.checked(), "the verified path was already stored");
    let next = live.consume(boot("/opt/d", 2));
    live.settle();
    assert_eq!(live.alerts("NEW"), [(new, 1), (next, 1)]);

    let state = live.state.clone();
    let (_tmp, _) = live.stop();
    let stored = Store::open(&state).unwrap().load_exe_paths().unwrap();
    let rows: Vec<_> = stored
        .paths
        .iter()
        .map(|p| (p.path.as_slice(), p.learned))
        .collect();
    assert_eq!(
        rows,
        [
            (&b"/opt/a"[..], true),
            (b"/opt/b", true),
            (b"/opt/c", false),
            (b"/opt/d", false)
        ]
    );
    assert_eq!(stored.started, Some(wall(0)));
    let alerts = reopened(&state);
    let alert = alerts
        .iter()
        .find(|a| rule_of(a) == b"LOCAL-NEW")
        .unwrap()
        .alert()
        .unwrap();
    assert_eq!(
        (alert.category, alert.severity),
        (Category::Anomaly, Severity::Low)
    );
}

#[test]
fn learning_goes_on_after_a_restart_and_ignores_clock_steps() {
    let mut live = Live::new("seen-clock");
    // A clock not set yet: nothing stored that would start the period.
    let mut unset = exec("/opt/a", 1);
    unset.ts_wall = WallTime::from_unix_nanos(CLOCK_MIN_NS - 1);
    live.consume(unset);
    live.settle();
    assert_eq!((live.count("unverified"), live.count("paths")), (1, 0));
    live.run("/opt/a", 0);
    // The wall clock steps a year ahead: the event clock decides.
    let step = |path: &str, at| SensorEvent {
        ts_wall: wall(8760 * HOUR),
        ..exec(path, at)
    };
    live.consume(step("/opt/b", HOUR));
    live.settle();
    assert_eq!((live.count("paths"), live.count("learning")), (2, 1));

    // Restarted 10 hours in: 14 hours are left, on a clock from 0.
    let mut live = live.restart(2);
    let boot = |path: &str, at| SensorEvent {
        ts_mono_ns: mono(at),
        ..exec(path, 10 * HOUR + at)
    };
    live.consume(boot("/opt/c", 0));
    live.consume(boot("/opt/d", 14 * HOUR - 1));
    live.settle();
    assert_eq!((live.count("new"), live.count("learning")), (0, 1));

    // Restarted with the clock before the first exec: at most the whole
    // period again.
    let mut live = live.restart(3);
    let behind = |path: &str, at| SensorEvent {
        ts_wall: WallTime::from_unix_nanos(CLOCK_MIN_NS + at),
        ..exec(path, at)
    };
    live.consume(behind("/opt/a2", 0));
    live.settle();
    assert_eq!(live.count("new"), 0);
    let new = live.consume(SensorEvent {
        ts_mono_ns: MonoTime::from_nanos(LEARNING_NS),
        ..behind("/opt/a3", 1)
    });
    live.settle();
    assert_eq!(live.alerts("NEW"), [(new, 1)]);

    // A path from after learning ends it for good, whatever the clock.
    let mut live = live.restart(4);
    let next = live.consume(behind("/opt/a4", 1));
    live.settle();
    assert_eq!(live.alerts("NEW"), [(new, 1), (next, 1)]);
}

/// A store whose learning period is over at `wall(0)`.
fn learned(store: &mut Store) {
    let path = PathText::from("/opt/known");
    let seen = ExeObservation {
        path: ExePath::new(&path).unwrap(),
        at: WallTime::from_unix_nanos(wall(0).as_unix_nanos() - LEARNING_NS),
        learned: true,
    };
    store.record_exe_paths(&[seen]).unwrap();
}

#[test]
fn execs_without_a_verified_path_have_no_signal() {
    let mut live = Live::with_store("seen-verify", learned);
    let snapshot = |change: fn(&mut ProcessSnapshot)| {
        let mut event = exec("/opt/x", 1);
        set(&mut event, change);
        event
    };
    let mut fileless = exec("/opt/x", 1);
    let EventPayload::ProcessExec(image) = &mut fileless.payload else {
        panic!("not an exec");
    };
    image.fileless = Some(Fileless::Memfd);
    // Its argv names a path; that is no evidence.
    let mut bare = exec("/opt/x", 1);
    bare.proc = Some(ProcessRef::new(ProcessKey::new(1 << 22, 1)));
    let events = [
        snapshot(|s| s.exe_id = None),
        snapshot(|s| s.exe = None),
        snapshot(|s| s.exe = Some(PathText::from_partial_bytes(b"/opt/x"))),
        snapshot(|s| s.exe = Some("opt/x".into())),
        snapshot(|s| s.exe = Some("/opt/x (deleted)".into())),
        snapshot(|s| s.exe = Some("/memfd:x (deleted)".into())),
        snapshot(|s| {
            s.container = Some(Container {
                id: "c1".into(),
                runtime: None,
            });
        }),
        fileless,
        bare,
    ];
    let unverified = events.len() as u64;
    for event in events {
        live.consume(event);
    }
    live.settle();
    assert_eq!(live.count("unverified"), unverified);
    assert!(!live.checked());
    assert_eq!((live.count("paths"), live.count("new")), (1, 0));
    assert!(live.alerts("NEW").is_empty() && live.alerts("KNOWN").is_empty());
    let absent: u32 = live.alerts("ABSENT").iter().map(|(_, n)| n).sum();
    assert_eq!(u64::from(absent), unverified);
    let new = live.run("/opt/x", 2);
    assert_eq!(live.alerts("NEW"), [(new, 1)]);
}

#[test]
fn the_signal_adds_matches_and_never_repeats_or_removes_one() {
    let mut live = Live::with_store("seen-rules", learned);
    // Matched without the signal: not again once the path proves new.
    let either = live.run("/opt/either", 1);
    assert_eq!(live.alerts("EITHER"), [(either, 1)]);
    assert_eq!(live.alerts("ABSENT"), [(either, 1)]);
    // Matched only with it.
    let other = live.run("/opt/other", 2);
    assert_eq!(live.alerts("EITHER"), [(either, 1), (other, 1)]);
    // A packaged rule matches whether its path is new or known.
    for at in [3, 4] {
        let mut event = exec("/usr/bin/bash", at);
        event.payload = bash(1, None, SCRIPT).payload;
        live.consume(event);
        live.settle();
    }
    let state = live.state.clone();
    let (_tmp, _) = live.stop();
    let packaged = reopened(&state);
    let packaged = packaged.iter().filter(|a| rule_of(a) == b"LNX-EXEC-0004");
    assert_eq!(packaged.map(count_of).sum::<u32>(), 2);
}

#[test]
fn an_exec_right_before_the_stop_is_stored_and_raised() {
    let mut live = Live::with_store("seen-stop", learned);
    let new = live.consume(exec("/opt/x", 1));
    let live = live.restart(2);
    assert_eq!(live.alerts("NEW"), [(new, 1)]);
    assert_eq!(live.count("paths"), 2);
}

#[test]
fn a_failed_batch_is_no_new_path_and_a_later_exec_is() {
    let mut live = Live::with_store("seen-fail", learned);
    let state = live.state.clone();
    live.consume(exec("/opt/x", 1));
    // The worker drops the batch without an answer.
    live.path().first_seen.poll(true, |batch| {
        drop(batch);
        true
    });
    live.settle();
    assert_eq!((live.count("failed"), live.count("paths")), (1, 1));
    assert!(!live.checked());
    // The store refuses it. (No failure as root, whom the mode does not stop.)
    live.consume(exec("/opt/x", 2));
    if let Some(mut refusing) = read_only(&state, || Store::open(&state).unwrap()) {
        live.path().first_seen.poll(true, |batch| {
            assert!(batch.record(&mut refusing).is_err());
            true
        });
        live.settle();
        assert_eq!((live.count("failed"), live.count("paths")), (2, 1));
        assert!(live.alerts("NEW").is_empty());
        live.consume(exec("/opt/x", 3));
    }
    live.settle();
    assert_eq!((live.count("paths"), live.count("new")), (2, 1));
    assert_eq!(live.alerts("NEW").len(), 1);
}

fn batch_for(path: &str) -> Batch {
    let mut seen = FirstSeen::default();
    seen.add(&stamper().stamp(exec(path, 1)).unwrap(), None);
    let mut pending = None;
    seen.poll(true, |batch| {
        pending = Some(batch);
        true
    });
    pending.unwrap()
}

#[test]
fn new_and_existing_paths_both_confirm_a_check() {
    let tmp = TempDir::new("seen-batch");
    let mut store = Store::open(&tmp.path().join("state")).unwrap();
    assert!(batch_for("/opt/a").record(&mut store).unwrap());
    assert!(batch_for("/opt/a").record(&mut store).unwrap());
}

#[test]
fn a_full_store_reports_nothing_and_is_asked_once() {
    let mut live = Live::with_store("seen-full", |store| {
        let paths: Vec<PathText> = (0..EXE_PATHS_MAX)
            .map(|n| PathText::from(format!("/n/{n}").as_str()))
            .collect();
        for batch in paths.chunks(PENDING_MAX) {
            let seen: Vec<_> = batch
                .iter()
                .map(|path| ExeObservation {
                    path: ExePath::new(path).unwrap(),
                    at: wall(0),
                    learned: false,
                })
                .collect();
            store.record_exe_paths(&seen).unwrap();
        }
        assert!(!batch_for("/opt/x").record(store).unwrap());
    });
    live.run("/opt/x", 1);
    assert_eq!(live.count("full"), 1);
    live.consume(exec("/opt/x", 2));
    live.consume(exec("/opt/y", 3));
    assert_eq!(live.count("full"), 3);
    assert_eq!(live.path().first_seen.wait(), None, "nothing is sent");
    assert!(live.alerts("NEW").is_empty());
    assert_eq!(live.count("new"), 0);
    assert!(!live.checked());
    let known = live.run("/n/7", 4);
    assert_eq!(live.alerts("KNOWN"), [(known, 1)]);
    assert!(live.checked());

    let (tmp, _) = live.stop();
    let (mut writer, _) = worker(&tmp);
    writer.first_seen_failing = true;
    writer.record_first_seen(batch_for("/opt/x"));
    assert!(writer.first_seen_failing, "a full store did not recover");
    writer.record_first_seen(batch_for("/n/7"));
    assert!(!writer.first_seen_failing);
}

#[test]
fn pressure_is_bounded_counted_and_leaves_the_paths_unknown() {
    let mut live = Live::with_store("seen-pressure", learned);
    for n in 0..PENDING_MAX + 3 {
        live.consume(exec(&format!("/p/{n}"), 1));
    }
    assert_eq!(live.count("saturated"), 3);
    // No room in the request channel: the batch stays.
    live.path().first_seen.poll(true, |_| false);
    assert!(live.path().first_seen.wait().is_some());
    // More alerts than the write queue holds: raised as room allows. (The
    // burst itself refused some of `LOCAL-ABSENT`.)
    let stats = live.service.stats();
    let refused = counter(&stats, "alerts.store_refused");
    live.settle();
    assert_eq!(live.count("new"), PENDING_MAX as u64);
    assert_eq!(counter(&stats, "alerts.store_refused"), refused);
    let new = live.run(&format!("/p/{}", PENDING_MAX + 2), 2);
    let state = live.state.clone();
    let (_tmp, _) = live.stop();
    let stored = Store::open(&state).unwrap();
    let paths = stored.load_exe_paths().unwrap().paths.len();
    assert_eq!(paths, 1 + PENDING_MAX + 1);
    assert!(stored.get_alert(new).unwrap().is_none());

    // Held matches count by their bytes.
    let mut live = Live::with_store("seen-bytes", learned);
    let long = "x".repeat(8000);
    let held = PENDING_BYTES_MAX / long.len();
    for n in 0..held {
        let mut event = exec(&format!("/p/{n}"), 1);
        event.payload = bash(1, None, &long).payload;
        live.consume(event);
    }
    assert!(live.count("saturated") > 0, "{held} commands");
}

#[test]
fn without_a_store_or_baseline_the_signal_is_absent() {
    let tmp = TempDir::new("seen-none");
    let config = live_config(&tmp, &local_rules());
    let (mut rules, local) = LiveRules::new(config, None, Arc::default());
    let mut ids = stamper();
    let flags = HealthFlags::default();
    for at in [0, 30 * HOUR] {
        let event = ids.stamp(exec("/opt/x", at)).unwrap();
        let tree = ProcessTree::new(8, 1 << 20);
        rules.consume_stamped(event, Some(&tree), &flags, &mut ids);
    }
    assert_eq!(local.unwrap().take(), Some((2, 0)), "ABSENT only");

    let mut unloaded = FirstSeen::default();
    let event = ids.stamp(exec("/opt/x", 0)).unwrap();
    assert_eq!(unloaded.look(&event), Seen::Unknown);
    assert_eq!(unloaded.wait(), None);
    assert!(Stats::default().counters().iter().all(|(_, n)| *n == 0));
}
