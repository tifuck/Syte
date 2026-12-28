use std::path::Path;

use syte_common::{FileId, ObservedTcpState, ProcessInfo, ProcessList, TcpFlow, UdpObservation};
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
fn the_whole_live_list_is_one_window_and_missing_reads_are_gaps() {
    let tmp = TempDir::new("observe-window");
    let keys: Vec<_> = (1..=512).map(|pid| ProcessKey::new(pid, 7)).collect();
    let observer = Observer::new(hub_with(keys, false), tmp.path().to_path_buf());
    let (sample, next) = observer.sample(0, far()).unwrap();
    assert_eq!(sample.boot_id, BOOT);
    assert_eq!((sample.eligible, sample.offered, next), (512, 512, 0));
    assert!(sample.processes.items().is_empty());
    assert_eq!(sample.gaps.missing, 512);
    assert_eq!(sample.gaps.limited, 0, "nothing to cut");
    assert!(sample.incomplete, "gaps");
    let (sample, next) = observer.sample(600, far()).unwrap();
    assert_eq!(
        (sample.offered, next),
        (512, 0),
        "a start past the list begins again"
    );
}

fn process(pid: u32, start: u64, session_id: Option<u32>) -> procfs::ProcessObservation {
    procfs::ProcessObservation {
        key: ProcessKey::new(pid, start),
        state: b'S',
        cpu_ticks: 1,
        rss_bytes: 4096,
        service: None,
        executable: None,
        session_id,
        net_namespace: None,
    }
}

#[test]
fn only_a_unique_observed_leader_can_identify_a_session() {
    let processes = vec![
        process(10, 5, Some(2)), // member first, same tick as leader
        process(2, 5, Some(2)),
        process(11, 4, Some(2)), // leader PID reused after member started
        process(12, 6, Some(3)), // not observed
        process(13, 6, None),
        process(14, 6, Some(4)), // observed but not its own leader
        process(4, 5, Some(2)),
        process(15, 6, Some(7)), // ambiguous lifetime
        process(7, 1, Some(7)),
        process(7, 2, None),
    ];
    let leader = Some(processes[1].key);
    let n = processes.len();
    let found = Observations {
        processes,
        ..Observations::default()
    };
    let sample = body(
        found,
        HashMap::new(),
        BOOT,
        MonoTime::from_nanos(8),
        (n, n),
        false,
    );
    let leaders: Vec<_> = sample
        .processes
        .items()
        .iter()
        .map(|p| p.session_leader)
        .collect();
    assert_eq!(
        leaders,
        [
            leader, leader, None, None, None, None, leader, None, None, None
        ]
    );
    assert_eq!(first(&sample, 1).processes.items()[0].session_leader, None);
}

#[test]
fn namespace_and_package_are_joined_by_lifetime_not_pid_or_executable() {
    let mut member = process(1, 2, None);
    member.net_namespace = Some(FileId::new(1, 9));
    member.executable = Some(procfs::ExecutableMetadata {
        id: FileId::new(1, 2),
        path: "/bin/example".into(),
        size_bytes: 1,
        mode: 0o100_755,
        mtime_secs: 0,
    });
    let mut other = process(2, 3, None);
    other.executable.clone_from(&member.executable);
    for checksum in [None, Some(true), Some(false)] {
        let owners = HashMap::from([
            (member.key, (NameText::from("example"), checksum)),
            (ProcessKey::new(2, 1), (NameText::from("old"), Some(true))),
        ]);
        let found = Observations {
            processes: vec![member.clone(), other.clone()],
            ..Observations::default()
        };
        let sample = body(found, owners, BOOT, MonoTime::from_nanos(4), (2, 2), false);
        let [member, other] = sample.processes.items() else {
            panic!("{sample:?}");
        };
        assert_eq!(member.net_namespace, Some(FileId::new(1, 9)));
        let exe = member.executable.as_ref().unwrap();
        assert_eq!(exe.package, Some(NameText::from("example")));
        assert_eq!(exe.package_checksum, checksum);
        assert_eq!(other.net_namespace, None);
        let other_exe = other.executable.as_ref().unwrap();
        assert_eq!(other_exe.package, None);
        assert_eq!(other_exe.package_checksum, None);
    }
}

fn observed(pid: u32, text: &[u8]) -> ObservedProcess {
    ObservedProcess {
        key: ProcessKey::new(pid, 7),
        state: 'S',
        cpu_ticks: 1,
        rss_bytes: 4096,
        service: Some(Text::from_partial_bytes(text.get(..255).unwrap_or(text))),
        executable: Some(ObservedExecutable {
            id: FileId::new(1, 2),
            path: Text::from_partial_bytes(text),
            size_bytes: 1,
            mode: 0o100_755,
            mtime_secs: 0,
            package: Some(NameText::from_bytes(text)),
            package_checksum: Some(false),
        }),
        session_leader: Some(ProcessKey::new(1, 7)),
        net_namespace: Some(FileId::new(1, 9)),
    }
}

fn holder(pid: u32) -> ObservedSocket {
    ObservedSocket {
        owner: ProcessKey::new(pid, 7),
        inode: u64::from(pid),
        connection: syte_common::Connection {
            protocol: syte_common::Protocol::Tcp,
            direction: None,
            local: Some("192.0.2.1:3210".parse().unwrap()),
            remote: Some("198.51.100.1:443".parse().unwrap()),
        },
        listening: false,
        tcp_state: Some(ObservedTcpState::Established),
    }
}

fn full_sample(text: &[u8]) -> ObservationSample {
    ObservationSample {
        boot_id: BOOT,
        observed_ns: MonoTime::from_nanos(1),
        age_ns: 0,
        stale: false,
        incomplete: false,
        eligible: 512,
        offered: 512,
        processes: (1..=512).map(|pid| observed(pid, text)).collect(),
        sockets: (1..=512)
            .flat_map(|pid| [holder(pid), holder(pid)])
            .collect(),
        gaps: ObservationGaps::default(),
        socket_gaps: ObservationGaps::default(),
        tcp_flows: None,
        udp_activity: None,
    }
}

#[test]
fn inactive_sources_do_not_claim_empty_network_coverage() {
    let tmp = TempDir::new("observe-inactive");
    let observer = Observer {
        exec: Some(Arc::default()),
        udp: Some(Arc::default()),
        ..Observer::new(hub_with([], false), tmp.path().to_owned())
    };
    let (sample, _) = observer.sample(0, far()).unwrap();
    assert_eq!(sample.tcp_flows, None);
    assert_eq!(sample.udp_activity, None);
}

fn add_activity(sample: &mut ObservationSample) {
    let remote = "198.51.100.1:53".parse().unwrap();
    sample.tcp_flows = Some(List::from_items((1..=64).rev().map(|n| TcpFlow {
        process: ProcessKey::new(900, 1),
        remote,
        started: MonoTime::from_nanos(n + 1),
        established: Some(MonoTime::from_nanos(n + 2)),
        closed: Some(MonoTime::from_nanos(n + 3)),
        failed: false,
        sent: Some(1000),
        received: Some(2500),
    })));
    sample.udp_activity = Some(List::from_items((1..=64).rev().map(|n| UdpObservation {
        local: "192.0.2.1:3210".parse().unwrap(),
        remote,
        outbound: true,
        at: MonoTime::from_nanos(n),
        bytes: 32,
        query: Some(NameText::from("example.com")),
    })));
}

#[test]
fn recent_network_activity_keeps_newest_entries_without_displacing_holders() {
    let mut sample = full_sample(&[0; 512]);
    sample.observed_ns = MonoTime::from_nanos(100);
    let mut baseline = sample.clone();
    let cut = fit(&mut baseline).unwrap();
    add_activity(&mut sample);
    assert!(sample.valid_activity());
    let mut empty = first(&sample, 0);
    assert_eq!(fit(&mut empty), None);
    assert_eq!(empty.tcp_flows, sample.tcp_flows);
    assert_eq!(empty.udp_activity, sample.udp_activity);

    // Leave one row of room for a prefix of the independent histories.
    let mut near = first(&sample, baseline.processes.items().len() - 1);
    let before = near.clone();
    assert!(!fits(&near));
    assert_eq!(fit(&mut near), None);
    assert!(fits(&near) && near.incomplete);
    assert_eq!(near.processes, before.processes);
    assert_eq!(near.sockets, before.sockets);
    assert_eq!(near.gaps, before.gaps);
    // Text is capped at 512 bytes. Use distinct sockets to make the last
    // holder too large even without either history.
    let mut oversized = ObservationSample {
        tcp_flows: None,
        udp_activity: None,
        ..before.clone()
    };
    let tail = observed(800, &[0; 512]);
    let expected_cut = tail.key;
    oversized.processes = before
        .processes
        .items()
        .iter()
        .cloned()
        .chain([tail])
        .collect();
    let sockets = (0..128).map(|i| ObservedSocket {
        inode: u64::MAX - i,
        ..holder(expected_cut.pid())
    });
    oversized.sockets = before
        .sockets
        .items()
        .iter()
        .cloned()
        .chain(sockets)
        .collect();
    assert!(!oversized.sockets.is_truncated());
    assert!(!fits(&oversized));
    add_activity(&mut oversized);
    assert_eq!(fit(&mut oversized), Some(expected_cut));
    assert!(fits(&oversized) && oversized.incomplete);
    assert_eq!(oversized.processes, near.processes);
    assert_eq!(oversized.sockets, near.sockets);
    assert_eq!(oversized.gaps.limited, 1);
    assert_eq!(oversized.tcp_flows, near.tcp_flows);
    assert_eq!(oversized.udp_activity, near.udp_activity);

    let tcp = near.tcp_flows.unwrap();
    let udp = near.udp_activity.unwrap();
    let n = tcp.items().len();
    assert!((1..64).contains(&n));
    assert_eq!(tcp.items(), &before.tcp_flows.unwrap().items()[..n]);
    assert_eq!(udp.items(), &before.udp_activity.unwrap().items()[..n]);

    assert_eq!(fit(&mut sample), Some(cut));
    assert_eq!(sample.processes, baseline.processes);
    assert_eq!(sample.sockets, baseline.sockets);
    assert_eq!(sample.gaps, baseline.gaps);
    assert!(fits(&sample) && sample.incomplete && sample.valid_activity());
    // Refitting after a process cut retains exactly the activity that
    // would fit had that holder prefix been sampled in the first place.
    add_activity(&mut baseline);
    assert_eq!(fit(&mut baseline), None);
    assert_eq!(sample.tcp_flows, baseline.tcp_flows);
    assert_eq!(sample.udp_activity, baseline.udp_activity);
}

#[test]
fn oversized_first_holder_keeps_a_socket_prefix_and_advances() {
    let mut sample = first(&full_sample(&[0; 4096]), 2);
    let mut socket = holder(1);
    let local = "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
    let remote = "[2001:db8:aaaa:aaaa:aaaa:aaaa:aaaa:aaaa]:65535";
    socket.connection.local = Some(local.parse().unwrap());
    socket.connection.remote = Some(remote.parse().unwrap());
    sample.sockets = (0..4096)
        .map(|i| ObservedSocket {
            inode: u64::MAX - i,
            ..socket.clone()
        })
        .collect();
    sample.tcp_flows = Some(List::new());
    sample.udp_activity = Some(List::new());
    assert!(!fits(&first(&sample, 1)));
    let before = sample.clone();
    assert_eq!(fit(&mut sample), Some(before.processes.items()[1].key));
    assert!(fits(&sample) && sample.incomplete);
    assert_eq!(sample.processes.items(), &before.processes.items()[..1]);
    let n = sample.sockets.items().len();
    assert!((1..4096).contains(&n));
    assert_eq!(sample.sockets.items(), &before.sockets.items()[..n]);
    assert_eq!((sample.gaps.limited, sample.socket_gaps.limited), (1, 1));
}

#[test]
fn a_full_ordinary_sample_fits_one_line_unchanged() {
    let mut sample = full_sample(b"/usr/lib/x86_64-linux-gnu/libexec/gnome-session-binary");
    let before = sample.clone();
    assert_eq!(fit(&mut sample), None);
    assert_eq!(sample, before);
}

#[test]
fn socket_heavy_samples_keep_tcp_states_with_their_holders_when_trimmed() {
    let mut found = Observations::default();
    let local = "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
        .parse()
        .unwrap();
    let remote = "[2001:db8:aaaa:aaaa:aaaa:aaaa:aaaa:aaaa]:65535"
        .parse()
        .unwrap();
    for pid in 1..=512 {
        let p = process(pid, u64::MAX, None);
        // Eight shared sockets fill the holder budget across 512 processes.
        for n in 0..8 {
            found.sockets.push(procfs::SocketRecord {
                owner: p.key,
                inode: u64::MAX - n,
                connection: syte_common::Connection {
                    protocol: syte_common::Protocol::Tcp,
                    direction: None,
                    local: Some(local),
                    remote: Some(remote),
                },
                listening: false,
                tcp_state: Some(ObservedTcpState::CloseWait),
            });
        }
        found.processes.push(p);
    }
    let mut sample = body(
        found,
        HashMap::new(),
        BOOT,
        MonoTime::from_nanos(1),
        (512, 512),
        false,
    );
    assert!(fit(&mut sample).is_some());
    assert!(fits(&sample));
    let kept = sample.processes.items();
    assert!(!kept.is_empty());
    assert_eq!(sample.sockets.items().len(), 8 * kept.len());
    for (sockets, process) in sample.sockets.items().as_chunks::<8>().0.iter().zip(kept) {
        for socket in sockets {
            assert_eq!(socket.owner, process.key);
            assert_eq!(socket.tcp_state, Some(ObservedTcpState::CloseWait));
        }
    }
}

#[test]
fn escaped_text_cuts_the_tail_with_its_sockets_and_counts_one_limit() {
    let mut sample = full_sample(&[0; 512]);
    assert!(!fits(&sample));
    let cut = fit(&mut sample).expect("too long for one line");
    assert!(fits(&sample));
    let kept = sample.processes.items();
    assert!(!kept.is_empty() && kept.len() < 512, "{}", kept.len());
    assert_eq!(kept[0], observed(1, &[0; 512]));
    assert_eq!(
        cut,
        ProcessKey::new(u32::try_from(kept.len()).unwrap() + 1, 7),
        "first cut"
    );
    assert!(
        !fits(&first(&full_sample(&[0; 512]), kept.len() + 1)),
        "as many as fit"
    );
    assert_eq!(
        sample.sockets.items().len(),
        2 * kept.len(),
        "sockets go with their holder"
    );
    assert!(
        sample
            .sockets
            .items()
            .iter()
            .all(|s| kept.iter().any(|p| p.key == s.owner))
    );
    assert_eq!(sample.gaps.limited, 1);
    assert!(sample.incomplete);
    assert_eq!(
        (sample.eligible, sample.offered),
        (512, 512),
        "offered, then cut"
    );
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
fn retained_handles_see_panics_and_worker_exit_even_with_a_recent_cached_sample() {
    let tmp = TempDir::new("observe-exit");
    for panic in [false, true] {
        let mut observer = Observer::new(hub_with([], false), tmp.path().to_path_buf());
        assert!(!observer.healthy(), "no worker was started");
        observer.launched = true;
        let (sample, _) = observer.sample(0, far()).unwrap();
        lock(&observer.state).sample = Some(Arc::new(sample));
        assert!(!observer.current(false).unwrap().stale);
        assert!(observer.healthy());
        observer.supervise(|| {
            if panic {
                panic!("synthetic observation failure");
            }
        });
        assert!(!observer.healthy());
        assert_eq!(observer.request(Instant::now()), Ticket::Late);
        assert!(observer.current(false).unwrap().stale);
        assert!(observer.finished_since(0));
    }
}

#[test]
fn only_a_complete_publication_advances_the_last_success_clock() {
    let tmp = TempDir::new("observe-success");
    let hub = hub_with([], true);
    let (observer, thread) = Observer::start(Arc::clone(&hub), tmp.path().into()).unwrap();
    assert_eq!(observer.last_success_age_s(), None);
    let mut now = Instant::now();
    let mut success = None;
    for incomplete in [true, false, true] {
        assert!(hub.publish_processes(ProcessList {
            boot_id: BOOT,
            seeding: false,
            incomplete,
            processes: List::new(),
        }));
        let Ticket::Wait { finished, .. } = observer.request(now) else {
            panic!("a new sample");
        };
        wait_until("sample publication", || observer.finished_since(finished));
        assert_eq!(observer.current(false).unwrap().incomplete, incomplete);
        if !incomplete {
            success = lock(&observer.state).last_success;
            assert!(success.is_some());
        }
        assert_eq!(observer.last_success_age_s().is_some(), success.is_some());
        assert_eq!(lock(&observer.state).last_success, success);
        now += INTERVAL;
    }
    assert!(thread.shutdown(far()));
    assert!(observer.last_success_age_s().is_some());
}

#[test]
fn one_sample_in_flight_for_every_client_and_at_most_one_per_interval() {
    let hub = hub_with([own_key()], false);
    let (observer, thread) = Observer::start(Arc::clone(&hub), "/proc".into()).unwrap();
    assert!(observer.healthy(), "idle before first request");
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
    assert!(!observer.healthy(), "stopped but still referenced");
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
    assert!(!observer.healthy(), "overdue while the worker is blocked");
    std::fs::write(&fifo, b"x").unwrap();
    wait_until("the late sample ends", || observer.finished_since(finished));
    {
        let state = lock(&observer.state);
        assert!(state.missed && !state.running);
        let kept = state.sample.as_ref().unwrap();
        assert_eq!(kept.observed_ns, old.observed_ns, "never published");
    }
    assert!(observer.current(false).unwrap().stale);
    assert!(observer.healthy(), "idle despite the stale cached sample");
    // Once it ended, the next request starts a new sample.
    std::fs::remove_file(&fifo).unwrap();
    let Ticket::Wait { finished, .. } = observer.request(asked + INTERVAL) else {
        panic!("a new sample");
    };
    wait_until("the new sample", || observer.finished_since(finished));
    assert!(thread.shutdown(Instant::now() + WAIT));
}
