use std::sync::Mutex;

use syte_common::{EventSink, FileId, FileMeta, SendError, SensorCounters, StopSignal, WallTime};

use super::*;

const SYSTEMD: usize = 1;

fn id(n: u8) -> DirId {
    DirId {
        fsid: fsid(7, 9),
        handle_type: 1,
        handle: vec![n; 8],
    }
}

/// Every directory marked; its handle is its index.
fn ids() -> Ids {
    std::array::from_fn(|index| Some(id(u8::try_from(index).unwrap())))
}

/// One information record as the kernel writes it, padded to 4 bytes.
fn info(kind: u8, dir: usize, name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_ne_bytes());
    body.extend_from_slice(&9u32.to_ne_bytes());
    body.extend_from_slice(&8u32.to_ne_bytes());
    body.extend_from_slice(&1i32.to_ne_bytes());
    body.extend_from_slice(&[u8::try_from(dir).unwrap(); 8]);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.resize(body.len().next_multiple_of(4), 0);
    let mut info = vec![kind, 0];
    info.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_ne_bytes());
    info.extend(body);
    info
}

fn record(mask: u64, infos: &[Vec<u8>]) -> Vec<u8> {
    let infos = infos.concat();
    let len = u32::try_from(METADATA_BYTES + infos.len()).unwrap();
    let mut record = len.to_ne_bytes().to_vec();
    record.extend_from_slice(&[libc::FANOTIFY_METADATA_VERSION, 0]);
    record.extend_from_slice(&24u16.to_ne_bytes());
    record.extend_from_slice(&mask.to_ne_bytes());
    record.extend_from_slice(&(-1i32).to_ne_bytes());
    record.extend_from_slice(&4242i32.to_ne_bytes());
    record.extend(infos);
    record
}

fn named(mask: u64, dir: usize, name: &str) -> Vec<u8> {
    record(
        mask,
        &[info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, dir, name)],
    )
}

fn renamed(old: Option<(usize, &str)>, new: Option<(usize, &str)>) -> Vec<u8> {
    let old = old.map(|(dir, name)| info(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, dir, name));
    let new = new.map(|(dir, name)| info(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, dir, name));
    let infos: Vec<_> = old.into_iter().chain(new).collect();
    record(libc::FAN_RENAME, &infos)
}

fn outcome(bytes: &[u8]) -> Outcome {
    let mut records = Records(bytes);
    let record = records.next().unwrap().unwrap();
    assert!(records.next().is_none());
    translate(&record, &ids())
}

fn event(path: &str) -> FileEvent {
    file(PathText::from(path))
}

#[test]
fn each_change_of_a_direct_child_gives_its_kind_and_path() {
    let cases: [(u64, ToPayload); 6] = [
        (libc::FAN_CREATE, EventPayload::FileCreate),
        (libc::FAN_MOVED_TO, EventPayload::FileCreate),
        (libc::FAN_CLOSE_WRITE, EventPayload::FileWriteClose),
        (libc::FAN_ATTRIB, EventPayload::FileAttrChange),
        (libc::FAN_DELETE, EventPayload::FileDelete),
        (libc::FAN_MOVED_FROM, EventPayload::FileDelete),
    ];
    for (mask, payload) in cases {
        for (dir, name, path) in [
            (CRON, "job", "/etc/cron.d/job"),
            (SYSTEM, "job", "/etc/systemd/system/job"),
            (ETC, "ld.so.preload", "/etc/ld.so.preload"),
            (ETC, "crontab", "/etc/crontab"),
            (ETC, "profile", "/etc/profile"),
            (ETC, "bash.bashrc", "/etc/bash.bashrc"),
            (PROFILE_D, "env", "/etc/profile.d/env"),
        ] {
            assert_eq!(
                outcome(&named(mask, dir, name)),
                Outcome {
                    payloads: vec![payload(event(path))],
                    ..Outcome::default()
                }
            );
        }
    }
}

#[test]
fn preload_requires_the_exact_non_directory_entry_under_etc() {
    let mask = libc::FAN_CREATE | libc::FAN_CLOSE_WRITE | libc::FAN_ATTRIB | libc::FAN_DELETE;
    for (dir, name) in [
        (ETC, "ld.so.preload.tmp"),
        (ETC, ".ld.so.preload"),
        (ETC, "LD.SO.PRELOAD"),
        (ETC, "passwd"),
        (SYSTEMD, "ld.so.preload"),
    ] {
        assert_eq!(outcome(&named(mask, dir, name)), Outcome::default());
    }
    let directory = named(mask | libc::FAN_ONDIR, ETC, "ld.so.preload");
    assert_eq!(outcome(&directory), Outcome::default());
    let bytes = named(mask, ETC, "ld.so.preload");
    let record = Records(&bytes).next().unwrap().unwrap();
    let mut marks = ids();
    marks[ETC] = None;
    let missing = translate(&record, &marks);
    assert!(missing.unmatched && missing.payloads.is_empty());
}

#[test]
fn preload_replacement_and_removal_omit_unwatched_names() {
    let preload = Some((ETC, "ld.so.preload"));
    let path = event("/etc/ld.so.preload");
    for other in [
        None,
        Some((ETC, "temp")),
        Some((SYSTEMD, "temp")),
        Some((99, "temp")),
    ] {
        assert_eq!(
            outcome(&renamed(other, preload)),
            Outcome {
                payloads: vec![EventPayload::FileCreate(path.clone())],
                source_unknown: true,
                ..Outcome::default()
            }
        );
        assert_eq!(
            outcome(&renamed(preload, other)),
            Outcome {
                payloads: vec![EventPayload::FileDelete(path.clone())],
                ..Outcome::default()
            }
        );
    }
}

#[test]
fn startup_paths_exclude_siblings_directories_and_nested_names() {
    let mask = libc::FAN_CREATE | libc::FAN_CLOSE_WRITE | libc::FAN_MOVED_TO;
    for (dir, name) in [
        (ETC, "crontab.bak"),
        (ETC, ".profile"),
        (ETC, "PROFILE"),
        (ETC, "bash.bashrc~"),
        (SYSTEMD, "profile"),
    ] {
        assert_eq!(outcome(&named(mask, dir, name)), Outcome::default());
    }
    for (dir, name) in [(ETC, "crontab"), (PROFILE_D, "env")] {
        let directory = named(mask | libc::FAN_ONDIR, dir, name);
        assert_eq!(outcome(&directory), Outcome::default());
    }
    let nested = named(mask, PROFILE_D, "nested/env");
    assert_eq!(Records(&nested).next(), Some(Err(Malformed::Record)));
}

#[test]
fn startup_replacements_never_expose_unwatched_sources() {
    for (dir, name, path) in [
        (ETC, "crontab", "/etc/crontab"),
        (ETC, "profile", "/etc/profile"),
        (ETC, "bash.bashrc", "/etc/bash.bashrc"),
        (PROFILE_D, "env", "/etc/profile.d/env"),
    ] {
        let watched = Some((dir, name));
        for other in [None, Some((ETC, "temp")), Some((SYSTEMD, "temp"))] {
            assert_eq!(
                outcome(&renamed(other, watched)),
                Outcome {
                    payloads: vec![EventPayload::FileCreate(event(path))],
                    source_unknown: true,
                    ..Outcome::default()
                }
            );
            assert_eq!(
                outcome(&renamed(watched, other)),
                Outcome {
                    payloads: vec![EventPayload::FileDelete(event(path))],
                    ..Outcome::default()
                }
            );
        }
    }
}

#[test]
fn merged_changes_come_in_order_and_an_unknown_order_is_counted() {
    let write = libc::FAN_CREATE | libc::FAN_ATTRIB | libc::FAN_CLOSE_WRITE;
    let made = event("/etc/cron.d/x");
    let mut payloads = vec![
        EventPayload::FileCreate(made.clone()),
        EventPayload::FileWriteClose(made.clone()),
        EventPayload::FileAttrChange(made.clone()),
    ];
    let merged = outcome(&named(write, CRON, "x"));
    assert_eq!(merged.payloads, payloads);
    assert!(!merged.order_unknown);
    let removed = outcome(&named(write | libc::FAN_DELETE, CRON, "x"));
    payloads.push(EventPayload::FileDelete(made));
    assert_eq!(removed.payloads, payloads);
    assert!(removed.order_unknown);
}

#[test]
fn renames_name_the_destination_and_never_guess_a_source() {
    let to = |path: &str, from: &str| {
        vec![EventPayload::FileRenameTo(FileRename {
            path: PathText::from(path),
            id: None,
            from: PathText::from(from),
            meta: None,
        })]
    };
    // An atomic replacement within a root.
    let replaced = outcome(&renamed(Some((CRON, ".job.tmp")), Some((CRON, "job"))));
    assert_eq!(
        replaced.payloads,
        to("/etc/cron.d/job", "/etc/cron.d/.job.tmp")
    );
    let staged = Some((PROFILE_D, "stage"));
    let env = Some((PROFILE_D, "env"));
    assert_eq!(
        outcome(&renamed(staged, env)).payloads,
        to("/etc/profile.d/env", "/etc/profile.d/stage")
    );
    // A watched parent is a known source too.
    let from_etc = outcome(&renamed(Some((ETC, "job")), Some((SYSTEM, "a.service"))));
    assert_eq!(
        from_etc.payloads,
        to("/etc/systemd/system/a.service", "/etc/job")
    );
    // A move between a root and the exact entry covers both watches.
    let preload = Some((ETC, "ld.so.preload"));
    let job = Some((CRON, "job"));
    let profile = Some((ETC, "profile"));
    let crontab = Some((ETC, "crontab"));
    for (old, new, from, dest) in [
        (preload, job, "/etc/ld.so.preload", "/etc/cron.d/job"),
        (job, preload, "/etc/cron.d/job", "/etc/ld.so.preload"),
        (preload, profile, "/etc/ld.so.preload", "/etc/profile"),
        (env, crontab, "/etc/profile.d/env", "/etc/crontab"),
    ] {
        let mut expected = vec![EventPayload::FileDelete(event(from))];
        expected.extend(to(dest, from));
        assert_eq!(outcome(&renamed(old, new)).payloads, expected);
    }
    // Only the destination, or a source in a directory nobody marked.
    for old in [None, Some((99, "job"))] {
        let moved_in = outcome(&renamed(old, Some((CRON, "job"))));
        assert_eq!(
            moved_in.payloads,
            [EventPayload::FileCreate(event("/etc/cron.d/job"))]
        );
        assert!(moved_in.source_unknown && !moved_in.unmatched);
    }
    for new in [None, Some((ETC, "job"))] {
        let moved_out = outcome(&renamed(Some((CRON, "job")), new));
        assert_eq!(
            moved_out.payloads,
            [EventPayload::FileDelete(event("/etc/cron.d/job"))]
        );
    }
    let elsewhere = outcome(&renamed(Some((ETC, "a")), Some((ETC, "b"))));
    assert_eq!(elsewhere, Outcome::default());
}

#[test]
fn only_the_marked_identity_matches() {
    let bytes = named(libc::FAN_CREATE, CRON, "job");
    let record = Records(&bytes).next().unwrap().unwrap();
    for other in [
        None,
        Some(DirId {
            fsid: fsid(9, 7),
            ..id(2)
        }),
        Some(DirId {
            handle_type: 2,
            ..id(2)
        }),
        Some(DirId {
            handle: vec![2; 7],
            ..id(2)
        }),
    ] {
        let mut ids = ids();
        ids[CRON] = other;
        let out = translate(&record, &ids);
        assert!(out.unmatched && out.payloads.is_empty());
    }
}

#[test]
fn missing_profile_root_does_not_match_stale_handles_or_hide_other_watches() {
    let mut marks = ids();
    marks[PROFILE_D] = None;
    for (dir, name, path) in [
        (PROFILE_D, "env", None),
        (ETC, "profile", Some("/etc/profile")),
        (CRON, "job", Some("/etc/cron.d/job")),
        (SYSTEM, "job", Some("/etc/systemd/system/job")),
    ] {
        let bytes = named(libc::FAN_CLOSE_WRITE, dir, name);
        let record = Records(&bytes).next().unwrap().unwrap();
        let out = translate(&record, &marks);
        assert_eq!(out.unmatched, path.is_none());
        match path {
            Some(path) => assert_eq!(out.payloads, [EventPayload::FileWriteClose(event(path))]),
            None => assert!(out.payloads.is_empty()),
        }
    }
}

#[test]
fn a_changed_root_name_resolves_again_and_directories_give_no_events() {
    for mask in [libc::FAN_CREATE | libc::FAN_ONDIR, libc::FAN_DELETE] {
        for (dir, name, refresh) in [
            (ETC, "cron.d", true),
            (ETC, "profile.d", true),
            (ETC, "systemd", true),
            (SYSTEMD, "system", true),
            (ETC, "system", false),
            (ETC, "passwd", false),
        ] {
            let out = outcome(&named(mask, dir, name));
            assert_eq!(out.refresh, refresh, "{name}");
            assert!(out.payloads.is_empty() && !out.unmatched);
        }
    }
    assert!(outcome(&renamed(None, Some((ETC, "cron.d")))).refresh);
    assert!(outcome(&renamed(None, Some((ETC, "profile.d")))).refresh);
    assert!(outcome(&renamed(Some((ETC, "profile.d")), None)).refresh);
    assert!(outcome(&renamed(Some((SYSTEMD, "system")), None)).refresh);
    let subdirectory = outcome(&named(libc::FAN_CREATE | libc::FAN_ONDIR, SYSTEM, "a.d"));
    assert_eq!(subdirectory, Outcome::default());
}

#[test]
fn malformed_records_are_bounded_and_do_not_hide_the_next() {
    let good = named(libc::FAN_CREATE, CRON, "job");
    // Every cut of a record, with the length it claims and with its own.
    for len in 1..good.len() {
        let mut cut = good[..len].to_vec();
        assert_eq!(
            Records(&cut).collect::<Vec<_>>(),
            [Err(Malformed::Record)],
            "{len}"
        );
        if len > METADATA_BYTES {
            cut[..4].copy_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
            cut.extend_from_slice(&good);
            let parsed: Vec<_> = Records(&cut).collect();
            assert_eq!(parsed[0], Err(Malformed::Record), "{len}");
            assert!(parsed[1].is_ok() && parsed.len() == 2);
        }
    }
    // Any single byte changed, to either extreme: no panic, no endless loop.
    for at in 0..good.len() {
        for byte in [0, 0xff] {
            let mut bad = good.clone();
            bad[at] = byte;
            assert!(Records(&bad).count() <= good.len());
        }
    }
    let twice = info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, CRON, "job");
    for bad in [
        named(libc::FAN_CREATE, CRON, ""),
        named(libc::FAN_CREATE, CRON, "../passwd"),
        named(libc::FAN_CREATE, CRON, "."),
        named(libc::FAN_CREATE, CRON, ".."),
        record(libc::FAN_CREATE, &[twice.clone(), twice]),
    ] {
        assert_eq!(Records(&bad).next(), Some(Err(Malformed::Record)));
    }
    let mut version = good;
    version[4] = 2;
    assert_eq!(Records(&version).next(), Some(Err(Malformed::Version)));
}

/// No fanotify descriptor: only for tests that never refresh marks.
fn group() -> Group {
    Group {
        fd: std::fs::File::open("/dev/null").unwrap().into(),
        dirs: [const { None }; SPECS.len()],
        ids: ids(),
        rename_pairs: true,
        failed: [false; SPECS.len()],
    }
}

#[test]
fn etc_mark_watches_both_child_writes_and_directory_changes() {
    let mut group = group();
    for (pairs, moves) in [(true, libc::FAN_RENAME), (false, libc::FAN_MOVE)] {
        group.rename_pairs = pairs;
        let names = libc::FAN_CREATE | libc::FAN_DELETE | moves;
        let files = names | libc::FAN_ATTRIB | libc::FAN_CLOSE_WRITE | libc::FAN_EVENT_ON_CHILD;
        assert_eq!(group.mask(ETC), files | libc::FAN_ONDIR);
        assert_eq!(group.mask(SYSTEMD), names | libc::FAN_ONDIR);
        assert_eq!(group.mask(CRON), files);
        assert_eq!(group.mask(SYSTEM), files);
        assert_eq!(group.mask(PROFILE_D), files);
    }
}

#[test]
fn delivery_counts_losses_and_emits_without_a_process() {
    #[derive(Default)]
    struct Sink(Mutex<Vec<SensorEvent>>);
    impl EventSink for Sink {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            let mut events = self.0.lock().unwrap();
            if events.len() == 2 {
                return Err(SendError::Closed);
            }
            events.push(event);
            Ok(())
        }
    }
    let (sensor, counters, health) = FileSensor::new(true).unwrap();
    let mut group = group();
    let (sink, own, stop) = (Sink::default(), SensorCounters::new(), StopSignal::new());
    let ctx = SensorContext::new(&sink, &own, &stop);
    let mut bytes = named(libc::FAN_CREATE, CRON, "a");
    bytes.extend(named(libc::FAN_CREATE, 99, "b"));
    bytes.extend(named(libc::FAN_CLOSE_WRITE, ETC, "unrelated"));
    bytes.extend(renamed(None, Some((CRON, "c"))));
    assert!(
        sensor
            .deliver(&bytes, HashMap::new(), &mut group, ctx)
            .unwrap()
    );
    let events = sink.0.lock().unwrap().clone();
    assert_eq!(
        events.iter().map(|e| e.payload.clone()).collect::<Vec<_>>(),
        [
            EventPayload::FileCreate(event("/etc/cron.d/a")),
            EventPayload::FileCreate(event("/etc/cron.d/c")),
        ]
    );
    assert!(events.iter().all(|e| e.proc.is_none()));
    // The sink closes on the third event.
    let more = named(libc::FAN_DELETE, CRON, "a");
    assert!(
        !sensor
            .deliver(&more, HashMap::new(), &mut group, ctx)
            .unwrap()
    );
    let status = own.status(sensor.name().clone());
    assert_eq!(
        (status.seen, status.filtered, status.sent, status.dropped),
        (5, 2, 2, 1)
    );
    counters.watched[ETC].store(1, Ordering::Relaxed);
    assert_eq!(counters.watch_ages(), Some(WatchAges::default()));
    let mut out = Vec::new();
    counters.counters(&mut out);
    assert_eq!(out.len(), 18);
    for (name, value) in [
        ("cron_d.watched", 0),
        ("ld_so_preload.watched", 1),
        ("shell_startup.watched", 1),
        ("profile_d.watched", 0),
        ("records.unmatched", 1),
        ("renames.source_unknown", 1),
        ("records.actor_known", 0),
        ("records.actor_unknown", 3),
        ("records.target_known", 0),
        ("records.target_unknown", 2),
    ] {
        let name = format!("sensor.file.{name}");
        assert!(
            out.iter()
                .any(|c| c.name.as_str() == name && c.value == value),
            "{out:?}"
        );
    }
    assert!(health.0.lock().unwrap().1.is_empty());
}

fn pidfd_info(key: i32) -> Vec<u8> {
    let mut bytes = vec![libc::FAN_EVENT_INFO_TYPE_PIDFD, 0];
    bytes.extend(8u16.to_ne_bytes());
    bytes.extend(key.to_ne_bytes());
    bytes
}

#[test]
fn directory_self_is_filtered_without_a_child_lookup_or_loss() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    struct Sink;
    impl EventSink for Sink {
        fn try_send(&self, message: SensorEvent) -> Result<(), SendError> {
            assert_eq!(
                message.payload,
                EventPayload::FileCreate(event("/etc/cron.d/job"))
            );
            Ok(())
        }
    }
    let mask = libc::FAN_ONDIR | libc::FAN_ATTRIB;
    let dot = || info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, ETC, ".");
    let mut bytes = record(mask, &[dot(), pidfd_info(7)]);
    let parsed = Records(&bytes).next().unwrap().unwrap();
    assert!(parsed.directory_self.unwrap().matches(&id(0)));
    assert!(parsed.entry.is_none());
    assert_eq!(parsed.pidfd, Some(7));
    assert_eq!(translate(&parsed, &ids()), Outcome::default());
    bytes.extend(record(mask, &[pidfd_info(libc::FAN_NOPIDFD), dot()]));
    bytes.extend(record(mask, &[dot(), pidfd_info(libc::FAN_EPIDFD)]));
    bytes.extend(named(mask, 99, "."));

    let (sensor, counters, health) = FileSensor::new(true).unwrap();
    let (own, stop) = (SensorCounters::new(), StopSignal::new());
    let ctx = SensorContext::new(&Sink, &own, &stop);
    let (mut peer, owned) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let fds = HashMap::from([(7, owned.into())]);
    assert!(sensor.deliver(&bytes, fds, &mut group(), ctx).unwrap());
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    let status = own.status(sensor.name().clone());
    assert_eq!(
        (status.seen, status.filtered, status.sent, status.dropped),
        (4, 4, 0, 0)
    );
    assert_eq!(counters.unmatched.load(Ordering::Relaxed), 1);
    assert_eq!(counters.malformed.load(Ordering::Relaxed), 0);
    assert_eq!(counters.overflow.load(Ordering::Relaxed), 0);
    assert_eq!(counters.actor_unknown.load(Ordering::Relaxed), 0);
    assert_eq!(counters.target_unknown.load(Ordering::Relaxed), 0);
    assert!(health.0.lock().unwrap().1.is_empty());

    let mut more = named(libc::FAN_ATTRIB, CRON, ".");
    more.extend(named(libc::FAN_CREATE, CRON, "job"));
    assert!(
        sensor
            .deliver(&more, HashMap::new(), &mut group(), ctx)
            .unwrap()
    );
    assert_eq!(counters.malformed.load(Ordering::Relaxed), 1);
    assert_eq!(own.status(sensor.name().clone()).sent, 1);
}

#[test]
fn directory_self_rejects_entry_changes_and_malformed_info() {
    let mask = libc::FAN_ONDIR | libc::FAN_ATTRIB;
    let dot = || info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, ETC, ".");
    for change in [
        libc::FAN_CREATE,
        libc::FAN_DELETE,
        libc::FAN_MOVED_FROM,
        libc::FAN_MOVED_TO,
        libc::FAN_RENAME,
        libc::FAN_CLOSE_WRITE,
        libc::FAN_EVENT_ON_CHILD,
        libc::FAN_Q_OVERFLOW,
    ] {
        for flags in [libc::FAN_ONDIR, mask] {
            let bad = named(flags | change, ETC, ".");
            assert_eq!(Records(&bad).next(), Some(Err(Malformed::Record)));
        }
    }
    let old = info(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, ETC, ".");
    let new = info(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, ETC, ".");
    let child = info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, ETC, "profile");
    let mut with_fd = named(mask, ETC, ".");
    with_fd[16..20].copy_from_slice(&7i32.to_ne_bytes());
    let mut bad_padding = dot();
    *bad_padding.last_mut().unwrap() = b'/';
    let mut cut = dot();
    cut.pop();
    let mut short_pidfd = pidfd_info(7);
    short_pidfd.pop();
    short_pidfd[2..4].copy_from_slice(&7u16.to_ne_bytes());
    for bad in [
        named(libc::FAN_ONDIR, ETC, "."),
        named(mask, ETC, ""),
        named(mask, ETC, ".."),
        named(mask, ETC, "./child"),
        renamed(Some((ETC, ".")), None),
        renamed(None, Some((ETC, "."))),
        with_fd,
        record(mask, &[old]),
        record(mask, &[new]),
        record(mask, &[bad_padding]),
        record(mask, &[cut]),
        record(mask, &[dot(), dot()]),
        record(mask, &[target_info(), dot()]),
        record(mask, &[dot(), child]),
        record(mask, &[dot(), short_pidfd]),
        record(mask, &[dot(), pidfd_info(-3)]),
        record(mask, &[pidfd_info(7), dot(), pidfd_info(8)]),
    ] {
        assert_eq!(Records(&bad).next(), Some(Err(Malformed::Record)));
    }
}

#[test]
fn old_kernels_keep_the_best_supported_group_and_only_retry_einval() {
    for unsupported in [
        0,
        libc::FAN_REPORT_PIDFD,
        libc::FAN_REPORT_TARGET_FID,
        libc::FAN_REPORT_PIDFD | libc::FAN_REPORT_TARGET_FID,
    ] {
        let mut chosen = 0;
        let _fd = notification_group(true, |flags| {
            if flags & unsupported != 0 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            chosen = flags;
            Ok(group().fd)
        })
        .unwrap();
        let optional = libc::FAN_REPORT_PIDFD | libc::FAN_REPORT_TARGET_FID;
        assert_eq!(chosen & optional, optional & !unsupported);
        assert_eq!(
            chosen & libc::FAN_REPORT_DFID_NAME,
            libc::FAN_REPORT_DFID_NAME
        );
    }
    let mut calls = 0;
    let err = notification_group(true, |_| {
        calls += 1;
        Err(io::Error::from_raw_os_error(libc::EPERM))
    })
    .unwrap_err();
    assert_eq!(calls, 1);
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
}

#[test]
fn noninitial_namespaces_keep_file_events_and_target_reporting_without_actors() {
    let _fd = notification_group(false, |flags| {
        assert_eq!(flags & libc::FAN_REPORT_PIDFD, 0);
        assert_ne!(flags & libc::FAN_REPORT_TARGET_FID, 0);
        Ok(group().fd)
    })
    .unwrap();
    struct Sink;
    impl EventSink for Sink {
        fn try_send(&self, message: SensorEvent) -> Result<(), SendError> {
            assert!(message.proc.is_none());
            assert_eq!(
                message.payload,
                EventPayload::FileWriteClose(event("/etc/cron.d/job"))
            );
            Ok(())
        }
    }
    let (sensor, counters, _) = FileSensor::new(false).unwrap();
    let (own, stop) = (SensorCounters::new(), StopSignal::new());
    let ctx = SensorContext::new(&Sink, &own, &stop);
    let name = info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, CRON, "job");
    let bytes = record(libc::FAN_CLOSE_WRITE, &[name, target_info(), pidfd_info(9)]);
    let fds = HashMap::from([(9, group().fd)]);
    assert!(sensor.deliver(&bytes, fds, &mut group(), ctx).unwrap());
    assert_eq!(own.status(sensor.name().clone()).sent, 1);
    assert_eq!(counters.actor_unknown.load(Ordering::Relaxed), 1);
    assert_eq!(counters.actor_known.load(Ordering::Relaxed), 0);
    // No pinned directory in this fixture, but the proof is still tried.
    assert_eq!(counters.target_unknown.load(Ordering::Relaxed), 1);
}

#[test]
fn unknown_metadata_stops_before_any_pidfd_layout_is_interpreted() {
    let mut bytes = record(0, &[pidfd_info(7)]);
    bytes[4] = libc::FANOTIFY_METADATA_VERSION.wrapping_add(1);
    bytes.extend(record(0, &[pidfd_info(8)]));
    let fds = collect_pidfds(&bytes, |_| group().fd);
    assert!(fds.is_empty());
    assert_eq!(
        Records(&bytes).collect::<Vec<_>>(),
        [Err(Malformed::Version)]
    );
}

#[test]
fn malformed_filtered_and_unvisited_records_release_every_owned_descriptor() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    struct Closed;
    impl EventSink for Closed {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            assert!(event.proc.is_none());
            Err(SendError::Closed)
        }
    }
    let (sensor, counters, _) = FileSensor::new(true).unwrap();
    let (own, stop) = (SensorCounters::new(), StopSignal::new());
    let ctx = SensorContext::new(&Closed, &own, &stop);
    let named = |name| info(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, CRON, name);
    let mut bytes = record(libc::FAN_CREATE, &[named("../bad"), pidfd_info(1)]);
    bytes.extend(record(0, &[pidfd_info(2)]));
    bytes.extend(record(0, &[pidfd_info(3), pidfd_info(4)]));
    bytes.extend(record(libc::FAN_CREATE, &[pidfd_info(-2), named("job")]));
    bytes.extend(record(0, &[pidfd_info(5)]));
    // Synthetic integers only index the fixture. They are never adopted.
    let mut peers = Vec::new();
    let fds = collect_pidfds(&bytes, |key| {
        assert!((1..=5).contains(&key));
        let (peer, owned) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        peers.push(peer);
        owned.into()
    });
    assert_eq!(peers.len(), 5);
    assert!(!sensor.deliver(&bytes, fds, &mut group(), ctx).unwrap());
    assert_eq!(counters.malformed.load(Ordering::Relaxed), 2);
    for mut peer in peers {
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}

fn target_info() -> Vec<u8> {
    let mut target = info(libc::FAN_EVENT_INFO_TYPE_FID, 8, "");
    target.truncate(28); // FID has no name.
    target[2..4].copy_from_slice(&28u16.to_ne_bytes());
    target
}

fn metadata() -> FileMeta {
    FileMeta {
        mode: Some(0o100644),
        owner: None,
        group: None,
        size: 12,
        mtime: WallTime::from_unix_nanos(13),
        ctime: WallTime::from_unix_nanos(14),
    }
}

#[test]
fn preload_replacement_without_source_and_close_share_the_verified_destination() {
    let file_id = FileId::from_dev_inode(1, 2);
    let expected = FileEvent {
        path: PathText::from("/etc/ld.so.preload"),
        id: Some(file_id),
        meta: Some(metadata()),
    };
    for (mask, kind, payload) in [
        (
            libc::FAN_RENAME,
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME,
            EventPayload::FileCreate(expected.clone()),
        ),
        (
            libc::FAN_CLOSE_WRITE,
            libc::FAN_EVENT_INFO_TYPE_DFID_NAME,
            EventPayload::FileWriteClose(expected),
        ),
    ] {
        let bytes = record(mask, &[info(kind, ETC, "ld.so.preload"), target_info()]);
        let record = Records(&bytes).next().unwrap().unwrap();
        let mut out = translate(&record, &ids());
        assert_eq!(out.source_unknown, mask == libc::FAN_RENAME);
        let known = attribution::annotate_with(&record, &mut out.payloads, &ids(), |dir, name| {
            assert_eq!(dir, ETC);
            assert_eq!(name, b"ld.so.preload");
            Some((id(8), file_id, metadata()))
        });
        assert_eq!(known, Some(true));
        assert_eq!(out.payloads, [payload]);
    }
}

#[test]
fn hidden_staging_name_preserves_only_the_verified_startup_destination() {
    let bytes = record(
        libc::FAN_RENAME,
        &[
            info(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, ETC, "temp"),
            info(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, PROFILE_D, "env"),
            target_info(),
        ],
    );
    let record = Records(&bytes).next().unwrap().unwrap();
    let file_id = FileId::from_dev_inode(1, 2);
    for actual in [id(8), id(9)] {
        let matches = actual == id(8);
        let mut out = translate(&record, &ids());
        let known = attribution::annotate_with(&record, &mut out.payloads, &ids(), |dir, name| {
            assert_eq!((dir, name), (PROFILE_D, b"env".as_slice()));
            Some((actual, file_id, metadata()))
        });
        assert_eq!(known, Some(matches));
        assert!(out.source_unknown);
        assert_eq!(
            out.payloads,
            [EventPayload::FileCreate(FileEvent {
                path: PathText::from("/etc/profile.d/env"),
                id: matches.then_some(file_id),
                meta: matches.then_some(metadata()),
            })]
        );
    }
}

#[test]
fn rename_metadata_requires_the_exact_destination_handle_not_just_the_name() {
    let bytes = record(
        libc::FAN_RENAME,
        &[
            info(
                libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME,
                ETC,
                "ld.so.preload",
            ),
            target_info(),
            info(libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, CRON, "job"),
        ],
    );
    let record = Records(&bytes).next().unwrap().unwrap();
    let file_id = FileId::from_dev_inode(1, 2);
    let meta = metadata();
    for actual in [
        Some(id(8)),
        Some(id(9)), // Replacement under the same name.
        Some(DirId { fsid: 0, ..id(8) }),
        Some(DirId {
            handle_type: 2,
            ..id(8)
        }),
        None,
    ] {
        let matches = actual == Some(id(8));
        let mut payloads = translate(&record, &ids()).payloads;
        let known = attribution::annotate_with(&record, &mut payloads, &ids(), |dir, name| {
            assert_eq!(dir, CRON);
            assert_eq!(name, b"job");
            Some((actual?, file_id, meta))
        });
        assert_eq!(known, Some(matches));
        assert_eq!(
            payloads[0],
            EventPayload::FileDelete(event("/etc/ld.so.preload"))
        );
        assert_eq!(
            payloads[1],
            EventPayload::FileRenameTo(FileRename {
                path: PathText::from("/etc/cron.d/job"),
                from: PathText::from("/etc/ld.so.preload"),
                id: matches.then_some(file_id),
                meta: matches.then_some(meta),
            })
        );
    }
}

#[test]
fn watch_rechecks_date_only_the_same_directory_and_reset_on_a_new_mark() {
    const SECOND: u64 = 1_000_000_000;
    let counters = FileCounters::default();
    let ages = |now| counters.watch_ages_at(|| now);
    assert_eq!(ages(0), WatchAges::default());
    for index in 0..SPECS.len() {
        counters.note_refresh(index, &Ok(true), || 0);
    }
    counters.note_refresh(SYSTEMD, &Ok(false), || 0);
    assert_eq!(ages(SECOND), WatchAges::default());

    counters.note_refresh(ETC, &Ok(false), || 0);
    counters.note_refresh(CRON, &Ok(false), || SECOND);
    counters.note_refresh(SYSTEM, &Ok(false), || 2 * SECOND);
    counters.note_refresh(PROFILE_D, &Ok(false), || 3 * SECOND);
    assert_eq!(
        ages(4 * SECOND - 1),
        WatchAges {
            etc: Some(3),
            cron_d: Some(2),
            systemd_system: Some(1),
            profile_d: Some(0),
        }
    );
    counters.note_refresh(ETC, &Ok(true), || 4 * SECOND);
    assert_eq!(ages(5 * SECOND).etc, None);
    assert_eq!(ages(5 * SECOND).cron_d, Some(4));
    counters.note_refresh(ETC, &Ok(false), || 5 * SECOND);
    assert_eq!(ages(5 * SECOND).etc, Some(0));
    counters.note_refresh(ETC, &Ok(false), || 8 * SECOND);
    assert_eq!(ages(9 * SECOND).etc, Some(1));
    assert_eq!(ages(u64::MAX).etc, Some(u32::MAX));
}

#[test]
fn watch_recheck_errors_neither_invent_nor_advance_history() {
    for error in [
        Unmarked::Missing,
        Unmarked::Unsupported(io::ErrorKind::Unsupported.into()),
        Unmarked::Failed(io::ErrorKind::PermissionDenied.into()),
    ] {
        let counters = FileCounters::default();
        let failure = Err(error);
        counters.note_refresh(CRON, &failure, || 1);
        counters.note_refresh(ETC, &Ok(false), || 1);
        counters.note_refresh(ETC, &failure, || 3_000_000_001);
        let ages = counters.watch_ages_at(|| 4_000_000_001);
        assert_eq!(ages.cron_d, None);
        assert_eq!(ages.etc, Some(4));
        counters.note_refresh(ETC, &Ok(true), || 5_000_000_001);
        assert_eq!(counters.watch_ages_at(|| 6_000_000_001).etc, None);
    }
}

#[test]
fn missing_profile_directory_keeps_history_without_claiming_coverage() {
    use syte_common::{BootId, HostId, List, NameText, SCHEMA_VERSION, Status};

    const SECOND: u64 = 1_000_000_000;
    let tmp = crate::test_support::TempDir::new("missing-profile");
    let mut group = group();
    group.ids.fill(None);
    assert_eq!(SPECS[PROFILE_D].parent, Some(ETC));
    assert_eq!(SPECS[PROFILE_D].name, "profile.d");
    group.dirs[ETC] = Some(std::fs::File::open(tmp.path()).unwrap().into());

    let (sensor, counters, _) = FileSensor::new(false).unwrap();
    for (index, seconds) in [(ETC, 1), (CRON, 2), (SYSTEM, 3), (PROFILE_D, 4)] {
        counters.note_refresh(index, &Ok(false), || seconds * SECOND);
    }
    let missing = group.resolve(PROFILE_D).unwrap_err();
    assert!(matches!(missing, Unmarked::Missing));
    counters.note_refresh(PROFILE_D, &Err(missing), || 7 * SECOND);

    let mut pipeline = Vec::new();
    counters.counters(&mut pipeline);
    let file = SensorCounters::new().status(sensor.name().clone());
    let status = Status {
        agent_version: NameText::from(env!("CARGO_PKG_VERSION")),
        schema_version: SCHEMA_VERSION,
        host_id: HostId::from_bytes([1; 16]),
        boot_id: BootId::from_bytes([2; 16]),
        uptime_ns: 9 * SECOND,
        sensors: List::from_items([file]),
        pipeline: List::from_items(pipeline),
        capabilities: List::default(),
        rule_health: None,
        coverage: None,
    };
    let check = |profile_age| {
        let mut coverage = syte_common::Coverage::default();
        let ages = counters.watch_ages_at(|| status.uptime_ns);
        coverage.observe_with_rechecks(&status, |name| name == "file", None, None, ages);
        let rows = coverage.checks.items();
        let row = |name: &str| rows.iter().find(|r| r.name.as_str() == name).unwrap();
        let profile = row("profile_d");
        assert!(profile.required);
        assert_eq!(profile.state.as_str(), "unavailable");
        assert_eq!(profile.reason.as_str(), "not_watched");
        assert_eq!(profile.last_success_age_s, profile_age);
        assert_eq!(row("ld_so_preload").last_success_age_s, Some(8));
        assert_eq!(row("shell_startup").last_success_age_s, Some(8));
        assert_eq!(row("cron_d").last_success_age_s, Some(7));
        assert_eq!(row("systemd_system").last_success_age_s, Some(6));
    };
    check(Some(5));

    // Sample only the history reset, before publication of the new mark gauge.
    counters.note_refresh(PROFILE_D, &Ok(true), || 9 * SECOND);
    check(None);

    // A missing parent would still give Missing. Neither lookup can reach a mark.
    std::fs::File::create_new(tmp.path().join("profile.d")).unwrap();
    assert!(matches!(
        group.resolve(PROFILE_D),
        Err(Unmarked::Failed(e)) if e.raw_os_error() == Some(libc::ENOTDIR)
    ));
}

#[test]
fn an_unclean_end_clears_coverage_and_raises_health() {
    for clean in [true, false] {
        let (sensor, counters, health) = FileSensor::new(true).unwrap();
        counters.watched[CRON].store(1, Ordering::Relaxed);
        counters.watched[ETC].store(1, Ordering::Relaxed);
        drop(Coverage {
            sensor: &sensor,
            clean,
        });
        assert_eq!(counters.watched[CRON].load(Ordering::Relaxed), 0);
        assert_eq!(counters.watched[ETC].load(Ordering::Relaxed), 0);
        let pending = &health.0.lock().unwrap().1;
        assert_eq!(pending.is_empty(), clean);
    }
}

#[test]
fn unmarked_reasons_are_told_apart() {
    let reason = |errno| Unmarked::from(io::Error::from_raw_os_error(errno));
    assert!(matches!(reason(libc::ENOENT), Unmarked::Missing));
    for errno in [libc::EOPNOTSUPP, libc::EXDEV, libc::ENODEV] {
        assert!(matches!(reason(errno), Unmarked::Unsupported(_)));
    }
    for errno in [libc::ENOTDIR, libc::ELOOP, libc::EACCES, libc::ENOSPC] {
        assert!(matches!(reason(errno), Unmarked::Failed(_)));
    }
}
