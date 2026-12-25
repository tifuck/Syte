use std::sync::Mutex;

use syte_common::{EventSink, SendError, SensorCounters, StopSignal};

use super::*;

const SYSTEMD: usize = 1;
const CRON: usize = 2;
const SYSTEM: usize = 3;

fn id(n: u8) -> DirId {
    DirId {
        fsid: fsid(7, 9),
        handle_type: 1,
        handle: vec![n; 8],
    }
}

/// Every directory marked; its handle is its index.
fn ids() -> Ids {
    [Some(id(0)), Some(id(1)), Some(id(2)), Some(id(3))]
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
    // A watched parent is a known source too.
    let from_etc = outcome(&renamed(Some((ETC, "job")), Some((SYSTEM, "a.service"))));
    assert_eq!(
        from_etc.payloads,
        to("/etc/systemd/system/a.service", "/etc/job")
    );
    // A move between a root and the exact entry covers both watches.
    let preload = Some((ETC, "ld.so.preload"));
    let job = Some((CRON, "job"));
    for (old, new, from, dest) in [
        (preload, job, "/etc/ld.so.preload", "/etc/cron.d/job"),
        (job, preload, "/etc/cron.d/job", "/etc/ld.so.preload"),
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
fn a_changed_root_name_resolves_again_and_directories_give_no_events() {
    for mask in [libc::FAN_CREATE | libc::FAN_ONDIR, libc::FAN_DELETE] {
        for (dir, name, refresh) in [
            (ETC, "cron.d", true),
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
    let (sensor, counters, health) = FileSensor::new().unwrap();
    let mut group = group();
    let (sink, own, stop) = (Sink::default(), SensorCounters::new(), StopSignal::new());
    let ctx = SensorContext::new(&sink, &own, &stop);
    let mut bytes = named(libc::FAN_CREATE, CRON, "a");
    bytes.extend(named(libc::FAN_CREATE, 99, "b"));
    bytes.extend(named(libc::FAN_CLOSE_WRITE, ETC, "unrelated"));
    bytes.extend(renamed(None, Some((CRON, "c"))));
    assert!(sensor.deliver(&bytes, &mut group, ctx).unwrap());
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
    assert!(!sensor.deliver(&more, &mut group, ctx).unwrap());
    let status = own.status(sensor.name().clone());
    assert_eq!(
        (status.seen, status.filtered, status.sent, status.dropped),
        (5, 2, 2, 1)
    );
    counters.watched[ETC].store(1, Ordering::Relaxed);
    let mut out = Vec::new();
    counters.counters(&mut out);
    assert_eq!(out.len(), 12);
    for (name, value) in [
        ("cron_d.watched", 0),
        ("ld_so_preload.watched", 1),
        ("records.unmatched", 1),
        ("renames.source_unknown", 1),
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

#[test]
fn an_unclean_end_clears_coverage_and_raises_health() {
    for clean in [true, false] {
        let (sensor, counters, health) = FileSensor::new().unwrap();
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
