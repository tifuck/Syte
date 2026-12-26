use std::fs;

use super::*;
use crate::test_support::TempDir;

const ANCHOR: NsFile = NsFile::Nsfs { ino: 0xEFFF_FFF8 };

#[test]
fn the_initial_inodes_are_the_kernel_constants() {
    assert_eq!(PID_NS_INIT_INO, 4_026_531_836);
    assert_eq!(TIME_NS_INIT_INO, 4_026_531_834);
    const {
        assert!(PID_NS_INIT_INO < DYNAMIC_FIRST_INO);
        assert!(TIME_NS_INIT_INO < DYNAMIC_FIRST_INO);
    }
}

#[test]
fn the_initial_inode_is_initial_and_a_dynamic_one_is_not() {
    for init in [PID_NS_INIT_INO, TIME_NS_INIT_INO] {
        let state = classify(&ANCHOR, &NsFile::Nsfs { ino: init }, init);
        assert_eq!(state, NsState::Initial);
        assert!(state.is_initial());
        for ino in [DYNAMIC_FIRST_INO, 4_026_532_900, u64::from(u32::MAX)] {
            let state = classify(&ANCHOR, &NsFile::Nsfs { ino }, init);
            assert_eq!(state, NsState::NonInitial { ino });
            assert!(!state.is_initial());
        }
    }
}

#[test]
fn another_types_initial_inode_is_unknown() {
    // The time namespace's initial inode read as the pid file, and an
    // inode below the dynamic range: neither proves anything.
    for ino in [TIME_NS_INIT_INO, 0xEFFF_FFF9, 1, 0] {
        let state = classify(&ANCHOR, &NsFile::Nsfs { ino }, PID_NS_INIT_INO);
        assert!(matches!(state, NsState::Unknown(_)), "{ino}: {state}");
        assert!(!state.is_initial());
    }
}

#[test]
fn a_missing_time_file_is_not_built_only_with_a_working_directory() {
    // CONFIG_TIME_NS=n: the directory works (mnt on nsfs), time is absent.
    assert_eq!(
        classify(&ANCHOR, &NsFile::Missing, TIME_NS_INIT_INO),
        NsState::NotBuilt
    );
    assert!(NsState::NotBuilt.is_initial());
    // /proc not mounted, or /proc/self not resolvable: everything missing.
    for anchor in [
        NsFile::Missing,
        NsFile::Unreadable("permission denied".to_owned()),
        NsFile::OtherFs { magic: 0x0102_1994 },
    ] {
        let state = classify(&anchor, &NsFile::Missing, TIME_NS_INIT_INO);
        assert!(matches!(state, NsState::Unknown(_)), "{anchor:?}: {state}");
        assert!(!state.is_initial());
    }
}

#[test]
fn a_missing_pid_file_is_not_built_only_with_a_working_directory() {
    // CONFIG_PID_NS=n (not on the ADR-0011 matrix): only the initial pid
    // namespace exists.
    assert_eq!(
        classify(&ANCHOR, &NsFile::Missing, PID_NS_INIT_INO),
        NsState::NotBuilt
    );
    for anchor in [
        NsFile::Missing,
        NsFile::Unreadable("permission denied".to_owned()),
        NsFile::OtherFs { magic: 0x9fa0 },
    ] {
        let state = classify(&anchor, &NsFile::Missing, PID_NS_INIT_INO);
        assert!(matches!(state, NsState::Unknown(_)), "{anchor:?}: {state}");
        assert!(!state.is_initial());
    }
}

#[test]
fn unreadable_and_foreign_files_are_unknown() {
    for file in [
        NsFile::Unreadable("/proc/self/ns/pid: Permission denied".to_owned()),
        NsFile::OtherFs { magic: 0x0102_1994 },
        NsFile::OtherFs { magic: 0x9fa0 },
    ] {
        let state = classify(&ANCHOR, &file, PID_NS_INIT_INO);
        assert!(matches!(state, NsState::Unknown(_)), "{file:?}: {state}");
        assert!(!state.is_initial());
    }
}

#[test]
fn readiness_needs_both_namespaces() {
    let unknown = || NsState::Unknown("x".to_owned());
    let other = NsState::NonInitial { ino: 4_026_532_900 };
    let cases = [
        (NsState::Initial, NsState::Initial, true),
        (NsState::Initial, NsState::NotBuilt, true),
        (NsState::Initial, other.clone(), false),
        (NsState::Initial, unknown(), false),
        (other.clone(), NsState::Initial, false),
        (unknown(), NsState::NotBuilt, false),
    ];
    for (pid, time, ready) in cases {
        let ns = Namespaces { pid, time };
        assert_eq!(ns.is_initial(), ready, "{ns:?}");
    }
}

#[test]
fn capabilities_are_available_only_for_initial_namespaces() {
    let caps = |pid, time| {
        Namespaces { pid, time }
            .capabilities()
            .into_iter()
            .map(|c| (c.name.as_str().to_owned(), c.available))
            .collect::<Vec<_>>()
    };
    let expect = |pid, time| {
        vec![
            (PID_NS_CAPABILITY.to_owned(), pid),
            (TIME_NS_CAPABILITY.to_owned(), time),
        ]
    };
    assert_eq!(
        caps(NsState::Initial, NsState::NotBuilt),
        expect(true, true)
    );
    let other = NsState::NonInitial { ino: 4_026_532_900 };
    assert_eq!(caps(other.clone(), NsState::Initial), expect(false, true));
    let unknown = NsState::Unknown("x".to_owned());
    assert_eq!(caps(NsState::Initial, unknown.clone()), expect(true, false));
    assert_eq!(caps(unknown, other), expect(false, false));
}

#[test]
fn the_startup_probe_of_an_unusable_proc_is_not_initial() {
    let empty = TempDir::new("probe-startup");
    let found = startup(empty.path(), empty.path(), empty.path(), false);
    assert!(!found.namespaces.is_initial(), "{found:?}");
    let caps = found.capabilities(&[]);
    assert_eq!(caps.len(), 13);
    for c in &caps {
        assert!(!c.available && !c.required, "{c:?}");
        assert!(c.detail.is_some(), "{c:?}");
    }
}

#[test]
fn host_capabilities_mark_requirements_and_say_why() {
    use features::{BTF_CAPABILITY, Probed, RING_BUFFER_CAPABILITY};
    let mut host = Host {
        namespaces: Namespaces {
            pid: NsState::NonInitial { ino: 4_026_532_900 },
            time: NsState::NotBuilt,
        },
        features: Features::all_available(),
    };
    host.features.btf = Probed::Missing("no vmlinux".to_owned());
    host.features.ring_buffer = Probed::Unknown("needs root".to_owned());
    let caps = host.capabilities(&[PID_NS_CAPABILITY, BTF_CAPABILITY]);
    let listed: Vec<_> = caps
        .iter()
        .map(|c| {
            (
                c.name.as_str(),
                c.available,
                c.required,
                c.detail.as_ref().map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                PID_NS_CAPABILITY,
                false,
                true,
                Some("not the initial namespace (inode 4026532900)".to_owned())
            ),
            (TIME_NS_CAPABILITY, true, false, None),
            (BTF_CAPABILITY, false, true, Some("no vmlinux".to_owned())),
            (
                RING_BUFFER_CAPABILITY,
                false,
                false,
                Some("not determined: needs root".to_owned())
            ),
            ("bpf.lsm", true, false, None),
            ("cgroup.v2", true, false, None),
            ("fanotify", true, false, None),
            ("systemd", true, false, None),
            ("kernel.version_floor", true, false, None),
            ("fanotify.permission", true, false, None),
            ("fanotify.mark_ignore", true, false, None),
            ("fanotify.mark_evictable", true, false, None),
            ("fanotify.report_target_fid", true, false, None),
        ]
    );
}

#[test]
fn a_fake_proc_tree_is_never_trusted() {
    let tmp = TempDir::new("probe-fake");
    let ns = tmp.path().join("self").join("ns");
    fs::create_dir_all(&ns).unwrap();
    for name in ["mnt", "pid", "time"] {
        fs::write(ns.join(name), "pid:[4026531836]\n").unwrap();
    }
    let read = namespaces(tmp.path());
    assert!(matches!(read.pid, NsState::Unknown(_)), "{read:?}");
    assert!(matches!(read.time, NsState::Unknown(_)), "{read:?}");
    assert!(!read.is_initial());

    let empty = TempDir::new("probe-empty");
    let read = namespaces(empty.path());
    assert!(matches!(read.pid, NsState::Unknown(_)), "{read:?}");
    assert!(matches!(read.time, NsState::Unknown(_)), "{read:?}");
    assert_eq!(read_ns_file(&empty.path().join("absent")), NsFile::Missing);
}

#[test]
fn the_test_processs_own_files_are_read_from_nsfs() {
    // The test may run in a container: only the reading is checked, not
    // which namespaces it shows.
    let dir = Path::new("/proc/self/ns");
    for name in ["mnt", "pid"] {
        let read = read_ns_file(&dir.join(name));
        let NsFile::Nsfs { ino } = read else {
            panic!("{name}: {read:?}");
        };
        assert_eq!(ino, fs::metadata(dir.join(name)).unwrap().ino(), "{name}");
    }
    let read = namespaces(Path::new("/proc"));
    assert!(!matches!(read.pid, NsState::Unknown(_)), "{read:?}");
    assert!(!matches!(read.time, NsState::Unknown(_)), "{read:?}");
    if read.pid == NsState::Initial {
        assert_eq!(
            fs::metadata(dir.join("pid")).unwrap().ino(),
            PID_NS_INIT_INO
        );
    }
}
