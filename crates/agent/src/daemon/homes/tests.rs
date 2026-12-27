use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::test_support::TempDir;

#[test]
fn only_unique_direct_unprivileged_passwd_homes_within_the_cap() {
    let stats = Stats::default();
    let mut entries = String::from(
        "root:x:0:0::/home/root:/bin/sh\n\
         system:x:999:999::/home/system:/bin/sh\n\
         nobody:x:65534:65534::/home/nobody:/bin/sh\n\
         nested:x:1001:1001::/home/<user>/nested:/bin/sh\n\
         other:x:1001:1001::/home/another:/bin/sh\n\
         ..:x:1001:1001::/home/..:/bin/sh\n\
         +nis:x:1001:1001::/home/+nis:/bin/sh\n\
         dup:x:1001:1001::/home/dup:/bin/sh\n\
         dup:x:0:0::/root:/bin/sh\n",
    );
    for i in 0..=MAX_HOMES {
        let uid = 1000 + i;
        entries.push_str(&format!("u{i}:x:{uid}:{uid}::/home/u{i}:/bin/sh\n"));
    }
    let (selected, complete) = users(entries.as_bytes(), &stats);
    assert!(!complete);
    assert!(!selected.iter().any(|home| home.user == "nested"));
    assert_eq!(selected.len(), MAX_HOMES);
    assert_eq!(selected[0].user, "u0");
    assert_eq!(selected[0].uid, 1000);
    assert_eq!(selected[MAX_HOMES - 1].user, "u31");
    assert_eq!(stats.limited.load(Relaxed), 1);
    let (_, complete) = users(b"u0:x:1000:1000::/home/u0:/bin/sh\n", &stats);
    assert!(complete);
}

#[test]
fn unrelated_children_never_enter_the_persistence_path() {
    use Scope::*;
    for scope in [Downloads, Ssh, Shell, Autostart, Units] {
        for bad in ["", ".", "..", "../note", "a/b.desktop", "name\0.desktop"] {
            assert!(!scope.accepts(bad.as_bytes()));
        }
        assert!(!scope.accepts(&[b'a'; 256]));
    }
    assert!(Downloads.accepts(b"report.pdf"));
    assert!(Units.accepts(b"job.timer"));
    assert!(Autostart.accepts(b"job.desktop"));
    assert!(!Autostart.accepts(b"job.desktop.bak"));
    for name in [".profile", ".bashrc", ".bash_profile", ".zshrc"] {
        assert!(Shell.accepts(name.as_bytes()));
        assert!(!Ssh.accepts(name.as_bytes()));
    }
    for name in ["authorized_keys", "authorized_keys2"] {
        assert!(Ssh.accepts(name.as_bytes()));
        assert!(!Shell.accepts(name.as_bytes()));
    }
    for name in [
        "id_rsa",
        "id_ed25519",
        "authorized_keys.bak",
        ".bash_history",
    ] {
        assert!(!Ssh.accepts(name.as_bytes()));
        assert!(!Shell.accepts(name.as_bytes()));
    }
}

#[test]
fn only_complete_destination_records_map_to_file_events() {
    let mut bytes = 4i32.to_ne_bytes().to_vec();
    bytes.extend(libc::IN_MOVED_TO.to_ne_bytes());
    bytes.extend(7u32.to_ne_bytes());
    bytes.extend(16u32.to_ne_bytes());
    bytes.extend_from_slice(b".bashrc");
    bytes.resize(32, 0);
    for n in 0..bytes.len() {
        assert!(record(&mut &bytes[..n]).is_none());
    }
    let (wd, mask, name) = record(&mut bytes.as_slice()).unwrap();
    assert_eq!(wd, 4);
    assert_eq!(name, b".bashrc");
    let file = FileEvent {
        path: PathText::from(".bashrc"),
        id: None,
        meta: None,
    };
    assert_eq!(
        change(mask).unwrap()(file.clone()),
        EventPayload::FileCreate(file.clone())
    );
    assert_eq!(
        change(libc::IN_CLOSE_WRITE).unwrap()(file.clone()),
        EventPayload::FileWriteClose(file)
    );
    for ignored in [
        libc::IN_MOVED_FROM,
        libc::IN_MOVED_TO | libc::IN_ISDIR,
        libc::IN_CREATE,
        libc::IN_ATTRIB,
        libc::IN_Q_OVERFLOW,
        libc::IN_IGNORED,
    ] {
        assert!(change(ignored).is_none());
    }
}

fn home_fixture() -> (TempDir, File, u32) {
    let tmp = TempDir::new("home-slot");
    fs::create_dir(tmp.path().join("home")).unwrap();
    for path in [tmp.path().to_owned(), tmp.path().join("home")] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let root = File::open(tmp.path()).unwrap();
    let uid = root.metadata().unwrap().uid();
    (tmp, root, uid)
}

#[test]
fn only_trusted_local_home_roots_qualify() {
    for magic in [0xef53, 0x9123_683e, 0x5846_5342] {
        assert!(local_filesystem(magic));
    }
    for magic in [0x6573_5546, 0x0187, 0x6969, 0xff53_4d42, 0x0102_1994, 0] {
        assert!(!local_filesystem(magic));
    }
    let (tmp, root, uid) = home_fixture();
    let base = pin_home_root(&root, uid).unwrap();
    assert!(same_mount(&root, &base));
    assert!(same_mount(&base, &pin_home_root(&root, uid).unwrap()));
    assert!(pin_home_root(&root, uid ^ 1).is_err());
    let home = tmp.path().join("home");
    for mode in [0o770, 0o707] {
        fs::set_permissions(&home, fs::Permissions::from_mode(mode)).unwrap();
        assert!(pin_home_root(&root, uid).is_err());
    }
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&home, tmp.path().join("real")).unwrap();
    symlink("real", &home).unwrap();
    assert!(pin_home_root(&root, uid).is_err());
    fs::remove_file(&home).unwrap();
    File::create(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        pin_home_root(&root, uid).unwrap_err().kind(),
        io::ErrorKind::NotADirectory
    );
}

#[test]
fn snapshot_rejects_other_owners_aliases_and_reparented_pins() {
    let (tmp, root, uid) = home_fixture();
    let dir = tmp.path().join("home/<user>/Downloads");
    let path = b"/home/<user>/Downloads/report";
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("report"), b"abc").unwrap();
    let file = pin(&root, &path[1..], OFlags::empty()).unwrap();
    let event = snapshot(&root, uid, path, &file, Some(uid)).unwrap();
    assert_eq!(event.id, Some(FileIdentity::of(&file).unwrap().file_id()));
    assert_eq!(event.meta.unwrap().size, 3);
    assert!(snapshot(&root, uid, path, &file, Some(uid ^ 1)).is_none());
    let moved = tmp.path().join("moved");
    fs::rename(&dir, &moved).unwrap();
    symlink(&moved, &dir).unwrap();
    assert!(snapshot(&root, uid, path, &file, Some(uid)).is_none());
    fs::remove_file(&dir).unwrap();
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("report"), b"abc").unwrap();
    assert!(snapshot(&root, uid, path, &file, Some(uid)).is_none());
    fs::hard_link(moved.join("report"), dir.join("alias")).unwrap();
    let alias = b"/home/<user>/Downloads/alias";
    assert!(snapshot(&root, uid, alias, &file, Some(uid)).is_none());

    // Persistence reports verified metadata only, even for a linked file.
    let ssh = tmp.path().join("home/<user>/.ssh");
    fs::create_dir(&ssh).unwrap();
    fs::hard_link(moved.join("report"), ssh.join("authorized_keys")).unwrap();
    let path = b"/home/<user>/.ssh/authorized_keys";
    let observed = snapshot(&root, uid, path, &file, None).unwrap();
    assert_eq!(observed.id, event.id);
    assert_eq!(observed.path.as_bytes(), path);
}

#[test]
fn sensor_exposes_bounded_coverage_and_loss_counters_without_starting_watches() {
    let (sensor, stats, _health) = sensor(true, true);
    assert_eq!(sensor.name().as_str(), "home");
    let mut counters = Vec::new();
    stats.counters(&mut counters);
    assert_eq!(counters.len(), 11);
    for name in [
        "sensor.home.downloads.watched",
        "sensor.home.persistence.watched",
        "sensor.home.homes.limited",
        "sensor.home.roots.missing",
        "sensor.home.roots.unsupported",
        "sensor.home.passwd.failed",
        "sensor.home.roots.late",
        "sensor.home.roots.expired",
        "sensor.home.lost.overflow",
        "sensor.home.records.rejected",
        "sensor.home.failed",
    ] {
        assert!(
            counters
                .iter()
                .any(|c| c.name.as_str() == name && c.value == 0)
        );
    }
}

#[test]
fn only_complete_rechecks_advance_each_running_home_scope() {
    use Scope::*;
    let stats = Stats::default();
    let home = account(b"user:x:1000:1000::/home/user:/bin/sh").unwrap();
    let stamps = || {
        (
            stats.downloads_checked.load(Acquire),
            stats.persistence_checked.load(Acquire),
        )
    };
    let scopes = [Downloads, Shell, Ssh, Autostart, Units];
    // Model the survivors of identity validation, without opening any watches.
    let mut watches = HashMap::new();
    let mut first = Rechecks::default();
    assert!(!first.any());
    for (wd, scope) in (1..).zip(scopes) {
        assert!(!first.existing(&watches, &home, scope));
        watches.insert(
            wd,
            Watch {
                home: home.clone(),
                scope,
                chain: Vec::new(),
            },
        );
        scope.marked(&stats);
    }
    first.record(&stats, 10);
    assert_eq!(stamps(), (0, 0));

    let refresh = |watches: &HashMap<i32, Watch>, now| {
        let mut pass = Rechecks::default();
        for scope in scopes {
            pass.existing(watches, &home, scope);
        }
        pass.record(&stats, now);
    };
    refresh(&watches, 20);
    assert_eq!(stamps(), (20, 20));
    let other = account(b"other:x:1001:1001::/home/other:/bin/sh").unwrap();
    let mut partial = Rechecks::default();
    assert!(!partial.existing(&watches, &other, Downloads));
    assert!(partial.existing(&watches, &home, Downloads));
    partial.record(&stats, 25);
    assert_eq!(stamps(), (20, 20));

    let ssh = watches.remove(&3).unwrap();
    refresh(&watches, 30);
    assert_eq!(stamps(), (30, 20));
    watches.insert(6, ssh);
    Ssh.marked(&stats);
    assert_eq!(stamps(), (30, 0));
    watches.get_mut(&1).unwrap().home.uid += 1;
    refresh(&watches, 40);
    assert_eq!(stamps(), (30, 40));
    Downloads.marked(&stats);
    assert_eq!(stamps(), (0, 40));

    // A reload request cannot start a scope absent from the running sensor.
    let restarted = Stats::default();
    let mut downloads_only = Rechecks::default();
    watches.get_mut(&1).unwrap().home = home.clone();
    assert!(downloads_only.existing(&watches, &home, Downloads));
    downloads_only.record(&restarted, 50);
    assert_eq!(restarted.downloads_checked.load(Acquire), 50);
    assert_eq!(restarted.persistence_checked.load(Acquire), 0);
}

#[test]
fn passwd_loss_invalidates_once_and_schedules_a_bounded_early_retry() {
    let tmp = TempDir::new("home-accounts");
    let root = File::open(tmp.path()).unwrap();
    let etc = tmp.path().join("etc");
    fs::create_dir(&etc).unwrap();
    let entry = etc.join("passwd");
    fs::write(&entry, b"user:x:1000:1000::/home/user:/bin/sh\n").unwrap();
    let file = File::open(&entry).unwrap();
    let stats = Stats::default();
    let mut group = Group {
        gaps: Gaps::default(),
        fd: root.try_clone().unwrap().into(),
        root,
        watches: HashMap::new(),
        accounts: Some(Accounts {
            id: FileIdentity::of(&file).unwrap(),
            _pin: file,
            homes: vec![account(b"user:x:1000:1000::/home/user:/bin/sh").unwrap()],
            complete: true,
        }),
    };
    stats.downloads_checked.store(11, Release);
    assert!(!group.refresh_due(PASSWD_RETRY));
    fs::rename(entry, etc.join("old")).unwrap();
    assert!(!group.validate_accounts(&stats).unwrap());
    assert!(group.accounts.is_none());
    assert!(!group.validate_accounts(&stats).unwrap());
    assert_eq!(stats.passwd.load(Relaxed), 1);
    assert_eq!(stats.downloads_checked.load(Acquire), 11);
    assert!(!group.refresh_due(Duration::ZERO));
    assert!(group.refresh_due(PASSWD_RETRY));
}

#[test]
fn failed_reload_alerts_once_after_retry_and_rearms_on_recovery() {
    let mut gaps = Gaps::default();
    let empty = HashMap::new();
    assert!(!gaps.load_failed(true));
    assert!(!gaps.refreshed(&[], &empty));
    assert!(!gaps.load_failed(true));
    assert!(gaps.load_failed(true));
    assert!(!gaps.load_failed(true));
    assert!(!gaps.refreshed(&[], &empty));
    assert!(!gaps.load_failed(true));
    assert!(gaps.load_failed(true));
    assert!(Gaps::default().load_failed(false));
}

#[test]
fn only_unrestored_established_watches_raise_a_gap() {
    let home = account(b"user:x:1000:1000::/home/user:/bin/sh").unwrap();
    let homes = std::slice::from_ref(&home);
    let mut gaps = Gaps::default();
    let mut watches = HashMap::new();
    assert!(!gaps.refreshed(homes, &watches));
    gaps.note_loss(home.clone(), Scope::Ssh);
    watches.insert(
        1,
        Watch {
            home: home.clone(),
            scope: Scope::Ssh,
            chain: Vec::new(),
        },
    );
    assert!(!gaps.refreshed(homes, &watches));
    assert!(gaps.lost.is_empty());
    gaps.note_loss(home.clone(), Scope::Downloads);
    assert!(gaps.refreshed(homes, &watches));
    assert!(!gaps.refreshed(homes, &watches));
    assert!(!gaps.refreshed(&[], &watches));
    assert!(gaps.lost.is_empty());
}

#[test]
fn unsupported_root_does_not_mask_other_losses_or_passwd_failure() {
    let homes = [
        account(b"first:x:1000:1000::/home/first:/bin/sh").unwrap(),
        account(b"second:x:1001:1001::/home/second:/bin/sh").unwrap(),
    ];
    let mut gaps = Gaps::default();
    let mut watches = HashMap::new();
    gaps.note_loss(homes[0].clone(), Scope::Ssh);
    assert!(gaps.refreshed(&homes, &watches));
    gaps.note_loss(homes[0].clone(), Scope::Ssh);
    assert!(!gaps.refreshed(&homes, &watches));

    gaps.note_loss(homes[0].clone(), Scope::Downloads);
    assert!(gaps.refreshed(&homes, &watches));
    gaps.note_loss(homes[1].clone(), Scope::Ssh);
    assert!(gaps.refreshed(&homes, &watches));
    assert!(!gaps.refreshed(&homes, &watches));
    assert!(!gaps.load_failed(true));
    assert!(gaps.load_failed(true));
    assert!(!gaps.load_failed(true));

    watches.insert(
        1,
        Watch {
            home: homes[1].clone(),
            scope: Scope::Ssh,
            chain: Vec::new(),
        },
    );
    assert!(!gaps.refreshed(&homes, &watches));
    assert_eq!(gaps.lost.len(), 2);
    watches.clear();
    gaps.note_loss(homes[0].clone(), Scope::Ssh);
    assert!(!gaps.refreshed(&homes, &watches));
    gaps.note_loss(homes[1].clone(), Scope::Ssh);
    assert!(gaps.refreshed(&homes, &watches));
    assert!(!gaps.load_failed(true));
    assert!(gaps.load_failed(true));
    assert!(!gaps.refreshed(&[], &watches));
    assert!(gaps.lost.is_empty());
}

#[test]
fn overflow_and_abnormal_exit_are_visible_without_emitting_a_file() {
    use syte_common::{EventSink, SendError, SensorCounters, StopSignal};

    struct Sink;
    impl EventSink for Sink {
        fn try_send(&self, _: SensorEvent) -> Result<(), SendError> {
            Err(SendError::Closed)
        }
    }

    let tmp = TempDir::new("home-loss");
    let root = File::open(tmp.path()).unwrap();
    let mut group = Group {
        gaps: Gaps::default(),
        fd: root.try_clone().unwrap().into(),
        root,
        watches: HashMap::new(),
        accounts: None,
    };
    let stats = Stats::default();
    stats.downloads.store(2, Relaxed);
    stats.persistence.store(3, Relaxed);
    let counters = SensorCounters::new();
    let stop = StopSignal::new();
    let ctx = SensorContext::new(&Sink, &counters, &stop);
    let mut bytes = (-1i32).to_ne_bytes().to_vec();
    bytes.extend(libc::IN_Q_OVERFLOW.to_ne_bytes());
    bytes.resize(16, 0);
    let health = FileHealth::default();
    assert!(group.deliver(&bytes, &stats, &health, ctx).unwrap());
    assert_eq!(stats.overflow.load(Relaxed), 1);
    assert_eq!(counters.status(Ident::new("home").unwrap()).filtered, 1);
    drop(Coverage {
        stats: &stats,
        health: &health,
        clean: false,
    });
    assert_eq!(stats.downloads.load(Relaxed), 0);
    assert_eq!(stats.persistence.load(Relaxed), 0);
    assert_eq!(stats.failed.load(Relaxed), 1);
}
