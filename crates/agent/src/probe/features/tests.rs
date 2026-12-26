use std::fs;

use super::*;
use crate::test_support::TempDir;

/// A fake `/proc`, `/sys` and `/run` with what a current systemd host has.
fn host_tree(name: &str) -> TempDir {
    let tmp = TempDir::new(name);
    let kernel = tmp.path().join("proc/sys/kernel");
    fs::create_dir_all(&kernel).unwrap();
    fs::write(kernel.join("osrelease"), "5.14.0-1.el9.x86_64\n").unwrap();
    let sys = tmp.path().join("sys");
    fs::create_dir_all(sys.join("kernel/btf")).unwrap();
    fs::write(sys.join("kernel/btf/vmlinux"), b"\x9f\xeb\x01\x00").unwrap();
    fs::create_dir_all(sys.join("kernel/security")).unwrap();
    fs::write(
        sys.join("kernel/security/lsm"),
        "lockdown,capability,landlock,yama,apparmor,bpf,ima,evm",
    )
    .unwrap();
    fs::create_dir_all(sys.join("fs/cgroup")).unwrap();
    fs::write(
        sys.join("fs/cgroup/cgroup.controllers"),
        "cpu io memory pids\n",
    )
    .unwrap();
    fs::create_dir_all(tmp.path().join("run/systemd/system")).unwrap();
    tmp
}

fn probe(tmp: &TempDir) -> Features {
    Features::probe(
        &tmp.path().join("proc"),
        &tmp.path().join("sys"),
        &tmp.path().join("run"),
        false,
    )
}

fn is_missing(probed: &Probed) -> bool {
    matches!(probed, Probed::Missing(_))
}

fn is_unknown(probed: &Probed) -> bool {
    matches!(probed, Probed::Unknown(_))
}

#[test]
fn a_complete_tree_has_every_file_feature() {
    let tmp = host_tree("features-full");
    let found = probe(&tmp);
    for probed in [
        &found.btf,
        &found.bpf_lsm,
        &found.cgroup_v2,
        &found.systemd,
        &found.kernel_version_floor,
    ] {
        assert_eq!(probed, &Probed::Available, "{found:?}");
        assert_eq!(probed.detail(), None);
    }
    // The system call probes never run unprivileged.
    for probed in [
        &found.ring_buffer,
        &found.fanotify,
        &found.fanotify_permission,
        &found.fanotify_mark_ignore,
        &found.fanotify_mark_evictable,
        &found.fanotify_report_target_fid,
    ] {
        assert_eq!(probed, &Probed::Unknown("needs root".to_owned()));
        assert_eq!(
            probed.detail().as_deref(),
            Some("not determined: needs root")
        );
    }
    assert!(
        found
            .missing(&[BTF_CAPABILITY, RING_BUFFER_CAPABILITY])
            .is_empty()
    );
}

#[test]
fn absent_files_are_missing_only_in_a_usable_directory() {
    let tmp = host_tree("features-absent");
    let sys = tmp.path().join("sys");
    fs::remove_file(sys.join("kernel/btf/vmlinux")).unwrap();
    fs::remove_file(sys.join("fs/cgroup/cgroup.controllers")).unwrap();
    fs::remove_dir(tmp.path().join("run/systemd/system")).unwrap();
    let found = probe(&tmp);
    assert!(is_missing(&found.btf), "{found:?}");
    assert!(is_missing(&found.cgroup_v2), "{found:?}");
    assert!(is_missing(&found.systemd), "{found:?}");
    let missing = found.missing(&[BTF_CAPABILITY, RING_BUFFER_CAPABILITY]);
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].starts_with("kernel.btf: no "), "{missing:?}");
    assert!(found.missing(&[SYSTEMD_CAPABILITY]).len() == 1);
    assert!(found.missing(&[]).is_empty());

    // Nothing mounted: unknown, never missing.
    let empty = TempDir::new("features-empty");
    let found = probe(&empty);
    for (name, probed) in found.entries() {
        assert!(is_unknown(probed), "{name}: {probed:?}");
    }
    assert!(
        found
            .missing(&[BTF_CAPABILITY, RING_BUFFER_CAPABILITY])
            .is_empty()
    );
}

#[test]
fn the_wrong_file_type_is_unknown() {
    let tmp = host_tree("features-types");
    let sys = tmp.path().join("sys");
    fs::remove_file(sys.join("kernel/btf/vmlinux")).unwrap();
    fs::create_dir(sys.join("kernel/btf/vmlinux")).unwrap();
    let run = tmp.path().join("run");
    fs::remove_dir(run.join("systemd/system")).unwrap();
    fs::write(run.join("systemd/system"), "").unwrap();
    let found = probe(&tmp);
    assert!(is_unknown(&found.btf), "{found:?}");
    assert!(is_unknown(&found.systemd), "{found:?}");
}

#[test]
fn the_bpf_lsm_must_be_listed_by_its_exact_name() {
    let tmp = host_tree("features-lsm");
    let lsm = tmp.path().join("sys/kernel/security/lsm");
    for (list, available) in [
        ("bpf", true),
        ("capability,bpf\n", true),
        ("bpf,landlock", true),
        ("lockdown,capability,yama,apparmor", false),
        ("capability,bpfx,xbpf", false),
        ("", false),
    ] {
        fs::write(&lsm, list).unwrap();
        let found = probe(&tmp).bpf_lsm;
        assert_eq!(found.is_available(), available, "{list:?}: {found:?}");
        assert!(available || is_missing(&found), "{list:?}: {found:?}");
    }
    let long = format!("bpf,{}", "x".repeat(4096));
    fs::write(&lsm, long).unwrap();
    assert!(is_unknown(&probe(&tmp).bpf_lsm));
    fs::remove_file(&lsm).unwrap();
    assert!(is_unknown(&probe(&tmp).bpf_lsm));
}

#[test]
fn release_floor_is_numeric_and_independent_of_backports() {
    let tmp = host_tree("features-release");
    let root = tmp.path().join("proc");
    let path = root.join("sys/kernel/osrelease");
    for release in ["5.14", "5.100.1+", "6.0.0-rc1\n"] {
        fs::write(&path, release).unwrap();
        assert_eq!(kernel_version_floor(&root), Probed::Available, "{release}");
    }
    for release in ["4.19.0", "5.9.1", "5.13.99-vendor"] {
        fs::write(&path, release).unwrap();
        assert!(is_missing(&kernel_version_floor(&root)), "{release}");
    }
    let long = format!("6.1.0-{}", "x".repeat(64));
    for release in ["", "6", "5.x", "5.14junk", "6.1.0\n5.1.0", &long] {
        fs::write(&path, release).unwrap();
        assert!(is_unknown(&kernel_version_floor(&root)), "{release}");
    }
}

#[test]
fn remove_only_checks_require_mask_validation_and_an_absent_mark() {
    let os = io::Error::from_raw_os_error;
    let check = |errno| {
        check_remove(libc::FAN_OPEN_PERM, |mask| {
            Err(os(if mask == 0 { libc::EINVAL } else { errno }))
        })
    };
    assert_eq!(check(libc::ENOENT), Probed::Available);
    for errno in [libc::EPERM, libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP] {
        let result = check(errno);
        assert!(is_unknown(&result), "{result:?}");
        assert!(result.detail().unwrap().contains(&os(errno).to_string()));
    }
    // A filter returning ENOENT indiscriminately must not pass the probe.
    let blanket = check_remove(libc::FAN_OPEN, |_| Err(os(libc::ENOENT)));
    assert!(is_unknown(&blanket));
    assert!(is_unknown(&check_remove(libc::FAN_OPEN, |_| Ok(()))));
}

#[test]
fn system_call_answers_are_classified() {
    let os = io::Error::from_raw_os_error;
    assert_eq!(ring_buffer(Ok(true)), Probed::Available);
    assert!(is_missing(&ring_buffer(Ok(false))));
    assert!(is_missing(&ring_buffer(Err(os(libc::ENOSYS)))));
    for errno in [libc::EPERM, libc::ENOMEM, libc::EINVAL] {
        assert!(is_unknown(&ring_buffer(Err(os(errno)))), "{errno}");
    }
    assert_eq!(fanotify(Ok(())), Probed::Available);
    assert!(is_missing(&fanotify(Err(os(libc::ENOSYS)))));
    for errno in [libc::EPERM, libc::EMFILE, libc::EINVAL] {
        assert!(is_unknown(&fanotify(Err(os(errno)))), "{errno}");
    }
}
