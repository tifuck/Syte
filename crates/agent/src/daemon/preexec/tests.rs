use syte_common::Config;
use syte_trusted_files::config_file::Origin;

use super::*;

fn controller() -> Controller {
    let output = ScanAlerts {
        inbox: Arc::default(),
        wake: Box::new(|| {}),
    };
    Controller::new(None, output, false)
}

#[test]
fn selection_in_off_or_audit_is_not_arming() {
    let mut controller = controller();
    for mode in ["off", "audit"] {
        let text = format!("[response]\nmode = '{mode}'\npre_exec_list = 'local-test'\n");
        let config = Config::from_toml_str(&text).unwrap();
        let rules = Rules::empty();
        assert!(!eligible(config.response(), &rules));
        controller.configure(&Arc::new(ConfigState::new(config, Origin::File, rules)));
        assert_eq!(controller.stats.configured.load(Ordering::Relaxed), 1);
        assert_eq!(controller.stats.armed.load(Ordering::Relaxed), 0);
        assert!(controller.worker.is_none() && controller.attached.is_none());
    }
    controller.note_configured(false);
    assert_eq!(controller.stats.configured.load(Ordering::Relaxed), 0);
}

#[test]
fn protect_requires_a_healthy_pack_and_selected_local_high_confidence_digest() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use sha2::Digest;
    use syte_common::Sha256;

    let tmp = crate::test_support::TempDir::new("preexec-policy");
    let root = tmp.path();
    for name in [
        "pack",
        "pack/behavior",
        "pack/behavior/execution",
        "rules.d",
    ] {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let put = |name: &str, text: &str| {
        let file = root.join(name);
        fs::write(&file, text).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let rule = "format: 1\nid: LNX-EXEC-0001\ntitle: T\ndescription: D\n\
                false_positives: [none known]\n\
                severity: low\nconfidence: low\nevent: process.exec\n";
    let digest = Sha256::from_bytes(sha2::Sha256::digest(rule).into());
    put("pack/behavior/execution/LNX-EXEC-0001.yaml", rule);
    put(
        "pack/pack.manifest",
        &format!(
            "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
             #created: 2026-12-13\n#format_behavior: 1\n\n\
             {digest} {} behavior/execution/LNX-EXEC-0001.yaml\n",
            rule.len()
        ),
    );
    put("passwd", "root:x:0:0::/root:/bin/sh\n");
    for (id, confidence, byte) in [
        ("local-test", "high", 7),
        ("local-medium", "medium", 8),
        ("local-z", "high", 7), // Shadowed by local-test in path order.
    ] {
        let hash = Sha256::from_bytes([byte; 32]);
        put(
            &format!("rules.d/{id}.ioc.txt"),
            &format!(
                "#ioc-list 1\n#type: sha256\n#id: {id}\n#source: in-house\n\
                 #license: MIT OR Apache-2.0\n#severity: high\n#confidence: {confidence}\n{hash}\n"
            ),
        );
    }
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {:?}\nlocal_dir = {:?}\n\
         [response]\nmode = 'protect'\npre_exec_list = 'local-test'\n",
        root.join("pack"),
        root.join("rules.d")
    ))
    .unwrap();
    let load = || crate::rules::load(&config, None, &root.join("passwd")).unwrap();
    let policy = config.response();
    let healthy = load();
    assert!(eligible(policy, &healthy));
    assert_eq!(healthy.ioc().lists().len(), 3);
    assert!(healthy.ioc().has_sha256_for("local-medium"));
    for id in ["local-medium", "local-z", "local-missing"] {
        let mut other = policy.clone();
        other.pre_exec_list = id.into();
        assert!(!eligible(&other, &healthy), "{id}");
    }

    put("rules.d/bad.ioc.txt", "#ioc-list 1\n#type: sha256\n");
    let skipped = load();
    assert_eq!(skipped.ioc_local_skipped(), 1);
    assert!(skipped.ioc().has_sha256_for("local-test"));
    assert!(!eligible(policy, &skipped));

    fs::remove_file(root.join("rules.d/bad.ioc.txt")).unwrap();
    put("pack/pack.manifest", "invalid\n");
    let refused = load();
    assert!(refused.pack_refused());
    assert!(!refused.has_skipped_local());
    assert!(refused.ioc().has_sha256_for("local-test"));
    assert!(!eligible(policy, &refused));
}

#[test]
fn deadline_beats_a_queued_result_even_across_suspend() {
    let stats = Stats::default();
    let start = Deadline {
        awake: Instant::now(),
        boot: Duration::from_secs(10),
    };
    let end = start.after(TICK);
    let resumed = Deadline {
        boot: end.boot,
        ..start
    };
    let (send, reply) = sync_channel(1);
    send.try_send(Some(true)).unwrap();
    assert_eq!(poll(&reply, end, resumed, &stats), Ok(None));
    assert_eq!(poll(&reply, end, end, &stats), Ok(None));
    assert_eq!(stats.timed_out.load(Ordering::Relaxed), 2);
    assert_eq!(reply.try_recv(), Ok(Some(true)));
    assert_eq!(start.after(Duration::ZERO).remaining(start), Duration::ZERO);
}

#[test]
fn stalled_worker_neither_queues_another_job_nor_reuses_late_results() {
    let (send, worker) = sync_channel(0);
    // A busy worker has no receiver parked at the rendezvous.
    assert!(!submit(&send, 1).unwrap());
    assert_eq!(worker.try_recv(), Err(TryRecvError::Empty));
    drop(worker);
    assert!(submit(&send, 2).is_err());

    let stats = Stats::default();
    let start = Deadline {
        awake: Instant::now(),
        boot: Duration::ZERO,
    };
    let end = start.after(TICK);
    let (late, reply) = sync_channel(1);
    assert_eq!(poll(&reply, end, start, &stats), Err(TryRecvError::Empty));
    assert_eq!(poll(&reply, end, end, &stats), Ok(None));
    drop(reply);
    assert!(late.try_send(Some(true)).is_err());
    let (next, reply) = sync_channel(1);
    next.try_send(Some(false)).unwrap();
    assert_eq!(poll(&reply, end, start, &stats), Ok(Some(false)));
}

#[test]
fn disarm_requires_thread_exit_even_before_armed_is_set() {
    let mut controller = controller();
    assert!(controller.disarm());
    let stop = Arc::new(AtomicBool::new(false));
    let (release, held) = sync_channel(1);
    controller.attached = Some(Attached {
        stop: stop.clone(),
        thread: thread::spawn(move || {
            let _ = held.recv();
        }),
    });
    assert!(!controller.disarm());
    assert!(stop.load(Ordering::Acquire));
    assert!(controller.attached.is_some());
    release.send(()).unwrap();
    assert!(controller.disarm());
    assert!(controller.attached.is_none());
}
