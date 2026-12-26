//! `net.remote.ioc` from list files to stored alerts, across reloads.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use sha2::Digest;
use syte_common::{
    BootId, Config, Connection, EventPayload, EventStamper, HostId, Priority, ProcessKey,
    ProcessRef, Protocol, Sha256,
};
use syte_engine::process_tree::ProcessTree;
use syte_store::{AlertQuery, Store};
use syte_trusted_files::config_file::Origin;

use crate::alerts::{AlertService, HealthFlags, KEEP_ALL, LiveRules};
use crate::reload::{ConfigState, Outcome, reload};
use crate::rules::load;
use crate::stage::Consumer;
use crate::test_support::{TempDir, WAIT, event};

const RULE: &str = "format: 1
id: LOCAL-IOC
title: T
description: D
false_positives: [none known]
severity: high
confidence: high
event: [net.connect, net.accept]
match:
  net.remote.ioc: true
";

fn mkdir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

fn put(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn list(id: &str, net: &str) -> String {
    format!(
        "#ioc-list 1\n#type: ip\n#id: {id}\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{net}\n"
    )
}

/// A pack at `version` whose only content is an IP list with `net`.
fn put_pack(root: &Path, version: u64, net: &str) {
    let text = list("pack-net", net);
    let digest = Sha256::from_bytes(sha2::Sha256::digest(&text).into());
    put(&root.join("ioc/pack-net.ioc.txt"), &text);
    put(
        &root.join("pack.manifest"),
        &format!(
            "#pack-manifest 1\n#pack: default\n#version: {version}\n#min_agent: 0.0.0\n\
             #created: 2026-12-13\n#format_ioc: 1\n\n{digest} {} ioc/pack-net.ioc.txt\n",
            text.len()
        ),
    );
}

#[test]
fn live_ioc_peers_raise_alerts_from_the_active_generation_only() {
    let tmp = TempDir::new("live-ioc");
    let root = tmp.path();
    let (pack, local, passwd) = (root.join("pack"), root.join("rules.d"), root.join("passwd"));
    for dir in [&pack, &pack.join("ioc"), &local] {
        mkdir(dir);
    }
    put(&passwd, "root:x:0:0::/root:/bin/sh\n");
    put(&local.join("a.rules.yaml"), RULE);
    put_pack(&pack, 1, "192.0.2.0/24");
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {pack:?}\nlocal_dir = {local:?}\n"
    ))
    .unwrap();
    let rules = load(&config, None, &passwd).unwrap();
    assert!(!rules.pack_refused());
    assert_eq!(rules.local_skipped(), 0);
    let state = Arc::new(ConfigState::new(config, Origin::File, rules));
    let quality = || {
        let counts = state.status_counters().1.ip_quality.unwrap();
        counts.items().iter().map(|c| c.value).collect::<Vec<_>>()
    };
    assert_eq!(quality(), [0, 0, 0, 0], "pack lists do not count");
    let publish = || {
        reload(
            &state,
            &root.join("agent.toml"),
            Ok(((*state.current()).clone(), Origin::File)),
            |next, running| load(next, Some(running), &passwd),
            |_| {},
        )
    };

    let store = root.join("state");
    let (service, path) = AlertService::start(&store, KEEP_ALL).unwrap();
    let (mut consumer, _) = LiveRules::new(Arc::clone(&state), Some(path), Arc::default());
    let mut ids = EventStamper::new(BootId::from_bytes([7; 16]), HostId::from_bytes([9; 16]));
    let flags = HealthFlags::default();
    let mut tree = ProcessTree::new(16, 1 << 16);
    let mut pid = 100;
    let mut send = |remote: Option<&str>, accept: bool| {
        // Another process each time, so that no alert merges with another.
        pid += 1;
        let mut input = event(Priority::Normal, pid);
        input.proc = Some(ProcessRef::new(ProcessKey::new(pid, 1)));
        let connection = Connection {
            protocol: Protocol::from_name("tcp").unwrap(),
            direction: None,
            local: None,
            remote: remote.map(|addr| addr.parse().unwrap()),
        };
        input.payload = if accept {
            EventPayload::NetAccept(connection)
        } else {
            EventPayload::NetConnect(connection)
        };
        let stamped = ids.stamp(input).unwrap();
        tree.observe(&stamped);
        let key = stamped.key();
        consumer.consume_stamped(stamped, Some(&tree), &flags, &mut ids);
        key
    };

    let mut listed = vec![
        send(Some("192.0.2.1:443"), false),
        send(Some("[::ffff:192.0.2.1]:443"), true),
    ];
    send(Some("198.51.100.7:443"), false);
    send(None, false);

    // The pack's list changes and a local list appears, in one reload.
    put_pack(&pack, 2, "203.0.113.0/24");
    put(
        &local.join("b.ioc.txt"),
        &list("local-net", "198.51.100.0/24"),
    );
    assert!(matches!(publish(), Outcome::Reloaded { .. }));
    assert_eq!(quality(), [1, 0, 0, 1]);
    send(Some("192.0.2.1:443"), false);
    listed.push(send(Some("198.51.100.7:443"), false));
    listed.push(send(Some("203.0.113.9:443"), false));

    // A refused pack keeps the running lists, whatever the files say now.
    let running = state.rules();
    fs::remove_file(local.join("b.ioc.txt")).unwrap();
    put_pack(&pack, 3, "192.0.2.0/24");
    put(&pack.join("ioc/pack-net.ioc.txt"), "tampered\n");
    assert!(matches!(publish(), Outcome::Refused(_)));
    assert!(Arc::ptr_eq(&running, &state.rules()));
    assert_eq!(quality(), [1, 0, 0, 1], "still running the undated list");
    send(Some("192.0.2.1:443"), false);
    listed.push(send(Some("198.51.100.7:443"), false));

    drop(consumer);
    assert!(service.shutdown(Instant::now() + WAIT));
    let store = Store::open(&store).unwrap();
    let mut cited = Vec::new();
    for alert in store.list_alerts(&AlertQuery::default()).unwrap() {
        assert_eq!(alert.alert().unwrap().rule_id.as_str(), Some("LOCAL-IOC"));
        let detail = store.get_alert(alert.event.key()).unwrap().unwrap();
        assert_eq!(detail.events.len(), 1);
        cited.push(detail.events[0].key());
    }
    cited.sort_by_key(|key| key.event_id);
    assert_eq!(cited, listed);
}
