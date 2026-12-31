use syte_common::{Argv, BootId, EventId, FileEvent, Fork, HostId, NameText, Rename};

use super::*;

const WINDOW_NS: u64 = 3_600_000_000_000;

const START: MonoTime = MonoTime::from_nanos(0);

fn key(pid: u32) -> ProcessKey {
    ProcessKey::new(pid, 0)
}

fn snapshot(parent: Option<ProcessKey>, name: &str) -> ProcessSnapshot {
    ProcessSnapshot {
        parent,
        name: Some(NameText::from(name)),
        ..ProcessSnapshot::default()
    }
}

fn image(name: &str) -> Exec {
    Exec {
        argv: Argv::from_args([name]),
        requested_path: None,
        cwd: None,
        env: None,
        stdio: None,
        fileless: None,
        caps: None,
    }
}

fn event(at: u64, actor: ProcessKey, payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(at),
        boot_id: BootId::from_bytes([1; 16]),
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: MonoTime::from_nanos(at),
        ts_wall: WallTime::from_unix_nanos(at),
        proc: Some(ProcessRef::new(actor)),
        payload,
    }
}

fn exec(at: u64, actor: ProcessKey, parent: Option<ProcessKey>, name: &str) -> Event {
    let mut event = event(at, actor, EventPayload::ProcessExec(image(name)));
    event.proc = Some(ProcessRef::with_snapshot(
        actor,
        Arc::new(snapshot(parent, name)),
    ));
    event
}

fn rename(at: u64, actor: ProcessKey, name: &str) -> Event {
    let rename = Rename {
        old: None,
        new: NameText::from(name),
    };
    let mut event = event(at, actor, EventPayload::ProcessRename(rename));
    event.proc = Some(ProcessRef::with_snapshot(
        actor,
        Arc::new(snapshot(None, name)),
    ));
    event
}

fn file(at: u64, actor: ProcessKey, snapshot: ProcessSnapshot) -> Event {
    let mut event = event(
        at,
        actor,
        EventPayload::FileCreate(FileEvent {
            path: "/example".into(),
            id: None,
            meta: None,
        }),
    );
    event.proc = Some(ProcessRef::with_snapshot(actor, Arc::new(snapshot)));
    event
}

fn fork(at: u64, actor: ProcessKey, child: ProcessKey) -> Event {
    event(at, actor, EventPayload::ProcessFork(Fork { child }))
}

fn exit(at: u64, actor: ProcessKey) -> Event {
    event(at, actor, EventPayload::ProcessExit(Exit::default()))
}

fn chain(tree: &ProcessTree, key: ProcessKey) -> Vec<ProcessKey> {
    tree.ancestors(key).map(|p| p.key).collect()
}

#[test]
fn processes_exclude_retained_exits_and_never_rebind_an_old_creator() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let (parent, child) = (key(2), key(3));
    let mut seed = snapshot(None, "parent");
    seed.exe = Some(Text::from_bytes(&[b'x'; 193]));
    seed.tty = Some(Text::from_partial_bytes(b"pts/"));
    assert!(tree.seed(
        MonoTime::from_nanos(1),
        parent,
        seed,
        image("private argument")
    ));
    tree.observe(&fork(2, parent, child));
    let rows: Vec<_> = tree.live_processes().collect();
    assert_eq!(rows[0].parent, Some(parent));
    assert_eq!(rows[0].observed_ns.as_nanos(), 2);
    assert_eq!(rows[0].name, None);
    assert_eq!(rows[1].observed_ns.as_nanos(), 1);
    assert!(rows[1].exe.as_ref().unwrap().is_truncated());
    assert!(rows[1].tty.as_ref().unwrap().is_truncated());
    tree.observe(&exit(3, parent));
    tree.observe(&exec(4, parent, None, "other"));
    tree.observe(&exec(5, ProcessKey::new(3, 5), None, "same pid"));
    let rows: Vec<_> = tree.live_processes().collect();
    assert_eq!(rows.len(), 3);
    assert!(tree.live_keys().eq(rows.iter().map(|row| row.key)));
    assert_eq!(rows[0].key, ProcessKey::new(3, 5));
    assert_eq!(rows[1].name.as_ref().unwrap().as_str(), Some("other"));
    assert_eq!(rows[2].key, child);
    assert_eq!(rows[2].parent, None);
}

#[test]
fn creator_survives_reparenting_and_ancestors_show_only_the_latest_image() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (server, middle, child) = (key(2), key(3), key(4));
    assert!(tree.seed(START, key(1), snapshot(None, "init"), image("init")));
    tree.observe(&exec(1, server, None, "server"));
    tree.observe(&fork(2, server, middle));
    tree.observe(&exec(3, middle, Some(key(1)), "shell"));
    tree.observe(&fork(4, middle, child));
    tree.observe(&exec(5, middle, Some(key(1)), "helper"));
    tree.observe(&exit(6, middle));
    tree.observe(&exec(7, child, Some(key(1)), "worker"));

    assert_eq!(chain(&tree, child), [middle, server]);
    let parent = tree.ancestors(child).next().unwrap();
    assert_eq!(
        parent.snapshot.as_deref(),
        Some(&snapshot(Some(key(1)), "helper"))
    );
    assert_eq!(parent.exec.as_ref(), Some(&image("helper")));
    assert_eq!(parent.exited_at, Some(MonoTime::from_nanos(6)));
    tree.expire(MonoTime::from_nanos(7 + WINDOW_NS));
    // Missing creator: no fallback to the known reaper.
    assert!(chain(&tree, child).is_empty());
}

#[test]
fn snapshot_fallback_can_resolve_later_but_never_by_pid_alone() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let parent = ProcessKey::new(5, 1);
    tree.observe(&exec(2, key(7), Some(parent), "worker"));
    tree.observe(&exec(3, key(5), None, "unrelated"));
    assert!(chain(&tree, key(7)).is_empty());
    assert!(tree.seed(START, parent, snapshot(None, "parent"), image("parent")));
    assert_eq!(chain(&tree, key(7)), [parent]);
    assert!(chain(&tree, key(99)).is_empty());

    tree.observe(&event(4, key(7), EventPayload::ProcessExec(image("new"))));
    let process = tree.get(key(7)).unwrap();
    assert!(process.snapshot.is_none());
    assert_eq!(process.exec.as_ref(), Some(&image("new")));
    assert!(chain(&tree, key(7)).is_empty());
}

#[test]
fn a_seeded_fallback_cannot_cross_a_later_start_tick_or_fork() {
    for parent in [ProcessKey::new(3, 20), key(3)] {
        let mut tree = ProcessTree::new(4, 64 * 1024);
        let child = key(4);
        tree.observe(&exec(10, child, Some(parent), "child"));
        assert!(tree.seed(
            MonoTime::from_nanos(40),
            parent,
            snapshot(None, "parent"),
            image("parent")
        ));
        let live_parent = |tree: &ProcessTree| {
            tree.live_processes()
                .find(|p| p.key == child)
                .unwrap()
                .parent
        };
        if parent == key(3) {
            assert_eq!(live_parent(&tree), Some(parent));
            tree.observe(&fork(20, key(2), parent));
        }
        assert_eq!(live_parent(&tree), None);
        tree.observe(&exit(50, child));
        assert!(
            tree.ancestors_at(child, MonoTime::from_nanos(50))
                .next()
                .is_none()
        );
    }
}

#[test]
fn ancestors_stop_at_init_cycles_and_sixteen() {
    let mut tree = ProcessTree::new(32, 64 * 1024);
    for pid in 1..=20 {
        assert!(tree.seed(
            START,
            key(pid),
            snapshot(Some(key(pid - 1)), "x"),
            image("x")
        ));
    }
    tree.observe(&exec(1, key(0), None, "root"));
    assert_eq!(chain(&tree, key(3)), [key(2), key(1)]);
    assert!(chain(&tree, key(1)).is_empty());
    assert_eq!(
        chain(&tree, key(20)),
        (4..20).rev().map(key).collect::<Vec<_>>()
    );
    tree.observe(&exec(2, key(2), Some(key(3)), "cycle"));
    assert_eq!(chain(&tree, key(4)), [key(3), key(2)]);
    tree.observe(&exec(3, key(2), Some(key(2)), "self"));
    assert!(chain(&tree, key(2)).is_empty());
}

#[test]
fn reuse_does_not_retarget_old_children_or_expire_the_new_image() {
    let mut tree = ProcessTree::new(12, 64 * 1024);
    let (parent, old_child, new_child) = (key(3), key(4), key(5));
    tree.observe(&fork(1, key(2), parent));
    tree.observe(&exec(2, parent, None, "old"));
    tree.observe(&fork(3, parent, old_child));
    tree.observe(&exit(4, parent));
    tree.observe(&exec(5, parent, None, "new"));
    tree.observe(&fork(6, parent, new_child));
    assert_eq!(chain(&tree, old_child), [parent, key(2)]);
    assert_eq!(chain(&tree, new_child), [parent]);
    assert_eq!(
        tree.ancestors(old_child).next().unwrap().exec.as_ref(),
        Some(&image("old"))
    );
    assert_eq!(tree.get(parent).unwrap().exec.as_ref(), Some(&image("new")));
    tree.expire(MonoTime::from_nanos(5 + WINDOW_NS));
    assert!(chain(&tree, old_child).is_empty());
    assert_eq!(chain(&tree, new_child), [parent]);

    tree.observe(&exit(6 + WINDOW_NS, parent));
    tree.observe(&fork(7 + WINDOW_NS, key(6), parent));
    let reused = tree.get(parent).unwrap();
    assert!(reused.exec.is_none() && reused.snapshot.is_none() && reused.exited_at.is_none());
    assert_eq!(chain(&tree, parent), [key(6)]);
}

#[test]
fn event_lookup_rejects_ambiguous_restart_and_unseen_history_after_eviction() {
    let mut tree = ProcessTree::new(2, 64 * 1024);
    let actor = key(3);
    tree.observe(&exit(10, actor));
    tree.observe(&exec(10, actor, None, "replacement"));
    assert!(tree.get_at(actor, MonoTime::from_nanos(10)).is_none());
    assert!(tree.get_at(actor, MonoTime::from_nanos(11)).is_some());

    tree.observe(&exit(20, actor));
    tree.observe(&exec(21, key(4), None, "other"));
    tree.observe(&exec(22, key(5), None, "another"));
    assert!(tree.get(actor).is_none());
    tree.observe(&exec(30, actor, None, "latest"));
    assert!(tree.get_at(actor, MonoTime::from_nanos(19)).is_none());
    assert!(tree.get_at(actor, MonoTime::from_nanos(30)).is_some());
}

#[test]
fn late_lookup_selects_only_the_matching_retained_lifetime() {
    let mut tree = ProcessTree::new(5, 64 * 1024);
    let actor = key(3);
    for (start, end, name) in [(2, 10, "first"), (10, 15, "second"), (20, 25, "third")] {
        tree.observe(&exec(start, actor, None, name));
        tree.observe(&exit(end, actor));
    }
    tree.observe(&exec(30, actor, None, "fourth"));
    tree.observe(&exec(31, ProcessKey::new(3, 1), None, "unrelated"));
    let lookup = |tree: &ProcessTree, at| {
        tree.get_at(actor, MonoTime::from_nanos(at))
            .and_then(|p| p.exec.clone())
    };
    assert_eq!(lookup(&tree, 9), Some(image("first")));
    assert_eq!(lookup(&tree, 10), None);
    assert_eq!(lookup(&tree, 15), Some(image("second")));
    assert_eq!(lookup(&tree, 16), None);
    assert_eq!(lookup(&tree, 21), Some(image("third")));
    assert_eq!(lookup(&tree, 31), Some(image("fourth")));
    tree.observe(&exec(32, key(4), None, "pressure"));
    assert_eq!(lookup(&tree, 9), None);
    assert_eq!(lookup(&tree, 10), None);
    assert_eq!(lookup(&tree, 11), Some(image("second")));
    tree.expire(MonoTime::from_nanos(WINDOW_NS + 16));
    assert_eq!(lookup(&tree, 15), None);
    assert_eq!(lookup(&tree, 21), Some(image("third")));
}

#[test]
fn refused_restart_cannot_reopen_a_shared_exit_timestamp() {
    let actor = key(3);
    for split in [false, true] {
        let mut tree = ProcessTree::new(4, 64 * 1024);
        tree.observe(&exec(2, actor, None, "old"));
        if split {
            tree.observe(&rename(30, actor, "new"));
        }
        tree.observe(&exit(10, actor));
        tree.max_bytes = tree.bytes;
        tree.observe(&exec(10, actor, None, &"x".repeat(8192)));
        assert_eq!(tree.counters().refused, 1);
        assert!(tree.get_at(actor, MonoTime::from_nanos(9)).is_some());
        assert!(tree.get_at(actor, MonoTime::from_nanos(10)).is_none());
        assert!(tree.get_at(actor, MonoTime::from_nanos(11)).is_none());
    }
}

#[test]
fn readmission_after_refusal_preserves_the_retained_exit_boundary() {
    let actor = key(3);
    let boundary = MonoTime::from_nanos(10);
    for fresh in [
        file(10, actor, snapshot(None, "fresh")),
        exec(10, actor, None, "fresh"),
        fork(10, key(2), actor),
        fork(10, actor, key(4)),
    ] {
        let mut tree = ProcessTree::new(8, 4096);
        tree.observe(&exec(2, actor, None, "old"));
        tree.observe(&exit(10, actor));
        tree.observe(&exec(10, actor, None, &"x".repeat(8192)));
        assert_eq!(tree.counters().refused, 1);
        tree.observe(&fresh);
        assert!(tree.get_at(actor, boundary).is_none());
        let old = tree.get_at(actor, MonoTime::from_nanos(9)).unwrap();
        assert_eq!(old.exec.as_ref(), Some(&image("old")));
        let new = tree.get_at(actor, MonoTime::from_nanos(11)).unwrap();
        if let Some(snapshot) = fresh.proc.as_ref().and_then(|p| p.snapshot.as_deref()) {
            assert_eq!(new.snapshot_at(MonoTime::from_nanos(11)), Some(snapshot));
        }
        assert_ne!(new.id, old.id);
        assert_eq!(new.id, tree.get(actor).unwrap().id);
        tree.expire(MonoTime::from_nanos(WINDOW_NS + 11));
        assert!(tree.get_at(actor, boundary).is_none());
        assert!(tree.get_at(actor, MonoTime::from_nanos(11)).is_some());
    }
}

#[test]
fn fork_preserves_both_exit_bounds_across_pressure() {
    let actor = key(3);
    let boundary = MonoTime::from_nanos(10);
    let mut tree = ProcessTree::new(1, 4096);
    tree.observe(&exit(10, actor));
    // Inserting the creator evicts the child's preceding exit.
    tree.observe(&fork(10, key(2), actor));
    assert!(tree.get_at(actor, boundary).is_none());
    assert!(tree.get_at(actor, MonoTime::from_nanos(11)).is_some());

    let mut tree = ProcessTree::new(8, 8192);
    tree.observe(&exec(2, actor, None, "old"));
    tree.observe(&fork(3, actor, key(4)));
    tree.observe(&exec(5, key(8), Some(actor), "fallback"));
    tree.observe(&exit(10, actor));
    tree.observe(&exec(10, actor, None, &"x".repeat(8192)));
    tree.observe(&fork(9, actor, key(5)));
    assert!(tree.get(key(5)).is_none());
    tree.observe(&rename(30, actor, "fresh"));
    tree.observe(&fork(9, actor, key(6)));
    assert!(tree.get(key(6)).is_none());
    tree.observe(&fork(20, actor, key(7)));
    assert_eq!(chain(&tree, key(7)), [actor]);
    for child in [key(4), key(8)] {
        assert!(tree.ancestors_at(child, boundary).next().is_none());
        assert!(
            tree.ancestors_at(child, MonoTime::from_nanos(11))
                .next()
                .is_some()
        );
    }
}

#[test]
fn missing_split_endpoint_cannot_mark_a_different_exit_shared() {
    let mut tree = ProcessTree::new(8, 4096);
    let actor = key(3);
    tree.observe(&exit(5, actor));
    tree.observe(&exec(6, actor, None, "old"));
    tree.observe(&rename(30, actor, "new"));
    let mut end = exit(10, actor);
    let mut large = snapshot(None, "old");
    large.exe = Some("x".repeat(4096).as_str().into());
    end.proc = Some(ProcessRef::with_snapshot(actor, Arc::new(large)));
    tree.observe(&end);
    assert_eq!(tree.counters().refused, 1);
    tree.observe(&exec(10, actor, None, "new"));
    assert!(tree.get_at(actor, MonoTime::from_nanos(5)).is_some());
    assert!(tree.get_at(actor, MonoTime::from_nanos(10)).is_none());
    assert!(tree.get_at(actor, MonoTime::from_nanos(11)).is_some());
}

#[test]
fn newer_file_snapshot_cannot_mask_exit_and_retarget_descendants() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (old_creator, parent, child, new_creator) = (key(2), key(3), key(4), key(5));
    tree.observe(&fork(1, old_creator, parent));
    let mut original = snapshot(None, "old");
    original.exe = Some("/example/old".into());
    let mut start = exec(2, parent, None, "old");
    start.proc = Some(ProcessRef::with_snapshot(
        parent,
        Arc::new(original.clone()),
    ));
    tree.observe(&start);
    tree.observe(&fork(3, parent, child));

    // The file sensor gets ahead of the ordered fork/exec/exit stream.
    let new = snapshot(Some(key(1)), "new");
    tree.observe(&file(30, parent, new.clone()));
    tree.observe(&exit(10, parent));
    tree.observe(&fork(20, new_creator, parent));

    let old = tree.ancestors(child).next().unwrap();
    assert_eq!(old.exited_at, Some(MonoTime::from_nanos(10)));
    assert_eq!(old.exec.as_ref(), Some(&image("old")));
    assert_eq!(old.snapshot.as_deref(), Some(&original));
    assert_eq!(chain(&tree, child), [parent, old_creator]);
    let current = tree.get(parent).unwrap();
    assert_ne!(current.id, old.id);
    assert!(current.exited_at.is_none() && current.exec.is_none());
    assert_eq!(current.snapshot.as_deref(), Some(&new));
    assert_eq!(chain(&tree, parent), [new_creator]);
    assert!(!tree.seed(START, parent, snapshot(None, "old"), image("old")));
    tree.expire(MonoTime::from_nanos(11 + WINDOW_NS));
    assert!(chain(&tree, child).is_empty());
    assert_eq!(chain(&tree, parent), [new_creator]);
}

#[test]
fn confirmed_fork_replaces_same_key_fallback_with_current_lifetime() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (parent, old_child, new_child, creator) = (key(2), key(3), key(4), key(5));
    tree.observe(&exec(2, parent, None, "old"));
    tree.observe(&fork(3, parent, old_child));
    tree.observe(&file(30, parent, snapshot(None, "new")));
    tree.observe(&file(31, new_child, snapshot(Some(parent), "child")));
    tree.observe(&exit(10, parent));
    tree.observe(&fork(20, creator, parent));
    tree.observe(&fork(25, parent, new_child));

    assert_eq!(chain(&tree, old_child), [parent]);
    assert_eq!(chain(&tree, new_child), [parent, creator]);
    tree.expire(MonoTime::from_nanos(11 + WINDOW_NS));
    assert!(chain(&tree, old_child).is_empty());
    assert_eq!(chain(&tree, new_child), [parent, creator]);
}

#[test]
fn split_keeps_the_exec_snapshot_and_its_original_fallback() {
    let (grandparent, parent, child) = (key(2), key(3), key(4));
    for late_exec in [false, true] {
        let mut tree = ProcessTree::new(8, 64 * 1024);
        tree.observe(&exec(1, grandparent, None, "original"));
        if late_exec {
            tree.observe(&file(30, parent, snapshot(None, "new")));
        }
        tree.observe(&exec(2, parent, Some(grandparent), "old"));
        tree.observe(&fork(3, parent, child));
        tree.observe(&file(31, parent, snapshot(None, "newer")));
        tree.observe(&exit(4, grandparent));
        tree.observe(&exec(5, grandparent, None, "unrelated"));
        tree.observe(&exit(10, parent));

        assert_eq!(
            tree.ancestors(child).next().unwrap().snapshot.as_deref(),
            Some(&snapshot(Some(grandparent), "old"))
        );
        assert_eq!(
            tree.ancestors(child).nth(1).unwrap().exec.as_ref(),
            Some(&image("original"))
        );
        tree.expire(MonoTime::from_nanos(5 + WINDOW_NS));
        assert_eq!(chain(&tree, child), [parent]);
    }
}

#[test]
fn delayed_exec_with_snapshot_keeps_the_observation_before_exit() {
    check_delayed_exec(true);
}

#[test]
fn delayed_key_only_exec_keeps_the_observation_before_exit() {
    check_delayed_exec(false);
}

fn check_delayed_exec(with_snapshot: bool) {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (fallback, parent, child) = (key(2), key(3), key(4));
    tree.observe(&exec(1, fallback, None, "fallback"));
    let baseline = tree.bytes;
    let before = file(6, parent, snapshot(Some(fallback), "observed"));
    let after = file(30, parent, snapshot(None, "reused"));
    let mut start = exec(2, parent, None, "initial");
    if !with_snapshot {
        start.proc = Some(ProcessRef::new(parent));
    }
    tree.observe(&before);
    tree.observe(&after);
    tree.observe(&start);
    tree.observe(&fork(3, parent, child));
    let retained = tree.bytes;
    let record = tree.get(child).unwrap().bytes;
    tree.observe(&exit(10, parent));

    let old = tree.ancestors(child).next().unwrap();
    assert_eq!(old.exited_at, Some(MonoTime::from_nanos(10)));
    assert_eq!(old.exec.as_ref(), Some(&image("initial")));
    assert_eq!(old.snapshot, before.proc.as_ref().unwrap().snapshot);
    assert_eq!(chain(&tree, child), [parent, fallback]);
    assert_eq!(
        tree.get(parent).unwrap().snapshot,
        after.proc.as_ref().unwrap().snapshot
    );
    assert!(chain(&tree, parent).is_empty());

    // Price the snapshot alone, without the file path or exec arguments.
    let snapshot_bytes = |event: &Event| {
        let mut probe = exit(10, parent);
        probe.proc = event.proc.clone();
        probe.size_estimate() - size_of::<Event>()
    };
    let current = baseline + 2 * record + snapshot_bytes(&after);
    let start_heap = start.clone().size_estimate() - size_of::<Event>();
    assert_eq!(retained, current + start_heap + snapshot_bytes(&before));
    assert_eq!(tree.bytes, retained + record - snapshot_bytes(&start));
    tree.expire(MonoTime::from_nanos(11 + WINDOW_NS));
    assert_eq!(tree.bytes, current);
}

#[test]
fn superseded_snapshot_counts_toward_bytes_and_releases_links_on_eviction() {
    let mut tree = ProcessTree::new(1, 64 * 1024);
    let parent = key(2);
    tree.observe(&exec(2, parent, Some(key(3)), "old"));
    let bytes = tree.bytes;
    tree.observe(&file(30, parent, snapshot(Some(key(4)), "new")));
    assert!(tree.bytes >= bytes + size_of::<ProcessSnapshot>());
    tree.observe(&exec(31, key(5), None, "next"));
    assert_eq!(tree.counters().evicted, 1);
    assert_eq!(tree.slots.len(), 1);
    tree.observe(&exit(32, key(5)));
    tree.expire(MonoTime::from_nanos(33 + WINDOW_NS));
    assert!(tree.slots.is_empty());
    assert_eq!(tree.bytes, 0);
}

#[test]
fn split_obeys_byte_pressure_and_a_fork_discards_prebirth_facts() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let child = key(3);
    tree.observe(&rename(15, child, "next"));
    let snapshot_bytes = tree.bytes;
    tree.observe(&exec(2, child, None, "old"));
    tree.max_bytes = tree.bytes;
    tree.observe(&exit(10, child));
    assert_eq!(tree.bytes, snapshot_bytes);
    assert_eq!(tree.counters().evicted, 1);
    assert!(tree.exits.is_empty());
    assert!(!tree.seed(START, child, snapshot(None, "old"), image("old")));
    tree.max_bytes = 64 * 1024;
    tree.observe(&fork(20, key(2), child));
    tree.observe(&exit(19, child));
    let current = tree.get(child).unwrap();
    assert!(current.snapshot.is_none() && current.exec.is_none() && current.exited_at.is_none());
}

#[test]
fn queued_exit_drops_future_seed_without_splitting_the_creator() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (actor, child) = (key(3), key(4));
    let observed = MonoTime::from_nanos(40);
    for key in [actor, child] {
        assert!(tree.seed(observed, key, snapshot(None, "seed"), image("seed")));
    }
    tree.observe(&fork(10, actor, child));
    let born = tree.get(child).unwrap();
    assert!(born.exec.is_none() && born.snapshot.is_none());
    let row = tree.live_processes().find(|p| p.key == child).unwrap();
    assert_eq!(row.observed_ns, MonoTime::from_nanos(10));
    assert_eq!(row.parent, Some(actor));
    tree.observe(&exit(20, actor));
    let exited = tree.get(actor).unwrap();
    assert_eq!(exited.exited_at, Some(MonoTime::from_nanos(20)));
    assert!(exited.exec.is_none() && exited.snapshot.is_none());
    assert_eq!(tree.ancestors(child).next().unwrap().id, exited.id);
    assert!(tree.get_at(actor, observed).is_none());
}

#[test]
fn stale_child_guards_the_fork_actor_even_when_the_seed_was_already_drained() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let (actor, child) = (key(2), key(3));
    assert!(tree.seed(
        MonoTime::from_nanos(40),
        child,
        snapshot(None, "seed"),
        image("seed")
    ));
    tree.observe(&exit(20, child));
    tree.observe(&fork(10, actor, child));
    tree.expire(MonoTime::from_nanos(21 + WINDOW_NS));
    assert!(tree.get(actor).is_none() && tree.get(child).is_none());
    for key in [actor, child] {
        assert!(!tree.seed(START, key, snapshot(None, "stale"), image("stale")));
    }
}

#[test]
fn newer_snapshot_does_not_promote_a_seeded_image_across_fork() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let child = key(3);
    assert!(tree.seed(START, child, snapshot(None, "old"), image("old")));
    tree.observe(&rename(30, child, "next"));
    tree.observe(&fork(20, key(2), child));
    let current = tree.get(child).unwrap();
    assert_eq!(current.snapshot.as_deref(), Some(&snapshot(None, "next")));
    assert!(current.exec.is_none());
}

#[test]
fn delayed_facts_cannot_cross_a_fork_or_roll_back_an_exec() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let (creator, child) = (key(2), key(3));
    tree.observe(&exit(10, child));
    tree.observe(&exec(9, child, None, "old"));
    assert_eq!(
        tree.get(child).unwrap().exited_at,
        Some(MonoTime::from_nanos(10))
    );
    tree.observe(&fork(20, creator, child));
    tree.observe(&rename(9, child, "old"));
    tree.observe(&exit(10, child));
    tree.observe(&exec(19, child, None, "before fork"));
    let reused = tree.get(child).unwrap();
    assert!(reused.snapshot.is_none() && reused.exec.is_none() && reused.exited_at.is_none());

    tree.observe(&exec(21, child, None, "first"));
    tree.observe(&exec(25, child, None, "second"));
    tree.observe(&fork(19, child, key(4)));
    tree.observe(&fork(23, child, key(5)));
    assert!(tree.get(key(4)).is_none());
    assert_eq!(chain(&tree, key(5)), [child, creator]);
    tree.observe(&exec(22, child, None, "late"));
    tree.observe(&exit(24, child));
    tree.observe(&rename(9, child, "old"));
    let current = tree.get(child).unwrap();
    assert!(current.exited_at.is_none());
    assert_eq!(current.snapshot.as_deref(), Some(&snapshot(None, "second")));
    assert_eq!(current.exec.as_ref(), Some(&image("second")));
    assert_eq!(chain(&tree, child), [creator]);

    tree.observe(&exit(30, child));
    tree.observe(&exec(30, child, None, "reused"));
    tree.observe(&exec(32, child, None, "latest"));
    tree.observe(&fork(29, child, key(6)));
    assert!(tree.get(key(6)).is_none());
    assert_eq!(
        tree.get(child).unwrap().exec.as_ref(),
        Some(&image("latest"))
    );
}

#[test]
fn late_exec_adds_image_facts_without_replacing_a_newer_snapshot() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let child = key(3);
    tree.observe(&fork(20, key(2), child));
    tree.observe(&rename(30, child, "renamed"));
    tree.observe(&exec(25, child, None, "image"));
    tree.observe(&rename(27, child, "older"));
    let process = tree.get(child).unwrap();
    assert_eq!(
        process.snapshot.as_deref(),
        Some(&snapshot(None, "renamed"))
    );
    assert_eq!(process.exec.as_ref(), Some(&image("image")));
    assert_eq!(chain(&tree, child), [key(2)]);
    tree.expire(MonoTime::from_nanos(50));
    tree.observe(&exit(31, child));
    assert_eq!(
        tree.get(child).unwrap().exited_at,
        Some(MonoTime::from_nanos(31))
    );
}

#[test]
fn already_expired_exit_does_not_displace_a_live_record() {
    let mut tree = ProcessTree::new(1, 64 * 1024);
    let live = key(2);
    tree.observe(&exec(1, live, None, "live"));
    let bytes = tree.bytes;
    tree.expire(MonoTime::from_nanos(11 + WINDOW_NS));
    tree.observe(&exit(10, key(3)));
    assert_eq!(tree.counters().expired, 1);
    assert_eq!(tree.counters().evicted, 0);
    assert_eq!(tree.bytes, bytes);
    assert!(tree.exits.is_empty() && tree.get(key(3)).is_none());
    assert_eq!(tree.get(live).unwrap().exec.as_ref(), Some(&image("live")));

    tree.observe(&exit(10, live));
    assert_eq!(tree.counters().expired, 2);
    assert_eq!(tree.counters().evicted, 0);
    assert_eq!(tree.bytes, 0);
    assert!(tree.get(live).is_none() && tree.slots.is_empty());
}

#[test]
fn late_exit_at_exact_window_is_retained_and_expired_exit_blocks_seeding() {
    let mut tree = ProcessTree::new(2, 64 * 1024);
    tree.expire(MonoTime::from_nanos(10 + WINDOW_NS));
    tree.observe(&exit(9, key(2)));
    assert!(!tree.seed(START, key(2), snapshot(None, "old"), image("old")));
    tree.observe(&exit(10, key(3)));
    assert_eq!(
        tree.get(key(3)).unwrap().exited_at,
        Some(MonoTime::from_nanos(10))
    );
    assert_eq!(tree.counters().expired, 1);
    assert_eq!(tree.counters().guard_overflow, 0);
    tree.expire(MonoTime::from_nanos(11 + WINDOW_NS));
    assert!(tree.get(key(3)).is_none());
    assert_eq!(tree.counters().expired, 2);
}

#[test]
fn expiry_is_inclusive_batched_and_monotonic() {
    assert_eq!(WINDOW_MAX, Duration::from_nanos(WINDOW_NS));
    let mut tree = ProcessTree::new(100, 128 * 1024);
    for pid in 1..=70 {
        tree.observe(&exit(1, key(pid)));
    }
    tree.expire(MonoTime::from_nanos(1 + WINDOW_NS));
    assert!(tree.get(key(1)).is_some());
    tree.expire(MonoTime::from_nanos(2 + WINDOW_NS));
    assert_eq!(tree.counters().expired, 64);
    assert!(tree.get(key(70)).is_none());
    tree.expire(MonoTime::from_nanos(0));
    assert_eq!(tree.counters().expired, 70);
    assert_eq!(tree.bytes, 0);
    assert!(tree.slots.is_empty() && tree.exits.is_empty());
    assert!(!tree.seed(START, key(70), snapshot(None, "old"), image("old")));
    tree.observe(&exit(u64::MAX - 1, key(71)));
    tree.expire(MonoTime::from_nanos(u64::MAX));
    assert!(tree.get(key(71)).is_some());
}

fn connection(at: u64, actor: ProcessKey) -> Event {
    event(
        at,
        actor,
        EventPayload::NetConnect(syte_common::Connection {
            protocol: syte_common::Protocol::Tcp,
            direction: None,
            local: None,
            remote: Some("192.0.2.1:443".parse().unwrap()),
        }),
    )
}

#[test]
fn a_key_only_connection_allows_a_strictly_later_seed_but_never_sees_its_image() {
    let mut tree = ProcessTree::new(4, 64 * 1024);
    let actor = key(3);
    let handoff = MonoTime::from_nanos(30);
    tree.observe(&connection(20, actor));
    tree.observe(&connection(10, actor));
    assert!(tree.get(actor).is_none());
    for at in [19, 20] {
        assert!(!tree.seed(
            MonoTime::from_nanos(at),
            actor,
            snapshot(None, "old"),
            image("old")
        ));
    }
    assert!(tree.seed(handoff, actor, snapshot(None, "later"), image("later")));
    let row = tree.live_processes().next().unwrap();
    assert_eq!((row.key, row.observed_ns), (actor, handoff));
    assert_eq!(row.name.unwrap().as_str(), Some("later"));
    let before = MonoTime::from_nanos(20);
    assert!(tree.get_at(actor, before).is_none());
    let process = tree.get_at(actor, handoff).unwrap();
    assert!(process.snapshot_at(before).is_none() && process.exec_at(before).is_none());
    assert_eq!(process.exec_at(handoff), Some(&image("later")));
    assert_eq!(tree.counters().seeds_rejected, 2);
}

#[test]
fn bare_keys_preserve_live_precedence_after_expiry_and_count_toward_guard_overflow() {
    let mut tree = ProcessTree::new(2, 64 * 1024);
    let actor = key(2);
    tree.observe(&connection(1, actor));
    tree.observe(&exit(2, actor));
    tree.expire(MonoTime::from_nanos(WINDOW_NS + 3));
    tree.observe(&connection(WINDOW_NS + 4, actor));
    assert!(tree.get(actor).is_none());
    let handoff = MonoTime::from_nanos(WINDOW_NS + 5);
    assert!(!tree.seed(handoff, actor, snapshot(None, "old"), image("old")));
    tree.observe(&connection(3, key(3)));
    assert_eq!(tree.counters().guard_overflow, 0);
    tree.observe(&connection(3, key(4)));
    assert_eq!(tree.counters().guard_overflow, 1);
    assert!(!tree.seed(handoff, key(3), snapshot(None, "late"), image("late")));
}

#[test]
fn live_fork_and_exec_win_in_either_startup_order() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let child = key(3);
    assert!(tree.seed(START, child, snapshot(Some(key(1)), "old"), image("old")));
    tree.observe(&fork(1, key(2), child));
    assert!(tree.get(child).unwrap().exec.is_none());
    assert_eq!(chain(&tree, child), [key(2)]);
    tree.observe(&exec(2, child, Some(key(1)), "new"));
    assert!(!tree.seed(START, child, snapshot(None, "old"), image("old")));
    assert_eq!(tree.get(child).unwrap().exec.as_ref(), Some(&image("new")));
    tree.observe(&exit(3, child));
    assert!(!tree.seed(START, child, snapshot(None, "old"), image("old")));
    assert_eq!(
        tree.get(child).unwrap().exited_at,
        Some(MonoTime::from_nanos(3))
    );
}

#[test]
fn count_pressure_prefers_exits_and_guard_overflow_ends_seeding() {
    let mut tree = ProcessTree::new(2, 64 * 1024);
    tree.observe(&fork(1, key(2), key(3)));
    assert!(!tree.seed(START, key(3), snapshot(None, "old"), image("old")));
    tree.observe(&exit(2, key(3)));
    assert_eq!(tree.counters().guard_overflow, 0);
    tree.observe(&exec(3, key(4), None, "new"));
    assert_eq!(tree.counters().guard_overflow, 1);
    assert_eq!(tree.counters().evicted, 1);
    assert!(tree.get(key(2)).is_some() && tree.get(key(3)).is_none());
    assert!(tree.exits.is_empty());
    tree.observe(&exit(4, key(4)));
    tree.expire(MonoTime::from_nanos(5 + WINDOW_NS));
    assert!(!tree.seed(START, key(3), snapshot(None, "old"), image("old")));
    assert!(!tree.seed(START, key(5), snapshot(None, "other"), image("other")));
    assert_eq!(tree.counters().seeds_rejected, 3);
}

#[test]
fn byte_pressure_guards_evicted_and_refused_keys_even_with_room_again() {
    let mut tree = ProcessTree::new(8, 64 * 1024);
    let small = exec(1, key(2), None, "x");
    tree.observe(&small);
    let bytes = tree.bytes;
    tree.max_bytes = bytes;
    tree.observe(&exec(2, key(3), None, "y"));
    assert_eq!(tree.bytes, bytes);
    assert_eq!(tree.counters().evicted, 1);
    assert!(tree.get(key(2)).is_none());
    tree.observe(&exec(3, key(3), None, "longer"));
    assert_eq!(tree.counters().refused, 1);
    assert_eq!(tree.bytes, 0);
    assert!(!tree.seed(START, key(2), snapshot(None, "x"), image("x")));
    assert!(!tree.seed(START, key(3), snapshot(None, "y"), image("y")));
    assert_eq!(tree.counters().guard_overflow, 0);
    tree.max_bytes = 64 * 1024;
    assert!(tree.seed(START, key(4), snapshot(None, "ok"), image("ok")));
    tree.finish_seeding();
    assert!(!tree.seed(START, key(5), snapshot(None, "late"), image("late")));
}

#[test]
fn churn_does_not_accumulate_parent_slots_or_stale_exit_entries() {
    let mut tree = ProcessTree::new(3, 64 * 1024);
    for pid in 10..100 {
        tree.observe(&exec(1, key(pid), Some(key(pid + 100)), "x"));
        tree.observe(&exit(2, key(pid)));
        tree.observe(&exec(3, key(pid), None, "y"));
        assert!(tree.records.len() <= 3);
        assert!(tree.exits.len() <= tree.records.len());
        assert_eq!(tree.live_ids.len() + tree.exits.len(), tree.records.len());
        assert_eq!(tree.lifetimes.len(), tree.records.len());
        assert!(tree.slots.len() <= 2 * tree.records.len());
    }
}
