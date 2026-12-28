use std::cell::Cell;
use std::path::PathBuf;

use syte_common::{LogLevel, Mode, SECRET_VALUE};

use super::*;

fn path() -> PathBuf {
    PathBuf::from("/root/agent.toml")
}

fn parse(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

fn file(text: &str) -> Result<(Config, Origin), LoadError> {
    Ok((parse(text), Origin::File))
}

fn counter(state: &ConfigState, name: &str) -> u64 {
    state
        .counters()
        .iter()
        .find(|c| c.name.as_str() == name)
        .unwrap_or_else(|| panic!("no {name}"))
        .value
}

/// Reloads and returns the outcome and the configuration `apply` got.
fn run(
    state: &ConfigState,
    loaded: Result<(Config, Origin), LoadError>,
) -> (Outcome, Option<Config>) {
    let applied = Cell::new(None);
    let outcome = reload(
        state,
        &path(),
        loaded,
        |_, _| Ok(Rules::empty()),
        |c| applied.set(Some(c.clone())),
    );
    (outcome, applied.take())
}

fn assert_counts(state: &ConfigState, reloads: u64, failures: u64, last_failed: u64) {
    assert_eq!(
        (
            counter(state, "config.reloads"),
            counter(state, "config.reload_failures"),
            counter(state, "config.last_reload_failed"),
        ),
        (reloads, failures, last_failed)
    );
}

#[test]
fn an_unchanged_file_reloads_with_no_changes() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let before = state.current();
    assert_counts(&state, 0, 0, 0);
    assert!(counter(&state, "config.loaded_unix_s") > 1_700_000_000);
    let (outcome, applied) = run(&state, file(""));
    assert_eq!(outcome, Outcome::Reloaded { changes: vec![] });
    assert_eq!(applied.as_ref(), Some(&*before));
    assert_eq!(*state.current(), *before);
    assert_counts(&state, 1, 0, 0);
}

#[test]
fn a_reloadable_key_is_applied_and_published() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let held = state.current();
    let (outcome, applied) = run(&state, file("[agent]\nlog_level = \"debug\"\n"));
    let Outcome::Reloaded { changes } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(changes.len(), 1);
    assert_eq!(
        (
            changes[0].key,
            changes[0].reload,
            changes[0].old.as_str(),
            changes[0].new.as_str()
        ),
        ("agent.log_level", Reload::Applied, "info", "debug")
    );
    assert_eq!(applied.unwrap().agent().log_level, LogLevel::Debug);
    assert_eq!(state.current().agent().log_level, LogLevel::Debug);
    // A value taken before the reload stays whole.
    assert_eq!(held.agent().log_level, LogLevel::Info);
    assert_counts(&state, 1, 0, 0);

    let (_, _) = run(&state, file("[response]\nmode = \"protect\"\n"));
    let current = state.current();
    assert_eq!(current.response().mode, Mode::Protect);
    // The key not in this file is back to its default: the file is the
    // whole truth for reloadable keys.
    assert_eq!(current.agent().log_level, LogLevel::Info);
}

#[test]
fn update_sources_reload_without_logging_their_locations() {
    let start = parse(
        "updates.base_url = 'https://example.com/private-old'\nupdates.repo = 'org/private-old'",
    );
    let state = ConfigState::new(start, Origin::File, Rules::empty());
    let next = "[updates]\nbase_url = 'file:///srv/private-new'\nrepo = 'org/private-new'";
    let (outcome, applied) = run(&state, file(next));
    let Outcome::Reloaded { changes } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(applied, Some(parse(next)));
    assert_eq!(*state.current(), parse(next));
    assert!(!format!("{changes:?} {applied:?}").contains("private-"));
    assert_eq!(changes.len(), 2);
    for (change, key) in changes.iter().zip(["updates.repo", "updates.base_url"]) {
        assert_eq!(change.key, key);
        assert_eq!(
            describe(change),
            (
                log::Level::Info,
                format!("reload: {key} changed from {SECRET_VALUE} to {SECRET_VALUE}")
            )
        );
    }
    let (same, _) = run(&state, file(next));
    assert_eq!(same, Outcome::Reloaded { changes: vec![] });

    let error = Config::from_toml_str("updates = 'file:///srv/private-bad'").unwrap_err();
    let (outcome, applied) = run(&state, Err(LoadError::Invalid(path(), error)));
    let Outcome::Refused(why) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(why.contains("key `updates`: expected a table"));
    assert!(!why.contains("private-"));
    assert_eq!(applied, None);
    assert_eq!(*state.current(), parse(next));
}

#[test]
fn refused_update_flag_never_logs_the_rejected_value() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let text = "[updates]\nenabled = \"file:///srv/private-mirror\"";
    let error = LoadError::Invalid(path(), Config::from_toml_str(text).unwrap_err());
    assert!(!format!("{error} {error:?}").contains("private-mirror"));
    let (outcome, applied) = run(&state, Err(error));
    assert_eq!(
        outcome,
        Outcome::Refused(format!(
            "{}: line 2, key `updates.enabled`: expected a boolean",
            path().display()
        ))
    );
    assert_eq!(applied, None);
    assert_eq!(*state.current(), Config::default());
    assert_counts(&state, 0, 1, 1);
}

#[test]
fn a_restart_only_key_is_reported_and_not_applied() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let (outcome, applied) = run(&state, file("[pipeline]\nqueue_capacity = 2048\n"));
    let Outcome::Reloaded { changes } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(
        (changes[0].key, changes[0].reload, changes[0].old.as_str()),
        ("pipeline.queue_capacity", Reload::Restart, "16384")
    );
    assert_eq!(applied.unwrap(), Config::default());
    assert_eq!(state.current().pipeline().queue_capacity.get(), 16384);
    assert_counts(&state, 1, 0, 0);
    let (level, line) = describe(&changes[0]);
    assert_eq!(level, log::Level::Warn);
    assert_eq!(
        line,
        "reload: change of pipeline.queue_capacity needs a restart (the queue is built once at \
         start); still using 16384"
    );
}

#[test]
fn successful_checks_belong_to_the_publication_that_ran_them() {
    use syte_common::CheckScope;

    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let held = state.rules();
    let scope = CheckScope::LiveFileChecks;
    held.record_success(scope, 1);
    let (_, _, before, times) = state.status_with_successes();
    let now = crate::alerts::boot_ns();
    assert!(times.age_s(CheckScope::Configuration, now).is_some());
    assert_eq!(times.age_s(CheckScope::RulePack, now), None);
    assert_eq!(times.age_s(CheckScope::IpListDates, now), None);
    assert_eq!(times.age_s(scope, 1), Some(0));
    let outcome = reload(
        &state,
        &path(),
        file(""),
        |_, _| Ok(Rules::empty()),
        |_| assert_eq!(state.status_with_successes().3, times),
    );
    assert!(matches!(outcome, Outcome::Reloaded { .. }));
    held.record_success(scope, 2); // Late worker on the previous publication.
    let (_, _, after, times) = state.status_with_successes();
    assert_eq!(after.generation, before.generation + 1);
    assert_eq!(times.age_s(scope, 2), None);
    let now = crate::alerts::boot_ns();
    assert!(times.age_s(CheckScope::Configuration, now).is_some());
}

#[test]
fn requested_monitors_follow_only_accepted_publications() {
    let start = parse("[agent]\nudp_monitor = true\ndns_queries = true");
    let initial = monitors(&start);
    let state = ConfigState::new(start, Origin::File, Rules::empty());
    let first = state.status_counters().2;
    assert_eq!(first.generation, 0);
    assert_eq!((first.running, first.requested), (initial, initial));
    let candidate = parse("[agent]\nscan_downloads = true\nwatch_user_persistence = true");
    let requested = monitors(&candidate);
    let outcome = reload(
        &state,
        &path(),
        Ok((candidate, Origin::File)),
        |_, _| Ok(Rules::empty()),
        |next| {
            assert_eq!(monitors(next), initial);
            assert_eq!(state.status_counters().2, first, "not published yet");
        },
    );
    assert!(matches!(outcome, Outcome::Reloaded { .. }));
    let (counts, _, applied) = state.status_counters();
    assert_eq!(applied.generation, 1);
    assert_eq!(applied.running, initial);
    assert_eq!(applied.requested, requested);
    assert!(
        counts
            .iter()
            .any(|c| { c.name.as_str() == "config.reloads" && c.value == applied.generation })
    );
    let failed = reload(
        &state,
        &path(),
        file(""),
        |_, _| {
            Err(rules::LoadError {
                reason: "refused".into(),
                pack_refused: true,
                home_diagnostics: rules::homes::Diagnostics::default(),
            })
        },
        |_| panic!("must not apply rejected candidate"),
    );
    assert!(matches!(failed, Outcome::Refused(_)));
    assert_eq!(state.status_counters().2, applied);
    assert_counts(&state, 1, 1, 1);
    run(
        &state,
        file("[agent]\nudp_monitor = true\ndns_queries = true"),
    );
    let restored = state.status_counters().2;
    assert_eq!(restored.generation, 2);
    assert_eq!(restored.requested, restored.running);
    assert_counts(&state, 2, 1, 0);
}

#[test]
fn active_rules_resolve_overrides_even_with_a_refused_pack_and_global_off() {
    let tmp = crate::test_support::TempDir::new("active-rules");
    let config = parse(&format!(
        "[response]\nmode = 'off'\n[rules]\npackaged_dir = {:?}\nlocal_dir = {:?}",
        tmp.path().join("pack"),
        tmp.path().join("local"),
    ));
    let rule = "format: 1\nid: LOCAL-A\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
                severity: low\nconfidence: low\nevent: process.exec\n";
    for (suffix, active) in [
        ("", 0),
        ("---\nformat: 1\noverride: LOCAL-A\nmode: audit\n", 1),
        (
            "status: deprecated\n---\nformat: 1\noverride: LOCAL-A\nmode: audit\n",
            0,
        ),
    ] {
        let text = format!("{rule}{suffix}");
        let change = rules::LocalChange {
            name: "local.rules.yaml",
            bytes: Some(text.as_bytes()),
        };
        let rules =
            rules::load_changed(&config, None, &tmp.path().join("passwd"), Some(&change)).unwrap();
        assert!(rules.pack_refused());
        let state = ConfigState::new(config.clone(), Origin::File, rules);
        assert_eq!(counter(&state, "rules.loaded"), 1);
        assert_eq!(counter(&state, "rules.active"), active);
        let rules = state.rules();
        let page = rules.page(syte_common::BootId::from_bytes([1; 16]), 0, 0);
        assert_eq!(
            page.rules.items()[0].effective_mode != Mode::Off,
            active > 0
        );
    }
}

#[test]
fn reloadable_and_restart_only_changes_together() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let text = "[agent]\nlog_level = \"warn\"\n[control]\nsocket_path = \"/run/x/ctl.sock\"\n\
                client_buffer_bytes = 1048576\n";
    let (outcome, applied) = run(&state, file(text));
    let Outcome::Reloaded { changes } = outcome else {
        panic!("{outcome:?}")
    };
    let keys: Vec<(&str, Reload)> = changes.iter().map(|c| (c.key, c.reload)).collect();
    assert_eq!(
        keys,
        [
            ("agent.log_level", Reload::Applied),
            ("control.socket_path", Reload::Restart),
            ("control.client_buffer_bytes", Reload::Applied),
        ]
    );
    let applied = applied.unwrap();
    assert_eq!(applied.agent().log_level, LogLevel::Warn);
    assert_eq!(applied.control().client_buffer_bytes.get(), 1 << 20);
    assert_eq!(
        applied.control().socket_path,
        Config::default().control().socket_path
    );
    assert_eq!(*state.current(), applied);
}

#[test]
fn an_invalid_or_unsafe_file_changes_nothing() {
    let start = parse("[agent]\nlog_level = \"debug\"\n");
    let state = ConfigState::new(start.clone(), Origin::File, Rules::empty());
    let error = Config::from_toml_str("[agent]\nlog_level = \"loud\"\n").unwrap_err();
    let (outcome, applied) = run(&state, Err(LoadError::Invalid(path(), error)));
    let Outcome::Refused(why) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(
        why.starts_with("/root/agent.toml: line 2, key `agent.log_level`: unknown name"),
        "{why}"
    );
    assert_eq!(applied, None);
    assert_eq!(*state.current(), start);
    assert_counts(&state, 0, 1, 1);

    let unsafe_file = LoadError::Permissions {
        path: path(),
        mode: 0o666,
    };
    let (outcome, applied) = run(&state, Err(unsafe_file));
    assert_eq!(
        outcome,
        Outcome::Refused("/root/agent.toml: mode 0666 is writable by group or others".to_owned())
    );
    assert_eq!(applied, None);
    assert_eq!(*state.current(), start);
    assert_counts(&state, 0, 2, 1);

    // The next valid file reloads and clears the failure flag.
    let (outcome, _) = run(&state, file(""));
    assert!(matches!(outcome, Outcome::Reloaded { .. }));
    assert_eq!(state.current().agent().log_level, LogLevel::Info);
    assert_counts(&state, 1, 2, 0);
}

#[test]
fn a_reloaded_path_overlapping_a_running_path_changes_nothing() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let text = "[agent]\nstate_dir = \"/srv/state\"\n[rules]\nlocal_dir = \"/var/lib/syte/r\"\n\
                [response]\nmode = \"off\"\n";
    let (outcome, applied) = run(&state, file(text));
    let Outcome::Refused(why) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(
        why.starts_with("/root/agent.toml: key `rules.local_dir`: must not be"),
        "{why}"
    );
    assert_eq!(applied, None);
    assert_eq!(*state.current(), Config::default());
    assert_counts(&state, 0, 1, 1);
}

#[test]
fn a_removed_file_keeps_the_configuration_it_had() {
    let start = parse("[response]\nmode = \"protect\"\n");
    let state = ConfigState::new(start.clone(), Origin::File, Rules::empty());
    let (outcome, applied) = run(&state, Ok((Config::default(), Origin::Defaults)));
    let Outcome::Refused(why) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(
        why.contains("the file was removed since it was read"),
        "{why}"
    );
    assert_eq!(applied, None);
    assert_eq!(state.current().response().mode, Mode::Protect);
    assert_counts(&state, 0, 1, 1);

    // Started on the defaults: still no file is no change.
    let state = ConfigState::new(Config::default(), Origin::Defaults, Rules::empty());
    let (outcome, applied) = run(&state, Ok((Config::default(), Origin::Defaults)));
    assert_eq!(outcome, Outcome::Reloaded { changes: vec![] });
    assert_eq!(applied, Some(Config::default()));
    // A file that appears later is read, and its removal is then refused.
    run(&state, file("[response]\nmode = \"off\"\n"));
    assert_eq!(state.current().response().mode, Mode::Off);
    let (outcome, _) = run(&state, Ok((Config::default(), Origin::Defaults)));
    assert!(matches!(outcome, Outcome::Refused(_)));
    assert_eq!(state.current().response().mode, Mode::Off);
}

#[test]
fn applied_changes_are_described_with_their_text_values_only() {
    let change = Change {
        key: "outputs.webhook.url",
        reload: Reload::Applied,
        old: SECRET_VALUE.to_owned(),
        new: SECRET_VALUE.to_owned(),
    };
    assert_eq!(
        describe(&change),
        (
            log::Level::Info,
            format!("reload: outputs.webhook.url changed from {SECRET_VALUE} to {SECRET_VALUE}")
        )
    );
}

#[test]
fn requests_coalesce_to_at_most_one_more_reload() {
    let requests = Requests::default();
    assert!(!requests.take(), "nothing pending at first");
    assert!(requests.request(), "the first request wakes");
    assert!(!requests.request(), "a burst adds nothing");
    assert!(!requests.request());
    assert!(requests.take(), "one reload for the burst");
    // During that reload: one more, however many signals.
    assert!(requests.request());
    assert!(!requests.request());
    assert!(requests.take());
    assert!(!requests.take(), "then nothing");
}

#[test]
fn a_refused_rule_load_keeps_the_running_configuration_and_rules() {
    let state = ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let (config, rules) = (state.current(), state.rules());
    let times = state.status_with_successes().3;
    let applied = Cell::new(false);
    let outcome = reload(
        &state,
        &path(),
        file("[agent]\nlog_level = \"debug\"\n"),
        |_, _| {
            Err(rules::LoadError {
                reason: "rule pack: YARA rules refused".to_owned(),
                pack_refused: true,
                home_diagnostics: rules::homes::Diagnostics::default(),
            })
        },
        |_| applied.set(true),
    );
    assert_eq!(
        outcome,
        Outcome::Refused("rule pack: YARA rules refused".to_owned())
    );
    assert!(!applied.get());
    assert_eq!(state.current().agent().log_level, LogLevel::Info);
    assert!(Arc::ptr_eq(&state.current(), &config));
    assert!(Arc::ptr_eq(&state.rules(), &rules));
    assert_eq!(state.status_with_successes().3, times);
    assert_counts(&state, 0, 1, 1);
    assert_eq!(counter(&state, "rules.pack_refusals"), 1);
    assert_eq!(counter(&state, "rules.last_pack_refused"), 1);
}
