use std::os::unix::process::ExitStatusExt;

use serde_json::json;
use syte_common::limits::CURSOR_MAX_BYTES;

use super::*;

const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";

fn decode(op: &Operation, output: &[u8]) -> Result<Vec<Value>> {
    op.decode(output, Instant::now() + DEADLINE, &AtomicBool::new(false))
}

fn one(op: &Operation, row: &Value) -> Result<Vec<Value>> {
    decode(op, row.to_string().as_bytes())
}

fn event() -> Value {
    json!({"v": 1, "id": "1", "type": "event", "body": {
        "event_id": "6", "boot_id": BOOT, "host_id": HOST, "ts_mono_ns": "100",
        "ts_wall": "200", "proc": null, "kind": "file.create", "payload": {"path": "/tmp/x"}
    }})
}

fn item() -> Value {
    let mut alert = event()["body"].take();
    alert["kind"] = json!("alert.raise");
    alert["event_id"] = json!("7");
    alert["payload"] = json!({
        "rule_id": "TEST", "title": "Example", "category": "behavior",
        "severity": "high", "confidence": "medium", "attack": [], "count": 1,
        "evidence": {"events": [{"boot_id": BOOT, "event_id": "6"}],
                     "processes": [], "files": [], "connections": []}
    });
    json!({"v": 1, "id": "1", "type": "alert", "body": {
        "cursor": "next:A-7/9", "alert": alert, "future": true
    }})
}

#[test]
fn status_requires_one_cli_document_with_real_counter_types() {
    let op = Operation::Status {};
    let mut status = json!({
        "agent_version": "0.1.0", "schema_version": 1, "host_id": HOST,
        "boot_id": BOOT, "uptime_ns": "5000000000", "future": {},
        "sensors": [{"name":"process","seen":"10","filtered":"2","sent":"8","dropped":"0"}],
        "pipeline": [{"name":"queue.engine.dropped","value":"0"}],
        "capabilities": [{"name":"btf","available":true}]
    });
    let mut expected = status.clone();
    expected["health_problems"] = json!([
        "alert store unavailable (alerts.store_available not reported)",
        "process.exec not covered (sensor.process.attached not reported)",
        "coverage unknown (not reported)"
    ]);
    assert_eq!(one(&op, &status).unwrap(), [expected]);
    assert_eq!(decode(&op, b""), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{status}\n{status}").as_bytes()),
        Err(PROTOCOL)
    );
    for key in ["boot_id", "sensors", "pipeline", "capabilities"] {
        let mut missing = status.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert_eq!(one(&op, &missing), Err(PROTOCOL));
    }
    status["pipeline"][0]["value"] = json!(0);
    assert_eq!(one(&op, &status), Err(PROTOCOL));
}

#[path = "../../../ctl/src/output/fixture.rs"]
mod fixture;

#[test]
fn status_derives_health_and_keeps_capability_details() {
    let op = Operation::Status {};
    let mut status = json!(fixture::healthy());
    status["health_problems"] = json!([]);
    let probes = status["capabilities"].as_array_mut().unwrap();
    let btf = probes
        .iter()
        .position(|p| p["name"] == "kernel.btf")
        .unwrap();
    probes[btf]["available"] = json!(false);
    probes[btf]["detail"] = json!("<missing>\n");
    probes.push(json!({
        "name":"bpf.lsm", "available":false, "detail":{"hex":"ff","truncated":true}
    }));
    let rows = one(&op, &status).unwrap();
    assert_eq!(rows[0]["capabilities"], status["capabilities"]);
    assert_eq!(
        rows[0]["health_problems"],
        json!([
            "required capability kernel.btf unavailable",
            "probes unavailable (probe_failed)"
        ])
    );
    status["capabilities"][btf]["available"] = json!(true);
    assert_eq!(one(&op, &status).unwrap()[0]["health_problems"], json!([]));
    let mut incomplete = status.clone();
    incomplete["coverage"]["delivery"]["last_write_age_s"] = Value::Null;
    assert_eq!(
        one(&op, &incomplete).unwrap()[0]["health_problems"],
        json!(["delivery unknown (no_verified_write)"])
    );
    for (key, bad) in [("required", json!(1)), ("detail", json!(false))] {
        let mut invalid = status.clone();
        invalid["capabilities"][btf][key] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
}

#[test]
fn coverage_keeps_exact_counters_and_only_public_scan_fields() {
    let op = Operation::Status {};
    let mut status = json!(fixture::healthy());
    status["coverage"]["delivery"]["degraded"] = json!(true);
    status["coverage"]["delivery"]["losses"] = json!(u64::MAX.to_string());
    status["coverage"]["last_scan"] = json!({
        "boot_id":status["boot_id"], "generation":"0", "ioc_hashes":"0", "yara_rules":"0",
        "files":1, "matched":0, "clean":0, "skipped":1, "timed_out":0,
        "bytes":"123", "elapsed_ns":"987", "stopped":null,
        "complete":false, "findings_queued":0, "findings_dropped":0
    });
    let row = &one(&op, &status).unwrap()[0];
    assert_eq!(row["coverage"], status["coverage"]);
    assert_eq!(
        row["health_problems"],
        json!(["delivery degraded (delivery_failure)"])
    );
    let oversized = vec![status["coverage"]["checks"][0].clone(); 65];
    for (field, bad) in [
        ("/coverage/generation", json!(1)),
        ("/coverage/running/udp_monitor", json!(1)),
        ("/coverage/checks", json!(oversized)),
        ("/coverage/delivery/losses", json!("18446744073709551616")),
        ("/coverage/last_scan/complete", json!(0)),
        ("/coverage/last_scan/findings_dropped", json!(-1)),
    ] {
        let mut invalid = status.clone();
        *invalid.pointer_mut(field).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{field}");
    }
    status["coverage"]["last_scan"]["path"] = json!("not public");
    assert_eq!(one(&op, &status), Err(PROTOCOL));
}

#[test]
fn processes_validate_nullable_facts_keys_observation_and_coverage() {
    let op = Operation::Processes {};
    let row = json!({
        "key":{"pid":2,"start_ns":"3"}, "parent": null, "name":"sh", "exe":"/bin/sh",
        "uid":"0", "tty": null, "has_tty":false, "observed_ns":"9", "future":1
    });
    let mut doc = json!({"boot_id": BOOT, "seeding":false, "incomplete":true,
                         "truncated":false, "processes":[row]});
    assert_eq!(one(&op, &doc).unwrap(), [doc.clone()]);
    for (key, bad) in [
        ("key", json!({"pid":2})),
        ("observed_ns", json!(9)),
        ("parent", json!({"pid":"2","start_ns":"3"})),
        ("exe", json!(false)),
        ("has_tty", json!(1)),
    ] {
        let mut invalid = doc.clone();
        invalid["processes"][0][key] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
    doc["processes"] = json!(vec![row; 513]);
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
    doc["processes"] = json!([]);
    doc["truncated"] = Value::Null;
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
}

#[test]
fn rules_and_config_allow_only_fixed_read_arguments() {
    let args = |op: &str, args: Value| {
        serde_json::from_value::<Operation>(json!({"op":op, "args":args}))
            .map_err(|_| INVALID)
            .and_then(|request| request.argv())
    };
    assert_eq!(
        args("config.show", json!({})).unwrap(),
        ["config", "show", "--json"]
    );
    assert_eq!(
        args("rules.list", json!({"offset":u32::MAX})).unwrap(),
        ["rules", "list", "--offset", "4294967295", "--json"]
    );
    for bad in [
        json!({}),
        json!({"offset":null}),
        json!({"offset":-1}),
        json!({"offset":1.5}),
        json!({"offset":4294967296_u64}),
        json!({"offset":"64"}),
        json!({"offset":0,"limit":1}),
    ] {
        assert_eq!(args("rules.list", bad), Err(INVALID));
    }
    assert_eq!(args("config.show", json!({"file":"x"})), Err(INVALID));
    assert_eq!(args("config.reload", json!({})), Err(INVALID));
}

#[test]
fn update_status_is_a_fixed_read_of_an_honest_record() {
    let request = serde_json::from_value::<Operation>(json!({"op":"update.status","args":{}}));
    assert_eq!(
        request
            .map_err(|_| INVALID)
            .and_then(|op| op.argv())
            .unwrap(),
        ["update", "status", "--json"]
    );
    for bad in [json!({"apply":true}), json!({"config":"/tmp/x"})] {
        let request = serde_json::from_value::<Operation>(json!({"op":"update.status","args":bad}));
        assert!(request.is_err());
    }
    let op = Operation::UpdateStatus {};
    let never = json!({
        "current_version":"0.1.0","latest_version":null,"update_available":false,
        "verified":false,"channel":"stable","checked_at":null,"error":null
    });
    assert_eq!(one(&op, &never).unwrap(), std::slice::from_ref(&never));
    let available = json!({
        "current_version":"0.1.0","latest_version":"0.2.0","update_available":true,
        "verified":true,"channel":"beta","checked_at":"2026-12-17T08:30:00Z","error":null
    });
    assert_eq!(
        one(&op, &available).unwrap(),
        std::slice::from_ref(&available)
    );
    assert_eq!(decode(&op, b""), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{never}\n{never}").as_bytes()),
        Err(PROTOCOL)
    );
    for (key, bad) in [
        ("current_version", json!("1.0")),
        ("latest_version", json!("v0.2.0")),
        ("verified", json!(false)),
        ("update_available", json!("yes")),
        ("channel", json!("nightly")),
        ("checked_at", json!("yesterday")),
        ("checked_at", json!(null)),
        ("error", json!("line\nbreak")),
        ("error", json!("")),
        ("error", json!("x".repeat(513))),
        ("error", json!({"message": "update download failed"})),
        ("extra", json!(1)),
    ] {
        let mut invalid = available.clone();
        invalid[key] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{key}");
    }
    for key in ["latest_version", "checked_at"] {
        let mut invalid = available.clone();
        invalid["update_available"] = json!(false);
        invalid[key] = Value::Null;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{key}");
    }
    // An unverified record never announces an update.
    let mut unverified = never.clone();
    unverified["update_available"] = json!(true);
    unverified["checked_at"] = json!("2026-12-17T08:30:00Z");
    assert_eq!(one(&op, &unverified), Err(PROTOCOL));
}

#[test]
fn update_status_redacts_legacy_errors_without_changing_the_record() {
    let op = Operation::UpdateStatus {};
    let download = "update download failed";
    let install = "update installation failed; check installed version and service state";
    let legacy = "update download failed: https://example.com/mirror /srv/example <detail>";
    for (message, expected) in [
        (download, download),
        (install, install),
        (legacy, "update failed; details unavailable"),
    ] {
        let mut status = json!({
            "current_version":"0.1.0","latest_version":"0.2.0","update_available":true,
            "verified":true,"channel":"stable","checked_at":"2026-12-17T08:30:00Z","error":message
        });
        let rows = one(&op, &status).unwrap();
        status["error"] = json!(expected);
        assert_eq!(rows, [status]);
    }
}

#[test]
fn config_requires_one_public_body_and_an_honest_runtime_mode() {
    let op = Operation::Config {};
    let doc = json!({
        "boot_id":BOOT,"generation":"9007199254740993","configured_mode":"protect",
        "effective_mode":"audit","enforcement_supported":false,"log_level":"info",
        "queue_capacity":16384,"queue_bytes":25165824,"client_buffer_bytes":2097152,
        "capabilities":[{"name":"namespace.pid.initial","available":true}]
    });
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    assert_eq!(decode(&op, b""), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{doc}\n{doc}").as_bytes()),
        Err(PROTOCOL)
    );
    let probes = vec![doc["capabilities"][0].clone(); STATUS_CAPABILITIES_MAX + 1];
    for (key, bad) in [
        ("generation", json!(1)),
        ("generation", json!("00")),
        ("generation", json!("18446744073709551616")),
        ("boot_id", json!(BOOT.to_uppercase())),
        ("configured_mode", json!("off")),
        ("effective_mode", json!("protect")),
        ("enforcement_supported", json!(true)),
        ("log_level", json!("loud")),
        ("queue_capacity", json!(0)),
        ("state_dir", json!("not public")),
        ("capabilities", json!(probes)),
        ("capabilities", json!([{"name":"btf","available":1}])),
    ] {
        let mut invalid = doc.clone();
        invalid[key] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
}

#[test]
fn rule_pages_match_the_requested_range_and_preserve_decimal_strings() {
    let op = Operation::Rules { offset: 64 };
    let rule = json!({
        "id":"LOCAL-EXAMPLE","title":"Example","description":{"str":"Preview","truncated":true},
        "status":"stable","source":"local","techniques":["T1059.004"],
        "base_severity":"low","severity":"high","policy_mode":"protect","effective_mode":"audit",
        "overrides":{"mode":"protect","severity":"high","min_confidence":null,"response_replaced":false}
    });
    let mut page = json!({
        "boot_id":BOOT,"generation":"9007199254740993","configured_mode":"audit",
        "pack":{"id":"default","version":"18446744073709551615","manifest_sha256":"ab".repeat(32)},
        "pack_refused":false,"local_skipped":1,"diagnostics":2,"overrides":1,
        "offset":64,"next_offset":null,"total":65,"rules":[rule]
    });
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    assert_eq!(one(&Operation::Config {}, &page), Err(PROTOCOL));
    assert_eq!(one(&Operation::Rules { offset: 0 }, &page), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{page}\n{page}").as_bytes()),
        Err(PROTOCOL)
    );
    for (path, bad) in [
        ("/generation", json!(0)),
        ("/pack/version", json!("01")),
        ("/pack/manifest_sha256", json!("ab")),
        ("/next_offset", json!(64)),
        ("/total", json!(66)),
        ("/rules/0/id", json!("")),
        ("/rules/0/title", json!("x".repeat(257))),
        ("/rules/0/source", json!("unknown")),
        ("/rules/0/techniques", json!(vec!["T1059"; 17])),
        ("/rules/0/overrides/min_confidence", json!(1)),
        ("/rules/0/effective_mode", json!("protect")),
    ] {
        let mut invalid = page.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
    let mut empty = page.clone();
    empty["offset"] = json!(u32::MAX);
    empty["rules"] = json!([]);
    let past_end = Operation::Rules { offset: u32::MAX };
    assert!(one(&past_end, &empty).is_ok());
    page["total"] = json!(129);
    page["next_offset"] = json!(128);
    page["rules"] = json!(vec![rule.clone(); 64]);
    assert!(one(&op, &page).is_ok());
    page["rules"] = json!(vec![rule; 65]);
    assert_eq!(one(&op, &page), Err(PROTOCOL));
}

#[test]
fn list_validates_the_whole_alert_and_respects_requested_rows() {
    let op = Operation::List {
        since: None,
        limit: Some(1),
        unacked: false,
    };
    let good = item();
    assert!(decode(&op, b"").unwrap().is_empty());
    assert_eq!(one(&op, &good).unwrap(), std::slice::from_ref(&good));
    assert_eq!(
        decode(&op, format!("{good}\n{good}").as_bytes()),
        Err(PROTOCOL)
    );
    for field in [
        "/id",
        "/v",
        "/body/cursor",
        "/body/alert/payload/count",
        "/body/alert/kind",
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(field).unwrap() = Value::Null;
        assert_eq!(one(&op, &bad), Err(PROTOCOL));
    }
    let mut bad = good;
    bad["body"]["alert"] = event()["body"].take();
    assert_eq!(one(&op, &bad), Err(PROTOCOL));
}

#[test]
fn show_accepts_missing_evidence_and_future_kinds_but_not_unrelated_or_invalid_events() {
    let op = Operation::Show {
        id: format!("{BOOT}/7"),
    };
    let alert = item();
    let show = |e: &Value| decode(&op, format!("{alert}\n{e}\n").as_bytes());
    assert!(one(&op, &alert).is_ok());
    assert!(one(&op, &event()).is_err());
    assert!(
        one(
            &Operation::Show {
                id: format!("{BOOT}/8")
            },
            &alert
        )
        .is_err()
    );
    assert_eq!(show(&event()).unwrap(), [alert.clone(), event()]);
    for kind in ["file.create", "future.kind"] {
        let mut other = event();
        other["body"]["kind"] = json!(kind);
        other["body"]["host_id"] = json!(BOOT);
        assert_eq!(show(&other), Err(PROTOCOL));
    }
    let mut e = event();
    e["body"]["payload"] = json!({});
    assert_eq!(show(&e), Err(PROTOCOL));
    e["body"]["kind"] = json!("future.kind");
    assert_eq!(show(&e).unwrap(), [alert.clone(), e.clone()]);
    e["body"]["event_id"] = json!("8");
    assert_eq!(show(&e), Err(PROTOCOL));
    e["body"]["event_id"] = json!("6");
    e["body"]["ts_wall"] = Value::Null;
    assert_eq!(show(&e), Err(PROTOCOL));
}

#[test]
fn only_canonical_alert_ids_round_trip_through_ctl() {
    let show = |id| Operation::Show { id }.argv();
    let id = format!("{BOOT}/{}", u64::MAX);
    assert_eq!(show(id.clone()).unwrap(), ["alerts", "show", &id, "--json"]);
    for bad in [
        format!("{}/7", BOOT.to_uppercase()),
        format!("{}/7", BOOT.replace('-', "")),
        format!("{BOOT}/+7"),
        format!("{BOOT}/07"),
        format!("{BOOT}/7/8"),
        format!("{BOOT}/18446744073709551616"),
    ] {
        assert_eq!(show(bad), Err(INVALID));
    }
    let op = Operation::Show {
        id: format!("{BOOT}/7"),
    };
    let mut alert = item();
    alert["body"]["alert"]["boot_id"] = json!(BOOT.to_uppercase());
    assert_eq!(one(&op, &alert), Err(PROTOCOL));
}

#[test]
fn cursor_is_one_opaque_argument_with_common_limits() {
    let parse = |s: &str| {
        serde_json::from_value::<Operation>(json!({"op":"alerts.list","args":{"since":s}}))
    };
    for cursor in ["--json", "a/:?'&;", &"x".repeat(CURSOR_MAX_BYTES)] {
        let argv = parse(cursor).unwrap().argv().unwrap();
        assert_eq!(argv, ["alerts", "list", "--since", cursor, "--json"]);
    }
    for cursor in ["", "a b", "c\0x", &"x".repeat(CURSOR_MAX_BYTES + 1)] {
        assert!(parse(cursor).is_err());
    }
}

#[test]
fn requests_reject_changes_extra_arguments_and_invalid_limits() {
    for request in [
        json!({"op":"alerts.ack", "args":{"id":format!("{BOOT}/7")}}),
        json!({"op":"respond", "args":{"alert":{"boot_id":BOOT,"event_id":"7"},"action":"kill"}}),
        json!({"op":"status", "args":{"socket":"other"}}),
        json!({"op":"processes", "args":{}, "command":"other"}),
        json!({"op":"alerts.list", "args":{"limit":0}}),
        json!({"op":"alerts.list", "args":{"limit":PAGE_MAX_ITEMS + 1}}),
    ] {
        assert!(
            serde_json::from_value::<Operation>(request)
                .map_err(|_| INVALID)
                .and_then(|op| op.argv())
                .is_err()
        );
    }
}

#[test]
fn records_take_only_an_optional_canonical_store_key() {
    for name in ["actions", "allowlist"] {
        let argv = |args| {
            serde_json::from_value::<Operation>(json!({"op":format!("{name}.list"),"args":args}))
                .map_err(|_| INVALID)
                .and_then(|op| op.argv())
        };
        assert_eq!(argv(json!({})).unwrap(), [name, "list", "--json"]);
        for key in ["1", "9007199254740993", "9223372036854775807"] {
            assert_eq!(
                argv(json!({"before":key})).unwrap(),
                [name, "list", "--before", key, "--json"]
            );
        }
        for bad in [
            "",
            "0",
            "01",
            "-1",
            "+1",
            "1 ",
            "--json",
            "9223372036854775808",
        ] {
            assert_eq!(argv(json!({"before":bad})), Err(INVALID));
        }
        for bad in [json!({"before":1}), json!({"limit":1}), json!({"argv":[]})] {
            assert_eq!(argv(bad), Err(INVALID));
        }
    }
}

fn actions_page() -> Value {
    json!({"boot_id":BOOT,"next_before":"2","actions":[{
        "seq":"9007199254740993","at":"1","action":"alert.acknowledge","actor":"operator",
        "outcome":"ok","dry_run":false,"alert":{"boot_id":HOST,"event_id":"18446744073709551615"},
        "allowlist":null
    },{
        "seq":"2","at":"3","action":"allowlist.expire","actor":"agent","outcome":"ok",
        "dry_run":false,"alert":null,"allowlist":{"id":"7","scope":"user"}
    }]})
}

fn entries_page() -> Value {
    json!({"boot_id":BOOT,"next_before":"9007199254740993","entries":[{
        "id":"9007199254740993","scope":"path","value":{"hex":"2fff"},"rule":"rule\n1",
        "expires":null,"added":"18446744073709551615","added_by":{"id":"42"},"reason":"[redacted]"
    }]})
}

#[test]
fn action_history_is_metadata_only_and_alerts_can_refer_to_an_earlier_boot() {
    let op = Operation::Actions {
        before: Some("9007199254740994".into()),
    };
    let page = actions_page();
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    assert_eq!(one(&op, &entries_page()), Err(PROTOCOL));
    for (path, bad) in [
        ("/boot_id", json!(BOOT.to_uppercase())),
        ("/actions/0/seq", json!("9007199254740994")),
        ("/actions/0/at", json!(1)),
        ("/actions/0/actor", json!("agent")),
        ("/actions/0/alert", Value::Null),
        ("/actions/1/allowlist/id", json!("9223372036854775808")),
        ("/actions/1/dry_run", json!(true)),
        ("/next_before", json!("3")),
    ] {
        let mut invalid = page.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
    let mut private = page.clone();
    private["actions"][1]["allowlist"]["reason"] = json!("private");
    assert_eq!(one(&op, &private), Err(PROTOCOL));
    let mut wrong = page.clone();
    wrong["actions"][0].as_object_mut().unwrap().remove("actor");
    wrong["actions"][0]["actor_kind"] = json!("operator");
    assert_eq!(one(&op, &wrong), Err(PROTOCOL));
    let duplicate = page
        .to_string()
        .replacen("\"actor\":", "\"actor\":\"agent\",\"actor\":", 1);
    assert_eq!(decode(&op, duplicate.as_bytes()), Err(PROTOCOL));
}

#[test]
fn pending_exec_denial_requires_a_live_rule_intent_without_references() {
    let op = Operation::Actions { before: None };
    let mut page = actions_page();
    page["actions"][0] = json!({
        "seq":"3","at":"1","action":"block_exec","actor":"rule","outcome":"pending",
        "dry_run":false,"alert":null,"allowlist":null
    });
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    for (field, bad) in [
        ("action", json!("block_ip")),
        ("actor", json!("agent")),
        ("actor", json!("operator")),
        ("dry_run", json!(true)),
        ("alert", json!({"boot_id":BOOT,"event_id":"1"})),
        ("allowlist", json!({"id":"1","scope":"hash"})),
        ("target", json!("private")),
    ] {
        let mut invalid = page.clone();
        invalid["actions"][0][field] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
}

#[test]
fn manual_history_distinguishes_intent_preview_and_final_outcomes() {
    let op = Operation::Actions { before: None };
    let mut page = actions_page();
    for action in syte_common::ManualAction::ALL {
        page["actions"][0]["action"] = json!(format!("manual.{}", action.as_str()));
        for (outcome, live, preview) in [
            ("pending", true, false),
            ("done", true, false),
            ("simulated", false, true),
            ("failed", true, true),
            ("refused", true, true),
            ("ok", false, false),
            ("unknown", false, false),
        ] {
            page["actions"][0]["outcome"] = json!(outcome);
            for (dry_run, valid) in [(false, live), (true, preview)] {
                page["actions"][0]["dry_run"] = json!(dry_run);
                if valid {
                    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
                } else {
                    assert_eq!(one(&op, &page), Err(PROTOCOL));
                }
            }
        }
    }
}

#[test]
fn manual_history_requires_redacted_operator_and_alert_metadata() {
    let op = Operation::Actions { before: None };
    let mut page = actions_page();
    page["actions"][0]["action"] = json!("manual.restore");
    page["actions"][0]["outcome"] = json!("done");
    for (field, bad) in [
        ("action", json!("manual.block_exec")),
        ("action", json!("manual.restore.extra")),
        ("actor", json!("rule")),
        ("actor", json!("agent")),
        ("alert", Value::Null),
        ("allowlist", json!({"id":"1","scope":"path"})),
        ("target", json!("private")),
        ("receipt", json!("1")),
    ] {
        let mut invalid = page.clone();
        invalid["actions"][0][field] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
    page["actions"][0]["action"] = json!("quarantine");
    for (outcome, dry_run) in [("pending", false), ("failed", true)] {
        page["actions"][0]["outcome"] = json!(outcome);
        page["actions"][0]["dry_run"] = json!(dry_run);
        assert_eq!(one(&op, &page), Err(PROTOCOL));
    }
}

#[test]
fn allowlist_preserves_redaction_optional_user_fields_and_bounded_text() {
    let op = Operation::Allowlist { before: None };
    let mut page = entries_page();
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    assert_eq!(one(&op, &actions_page()), Err(PROTOCOL));
    page["entries"][0]["rule"] = Value::Null;
    page["entries"][0]["value"] = json!("x".repeat(16_387));
    for user in [json!({}), json!({"name":{"hex":"ff"}})] {
        page["entries"][0]["added_by"] = user;
        assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    }
    for (field, bad) in [
        ("added_by", json!({"id":42})),
        ("expires", json!("01")),
        ("scope", json!("other")),
        ("reason", json!("x".repeat(513))),
        ("rule", json!("x".repeat(257))),
        ("value", json!("x".repeat(16_388))),
        ("value", json!({"hex":"f"})),
    ] {
        let mut invalid = page.clone();
        invalid["entries"][0][field] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    }
    page["entries"][0].as_object_mut().unwrap().remove("reason");
    assert_eq!(one(&op, &page), Err(PROTOCOL));
}

#[test]
fn records_require_one_complete_bounded_descending_page() {
    for (op, mut page, field, key, cap) in [
        (
            Operation::Actions { before: None },
            actions_page(),
            "actions",
            "seq",
            32,
        ),
        (
            Operation::Allowlist { before: None },
            entries_page(),
            "entries",
            "id",
            8,
        ),
    ] {
        assert_eq!(decode(&op, b""), Err(PROTOCOL));
        assert_eq!(
            decode(&op, format!("{page}\n{page}").as_bytes()),
            Err(PROTOCOL)
        );
        let row = page[field][0].clone();
        page[field] = json!([]);
        assert_eq!(one(&op, &page), Err(PROTOCOL));
        page["next_before"] = Value::Null;
        assert!(one(&op, &page).is_ok());
        page[field] = json!({"items":[],"truncated":true});
        assert_eq!(one(&op, &page), Err(PROTOCOL));
        let mut rows = vec![row.clone(); cap];
        for (index, item) in rows.iter_mut().enumerate() {
            item[key] = json!((cap - index + 1).to_string());
        }
        page[field] = json!(rows);
        assert!(one(&op, &page).is_ok());
        page[field][1][key] = page[field][0][key].clone();
        assert_eq!(one(&op, &page), Err(PROTOCOL));
        let mut last = row;
        last[key] = json!("1");
        rows.push(last.clone());
        page[field] = json!(rows);
        assert_eq!(one(&op, &page), Err(PROTOCOL));
        page[field] = json!([last]);
        page["next_before"] = json!("1");
        assert_eq!(one(&op, &page), Err(PROTOCOL));
    }
}

#[test]
fn network_images_only_pass_key_and_file_from_a_validated_sample() {
    let op = Operation::Images {};
    assert_eq!(op.argv().unwrap(), ["observations", "--json"]);
    let mut doc = observation_sample();
    let p = &doc["processes"][0];
    assert_eq!(
        one(&op, &doc).unwrap(),
        [json!({
            "boot_id":BOOT, "stale":false,
            "images":[{"key":p["key"],"id":p["executable"]["id"],"path":p["executable"]["path"]}]
        })]
    );
    doc["processes"][0]["executable"] = Value::Null;
    assert_eq!(one(&op, &doc).unwrap()[0]["images"], json!([]));
    doc["processes"][0]["key"]["start_ns"] = json!(42);
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
}

#[test]
fn network_incidents_check_exact_membership_and_bounded_cursors() {
    let id = format!("{HOST}/9007199254740993");
    let list = Operation::Incidents {
        since: Some(Cursor::new("prev:A").unwrap()),
    };
    let show = Operation::Incident { id: id.clone() };
    assert_eq!(
        list.argv().unwrap(),
        [
            "incidents",
            "list",
            "--limit",
            "4",
            "--since",
            "prev:A",
            "--json"
        ]
    );
    assert_eq!(show.argv().unwrap(), ["incidents", "show", &id, "--json"]);
    assert_eq!(
        Operation::Incident {
            id: format!("{BOOT}/01")
        }
        .argv(),
        Err(INVALID)
    );
    for request in [
        json!({"op":"incidents.list","args":{"limit":5}}),
        json!({"op":"incidents.list","args":{"since":"a b"}}),
        json!({"op":"incidents.show","args":{"id":id,"socket":"other"}}),
        json!({"op":"network.images","args":{"pid":1}}),
    ] {
        assert!(serde_json::from_value::<Operation>(request).is_err());
    }
    let row = json!({"id":{"boot_id":HOST,"event_id":"9007199254740993"},"cursor":"next:B",
        "severity":"high","first_seen":"1","last_seen":"9","root":null,"session":null,
        "closed":null,"alert_count":"1"});
    let page = json!({"boot_id":BOOT,"cursor":"next:B","more":false,"incidents":[row]});
    let detail = json!({"boot_id":BOOT,"incident":row,"alerts":[{"boot_id":HOST,"event_id":"9"}]});
    assert_eq!(one(&list, &page).unwrap(), std::slice::from_ref(&page));
    assert_eq!(one(&show, &detail).unwrap(), std::slice::from_ref(&detail));
    let mut invalid = page.clone();
    invalid["cursor"] = json!("prev:A");
    assert_eq!(one(&list, &invalid), Err(PROTOCOL));
    invalid["incidents"][0]["cursor"] = json!("prev:A");
    assert_eq!(one(&list, &invalid), Err(PROTOCOL));
    invalid = page.clone();
    invalid["more"] = json!(true);
    assert_eq!(one(&list, &invalid), Err(PROTOCOL));
    invalid["incidents"] = json!(vec![row; 5]);
    assert_eq!(one(&list, &invalid), Err(PROTOCOL));
    for (field, bad) in [
        ("/incident/id/event_id", json!("9007199254740992")),
        ("/incident/alert_count", json!("2")),
        ("/alerts/0/event_id", json!(9)),
        (
            "/alerts",
            json!({"items":detail["alerts"],"truncated":true}),
        ),
    ] {
        let mut invalid = detail.clone();
        *invalid.pointer_mut(field).unwrap() = bad;
        assert_eq!(one(&show, &invalid), Err(PROTOCOL));
    }
}

#[test]
fn network_list_uses_the_network_cli_argv() {
    let args = |args: Value| {
        serde_json::from_value::<Operation>(json!({"op":"network.list","args":args}))
            .unwrap()
            .argv()
            .unwrap()
    };
    assert_eq!(args(json!({})), ["network", "--limit", "64", "--json"]);
    assert_eq!(
        args(json!({"limit":1})),
        ["network", "--limit", "1", "--json"]
    );
    let cursor = "18446744073709551615";
    assert_eq!(
        args(json!({"before":cursor,"limit":1})),
        ["network", "--before", cursor, "--limit", "1", "--json"]
    );
}

#[test]
fn network_list_accepts_only_bounded_read_arguments() {
    let args = |args: Value| {
        serde_json::from_value::<Operation>(json!({"op":"network.list","args":args}))
            .map_err(|_| INVALID)
            .and_then(|request| request.argv())
    };
    for bad in [
        json!({"before":null}),
        json!({"before":1}),
        json!({"before":"0"}),
        json!({"before":"01"}),
        json!({"before":"--json"}),
        json!({"limit":0}),
        json!({"limit":65}),
        json!({"pause":true}),
        json!({"protocol":"udp"}),
    ] {
        assert_eq!(args(bad), Err(INVALID));
    }
}

fn network_page() -> Value {
    json!({
        "boot_id": BOOT, "generation":"2", "at":"20", "wall":"50", "next_before":"10",
        "records":[{"boot_id":BOOT, "seq":"10", "fact":{
            "at":"14", "wall":"44", "phase":"listen", "actor":"caller",
            "process":{"pid":1,"start_ns":"3"}, "connection":{"protocol":"tcp","local":"[::]:443"}
        }}],
        "coverage":{"enabled":true,"paused":false,"udp":true,"dns":true,"accounting":true,
                    "detection":false,"history_ms":0,"checks":[]},
        "traffic":[{"start":"5","end":"15","process":{"pid":1,"start_ns":"3"},
                    "connection":{"protocol":"udp","remote":"192.0.2.9:53"},
                    "traffic":{"source":"syscall","sent":"18446744073709551615"}}],
        "dns":[{"at":"18","local":"192.0.2.1:4567","remote":"192.0.2.9:53",
                "question":"example.com","qtype":1,"netns":"7","answer":"192.0.2.2",
                "ttl_s":1,"expires":"21"}],
        "gaps":{"cursor_lost":false}
    })
}

#[test]
fn network_accepts_one_full_terminal_json_body_not_an_envelope() {
    let op = Operation::Network(NetworkParams::default());
    let mut page = network_page();
    let label = "\u{061c}".repeat(syte_common::limits::NAME_MAX_BYTES / 2);
    let context = json!({
        "peer":"192.0.2.9", "prefix":"192.0.2.0", "prefix_len":24,
        "source":label, "generation":"10", "published":"1", "expires":"51",
        "country":label, "country_code":"XX", "asn":64496, "organization":label
    });
    let mut row = page["records"][0].clone();
    row["fact"]["phase"] = json!("accept");
    row["fact"]["connection"] =
        json!({"protocol":"tcp", "direction":"inbound", "remote":"192.0.2.9:443"});
    page["records"] = Value::Array(
        (1..=64)
            .rev()
            .map(|seq| {
                row["seq"] = json!(seq.to_string());
                row.clone()
            })
            .collect(),
    );
    page["next_before"] = json!("1");
    page["context"] = Value::Array(vec![context; 64]);
    for key in ["traffic", "dns"] {
        page[key] = Value::Array(vec![page[key][0].clone(); 64]);
    }
    page["totals"] = Value::Array(
        (1..=64)
            .map(|pid| {
                json!({"since":"1","last":"20","netns":"7","protocol":"tcp","source":"syscall",
                       "process":{"pid":pid,"start_ns":"3"},"executable":"7:9",
                       "sent":"18446744073709551615","received":"0","incomplete":true})
            })
            .collect(),
    );
    // ctl terminal_json escapes unsafe characters and appends one LF.
    let line = format!("{page}\n").replace('\u{061c}', "\\u061c");
    assert!(line.len() < LINE_MAX_BYTES && line.len() < MAX_OUTPUT);
    assert_eq!(
        decode(&op, line.as_bytes()).unwrap(),
        std::slice::from_ref(&page)
    );
    let envelope = json!({"v":1,"id":"1","type":"network","body":page});
    assert_eq!(one(&op, &envelope), Err(PROTOCOL));
}

#[test]
fn network_requires_one_exact_scoped_page_and_cursor_progress() {
    let op = Operation::Network(NetworkParams {
        before: Some(11),
        limit: 1,
    });
    let page = network_page();
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    assert_eq!(decode(&op, b""), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{page}\n{page}").as_bytes()),
        Err(PROTOCOL)
    );
    for (field, value) in [
        ("/coverage/paused", json!(true)),
        ("/coverage/dns", json!(false)),
        ("/coverage/accounting", json!(false)),
        ("/dns/0/expires", json!("20")),
        ("/traffic/0/traffic/source", json!("socket_counter")),
        ("/records/0/fact/actor", json!("originator")),
        ("/records/0/seq", json!("11")),
        ("/next_before", json!("11")),
        ("/gaps/cursor_lost", json!(true)),
    ] {
        let mut invalid = page.clone();
        *invalid.pointer_mut(field).unwrap() = value;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{field}");
    }
    let mut invalid = page.clone();
    invalid["dns"][0]["payload"] = json!("unexpected");
    assert_eq!(one(&op, &invalid), Err(PROTOCOL));
    let mut oversized = page.clone();
    let mut record = page["records"][0].clone();
    record["seq"] = json!("9");
    oversized["records"].as_array_mut().unwrap().push(record);
    oversized["next_before"] = json!("9");
    assert_eq!(one(&op, &oversized), Err(PROTOCOL));
}

#[test]
fn network_accepts_binds_and_unknown_udp_peers_but_no_placeholder() {
    let op = Operation::Network(NetworkParams::default());
    let mut page = network_page();
    let socket = json!({"netns":"7", "lifetime":"9"});
    let unnamed = json!({"protocol":"udp", "direction":"outbound", "local":"192.0.2.1:4567"});
    let mut send = page["records"][0].clone();
    send["seq"] = json!("11");
    send["fact"]["phase"] = json!("udp_send");
    send["fact"]["socket"] = socket.clone();
    send["fact"]["connection"] = unnamed.clone();
    page["records"][0]["fact"]["phase"] = json!("udp_bind");
    page["records"][0]["fact"]["connection"] = json!({"protocol":"udp", "local":"[::]:4567"});
    page["records"].as_array_mut().unwrap().insert(0, send);
    let mut known = page["traffic"][0].clone();
    known["peer_source"] = json!("connected_socket");
    page["traffic"][0]["connection"] = unnamed;
    page["traffic"][0]["socket"] = socket;
    page["traffic"].as_array_mut().unwrap().push(known);
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    for (path, bad) in [
        ("/records/0/fact/connection/remote", json!("0.0.0.0:0")),
        ("/records/0/fact/connection/direction", Value::Null),
        ("/records/0/fact/socket", Value::Null),
        ("/records/1/fact/connection/remote", json!("192.0.2.9:53")),
        ("/records/1/fact/connection/direction", json!("inbound")),
        ("/records/1/fact/connection/local", Value::Null),
        ("/traffic/0/connection/remote", json!("0.0.0.0:0")),
        ("/traffic/0/connection/direction", Value::Null),
        ("/traffic/0/socket", Value::Null),
        ("/traffic/0/peer_source", json!("message")),
        ("/traffic/1/peer_source", json!("resolver")),
        ("/records/0/fact/peer_source", json!("message")),
        ("/records/1/fact/peer_source", json!("connected_socket")),
    ] {
        let mut invalid = page.clone();
        let (parent, field) = path.rsplit_once('/').unwrap();
        let parent = invalid
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap();
        if bad.is_null() {
            parent.remove(field);
        } else {
            parent.insert(field.into(), bad);
        }
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
}

#[test]
fn network_totals_preserve_distinct_groups_only_with_live_accounting() {
    let op = Operation::Network(NetworkParams {
        limit: 1,
        ..Default::default()
    });
    let mut page = network_page();
    page["records"] = json!([]);
    page["traffic"] = json!([]);
    page["dns"] = json!([]);
    page["coverage"]["dns"] = json!(false);
    page.as_object_mut().unwrap().remove("next_before");
    page["totals"] = json!([]);
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    for field in ["accounting", "paused"] {
        let mut muted = page.clone();
        muted["coverage"][field] = json!(field == "paused");
        assert_eq!(one(&op, &muted), Err(PROTOCOL));
        muted.as_object_mut().unwrap().remove("totals");
        assert!(one(&op, &muted).is_ok());
    }
    page["totals"] = json!([
        {"since":"1","last":"20","netns":"7","protocol":"tcp","source":"syscall",
         "process":{"pid":1,"start_ns":"3"},"executable":"7:9","sent":"0"},
        {"since":"1","last":"10","netns":"7","protocol":"udp","source":"syscall",
         "process":{"pid":1,"start_ns":"3"},"executable":"7:9","received":"8"},
        {"since":"1","last":"5","netns":"7","protocol":"tcp","source":"syscall","sent":"2"},
        {"since":"1","last":"5","netns":"7","protocol":"tcp","source":"socket_counter","sent":"9"}
    ]);
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    for (path, bad) in [
        ("/coverage/udp", json!(false)),
        ("/coverage/accounting", json!(false)),
        ("/coverage/paused", json!(true)),
        ("/totals/0/sent", json!(0)),
        ("/totals/0/executable", json!("7:0")),
        ("/totals/0/process/start_ns", json!("21")),
        ("/totals/0/source", json!("socket_counter")),
        ("/totals/1/since", json!("2")),
        ("/totals/1/protocol", json!("tcp")),
        ("/totals/3/protocol", json!("udp")),
    ] {
        let mut invalid = page.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
    page["totals"][0]["direction"] = json!("outbound");
    assert_eq!(one(&op, &page), Err(PROTOCOL));
}

#[test]
fn network_activity_is_optional_and_needs_detection() {
    let op = Operation::Network(NetworkParams::default());
    let mut page = network_page();
    page["coverage"]["detection"] = json!(true);
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    page["activity"] = json!([]);
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    page["activity"] = json!([{"kind":"first_peer","at":"14","wall":"44","process":{"pid":1,"start_ns":"3"},
        "netns":"7","protocol":"udp","peer":"192.0.2.9:53","peer_source":"message","omitted":"2"}]);
    page["gaps"]["activity"] = json!("1");
    assert_eq!(one(&op, &page).unwrap(), std::slice::from_ref(&page));
    for (path, bad) in [
        ("/coverage/detection", json!(false)),
        ("/activity/0/kind", json!("threat")),
        ("/activity/0/at", json!("21")),
        ("/activity/0/peer", json!("0.0.0.0:0")),
        ("/activity/0/kind", json!("periodic")),
    ] {
        let mut invalid = page.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
}

#[test]
fn observations_allow_only_the_fixed_sample_read() {
    let args = |args: Value| {
        serde_json::from_value::<Operation>(json!({"op":"observations","args":args}))
            .map_err(|_| INVALID)
            .and_then(|request| request.argv())
    };
    assert_eq!(args(json!({})).unwrap(), ["observations", "--json"]);
    for bad in [json!({"pid":1}), json!({"limit":10}), json!({"json":true})] {
        assert_eq!(args(bad), Err(INVALID));
    }
}

fn observation_sample() -> Value {
    let gaps = json!({"missing":0,"denied":1,"failed":0,"malformed":0,"stale":0,"limited":0,
        "other_namespace":0,"unmatched":0});
    json!({
        "boot_id":BOOT,"observed_ns":"9007199254740993","age_ns":"18446744073709551615",
        "stale":false,"incomplete":true,"eligible":512,"offered":1,
        "processes":[{"key":{"pid":42,"start_ns":"9007199254740993"},"state":"S",
            "cpu_ticks":"381","rss_bytes":"4096000","service":null,"executable":{
            "id":"2049:18446744073709551616","path":{"hex":"2fff","truncated":true},
            "size_bytes":"18446744073709551615","mode":33261,"mtime_secs":"-9223372036854775808"}}],
        "sockets":[{"owner":{"pid":42,"start_ns":"9007199254740993"},"inode":"41",
            "connection":{"protocol":"tcp","local":"192.0.2.1:8080","remote":"[2001:db8::1]:443"},
            "listening":false}],
        "gaps":gaps,"socket_gaps":{"missing":0,"denied":0,"failed":0,"malformed":0,
            "stale":0,"limited":0,"other_namespace":3,"unmatched":0}
    })
}

#[test]
fn observation_samples_keep_both_gap_groups_and_connection_fields() {
    let op = Operation::Observations {};
    let doc = observation_sample();
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    assert_eq!(decode(&op, b""), Err(PROTOCOL));
    assert_eq!(
        decode(&op, format!("{doc}\n{doc}").as_bytes()),
        Err(PROTOCOL)
    );
    let mut truncated = doc.clone();
    truncated["processes"] = json!({"items":doc["processes"],"truncated":true});
    assert_eq!(one(&op, &truncated), Err(PROTOCOL));
    let mut missing_counter = doc.clone();
    missing_counter["socket_gaps"]
        .as_object_mut()
        .unwrap()
        .remove("unmatched");
    assert_eq!(one(&op, &missing_counter), Err(PROTOCOL));
    let mut over = doc.clone();
    over["offered"] = json!(513);
    assert_eq!(one(&op, &over), Err(PROTOCOL));
    for (path, bad) in [
        ("/age_ns", json!(1)),
        ("/stale", json!("no")),
        ("/processes/0/executable/mode", json!(-1)),
        ("/sockets/0/connection/local", json!("192.0.2.1")),
        ("/sockets/0/connection/protocol", json!("TCP")),
        ("/gaps", json!(0)),
        ("/gaps/denied", json!(-1)),
    ] {
        let mut invalid = doc.clone();
        let ptr = invalid.pointer_mut(path).unwrap();
        *ptr = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
    let mut extra = doc.clone();
    extra["extra"] = json!(true);
    assert_eq!(one(&op, &extra), Err(PROTOCOL));
    let mut null_exec = doc.clone();
    null_exec["processes"][0]["executable"] = Value::Null;
    assert!(one(&op, &null_exec).is_ok());
    let mut no_remote = doc.clone();
    no_remote["sockets"][0]["connection"]
        .as_object_mut()
        .unwrap()
        .remove("remote");
    assert!(one(&op, &no_remote).is_ok());
}

#[test]
fn observation_tcp_state_is_optional_and_must_match_the_socket() {
    let op = Operation::Observations {};
    let mut doc = observation_sample();
    let mut listener = doc["sockets"][0].clone();
    listener["inode"] = json!("42");
    listener["listening"] = json!(true);
    listener["connection"]
        .as_object_mut()
        .unwrap()
        .remove("remote");
    doc["sockets"].as_array_mut().unwrap().push(listener);
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));

    doc["sockets"][0]["tcp_state"] = json!("established");
    doc["sockets"][1]["tcp_state"] = json!("listen");
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    for (path, bad) in [
        ("/sockets/0/tcp_state", json!("listen")),
        ("/sockets/1/tcp_state", json!("established")),
        ("/sockets/0/connection/protocol", json!("udp")),
        ("/sockets/0/tcp_state", json!("ESTABLISHED")),
        ("/sockets/0/tcp_state", Value::Null),
    ] {
        let mut invalid = doc.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
    doc["sockets"][1]["extra"] = json!(true);
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
}

#[test]
fn observation_flows_keep_exact_counts_and_independent_lifetimes() {
    let op = Operation::Observations {};
    let mut doc = observation_sample();
    doc["tcp_flows"] = json!([
        {"process":{"pid":7,"start_ns":"10"},"remote":"[2001:db8::1]:443",
         "started":"11","closed":"9007199254740994","failed":false,
         "sent":"18446744073709551615","received":"0"},
        {"process":{"pid":8,"start_ns":"1"},"remote":"192.0.2.2:80",
         "started":"2","established":"12","failed":false}
    ]);
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    for (path, bad) in [
        ("/tcp_flows/0/sent", json!(1)),
        ("/tcp_flows/0/received", json!("00")),
        ("/tcp_flows/0/closed", json!("11")),
        ("/tcp_flows/1/failed", json!(true)),
        ("/tcp_flows/1/established", Value::Null),
    ] {
        let mut invalid = doc.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{path}");
    }
    doc["tcp_flows"][0]["extra"] = json!(true);
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
}

#[test]
fn observation_datagrams_require_complete_lists_and_plain_questions() {
    let op = Operation::Observations {};
    let mut doc = observation_sample();
    let packet = json!({"local":"192.0.2.1:4000","remote":"192.0.2.2:53","outbound":true,
        "at":"9007199254740995","bytes":29,"query":"example.com"});
    doc["udp_activity"] = json!([packet]);
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    doc["tcp_flows"] = json!([]);
    assert_eq!(one(&op, &doc).unwrap(), std::slice::from_ref(&doc));
    for (field, bad) in [
        ("outbound", json!(false)),
        ("bytes", json!(28)),
        ("query", json!("Example.com")),
        ("query", json!({"str":"example.com","truncated":true})),
        ("payload", json!("raw")),
    ] {
        let mut invalid = doc.clone();
        invalid["udp_activity"][0][field] = bad;
        assert_eq!(one(&op, &invalid), Err(PROTOCOL), "{field}");
    }
    doc["udp_activity"] = json!({"items":[packet],"truncated":true});
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
    doc["udp_activity"] = Value::Array(vec![packet; 65]);
    assert_eq!(one(&op, &doc), Err(PROTOCOL));
}

#[test]
fn dropping_reader_reaps_a_blocked_child() {
    use rustix::process::{WaitOptions, waitpid};

    let mut reader = Reader(
        spawn::spawn(
            OsStr::new("/usr/bin/sleep"),
            &["5".into()],
            Vec::new(),
            None,
        )
        .unwrap(),
    );
    let pid = reader.0.id();
    assert!(reader.0.try_wait().unwrap().is_none());
    drop(reader);
    assert_eq!(
        waitpid(Some(pid), WaitOptions::NOHANG).unwrap_err(),
        rustix::io::Errno::CHILD
    );
}

#[test]
fn request_bytes_queue_and_shutdown_are_bounded() {
    let (requests, input) = sync_channel(1);
    let (_, replies) = sync_channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let bridge = Bridge {
        requests,
        replies,
        closed: Arc::clone(&closed),
    };
    bridge.submit(b"{}\0{}");
    bridge.submit(&[b'x'; MAX_REQUEST + 1]);
    assert!(input.try_recv().is_err());
    bridge.submit(&[b'x'; MAX_REQUEST]);
    bridge.submit(b"{}");
    assert_eq!(input.try_recv().unwrap().1.len(), MAX_REQUEST);
    assert!(input.try_recv().is_err());
    drop(bridge);
    assert!(closed.load(Ordering::Relaxed));
    assert_eq!(check_time(Instant::now() + DEADLINE, &closed), Err(TIMEOUT));
}

#[test]
fn malformed_or_oversized_output_never_returns_partial_data() {
    let op = Operation::Status {};
    assert_eq!(decode(&op, b"\xff"), Err(PROTOCOL));
    assert_eq!(decode(&op, &vec![b' '; LINE_MAX_BYTES + 1]), Err(TOO_LARGE));
    assert_eq!(decode(&op, &vec![b'\n'; MAX_OUTPUT + 1]), Err(TOO_LARGE));
    assert_eq!(check_exit(ExitStatus::from_raw(5 << 8)), Err(PROTOCOL));
    assert_eq!(
        check_exit(ExitStatus::from_raw(3 << 8)),
        Err("Agent is not running")
    );
}

#[test]
fn missing_alert_exit_is_distinct_from_a_refused_read() {
    assert_eq!(check_exit(ExitStatus::from_raw(17 << 8)), Err("Not found"));
    assert_eq!(
        check_exit(ExitStatus::from_raw(1 << 8)),
        Err("Agent refused the request or the data is unavailable")
    );
}

#[test]
fn oversized_alert_detail_rejects_the_whole_evidence_set() {
    let show = Operation::Show {
        id: format!("{BOOT}/7"),
    };
    let mut alert = item();
    alert["body"]["alert"]["payload"]["evidence"]["events"] = Value::Array(
        (1..=5)
            .map(|i| json!({"boot_id":BOOT, "event_id":i.to_string()}))
            .collect(),
    );
    let mut detail = alert.to_string();
    for i in 1..=5 {
        let mut cited = event();
        cited["body"]["event_id"] = json!(i.to_string());
        cited["body"]["future"] = json!("x".repeat(LINE_MAX_BYTES - 1024));
        detail.push('\n');
        detail.push_str(&cited.to_string());
        if i == 4 {
            assert_eq!(decode(&show, detail.as_bytes()).unwrap().len(), 5);
        }
    }
    assert!(detail.len() > MAX_OUTPUT);
    assert_eq!(decode(&show, detail.as_bytes()), Err(TOO_LARGE));
}

#[test]
fn oversized_alert_page_must_be_read_again_without_committing_a_prefix() {
    let list = Operation::List {
        since: None,
        limit: Some(5),
        unacked: false,
    };
    let mut page = String::new();
    for i in 1..=5 {
        let mut line = item();
        line["body"]["alert"]["event_id"] = json!(i.to_string());
        line["body"]["cursor"] = json!(format!("opaque:{i}"));
        line["body"]["future"] = json!("x".repeat(LINE_MAX_BYTES - 1024));
        page.push_str(&line.to_string());
        page.push('\n');
        if i == 1 {
            assert_eq!(decode(&list, page.as_bytes()).unwrap(), [line]);
        }
    }
    assert!(page.len() > MAX_OUTPUT);
    assert_eq!(decode(&list, page.as_bytes()), Err(TOO_LARGE));
}

#[test]
fn expired_and_closed_requests_do_not_run_ctl() {
    let bytes = br#"{"id":3,"op":"status","args":{}}"#;
    let closed = AtomicBool::new(false);
    let now = Instant::now();
    let response = reply(bytes, now, &closed).unwrap().parts.next().unwrap();
    let body: Value = serde_json::from_slice(response.as_bytes()).unwrap();
    assert_eq!(body, json!({"id":3,"ok":false,"data":[],"error":TIMEOUT}));
    assert!(reply(bytes, now - DELIVERY, &closed).is_none());
    closed.store(true, Ordering::Relaxed);
    assert!(reply(bytes, now + DEADLINE, &closed).is_none());
}

#[test]
fn chunks_are_bounded_utf8_and_round_trip_exactly() {
    let text = format!(
        "{}é{}",
        "a".repeat(CHUNK_BYTES - 1),
        "b".repeat(CHUNK_BYTES)
    );
    let mut parts = Delivery::new(&text, Instant::now()).unwrap().parts;
    assert_eq!(parts.len(), 3);
    assert!(
        parts
            .as_slice()
            .iter()
            .all(|p| p.as_bytes().len() <= CHUNK_BYTES)
    );
    let joined: String = parts.by_ref().map(|p| p.into_string().unwrap()).collect();
    assert_eq!(joined, text);
}
