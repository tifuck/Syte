//! The proposed packaging assets (`packaging/alert-ack/`) say what the
//! design asks and nothing more. Read as text; nothing is installed.
#![cfg(test)]

use std::fs;
use std::path::PathBuf;

use antimalware_alert_ack::protocol::{ACTION_ID, BUS_NAME, INTERFACE, INTROSPECTION};

fn asset(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "../../packaging/alert-ack",
        name,
    ]
    .iter()
    .collect();
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn the_bus_policy_allows_root_to_own_and_readers_two_methods() {
    let conf = asset("org.antimalware.AlertAck1.conf");
    assert_eq!(conf.matches("<policy ").count(), 2);
    assert_eq!(conf.matches("<allow ").count(), 3);
    assert!(!conf.contains("<deny"));
    assert!(!conf.contains("context="));
    assert!(!conf.contains("user=\"*\""));
    assert!(!conf.contains("at_console"));
    let (root, readers) = conf.split_once("<policy group=\"antimalware\">").unwrap();
    assert!(root.contains(&format!(
        "<policy user=\"root\">\n    <allow own=\"{BUS_NAME}\"/>"
    )));
    assert_eq!(readers.matches("own=").count(), 0);
    for member in ["Prepare", "Commit"] {
        let rule = format!(
            "<allow send_destination=\"{BUS_NAME}\"\n           send_interface=\"{INTERFACE}\"\n           send_member=\"{member}\"\n           send_type=\"method_call\"/>"
        );
        assert_eq!(readers.matches(&rule).count(), 1, "{member}");
    }
}

#[test]
fn the_interface_has_exactly_the_two_allowed_methods() {
    assert_eq!(INTROSPECTION.matches("<method ").count(), 2);
    assert!(INTROSPECTION.contains("<method name=\"Prepare\">"));
    assert!(INTROSPECTION.contains("<method name=\"Commit\">"));
    assert!(!INTROSPECTION.contains("<property"));
    assert!(!INTROSPECTION.contains("<signal"));
}

#[test]
fn the_action_needs_an_administrator_every_time() {
    let policy = asset("org.antimalware.alerts.policy");
    assert_eq!(policy.matches("<action ").count(), 1);
    assert!(policy.contains(&format!("<action id=\"{ACTION_ID}\">")));
    for default in [
        "<allow_any>no</allow_any>",
        "<allow_inactive>no</allow_inactive>",
        "<allow_active>auth_admin</allow_active>",
    ] {
        assert!(policy.contains(default), "{default}");
    }
    for weaker in [
        "_keep",
        "auth_self",
        "<allow_active>yes",
        "annotate",
        "imply",
    ] {
        assert!(!policy.contains(weaker), "{weaker}");
    }
}

#[test]
fn the_unit_is_independent_and_never_activated() {
    let unit = asset("antimalware-alert-ack.service");
    let directives: Vec<&str> = unit
        .lines()
        .filter(|l| !l.starts_with('#') && l.contains('='))
        .collect();
    for line in &directives {
        let key = line.split_once('=').unwrap().0;
        assert!(
            !matches!(
                key,
                "After"
                    | "Before"
                    | "Requires"
                    | "Wants"
                    | "BindsTo"
                    | "PartOf"
                    | "Requisite"
                    | "OnFailure"
                    | "Alias"
                    | "Also"
                    | "User"
            ),
            "{line}"
        );
    }
    for want in [
        "Type=dbus",
        &format!("BusName={BUS_NAME}"),
        "ExecStart=/usr/lib/antimalware/antimalware-alert-ack",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "WantedBy=multi-user.target",
    ] {
        assert!(directives.contains(&want), "{want}");
    }
    assert!(!unit.contains("antimalware-agent"));
}

#[test]
fn no_activation_file_or_local_rule_is_shipped() {
    let dir: PathBuf = [env!("CARGO_MANIFEST_DIR"), "../../packaging/alert-ack"]
        .iter()
        .collect();
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "README.md",
            "antimalware-alert-ack.service",
            "org.antimalware.AlertAck1.conf",
            "org.antimalware.alerts.policy",
        ]
    );
    let unit = asset("antimalware-alert-ack.service");
    assert!(!unit.contains("[D-BUS Service]"));
}
