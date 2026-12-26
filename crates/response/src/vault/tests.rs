//! Synthetic decisions only. No filesystem calls, not even for previews.

use syte_common::{BootId, EventId, FileEvidence, FileId, List, PathText, Sha256};

use super::*;

fn key(n: u64) -> EventKey {
    EventKey {
        boot_id: BootId::from_bytes([5; 16]),
        event_id: EventId::new(n),
    }
}

#[test]
fn force_only_acknowledges_package_uncertainty() {
    let mut params = RespondParams {
        alert: key(1),
        action: ManualAction::Quarantine,
        apply: None,
        receipt: None,
        force: false,
    };
    assert_eq!(request(&params), Err(refused("package_file")));
    params.force = true;
    assert_eq!(request(&params), Ok(None));
    params.receipt = Some(1);
    assert!(request(&params).is_err());
    params.action = ManualAction::Restore;
    assert!(request(&params).is_err());
    params.force = false;
    params.receipt = Some(0);
    assert!(request(&params).is_err());
    params.receipt = None;
    assert!(request(&params).is_err());
}

#[test]
fn evidence_requires_one_file_with_identity_and_digest_together() {
    let file = FileEvidence {
        path: PathText::from("/tmp/sample"),
        id: Some(FileId::new(1, 2)),
        sha256: Some(Sha256::from_bytes([3; 32])),
    };
    let mut evidence = Evidence::default();
    assert!(candidate(&evidence).is_err());
    evidence.files = List::from_items([file.clone()]);
    assert!(candidate(&evidence).is_ok());
    evidence.files = List::from_items([file.clone(), file.clone()]);
    assert!(candidate(&evidence).is_err());
    evidence.files = List::from_items([FileEvidence {
        id: None,
        ..file.clone()
    }]);
    assert!(candidate(&evidence).is_err());
    evidence.files = List::from_items([FileEvidence {
        sha256: None,
        ..file
    }]);
    assert!(candidate(&evidence).is_err());
}

#[test]
fn only_complete_staging_names_without_aliases() {
    let good = PathText::from("/var/tmp/sample-1.bin");
    assert_eq!(staging(&good), Ok(("/var/tmp", "sample-1.bin")));
    assert!(staging(&PathText::from_partial_bytes(good.as_bytes())).is_err());
    assert!(staging(&PathText::from_bytes(b"/tmp/a\xff")).is_err());
    for bad in [
        "tmp/a",
        "/tmp/..",
        "/tmp//a",
        "/tmp/sub/a",
        "/tmp/../etc/a",
        "/tmp/syte-agent",
        "/tmp/systemd-private-x",
        "/var/tmp/SyTe-agent",
        "/tmp/SYSTEMD-private-x",
        "/VAR/tmp/a",
        "/Tmp/a",
        "/tmp/a\0b",
        "/var/tmp/",
        "/var/lib/syte/quarantine/1",
        "/usr/bin/sh",
        "/proc/self/exe",
        "/etc/passwd",
    ] {
        assert!(staging(&PathText::from(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn restore_is_bound_to_the_original_alert_action_receipt_and_file() {
    let params = RespondParams {
        alert: key(1),
        action: ManualAction::Restore,
        apply: None,
        receipt: Some(7),
        force: false,
    };
    let mut effect = ManualReceipt {
        seq: 7,
        alert: params.alert,
        action: ManualAction::Quarantine,
        target: ManualTarget::File {
            path: PathText::from("/tmp/sample"),
            id: FileId::new(1, 2),
            sha256: Sha256::from_bytes([3; 32]),
            mode: 0o640,
        },
    };
    assert!(original(&params, None).is_err());
    assert_eq!(original(&params, Some(&effect)), Ok(effect.target.clone()));
    effect.seq = 8;
    assert!(original(&params, Some(&effect)).is_err());
    effect.seq = 7;
    effect.alert = key(2);
    assert!(original(&params, Some(&effect)).is_err());
    effect.alert = params.alert;
    effect.action = ManualAction::Restore;
    assert!(original(&params, Some(&effect)).is_err());
    effect.action = ManualAction::Quarantine;
    effect.target = ManualTarget::Address {
        ip: std::net::Ipv4Addr::LOCALHOST.into(),
    };
    assert!(original(&params, Some(&effect)).is_err());
}
