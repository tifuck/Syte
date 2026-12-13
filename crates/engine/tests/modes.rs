//! Per-rule enable and disable (RULES.md 9.3 to 9.5): the effective mode
//! of every status under every override and global mode, and what the
//! rule set does with disabled and deprecated rules and their overrides.
#![cfg(test)]

mod common;

use antimalware_common::Mode;
use antimalware_engine::rules::{
    Code, PackStatus, RuleFile, Source, Status, effective_mode, load_rule_set,
};

#[test]
fn every_row_of_the_mode_table() {
    use Mode::{Audit, Off, Protect};
    let globals = [Off, Audit, Protect];
    // Without an override mode: rows 3 to 5 of 9.3.
    for global in globals {
        assert_eq!(effective_mode(None, Status::Stable, global), global);
        let capped = if global == Off { Off } else { Audit };
        assert_eq!(effective_mode(None, Status::Experimental, global), capped);
        assert_eq!(effective_mode(None, Status::Disabled, global), Off);
        assert_eq!(effective_mode(None, Status::Deprecated, global), Off);
    }
    // An override mode wins over the status and the global mode, `off`
    // included, except for a deprecated rule.
    for global in globals {
        for mode in [Off, Audit, Protect] {
            for status in [Status::Stable, Status::Experimental, Status::Disabled] {
                assert_eq!(
                    effective_mode(Some(mode), status, global),
                    mode,
                    "{status:?} {mode:?} {global:?}"
                );
            }
            assert_eq!(effective_mode(Some(mode), Status::Deprecated, global), Off);
        }
    }
}

fn pack_rule(n: u32, status: &str) -> (String, String) {
    let id = format!("LNX-EXEC-{n:04}");
    let text = format!(
        "format: 1\nid: {id}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nstatus: {status}\nevent: process.exec\n"
    );
    (format!("execution/{id}.yaml"), text)
}

fn files<'a>(pack: &'a [(String, String)], local: &'a [(&str, String)]) -> Vec<RuleFile<'a>> {
    pack.iter()
        .map(|(path, text)| RuleFile {
            source: Source::PackagedPack,
            path,
            bytes: text.as_bytes(),
        })
        .chain(local.iter().map(|(path, text)| RuleFile {
            source: Source::Local,
            path,
            bytes: text.as_bytes(),
        }))
        .collect()
}

fn over(id: &str, rest: &str) -> String {
    format!("format: 1\noverride: {id}\n{rest}")
}

#[test]
fn the_rule_set_gives_each_rule_its_effective_mode() {
    let pack = [
        pack_rule(1, "stable"),
        pack_rule(2, "experimental"),
        pack_rule(3, "disabled"),
        pack_rule(4, "deprecated"),
        pack_rule(5, "disabled"),
        pack_rule(6, "experimental"),
        pack_rule(7, "stable"),
    ];
    let local = [
        // `ctl rules enable` of a rule shipped disabled.
        (
            "ctl-LNX-EXEC-0003.rules.yaml",
            over("LNX-EXEC-0003", "mode: audit\n"),
        ),
        // An operator's protect on an experimental rule.
        ("ops.rules.yaml", over("LNX-EXEC-0002", "mode: protect\n")),
        // Deprecated stays off, with W004.
        ("old.rules.yaml", over("LNX-EXEC-0004", "mode: protect\n")),
        // No mode: the status decides.
        ("sev.rules.yaml", over("LNX-EXEC-0006", "severity: high\n")),
        // `ctl rules disable`.
        (
            "ctl-LNX-EXEC-0007.rules.yaml",
            over("LNX-EXEC-0007", "mode: off\n"),
        ),
        // An id the pack no longer has.
        ("gone.rules.yaml", over("LNX-EXEC-0099", "mode: off\n")),
    ];
    let set = load_rule_set(&files(&pack, &local));
    assert_eq!(set.pack(), PackStatus::Loaded);
    // Disabled and deprecated rules are loaded and hold their ids.
    assert_eq!(set.rules().len(), 7);
    let codes: Vec<(&str, Code)> = set
        .diagnostics()
        .iter()
        .map(|d| (d.path(), d.code()))
        .collect();
    assert_eq!(
        codes,
        [
            ("gone.rules.yaml", Code::W003),
            ("old.rules.yaml", Code::W004)
        ]
    );
    let modes = |global| -> Vec<Mode> {
        set.rules()
            .iter()
            .map(|r| set.effective_mode(r, global))
            .collect()
    };
    use Mode::{Audit, Off, Protect};
    assert_eq!(
        modes(Protect),
        [Protect, Protect, Audit, Off, Off, Audit, Off]
    );
    assert_eq!(modes(Audit), [Audit, Protect, Audit, Off, Off, Audit, Off]);
    assert_eq!(modes(Off), [Off, Protect, Audit, Off, Off, Off, Off]);

    let rule = &set.rules()[2];
    let found = set.override_for(rule.id()).unwrap();
    assert_eq!(found.path(), "ctl-LNX-EXEC-0003.rules.yaml");
    assert_eq!(found.mode(), Some(Audit));
    assert!(set.override_for(set.rules()[0].id()).is_none());
}

#[test]
fn an_invalid_disabled_rule_still_fails_its_pack() {
    let (path, text) = pack_rule(1, "disabled");
    let broken = text.replace("event: process.exec\n", "event: process.nothing\n");
    let pack = [(path, broken), pack_rule(2, "stable")];
    let set = load_rule_set(&files(&pack, &[]));
    assert_eq!(set.pack(), PackStatus::Failed);
    assert!(set.rules().is_empty());
}

#[test]
fn an_override_in_a_pack_fails_the_pack() {
    let pack = [
        pack_rule(1, "stable"),
        (
            "execution/LNX-EXEC-0002.yaml".to_owned(),
            over("LNX-EXEC-0001", "mode: off\n"),
        ),
    ];
    let set = load_rule_set(&files(&pack, &[]));
    assert_eq!(set.pack(), PackStatus::Failed);
    let codes: Vec<Code> = set.diagnostics().iter().map(|d| d.code()).collect();
    assert_eq!(codes, [Code::R006]);
}

#[test]
fn a_hand_written_and_a_ctl_override_for_one_rule_conflict() {
    // RULES.md 9.5: ctl refuses to write the second file; if an operator
    // adds one anyway, the later file in path order is skipped with R036.
    let pack = [pack_rule(1, "stable")];
    let local = [
        (
            "ctl-LNX-EXEC-0001.rules.yaml",
            over("LNX-EXEC-0001", "mode: off\n"),
        ),
        (
            "local.rules.yaml",
            over("LNX-EXEC-0001", "severity: high\n"),
        ),
    ];
    let set = load_rule_set(&files(&pack, &local));
    assert_eq!(set.skipped_files(), [Box::from("local.rules.yaml")]);
    let codes: Vec<Code> = set.diagnostics().iter().map(|d| d.code()).collect();
    assert_eq!(codes, [Code::R036]);
    assert_eq!(set.effective_mode(&set.rules()[0], Mode::Audit), Mode::Off);
}
