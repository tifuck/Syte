//! `syte-ctl update` end to end, offline: a `file://` mirror of
//! signed releases (runtime-generated minisign keys), portable bundles
//! with ELF-header fixtures that are never executed, and an installation
//! staged by the real `packaging/install.sh --stage` under /tmp.
#![cfg(test)]

#[allow(dead_code)]
mod support;
#[allow(dead_code)]
#[path = "../../common/src/update/test_signer.rs"]
mod test_signer;

use std::fs::{self, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use sha2::Digest;
use support::output;
use test_signer::Signer;

const CTL: &str = env!("CARGO_BIN_EXE_syte-ctl");
const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 64 bytes: an ELF64 little-endian header with only the machine set.
fn header(machine: u16) -> Vec<u8> {
    let mut h = b"\x7fELF\x02\x01".to_vec();
    h.extend([0; 12]);
    h.extend(machine.to_le_bytes());
    h.extend([0; 44]);
    h
}

/// Writes a file with `mode`. install.sh refuses directories writable by
/// group or others, which a test runner's umask may leave.
fn write(path: &Path, bytes: &[u8], mode: u32) {
    let parent = path.parent().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(parent)
        .unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

struct World {
    dir: PathBuf,
    stage: PathBuf,
    build: PathBuf,
    mirror: PathBuf,
    status: PathBuf,
    config: PathBuf,
    signer: Signer,
    other: Signer,
    arch: &'static str,
    sensor: Vec<u8>,
}

struct Bundle {
    name: String,
    archive: PathBuf,
    digest: String,
    size: u64,
}

impl World {
    fn new(name: &str) -> Self {
        assert!(
            !rustix::process::getuid().is_root() && !rustix::process::geteuid().is_root(),
            "update staging tests require an unprivileged user"
        );
        let dir = std::env::temp_dir().join(format!("am-ctl-update-{}-{name}", std::process::id()));
        assert!(
            dir.starts_with("/tmp/"),
            "install.sh stages only under /tmp: run with TMPDIR unset or under /tmp"
        );
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let stage = dir.join("root");
        fs::create_dir(&stage).unwrap();
        fs::set_permissions(&stage, Permissions::from_mode(0o700)).unwrap();
        write(&stage.join("usr/lib/os-release"), b"ID=arch\n", 0o644);
        for d in ["build", "mirror", "keys"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join(d))
                .unwrap();
        }
        let arch = std::env::consts::ARCH;
        let machine = match arch {
            "x86_64" => 62,
            "aarch64" => 183,
            other => panic!("unsupported test architecture {other}"),
        };
        let _ = machine;
        Self {
            stage,
            build: dir.join("build"),
            mirror: dir.join("mirror"),
            status: dir.join("status.json"),
            config: dir.join("agent.toml"),
            signer: Signer::new(&dir.join("keys"), "release", *b"RELEASE1"),
            other: Signer::new(&dir.join("keys"), "other", *b"OTHERKEY"),
            arch: if arch == "x86_64" {
                "x86_64"
            } else {
                "aarch64"
            },
            sensor: header(247),
            dir,
        }
    }

    fn machine(&self) -> u16 {
        if self.arch == "x86_64" { 62 } else { 183 }
    }

    /// A CLI bundle of `version`, as bundle.sh lays it out, and its
    /// archive in the mirror.
    fn bundle(&self, version: &str) -> Bundle {
        self.bundle_with_installer(version, None)
    }

    fn bundle_with_installer(&self, version: &str, installer: Option<&[u8]>) -> Bundle {
        let name = format!("syte-{version}-linux-{}-cli", self.arch);
        let root = self.build.join(&name);
        let repo = Path::new(REPO);
        let copy = |from: &str, to: &str, mode: u32| {
            write(&root.join(to), &fs::read(repo.join(from)).unwrap(), mode);
        };
        if let Some(script) = installer {
            write(&root.join("install.sh"), script, 0o755);
        } else {
            copy("packaging/install.sh", "install.sh", 0o755);
        }
        copy("packaging/agent.toml", "etc/syte/agent.toml", 0o600);
        for unit in [
            "syte-agent.service",
            "syte-update.service",
            "syte-update.timer",
        ] {
            copy(
                &format!("packaging/{unit}"),
                &format!("usr/lib/systemd/system/{unit}"),
                0o644,
            );
        }
        for rule in [
            "pack.manifest",
            "behavior/command-and-control/LNX-C2-0001.yaml",
            "behavior/command-and-control/LNX-C2-0002.yaml",
            "behavior/command-and-control/LNX-C2-0003.yaml",
            "behavior/execution/LNX-EXEC-0001.yaml",
            "behavior/execution/LNX-EXEC-0004.yaml",
            "behavior/execution/LNX-EXEC-0008.yaml",
            "behavior/execution/LNX-EXEC-0009.yaml",
            "behavior/persistence/LNX-PERSIST-0001.yaml",
            "behavior/persistence/LNX-PERSIST-0002.yaml",
            "behavior/persistence/LNX-PERSIST-0003.yaml",
            "behavior/persistence/LNX-PERSIST-0005.yaml",
            "behavior/persistence/LNX-PERSIST-0006.yaml",
            "behavior/persistence/LNX-PERSIST-0007.yaml",
            "fim/sensitive.yaml",
            "fim/system.yaml",
            "ioc/eset-linux.ioc.txt",
            "yara/eset-linux.yar",
            "yara/reversinglabs-linux.yar",
            "yara/syte-test.yar",
        ] {
            copy(
                &format!("rules/{rule}"),
                &format!("usr/share/syte/rules/{rule}"),
                0o644,
            );
        }
        let mut ctl = header(self.machine());
        ctl.extend(format!("ctl {version}").as_bytes());
        write(&root.join("usr/bin/syte-ctl"), &ctl, 0o755);
        let mut agent = header(self.machine());
        agent.extend(&self.sensor);
        agent.extend(sha256(&self.sensor).as_bytes());
        agent.extend(format!("agent {version}").as_bytes());
        write(&root.join("usr/bin/syte-agent"), &agent, 0o755);
        let mut manifest = format!(
            "portable-v1 {version} {} 64 64 {}\n",
            self.arch,
            sha256(&self.sensor)
        );
        let mut files = vec!["install.sh".to_owned()];
        let mut dirs = vec![root.join("usr"), root.join("etc")];
        while let Some(d) = dirs.pop() {
            fs::set_permissions(&d, Permissions::from_mode(0o755)).unwrap();
            for entry in fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    let rel = path.strip_prefix(&root).unwrap();
                    files.push(rel.to_str().unwrap().to_owned());
                }
            }
        }
        files.sort();
        for f in files {
            let digest = sha256(&fs::read(root.join(&f)).unwrap());
            manifest.push_str(&format!("{digest}  {f}\n"));
        }
        write(&root.join("release.manifest"), manifest.as_bytes(), 0o644);
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        let archive = self.mirror.join(format!("{name}.tar.gz"));
        let status = Command::new("tar")
            .args(["--format=ustar", "--owner=0", "--group=0", "-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&self.build)
            .arg(&name)
            .status()
            .unwrap();
        assert!(status.success());
        let bytes = fs::read(&archive).unwrap();
        Bundle {
            name,
            digest: sha256(&bytes),
            size: bytes.len() as u64,
            archive,
        }
    }

    /// The signed manifest of `bundle` at `version`, published as the
    /// mirror's latest, signed by `signer`; `edit` changes the text after
    /// signing (tampering) when given.
    fn publish(&self, version: &str, bundle: &Bundle, signer: &Signer, edit: Option<(&str, &str)>) {
        let archive = bundle.archive.file_name().unwrap().to_str().unwrap();
        let text = format!(
            "#syte-release-manifest 1\nversion: {version}\ntag: v{version}\nchannel: stable\narch: {}\nmin_agent: 0.1.0\ncli_archive: {archive}\ncli_sha256: {}\ncli_size: {}\ndesktop_archive: syte-{version}-linux-{}-desktop.tar.gz\ndesktop_sha256: {}\ndesktop_size: 1\nexec_sensor_sha256: {}\n",
            self.arch,
            bundle.digest,
            bundle.size,
            self.arch,
            "0".repeat(64),
            sha256(&self.sensor),
        );
        let signature = signer.sign(text.as_bytes());
        let text = match edit {
            Some((from, to)) => text.replace(from, to),
            None => text,
        };
        fs::write(self.mirror.join("release-manifest.txt"), text).unwrap();
        fs::write(self.mirror.join("release-manifest.txt.minisig"), signature).unwrap();
    }

    fn configure(&self, keys: &[&Signer], enabled: bool, auto_apply: bool) {
        let keys: Vec<String> = keys
            .iter()
            .map(|s| format!("\"{}\"", s.public_key()))
            .collect();
        let text = format!(
            "[updates]\nenabled = {enabled}\nauto_apply = {auto_apply}\nbase_url = \"file://{}\"\npublic_keys = [{}]\n",
            self.mirror.display(),
            keys.join(", ")
        );
        write(&self.config, text.as_bytes(), 0o600);
    }

    fn ctl(&self, args: &[&str]) -> Output {
        let mut command = Command::new(CTL);
        command.args(["update"]).args(args);
        if args[0] != "status" {
            command.arg("--config").arg(&self.config);
        }
        command
            .arg("--root")
            .arg(&self.stage)
            .arg("--status-file")
            .arg(&self.status)
            .env_clear()
            .env("TMPDIR", self.dir.join("tmp"));
        output(&mut command)
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let out = self.ctl(args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn failure(&self, args: &[&str], code: i32, reason: &str) {
        let out = self.ctl(args);
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, format!("syte-ctl: {reason}\n").as_bytes());
    }

    fn installed(&self) -> String {
        let receipt = fs::read_to_string(self.stage.join("usr/lib/syte/portable.sha256")).unwrap();
        receipt.split_whitespace().next().unwrap().to_owned()
    }

    fn install_directly(&self, bundle: &Bundle) {
        let dir = self.build.join(&bundle.name);
        let digest = sha256(&fs::read(dir.join("release.manifest")).unwrap());
        let out = output(
            Command::new("sh")
                .arg("./install.sh")
                .arg("--stage")
                .arg(&self.stage)
                .args(["--cli", "--sha256", &digest])
                .current_dir(&dir),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn check_status_and_apply_against_a_signed_mirror() {
    let w = World::new("apply");
    fs::create_dir(w.dir.join("tmp")).unwrap();
    fs::set_permissions(w.dir.join("tmp"), Permissions::from_mode(0o700)).unwrap();
    let first = w.bundle("0.1.0");
    w.install_directly(&first);
    assert_eq!(w.installed(), "0.1.0");

    // Never checked: said so, nothing invented.
    let status = w.json(&["status", "--json"], 0);
    assert_eq!(status["current_version"], "0.1.0");
    assert_eq!(status["checked_at"], Value::Null);
    assert_eq!(status["latest_version"], Value::Null);
    assert_eq!(status["update_available"], false);
    let text = w.ctl(&["status"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("checked at        never"));

    // No configured key: the built-in release key is used, which did not
    // sign this release, so it fails closed.
    let second = w.bundle("0.2.0");
    w.publish("0.2.0", &second, &w.signer, None);
    w.configure(&[], true, true);
    let refused = w.json(&["check", "--json"], 1);
    assert_eq!(refused["verified"], false);
    assert_eq!(refused["update_available"], false);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("signature verification failed"),
        "{refused}"
    );

    // Verified and newer.
    w.configure(&[&w.signer], false, false);
    let checked = w.json(&["check", "--json"], 0);
    assert_eq!(checked["current_version"], "0.1.0");
    assert_eq!(checked["latest_version"], "0.2.0");
    assert_eq!(checked["verified"], true);
    assert_eq!(checked["update_available"], true);
    assert_eq!(checked["channel"], "stable");
    assert_eq!(checked["error"], Value::Null);
    assert!(checked["checked_at"].as_str().unwrap().ends_with('Z'));
    let meta = fs::metadata(&w.status).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o644);
    let saved: Value = serde_json::from_slice(&fs::read(&w.status).unwrap()).unwrap();
    assert_eq!(saved, checked);
    assert_eq!(w.json(&["status", "--json"], 0), checked);

    // Tampered after signing, or a configured key that did not sign it:
    // refused.
    w.publish(
        "0.2.0",
        &second,
        &w.signer,
        Some(("min_agent: 0.1.0", "min_agent: 0.0.1")),
    );
    for _ in 0..2 {
        let bad = w.json(&["check", "--json"], 1);
        assert_eq!(bad["verified"], false);
        assert_eq!(bad["latest_version"], Value::Null);
        assert!(
            bad["error"]
                .as_str()
                .unwrap()
                .contains("signature verification failed"),
            "{bad}"
        );
        w.publish("0.2.0", &second, &w.other, None);
    }
    // A rotation: the second configured key verifies.
    w.configure(&[&w.signer, &w.other], false, false);
    assert_eq!(w.json(&["check", "--json"], 0)["update_available"], true);
    w.configure(&[&w.signer], false, false);
    w.publish("0.2.0", &second, &w.signer, None);

    // The timer with updates disabled: nothing at all.
    let quiet = w.ctl(&["apply", "--auto"]);
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stdout.is_empty() && quiet.stderr.is_empty());
    assert_eq!(w.installed(), "0.1.0");

    // Apply: a changed agent, so the store is kept aside and copied back.
    // Keep the staged ancestors closed to writers even under umask 0002.
    for (relative, mode) in [("var", 0o755), ("var/lib", 0o755), ("var/lib/syte", 0o700)] {
        let path = w.stage.join(relative);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(&path)
            .unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    }
    let state = w.stage.join("var/lib/syte");
    write(&state.join("store.db"), b"alerts\n", 0o600);
    let applied = w.json(&["apply", "--json"], 0);
    assert_eq!(applied["current_version"], "0.2.0");
    assert_eq!(applied["update_available"], false);
    assert_eq!(w.installed(), "0.2.0");
    assert_eq!(
        fs::read(w.stage.join("usr/bin/syte-ctl")).unwrap(),
        fs::read(w.build.join(&second.name).join("usr/bin/syte-ctl")).unwrap()
    );
    assert_eq!(fs::read(state.join("store.db")).unwrap(), b"alerts\n");
    assert!(!w.stage.join("var/lib/syte.portable-old").exists());
    assert!(
        w.stage
            .join("usr/lib/systemd/system/syte-update.timer")
            .is_file()
    );
    let status = w.json(&["status", "--json"], 0);
    assert_eq!(status["current_version"], "0.2.0");
    assert_eq!(status["update_available"], false);

    // Up to date: no error, nothing to do.
    let same = w.json(&["check", "--json"], 0);
    assert_eq!(
        (
            same["latest_version"].as_str(),
            same["update_available"].as_bool()
        ),
        (Some("0.2.0"), Some(false))
    );
    let same = w.json(&["apply", "--json"], 0);
    assert_eq!(same["update_available"], false);

    // An older signed release is a refused downgrade.
    w.publish("0.1.0", &first, &w.signer, None);
    let older = w.json(&["check", "--json"], 1);
    assert_eq!(older["verified"], true);
    assert_eq!(older["update_available"], false);
    assert!(
        older["error"]
            .as_str()
            .unwrap()
            .contains("downgrade refused")
    );

    // A bundle whose bytes differ from the signed digest is never unpacked.
    let third = w.bundle("0.3.0");
    let wrong = Bundle {
        digest: "0".repeat(64),
        name: third.name.clone(),
        archive: third.archive.clone(),
        size: third.size,
    };
    w.publish("0.3.0", &wrong, &w.signer, None);
    let out = w.ctl(&["apply"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("SHA-256 differs from the signed manifest")
    );
    assert_eq!(w.installed(), "0.2.0");
    let status = w.json(&["status", "--json"], 0);
    assert!(
        status["error"]
            .as_str()
            .unwrap()
            .contains("SHA-256 differs")
    );

    // The timer with checks only, then with installs.
    w.publish("0.3.0", &third, &w.signer, None);
    w.configure(&[&w.signer], true, false);
    let out = w.ctl(&["apply", "--auto"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_eq!(w.installed(), "0.2.0");
    assert_eq!(w.json(&["status", "--json"], 0)["update_available"], true);
    w.configure(&[&w.signer], true, true);
    let out = w.ctl(&["apply", "--auto"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // An install is reported (in the journal under the timer).
    assert!(out.stderr.is_empty());
    assert!(String::from_utf8_lossy(&out.stdout).contains("current version   0.3.0"));
    assert_eq!(w.installed(), "0.3.0");
    assert_eq!(fs::read(state.join("store.db")).unwrap(), b"alerts\n");
}

#[test]
fn signed_update_failures_disclose_only_fixed_reasons_and_observed_versions() {
    let w = World::new("private-mirror");
    fs::create_dir(w.dir.join("tmp")).unwrap();
    let receipt = w.stage.join("usr/lib/syte/portable.sha256");
    write(&receipt, b"0.1.0 cli 1:fixture\n", 0o644);
    w.configure(&[&w.signer], true, true);
    let download = "update download failed";
    let activation = "update installation failed; check installed version and service state";
    w.failure(&["check", "--json"], 1, download);
    let missing = w.json(&["status", "--json"], 0);
    // The custom status file shares a private directory with other fixtures.
    assert_eq!(
        fs::metadata(&w.dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(missing["error"], download);
    assert_eq!(missing["verified"], false);
    assert_eq!(missing["latest_version"], Value::Null);

    // Both streams are private. A failed activation need not restore the receipt.
    let installer = br#"[ "$1" = --stage ] || exit 2
    echo "fixture-private-stdout $PWD"
    echo "fixture-private-stderr $2" >&2
    if [ -f "$2/change-receipt" ]; then
        echo '0.2.0 cli 1:fixture' > "$2/usr/lib/syte/portable.sha256"
    fi
    exit 23
    "#;
    let bundle = w.bundle_with_installer("0.2.0", Some(installer));
    w.publish("0.2.0", &bundle, &w.signer, None);
    let failed = |args: &[&str], reason: &str, current: &str| {
        w.failure(args, 1, reason);
        let saved: Value = serde_json::from_slice(&fs::read(&w.status).unwrap()).unwrap();
        assert_eq!(saved.as_object().unwrap().len(), 7);
        assert_eq!(saved["current_version"], current);
        assert_eq!(saved["latest_version"], "0.2.0");
        assert_eq!(saved["verified"], true);
        assert_eq!(saved["update_available"], current == "0.1.0");
        assert_eq!(saved["error"], reason);
        assert_eq!(w.json(&["status", "--json"], 0), saved);
        let text = w.ctl(&["status"]);
        assert!(text.status.success() && text.stderr.is_empty());
        let text = String::from_utf8(text.stdout).unwrap();
        assert!(text.contains(&format!("current version   {current}\n")));
        assert!(text.contains("latest version    0.2.0 (recorded manifest signature verified)"));
        assert!(text.ends_with(&format!("error             {reason}\n")));
        assert!(!text.contains("fixture-private") && !text.contains('/'));
    };
    let held = w.dir.join("held");
    fs::rename(&bundle.archive, &held).unwrap();
    failed(&["apply", "--auto"], download, "0.1.0");
    fs::rename(&held, &bundle.archive).unwrap();
    failed(&["apply", "--json"], activation, "0.1.0");
    write(&w.stage.join("change-receipt"), b"", 0o600);
    failed(&["apply", "--auto"], activation, "0.2.0");
    assert_eq!(w.installed(), "0.2.0");
}

#[test]
fn zero_exit_requires_a_matching_post_install_receipt() {
    let w = World::new("receipt");
    fs::create_dir(w.dir.join("tmp")).unwrap();
    // Choosing this build's version catches accidental CLI version fallback.
    let version = env!("CARGO_PKG_VERSION");
    let installer = br#"set -eu
    [ "$1" = --stage ]
    receipt=$2/usr/lib/syte/portable.sha256
    read -r outcome < "$2/outcome"
    case $outcome in
        missing) mv "$receipt" "$2/removed" ;;
        unchanged) : ;;
        *) printf '%s\n' "$outcome" > "$receipt" ;;
    esac
    echo private-installer-output >&2
    : > "$2/attempted"
    exit 0
    "#;
    let bundle = w.bundle_with_installer(version, Some(installer));
    w.publish(version, &bundle, &w.signer, None);
    // Check-only operations still work without a portable installation.
    w.configure(&[&w.signer], true, false);
    let checked = w.json(&["check", "--json"], 0);
    assert_eq!(checked["current_version"], version);
    assert_eq!(checked["verified"], true);
    let timer = w.ctl(&["apply", "--auto"]);
    assert!(timer.status.success() && timer.stdout.is_empty() && timer.stderr.is_empty());
    w.configure(&[&w.signer], true, true);
    let receipt = w.stage.join("usr/lib/syte/portable.sha256");
    let reason = "update installation failed; check installed version and service state";
    for (outcome, current, complete_receipt) in [
        ("missing".to_owned(), "0.1.0", false),
        ("malformed".to_owned(), "0.1.0", false),
        (format!("{version} cli"), "0.1.0", false),
        ("unchanged".to_owned(), "0.1.0", true),
        ("0.0.9 cli 1:fixture".to_owned(), "0.0.9", true),
        (format!("{version} desktop 1:fixture"), version, true),
    ] {
        write(&receipt, b"0.1.0 cli 1:fixture\n", 0o644);
        write(
            &w.stage.join("outcome"),
            format!("{outcome}\n").as_bytes(),
            0o600,
        );
        w.failure(&["apply", "--auto"], 1, reason);
        fs::remove_file(w.stage.join("attempted")).unwrap();
        let saved: Value = serde_json::from_slice(&fs::read(&w.status).unwrap()).unwrap();
        assert_eq!(saved["error"], reason, "{outcome}");
        assert_eq!(saved["verified"], true);
        assert_eq!(saved["latest_version"], version);
        assert_eq!(saved["current_version"], current);
        assert_eq!(saved.as_object().unwrap().len(), 7);
        assert_eq!(w.json(&["status", "--json"], 0), saved);
        let out = w.ctl(&["status"]);
        assert!(out.status.success() && out.stderr.is_empty());
        let text = String::from_utf8(out.stdout).unwrap();
        if complete_receipt {
            assert!(text.starts_with(&format!("current version   {current}\n")));
            assert!(!text.contains("last observed"));
        } else {
            assert!(text.starts_with(&format!(
                "last observed     {current} (no current receipt confirmation)\n"
            )));
            assert!(!text.contains("current version"));
            let prior = fs::read(&w.status).unwrap();
            for flag in ["--json", "--auto"] {
                w.failure(&["apply", flag], 1, "cannot read installation metadata");
                assert_eq!(fs::read(&w.status).unwrap(), prior);
                assert!(!w.stage.join("attempted").exists());
            }
        }
        assert!(text.ends_with(&format!("error             {reason}\n")));
    }
}

#[test]
fn status_normalizes_legacy_errors_only_after_validating_the_record() {
    let w = World::new("legacy");
    let receipt = w.stage.join("usr/lib/syte/portable.sha256");
    write(&receipt, b"0.2.0 cli fixture\n", 0o644);
    let mut legacy = serde_json::json!({
        "current_version": "0.1.0", "latest_version": "0.2.0", "verified": true,
        "update_available": true, "checked_at": "2026-12-17T08:30:00Z", "channel": "stable",
        "error": "update download failed: file:///private-fixture"
    });
    let bytes = serde_json::to_vec(&legacy).unwrap();
    write(&w.status, &bytes, 0o644);
    let read = w.json(&["status", "--json"], 0);
    assert_eq!(read["error"], "update failed; details unavailable");
    assert_eq!(read["current_version"], "0.2.0");
    assert_eq!(read["update_available"], false);
    assert_eq!(read["verified"], true);
    let text = w.ctl(&["status"]);
    assert!(text.status.success() && text.stderr.is_empty());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.ends_with("error             update failed; details unavailable\n"));
    assert!(!text.contains("private-fixture"));
    assert_eq!(fs::read(&w.status).unwrap(), bytes);
    for invalid in [String::new(), "line\nbreak".into(), "x".repeat(513)] {
        legacy["error"] = Value::String(invalid);
        write(&w.status, &serde_json::to_vec(&legacy).unwrap(), 0o644);
        w.failure(&["status", "--json"], 1, "not a valid update status");
    }
}

#[test]
fn update_config_receipt_and_status_errors_do_not_name_paths_or_inputs() {
    let w = World::new("private-input");
    w.failure(
        &["apply", "--auto"],
        9,
        "configuration refused: cannot read update configuration; run as root",
    );
    write(&w.config, b"[updates]\nprivate_fixture = true\n", 0o600);
    w.failure(
        &["check"],
        8,
        "configuration refused: invalid or unsafe update configuration",
    );
    std::os::unix::fs::symlink(&w.config, &w.status).unwrap();
    w.failure(&["status"], 1, "cannot read update status");
    let receipt = w.stage.join("usr/lib/syte/portable.sha256");
    write(&receipt, b"private-fixture cli\n", 0o644);
    w.failure(&["status", "--json"], 1, "cannot read installed version");
}

#[test]
fn apply_needs_root_without_a_staged_root() {
    let w = World::new("root");
    w.configure(&[&w.signer], true, true);
    let out = output(
        Command::new(CTL)
            .args(["update", "apply", "--config"])
            .arg(&w.config)
            .arg("--status-file")
            .arg(&w.status)
            .env_clear(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("run as root"));
}

#[test]
fn status_is_readable_by_others_under_a_narrow_umask() {
    let w = World::new("umask");
    fs::create_dir(w.dir.join("tmp")).unwrap();
    fs::set_permissions(w.dir.join("tmp"), Permissions::from_mode(0o700)).unwrap();
    w.configure(&[&w.signer], false, false);
    let dir = w.dir.join("syte-update");
    let status = dir.join("status.json");
    let check = || {
        output(
            Command::new("/bin/sh")
                .args(["-c", "umask 077 && exec \"$@\"", "sh", CTL])
                .args(["update", "check", "--config"])
                .arg(&w.config)
                .arg("--root")
                .arg(&w.stage)
                .arg("--status-file")
                .arg(&status)
                .env_clear()
                .env("TMPDIR", w.dir.join("tmp")),
        )
    };
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;

    // An empty mirror: the check fails, and the failure is recorded.
    assert_eq!(check().status.code(), Some(1));
    assert_eq!((mode(&dir), mode(&status)), (0o755, 0o644));

    // A collision prevents replacement. Do not expose the old record by
    // opening its directory before the safe replacement is in place.
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    let old = b"private fixture from a previous updater";
    write(&status, old, 0o644);
    let blocked = output(
        Command::new("/bin/sh")
            .args([
                "-c",
                r#": > "$1/.status-$$.tmp" && shift && exec "$@""#,
                "sh",
            ])
            .arg(&dir)
            .arg(CTL)
            .args(["update", "check", "--config"])
            .arg(&w.config)
            .arg("--root")
            .arg(&w.stage)
            .arg("--status-file")
            .arg(&status)
            .env_clear()
            .env("TMPDIR", w.dir.join("tmp")),
    );
    assert_eq!(blocked.status.code(), Some(1));
    assert!(blocked.stdout.is_empty());
    assert_eq!(
        blocked.stderr,
        b"syte-ctl: update status not saved\nsyte-ctl: update download failed\n"
    );
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(fs::read(&status).unwrap(), old);

    // Clean up just the collision we created. Orphaned and unrelated
    // entries must both keep the parent private even after a successful save.
    let collision = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension() == Some(std::ffi::OsStr::new("tmp")))
        .unwrap();
    assert!(fs::read(&collision).unwrap().is_empty());
    fs::remove_file(collision).unwrap();
    for name in [".status-1.tmp", "foreign"] {
        let other = dir.join(name);
        write(&other, old, 0o644);
        write(&status, old, 0o644);
        assert_eq!(check().status.code(), Some(1));
        let saved: Value = serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
        assert_eq!(saved["error"], "update download failed");
        assert_eq!((mode(&dir), mode(&other)), (0o700, 0o644));
        assert_eq!(fs::read(&other).unwrap(), old);
        fs::remove_file(other).unwrap();
    }

    // A directory an earlier run left narrower is repaired.
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(check().status.code(), Some(1));
    assert_eq!((mode(&dir), mode(&status)), (0o755, 0o644));
    let saved: Value = serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
    assert_eq!(saved["error"], "update download failed");

    // A symlink in its place is refused; its target keeps its mode.
    let target = w.dir.join("elsewhere");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(&target, &dir).unwrap();
    let out = check();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("status not saved"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mode(&target), 0o700);
    assert!(!target.join("status.json").exists());
}
