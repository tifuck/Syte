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
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
    fs::create_dir_all(parent).unwrap();
    let euid = rustix::process::geteuid().as_raw();
    for dir in parent.ancestors() {
        let meta = fs::metadata(dir).unwrap();
        if meta.uid() == euid && meta.permissions().mode() & 0o022 != 0 {
            fs::set_permissions(
                dir,
                Permissions::from_mode(meta.permissions().mode() & 0o755),
            )
            .unwrap();
        }
    }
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
        let dir = std::env::temp_dir().join(format!("am-ctl-update-{}-{name}", std::process::id()));
        assert!(
            dir.starts_with("/tmp/"),
            "install.sh stages only under /tmp: run with TMPDIR unset or under /tmp"
        );
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let stage = dir.join("root");
        fs::create_dir(&stage).unwrap();
        fs::set_permissions(&stage, Permissions::from_mode(0o700)).unwrap();
        write(&stage.join("usr/lib/os-release"), b"ID=arch\n", 0o644);
        for d in ["build", "mirror", "keys"] {
            fs::create_dir(dir.join(d)).unwrap();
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
        let name = format!("syte-{version}-linux-{}-cli", self.arch);
        let root = self.build.join(&name);
        let repo = Path::new(REPO);
        let copy = |from: &str, to: &str, mode: u32| {
            write(&root.join(to), &fs::read(repo.join(from)).unwrap(), mode);
        };
        copy("packaging/install.sh", "install.sh", 0o755);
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
        serde_json::from_slice(&out.stdout).unwrap()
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
    let state = w.stage.join("var/lib/syte");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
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
    assert!(String::from_utf8_lossy(&out.stdout).contains("current version   0.3.0"));
    assert_eq!(w.installed(), "0.3.0");
    assert_eq!(fs::read(state.join("store.db")).unwrap(), b"alerts\n");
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

    // A directory an earlier run left narrower is repaired.
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(check().status.code(), Some(1));
    assert_eq!((mode(&dir), mode(&status)), (0o755, 0o644));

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
