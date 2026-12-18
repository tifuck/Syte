use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::test_signer::Signer;
use super::*;

fn temp_dir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("syte-common-update-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fields() -> Vec<(&'static str, String)> {
    [
        ("version", "0.2.0"),
        ("tag", "v0.2.0"),
        ("channel", "stable"),
        ("arch", "x86_64"),
        ("min_agent", "0.1.0"),
        ("cli_archive", "syte-0.2.0-linux-x86_64-cli.tar.gz"),
        ("cli_sha256", DIGEST_A),
        ("cli_size", "1048576"),
        ("desktop_archive", "syte-0.2.0-linux-x86_64-desktop.tar.gz"),
        ("desktop_sha256", DIGEST_B),
        ("desktop_size", "2097152"),
        ("exec_sensor_sha256", DIGEST_B),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.to_owned()))
    .collect()
}

fn text(fields: &[(&str, String)]) -> String {
    let mut out = format!("{MANIFEST_HEADER}\n");
    for (key, value) in fields {
        out.push_str(&format!("{key}: {value}\n"));
    }
    out
}

fn with(key: &str, value: &str) -> String {
    let mut f = fields();
    f.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value.to_owned();
    text(&f)
}

fn keys(signers: &[&Signer]) -> Vec<UpdateKey> {
    signers
        .iter()
        .map(|s| UpdateKey::new(&s.public_key()).unwrap())
        .collect()
}

#[test]
fn a_signed_manifest_verifies_and_parses() {
    let dir = temp_dir();
    let signer = Signer::new(&dir, "a", *b"TESTKEY1");
    let manifest = text(&fields());
    let sig = signer.sign(manifest.as_bytes());
    let m = verify_manifest(manifest.as_bytes(), sig.as_bytes(), &keys(&[&signer])).unwrap();
    assert_eq!(m.version, Version::new(0, 2, 0));
    assert_eq!(m.tag, "v0.2.0");
    assert_eq!((m.channel, m.arch), (Channel::Stable, Arch::X86_64));
    assert_eq!(m.min_agent, Version::new(0, 1, 0));
    assert_eq!(m.cli.archive, "syte-0.2.0-linux-x86_64-cli.tar.gz");
    assert_eq!(m.cli.sha256.to_string(), DIGEST_A);
    assert_eq!((m.cli.size, m.desktop.size), (1 << 20, 2 << 20));
    assert_eq!(m.exec_sensor_sha256.to_string(), DIGEST_B);
    // Key order does not matter: any field order is accepted.
    let mut reversed = fields();
    reversed.reverse();
    let manifest = text(&reversed);
    let sig = signer.sign(manifest.as_bytes());
    let again = verify_manifest(manifest.as_bytes(), sig.as_bytes(), &keys(&[&signer])).unwrap();
    assert_eq!(again, m);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn signatures_fail_closed() {
    let dir = temp_dir();
    let signer = Signer::new(&dir, "a", *b"TESTKEY1");
    let other = Signer::new(&dir, "b", *b"TESTKEY2");
    let same_id = Signer::new(&dir, "c", *b"TESTKEY1");
    let manifest = text(&fields());
    let sig = signer.sign(manifest.as_bytes());
    let check = |m: &[u8], s: &[u8], k: &[UpdateKey]| verify_manifest(m, s, k).unwrap_err();

    // No key configured: nothing is accepted, not even a valid signature.
    assert_eq!(
        check(manifest.as_bytes(), sig.as_bytes(), &[]),
        UpdateError::NoKeys
    );
    // Tampered manifest, one byte changed or appended.
    let tampered = manifest.replace("0.2.0\n", "0.3.0\n");
    assert_eq!(
        check(tampered.as_bytes(), sig.as_bytes(), &keys(&[&signer])),
        UpdateError::BadSignature
    );
    let longer = format!("{manifest}\n");
    assert_eq!(
        check(longer.as_bytes(), sig.as_bytes(), &keys(&[&signer])),
        UpdateError::BadSignature
    );
    // Wrong key, with another or with the same key id.
    for wrong in [&other, &same_id] {
        assert_eq!(
            check(manifest.as_bytes(), sig.as_bytes(), &keys(&[wrong])),
            UpdateError::BadSignature
        );
    }
    // A signature of other bytes.
    let foreign = signer.sign(b"something else");
    assert_eq!(
        check(manifest.as_bytes(), foreign.as_bytes(), &keys(&[&signer])),
        UpdateError::BadSignature
    );
    // The trusted comment is signed too.
    let comment = sig.replace("v0.2.0 release-manifest", "v0.3.0 release-manifest");
    assert_eq!(
        check(manifest.as_bytes(), comment.as_bytes(), &keys(&[&signer])),
        UpdateError::BadSignature
    );
    // Legacy (not pre-hashed) signatures verify, as with `minisign -V`,
    // but only over the same bytes.
    let legacy = signer.sign_legacy(manifest.as_bytes());
    verify_manifest(manifest.as_bytes(), legacy.as_bytes(), &keys(&[&signer])).unwrap();
    assert_eq!(
        check(tampered.as_bytes(), legacy.as_bytes(), &keys(&[&signer])),
        UpdateError::BadSignature
    );
    for garbage in [
        &b""[..],
        b"untrusted comment: x\n",
        b"\xff\xfe",
        b"a\nb\nc\nd\n",
    ] {
        assert_eq!(
            check(manifest.as_bytes(), garbage, &keys(&[&signer])),
            UpdateError::SignatureMalformed
        );
    }
    // Sizes are checked before anything else.
    let big = vec![b'x'; MANIFEST_MAX_BYTES + 1];
    assert_eq!(
        check(&big, sig.as_bytes(), &keys(&[&signer])),
        UpdateError::ManifestTooLarge
    );
    let big_sig = vec![b'x'; SIGNATURE_MAX_BYTES + 1];
    assert_eq!(
        check(manifest.as_bytes(), &big_sig, &keys(&[&signer])),
        UpdateError::SignatureTooLarge
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_release_key_is_trusted_unless_keys_are_configured() {
    let dir = temp_dir();
    let signer = Signer::new(&dir, "a", *b"TESTKEY1");
    let other = Signer::new(&dir, "b", *b"TESTKEY2");
    let release = UpdateKey::new(RELEASE_PUBLIC_KEY).unwrap();
    assert_eq!(trusted_keys(&[]), std::slice::from_ref(&release));
    let configured = keys(&[&signer]);
    assert_eq!(trusted_keys(&configured), configured);
    let manifest = text(&fields());
    let sig = signer.sign(manifest.as_bytes());
    let check = |k: &[UpdateKey]| verify_manifest(manifest.as_bytes(), sig.as_bytes(), k);
    // Nothing configured: the release key, which did not sign this.
    assert_eq!(check(&trusted_keys(&[])), Err(UpdateError::BadSignature));
    // Configured keys replace it.
    check(&trusted_keys(&configured)).unwrap();
    // A wrong configured key fails closed, with no fallback to the release key.
    let wrong = trusted_keys(&keys(&[&other]));
    assert!(!wrong.contains(&release));
    assert_eq!(check(&wrong), Err(UpdateError::BadSignature));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn either_of_two_keys_verifies_during_a_rotation() {
    let dir = temp_dir();
    let old = Signer::new(&dir, "old", *b"OLDKEY01");
    let new = Signer::new(&dir, "new", *b"NEWKEY01");
    let manifest = text(&fields());
    let both = keys(&[&old, &new]);
    for signer in [&old, &new] {
        let sig = signer.sign(manifest.as_bytes());
        verify_manifest(manifest.as_bytes(), sig.as_bytes(), &both).unwrap();
    }
    // A third key is never consulted.
    let third = Signer::new(&dir, "third", *b"THIRDKEY");
    let sig = third.sign(manifest.as_bytes());
    let three = keys(&[&old, &new, &third]);
    assert_eq!(
        verify_manifest(manifest.as_bytes(), sig.as_bytes(), &three).unwrap_err(),
        UpdateError::BadSignature
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn public_keys_must_be_minisign_ed25519() {
    let dir = temp_dir();
    let signer = Signer::new(&dir, "a", *b"TESTKEY1");
    let key = signer.public_key();
    assert_eq!(UpdateKey::new(&key).unwrap().as_str(), key);
    for bad in [
        String::new(),
        "RW".to_owned(),
        format!("{key}="),
        key[1..].to_owned(),
        key.replacen("RW", "RU", 1),
        key.replace(&key[10..12], "!!"),
        format!("untrusted comment: x\n{key}"),
    ] {
        assert!(UpdateKey::new(&bad).is_none(), "{bad:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn malformed_manifests_are_refused() {
    let good = text(&fields());
    assert!(parse(good.as_bytes()).is_ok());
    let mut cases: Vec<String> = vec![
        good.trim_end().to_owned(),
        good.replace(MANIFEST_HEADER, "#syte-release-manifest 2"),
        good.replacen('\n', "\n\n", 1),
        good.replace("tag: ", "tag:  "),
        good.replace("tag: v0.2.0", "tag: v0.2.0 "),
        good.replace('\n', "\r\n"),
        format!("{good}extra: 1\n"),
        format!("{good}tag: v0.2.0\n"),
        good.replace("tag: v0.2.0\n", ""),
        format!("\u{feff}{good}"),
    ];
    for (key, value) in [
        ("version", "0.2"),
        ("version", "v0.2.0"),
        ("version", "0.02.0"),
        ("version", "0.2.0-rc1"),
        ("version", "1.2.3.4"),
        ("min_agent", "x"),
        ("tag", "../v1"),
        ("tag", "v1/x"),
        ("tag", "-v1"),
        ("channel", "nightly"),
        ("channel", "Stable"),
        ("arch", "amd64"),
        ("cli_sha256", &DIGEST_A[1..]),
        ("cli_sha256", &DIGEST_A.to_uppercase()),
        ("desktop_sha256", &format!("{DIGEST_A}0")),
        ("exec_sensor_sha256", "zz"),
        ("cli_size", "0"),
        ("cli_size", "01"),
        ("cli_size", "+1"),
        ("cli_size", "1073741825"),
        ("tag", "v0.2.1"),
        ("tag", "0.2.0"),
        ("cli_archive", "syte-0.2.0-linux-x86_64-desktop.tar.gz"),
        ("cli_archive", "syte-0.2.0-linux-aarch64-cli.tar.gz"),
        ("cli_archive", "-syte-0.2.0-linux-x86_64-cli.tar.gz"),
        ("desktop_size", "18446744073709551616"),
        // The archive name is a URL segment and a file name.
        ("cli_archive", "../syte.tar.gz"),
        ("cli_archive", "dir/syte.tar.gz"),
        ("cli_archive", "/etc/passwd.tar.gz"),
        ("cli_archive", ".hidden.tar.gz"),
        ("cli_archive", "a..b.tar.gz"),
        ("cli_archive", "syte.zip"),
        ("cli_archive", ".tar.gz"),
        ("cli_archive", "anti\u{0}malware.tar.gz"),
        ("cli_archive", "anti\u{1b}malware.tar.gz"),
        ("cli_archive", "syte%2f.tar.gz"),
        ("desktop_archive", "syte-0.2.0-linux-x86_64-cli.tar.gz"),
    ] {
        cases.push(with(key, value));
    }
    let suffix = "-linux-x86_64-cli.tar.gz";
    cases.push(with(
        "cli_archive",
        &format!("{}{suffix}", "a".repeat(129 - suffix.len())),
    ));
    for case in &cases {
        let e = parse(case.as_bytes()).unwrap_err();
        assert!(matches!(e, UpdateError::Malformed(_)), "{case:?}: {e:?}");
        assert!(!e.to_string().contains("v0.2.0"), "{e}");
    }
    assert!(parse(&[0xff, b'\n']).is_err());
    let longest = format!("{}{suffix}", "a".repeat(128 - suffix.len()));
    assert!(parse(with("cli_archive", &longest).as_bytes()).is_ok());
    assert!(parse(with("cli_size", "1073741824").as_bytes()).is_ok());
}

#[test]
fn archive_names_are_plain_file_names() {
    for good in [
        "a.tar.gz",
        "syte-1.0.0-linux-aarch64-desktop.tar.gz",
        "x_y+z.tar.gz",
    ] {
        assert!(archive_name_ok(good), "{good}");
    }
    for bad in [
        "",
        "..",
        "-x.tar.gz",
        "_x.tar.gz",
        "a/b.tar.gz",
        "../x.tar.gz",
        "a b.tar.gz",
        "a\tb.tar.gz",
        "é.tar.gz",
        "x.tgz",
    ] {
        assert!(!archive_name_ok(bad), "{bad}");
    }
}

#[test]
fn versions_are_strict_and_ordered_numerically() {
    let v = |s: &str| s.parse::<Version>().unwrap();
    assert!(v("0.10.0") > v("0.9.9"));
    assert!(v("1.0.0") > v("0.99.99"));
    assert!(v("0.0.2") > v("0.0.1"));
    assert_eq!(v("10.20.30").to_string(), "10.20.30");
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.3-rc1",
        "+1.2.3",
        "1..3",
        " 1.2.3",
        "a.b.c",
    ] {
        assert!(bad.parse::<Version>().is_err(), "{bad}");
    }
}

#[test]
fn assessment_refuses_downgrades_and_mismatches() {
    let m = parse(text(&fields()).as_bytes()).unwrap();
    let at = |s: &str| s.parse::<Version>().unwrap();
    let (x86, stable) = (Arch::X86_64, Channel::Stable);
    assert_eq!(
        m.assess(at("0.1.0"), x86, stable),
        Ok(Assessment::Available)
    );
    assert_eq!(
        m.assess(at("0.1.9"), x86, stable),
        Ok(Assessment::Available)
    );
    assert_eq!(m.assess(at("0.2.0"), x86, stable), Ok(Assessment::UpToDate));
    assert_eq!(
        m.assess(at("0.3.0"), x86, stable),
        Err(UpdateError::Downgrade {
            release: at("0.2.0"),
            installed: at("0.3.0")
        })
    );
    assert_eq!(
        m.assess(at("0.0.9"), x86, stable),
        Err(UpdateError::TooOld {
            min_agent: at("0.1.0"),
            installed: at("0.0.9")
        })
    );
    assert!(matches!(
        m.assess(at("0.1.0"), Arch::Aarch64, stable),
        Err(UpdateError::ArchMismatch { .. })
    ));
    assert!(matches!(
        m.assess(at("0.1.0"), x86, Channel::Beta),
        Err(UpdateError::ChannelMismatch { .. })
    ));
}
