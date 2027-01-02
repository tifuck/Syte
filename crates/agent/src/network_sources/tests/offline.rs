//! Exercise the trust boundary with a synthetic verifier, no signing material.

use syte_common::update::{RELEASE_PUBLIC_KEY, UpdateKey};

use super::*;

const MANIFEST: &str = "network.d/indicators.manifest";
const SIGNATURE: &str = "network.d/indicators.manifest.minisig";
const IP_ONLY: &str = "[agent]\nnetwork_monitor = true\nnetwork_detection = true\n";
const HEADER: &str = "syte-network-manifest-v1\t2\t0.1.0\t100\t200\n";

fn staged() -> Fixture {
    let f = Fixture::new();
    fs::remove_file(f.path(INDICATORS)).unwrap();
    f.put(
        "agent.toml",
        &format!("{IP_ONLY}udp_monitor = true\ndns_queries = true\n"),
    );
    f.put(SIGNATURE, "fixture");
    f
}

fn row(f: &Fixture, kind: &str, entry: &str) -> String {
    let id = format!("local-{kind}");
    let text = list(kind, &id, entry);
    let digest = sha(&text);
    f.put(&format!("network.d/{digest}.list"), &text);
    format!(
        "{kind}\tin-house\tMIT OR Apache-2.0\t{id}\t{digest}\t{}\n",
        text.len()
    )
}

fn apply(f: &Fixture, text: &str) -> Result<import::Summary, SourceError> {
    f.put(MANIFEST, text);
    // The verifier must see the exact candidate and a trusted key, never a
    // key supplied by the candidate itself. No test switch in the utility.
    let verify = |key: &UpdateKey, message: &[u8], signature: &[u8]| {
        assert_eq!(key.as_str(), RELEASE_PUBLIC_KEY);
        assert_eq!(message, text.as_bytes());
        Ok(signature == b"fixture")
    };
    import::replace(
        Files::new(f.0.path(), f.uid()),
        Some(sha(text)),
        time(125),
        verify,
    )
}

#[test]
fn verifier_inherits_exact_bounded_inputs_and_checks_exit_status() {
    let f = Fixture::new();
    f.put(
        "verify",
        &format!(
            r#"#!/bin/sh
set -eu
[ "$#" = 7 ] && [ "$1" = -V ] && [ "$2" = -P ] && [ "$3" = '{RELEASE_PUBLIC_KEY}' ] &&
[ "$4" = -m ] && [ "$6" = -x ] || exit 1
for path in "$5" "$7"; do
    case "$path" in /proc/self/fd/[0-9]*) ;; *) exit 1 ;; esac
done
printf 'manifest\n' | /usr/bin/cmp -s - "$5" || exit 1
printf 'signature\000' | /usr/bin/cmp -s - "$7" || exit 1
"#
        ),
    );
    let bin = f.path("verify");
    fs::set_permissions(&bin, Permissions::from_mode(0o700)).unwrap();
    let key = UpdateKey::new(RELEASE_PUBLIC_KEY).unwrap();
    let mut other = RELEASE_PUBLIC_KEY.to_owned();
    other.replace_range(5..6, if &other[5..6] == "A" { "B" } else { "A" });
    let wrong = UpdateKey::new(&other).unwrap();
    let verify =
        |key: &UpdateKey, msg: &[u8], sig: &[u8]| import::verify_with_bin(&bin, key, msg, sig);
    assert_eq!(verify(&key, b"manifest\n", b"signature\0"), Ok(true));
    assert_eq!(verify(&key, b"tampered", b"signature\0"), Ok(false));
    assert_eq!(verify(&key, b"manifest\n", b"tampered"), Ok(false));
    assert_eq!(verify(&wrong, b"manifest\n", b"signature\0"), Ok(false));
    fs::remove_file(bin.clone()).unwrap();
    assert_eq!(
        verify(&key, b"manifest\n", b"signature\0"),
        Err(SourceError::Io)
    );
}

#[test]
fn verified_import_reloads_with_provenance_and_drops_delisted_hosts() {
    let f = staged();
    let ip = row(&f, "ip", &synthetic_peer().to_string());
    let domain = row(&f, "domain", "example.com");
    let text = format!("{HEADER}{ip}{domain}");
    let result = apply(&f, &text).unwrap();
    assert_eq!(
        (result.edition, result.ip, result.domain, result.expires),
        (2, 1, 1, time(200))
    );
    let mut sources = NetworkSources::default();
    assert_eq!(f.load(&mut sources, ALL, 130), LOADED);
    let peer = std::net::SocketAddr::new(synthetic_peer(), 443);
    let hit = sources
        .indicators(time(130))
        .unwrap()
        .unwrap()
        .lookup_peer(peer, time(130))
        .unwrap()
        .hit
        .unwrap();
    assert_eq!(
        hit.publication,
        Some(network::Publication {
            edition: 2,
            manifest: sha(&text),
            signer: sha(RELEASE_PUBLIC_KEY),
        })
    );
    assert_eq!(hit.list, "local-ip");
    let next = format!("{}{domain}", HEADER.replacen("\t2\t", "\t3\t", 1));
    apply(&f, &next).unwrap();
    assert_eq!(f.load(&mut sources, ALL, 131).indicators, Ok(1));
    let set = sources.indicators(time(131)).unwrap().unwrap();
    assert_eq!(set.lookup_peer(peer, time(131)), Err(network::Gap::Absent));
    assert!(
        set.lookup_domain(&"example.com".into(), time(131))
            .unwrap()
            .hit
            .is_some()
    );
    assert_eq!(
        sources.indicators(time(200)).err(),
        Some(SourceError::Expired)
    );
    assert_eq!(
        f.load(&mut sources, ALL, 201).indicators,
        Err(SourceError::Expired)
    );
    assert!(
        sources
            .context(synthetic_peer(), time(201))
            .unwrap()
            .is_some()
    );
    assert_eq!(apply(&f, &text), Err(SourceError::Downgrade));
}

#[test]
fn withdrawals_keep_the_edition_floor_across_restarts_and_clock_failure() {
    let f = staged();
    let text = format!("{HEADER}{}", row(&f, "domain", "example.com"));
    apply(&f, &text).unwrap();
    let withdrawn = import::replace(
        Files::new(f.0.path(), f.uid()),
        None,
        None,
        |_, _, _| panic!(),
    )
    .unwrap();
    assert_eq!((withdrawn.edition, withdrawn.expires), (2, None));
    let mut sources = NetworkSources::default();
    assert_eq!(
        f.load(&mut sources, ALL, 126).indicators,
        Err(SourceError::Withdrawn)
    );
    assert_eq!(apply(&f, &text), Err(SourceError::Downgrade));
    let next = text.replacen("\t2\t", "\t3\t", 1);
    apply(&f, &next).unwrap();
    assert_eq!(f.load(&mut sources, ALL, 127).indicators, Ok(1));
    let signed_removal = HEADER.replacen("\t2\t", "\t4\t", 1);
    assert_eq!(apply(&f, &signed_removal).unwrap().expires, None);
    assert_eq!(
        f.load(&mut sources, ALL, 128).indicators,
        Err(SourceError::Withdrawn)
    );
    assert!(sources.indicators(time(128)).unwrap().is_none());
    assert_eq!(apply(&f, &next), Err(SourceError::Downgrade));
}

#[test]
fn authentication_scope_and_candidate_failures_never_publish_partial_updates() {
    let f = staged();
    let ip = row(&f, "ip", &synthetic_peer().to_string());
    let text = format!("{HEADER}{ip}");
    let domain = row(&f, "domain", "example.com");
    let next = format!("{}{domain}", HEADER.replacen("\t2\t", "\t3\t", 1));
    f.put(MANIFEST, &text);
    assert_eq!(
        import::replace(
            Files::new(f.0.path(), f.uid()),
            Some(sha("unreviewed")),
            time(125),
            |_, _, _| panic!()
        ),
        Err(SourceError::Approval)
    );
    f.put(SIGNATURE, "not verified");
    assert_eq!(apply(&f, &text), Err(SourceError::Signature));
    assert!(!f.path(INDICATORS).exists());
    f.put(SIGNATURE, "fixture");
    apply(&f, &text).unwrap();
    let protected = fs::read(f.path(INDICATORS)).unwrap();
    let bad = row(&f, "domain", "*.example.com");
    for candidate in [
        next.replace("in-house", "external"),
        next.replace("MIT OR Apache-2.0", "MIT"),
        next.replace("local-domain", "local-other"),
        next.replace("0.1.0", "999.0.0"),
        next.replace("\t100\t", "\t126\t"),
        next.replace("\t100\t", "\t99\t"),
        next.replace("\t200\n", "\t125\n"),
        next.replace(
            "\t200\n",
            &format!("\t{}\n", 101 + network::IMPORT_LIFETIME_NS),
        ),
        next.replace(&domain, &bad),
        format!("{next}{domain}"),
        format!("{next}{}", row(&f, "ip", "0.0.0.0/0")),
    ] {
        assert!(apply(&f, &candidate).is_err());
        assert_eq!(fs::read(f.path(INDICATORS)).unwrap(), protected);
    }
    f.put("agent.toml", IP_ONLY);
    assert_eq!(apply(&f, &next), Err(SourceError::Scope));
    let mut s = NetworkSources::default();
    assert_eq!(f.load(&mut s, ALL, 125).indicators, Ok(1));
    f.put(INDICATORS, &next);
    assert_eq!(
        f.load(&mut s, ALL, 126).indicators,
        Err(SourceError::Approval)
    );
    assert!(s.indicators(time(126)).unwrap().is_none());
    let local = Fixture::new();
    assert_eq!(apply(&local, &next), Err(SourceError::Approval));
    assert_eq!(local.load(&mut s, ALL, 127), LOADED);
}

#[test]
fn first_import_cannot_overwrite_a_concurrent_manual_approval() {
    let f = staged();
    f.put(MANIFEST, HEADER);
    let manual = format!("{MAGIC}{}", ip_pin("manual"));
    let result = import::replace(
        Files::new(f.0.path(), f.uid()),
        Some(sha(HEADER)),
        time(125),
        |_, _, _| {
            f.put(INDICATORS, &manual);
            Ok(true)
        },
    );
    assert_eq!(result, Err(SourceError::Changed));
    assert_eq!(fs::read_to_string(f.path(INDICATORS)).unwrap(), manual);
}

#[test]
fn replacement_rechecks_the_staged_manifest_and_never_follows_a_stale_temporary() {
    let f = staged();
    let text = format!("{HEADER}{}", row(&f, "domain", "example.com"));
    apply(&f, &text).unwrap();
    let protected = fs::read(f.path(INDICATORS)).unwrap();
    let next = text.replacen("\t2\t", "\t3\t", 1);
    f.put(MANIFEST, &next);
    let changed = import::replace(
        Files::new(f.0.path(), f.uid()),
        Some(sha(&next)),
        time(125),
        |_, _, _| {
            f.put(MANIFEST, "replacement");
            Ok(true)
        },
    );
    assert_eq!(changed, Err(SourceError::Changed));
    assert_eq!(fs::read(f.path(INDICATORS)).unwrap(), protected);
    let temporary = f.path(".network-indicators.next");
    assert!(!temporary.exists());
    symlink(f.path(INDICATORS), &temporary).unwrap();
    assert_eq!(apply(&f, &next), Err(SourceError::Io));
    assert_eq!(fs::read(f.path(INDICATORS)).unwrap(), protected);
}

#[test]
fn pinned_content_and_dns_scope_are_checked_on_every_reload() {
    let f = staged();
    let ip = row(&f, "ip", &synthetic_peer().to_string());
    let domain = row(&f, "domain", "example.com");
    let text = format!("{HEADER}{ip}{domain}");
    let data = list("domain", "local-domain", "example.com");
    let path = format!("network.d/{}.list", sha(&data));
    f.put(&path, "short");
    assert_eq!(apply(&f, &text), Err(SourceError::Changed));
    f.put(&path, &data.replace("example.com", "example.net"));
    assert_eq!(
        apply(&f, &text),
        Err(SourceError::Indicators(network::LoadError::Digest))
    );
    f.put(&path, &data);
    apply(&f, &text).unwrap();
    let mut s = NetworkSources::default();
    assert_eq!(f.load(&mut s, ALL, 125), LOADED);
    fs::remove_file(f.path(&path)).unwrap();
    assert_eq!(
        f.load(&mut s, Scope { dns: false, ..ALL }, 126).indicators,
        Ok(1)
    );
    assert_eq!(f.load(&mut s, ALL, 127).indicators, Err(SourceError::Io));
    assert!(s.indicators(time(127)).unwrap().is_none());
}
