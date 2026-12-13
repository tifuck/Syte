use std::cell::Cell;

use super::*;

const AGENT: u32 = 990;
const ADMIN: u32 = 977;

fn peer(uid: u32, gid: u32) -> Peer {
    Peer {
        pid: 4242,
        uid,
        gid,
    }
}

const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
# a comment:x:1000:977::/:/bin/sh
+nisuser:x:1001:977::/:/bin/sh
alice:x:1000:1000:Alice:/var/empty:/bin/bash
bob:x:1002:977::/var/empty:/bin/sh
carol:x:1003:1003::/var/empty:/bin/sh
dave:x:1004:1004::/var/empty:/bin/sh
dave2:x:1004:977::/var/empty:/bin/sh
short:x:1005
";

const GROUP: &str = "\
root:x:0:
antimalware:x:977:alice,eve
wheel:x:10:carol
# antimalware:x:977:carol
+antimalware:x:977:dave
antimalware2:x:977:mallory
carol:x:1003:
";

#[test]
fn root_and_the_agent_user_get_everything() {
    let never = |_, _| panic!("no database lookup for privileged peers");
    assert_eq!(decide(peer(0, 0), AGENT, Some(ADMIN), never), Access::Full);
    assert_eq!(
        decide(peer(AGENT, 5), AGENT, Some(ADMIN), never),
        Access::Full
    );
    assert_eq!(decide(peer(0, 0), AGENT, None, never), Access::Full);
    assert_eq!(decide(peer(AGENT, 5), AGENT, None, never), Access::Full);
}

#[test]
fn the_admin_group_reads_only() {
    let asked = Cell::new(false);
    let primary = decide(peer(1000, ADMIN), AGENT, Some(ADMIN), |_, _| {
        asked.set(true);
        false
    });
    assert_eq!(primary, Access::ReadOnly);
    assert!(!asked.get(), "the peer's gid decides without a lookup");

    let supplementary = decide(peer(1000, 1000), AGENT, Some(ADMIN), |uid, gid| {
        assert_eq!((uid, gid), (1000, ADMIN));
        true
    });
    assert_eq!(supplementary, Access::ReadOnly);
    assert_eq!(
        decide(peer(1000, 1000), AGENT, Some(ADMIN), |_, _| false),
        Access::None
    );
}

#[test]
fn without_the_group_only_privileged_peers_get_in() {
    let never = |_, _| panic!("no lookup without a group");
    assert_eq!(decide(peer(1000, ADMIN), AGENT, None, never), Access::None);
}

#[test]
fn roles_follow_access() {
    assert!(Access::Full.allows(Role::Read) && Access::Full.allows(Role::Change));
    assert!(Access::ReadOnly.allows(Role::Read));
    assert!(!Access::ReadOnly.allows(Role::Change));
    assert!(!Access::None.allows(Role::Read) && !Access::None.allows(Role::Change));
    assert!(Access::Full.is_privileged());
    assert!(!Access::ReadOnly.is_privileged() && !Access::None.is_privileged());
}

#[test]
fn group_names_resolve_to_the_first_entry() {
    let group = GROUP.as_bytes();
    assert_eq!(group_gid(group, "antimalware"), Some(ADMIN));
    assert_eq!(group_gid(group, "wheel"), Some(10));
    assert_eq!(group_gid(group, "missing"), None);
    assert_eq!(group_gid(group, "antimalwar"), None);
    assert_eq!(group_gid(b"x:x:notanumber:\n", "x"), None);
    assert_eq!(group_gid(b"x:x:4294967296:\n", "x"), None);
    assert_eq!(group_gid(b"x:x:-1:\n", "x"), None);
    assert_eq!(group_gid(b"x:x:+5:\n", "x"), None);
    assert_eq!(group_gid(b"x:x:00000000005:\n", "x"), None, "11 digits");
    assert_eq!(group_gid(b"x:x:0000000005:\n", "x"), Some(5), "10 digits");
    assert_eq!(user_by_uid(b"x:x:00000001000:5::/:/bin/sh\n", 1000), None);
    assert_eq!(group_gid(b"x:x:5\n", "x"), None, "too few fields");
    assert_eq!(group_gid(b"x:x:4294967295:\r\n", "x"), Some(u32::MAX));
}

#[test]
fn membership_by_primary_group_or_member_list() {
    let (passwd, group) = (PASSWD.as_bytes(), GROUP.as_bytes());
    assert!(is_member(passwd, group, 1000, ADMIN), "alice is listed");
    assert!(is_member(passwd, group, 1002, ADMIN), "bob's primary group");
    assert!(
        !is_member(passwd, group, 1003, ADMIN),
        "carol: a comment only"
    );
    assert!(
        !is_member(passwd, group, 1004, ADMIN),
        "dave: first passwd entry wins, NIS lines skipped"
    );
    assert!(!is_member(passwd, group, 1001, ADMIN), "NIS passwd line");
    assert!(!is_member(passwd, group, 1005, ADMIN), "short passwd line");
    assert!(!is_member(passwd, group, 4000, ADMIN), "no such user");
    assert!(is_member(passwd, group, 1003, 10), "carol in wheel");
    assert_eq!(user_by_uid(passwd, 1000), Some((&b"alice"[..], 1000)));
    assert_eq!(user_by_uid(passwd, 1004), Some((&b"dave"[..], 1004)));
}

#[test]
fn a_second_entry_with_the_admin_gid_counts() {
    let passwd = b"mallory:x:2000:2000::/:/bin/sh\n";
    assert!(is_member(passwd, GROUP.as_bytes(), 2000, ADMIN));
}

#[test]
fn hostile_database_content_is_skipped() {
    let long_members = format!("big:x:{ADMIN}:{}alice\n", "m,".repeat(DB_LINE_MAX_BYTES));
    let passwd = "alice:x:1000:1000::/:/bin/sh\n";
    assert!(!is_member(
        passwd.as_bytes(),
        long_members.as_bytes(),
        1000,
        ADMIN
    ));

    let mut hostile =
        format!("\0\0\0\n:::::::\n::{ADMIN}:alice\nalice\u{1b}[2J:x:{ADMIN}:alice\n").into_bytes();
    hostile.extend_from_slice(b"\xff\xfe:x:1:\n");
    assert!(
        !is_member(passwd.as_bytes(), &hostile, 1000, 1),
        "nobody lists alice under gid 1"
    );
    assert!(
        is_member(passwd.as_bytes(), &hostile, 1000, ADMIN),
        "an entry without a name still lists members by gid"
    );
    let bad_passwd = b":x:1000:977::/:/bin/sh\n";
    assert_eq!(
        user_by_uid(bad_passwd, 1000),
        None,
        "an empty name is unusable"
    );
    assert!(!is_member(bad_passwd, GROUP.as_bytes(), 1000, ADMIN));
    assert!(!is_member(b"", b"", 0, 0));
    let binary: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
    assert!(!is_member(&binary, &binary, 1000, ADMIN));
    assert_eq!(group_gid(&binary, "antimalware"), None);
}

#[test]
fn membership_on_the_host_reads_the_system_files() {
    let uid = rustix::process::geteuid().as_raw();
    let Ok(passwd) = read_db(Path::new(PASSWD_FILE)) else {
        eprintln!("{PASSWD_FILE} not readable: not tested");
        return;
    };
    let Some((_, primary)) = user_by_uid(&passwd, uid) else {
        eprintln!("uid {uid} not in {PASSWD_FILE}: not tested");
        return;
    };
    assert!(is_member_on_host(uid, primary), "the primary group");
    let group = read_db(Path::new(GROUP_FILE)).unwrap_or_default();
    // Bounded: a membership check that is always true must fail here,
    // not search four billion ids.
    let unused = (1..=1000)
        .map(|g| u32::MAX - g)
        .find(|&g| g != primary && !is_member(&passwd, &group, uid, g))
        .expect("a group this user is not in among the 1000 highest gids");
    assert!(!is_member_on_host(uid, unused));
}

#[test]
fn oversized_files_are_refused() {
    let dir = crate::test_support::TempDir::new("db");
    let small = dir.path().join("group");
    std::fs::write(&small, GROUP).unwrap();
    assert_eq!(read_db(&small).unwrap(), GROUP.as_bytes());
    let big = dir.path().join("big");
    std::fs::write(&big, vec![b'x'; DB_MAX_BYTES + 1]).unwrap();
    assert!(matches!(read_db(&big), Err(DbError::TooLarge)));
    let exact = dir.path().join("exact");
    std::fs::write(&exact, vec![b'\n'; DB_MAX_BYTES]).unwrap();
    assert_eq!(read_db(&exact).unwrap().len(), DB_MAX_BYTES);
    assert!(matches!(
        read_db(&dir.path().join("missing")),
        Err(DbError::Io(_))
    ));
}
