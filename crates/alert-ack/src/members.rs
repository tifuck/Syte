//! Who may ask: a non-root user in the admin group by the local user and
//! group files, looked up by the bus-resolved uid, as the agent's control
//! socket decides read access (`crates/agent/src/control/access.rs`). Read
//! again for every check, so a removed member is refused at `Commit`.
//!
//! The group is the default admin group, [`NAME`]: the bus policy names it
//! too. A site that sets another `control.admin_group` gets no desktop
//! acknowledgement (fail closed).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use antimalware_common::NAME;

/// The user database.
pub const PASSWD_FILE: &str = "/etc/passwd";

/// The group database.
pub const GROUP_FILE: &str = "/etc/group";

/// The most bytes read of either file; a larger file refuses everyone.
pub const DB_MAX_BYTES: usize = 4 << 20;

/// The longest line considered; longer lines are skipped.
pub const DB_LINE_MAX_BYTES: usize = 64 << 10;

/// Whether `uid` may ask: not root, and a member of the group [`NAME`].
pub fn eligible(passwd: &[u8], group: &[u8], uid: u32) -> bool {
    uid != 0 && group_gid(group, NAME).is_some_and(|gid| is_member(passwd, group, uid, gid))
}

/// [`eligible`] on this host's files; `false` when one cannot be read.
pub fn eligible_on_host(uid: u32) -> bool {
    match (
        read_db(Path::new(PASSWD_FILE)),
        read_db(Path::new(GROUP_FILE)),
    ) {
        (Some(passwd), Some(group)) => eligible(&passwd, &group, uid),
        _ => false,
    }
}

fn read_db(path: &Path) -> Option<Vec<u8>> {
    let limit = u64::try_from(DB_MAX_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= DB_MAX_BYTES).then_some(bytes)
}

fn records(text: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
    text.split(|&b| b == b'\n')
        .filter(|line| line.len() <= DB_LINE_MAX_BYTES)
        .filter(|line| !matches!(line.first(), None | Some(b'#' | b'+' | b'-')))
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .map(|line| line.split(|&b| b == b':').collect())
}

fn parse_id(field: &[u8]) -> Option<u32> {
    if field.is_empty() || field.len() > 10 || !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

fn group_gid(group: &[u8], name: &str) -> Option<u32> {
    records(group)
        .filter(|fields| fields.len() >= 4)
        .find(|fields| fields.first() == Some(&name.as_bytes()))
        .and_then(|fields| parse_id(fields.get(2)?))
}

fn is_member(passwd: &[u8], group: &[u8], uid: u32, gid: u32) -> bool {
    let user = records(passwd)
        .filter(|fields| fields.len() >= 7)
        .find(|fields| fields.get(2).and_then(|f| parse_id(f)) == Some(uid))
        .and_then(|fields| {
            let name = *fields.first()?;
            let primary = parse_id(fields.get(3)?)?;
            (!name.is_empty()).then_some((name, primary))
        });
    let Some((name, primary)) = user else {
        return false;
    };
    primary == gid
        || records(group)
            .filter(|fields| fields.len() >= 4)
            .filter(|fields| fields.get(2).and_then(|f| parse_id(f)) == Some(gid))
            .any(|fields| {
                fields
                    .get(3)
                    .is_some_and(|members| members.split(|&b| b == b',').any(|m| m == name))
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\n\
        reader:x:1000:1000::/home/reader:/bin/sh\n\
        primary:x:1001:990::/home/primary:/bin/sh\n\
        other:x:1002:1002::/home/other:/bin/sh\n";
    const GROUP: &[u8] = b"root:x:0:\nreader:x:1000:\nantimalware:x:990:reader,root\n";

    #[test]
    fn members_by_list_or_primary_group_are_eligible() {
        assert!(eligible(PASSWD, GROUP, 1000));
        assert!(eligible(PASSWD, GROUP, 1001));
        assert!(!eligible(PASSWD, GROUP, 1002));
        assert!(!eligible(PASSWD, GROUP, 4242));
    }

    #[test]
    fn root_is_never_eligible() {
        assert!(!eligible(PASSWD, GROUP, 0));
    }

    #[test]
    fn a_missing_group_or_odd_lines_refuse() {
        assert!(!eligible(PASSWD, b"reader:x:1000:\n", 1000));
        assert!(!eligible(PASSWD, b"+antimalware:x:990:reader\n", 1000));
        assert!(!eligible(b"reader:x:1000:1000\n", GROUP, 1000));
        let crlf = b"antimalware:x:990:reader\r\n";
        assert!(eligible(PASSWD, crlf, 1000));
    }
}
