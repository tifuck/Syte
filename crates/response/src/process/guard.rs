//! Narrow Linux eligibility: a single-threaded, unprivileged task in a
//! different, identified local login. A leader's credentials and children
//! are not proof for a thread group with other threads.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, fstatfs, openat, openat2, readlinkat_raw};
use syte_common::{BootId, FileId, ManualProcess, ProcessKey};
use syte_sensor_linux::procfs::limits::STAT_MAX_BYTES;
use syte_sensor_linux::procfs::parse::{Stat, parse_stat, parse_status};

use super::LIMIT;

fn read(name: &str, limit: usize) -> Option<Vec<u8>> {
    let root = openat(
        CWD,
        "/proc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    if fstatfs(&root).ok()?.f_type != 0x9fa0 {
        return None;
    }
    let fd = openat2(
        &root,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .ok()?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take(u64::try_from(limit).ok()? + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

pub(crate) fn text(name: &str, limit: usize) -> Option<String> {
    String::from_utf8(read(name, limit)?).ok()
}

pub(super) fn boot() -> Option<BootId> {
    let boot = text("sys/kernel/random/boot_id", 37)?.trim().parse().ok()?;
    (boot != BootId::from_bytes([0; 16])).then_some(boot)
}

fn field<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    let mut values = data.lines().filter_map(|line| line.strip_prefix(key));
    let value = values.next()?.trim_ascii();
    values.next().is_none().then_some(value)
}

pub(crate) fn live(fd: &OwnedFd, pid: u32) -> Option<()> {
    let path = format!("{}/fdinfo/{}", std::process::id(), fd.as_raw_fd());
    let info = text(&path, STAT_MAX_BYTES)?;
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let ready = poll(&mut fds, Some(&Timespec::default())).ok()?;
    (ready == 0 && field(&info, "Pid:")?.parse::<u32>().ok()? == pid).then_some(())
}

pub(crate) fn initial(pid: u32) -> Option<()> {
    for (name, inode) in [
        ("pid", 0xefff_fffc),
        ("time", 0xefff_fffa),
        ("user", 0xefff_fffd),
    ] {
        let file = File::open(format!("/proc/{pid}/ns/{name}")).ok()?;
        if fstatfs(&file).ok()?.f_type != 0x6e73_6673 || file.metadata().ok()?.ino() != inode {
            return None;
        }
    }
    Some(())
}

pub(crate) fn stat_record(pid: u32) -> Option<(Stat, Vec<u8>)> {
    let bytes = read(&format!("{pid}/stat"), STAT_MAX_BYTES)?;
    let stat = parse_stat(&bytes).ok()?;
    (bytes.ends_with(b"\n") && stat.pid == pid && !stat.exiting && !stat.kernel_thread)
        .then_some((stat, bytes))
}

pub(crate) fn stat(pid: u32) -> Option<Stat> {
    Some(stat_record(pid)?.0)
}

// stat fields 26..28 (startcode, endcode, startstack) can reveal even a
// same-inode re-exec with a changed layout. Never log or persist addresses.
// They are not an exec generation number; a layout can repeat.
pub(crate) fn layout(record: &[u8]) -> Option<[u64; 3]> {
    let tail = record.rsplit(|&b| b == b')').next()?;
    let mut fields = std::str::from_utf8(tail)
        .ok()?
        .split_ascii_whitespace()
        .skip(23);
    let mut next = || fields.next()?.parse::<u64>().ok();
    let (start, end, stack) = (next()?, next()?, next()?);
    (start > 1 && end > start && stack != 0).then_some([start, end, stack])
}

pub(super) fn stopped(pid: u32) -> bool {
    stat(pid).is_some_and(|s| s.state == b'T')
}

pub(crate) fn key(stat: &Stat) -> Option<ProcessKey> {
    let start = stat.start_ns()?;
    (start != 0).then_some(ProcessKey::new(stat.pid, start))
}

pub(crate) fn audit_session(pid: u32) -> Option<u32> {
    let id = text(&format!("{pid}/sessionid"), 16)?.trim().parse().ok()?;
    (id != u32::MAX).then_some(id)
}

pub(crate) fn scope(pid: u32) -> Option<String> {
    let data = text(&format!("{pid}/cgroup"), STAT_MAX_BYTES)?;
    let value = data.strip_prefix("0::/")?.strip_suffix('\n')?;
    (!value.is_empty() && !value.contains('\n')).then(|| value.to_owned())
}

pub(super) struct Context {
    operator: OwnedFd,
    peer: u32,
    session: u32,
    tty: u32,
    audit: u32,
    scope: String,
    protected: Vec<u32>,
}

impl Context {
    pub(super) fn new(peer: u32, deadline: Instant) -> Option<Self> {
        let agent = std::process::id();
        initial(agent)?;
        initial(peer)?;
        let operator = super::open(peer)?;
        live(&operator, peer)?;
        let info = stat(peer)?;
        let status = read(&format!("{peer}/status"), 16384)?;
        if !parse_status(&status[..]).ok()?.creds?.euid.is_superuser() {
            return None;
        }
        let mut protected = Vec::new();
        for mut pid in [agent, peer] {
            for _ in 0..64 {
                if pid == 1 {
                    break;
                }
                if Instant::now() >= deadline {
                    return None;
                }
                protected.push(pid);
                pid = stat(pid)?.ppid?;
            }
            if pid != 1 {
                return None;
            }
        }
        let context = Self {
            operator,
            peer,
            session: info.session.filter(|s| *s > 0)?,
            tty: info.tty_nr,
            audit: audit_session(peer)?,
            scope: scope(peer)?,
            protected,
        };
        if key(&stat(peer)?)? != key(&info)? {
            return None;
        }
        live(&context.operator, peer)?;
        Some(context)
    }
}

pub(super) fn local_lineage(mut pid: u32, deadline: Instant) -> Option<()> {
    for _ in 0..64 {
        if Instant::now() >= deadline {
            return None;
        }
        if pid == 1 {
            return Some(());
        }
        let parent = stat(pid)?;
        let name = parent.comm.as_str()?.to_ascii_lowercase();
        if name.starts_with("ssh") || name.starts_with("dropbear") || name.starts_with("syte") {
            return None;
        }
        pid = parent.ppid?;
    }
    None
}

pub(crate) fn critical(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "systemd",
        "journald",
        "udevd",
        "syte",
        "ssh",
        "sshd",
        "dropbear",
        "login",
        "logind",
        "agetty",
        "getty",
        "sudo",
        "su-",
        "polkit",
        "dbus",
        "gdm",
        "sddm",
        "lightdm",
        "xdm",
        "gnome-session",
        "gnome-shell",
        "gnome-keyring",
        "ksmserver",
        "startplasma",
        "plasmashell",
        "kwin",
        "xfce4-session",
        "mate-session",
        "lxsession",
        "cinnamon",
        "wayland",
        "weston",
        "sway",
        "hyprland",
        "xorg",
        "xwayland",
        "xsession",
        "screensaver",
        "screenlock",
        "klock",
        "gpg-agent",
        "keyring",
        "busctl",
        "tmux",
        "screen",
        "cron",
        "init",
    ];
    let lower = name.to_ascii_lowercase();
    lower.is_empty()
        || matches!(lower.as_str(), "x" | "su")
        || PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

// Refuse extra groups as well as privileged primary groups: group names
// and the IDs assigned to local administrator groups are site-specific.
pub(crate) fn ordinary(status: &str) -> Option<u32> {
    if field(status, "NoNewPrivs:")? != "1" {
        return None;
    }
    unprivileged(status)
}

pub(crate) fn unprivileged(status: &str) -> Option<u32> {
    let parsed = parse_status(status.as_bytes()).ok()?;
    let creds = parsed.creds?;
    let caps = parsed.caps?;
    let uid = creds.uid.uid()?;
    if !(1000..60000).contains(&uid)
        || [creds.euid, creds.suid, creds.fsuid] != [creds.uid; 3]
        || [creds.gid, creds.egid, creds.sgid, creds.fsgid]
            .iter()
            .any(|g| g.gid() != Some(uid))
        || caps.effective | caps.permitted | caps.inheritable | caps.ambient != 0
        || field(status, "TracerPid:")? != "0"
        || field(status, "Threads:")? != "1"
        || field(status, "Groups:")?
            .split_ascii_whitespace()
            .any(|g| g.parse::<u32>().ok() != Some(uid))
    {
        return None;
    }
    Some(uid)
}

pub(crate) fn login_scope(value: &str, uid: u32) -> bool {
    value
        .strip_prefix(&format!("user.slice/user-{uid}.slice/session-"))
        .and_then(|suffix| suffix.strip_suffix(".scope"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn executable(pid: u32) -> Option<FileId> {
    checked_executable(pid, critical)
}

pub(crate) fn checked_executable(pid: u32, protected: fn(&str) -> bool) -> Option<FileId> {
    let path = format!("/proc/{pid}/exe");
    let fd = openat(
        CWD,
        path.as_str(),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    // Same local filesystems the exec sensor accepts for verified IDs.
    let magic = (fstatfs(&fd).ok()?.f_type as u64) & 0xffff_ffff;
    if !matches!(magic, 0xef53 | 0x5846_5342 | 0x0102_1994 | 0x9123_683e) {
        return None;
    }
    let metadata = File::from(fd).metadata().ok()?;
    let mut buf = [0; 4096];
    let len = readlinkat_raw(CWD, path.as_str(), &mut buf[..]).ok()?;
    let link = std::str::from_utf8(buf.get(..len)?).ok()?;
    if len == buf.len()
        || !link.starts_with('/')
        || link.ends_with(" (deleted)")
        || protected(Path::new(link).file_name()?.to_str()?)
        || !metadata.is_file()
        || metadata.mode() & 0o6000 != 0
        || metadata.ino() == 0
    {
        return None;
    }
    Some(FileId::from_dev_inode(metadata.dev(), metadata.ino()))
}

#[derive(PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) process: ManualProcess,
    pub(super) parent: u32,
    layout: [u64; 3],
    session: u32,
    tty: u32,
    uid: u32,
    audit: u32,
    scope: String,
}

fn eligible(stat: &Stat, stopped: bool, context: &Context) -> Option<()> {
    let session = stat.session?;
    let state = if stopped {
        stat.state == b'T'
    } else {
        matches!(stat.state, b'R' | b'S')
    };
    (state
        && stat.pid > 1
        && stat.ppid? > 1
        && session > 1
        && session != stat.pid
        && session != context.session
        && (stat.tty_nr == 0 || stat.tty_nr != context.tty)
        && !context.protected.contains(&stat.pid)
        && !critical(stat.comm.as_str()?))
    .then_some(())
}

pub(super) fn inspect(
    context: &Context,
    fd: &OwnedFd,
    pid: u32,
    stopped: bool,
) -> Option<Identity> {
    let identity = inspect_task(context, fd, pid, stopped)?;
    live(&context.operator, context.peer)?;
    Some(identity)
}

// A disappearing operator must prevent new actions, not strand an
// already issued STOP. Keep all target guards and both pidfd checks.
pub(super) fn unwindable(context: &Context, fd: &OwnedFd, expected: &Identity) -> bool {
    let pid = expected.process.key.pid();
    inspect_task(context, fd, pid, true).as_ref() == Some(expected)
}

fn inspect_task(context: &Context, fd: &OwnedFd, pid: u32, stopped: bool) -> Option<Identity> {
    live(fd, pid)?;
    let (first, record) = stat_record(pid)?;
    eligible(&first, stopped, context)?;
    let image = layout(&record)?;
    initial(pid)?;
    let exe_id = executable(pid)?;
    let audit = audit_session(pid)?;
    let scope = scope(pid)?;
    let uid = ordinary(&text(&format!("{pid}/status"), 16384)?)?;
    let login = text(&format!("{pid}/loginuid"), 16)?;
    if login.trim().parse::<u32>().ok()? != uid
        || audit == context.audit
        || scope == context.scope
        || !login_scope(&scope, uid)
    {
        return None;
    }
    let (current, record) = stat_record(pid)?;
    eligible(&current, stopped, context)?;
    if key(&first)? != key(&current)?
        || image != layout(&record)?
        || first.ppid != current.ppid
        || first.session != current.session
        || first.tty_nr != current.tty_nr
        || executable(pid)? != exe_id
    {
        return None;
    }
    live(fd, pid)?;
    Some(Identity {
        process: ManualProcess {
            key: key(&current)?,
            exe_id,
        },
        parent: current.ppid?,
        layout: image,
        session: current.session?,
        tty: current.tty_nr,
        uid,
        audit,
        scope,
    })
}

pub(super) fn children(pid: u32) -> Option<Vec<u32>> {
    let data = text(&format!("{pid}/task/{pid}/children"), LIMIT * 12)?;
    let mut ids = Vec::new();
    for value in data.split_ascii_whitespace() {
        if ids.len() >= LIMIT {
            return None;
        }
        ids.push(value.parse().ok()?);
    }
    ids.sort_unstable();
    Some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_require_live_pins_and_identical_images_and_membership() {
        use super::super::{Task, same_group};

        // Fake handles report the PID they pin, or None when no longer live.
        let task = |pid| Task {
            fd: Some(pid),
            identity: Identity {
                process: ManualProcess {
                    key: ProcessKey::new(pid, 10_000_000),
                    exe_id: FileId::from_dev_inode(1, 2),
                },
                parent: 22,
                layout: [10, 20, 100],
                session: 7,
                tty: 8,
                uid: 1001,
                audit: 4,
                scope: String::from("session-4.scope"),
            },
            children: Some(vec![]),
        };
        let live = |pin: &Option<u32>, pid| *pin == Some(pid);
        let previous = [task(42), task(43)];
        let mut current = [task(42), task(43)];
        assert!(same_group(&previous, &current, live));
        assert!(!same_group(&previous, &current[..1], live));
        assert!(!same_group(&previous, &[task(43), task(42)], live));
        current[1].fd = None;
        assert!(!same_group(&current, &previous, live));
        assert!(!same_group(&previous, &current, live));
        current[1].fd = Some(44);
        assert!(!same_group(&previous, &current, live));
        current[1] = task(43);
        current[1].identity.layout[2] += 1;
        assert!(!same_group(&previous, &current, live));
        current[1] = task(43);
        current[1].identity.session += 1;
        assert!(!same_group(&previous, &current, live));
        current[1] = task(43);
        current[1].children = Some(vec![44]);
        assert!(!same_group(&previous, &current, live));
    }

    #[test]
    fn image_layout_rejects_hidden_or_changed_addresses() {
        let fields = "0 ".repeat(22);
        let sample = |tail: &str| layout(format!("42 (a)b) S {fields}{tail}\n").as_bytes());
        let before = sample("10 20 100");
        assert_eq!(before, Some([10, 20, 100]));
        assert_ne!(before, sample("10 20 200"));
        assert_eq!(sample("1 1 0"), None);
        assert_eq!(sample("10 20"), None);
    }

    #[test]
    fn ordinary_requires_full_unprivileged_credentials() {
        let status = concat!(
            "Uid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\n",
            "CapInh: 0\nCapPrm: 0\nCapEff: 0\nCapAmb: 0\n",
            "TracerPid: 0\nThreads: 1\nGroups: 1001\nNoNewPrivs: 1\n",
        );
        assert_eq!(ordinary(status), Some(1001));
        for (old, new) in [
            ("1001", "0"),
            ("1001", "900"),
            ("Uid: 1001 1001 1001", "Uid: 1001 1001 0"),
            ("CapInh: 0", "CapInh: 01"),
            ("CapPrm: 0", "CapPrm: ff"),
            ("CapEff: 0", "CapEff: 80"),
            ("CapAmb: 0", ""),
            ("Threads: 1", "Threads: 2"),
            ("TracerPid: 0", "TracerPid: 123"),
            ("Groups: 1001", "Groups: 0 1001"),
            ("NoNewPrivs: 1", "NoNewPrivs: 0"),
        ] {
            assert_eq!(ordinary(&status.replace(old, new)), None, "{new}");
        }
    }

    #[test]
    fn protects_services_sessions_and_control_plane() {
        for name in [
            "systemd-journald",
            "systemd-udevd",
            "syte-agent",
            "syte-ctl",
            "sshd-session",
            "gnome-session",
            "login",
            "dbus-daemon",
        ] {
            assert!(critical(name), "{name}");
        }
        assert!(!critical("example"));
        assert!(login_scope(
            "user.slice/user-1001.slice/session-5.scope",
            1001
        ));
        for other in [
            "system.slice/example.service",
            "user.slice/user-1001.slice/user@1001.service",
            "user.slice/user-1002.slice/session-5.scope",
            "user.slice/user-1001.slice/session-5.scope/example.service",
        ] {
            assert!(!login_scope(other, 1001));
        }
    }
}
