//! Read-only checks for the experimental exec analyst. No marks or actions.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

use syte_common::{Confidence, FileId, Mode, ProcessKey, ResponseConfig, Severity};
use syte_sensor_linux::procfs::parse::{Stat, parse_status};

use crate::process::guard;
use crate::{ATTEMPTS, WINDOW};

/// The caller must also verify the list's origin, SHA-256 content and pack health.
pub fn eligible(
    config: &ResponseConfig,
    list_id: &str,
    confidence: Confidence,
    severity: Severity,
) -> bool {
    config.mode == Mode::Protect
        && (1..=250).contains(&config.pre_exec_timeout_ms)
        && (1..=64 << 20).contains(&config.pre_exec_max_bytes)
        && list_id.len() <= 48
        && list_id.starts_with("local-")
        && !list_id.ends_with('-')
        && list_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && list_id == config.pre_exec_list
        && confidence == Confidence::High
        && matches!(severity, Severity::High | Severity::Critical)
}

/// One rolling budget per analyst, independent of manual action attempts.
#[derive(Default)]
pub struct Limiter {
    approvals: Vec<Instant>,
}

impl Limiter {
    /// Spend one approval, at most five in any sixty seconds.
    pub fn admit(&mut self, now: Instant) -> bool {
        if self.approvals.last().is_some_and(|last| now < *last) {
            return false;
        }
        self.approvals.retain(|t| now.duration_since(*t) < WINDOW);
        if self.approvals.len() >= ATTEMPTS {
            return false;
        }
        self.approvals.push(now);
        true
    }
}

fn protected(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "agent",
        "helper",
        "scan",
        "live-scan",
        "operator",
        "mosh",
        "pkexec",
        "doas",
        "runuser",
    ];
    let lower = name.to_ascii_lowercase();
    guard::critical(name)
        || !name.bytes().all(|b| b.is_ascii_graphic())
        || PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

fn host(pid: u32) -> Option<()> {
    guard::initial(pid)?;
    for name in ["mnt", "net", "ipc", "uts", "cgroup"] {
        let namespace = |id: u32| {
            let file = File::open(format!("/proc/{id}/ns/{name}")).ok()?;
            let meta = file.metadata().ok()?;
            (rustix::fs::fstatfs(&file).ok()?.f_type == 0x6e73_6673)
                .then_some((meta.dev(), meta.ino()))
        };
        if namespace(pid)? != namespace(1)? {
            return None;
        }
    }
    Some(())
}

// Require a local virtual console (major 4, minors 1..63), not a remote
// pseudo-terminal. A task waiting for a permission answer can be in D.
fn candidate(task: &Stat, agent: &Stat) -> bool {
    // Without an operator pin, require an isolated, init-supervised daemon.
    agent.ppid == Some(1)
        && agent.tty_nr == 0
        && agent.session.is_some_and(|id| id > 1)
        && task.pid > 1
        && task.pid != agent.pid
        && !task.exiting
        && !task.kernel_thread
        && task.ppid.is_some_and(|id| id > 1 && id != agent.pid)
        && task.session.is_some_and(|id| id > 1 && id != task.pid)
        && task.session != agent.session
        && (0x401..=0x43f).contains(&task.tty_nr)
        && matches!(task.state, b'R' | b'S' | b'D')
        && !task.comm.is_truncated()
        && task.comm.as_str().is_some_and(|name| !protected(name))
}

fn console_hop(child: &Stat, parent: &Stat) -> bool {
    child.ppid == Some(parent.pid)
        && parent.pid > 1
        && parent.pid != child.pid
        && parent.start_ticks > 0
        && parent.start_ticks <= child.start_ticks
        && parent.session == child.session
        && parent.tty_nr == child.tty_nr
        && !parent.comm.is_truncated()
}

fn local_parent(child: &Stat, parent: &Stat) -> bool {
    console_hop(child, parent) && (parent.session == Some(parent.pid)) == (parent.ppid == Some(1))
}

// A console login supervisor may anchor the session, never be the actor.
// Require its comm and executable to agree, not just a user-controlled name.
fn supervisor(parent: &Stat, status: &str) -> bool {
    parent.ppid == Some(1)
        && parent.session == Some(parent.pid)
        && parent.comm.as_str() == Some("login")
        && parse_status(status.as_bytes())
            .ok()
            .and_then(|s| s.creds)
            .is_some_and(|c| c.uid.is_superuser() && c.euid.is_superuser())
}

fn forked_leader(child: &Stat, shell: &Stat) -> bool {
    console_hop(child, shell)
        && shell.session == Some(shell.pid)
        && (0x401..=0x43f).contains(&shell.tty_nr)
        && shell.ppid.is_some_and(|pid| pid > 1 && pid != shell.pid)
}

fn detached_supervisor(shell: &Stat, login: &Stat, status: &str) -> bool {
    shell.ppid == Some(login.pid)
        && login.pid > 1
        && login.pid != shell.pid
        && login.tty_nr == 0
        && login.start_ticks > 0
        && login.start_ticks <= shell.start_ticks
        && !login.comm.is_truncated()
        && supervisor(login, status)
}

fn user_parent(parent: &Stat, status: &str, uid: u32) -> bool {
    parent.comm.as_str().is_some_and(|name| !protected(name))
        && guard::unprivileged(status) == Some(uid)
}

fn login_matches(login: &str, audit: Option<u32>, uid: u32, session: u32) -> bool {
    login.trim().parse::<u32>().ok() == Some(uid) && audit == Some(session)
}

// util-linux login detaches before forking the unprivileged VT session
// leader. This is a terminal edge, never a general session transition.
fn detached_login(shell: &Stat, agent: u32, actor: &Identity) -> Option<()> {
    let login = guard::stat(shell.ppid?)?;
    if login.pid == agent {
        return None;
    }
    host(login.pid)?;
    let status = guard::text(&format!("{}/status", login.pid), 16384)?;
    if !detached_supervisor(shell, &login, &status) {
        return None;
    }
    let image = guard::checked_executable(login.pid, |name| name != "login")?;
    for pid in [shell.pid, login.pid] {
        let uid = guard::text(&format!("{pid}/loginuid"), 16)?;
        if !login_matches(&uid, guard::audit_session(pid), actor.uid, actor.audit) {
            return None;
        }
    }
    let status = guard::text(&format!("{}/status", login.pid), 16384)?;
    (supervisor(&login, &status)
        && guard::checked_executable(login.pid, |name| name != "login")? == image
        && guard::stat(login.pid)? == login)
        .then_some(())
}

fn lineage(mut child: Stat, agent: u32, actor: &Identity, deadline: Instant) -> Option<()> {
    for _ in 0..64 {
        if Instant::now() >= deadline {
            return None;
        }
        let parent = guard::stat(child.ppid?)?;
        let forked = forked_leader(&child, &parent);
        if parent.pid == agent || (!local_parent(&child, &parent) && !forked) {
            return None;
        }
        guard::initial(parent.pid)?;
        let status = guard::text(&format!("{}/status", parent.pid), 16384)?;
        if supervisor(&parent, &status) {
            guard::checked_executable(parent.pid, |name| name != "login")?;
        } else {
            if !user_parent(&parent, &status, actor.uid) {
                return None;
            }
            let image = guard::checked_executable(parent.pid, protected)?;
            if forked {
                detached_login(&parent, agent, actor)?;
                let status = guard::text(&format!("{}/status", parent.pid), 16384)?;
                if !user_parent(&parent, &status, actor.uid)
                    || guard::checked_executable(parent.pid, protected)? != image
                {
                    return None;
                }
            }
        }
        if guard::stat(parent.pid)? != parent {
            return None;
        }
        if forked || parent.ppid == Some(1) {
            return Some(());
        }
        child = parent;
    }
    None
}

#[derive(PartialEq, Eq)]
struct Identity {
    key: ProcessKey,
    image: FileId,
    layout: [u64; 3],
    uid: u32,
    audit: u32,
    scope: String,
}

fn local_user(status: &str, login: &str, scope: &str) -> Option<u32> {
    let uid = guard::ordinary(status)?;
    (login.trim().parse::<u32>().ok()? == uid && guard::login_scope(scope, uid)).then_some(uid)
}

fn identity(task: &Stat, record: &[u8]) -> Option<Identity> {
    let pid = task.pid;
    host(pid)?;
    let status = guard::text(&format!("{pid}/status"), 16384)?;
    let login = guard::text(&format!("{pid}/loginuid"), 16)?;
    let scope = guard::scope(pid)?;
    let uid = local_user(&status, &login, &scope)?;
    Some(Identity {
        key: guard::key(task)?,
        image: guard::checked_executable(pid, protected)?,
        layout: guard::layout(record)?,
        uid,
        audit: guard::audit_session(pid)?,
        scope,
    })
}

/// Verify the event's pidfd on both sides of the read-only procfs checks.
/// Only the analyst calls this; any uncertainty or expiry means allow.
pub fn actor(pid: u32, pidfd: &OwnedFd, deadline: Instant) -> Option<(ProcessKey, u32)> {
    if pid <= 1 || Instant::now() >= deadline || !rustix::process::geteuid().is_root() {
        return None;
    }
    guard::live(pidfd, pid)?;
    let agent = guard::stat(std::process::id())?;
    host(agent.pid)?;
    let (first, record) = guard::stat_record(pid)?;
    if !candidate(&first, &agent) {
        return None;
    }
    let before = identity(&first, &record)?;
    lineage(first.clone(), agent.pid, &before, deadline)?;
    let (last, record) = guard::stat_record(pid)?;
    if Instant::now() >= deadline || first != last || identity(&last, &record)? != before {
        return None;
    }
    guard::live(pidfd, pid)?;
    (Instant::now() < deadline).then_some((before.key, before.uid))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use syte_common::NameText;

    use super::*;

    #[test]
    fn require_explicit_local_selection_and_high_confidence() {
        let mut config = ResponseConfig {
            mode: Mode::Protect,
            pre_exec_list: "local-demo".into(),
            ..ResponseConfig::default()
        };
        let accepts =
            |c: &ResponseConfig| eligible(c, &c.pre_exec_list, Confidence::High, Severity::High);
        assert!(accepts(&config));
        assert!(eligible(
            &config,
            "local-demo",
            Confidence::High,
            Severity::Critical
        ));
        assert!(!eligible(
            &config,
            "local-other",
            Confidence::High,
            Severity::High
        ));
        for confidence in [Confidence::Low, Confidence::Medium] {
            assert!(!eligible(
                &config,
                "local-demo",
                confidence,
                Severity::Critical
            ));
        }
        for severity in [Severity::Info, Severity::Low, Severity::Medium] {
            assert!(!eligible(&config, "local-demo", Confidence::High, severity));
        }
        for mode in [Mode::Audit, Mode::Off] {
            config.mode = mode;
            assert!(!accepts(&config));
        }
        config.mode = Mode::Protect;
        for ms in [0, 251] {
            config.pre_exec_timeout_ms = ms;
            assert!(!accepts(&config));
        }
        config.pre_exec_timeout_ms = 250;
        for size in [0, (64 << 20) + 1] {
            config.pre_exec_max_bytes = size;
            assert!(!accepts(&config));
        }
        config.pre_exec_max_bytes = 1;
        for id in [
            "",
            "pack",
            "local-",
            "local-A",
            "local-x-",
            "local-*",
            "local-x/y",
            "local-x.y",
        ] {
            config.pre_exec_list = id.into();
            assert!(!accepts(&config), "{id}");
        }
        config.pre_exec_list = format!("local-{}", "1".repeat(42));
        assert!(accepts(&config));
        config.pre_exec_list.push('1');
        assert!(!accepts(&config));
    }

    #[test]
    fn budget_slides_without_spending_on_refusals() {
        let mut limiter = Limiter::default();
        let now = Instant::now();
        let at = |second| now + Duration::from_secs(second);
        for second in 0..5 {
            assert!(limiter.admit(at(second)));
        }
        assert!(!limiter.admit(at(5)));
        assert!(!limiter.admit(at(60) - Duration::from_nanos(1)));
        assert!(limiter.admit(at(60)));
        assert!(!limiter.admit(at(60)));
        assert!(limiter.admit(at(61)));
        assert!(!limiter.admit(at(60)));
    }

    const STATUS: &str = concat!(
        "Uid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\n",
        "CapInh: 0\nCapPrm: 0\nCapEff: 0\nCapAmb: 0\n",
        "TracerPid: 0\nThreads: 1\nGroups: 1001\nNoNewPrivs: 1\n",
    );

    #[test]
    fn require_known_local_unprivileged_credentials() {
        let scope = "user.slice/user-1001.slice/session-4.scope";
        assert_eq!(local_user(STATUS, "1001", scope), Some(1001));
        for login in ["", "0", "1002", "4294967295"] {
            assert_eq!(local_user(STATUS, login, scope), None);
        }
        for other in [
            "system.slice/demo.service",
            "user.slice/user-1002.slice/session-4.scope",
        ] {
            assert_eq!(local_user(STATUS, "1001", other), None);
        }
        for (old, new) in [
            ("1001", "0"),
            ("1001", "999"),
            ("1001", "60000"),
            ("Uid: 1001 1001", "Uid: 1001 0"),
            ("Gid: 1001", "Gid: 0"),
            ("CapEff: 0", "CapEff: 1"),
            ("CapAmb: 0", ""),
            ("TracerPid: 0", "TracerPid: 7"),
            ("Threads: 1", "Threads: 2"),
            ("Groups: 1001", "Groups: 1001 20"),
            ("NoNewPrivs: 1", "NoNewPrivs: 0"),
        ] {
            assert_eq!(
                local_user(&STATUS.replace(old, new), "1001", scope),
                None,
                "{old}"
            );
        }
    }

    fn task(pid: u32, parent: u32, session: u32, tty: u32, name: &str) -> Stat {
        Stat {
            pid,
            comm: NameText::from(name),
            state: b'D',
            ppid: Some(parent),
            session: Some(session),
            tty_nr: tty,
            kernel_thread: false,
            exiting: false,
            start_ticks: u64::from(pid),
        }
    }

    #[test]
    fn exclude_protected_tasks_and_unknown_sessions() {
        let agent = task(10, 1, 10, 0, "syte-agent");
        let child = task(42, 31, 30, 0x401, "example");
        assert!(candidate(&child, &agent));
        for name in [
            "",
            "sshd",
            "SSH",
            "dropbear",
            "mosh-server",
            "syte-ctl",
            "syte-agent",
            "syte-session",
            "helper",
            "operator",
            "live-scan",
            "scanner",
            "sudo",
            "su",
            "pkexec",
            "polkitd",
            "systemd",
            "login",
            "gnome-session",
            "dbus-daemon",
            "init",
        ] {
            assert!(!candidate(&task(42, 31, 30, 0x401, name), &agent), "{name}");
        }
        for (pid, parent, session, tty) in [
            (1, 31, 30, 0x401),
            (10, 31, 30, 0x401),
            (42, 1, 30, 0x401),
            (42, 10, 30, 0x401),
            (42, 31, 10, 0x401),
            (42, 31, 42, 0x401),
            (42, 31, 30, 0),
            (42, 31, 30, 0x8801),
        ] {
            assert!(!candidate(
                &task(pid, parent, session, tty, "example"),
                &agent
            ));
        }
        assert!(!candidate(&child, &task(10, 9, 10, 0, "syte-agent")));
        assert!(!candidate(&child, &task(10, 1, 10, 0x402, "syte-agent")));
        let mut bad = child.clone();
        bad.kernel_thread = true;
        assert!(!candidate(&bad, &agent));
        bad = child.clone();
        bad.state = b'T';
        assert!(!candidate(&bad, &agent));
        bad = child.clone();
        bad.session = None;
        assert!(!candidate(&bad, &agent));
        bad = child.clone();
        bad.start_ticks += 1;
        assert_ne!(guard::key(&child), guard::key(&bad));
    }

    #[test]
    fn only_a_verified_vt_leader_can_end_at_detached_login() {
        let child = task(42, 31, 31, 0x401, "example");
        let shell = task(31, 30, 31, 0x401, "sh");
        let login = task(30, 1, 30, 0, "login");
        let root = STATUS.replace("1001", "0");
        assert!(!local_parent(&child, &shell));
        assert!(forked_leader(&child, &shell));
        assert!(user_parent(&shell, STATUS, 1001));
        assert!(detached_supervisor(&shell, &login, &root));
        assert!(protected("login"));
        assert!(login_matches("1001", Some(4), 1001, 4));
        assert!(!login_matches("1002", Some(4), 1001, 4));
        assert!(!login_matches("1001", Some(5), 1001, 4));
        assert!(!login_matches("1001", None, 1001, 4));
        assert!(!login_matches("", Some(4), 1001, 4));
        assert!(!user_parent(&shell, &root, 1001));
        assert!(!user_parent(&shell, STATUS, 1002));
        for name in ["login", "sshd", "sudo", "syte-ctl"] {
            assert!(!user_parent(&task(31, 30, 31, 0x401, name), STATUS, 1001));
        }
        for bad in [
            task(31, 30, 30, 0x401, "sh"),
            task(31, 30, 31, 0x402, "sh"),
            task(31, 1, 31, 0x401, "sh"),
            task(32, 30, 32, 0x401, "sh"),
        ] {
            assert!(!forked_leader(&child, &bad));
        }
        assert!(!forked_leader(
            &task(42, 31, 31, 0x8801, "example"),
            &task(31, 30, 31, 0x8801, "sh"),
        ));
        assert!(!detached_supervisor(&shell, &login, STATUS));
        assert!(!detached_supervisor(&shell, &login, ""));
        for bad in [
            task(30, 1, 30, 0, "sshd"),
            task(30, 1, 30, 0x401, "login"),
            task(30, 1, 29, 0, "login"),
            task(30, 2, 30, 0, "login"),
            task(29, 1, 29, 0, "login"),
        ] {
            assert!(!detached_supervisor(&shell, &bad, &root));
        }
        let mut reused = login;
        reused.start_ticks = shell.start_ticks + 1;
        assert!(!detached_supervisor(&shell, &reused, &root));
    }

    #[test]
    fn require_an_intact_console_lineage() {
        let child = task(42, 31, 30, 0x401, "example");
        let shell = task(31, 30, 30, 0x401, "sh");
        let login = task(30, 1, 30, 0x401, "login");
        let root = STATUS.replace("1001", "0");
        assert!(local_parent(&child, &shell));
        assert!(local_parent(&shell, &login));
        assert!(supervisor(&login, &root));
        assert!(!supervisor(&login, STATUS));
        assert!(!supervisor(&login, ""));
        assert!(!supervisor(&task(30, 1, 30, 0x401, "sshd"), &root));
        assert!(!supervisor(&task(30, 2, 30, 0x401, "login"), &root));
        assert!(!local_parent(&child, &login));
        assert!(!local_parent(&child, &task(31, 1, 30, 0x401, "sh")));
        assert!(!local_parent(&child, &task(31, 30, 29, 0x401, "sh")));
        assert!(!local_parent(&child, &task(31, 30, 30, 0x402, "sh")));
        let mut reused = shell;
        reused.start_ticks = child.start_ticks + 1;
        assert!(!local_parent(&child, &reused));
    }
}
