//! Bounded child processes through posix_spawn(3) instead of
//! `std::process::Command`. `Command::spawn` links weak references to
//! `pidfd_spawnp` and `pidfd_getpid` (glibc 2.39), and the loader of an
//! older distribution (Ubuntu 22.04, CentOS Stream 9) warns about them on
//! every run. `posix_spawn` is glibc 2.15. Kept to what `Command` gave the
//! callers: no shell or path search, the exact argv and environment, stdin
//! and stderr on /dev/null, stdout on /dev/null or one pipe, the signal mask
//! emptied and SIGPIPE back to its default. Rust opens every descriptor
//! close-on-exec, so the child inherits only those three.
//!
//! Shared by antimalware-session and antimalware-desktop (`#[path]`).

#![allow(unsafe_code)]

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::ptr;

use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

/// A started child. Like `std::process::Child`, dropping it neither kills
/// nor reaps; the owner does both.
pub struct Child {
    pid: Pid,
    status: Option<ExitStatus>,
}

impl Child {
    #[cfg(test)]
    pub fn id(&self) -> Pid {
        self.pid
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_none()
            && let Some((_, status)) = waitpid(Some(self.pid), WaitOptions::NOHANG)?
        {
            self.status = Some(ExitStatus::from_raw(status.as_raw()));
        }
        Ok(self.status)
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        loop {
            if let Some(status) = self.status {
                return Ok(status);
            }
            match waitpid(Some(self.pid), WaitOptions::empty()) {
                Ok(Some((_, status))) => self.status = Some(ExitStatus::from_raw(status.as_raw())),
                Ok(None) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// SIGKILL. The pid cannot be reused before it is reaped, and a reaped
    /// child is never signalled.
    pub fn kill(&mut self) -> io::Result<()> {
        if self.status.is_none() {
            kill_process(self.pid, Signal::KILL)?;
        }
        Ok(())
    }
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc))
    }
}

fn c_string(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::ErrorKind::InvalidInput.into())
}

// Both objects are initialised in place in a box and never move after it.
struct Actions(Box<libc::posix_spawn_file_actions_t>);

impl Actions {
    fn new() -> io::Result<Self> {
        // SAFETY: an all-zero plain C struct, only a placeholder for init.
        let mut actions = Box::new(unsafe { std::mem::zeroed() });
        // SAFETY: a valid, writable object that is not initialised yet.
        check(unsafe { libc::posix_spawn_file_actions_init(&raw mut *actions) })?;
        Ok(Self(actions))
    }
}

impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, destroyed once.
        unsafe { libc::posix_spawn_file_actions_destroy(&raw mut *self.0) };
    }
}

struct Attributes(Box<libc::posix_spawnattr_t>);

impl Attributes {
    fn new() -> io::Result<Self> {
        // SAFETY: an all-zero plain C struct, only a placeholder for init.
        let mut attributes = Box::new(unsafe { std::mem::zeroed() });
        // SAFETY: a valid, writable object that is not initialised yet.
        check(unsafe { libc::posix_spawnattr_init(&raw mut *attributes) })?;
        Ok(Self(attributes))
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, destroyed once.
        unsafe { libc::posix_spawnattr_destroy(&raw mut *self.0) };
    }
}

/// Runs `program` (an absolute path) with `args` after argv\[0\] and exactly
/// `env`. With `stdout`, the child writes to that descriptor; the caller
/// closes its own copy after this returns.
pub fn spawn(
    program: &OsStr,
    args: &[String],
    env: Vec<(OsString, OsString)>,
    stdout: Option<BorrowedFd<'_>>,
) -> io::Result<Child> {
    let program = c_string(program.as_bytes())?;
    let args = args
        .iter()
        .map(|arg| c_string(arg.as_bytes()))
        .collect::<io::Result<Vec<_>>>()?;
    let env = env
        .into_iter()
        .map(|(key, value)| {
            if key.is_empty() || key.as_bytes().contains(&b'=') {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            c_string(&[key.as_bytes(), b"=", value.as_bytes()].concat())
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut argv: Vec<*mut libc::c_char> = std::iter::once(&program)
        .chain(&args)
        .map(|arg| arg.as_ptr().cast_mut())
        .collect();
    argv.push(ptr::null_mut());
    let mut envp: Vec<*mut libc::c_char> = env.iter().map(|v| v.as_ptr().cast_mut()).collect();
    envp.push(ptr::null_mut());
    // A pipe end on 0, 1 or 2 could be replaced by /dev/null, or stay
    // close-on-exec after a dup2 onto itself. Keep the copy above them.
    let stdout = stdout
        .map(|fd| rustix::io::fcntl_dupfd_cloexec(fd, 3))
        .transpose()?;

    let null = c"/dev/null";
    let mut actions = Actions::new()?;
    let mut attributes = Attributes::new()?;
    let actions = &raw mut *actions.0;
    let attributes = &raw mut *attributes.0;
    let flags = libc::c_short::try_from(libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut pid: libc::pid_t = 0;
    // SAFETY: every pointer is valid for the call: the initialised objects
    // above, the NUL-terminated strings and the null-terminated argv and
    // envp arrays, which outlive posix_spawn. The signal sets are locals.
    unsafe {
        match &stdout {
            Some(fd) => check(libc::posix_spawn_file_actions_adddup2(
                actions,
                fd.as_raw_fd(),
                1,
            ))?,
            None => check(libc::posix_spawn_file_actions_addopen(
                actions,
                1,
                null.as_ptr(),
                libc::O_WRONLY,
                0,
            ))?,
        }
        check(libc::posix_spawn_file_actions_addopen(
            actions,
            0,
            null.as_ptr(),
            libc::O_RDONLY,
            0,
        ))?;
        check(libc::posix_spawn_file_actions_addopen(
            actions,
            2,
            null.as_ptr(),
            libc::O_WRONLY,
            0,
        ))?;
        let mut empty: libc::sigset_t = std::mem::zeroed();
        let mut pipe: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&raw mut empty) != 0
            || libc::sigemptyset(&raw mut pipe) != 0
            || libc::sigaddset(&raw mut pipe, libc::SIGPIPE) != 0
        {
            return Err(io::Error::last_os_error());
        }
        check(libc::posix_spawnattr_setsigmask(
            attributes,
            &raw const empty,
        ))?;
        check(libc::posix_spawnattr_setsigdefault(
            attributes,
            &raw const pipe,
        ))?;
        check(libc::posix_spawnattr_setflags(attributes, flags))?;
        check(libc::posix_spawn(
            &raw mut pid,
            program.as_ptr(),
            actions,
            attributes,
            argv.as_ptr(),
            envp.as_ptr(),
        ))?;
    }
    Pid::from_raw(pid)
        .map(|pid| Child { pid, status: None })
        .ok_or_else(|| io::Error::other("posix_spawn returned no pid"))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::AsFd;

    use super::*;

    fn run(program: &str, args: &[&str], env: &[(&str, &str)]) -> (ExitStatus, String) {
        let (mut reader, writer) = io::pipe().unwrap();
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let env = env.iter().map(|(k, v)| (k.into(), v.into())).collect();
        let mut child = spawn(OsStr::new(program), &args, env, Some(writer.as_fd())).unwrap();
        drop(writer);
        let mut out = String::new();
        reader.read_to_string(&mut out).unwrap();
        (child.wait().unwrap(), out)
    }

    #[test]
    fn argv_and_environment_are_exact_without_a_shell() {
        let (status, out) = run(
            "/usr/bin/printf",
            &["%s|", "a b", "*", "$HOME", ";", "`id`", ""],
            &[],
        );
        assert!(status.success());
        assert_eq!(out, "a b|*|$HOME|;|`id`||");
        let (_, out) = run("/usr/bin/env", &[], &[]);
        assert_eq!(out, "");
        let (_, out) = run("/usr/bin/env", &[], &[("A", "1"), ("B", "x y=z")]);
        assert_eq!(out, "A=1\nB=x y=z\n");
    }

    /// Descriptors above stderr that this process holds without
    /// close-on-exec. A test runner may pass some down; every child inherits
    /// them, whatever `spawn` does.
    fn inheritable() -> Vec<i32> {
        let mut fds: Vec<i32> = std::fs::read_dir("/proc/self/fdinfo")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .filter(|&fd| fd > 2)
            .filter(|fd| {
                // A descriptor closed meanwhile by another test is skipped.
                std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).is_ok_and(|info| {
                    info.lines()
                        .filter_map(|line| line.strip_prefix("flags:"))
                        .filter_map(|flags| i32::from_str_radix(flags.trim(), 8).ok())
                        .any(|flags| flags & libc::O_CLOEXEC == 0)
                })
            })
            .collect();
        fds.sort_unstable();
        fds
    }

    #[test]
    fn only_stdio_is_inherited_with_default_signals() {
        // Ours: a file and a copy far above it, both close-on-exec, and the
        // stdout pipe inside `run`.
        let file = File::open("/proc/self/status").unwrap();
        let open = rustix::io::fcntl_dupfd_cloexec(&file, 100).unwrap();
        let inherited = inheritable();
        let (_, out) = run("/usr/bin/ls", &["/proc/self/fd"], &[]);
        let mut fds: Vec<i32> = out.lines().map(|fd| fd.parse().unwrap()).collect();
        fds.sort_unstable();
        // Exactly stdio, what the runner passed down, and the directory ls
        // reads, which takes the lowest free number. Any descriptor of ours
        // in the child adds one more.
        let listing = (3..).find(|fd| !inherited.contains(fd)).unwrap();
        let mut want = vec![0, 1, 2, listing];
        want.extend(&inherited);
        want.sort_unstable();
        assert_eq!(fds, want, "inherited from the runner: {inherited:?}");
        assert!(!fds.contains(&open.as_raw_fd()), "{fds:?}");
        drop(open);
        let (_, out) = run(
            "/usr/bin/readlink",
            &["/proc/self/fd/0", "/proc/self/fd/2"],
            &[],
        );
        assert_eq!(out, "/dev/null\n/dev/null\n");
        // Rust ignores SIGPIPE in this process; the child gets the default.
        let (_, out) = run("/usr/bin/cat", &["/proc/self/status"], &[]);
        let mask = |name: &str| {
            let line = out.lines().find(|l| l.starts_with(name)).unwrap();
            u64::from_str_radix(line[name.len()..].trim(), 16).unwrap()
        };
        assert_eq!(mask("SigBlk:"), 0);
        assert_eq!(mask("SigIgn:") & (1 << (libc::SIGPIPE - 1)), 0);
    }

    #[test]
    fn status_kill_and_errors() {
        let mut child = spawn(OsStr::new("/usr/bin/false"), &[], Vec::new(), None).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(1));
        child.kill().unwrap();

        let mut child = spawn(
            OsStr::new("/usr/bin/sleep"),
            &["5".into()],
            Vec::new(),
            None,
        )
        .unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(
            waitpid(Some(child.id()), WaitOptions::NOHANG).unwrap_err(),
            rustix::io::Errno::CHILD
        );

        let missing = spawn(OsStr::new("/nonexistent/program"), &[], Vec::new(), None);
        assert_eq!(missing.err().unwrap().kind(), io::ErrorKind::NotFound);
        let nul = spawn(
            OsStr::new("/usr/bin/true"),
            &["a\0b".into()],
            Vec::new(),
            None,
        );
        assert_eq!(nul.err().unwrap().kind(), io::ErrorKind::InvalidInput);
        let key = vec![("A=B".into(), "c".into())];
        let bad = spawn(OsStr::new("/usr/bin/true"), &[], key, None);
        assert_eq!(bad.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }
}
