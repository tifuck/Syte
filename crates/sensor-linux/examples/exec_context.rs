//! P1.3.1 test helper for `tests/integration/exec-sensor-context.sh`:
//! replaces itself (same pid, same process key) with a program, as another
//! user and group, with standard input on one end of a fresh local unix
//! socket pair, or through a file descriptor. Standard library only: no
//! network, no shell, nothing read from or written to the socket.
//!
//!   exec_context [--uid <uid> --gid <gid>] [--stdin-unix-socket] [--exec-fd] -- <program> [<arg>...]
//!
//! `--exec-fd` runs only the installed [`FD_PROGRAM`], which must be the
//! program named: the helper opens it and execs the open file through its
//! descriptor link `/dev/fd/<n>` with `argv[0]` the program's path. This is
//! the path form of `fexecve` (std has no `execveat`), not
//! `execveat(AT_EMPTY_PATH)`; the kernel names the exec `/dev/fd/<n>`
//! either way. The descriptor is close-on-exec: the kernel opens the file
//! before it closes such descriptors, and the program does not inherit it.
//!
//! `--uid` and `--gid` come together; run as root, the supplementary groups
//! are dropped as well (std clears them when it sets a uid). The helper's
//! own socket end is close-on-exec, so after the exec standard input is a
//! unix socket whose peer is closed: the program is connected to nothing.
//! Exits 2 on a usage error and 1 when the exec fails; otherwise it does
//! not return.

use std::env;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};

/// The one program `--exec-fd` runs.
const FD_PROGRAM: &str = "/usr/bin/sleep";

fn usage() -> ExitCode {
    eprintln!(
        "usage: exec_context [--uid <uid> --gid <gid>] [--stdin-unix-socket] [--exec-fd] -- <program> [<arg>...]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(split) = args.iter().position(|a| a == "--") else {
        return usage();
    };
    let (opts, rest) = args.split_at(split);
    let Some((program, program_args)) = rest.get(1..).and_then(<[String]>::split_first) else {
        return usage();
    };
    let (mut uid, mut gid, mut socket, mut via_fd) = (None, None, false, false);
    let mut it = opts.iter();
    while let Some(opt) = it.next() {
        let slot = match opt.as_str() {
            "--uid" => &mut uid,
            "--gid" => &mut gid,
            "--stdin-unix-socket" if !socket => {
                socket = true;
                continue;
            }
            "--exec-fd" if !via_fd => {
                via_fd = true;
                continue;
            }
            _ => return usage(),
        };
        match it.next().and_then(|v| v.parse::<u32>().ok()) {
            Some(id) if slot.is_none() => *slot = Some(id),
            _ => return usage(),
        }
    }
    if via_fd && program != FD_PROGRAM {
        return usage();
    }
    let opened = if via_fd {
        match File::open(FD_PROGRAM) {
            Ok(file) => Some(file),
            Err(e) => {
                eprintln!("exec_context: open {FD_PROGRAM}: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let mut command = match &opened {
        Some(file) => {
            let mut c = Command::new(format!("/dev/fd/{}", file.as_raw_fd()));
            c.arg0(program);
            c
        }
        None => Command::new(program),
    };
    command.args(program_args);
    match (uid, gid) {
        (Some(uid), Some(gid)) => {
            command.uid(uid).gid(gid);
        }
        (None, None) => {}
        _ => return usage(),
    }
    let mut peer = None;
    if socket {
        let (ours, theirs) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("exec_context: socketpair: {e}");
                return ExitCode::FAILURE;
            }
        };
        command.stdin(Stdio::from(OwnedFd::from(theirs)));
        peer = Some(ours);
    }
    let e = command.exec();
    drop((peer, opened));
    eprintln!("exec_context: exec {program}: {e}");
    ExitCode::FAILURE
}
