//! P1.3.1 test helper for `tests/integration/exec-sensor-context.sh`:
//! replaces itself (same pid, same process key) with a program, as another
//! user and group, or with standard input on one end of a fresh local unix
//! socket pair. Standard library only: no network, no shell, nothing read
//! from or written to the socket.
//!
//!   exec_context [--uid <uid> --gid <gid>] [--stdin-unix-socket] -- <program> [<arg>...]
//!
//! `--uid` and `--gid` come together; run as root, the supplementary groups
//! are dropped as well (std clears them when it sets a uid). The helper's
//! own socket end is close-on-exec, so after the exec standard input is a
//! unix socket whose peer is closed: the program is connected to nothing.
//! Exits 2 on a usage error and 1 when the exec fails; otherwise it does
//! not return.

use std::env;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};

fn usage() -> ExitCode {
    eprintln!(
        "usage: exec_context [--uid <uid> --gid <gid>] [--stdin-unix-socket] -- <program> [<arg>...]"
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
    let (mut uid, mut gid, mut socket) = (None, None, false);
    let mut it = opts.iter();
    while let Some(opt) = it.next() {
        let slot = match opt.as_str() {
            "--uid" => &mut uid,
            "--gid" => &mut gid,
            "--stdin-unix-socket" if !socket => {
                socket = true;
                continue;
            }
            _ => return usage(),
        };
        match it.next().and_then(|v| v.parse::<u32>().ok()) {
            Some(id) if slot.is_none() => *slot = Some(id),
            _ => return usage(),
        }
    }
    let mut command = Command::new(program);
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
    drop(peer);
    eprintln!("exec_context: exec {program}: {e}");
    ExitCode::FAILURE
}
