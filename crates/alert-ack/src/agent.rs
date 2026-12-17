//! The one conditional `alerts.ack` per consumed grant, on the agent's
//! system socket: root-owned socket and directories, a root peer, one
//! request, at most two answer lines of at most 1 MiB, one absolute
//! deadline. Never retried, never sent without its conditions.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use antimalware_common::limits::LINE_MAX_BYTES;
use antimalware_common::{
    AckCondition, AlertsAckParams, Decoded, EndReason, ErrorCode, LineSplitter, Request, RequestId,
    RequestLine, Response, ResponseLine, SOCKET_PATH, UserId,
};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};

use crate::protocol::{Outcome, Reason, Target};

/// The total time for connecting, sending and reading the answer.
pub const AGENT_DEADLINE: Duration = Duration::from_secs(10);

/// The id of the one request.
pub const REQUEST_ID: RequestId = RequestId::new(1);

/// The most answer lines read: the alert and `end`.
pub const ANSWER_MAX_LINES: usize = 2;

/// Sends the conditional acknowledgement of `target` to the running agent
/// at [`SOCKET_PATH`] and judges its answer. `helper_uid` is this process's
/// uid, which the agent records as the acknowledging socket peer.
pub fn acknowledge(target: &Target, helper_uid: u32) -> (Outcome, Reason) {
    let deadline = Instant::now() + AGENT_DEADLINE;
    match connect_trusted(Path::new(SOCKET_PATH)) {
        Ok(mut stream) => exchange(&mut stream, target, helper_uid, deadline),
        Err(reason) => (Outcome::Unavailable, reason),
    }
}

/// Whether a directory on the way to the socket is safe from non-root
/// substitution: a real directory, owned by root, not group or world
/// writable.
pub const fn trusted_dir(is_dir: bool, uid: u32, mode: u32) -> bool {
    is_dir && uid == 0 && mode & 0o022 == 0
}

/// Connects to the agent socket at `path` only if every ancestor directory
/// is [`trusted_dir`], the socket is a root-owned socket and the peer is
/// root. Never blocks: a full backlog is [`Reason::AgentBusy`]. Every
/// failure is before the request, so nothing was sent.
pub fn connect_trusted(path: &Path) -> Result<UnixStream, Reason> {
    if !path.is_absolute() {
        return Err(Reason::AgentUntrusted);
    }
    for dir in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(dir).map_err(|_| Reason::AgentUntrusted)?;
        if !trusted_dir(meta.is_dir(), meta.uid(), meta.mode()) {
            return Err(Reason::AgentUntrusted);
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Reason::AgentUnreachable,
        _ => Reason::AgentUntrusted,
    })?;
    if !meta.file_type().is_socket() || meta.uid() != 0 {
        return Err(Reason::AgentUntrusted);
    }
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| Reason::AgentUnreachable)?;
    let address = SocketAddrUnix::new(path).map_err(|_| Reason::AgentUnreachable)?;
    match connect(&fd, &address) {
        Ok(()) => {}
        Err(Errno::AGAIN) => return Err(Reason::AgentBusy),
        Err(_) => return Err(Reason::AgentUnreachable),
    }
    match socket_peercred(&fd) {
        Ok(peer) if peer.uid.is_root() => {}
        _ => return Err(Reason::AgentUntrusted),
    }
    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(false)
        .map_err(|_| Reason::AgentUnreachable)?;
    Ok(stream)
}

/// Sends the request on a connected `stream` and reads the answer until
/// `deadline`. Once the write starts, every failure is
/// [`Outcome::Unknown`] unless the agent said it did not act.
pub fn exchange(
    stream: &mut UnixStream,
    target: &Target,
    helper_uid: u32,
    deadline: Instant,
) -> (Outcome, Reason) {
    let request = RequestLine {
        id: REQUEST_ID,
        request: Request::AlertsAck(AlertsAckParams {
            alert: target.key,
            condition: Some(AckCondition {
                cursor: target.cursor.clone(),
                agent_boot_id: target.agent_boot_id,
            }),
        }),
    };
    let Ok(line) = request.encode() else {
        return (Outcome::Unavailable, Reason::Encode);
    };
    let Some(left) = remaining(deadline) else {
        return (Outcome::Unavailable, Reason::Expired);
    };
    if stream.set_write_timeout(Some(left)).is_err() {
        return (Outcome::Unavailable, Reason::AgentLost);
    }
    if stream.write_all(&line).is_err() {
        return (Outcome::Unknown, Reason::AgentLost);
    }
    read_answer(stream, target, helper_uid, deadline)
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

fn read_answer(
    stream: &mut UnixStream,
    target: &Target,
    helper_uid: u32,
    deadline: Instant,
) -> (Outcome, Reason) {
    let mut splitter = LineSplitter::new(LINE_MAX_BYTES);
    let mut buf = vec![0; 64 << 10];
    let mut lines = 0;
    let mut alert_seen = false;
    loop {
        while let Some(line) = splitter.pop() {
            let Ok(raw) = line else {
                return (Outcome::Unknown, Reason::AgentMalformed);
            };
            lines += 1;
            if lines > ANSWER_MAX_LINES {
                return (Outcome::Unknown, Reason::AgentMalformed);
            }
            match judge(raw, alert_seen, target, helper_uid) {
                Verdict::More => alert_seen = true,
                Verdict::Done(outcome, reason) => return (outcome, reason),
            }
        }
        let Some(left) = remaining(deadline) else {
            return (Outcome::Unknown, Reason::AgentTimeout);
        };
        if stream.set_read_timeout(Some(left)).is_err() {
            return (Outcome::Unknown, Reason::AgentLost);
        }
        match stream.read(&mut buf) {
            Ok(0) => return (Outcome::Unknown, Reason::AgentLost),
            Ok(n) => splitter.push(buf.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return (Outcome::Unknown, Reason::AgentTimeout);
            }
            Err(_) => return (Outcome::Unknown, Reason::AgentLost),
        }
    }
}

enum Verdict {
    /// The acknowledged alert: `end` must follow.
    More,
    Done(Outcome, Reason),
}

/// One answer line. Success only for the exact key acknowledged by this
/// helper's uid, then a complete `end`; a definitive no-write error is
/// refused or stale; anything else after the request is unknown.
fn judge(raw: &[u8], alert_seen: bool, target: &Target, helper_uid: u32) -> Verdict {
    let Ok(Decoded::Message(line)) = ResponseLine::decode(raw) else {
        return Verdict::Done(Outcome::Unknown, Reason::AgentMalformed);
    };
    let ResponseLine { id, response } = line;
    match (id, response) {
        // A connection error: the agent served no request on it.
        (None, Response::Error(error)) => match error.code {
            ErrorCode::Busy => Verdict::Done(Outcome::Unavailable, Reason::AgentBusy),
            _ => Verdict::Done(Outcome::Refused, Reason::AgentRefused),
        },
        (Some(id), _) if id != REQUEST_ID => {
            Verdict::Done(Outcome::Unknown, Reason::AgentMalformed)
        }
        (Some(_), Response::Error(error)) => match error.code {
            ErrorCode::NotFound
            | ErrorCode::InvalidRequest
            | ErrorCode::PermissionDenied
            | ErrorCode::UnknownRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::Malformed => Verdict::Done(Outcome::Refused, Reason::AgentRefused),
            ErrorCode::Stale => Verdict::Done(Outcome::Stale, Reason::AgentStale),
            _ => Verdict::Done(Outcome::Unknown, Reason::AgentFailed),
        },
        (Some(_), Response::Alert(item)) if !alert_seen => {
            let by_helper = item
                .state
                .as_ref()
                .and_then(|state| state.acknowledged.as_ref())
                .is_some_and(|ack| ack.by.id == Some(UserId::from_uid(helper_uid)));
            if item.alert.key() == target.key && by_helper {
                Verdict::More
            } else {
                Verdict::Done(Outcome::Unknown, Reason::AgentMismatch)
            }
        }
        (Some(_), Response::End(end)) if alert_seen && end.reason == EndReason::Complete => {
            Verdict::Done(Outcome::Acknowledged, Reason::Acknowledged)
        }
        _ => Verdict::Done(Outcome::Unknown, Reason::AgentMalformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_owned_unwritable_directories_are_trusted() {
        assert!(trusted_dir(true, 0, 0o40755));
        assert!(trusted_dir(true, 0, 0o40711));
        assert!(!trusted_dir(false, 0, 0o40755));
        assert!(!trusted_dir(true, 1000, 0o40755));
        assert!(!trusted_dir(true, 0, 0o40775));
        assert!(!trusted_dir(true, 0, 0o40757));
        assert!(!trusted_dir(true, 0, 0o41777));
    }
}
