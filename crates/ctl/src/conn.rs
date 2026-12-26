//! One connection to the agent: connect with clear errors, send a
//! request, read decoded lines.

use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use syte_common::limits::LINE_MAX_BYTES;
use syte_common::{
    Decoded, ErrorBody, ErrorCode, LineError, LineSplitter, Request, RequestId, RequestLine,
    Response, ResponseLine, SCHEMA_VERSION, SkipReason,
};

use crate::output::escape;
use crate::{
    EXIT_BUSY, EXIT_ERROR, EXIT_PERMISSION, EXIT_PROTOCOL, EXIT_TIMEOUT, EXIT_UNREACHABLE,
    permission_message,
};

/// The id of the one request `ctl` sends per connection.
const ID: RequestId = RequestId::new(1);

/// Why `ctl` stops: the exit code and what to print on stderr (nothing
/// when empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The exit code.
    pub code: u8,
    /// The message, already escaped.
    pub message: String,
    /// The agent's error code, when the failure is an `error` line.
    pub agent: Option<ErrorCode>,
    /// The `error` line had no id: a connection error, after which the
    /// agent served no further request (crate docs of the protocol).
    pub connection_error: bool,
    /// The agent went away or could not take the request now (no socket,
    /// nothing listening, the connection closed or reset, no answer in
    /// time, `busy`): a stream with `--reconnect` tries again
    /// (`follow.rs`). Never set for a refusal (permission, a version or
    /// protocol error, an `error` line other than `busy`).
    pub link_lost: bool,
}

/// `alerts ack` and `respond` remove this retry advice after a send.
pub const BUSY_PREFIX: &str = "the agent is busy, try again later: ";

impl Failure {
    pub fn new(code: u8, message: String) -> Self {
        Self {
            code,
            message,
            agent: None,
            connection_error: false,
            link_lost: false,
        }
    }

    /// This failure, marked as [`link_lost`](Self::link_lost).
    pub fn link(self) -> Self {
        Self {
            link_lost: true,
            ..self
        }
    }

    pub fn quiet(code: u8) -> Self {
        Self::new(code, String::new())
    }

    pub fn closed() -> Self {
        Self::new(
            EXIT_PROTOCOL,
            "the agent closed the connection without an answer".to_owned(),
        )
        .link()
    }

    pub fn unexpected(response: &Response) -> Self {
        Self::new(
            EXIT_PROTOCOL,
            format!("unexpected `{}` line from the agent", response.type_name()),
        )
    }
}

/// A line from the agent: decoded, or well formed but not interpretable
/// by this `ctl` (a newer line type or event kind, or an event or alert
/// body that does not decode).
pub enum Item {
    /// A line for this request.
    Message(ResponseLine),
    /// A line skipped by the decoder, and why.
    Skipped(SkipReason),
}

/// A connection to the agent.
pub struct Conn {
    stream: UnixStream,
    splitter: LineSplitter,
    buf: Vec<u8>,
    deadline: Option<Instant>,
}

fn remaining(deadline: Instant) -> Result<Duration, Failure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(timeout)
}

impl Conn {
    /// Connects to the socket at `path`.
    pub fn connect(path: &Path) -> Result<Self, Failure> {
        let shown = escape(&path.to_string_lossy());
        let stream = UnixStream::connect(path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Failure::new(
                EXIT_UNREACHABLE,
                format!("the agent is not running: no socket at {shown}"),
            )
            .link(),
            ErrorKind::ConnectionRefused => Failure::new(
                EXIT_UNREACHABLE,
                format!("the agent is not running: nothing listens on {shown}"),
            )
            .link(),
            // A full listen backlog: the agent is there but busy.
            ErrorKind::WouldBlock => {
                Failure::new(EXIT_UNREACHABLE, format!("cannot connect to {shown}: {e}")).link()
            }
            ErrorKind::PermissionDenied => {
                Failure::new(EXIT_PERMISSION, permission_message(&shown))
            }
            _ => Failure::new(EXIT_UNREACHABLE, format!("cannot connect to {shown}: {e}")),
        })?;
        Ok(Self {
            stream,
            splitter: LineSplitter::new(LINE_MAX_BYTES),
            buf: vec![0; 64 << 10],
            deadline: None,
        })
    }

    /// `respond` only. A full listener backlog can block even connect(2).
    /// This worker never gets the request; a late connection is just dropped.
    pub fn connect_until(path: &Path, deadline: Instant) -> Result<Self, Failure> {
        remaining(deadline)?;
        let path = path.to_owned();
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .spawn(move || {
                let _ = send.send(Self::connect(&path));
            })
            .map_err(|e| Failure::new(EXIT_ERROR, format!("cannot start connection: {e}")))?;
        let mut conn = receive
            .recv_timeout(remaining(deadline)?)
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => timeout(),
                mpsc::RecvTimeoutError::Disconnected => Failure::closed(),
            })??;
        remaining(deadline)?;
        conn.deadline = Some(deadline);
        Ok(conn)
    }

    /// Only a verified root peer can explain a changed boot as a stale preview.
    #[allow(unsafe_code)]
    pub fn root_peer(&self) -> bool {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let Ok(size) = libc::socklen_t::try_from(size_of::<libc::ucred>()) else {
            return false;
        };
        let mut len = size;
        // SAFETY: the borrowed stream stays open. Both outputs are writable,
        // with the exact size and layout that SO_PEERCRED requires.
        let rc = unsafe {
            libc::getsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        rc == 0 && len == size && cred.pid > 0 && cred.uid == 0
    }

    /// Read and write timeout; `None` waits forever.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<(), Failure> {
        self.stream
            .set_read_timeout(timeout)
            .and_then(|()| self.stream.set_write_timeout(timeout))
            .map_err(|e| Failure::new(EXIT_ERROR, format!("socket timeout: {e}")))
    }

    /// Sends one request.
    pub fn send(&mut self, request: Request) -> Result<(), Failure> {
        let line = RequestLine { id: ID, request }
            .encode()
            .map_err(|e| Failure::new(EXIT_ERROR, format!("cannot encode the request: {e}")))?;
        let sent = if let Some(deadline) = self.deadline {
            self.set_timeout(Some(remaining(deadline)?))?;
            // A partial manual request lacks its newline. Do not retry it.
            self.stream.write(&line).and_then(|n| {
                if n == line.len() {
                    Ok(())
                } else {
                    Err(ErrorKind::WriteZero.into())
                }
            })
        } else {
            self.stream.write_all(&line)
        };
        sent.map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => timeout(),
            _ => Failure::new(EXIT_PROTOCOL, format!("cannot send the request: {e}")).link(),
        })
    }

    /// The next line the agent sent for this request, raw (without its
    /// newline) and decoded; `None` at the end of the connection. Lines
    /// this `ctl` cannot interpret are skipped; an `error` line ends `ctl`
    /// ([`agent_error`]).
    pub fn next(&mut self) -> Result<Option<(Vec<u8>, ResponseLine)>, Failure> {
        loop {
            match self.next_item()? {
                Some((raw, Item::Message(message))) => return Ok(Some((raw, message))),
                Some((_, Item::Skipped(_))) => {}
                None => return Ok(None),
            }
        }
    }

    /// As [`next`](Self::next), but also returns the well-formed lines this
    /// `ctl` cannot interpret, so an answer that must be whole (a list, an
    /// alert with its events) can refuse them instead of looking complete.
    pub fn next_item(&mut self) -> Result<Option<(Vec<u8>, Item)>, Failure> {
        loop {
            if let Some(deadline) = self.deadline {
                self.set_timeout(Some(remaining(deadline)?))?;
            }
            if let Some(line) = self.splitter.pop() {
                let raw = line.map_err(|e| protocol(&e))?;
                let decoded = ResponseLine::decode(raw);
                if let Some(deadline) = self.deadline {
                    remaining(deadline)?;
                }
                match decoded {
                    Ok(Decoded::Message(message)) => {
                        let raw = raw.to_vec();
                        return check(message).map(|message| Some((raw, Item::Message(message))));
                    }
                    Ok(Decoded::Skipped(skipped)) => {
                        return Ok(Some((raw.to_vec(), Item::Skipped(skipped.reason))));
                    }
                    Err(e) => return Err(protocol(&e)),
                }
            }
            let n = match self.stream.read(&mut self.buf) {
                Ok(0) => {
                    return if self.splitter.has_partial() {
                        Err(Failure::new(
                            EXIT_PROTOCOL,
                            "the agent closed the connection in the middle of a line".to_owned(),
                        )
                        .link())
                    } else {
                        Ok(None)
                    };
                }
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(timeout());
                }
                Err(e) => {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!("reading from the agent failed: {e}"),
                    )
                    .link());
                }
            };
            self.splitter.push(self.buf.get(..n).unwrap_or_default());
        }
    }
}

/// An `error` line from the agent, for this request or (without an id)
/// for the connection; `ctl` sends one request per connection, so both
/// end it. `busy` exits with [`EXIT_BUSY`] (retry later), every other code
/// with [`EXIT_ERROR`]; `unavailable` says this agent cannot do it.
fn agent_error(error: &ErrorBody, connection_error: bool) -> Failure {
    let message = crate::output::text(&error.message);
    let failure = match &error.code {
        ErrorCode::Busy => Failure::new(EXIT_BUSY, format!("{BUSY_PREFIX}{message}")).link(),
        ErrorCode::Unavailable => Failure::new(
            EXIT_ERROR,
            format!("this agent cannot serve the request: {message}"),
        ),
        code => Failure::new(
            EXIT_ERROR,
            format!("the agent answered {}: {message}", escape(code.as_str())),
        ),
    };
    Failure {
        agent: Some(error.code.clone()),
        connection_error,
        ..failure
    }
}

fn timeout() -> Failure {
    Failure::new(EXIT_TIMEOUT, "no answer from the agent in time".to_owned()).link()
}

fn protocol(error: &LineError) -> Failure {
    match error {
        LineError::UnsupportedVersion { found } => Failure::new(
            EXIT_PROTOCOL,
            format!(
                "protocol version mismatch: the agent speaks version {found}, this ctl \
                 version {SCHEMA_VERSION}; use the ctl of the same release as the agent"
            ),
        ),
        other => Failure::new(
            EXIT_PROTOCOL,
            format!("malformed line from the agent: {other}"),
        ),
    }
}

/// Accepts lines for this request; turns `error` lines into failures.
fn check(line: ResponseLine) -> Result<ResponseLine, Failure> {
    if let Response::Error(error) = &line.response
        && (line.id.is_none() || line.id == Some(ID))
    {
        return Err(agent_error(error, line.id.is_none()));
    }
    if line.id != Some(ID) {
        return Err(Failure::new(
            EXIT_PROTOCOL,
            "a line from the agent for another request".to_owned(),
        ));
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_manual_deadline_prevents_connect_and_send() {
        let deadline = Instant::now();
        let result = Conn::connect_until(Path::new(""), deadline);
        assert!(matches!(result, Err(failure) if failure.code == EXIT_TIMEOUT));
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut conn = Conn {
            stream,
            splitter: LineSplitter::new(LINE_MAX_BYTES),
            buf: vec![0; 16],
            deadline: Some(deadline),
        };
        let request = Request::Status(syte_common::StatusParams {});
        assert_eq!(conn.send(request).unwrap_err().code, EXIT_TIMEOUT);
        drop(conn);
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn partial_answer_does_not_renew_manual_deadline() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut conn = Conn {
            stream,
            splitter: LineSplitter::new(LINE_MAX_BYTES),
            buf: vec![0; 16],
            deadline: Some(Instant::now()),
        };
        conn.splitter.push(b"{");
        peer.write_all(b"}\n").unwrap();
        drop(peer);
        assert!(matches!(conn.next_item(), Err(failure) if failure.code == EXIT_TIMEOUT));
        assert!(conn.splitter.has_partial());
    }
}
