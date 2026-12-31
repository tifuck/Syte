//! Linux packet socket FFI. No send path or promiscuous memberships.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::probe::{NsFile, read_ns_file};

use super::dns::{REPLY_MAX, Scope};
use super::host::{self, Local};
use super::{filter, packet};

pub(super) struct Capture {
    fd: OwnedFd,
    locals: Vec<Local>,
    scope: Scope,
    pub netns: Option<u64>,
}

fn namespace(scope: Scope) -> io::Result<Option<u64>> {
    if scope != Scope::Answers {
        return Ok(None);
    }
    let ours = read_ns_file(Path::new("/proc/thread-self/ns/net"));
    if let NsFile::Nsfs { ino } = ours
        && ino != 0
        && ours == read_ns_file(Path::new("/proc/1/ns/net"))
    {
        return Ok(Some(ino));
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn size<T>() -> io::Result<libc::socklen_t> {
    size_of::<T>()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn check(ret: libc::c_int) -> io::Result<()> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn integer(fd: &OwnedFd, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: both options used here take a single C int, copied on call.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            ptr::from_ref(&value).cast(),
            size::<libc::c_int>()?,
        )
    })
}

impl Capture {
    pub(super) fn open(scope: Scope) -> io::Result<Self> {
        let netns = namespace(scope)?;
        // Protocol zero: no packet reception until bind, after the locked
        // filter. Every failure closes the socket instead of falling back.
        let flags = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: scalar arguments only; a successful call returns a new fd.
        let raw = unsafe { libc::socket(libc::AF_PACKET, flags, 0) };
        check(raw)?;
        // SAFETY: raw is the new, uniquely owned descriptor checked above.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        integer(&fd, libc::SO_RCVBUF, 64 * 1024)?;
        let locals = host::snapshot(&fd)?;
        let mut code = filter::program(&locals, scope)?;
        let program = libc::sock_fprog {
            len: code
                .len()
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidInput)?,
            filter: code.as_mut_ptr(),
        };
        // SAFETY: the descriptor and its complete instruction array live
        // through setsockopt. Linux copies and verifies the program here.
        check(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                ptr::from_ref(&program).cast(),
                size::<libc::sock_fprog>()?,
            )
        })?;
        integer(&fd, libc::SO_LOCK_FILTER, 1)?;
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidInput)?,
            sll_protocol: 3u16.to_be(), // ETH_P_ALL includes outgoing frames
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // SAFETY: the supplied address and length are for AF_PACKET.
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                ptr::from_ref(&address).cast(),
                size::<libc::sockaddr_ll>()?,
            )
        })?;
        Ok(Self {
            fd,
            locals,
            scope,
            netns,
        })
    }

    pub(super) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout))? {
            0 => Ok(false),
            _ if fds[0].revents() == PollFlags::IN => Ok(true),
            _ => Err(io::Error::other("UDP socket unavailable")),
        }
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        if namespace(self.scope)? != self.netns || host::snapshot(&self.fd)? != self.locals {
            return Err(io::Error::other("local UDP addresses changed"));
        }
        Ok(())
    }

    pub(super) fn receive(&self) -> io::Result<Option<packet::Packet>> {
        let mut data = [0u8; 48 + REPLY_MAX];
        // SAFETY: sockaddr_ll consists entirely of integer fields.
        let mut link: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut len = size::<libc::sockaddr_ll>()?;
        // SAFETY: both writable buffers are initialized and their actual
        // lengths passed. MSG_TRUNC can report more bytes than fit; check it.
        let received = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                data.as_mut_ptr().cast(),
                data.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                ptr::from_mut(&mut link).cast(),
                &mut len,
            )
        };
        let count = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
        // Linux may report just the used bytes of sll_addr.
        let address_size = usize::try_from(len).map_err(|_| io::ErrorKind::InvalidData)?;
        let fields = std::mem::offset_of!(libc::sockaddr_ll, sll_addr);
        if !(fields..=size_of::<libc::sockaddr_ll>()).contains(&address_size)
            || i32::from(link.sll_family) != libc::AF_PACKET
        {
            return Ok(None);
        }
        Ok(data.get(..count).and_then(|frame| {
            packet::parse(
                frame,
                &link,
                &self.locals,
                self.scope,
                crate::alerts::health_clock().0,
            )
        }))
    }

    pub(super) fn drops(&self) -> io::Result<u64> {
        // Default packet socket version: tpacket_stats (packets, drops).
        let mut counters = [0u32; 2];
        let mut len = size::<[u32; 2]>()?;
        // SAFETY: the advertised length matches the writable stats buffer.
        check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                counters.as_mut_ptr().cast(),
                &mut len,
            )
        })?;
        if len != size::<[u32; 2]>()? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(counters[1].into())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn readiness_distinguishes_idle_data_and_failure_without_a_socket() {
        let (reader, mut writer) = io::pipe().unwrap();
        let capture = Capture {
            fd: reader.into(),
            locals: Vec::new(),
            scope: Scope::Off,
            netns: None,
        };
        assert!(!capture.readable(Duration::ZERO).unwrap());
        writer.write_all(&[1]).unwrap();
        assert!(capture.readable(Duration::ZERO).unwrap());
        drop(writer);
        assert!(capture.readable(Duration::ZERO).is_err());
    }
}
