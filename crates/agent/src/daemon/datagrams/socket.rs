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
    dns: Option<OwnedFd>,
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
        let (main, extra) = filter::queues(scope);
        let fd = Self::socket()?;
        let locals = host::snapshot(&fd)?;
        Self::bind(&fd, &locals, main)?;
        let dns = if let Some(queue) = extra {
            let fd = Self::socket()?;
            Self::bind(&fd, &locals, queue)?;
            Some(fd)
        } else {
            None
        };
        Ok(Self {
            fd,
            dns,
            locals,
            scope,
            netns,
        })
    }

    fn socket() -> io::Result<OwnedFd> {
        // Protocol zero: no packet reception until bind, after the locked
        // filter. Every failure closes the socket instead of falling back.
        let flags = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: scalar arguments only; a successful call returns a new fd.
        let raw = unsafe { libc::socket(libc::AF_PACKET, flags, 0) };
        check(raw)?;
        // SAFETY: raw is the new, uniquely owned descriptor checked above.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        integer(&fd, libc::SO_RCVBUF, 64 * 1024)?;
        Ok(fd)
    }

    fn bind(fd: &OwnedFd, locals: &[Local], queue: filter::Queue) -> io::Result<()> {
        let mut code = filter::program(locals, queue)?;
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
        integer(fd, libc::SO_LOCK_FILTER, 1)?;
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
        })
    }

    pub(super) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut fds = [
            PollFd::new(&self.fd, PollFlags::IN),
            PollFd::new(self.dns.as_ref().unwrap_or(&self.fd), PollFlags::IN),
        ];
        let fds = &mut fds[..1 + usize::from(self.dns.is_some())];
        let ready = poll(fds, Some(&timeout))?;
        if fds
            .iter()
            .any(|fd| !(fd.revents() - PollFlags::IN).is_empty())
        {
            return Err(io::Error::other("UDP socket unavailable"));
        }
        Ok(ready != 0)
    }

    pub(super) fn partial(&self) -> Option<&'static str> {
        self.locals.iter().find_map(|local| local.excluded)
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        if namespace(self.scope)? != self.netns || host::snapshot(&self.fd)? != self.locals {
            return Err(io::Error::other("local UDP addresses changed"));
        }
        Ok(())
    }

    pub(super) fn receive(&self, dns: bool) -> io::Result<Option<packet::Packet>> {
        let (fd, scope) = if dns {
            (
                self.dns.as_ref().ok_or(io::ErrorKind::InvalidInput)?,
                self.scope,
            )
        } else if self.dns.is_some() {
            (&self.fd, Scope::Off)
        } else {
            (&self.fd, self.scope)
        };
        let mut data = [0u8; 48 + REPLY_MAX];
        // SAFETY: sockaddr_ll consists entirely of integer fields.
        let mut link: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut len = size::<libc::sockaddr_ll>()?;
        // SAFETY: both writable buffers are initialized and their actual
        // lengths passed. MSG_TRUNC can report more bytes than fit; check it.
        let received = unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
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
                scope,
                crate::alerts::health_clock().0,
            )
        }))
    }

    pub(super) fn drops(&self) -> (io::Result<u64>, io::Result<u64>) {
        (
            Self::statistics(&self.fd),
            self.dns.as_ref().map_or(Ok(0), Self::statistics),
        )
    }

    fn statistics(fd: &OwnedFd) -> io::Result<u64> {
        // Default packet socket version: tpacket_stats (packets, drops).
        let mut counters = [0u32; 2];
        let mut len = size::<[u32; 2]>()?;
        // SAFETY: the advertised length matches the writable stats buffer.
        check(unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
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
    fn dns_readiness_wakes_a_quiet_socket_but_does_not_mask_failure() {
        let (main, writer) = io::pipe().unwrap();
        let (dns, mut sender) = io::pipe().unwrap();
        let capture = Capture {
            fd: main.into(),
            dns: Some(dns.into()),
            locals: Vec::new(),
            scope: Scope::Answers,
            netns: None,
        };
        assert!(!capture.readable(Duration::ZERO).unwrap());
        sender.write_all(&[1]).unwrap();
        assert!(capture.readable(Duration::ZERO).unwrap());
        drop(writer);
        assert!(capture.readable(Duration::ZERO).is_err());
    }

    #[test]
    fn readiness_distinguishes_idle_data_and_failure_without_a_socket() {
        let (reader, mut writer) = io::pipe().unwrap();
        let capture = Capture {
            fd: reader.into(),
            dns: None,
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
