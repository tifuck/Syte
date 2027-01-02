//! AF_PACKET boundary. No send path, promiscuous membership or unfiltered bind.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use syte_common::PacketPeer;

use crate::probe::{NsFile, read_ns_file};

use super::{BATCH, filter, host, parse};

pub(super) struct Capture {
    fd: OwnedFd,
    locals: Vec<host::Local>,
    namespace: u64,
}

fn namespace() -> io::Result<u64> {
    let ours = read_ns_file(Path::new("/proc/thread-self/ns/net"));
    if let NsFile::Nsfs { ino } = ours
        && ino != 0
        && ours == read_ns_file(Path::new("/proc/1/ns/net"))
    {
        return Ok(ino);
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn size<T>() -> io::Result<libc::socklen_t> {
    size_of::<T>()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

impl Capture {
    pub(super) fn prepare() -> io::Result<Self> {
        let namespace = namespace()?;
        let flags = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: scalar arguments. Protocol zero receives nothing until bind.
        let raw = unsafe { libc::socket(libc::AF_PACKET, flags, 0) };
        check(raw)?;
        // SAFETY: the successful call returned a new, uniquely owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let locals = host::snapshot(&fd)?;
        Ok(Self {
            fd,
            locals,
            namespace,
        })
    }

    pub(super) fn bind(&self, udp: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let mut code = filter::program(&self.locals, udp)?;
        let program = libc::sock_fprog {
            len: code
                .len()
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
            filter: code.as_mut_ptr(),
        };
        // SAFETY: all three options take the indicated C types. Linux copies
        // and verifies the instruction buffer while program and code live.
        unsafe {
            // Linux caps SO_RCVBUF at net.core.rmem_max; PACKET_STATISTICS still counts drops.
            libc_set_int(fd, libc::SO_RCVBUF, 256 * 1024)?;
            check(libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                ptr::from_ref(&program).cast(),
                size::<libc::sock_fprog>()?,
            ))?;
            libc_set_int(fd, libc::SO_LOCK_FILTER, 1)?;
        }
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
            sll_protocol: 3u16.to_be(), // ETH_P_ALL, including outbound copies
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // SAFETY: the initialized AF_PACKET address and length match the socket.
        check(unsafe {
            libc::bind(
                fd,
                ptr::from_ref(&address).cast(),
                size::<libc::sockaddr_ll>()?,
            )
        })
    }

    pub(super) fn wait(&self, timeout: Duration) -> io::Result<()> {
        let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        if !(fds[0].revents() - PollFlags::IN).is_empty() {
            return Err(io::Error::other("packet socket unavailable"));
        }
        Ok(())
    }

    pub(super) fn partial(&self) -> bool {
        self.locals.iter().any(|local| local.excluded.is_some())
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        if namespace()? != self.namespace || host::snapshot(&self.fd)? != self.locals {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    pub(super) fn drain(&self, udp: bool) -> io::Result<Vec<Option<PacketPeer>>> {
        let mut batch = Vec::new();
        for _ in 0..BATCH {
            let mut header = [0u8; 42];
            // SAFETY: sockaddr_ll consists entirely of integer fields.
            let mut link: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut len = size::<libc::sockaddr_ll>()?;
            // SAFETY: the initialized buffers and advertised sizes match;
            // MSG_TRUNC may return a larger size, checked before slicing.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    header.as_mut_ptr().cast(),
                    header.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                    ptr::from_mut(&mut link).cast(),
                    &mut len,
                )
            };
            let Ok(count) = usize::try_from(n) else {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(error),
                }
            };
            let fields = std::mem::offset_of!(libc::sockaddr_ll, sll_addr);
            let len = usize::try_from(len).map_err(|_| io::ErrorKind::InvalidData)?;
            let valid = (fields..=size_of::<libc::sockaddr_ll>()).contains(&len)
                && i32::from(link.sll_family) == libc::AF_PACKET;
            batch.push(
                header
                    .get(..count)
                    .filter(|_| valid)
                    .and_then(|data| parse(data, &link, &self.locals, udp)),
            );
        }
        Ok(batch)
    }

    pub(super) fn drops(&self) -> io::Result<u64> {
        let mut counters = [0u32; 2];
        let mut len = size::<[u32; 2]>()?;
        // SAFETY: the default packet socket version returns tpacket_stats,
        // two u32 fields, and receives the actual writable buffer length.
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

fn libc_set_int(fd: libc::c_int, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: SO_RCVBUF and SO_LOCK_FILTER both take a single int copied on call.
    check(unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            ptr::from_ref(&value).cast(),
            size::<libc::c_int>()?,
        )
    })
}
