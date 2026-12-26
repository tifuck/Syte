//! Serialized, bounded nft and ip invocations. If SIGKILL has not finished by
//! the deadline, retain just that child; refuse further launches until reaped.

use std::fs;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use serde_json::Value;

use crate::spawn;

static SLOT: Mutex<Option<spawn::Child>> = Mutex::new(None);
const MAX_BYTES: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

fn trusted(path: &Path) -> bool {
    path.ancestors().all(|part| {
        fs::symlink_metadata(part).is_ok_and(|meta| {
            meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && if part == path {
                    meta.is_file() && meta.mode() & 0o6100 == 0o100
                } else {
                    meta.is_dir()
                }
        })
    })
}

pub(super) enum Query {
    Addresses,
    Nexthops,
    Rules4,
    Rules6,
    Routes4,
    Routes6,
}

impl Query {
    fn args(&self) -> &'static [&'static str] {
        match self {
            Self::Addresses => &["-j", "address", "show"],
            Self::Nexthops => &["-j", "nexthop", "show"],
            Self::Rules4 => &["-j", "-4", "rule", "show"],
            Self::Rules6 => &["-j", "-6", "rule", "show"],
            Self::Routes4 => &["-j", "-4", "route", "show", "table", "all"],
            Self::Routes6 => &["-j", "-6", "route", "show", "table", "all"],
        }
    }
}

pub(super) struct Nft {
    slot: MutexGuard<'static, Option<spawn::Child>>,
    path: &'static Path,
    deadline: Instant,
}

impl Nft {
    pub(super) fn open(deadline: Instant) -> Option<Self> {
        let mut slot = SLOT.try_lock().ok()?;
        if let Some(child) = slot.as_mut() {
            child.try_wait().ok()??;
            *slot = None;
        }
        let path = ["/usr/sbin/nft", "/usr/bin/nft"]
            .into_iter()
            .map(Path::new)
            .find(|p| trusted(p))?;
        Some(Self {
            slot,
            path,
            deadline,
        })
    }

    pub(super) fn tables(&mut self) -> Option<Value> {
        serde_json::from_slice(&self.run("list tables".to_owned())?).ok()
    }

    pub(super) fn table(&mut self) -> Option<Value> {
        serde_json::from_slice(&self.run("list table inet syte_manual".to_owned())?).ok()
    }

    pub(super) fn commit(&mut self, transaction: String) -> bool {
        self.run(transaction).is_some()
    }

    pub(super) fn inspect(&mut self, query: Query) -> Option<Value> {
        let ip = ["/usr/sbin/ip", "/usr/bin/ip"]
            .into_iter()
            .map(Path::new)
            .find(|p| trusted(p))?;
        let args: Vec<_> = query.args().iter().map(|arg| (*arg).to_owned()).collect();
        serde_json::from_slice(&self.capture(ip, &args)?).ok()
    }

    fn run(&mut self, command: String) -> Option<Vec<u8>> {
        self.capture(self.path, &["-j".into(), "-n".into(), command])
    }

    fn capture(&mut self, path: &Path, args: &[String]) -> Option<Vec<u8>> {
        let (mut pipe, writer) = io::pipe().ok()?;
        let flags = fcntl_getfl(&pipe).ok()?;
        fcntl_setfl(&pipe, flags | OFlags::NONBLOCK).ok()?;
        let deadline = self.deadline.min(Instant::now() + TIMEOUT);
        if self.slot.is_some() || !trusted(path) || Instant::now() >= deadline {
            return None;
        }
        *self.slot = spawn::spawn(
            path.as_os_str(),
            args,
            vec![("LC_ALL".into(), "C".into())],
            Some(writer.as_fd()),
        )
        .ok();
        drop(writer);
        let child = self.slot.as_mut()?;
        let mut output = Vec::new();
        let mut chunk = [0; 4096];
        while Instant::now() < deadline {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    if child.try_wait().ok()?.is_some() {
                        // wait() now only reads the cached status.
                        let success = child.wait().ok()?.success();
                        *self.slot = None;
                        return success.then_some(output);
                    }
                }
                Ok(n) => {
                    if output.len() + n > MAX_BYTES {
                        return None;
                    }
                    output.extend_from_slice(&chunk[..n]);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return None,
            }
            thread::sleep(Duration::from_millis(2));
        }
        None
    }
}

impl Drop for Nft {
    fn drop(&mut self) {
        if let Some(child) = self.slot.as_mut() {
            let _ = child.kill();
            if matches!(child.try_wait(), Ok(Some(_))) {
                *self.slot = None;
            }
        }
    }
}
