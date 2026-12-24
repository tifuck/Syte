//! Kernel and system features the sensors depend on (P1.4.3), probed once
//! at startup after the namespaces. Read-only and bounded: a few `stat`s,
//! one small file under `/sys` and, as root only, two system calls that
//! create a descriptor and close it again (a one-page BPF ring buffer and
//! a fanotify notification group without marks). Neither is a permission
//! group or loads a program.
//!
//! Each feature is [`Probed::Available`], [`Probed::Missing`] (the host
//! lacks it) or [`Probed::Unknown`] (not determined; never counts as
//! available). `status` lists every one; the daemon marks those a built-in
//! sensor needs as required and leaves that sensor out when one of them
//! is known missing (`sensors` module). Unknown requirements do not keep
//! a sensor out: its own start decides.
//!
//! - [`BTF_CAPABILITY`]: `<sys>/kernel/btf/vmlinux` is a file. The kernel's
//!   BTF, which CO-RE relocations of the eBPF programs need.
//! - [`RING_BUFFER_CAPABILITY`]: the kernel creates a
//!   `BPF_MAP_TYPE_RINGBUF` map (aya's feature probe), as root only.
//! - [`BPF_LSM_CAPABILITY`]: `bpf` is in `<sys>/kernel/security/lsm`, the
//!   list of active LSMs. No sensor uses BPF LSM hooks yet.
//! - [`CGROUP_V2_CAPABILITY`]: `<sys>/fs/cgroup/cgroup.controllers` exists,
//!   so the unified hierarchy is mounted at `/sys/fs/cgroup`; a v1 or
//!   hybrid layout is missing. No sensor uses cgroups yet.
//! - [`FANOTIFY_CAPABILITY`]: `fanotify_init(FAN_CLASS_NOTIF)` succeeds, as
//!   root only. The file sensor uses it (`daemon` module docs) and finds
//!   out itself which report flags the kernel has; permission events and
//!   mark flags are not probed.
//! - [`SYSTEMD_CAPABILITY`]: `<run>/systemd/system` is a directory, the
//!   test of `sd_booted(3)`.
//!
//! A file that does not exist means missing only when its parent
//! directory is there; otherwise the filesystem is not usable and the
//! result is unknown.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;

/// The `status` capability: the kernel's BTF is readable.
pub const BTF_CAPABILITY: &str = "kernel.btf";

/// The `status` capability: the kernel has BPF ring buffer maps.
pub const RING_BUFFER_CAPABILITY: &str = "bpf.ring_buffer";

/// The `status` capability: the BPF LSM is active.
pub const BPF_LSM_CAPABILITY: &str = "bpf.lsm";

/// The `status` capability: the cgroup v2 unified hierarchy is mounted.
pub const CGROUP_V2_CAPABILITY: &str = "cgroup.v2";

/// The `status` capability: the kernel has fanotify.
pub const FANOTIFY_CAPABILITY: &str = "fanotify";

/// The `status` capability: systemd is the init system.
pub const SYSTEMD_CAPABILITY: &str = "systemd";

/// Most bytes read from the LSM list; real lists are far shorter.
pub const LSM_LIST_MAX_BYTES: u64 = 4096;

/// What one feature probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probed {
    /// The host has it.
    Available,
    /// The host lacks it, and why that is known.
    Missing(String),
    /// Not determined; never counts as available.
    Unknown(String),
}

impl Probed {
    /// Whether the host has it.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    /// Why it is not available, if it is not.
    pub fn detail(&self) -> Option<String> {
        match self {
            Self::Available => None,
            Self::Missing(why) => Some(why.clone()),
            Self::Unknown(why) => Some(format!("not determined: {why}")),
        }
    }
}

/// The features of this host (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Features {
    /// [`BTF_CAPABILITY`].
    pub btf: Probed,
    /// [`RING_BUFFER_CAPABILITY`].
    pub ring_buffer: Probed,
    /// [`BPF_LSM_CAPABILITY`].
    pub bpf_lsm: Probed,
    /// [`CGROUP_V2_CAPABILITY`].
    pub cgroup_v2: Probed,
    /// [`FANOTIFY_CAPABILITY`].
    pub fanotify: Probed,
    /// [`SYSTEMD_CAPABILITY`].
    pub systemd: Probed,
}

impl Features {
    /// Probes under `sys` (`/sys`) and `run` (`/run`); the system call
    /// probes run only when `privileged` (the agent is root), else they
    /// are unknown.
    pub fn probe(sys: &Path, run: &Path, privileged: bool) -> Self {
        let needs_root = || Probed::Unknown("needs root".to_owned());
        Self {
            btf: btf(sys),
            ring_buffer: if privileged {
                ring_buffer(syte_sensor_linux::exec::ring_buffer_supported())
            } else {
                needs_root()
            },
            bpf_lsm: bpf_lsm(sys),
            cgroup_v2: cgroup_v2(sys),
            fanotify: if privileged {
                fanotify(fanotify_init())
            } else {
                needs_root()
            },
            systemd: systemd(run),
        }
    }

    /// Every feature available, for tests.
    #[cfg(test)]
    pub(crate) fn all_available() -> Self {
        Self {
            btf: Probed::Available,
            ring_buffer: Probed::Available,
            bpf_lsm: Probed::Available,
            cgroup_v2: Probed::Available,
            fanotify: Probed::Available,
            systemd: Probed::Available,
        }
    }

    /// Each feature with its `status` name, in `status` order.
    pub fn entries(&self) -> [(&'static str, &Probed); 6] {
        [
            (BTF_CAPABILITY, &self.btf),
            (RING_BUFFER_CAPABILITY, &self.ring_buffer),
            (BPF_LSM_CAPABILITY, &self.bpf_lsm),
            (CGROUP_V2_CAPABILITY, &self.cgroup_v2),
            (FANOTIFY_CAPABILITY, &self.fanotify),
            (SYSTEMD_CAPABILITY, &self.systemd),
        ]
    }

    /// Those of `names` known to be missing, as `name: why`.
    pub fn missing(&self, names: &[&str]) -> Vec<String> {
        self.entries()
            .into_iter()
            .filter(|(name, _)| names.contains(name))
            .filter_map(|(name, probed)| match probed {
                Probed::Missing(why) => Some(format!("{name}: {why}")),
                _ => None,
            })
            .collect()
    }
}

/// `Ok(None)` when `path` does not exist.
fn metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The result for a `path` that does not exist: missing (`why`) when
/// `parent` is a directory, else unknown.
fn absent(parent: &Path, why: String) -> Probed {
    match metadata(parent) {
        Ok(Some(meta)) if meta.is_dir() => Probed::Missing(why),
        Ok(_) => Probed::Unknown(format!("{} is not a directory", parent.display())),
        Err(e) => Probed::Unknown(e),
    }
}

fn btf(sys: &Path) -> Probed {
    let path = sys.join("kernel").join("btf").join("vmlinux");
    match metadata(&path) {
        Ok(Some(meta)) if meta.is_file() => Probed::Available,
        Ok(Some(_)) => Probed::Unknown(format!("{} is not a file", path.display())),
        Ok(None) => absent(&sys.join("kernel"), format!("no {}", path.display())),
        Err(e) => Probed::Unknown(e),
    }
}

fn bpf_lsm(sys: &Path) -> Probed {
    let path = sys.join("kernel").join("security").join("lsm");
    let mut text = String::new();
    let read = File::open(&path)
        .and_then(|file| file.take(LSM_LIST_MAX_BYTES + 1).read_to_string(&mut text));
    match read {
        Ok(n) if u64::try_from(n).unwrap_or(u64::MAX) > LSM_LIST_MAX_BYTES => {
            Probed::Unknown(format!(
                "{} is longer than {LSM_LIST_MAX_BYTES} bytes",
                path.display()
            ))
        }
        Ok(_) if text.trim_end().split(',').any(|lsm| lsm == "bpf") => Probed::Available,
        Ok(_) => Probed::Missing(format!("bpf is not in {}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            Probed::Unknown(format!("no {} (securityfs not mounted?)", path.display()))
        }
        Err(e) => Probed::Unknown(format!("{}: {e}", path.display())),
    }
}

fn cgroup_v2(sys: &Path) -> Probed {
    let root = sys.join("fs").join("cgroup");
    match metadata(&root.join("cgroup.controllers")) {
        Ok(Some(_)) => Probed::Available,
        Ok(None) => absent(
            &root,
            format!("{} is not the cgroup v2 unified hierarchy", root.display()),
        ),
        Err(e) => Probed::Unknown(e),
    }
}

fn systemd(run: &Path) -> Probed {
    let path = run.join("systemd").join("system");
    match metadata(&path) {
        Ok(Some(meta)) if meta.is_dir() => Probed::Available,
        Ok(Some(_)) => Probed::Unknown(format!("{} is not a directory", path.display())),
        Ok(None) => absent(run, format!("no {}", path.display())),
        Err(e) => Probed::Unknown(e),
    }
}

/// The ring buffer probe's answer (module docs).
pub fn ring_buffer(result: io::Result<bool>) -> Probed {
    match result {
        Ok(true) => Probed::Available,
        Ok(false) => Probed::Missing("the kernel refuses BPF ring buffer maps".to_owned()),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
            Probed::Missing("the kernel has no bpf(2) system call".to_owned())
        }
        Err(e) => Probed::Unknown(format!("creating a BPF ring buffer map: {e}")),
    }
}

/// The fanotify probe's answer (module docs).
pub fn fanotify(result: io::Result<()>) -> Probed {
    match result {
        Ok(()) => Probed::Available,
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
            Probed::Missing("the kernel has no fanotify_init(2) system call".to_owned())
        }
        Err(e) => Probed::Unknown(format!("fanotify_init: {e}")),
    }
}

/// Creates a fanotify notification group and closes it: no marks, so it
/// never sees an event. libc's binding, as neither rustix nor std has one.
#[allow(unsafe_code)]
fn fanotify_init() -> io::Result<()> {
    let flags = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
    // SAFETY: the call takes two integers and touches no memory of ours.
    // The second argument is O_RDONLY (0), the flags of event files that
    // are never read.
    let fd = unsafe { libc::fanotify_init(flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is the new, valid descriptor the call just returned and
    // nothing else owns; dropping it closes it once.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(())
}

#[cfg(test)]
mod tests;
