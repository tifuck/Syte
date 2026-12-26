//! Startup probes of kernel state the agent depends on: whether the agent
//! runs in the initial pid and time namespaces (P1.4.10), and the kernel
//! and system features in [`features`] (P1.4.3).
//!
//! The daemon runs [`startup`] once, before it registers the process
//! sensor; [`Host::capabilities`] is what `status` reports. The sensor starts only when both namespaces are initial
//! (`sensors` module docs). The startup `/proc` seed walk also requires
//! confirmed exec attachment (P1.3.4). `status` reports each result through
//! [`PID_NS_CAPABILITY`] and [`TIME_NS_CAPABILITY`].
//!
//! # Why
//!
//! Process keys (LINUX-SENSORS.md, P1.3.3) join pids and start times read
//! from `/proc` with those the eBPF program reads in the kernel, which are
//! always the initial pid namespace's pids and raw `CLOCK_BOOTTIME`. The
//! `/proc` side matches only if the agent runs in the initial pid
//! namespace and in the initial time namespace (start times in
//! `/proc/<pid>/stat` carry the reading task's boot-time offset). The
//! control socket's `SO_PEERCRED` pid is translated into the reader's pid
//! namespace and is 0 for a peer the agent's namespace cannot see; only in
//! the initial pid namespace is every peer visible.
//!
//! # How a namespace is identified
//!
//! Sources: `docs/research/2026-12-15-initial-pid-time-namespaces.md`.
//!
//! - The initial namespaces have fixed inode numbers:
//!   [`PID_NS_INIT_INO`] and [`TIME_NS_INIT_INO`] (`include/linux/proc_ns.h`
//!   from 5.14; `include/uapi/linux/nsfs.h` on current kernels). Every
//!   other pid or time namespace gets an inode from `proc_alloc_inum`, at
//!   or above [`DYNAMIC_FIRST_INO`], so it can never equal one of them.
//!   (Checked for these two types only; other types are not probed.)
//! - The agent's own namespaces are read from `<proc>/self/ns/pid` and
//!   `<proc>/self/ns/time`: each file is opened and checked with `fstat`
//!   and `fstatfs` on that one descriptor. Only a file on nsfs
//!   ([`NSFS_MAGIC`]) counts; a plain file standing in for it never does.
//! - Pid 1's namespaces are never used as the reference: pid 1 of the
//!   `/proc` mount is not necessarily the host's init.
//! - `<proc>/self` resolves only if the agent's process is visible in the
//!   pid namespace of the `/proc` mount. An agent in the initial pid
//!   namespace is visible in no other, so a readable `self/ns/pid` showing
//!   the initial namespace also shows that `/proc` belongs to it.
//!
//! # Results
//!
//! Each namespace is [`NsState::Initial`], [`NsState::NotBuilt`] (the kernel
//! lacks the namespace type, so the initial one is the only one),
//! [`NsState::NonInitial`] or [`NsState::Unknown`]. A missing file means
//! "not built" only if `<proc>/self/ns/mnt` is readable on nsfs: the mount
//! namespace entry exists in every build, so the directory itself works.
//! Anything else is unknown, never ready.

use std::fmt;
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use syte_common::{Capability, Ident, MessageText};

pub mod features;

use features::Features;

/// The `status` capability: the agent runs in the initial pid namespace.
pub const PID_NS_CAPABILITY: &str = "namespace.pid.initial";

/// The `status` capability: the agent runs in the initial time namespace.
pub const TIME_NS_CAPABILITY: &str = "namespace.time.initial";

/// Test hooks only (debug builds with `test-hooks`, as `test_hooks`):
/// the directory [`proc_root`] returns instead of `/proc`.
pub const PROC_VAR: &str = "SYTE_TEST_PROC";

/// Test hooks only, as [`PROC_VAR`]: the directory [`sys_root`]
/// returns instead of `/sys`.
pub const SYS_VAR: &str = "SYTE_TEST_SYS";

/// Test hooks only, as [`PROC_VAR`]: the directory [`run_root`]
/// returns instead of `/run`.
pub const RUN_VAR: &str = "SYTE_TEST_RUN";

/// Inode number of the initial pid namespace (`PROC_PID_INIT_INO`,
/// `PID_NS_INIT_INO`).
pub const PID_NS_INIT_INO: u64 = 0xEFFF_FFFC;

/// Inode number of the initial time namespace (`PROC_TIME_INIT_INO`,
/// `TIME_NS_INIT_INO`).
pub const TIME_NS_INIT_INO: u64 = 0xEFFF_FFFA;

/// First inode number `proc_alloc_inum` hands out (`PROC_DYNAMIC_FIRST`);
/// every non-initial pid or time namespace has one at or above it.
pub const DYNAMIC_FIRST_INO: u64 = 0xF000_0000;

/// `f_type` of nsfs (`NSFS_MAGIC`, `include/uapi/linux/magic.h`).
pub const NSFS_MAGIC: i128 = 0x6e73_6673;

/// What reading one `<proc>/self/ns/<name>` file gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsFile {
    /// A file on nsfs with this inode number.
    Nsfs {
        /// The inode number, the namespace's identity.
        ino: u64,
    },
    /// A file that is not on nsfs.
    OtherFs {
        /// The filesystem's `f_type`.
        magic: i128,
    },
    /// The file does not exist (`ENOENT`).
    Missing,
    /// The file could not be opened or checked.
    Unreadable(String),
}

/// The agent's state in one namespace type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsState {
    /// The initial namespace.
    Initial,
    /// The kernel has no such namespace type, so only the initial one
    /// exists.
    NotBuilt,
    /// Another namespace than the initial one.
    NonInitial {
        /// Its inode number.
        ino: u64,
    },
    /// Not determined; never counts as ready.
    Unknown(String),
}

impl NsState {
    /// Whether the agent can rely on the initial namespace's view.
    pub fn is_initial(&self) -> bool {
        matches!(self, Self::Initial | Self::NotBuilt)
    }
}

impl fmt::Display for NsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initial => f.write_str("initial"),
            Self::NotBuilt => f.write_str("initial (the kernel has no such namespaces)"),
            Self::NonInitial { ino } => write!(f, "not the initial namespace (inode {ino})"),
            Self::Unknown(why) => write!(f, "unknown: {why}"),
        }
    }
}

/// The agent's pid and time namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespaces {
    /// The pid namespace.
    pub pid: NsState,
    /// The time namespace.
    pub time: NsState,
}

impl Namespaces {
    /// Whether process keys and peer pids can be trusted: both namespaces
    /// are the initial ones.
    pub fn is_initial(&self) -> bool {
        self.pid.is_initial() && self.time.is_initial()
    }

    /// The `status` capabilities: [`PID_NS_CAPABILITY`] and
    /// [`TIME_NS_CAPABILITY`], available only for an initial (or not
    /// built) namespace, with the state as detail otherwise.
    pub fn capabilities(&self) -> Vec<Capability> {
        [
            (PID_NS_CAPABILITY, &self.pid),
            (TIME_NS_CAPABILITY, &self.time),
        ]
        .into_iter()
        .filter_map(|(name, state)| {
            let available = state.is_initial();
            capability(name, available, (!available).then(|| state.to_string()))
        })
        .collect()
    }
}

/// Everything [`startup`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The agent's pid and time namespaces.
    pub namespaces: Namespaces,
    /// The kernel and system features.
    pub features: Features,
}

impl Host {
    /// The `status` capabilities: the namespaces', then the features';
    /// those named in `required` (what the registered sensors need) are
    /// marked required.
    pub fn capabilities(&self, required: &[&str]) -> Vec<Capability> {
        let features = self
            .features
            .entries()
            .into_iter()
            .filter_map(|(name, probed)| capability(name, probed.is_available(), probed.detail()));
        self.namespaces
            .capabilities()
            .into_iter()
            .chain(features)
            .map(|mut c| {
                c.required = required.contains(&c.name.as_str());
                c
            })
            .collect()
    }
}

fn capability(name: &str, available: bool, detail: Option<String>) -> Option<Capability> {
    Some(Capability {
        name: Ident::new(name).ok()?,
        available,
        required: false,
        detail: detail.map(|d| MessageText::from(d.as_str())),
    })
}

/// Classifies one namespace file. `anchor` is the `mnt` file of the same
/// directory, `initial_ino` the namespace type's initial inode number.
pub fn classify(anchor: &NsFile, file: &NsFile, initial_ino: u64) -> NsState {
    match file {
        NsFile::Nsfs { ino } if *ino == initial_ino => NsState::Initial,
        NsFile::Nsfs { ino } if *ino >= DYNAMIC_FIRST_INO => NsState::NonInitial { ino: *ino },
        NsFile::Nsfs { ino } => NsState::Unknown(format!(
            "inode {ino} is neither the initial namespace nor a dynamic one"
        )),
        NsFile::OtherFs { magic } => {
            NsState::Unknown(format!("not a namespace file (filesystem type {magic:#x})"))
        }
        NsFile::Missing => match anchor {
            NsFile::Nsfs { .. } => NsState::NotBuilt,
            other => NsState::Unknown(format!(
                "missing, and the namespace directory is not usable ({})",
                describe(other)
            )),
        },
        NsFile::Unreadable(why) => NsState::Unknown(why.clone()),
    }
}

fn describe(file: &NsFile) -> String {
    match file {
        NsFile::Nsfs { ino } => format!("namespace inode {ino}"),
        NsFile::OtherFs { magic } => format!("filesystem type {magic:#x}"),
        NsFile::Missing => "mnt missing".to_owned(),
        NsFile::Unreadable(why) => why.clone(),
    }
}

/// Reads `path` as a namespace file (module docs).
pub fn read_ns_file(path: &Path) -> NsFile {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return NsFile::Missing,
        Err(e) => return NsFile::Unreadable(format!("{}: {e}", path.display())),
    };
    let magic = match rustix::fs::fstatfs(&file) {
        Ok(stat) => i128::from(stat.f_type),
        Err(e) => return NsFile::Unreadable(format!("{}: fstatfs: {e}", path.display())),
    };
    if magic != NSFS_MAGIC {
        return NsFile::OtherFs { magic };
    }
    match file.metadata() {
        Ok(meta) => NsFile::Nsfs { ino: meta.ino() },
        Err(e) => NsFile::Unreadable(format!("{}: fstat: {e}", path.display())),
    }
}

/// The agent's pid and time namespaces, read under `proc_root` (`/proc`
/// in the agent).
pub fn namespaces(proc_root: &Path) -> Namespaces {
    let dir = proc_root.join("self").join("ns");
    let anchor = read_ns_file(&dir.join("mnt"));
    Namespaces {
        pid: classify(&anchor, &read_ns_file(&dir.join("pid")), PID_NS_INIT_INO),
        time: classify(&anchor, &read_ns_file(&dir.join("time")), TIME_NS_INIT_INO),
    }
}

/// Probes namespaces and kernel release under `proc_root`, other files under
/// `sys_root` and `run_root` (BPF and fanotify only when `privileged`),
/// and logs the result. Namespaces: info when both are initial, warn
/// otherwise, saying what the agent leaves out. Features: one info line;
/// the sensors that need one log their own error.
pub fn startup(proc_root: &Path, sys_root: &Path, run_root: &Path, privileged: bool) -> Host {
    let found = namespaces(proc_root);
    if found.is_initial() {
        log::info!("namespaces: pid {}, time {}", found.pid, found.time);
    } else {
        log::warn!(
            "namespaces: pid {}, time {}: not the initial pid and time namespaces, so pids \
             and start times from /proc do not match the kernel's; the process sensor does \
             not start, and control-socket peers the agent's pid namespace cannot see are \
             refused",
            found.pid,
            found.time
        );
    }
    let features = Features::probe(proc_root, sys_root, run_root, privileged);
    let summary: Vec<String> = features
        .entries()
        .into_iter()
        .map(|(name, probed)| match probed.detail() {
            None => format!("{name} available"),
            Some(why) => format!("{name} unavailable ({why})"),
        })
        .collect();
    log::info!("capabilities: {}", summary.join(", "));
    Host {
        namespaces: found,
        features,
    }
}

/// The `/proc` to probe. In debug builds with `test-hooks`, the
/// directory in [`PROC_VAR`] if set (logged at warn level); `/proc`
/// in every other build.
pub fn proc_root() -> PathBuf {
    root(PROC_VAR, "/proc")
}

/// The `/sys` to probe, as [`proc_root`] with [`SYS_VAR`].
pub fn sys_root() -> PathBuf {
    root(SYS_VAR, "/sys")
}

/// The `/run` to probe, as [`proc_root`] with [`RUN_VAR`].
pub fn run_root() -> PathBuf {
    root(RUN_VAR, "/run")
}

#[cfg_attr(
    not(all(feature = "test-hooks", debug_assertions)),
    allow(unused_variables)
)]
fn root(var: &str, default: &str) -> PathBuf {
    #[cfg(all(feature = "test-hooks", debug_assertions))]
    {
        if let Some(dir) = std::env::var_os(var) {
            let dir = PathBuf::from(dir);
            log::warn!("test hooks: probe {default} under {}", dir.display());
            return dir;
        }
    }
    PathBuf::from(default)
}

#[cfg(test)]
mod tests;
