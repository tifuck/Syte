//! The walk over `/proc`: one record per running process, plus counters.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, BufReader, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use syte_common::{
    Exec, FileId, PathText, ProcessKey, ProcessSnapshot, Protocol, Stdio, StdioKind,
};

use super::limits::{
    CGROUP_MAX_BYTES, CMDLINE_MAX_BYTES, FDS_MAX, PROCESSES_MAX, SOCKETS_MAX, STAT_MAX_BYTES,
    STATUS_MAX_BYTES,
};
use super::maps::{self, Mapping};
use super::net::{self, NetEntry, SocketRecord};
use super::parse::{self, DELETED_SUFFIX, Stat};
use super::stdio::{self, FdLink};

mod seed;
pub use seed::{SeedLimit, SeedRecord, SeedSnapshot, walk_seed};

/// What one walk over `/proc` found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// One record per process that was read consistently, in pid order.
    pub processes: Vec<ProcessRecord>,
    /// The TCP and UDP sockets of the host network namespace held by those
    /// processes, in owner pid order: one record per holder and socket.
    pub sockets: Vec<SocketRecord>,
    /// What the walk saw, skipped and cut.
    pub counters: Counters,
}

/// One process as `/proc` showed it during the walk.
///
/// The fields split as the event model splits them (OVERVIEW.md): the
/// [`ProcessSnapshot`] fields every event carries, and the exec-only facts
/// in an [`Exec`] that the process tree keeps. A field that could not be
/// read (permission, kernel thread, a race) is absent; the counters say how
/// often that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRecord {
    /// The process key: pid plus start time (LINUX-SENSORS.md, process-key
    /// start time), the same key the live sensors produce.
    pub key: ProcessKey,
    /// Parent key, name (`comm`), exe path and file id, credentials, kernel
    /// session id, tty and cgroup id. Login origin and container are never
    /// set here (not in `/proc`; P2.4.2 and P2.5.2).
    ///
    /// `parent` is the current `real_parent`: after the original parent
    /// exited, the reaper the kernel reparented to, not necessarily the
    /// creator. It is set only when the parent was read in the same walk and
    /// started no later than this process; otherwise it is `None` and
    /// [`Counters::parents_unresolved`] counts it.
    ///
    /// `exe` is the link text as the kernel shows it, including a
    /// ` (deleted)` suffix; `exe.fileless` in [`ProcessRecord::exec`] says
    /// whether the file is really gone.
    pub snapshot: ProcessSnapshot,
    /// Command line, working directory, fileless flag, capabilities and
    /// standard streams. `env` is not read (`None`).
    ///
    /// `stdio` is set only when descriptors 0, 1 and 2 were all classified
    /// (a closed one is [`StdioKind::Closed`]). A socket is
    /// [`StdioKind::NetSocket`] or [`StdioKind::UnixSocket`] when its inode
    /// is in the `/proc/net` tables of the agent's network namespace, else
    /// [`StdioKind::Socket`] ([`stdio::socket_kind`]). It is `None` for kernel
    /// threads, for processes that were exiting (zombies included) at either
    /// `stat` read, and when a descriptor could not be read or classified
    /// ([`Counters::stdio_denied`], [`Counters::stdio_unknown`]).
    pub exec: Exec,
    /// Whether this is a kernel thread (`PF_KTHREAD`): no exe, empty
    /// command line, normally a child of `kthreadd` (pid 2).
    pub kernel_thread: bool,
    /// Whether the process has exited and waits to be reaped (state `Z`).
    pub zombie: bool,
    /// The distinct executable mappings from `maps`: the program, its
    /// loaded shared libraries, memory files and executable memory without
    /// a file. Empty for kernel threads and when `maps` was not readable.
    pub mappings: Vec<Mapping>,
    /// Whether `mappings` is incomplete (a cap was hit or the read failed
    /// part-way).
    pub mappings_truncated: bool,
}

/// What a walk saw, skipped and cut. All counts are of this walk only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Numeric entries in the proc root (processes, not threads: `/proc`
    /// lists only thread group leaders).
    pub seen: u64,
    /// Processes read consistently: one record each.
    pub read: u64,
    /// Processes skipped because they exited before or during their read
    /// (`ENOENT` or `ESRCH`). Normal on a busy host.
    pub exited: u64,
    /// Processes skipped because their start time changed between the first
    /// and the last read of `stat`: the pid was reused mid-read.
    pub reused: u64,
    /// Processes skipped because `stat` was not readable (`EACCES`,
    /// `EPERM`, for example with `hidepid`).
    pub denied: u64,
    /// Processes skipped because `stat` was malformed, named another pid or
    /// the entry was not a directory.
    pub malformed: u64,
    /// Processes skipped for another I/O error on `stat`, and directory
    /// entries that could not be read.
    pub failed: u64,
    /// Processes skipped at the snapshot limit. The seed walk stops at
    /// the first such process rather than counting the remaining entries.
    pub processes_cut: u64,
    /// Other files of read processes (`exe`, `cwd`, `status`, `cgroup`,
    /// `maps`, `fd`, ...) that were not readable. Expected for other users'
    /// processes when the agent is not root.
    pub files_denied: u64,
    /// Other files of read processes that were malformed or over their limit
    /// (the record keeps the fields that did parse).
    pub files_malformed: u64,
    /// Other files of read processes that failed with another I/O error.
    pub files_failed: u64,
    /// Records with a parent pid but no parent key: the parent was not read
    /// in this walk, or the pid now belongs to a younger process.
    pub parents_unresolved: u64,
    /// `maps` lines skipped as malformed or over-long, over all processes.
    pub maps_lines_skipped: u64,
    /// Processes whose mapping list was cut (see
    /// [`ProcessRecord::mappings_truncated`]).
    pub mappings_cut: u64,
    /// Processes with more open files than [`FDS_MAX`]: the rest were not
    /// looked at for sockets.
    pub fds_cut: u64,
    /// Processes with more sockets than [`SOCKETS_MAX`]: the rest were
    /// dropped.
    pub sockets_cut: u64,
    /// Socket inodes held by a process but in none of the `/proc/net`
    /// tables: unix, raw, packet and netlink sockets, sockets of another
    /// network namespace, or sockets closed since.
    pub sockets_unmatched: u64,
    /// `/proc/net` table lines (`unix` included) skipped as malformed or
    /// over-long.
    pub net_lines_skipped: u64,
    /// `/proc/net` tables (`unix` included) not read to the end (line cap
    /// or read error).
    pub net_tables_cut: u64,
    /// Standard descriptors (0, 1, 2) reported as closed, over all records
    /// with `stdio`.
    pub stdio_closed: u64,
    /// Standard descriptors of records with `stdio` that are sockets in
    /// none of the `/proc/net` tables read (`tcp`, `tcp6`, `udp`,
    /// `udp6`, `unix`), so their kind stays [`StdioKind::Socket`]: a
    /// socket of another network namespace or another family, one closed
    /// since its link was read, or one cut by a table's read limit.
    pub stdio_sockets_unknown: u64,
    /// Records without `stdio` because `fd`, a standard descriptor's link or
    /// its file was not readable. Expected for other users' processes when
    /// the agent is not root.
    pub stdio_denied: u64,
    /// Records without `stdio` for another reason: link text the kernel
    /// does not write, a failed read or `stat`, or an `fd` listing that was
    /// cut or failed part-way.
    pub stdio_unknown: u64,
}

/// Walks `proc_root` (normally `/proc`) once and returns every process that
/// was running, with counters.
///
/// The proc root must be the agent's own `/proc`: pids, ids and start times
/// are as seen from its namespaces (the host's). The cgroup v2 mount is
/// taken from `<proc_root>/self/mountinfo`. Threads are not walked: `/proc`
/// lists one entry per process and `task/` is not read.
///
/// Each process is read with one consistency rule: `stat` first and last,
/// and the record is dropped (counted in [`Counters::exited`] or
/// [`Counters::reused`]) if the second read fails or shows another start
/// time. Every file read is bounded by [`super::limits`]; no content can
/// make the walk panic or allocate without bound.
///
/// Errors only when the proc root itself cannot be listed.
pub fn walk(proc_root: &Path) -> io::Result<Snapshot> {
    walk_with(proc_root, &mut |_| {})
}

/// [`walk`], calling `between` after the first `stat` read of each process,
/// so tests can change the tree mid-read.
pub(crate) fn walk_with(proc_root: &Path, between: &mut dyn FnMut(u32)) -> io::Result<Snapshot> {
    let entries = fs::read_dir(proc_root)?;
    let cgroup_root = cgroup2_root(proc_root);
    let mut counters = Counters::default();
    let mut found = Vec::new();
    for entry in entries {
        let Some((entry, pid)) = process_entry(entry, &mut counters) else {
            continue;
        };
        if found.len() >= PROCESSES_MAX {
            counters.processes_cut += 1;
            continue;
        }
        let mut reader = Reader {
            dir: entry.path(),
            counters: &mut counters,
        };
        match reader.process(pid, cgroup_root.as_deref(), between, Scope::Full) {
            Ok(read) => {
                counters.mappings_cut += u64::from(read.record.mappings_truncated);
                found.push(read);
            }
            Err(skip) => skip.count(&mut counters),
        }
    }

    let starts: HashMap<u32, u64> = found
        .iter()
        .map(|read| (read.record.key.pid(), read.record.key.start_ns()))
        .collect();
    for read in &mut found {
        read.record.snapshot.parent =
            parent_key(read.record.key, read.ppid, &mut counters, |pid| {
                starts.get(&pid).copied()
            });
    }
    found.sort_by_key(|read| read.record.key.pid());

    let wanted: HashSet<u64> = found
        .iter()
        .flat_map(|read| {
            read.sockets
                .iter()
                .chain(read.stdio_sockets.iter().flatten())
        })
        .copied()
        .collect();
    let tables = if wanted.is_empty() {
        HashMap::new()
    } else {
        net_tables(proc_root, &wanted, &mut counters)
    };
    let mut sockets = Vec::new();
    for read in &found {
        for inode in &read.sockets {
            match tables.get(inode) {
                Some((protocol, entry)) => {
                    sockets.push(entry.record(read.record.key, protocol.clone()));
                }
                None => counters.sockets_unmatched += 1,
            }
        }
    }

    stdio_families(proc_root, &mut found, &tables, &mut counters);

    let processes: Vec<_> = found.into_iter().map(|read| read.record).collect();
    counters.read = u64::try_from(processes.len()).unwrap_or(u64::MAX);
    Ok(Snapshot {
        processes,
        sockets,
        counters,
    })
}

fn process_entry(
    entry: io::Result<fs::DirEntry>,
    counters: &mut Counters,
) -> Option<(fs::DirEntry, u32)> {
    let Ok(entry) = entry else {
        counters.failed += 1;
        return None;
    };
    let pid = parse::parse_u32(entry.file_name().as_bytes()).ok()?;
    counters.seen += 1;
    if !entry.file_type().is_ok_and(|t| t.is_dir()) {
        counters.malformed += 1;
        return None;
    }
    Some((entry, pid))
}

fn parent_key(
    child: ProcessKey,
    ppid: Option<u32>,
    counters: &mut Counters,
    start: impl FnOnce(u32) -> Option<u64>,
) -> Option<ProcessKey> {
    let pid = ppid?;
    match start(pid) {
        Some(ns) if ns <= child.start_ns() => Some(ProcessKey::new(pid, ns)),
        _ => {
            counters.parents_unresolved += 1;
            None
        }
    }
}

/// One process as read, before parents and sockets are joined.
struct ReadProcess {
    record: ProcessRecord,
    ppid: Option<u32>,
    /// Socket inodes from `fd`, distinct, in the order found.
    sockets: Vec<u64>,
    /// The socket inode of descriptors 0, 1 and 2, for those whose link
    /// text is `socket:[<inode>]`.
    stdio_sockets: [Option<u64>; 3],
}

/// Sets the family of every standard descriptor that is a socket
/// ([`stdio::socket_kind`]): network when its inode is in `tables` (the
/// TCP and UDP rows), unix when it is in `/proc/net/unix`, read only when
/// some inode is in neither. The tables are read after the descriptors, so
/// a socket closed in between is found in none and stays
/// [`StdioKind::Socket`].
fn stdio_families(
    proc_root: &Path,
    found: &mut [ReadProcess],
    tables: &HashMap<u64, (Protocol, NetEntry)>,
    counters: &mut Counters,
) {
    let unix_wanted: HashSet<u64> = found
        .iter()
        .filter_map(|read| read.record.exec.stdio.map(|s| (s, read.stdio_sockets)))
        .flat_map(|(s, inodes)| [s.stdin, s.stdout, s.stderr].into_iter().zip(inodes))
        .filter_map(|(kind, inode)| inode.filter(|_| kind == StdioKind::Socket))
        .filter(|inode| !tables.contains_key(inode))
        .collect();
    let unix = if unix_wanted.is_empty() {
        HashSet::new()
    } else {
        unix_table(proc_root, &unix_wanted, counters)
    };
    for read in found {
        let Some(stdio) = &mut read.record.exec.stdio else {
            continue;
        };
        let kinds = [&mut stdio.stdin, &mut stdio.stdout, &mut stdio.stderr];
        for (kind, inode) in kinds.into_iter().zip(read.stdio_sockets) {
            let Some(inode) = inode.filter(|_| *kind == StdioKind::Socket) else {
                continue;
            };
            *kind = stdio::socket_kind(tables.contains_key(&inode), unix.contains(&inode));
            if *kind == StdioKind::Socket {
                counters.stdio_sockets_unknown += 1;
            }
        }
    }
}

/// The inodes of `<proc_root>/net/unix` that are in `wanted`.
fn unix_table(proc_root: &Path, wanted: &HashSet<u64>, counters: &mut Counters) -> HashSet<u64> {
    let file = match File::open(proc_root.join("net/unix")) {
        Ok(file) => file,
        Err(e) => {
            match failure(&e) {
                // No unix sockets support, or no such table in a test tree.
                Failure::Gone => {}
                Failure::Denied => counters.files_denied += 1,
                Failure::Other => counters.files_failed += 1,
            }
            return HashSet::new();
        }
    };
    let table = net::parse_unix_table(BufReader::new(file), wanted);
    counters.net_lines_skipped += table.skipped_lines;
    counters.net_tables_cut += u64::from(table.truncated);
    table.inodes
}

/// The rows of the four `/proc/net` tables whose inode is in `wanted`, by
/// inode. `<proc_root>/net` is the reader's network namespace.
fn net_tables(
    proc_root: &Path,
    wanted: &HashSet<u64>,
    counters: &mut Counters,
) -> HashMap<u64, (Protocol, NetEntry)> {
    let mut rows = HashMap::new();
    for (name, protocol, v6) in net::TABLES {
        let file = match File::open(proc_root.join("net").join(name)) {
            Ok(file) => file,
            Err(e) => {
                match failure(&e) {
                    // No IPv6, or no such table in a test tree.
                    Failure::Gone => {}
                    Failure::Denied => counters.files_denied += 1,
                    Failure::Other => counters.files_failed += 1,
                }
                continue;
            }
        };
        let table = net::parse_net_table(BufReader::new(file), v6, wanted);
        counters.net_lines_skipped += table.skipped_lines;
        counters.net_tables_cut += u64::from(table.truncated);
        for (inode, entry) in table.entries {
            rows.entry(inode).or_insert((protocol.clone(), entry));
        }
    }
    rows
}

/// What [`Reader::fds`] found for one standard descriptor.
#[derive(Debug, Clone, Default)]
enum Standard {
    /// Not in the listing.
    #[default]
    Unlisted,
    /// Listed, with this link text.
    Link(Vec<u8>),
    /// Listed, but closed before its link was read.
    Closed,
    /// Not readable (`EACCES`, `EPERM`).
    Denied,
    /// Not read for another reason.
    Failed,
}

/// What [`Reader::fds`] found in `fd`.
struct Fds {
    /// Socket inodes, distinct, in the order found.
    sockets: Vec<u64>,
    /// Descriptors 0, 1 and 2.
    standard: [Standard; 3],
    /// Whether every entry was listed and looked at, so that a standard
    /// descriptor not listed is closed.
    complete: bool,
}

/// Why a process has no `stdio`.
#[derive(Debug, Clone, Copy)]
enum Gap {
    /// A descriptor or `fd` was not readable.
    Denied,
    /// Any other reason.
    Unknown,
}

/// Why a process has no record.
enum Skip {
    Exited,
    Reused,
    Denied,
    Malformed,
    Failed,
}

impl Skip {
    fn count(self, counters: &mut Counters) {
        match self {
            Self::Exited => counters.exited += 1,
            Self::Reused => counters.reused += 1,
            Self::Denied => counters.denied += 1,
            Self::Malformed => counters.malformed += 1,
            Self::Failed => counters.failed += 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Full,
    Seed,
}

/// How a read failed.
pub(super) enum Failure {
    /// The process or file is gone (`ENOENT`, `ESRCH`).
    Gone,
    /// Not allowed (`EACCES`, `EPERM`).
    Denied,
    /// Anything else.
    Other,
}

/// `ESRCH` on Linux: `/proc` files of a process that just exited.
const ESRCH: i32 = 3;

pub(super) fn failure(error: &io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::NotFound => Failure::Gone,
        io::ErrorKind::PermissionDenied => Failure::Denied,
        _ if error.raw_os_error() == Some(ESRCH) => Failure::Gone,
        _ => Failure::Other,
    }
}

/// Reads the files of one process directory and counts what fails.
struct Reader<'a> {
    dir: PathBuf,
    counters: &'a mut Counters,
}

impl Reader<'_> {
    /// Reads one process: its record (parent not yet resolved), parent pid
    /// and socket inodes.
    fn process(
        &mut self,
        pid: u32,
        cgroup_root: Option<&Path>,
        between: &mut dyn FnMut(u32),
        scope: Scope,
    ) -> Result<ReadProcess, Skip> {
        let stat = self.stat()?;
        if stat.pid != pid {
            return Err(Skip::Malformed);
        }
        let start_ns = stat.start_ns().ok_or(Skip::Malformed)?;
        between(pid);

        let status = self.status();
        let argv = match self.bounded("cmdline", CMDLINE_MAX_BYTES) {
            Some((bytes, cut)) => parse::parse_cmdline(&bytes, cut),
            None => parse::parse_cmdline(b"", false),
        };
        let exe = self.link("exe");
        let exe_id = exe.as_ref().and_then(|_| self.file_id("exe"));
        let fileless = exe.as_deref().and_then(|target| {
            let same = exe_id.is_some()
                && target.starts_with(b"/")
                && target.ends_with(DELETED_SUFFIX)
                && fs::metadata(OsStr::from_bytes(target))
                    .ok()
                    .map(|m| file_id(&m))
                    == exe_id;
            parse::fileless_kind(target, same)
        });
        let cwd = self.link("cwd");
        let cgroup_id = cgroup_root.and_then(|root| self.cgroup_id(root));
        let maps = match scope {
            Scope::Full => self.maps(),
            Scope::Seed => maps::Maps::default(),
        };
        let Fds {
            sockets,
            standard,
            complete,
        } = self.fds(scope);
        let stdio_sockets = standard.each_ref().map(|found| match found {
            Standard::Link(text) if scope == Scope::Full => net::parse_socket_link(text),
            _ => None,
        });
        let stdio = (!stat.kernel_thread && !stat.exiting && stat.state != b'Z')
            .then(|| self.stdio(standard, complete, stat.tty_nr));

        let again = self.stat().map_err(|skip| match skip {
            Skip::Exited | Skip::Malformed => Skip::Exited,
            other => other,
        })?;
        if scope == Scope::Seed && again.pid != pid {
            return Err(Skip::Malformed);
        }
        if again.start_ticks != stat.start_ticks {
            return Err(Skip::Reused);
        }
        let stdio = match stdio {
            // Exited during the read: its files may be gone.
            _ if again.exiting || again.state == b'Z' => None,
            Some(Ok(stdio)) => {
                let closed = [stdio.stdin, stdio.stdout, stdio.stderr]
                    .into_iter()
                    .filter(|&kind| kind == StdioKind::Closed)
                    .count();
                self.counters.stdio_closed += u64::try_from(closed).unwrap_or(u64::MAX);
                Some(stdio)
            }
            Some(Err(Gap::Denied)) => {
                self.counters.stdio_denied += 1;
                None
            }
            Some(Err(Gap::Unknown)) => {
                self.counters.stdio_unknown += 1;
                None
            }
            None => None,
        };

        let record = ProcessRecord {
            key: ProcessKey::new(pid, start_ns),
            snapshot: ProcessSnapshot {
                name: Some(stat.comm),
                exe: exe.as_deref().map(PathText::from_bytes),
                exe_id,
                creds: status.and_then(|s| s.creds),
                session_id: stat.session,
                tty: parse::tty_name(stat.tty_nr),
                // Not known for a process already exiting: its terminal
                // may be released.
                has_tty: (!stat.exiting && stat.state != b'Z').then_some(stat.tty_nr != 0),
                cgroup_id,
                ..ProcessSnapshot::default()
            },
            exec: Exec {
                argv,
                requested_path: None,
                cwd: cwd.as_deref().map(PathText::from_bytes),
                env: None,
                stdio,
                fileless,
                caps: status.and_then(|s| s.caps),
            },
            kernel_thread: stat.kernel_thread,
            zombie: stat.state == b'Z' || (scope == Scope::Seed && again.state == b'Z'),
            mappings: maps.mappings,
            mappings_truncated: maps.truncated,
        };
        Ok(ReadProcess {
            record,
            ppid: stat.ppid,
            sockets,
            stdio_sockets,
        })
    }

    /// Reads and parses `stat`.
    fn stat(&self) -> Result<Stat, Skip> {
        let (bytes, cut) = read_bounded(&self.dir.join("stat"), STAT_MAX_BYTES).map_err(|e| {
            match failure(&e) {
                Failure::Gone => Skip::Exited,
                Failure::Denied => Skip::Denied,
                Failure::Other => Skip::Failed,
            }
        })?;
        if cut {
            return Err(Skip::Malformed);
        }
        parse::parse_stat(&bytes).map_err(|_| Skip::Malformed)
    }

    /// Counts a failed read of a file other than `stat`. A missing file is
    /// not counted: kernel threads have no `exe`, and a process that exited
    /// is caught by the second `stat` read.
    fn note(&mut self, error: &io::Error) {
        match failure(error) {
            Failure::Gone => {}
            Failure::Denied => self.counters.files_denied += 1,
            Failure::Other => self.counters.files_failed += 1,
        }
    }

    /// Reads at most `max` bytes of a file; the flag says it was longer.
    fn bounded(&mut self, name: &str, max: usize) -> Option<(Vec<u8>, bool)> {
        read_bounded(&self.dir.join(name), max)
            .map_err(|e| self.note(&e))
            .ok()
    }

    fn status(&mut self) -> Option<parse::Status> {
        let file = File::open(self.dir.join("status"))
            .map_err(|e| self.note(&e))
            .ok()?;
        let limit = u64::try_from(STATUS_MAX_BYTES).unwrap_or(u64::MAX);
        parse::parse_status(BufReader::new(file.take(limit)))
            .map_err(|_| self.counters.files_malformed += 1)
            .ok()
    }

    /// The target of a link such as `exe` or `cwd`. The kernel builds these
    /// targets in one page (`d_path`), so the read is bounded by the
    /// kernel; [`PathText`] cuts anything over `PATH_MAX_BYTES`.
    fn link(&mut self, name: &str) -> Option<Vec<u8>> {
        fs::read_link(self.dir.join(name))
            .map(|target| target.into_os_string().into_vec())
            .map_err(|e| self.note(&e))
            .ok()
    }

    /// The identity of the file a link such as `exe` points at, through the
    /// link itself (works for deleted files too).
    fn file_id(&mut self, name: &str) -> Option<FileId> {
        fs::metadata(self.dir.join(name))
            .map(|m| file_id(&m))
            .map_err(|e| self.note(&e))
            .ok()
    }

    /// The executable mappings from `maps`.
    fn maps(&mut self) -> maps::Maps {
        let Some(file) = File::open(self.dir.join("maps"))
            .map_err(|e| self.note(&e))
            .ok()
        else {
            return maps::Maps::default();
        };
        let maps = maps::parse_maps(BufReader::new(file));
        self.counters.maps_lines_skipped += maps.skipped_lines;
        maps
    }

    /// The open files in `fd`, looking at most at [`FDS_MAX`] entries: the
    /// distinct socket inodes (at most [`SOCKETS_MAX`]) and what was found
    /// for descriptors 0, 1 and 2. One pass, one `readlink` per entry.
    fn fds(&mut self, scope: Scope) -> Fds {
        let entries = match fs::read_dir(self.dir.join("fd")) {
            Ok(entries) => entries,
            Err(e) => {
                self.note(&e);
                let found = match failure(&e) {
                    Failure::Denied => Standard::Denied,
                    Failure::Gone | Failure::Other => Standard::Failed,
                };
                return Fds {
                    sockets: Vec::new(),
                    standard: [found.clone(), found.clone(), found],
                    complete: false,
                };
            }
        };
        let mut fds = Fds {
            sockets: Vec::new(),
            standard: Default::default(),
            complete: true,
        };
        if scope == Scope::Seed {
            // The seed needs only standard streams. Do not enumerate fd or
            // collect socket inodes for the network tables.
            fds.standard = ["0", "1", "2"].map(|fd| self.fd_link(&self.dir.join("fd").join(fd)));
            return fds;
        }
        let mut seen = HashSet::new();
        for (count, entry) in entries.enumerate() {
            if count == FDS_MAX {
                self.counters.fds_cut += 1;
                fds.complete = false;
                break;
            }
            let Ok(entry) = entry else {
                fds.complete = false;
                continue;
            };
            let standard = match entry.file_name().as_bytes() {
                b"0" => fds.standard.get_mut(0),
                b"1" => fds.standard.get_mut(1),
                b"2" => fds.standard.get_mut(2),
                _ => None,
            };
            let link = self.fd_link(&entry.path());
            let Standard::Link(target) = link else {
                if let Some(found) = standard {
                    *found = link;
                }
                continue;
            };
            if let Some(found) = standard {
                *found = Standard::Link(target.clone());
            }
            let Some(inode) = net::parse_socket_link(&target) else {
                continue;
            };
            if !seen.insert(inode) {
                continue;
            }
            if fds.sockets.len() == SOCKETS_MAX {
                self.counters.sockets_cut += 1;
                fds.complete = false;
                break;
            }
            fds.sockets.push(inode);
        }
        fds
    }

    // An fd closed since the listing is gone: not counted.
    fn fd_link(&mut self, path: &Path) -> Standard {
        match fs::read_link(path) {
            Ok(target) => Standard::Link(target.into_os_string().into_vec()),
            Err(e) => {
                self.note(&e);
                match failure(&e) {
                    Failure::Gone => Standard::Closed,
                    Failure::Denied => Standard::Denied,
                    Failure::Other => Standard::Failed,
                }
            }
        }
    }

    /// The kinds of descriptors 0, 1 and 2 (all three, or why not), given
    /// what [`Reader::fds`] found and the controlling terminal from `stat`.
    fn stdio(
        &mut self,
        standard: [Standard; 3],
        complete: bool,
        tty_nr: u32,
    ) -> Result<Stdio, Gap> {
        let mut kinds = [StdioKind::Closed; 3];
        let mut gap = None;
        for (fd, (found, kind)) in standard.into_iter().zip(&mut kinds).enumerate() {
            match self.standard_kind(fd, found, complete, tty_nr) {
                Ok(found) => *kind = found,
                Err(Gap::Denied) => gap = Some(Gap::Denied),
                Err(Gap::Unknown) => {
                    gap.get_or_insert(Gap::Unknown);
                }
            }
        }
        if let Some(gap) = gap {
            return Err(gap);
        }
        let [stdin, stdout, stderr] = kinds;
        Ok(Stdio {
            stdin,
            stdout,
            stderr,
        })
    }

    /// The kind of standard descriptor `fd`. Not listed in a complete
    /// listing, or gone when read, means closed. A path is classified by the
    /// type of the open file, from a `stat` through the `fd` link.
    fn standard_kind(
        &mut self,
        fd: usize,
        found: Standard,
        complete: bool,
        tty_nr: u32,
    ) -> Result<StdioKind, Gap> {
        let text = match found {
            Standard::Unlisted if complete => return Ok(StdioKind::Closed),
            Standard::Closed => return Ok(StdioKind::Closed),
            Standard::Denied => return Err(Gap::Denied),
            Standard::Unlisted | Standard::Failed => return Err(Gap::Unknown),
            Standard::Link(text) => text,
        };
        match stdio::parse_fd_link(&text) {
            Some(FdLink::Kind(kind)) => Ok(kind),
            Some(FdLink::Path) => match fs::metadata(self.dir.join("fd").join(fd.to_string())) {
                Ok(meta) => Ok(stdio::path_kind(&text, meta.mode(), meta.rdev(), tty_nr)),
                Err(e) => {
                    self.note(&e);
                    match failure(&e) {
                        Failure::Gone => Ok(StdioKind::Closed),
                        Failure::Denied => Err(Gap::Denied),
                        Failure::Other => Err(Gap::Unknown),
                    }
                }
            },
            None => {
                self.counters.files_malformed += 1;
                Err(Gap::Unknown)
            }
        }
    }

    /// The cgroup id: the inode number of the process's cgroup v2 directory
    /// under `root`, which is the kernel's cgroup id (`cgroup_id()` returns
    /// `kn->id`, which is the kernfs inode number on 64-bit).
    fn cgroup_id(&mut self, root: &Path) -> Option<u64> {
        let (bytes, cut) = self.bounded("cgroup", CGROUP_MAX_BYTES)?;
        let path = match (cut, parse::parse_cgroup(&bytes)) {
            (false, Ok(path)) => path?,
            _ => {
                self.counters.files_malformed += 1;
                return None;
            }
        };
        let relative = path.strip_prefix(b"/").unwrap_or(path);
        fs::metadata(root.join(OsStr::from_bytes(relative)))
            .map(|m| m.ino())
            .map_err(|e| self.note(&e))
            .ok()
    }
}

/// The file id of a file: `st_dev` as `stat(2)` reports it, and the inode
/// number (LINUX-SENSORS.md, process sensor: the volume encoding of this
/// sensor).
pub(super) fn file_id(meta: &Metadata) -> FileId {
    FileId::new(meta.dev(), u128::from(meta.ino()))
}

/// Reads at most `max` bytes of a file; the flag says the file was longer.
pub(crate) fn read_bounded(path: &Path, max: usize) -> io::Result<(Vec<u8>, bool)> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    let cut = bytes.len() > max;
    bytes.truncate(max);
    Ok((bytes, cut))
}

/// The cgroup v2 mount point from `<proc_root>/self/mountinfo`.
fn cgroup2_root(proc_root: &Path) -> Option<PathBuf> {
    let file = File::open(proc_root.join("self/mountinfo")).ok()?;
    let mount_point = parse::parse_cgroup2_mount(BufReader::new(file))?;
    Some(PathBuf::from(std::ffi::OsString::from_vec(mount_point)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use syte_common::Fileless;
    use syte_common::limits::{ARGV_MAX_ARGS, ARGV_MAX_BYTES, PATH_MAX_BYTES};

    use super::*;
    use crate::procfs::NS_PER_TICK;
    use crate::procfs::fixture::{ProcTree, is_root, stat_line};
    use crate::procfs::limits::MAPPINGS_MAX;

    fn record(snapshot: &Snapshot, pid: u32) -> &ProcessRecord {
        snapshot
            .processes
            .iter()
            .find(|r| r.key.pid() == pid)
            .unwrap()
    }

    #[test]
    fn walk_reads_processes_and_resolves_parents() {
        let tree = ProcTree::new();
        let tool = tree.root.join("bin/tool");
        let init = tree.process(1, 0, 1);
        tree.link(&init, "exe", &tool);
        tree.link(&init, "cwd", &tree.root);
        tree.process(2, 0, 1);
        let child = tree.process(300, 1, 500);
        fs::write(child.join("cgroup"), b"0::/a/b\n").unwrap();
        fs::create_dir_all(tree.root.join("cgroup/a/b")).unwrap();
        // Parent pid 299 was not read: no parent key.
        tree.process(301, 299, 600);
        // Entries that are not processes.
        fs::create_dir_all(tree.root.join("sys")).unwrap();
        fs::write(tree.root.join("uptime"), b"1.0 1.0\n").unwrap();

        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!((c.seen, c.read, c.parents_unresolved), (4, 4, 1), "{c:?}");
        let pids: Vec<_> = snapshot.processes.iter().map(|r| r.key.pid()).collect();
        assert_eq!(pids, [1, 2, 300, 301]);

        let init = record(&snapshot, 1);
        assert_eq!(init.key, ProcessKey::new(1, NS_PER_TICK));
        assert_eq!(init.snapshot.parent, None);
        assert_eq!(init.snapshot.name.as_ref().unwrap().as_str(), Some("tool"));
        let tool_meta = fs::metadata(&tool).unwrap();
        assert_eq!(
            init.snapshot.exe.as_ref().unwrap().as_bytes(),
            tool.as_os_str().as_bytes()
        );
        assert_eq!(init.snapshot.exe_id, Some(file_id(&tool_meta)));
        assert_eq!(init.snapshot.session_id, Some(100));
        assert_eq!(init.snapshot.tty.as_ref().unwrap().as_str(), Some("pts/0"));
        assert_eq!(init.snapshot.creds.unwrap().uid.uid(), Some(1000));
        let root_ino = fs::metadata(tree.root.join("cgroup")).unwrap().ino();
        assert_eq!(init.snapshot.cgroup_id, Some(root_ino));
        assert_eq!(init.exec.argv.args().len(), 2);
        assert_eq!(
            init.exec.cwd.as_ref().unwrap().as_bytes(),
            tree.root.as_os_str().as_bytes()
        );
        assert_eq!(init.exec.fileless, None);
        assert_eq!(init.exec.caps.unwrap().ambient, 0);
        assert!(!init.kernel_thread && !init.zombie);

        let child = record(&snapshot, 300);
        assert_eq!(child.snapshot.parent, Some(ProcessKey::new(1, NS_PER_TICK)));
        assert_eq!(child.key.start_ns(), 500 * NS_PER_TICK);
        let ab_ino = fs::metadata(tree.root.join("cgroup/a/b")).unwrap().ino();
        assert_eq!(child.snapshot.cgroup_id, Some(ab_ino));
        // No exe link: absent, not an error.
        assert_eq!(child.snapshot.exe, None);
        assert_eq!(record(&snapshot, 301).snapshot.parent, None);
        assert_eq!(
            c.files_denied + c.files_failed + c.files_malformed,
            0,
            "{c:?}"
        );
    }

    #[test]
    fn a_parent_younger_than_its_child_is_not_its_parent() {
        let tree = ProcTree::new();
        // Pid 10 was reused by a process that started after its "child".
        tree.process(10, 1, 900);
        tree.process(11, 10, 800);
        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(record(&snapshot, 11).snapshot.parent, None);
        assert_eq!(snapshot.counters.parents_unresolved, 2);
        // Started in the same tick: kept.
        let tree = ProcTree::new();
        tree.process(10, 0, 800);
        tree.process(11, 10, 800);
        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(
            record(&snapshot, 11).snapshot.parent,
            Some(ProcessKey::new(10, 800 * NS_PER_TICK))
        );
    }

    #[test]
    fn processes_that_exit_or_are_reused_mid_read_are_dropped() {
        let tree = ProcTree::new();
        tree.process(20, 0, 5);
        tree.process(21, 0, 5);
        tree.process(22, 0, 5);
        // A directory whose stat is already gone.
        fs::create_dir_all(tree.root.join("23")).unwrap();
        let root = tree.root.clone();
        let snapshot = walk_with(&tree.root, &mut |pid| match pid {
            20 => fs::remove_dir_all(root.join("20")).unwrap(),
            21 => fs::write(root.join("21/stat"), stat_line(21, b"new", 1, 6)).unwrap(),
            _ => {}
        })
        .unwrap();
        let c = snapshot.counters;
        assert_eq!((c.seen, c.read, c.exited, c.reused), (4, 1, 2, 1), "{c:?}");
        assert_eq!(snapshot.processes[0].key.pid(), 22);
    }

    #[test]
    fn malformed_and_foreign_entries_are_counted() {
        let tree = ProcTree::new();
        let bad = tree.process(30, 0, 5);
        fs::write(bad.join("stat"), b"30 (x) S 1 2").unwrap();
        let wrong = tree.process(31, 0, 5);
        fs::write(wrong.join("stat"), stat_line(32, b"x", 0, 5)).unwrap();
        fs::write(tree.root.join("33"), b"a file").unwrap();
        let huge = tree.process(34, 0, 5);
        fs::write(huge.join("stat"), vec![b'7'; STAT_MAX_BYTES + 1]).unwrap();
        let odd = tree.process(35, 0, 5);
        fs::write(odd.join("status"), b"Uid:\tx\n").unwrap();
        fs::write(odd.join("cgroup"), b"0::/a\n0::/b\n").unwrap();
        fs::write(odd.join("cmdline"), vec![b'a'; CMDLINE_MAX_BYTES + 10]).unwrap();
        // A numeric symlink is not followed, even to a valid process dir.
        tree.link(&tree.root, "36", &odd);
        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!((c.seen, c.read, c.malformed), (6, 1, 5), "{c:?}");
        assert_eq!(c.files_malformed, 2, "{c:?}");
        let odd = record(&snapshot, 35);
        assert_eq!(odd.snapshot.creds, None);
        assert_eq!(odd.snapshot.cgroup_id, None);
        assert!(odd.exec.argv.is_truncated());
    }

    #[test]
    fn unreadable_files_are_counted_not_fatal() {
        if is_root() {
            return;
        }
        let tree = ProcTree::new();
        let hidden = tree.process(40, 0, 5);
        fs::set_permissions(hidden.join("stat"), fs::Permissions::from_mode(0o000)).unwrap();
        let partial = tree.process(41, 0, 5);
        fs::set_permissions(partial.join("status"), fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(partial.join("cmdline"), fs::Permissions::from_mode(0o000)).unwrap();
        let locked = tree.process(42, 0, 5);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!((c.seen, c.read, c.denied), (3, 1, 2), "{c:?}");
        assert_eq!(c.files_denied, 2, "{c:?}");
        let partial = record(&snapshot, 41);
        assert_eq!(partial.snapshot.creds, None);
        assert!(partial.exec.argv.args().is_empty());
    }

    #[test]
    fn deleted_and_memfd_executables_are_fileless() {
        let tree = ProcTree::new();
        let deleted = tree.process(50, 0, 5);
        tree.link(&deleted, "exe", Path::new("/nonexistent/tool (deleted)"));
        let memfd = tree.process(51, 0, 5);
        tree.link(&memfd, "exe", Path::new("/memfd:payload (deleted)"));
        // A live file whose name really ends in " (deleted)".
        let named = tree.root.join("bin/x (deleted)");
        fs::write(&named, b"x").unwrap();
        let live = tree.process(52, 0, 5);
        tree.link(&live, "exe", &named);
        let snapshot = walk(&tree.root).unwrap();
        // A fake exe link has no file behind it, so no id: still fileless.
        assert_eq!(record(&snapshot, 50).exec.fileless, Some(Fileless::Deleted));
        assert_eq!(record(&snapshot, 51).exec.fileless, Some(Fileless::Memfd));
        assert_eq!(record(&snapshot, 52).exec.fileless, None);
    }

    #[test]
    fn mappings_and_sockets_are_joined_to_their_process() {
        use crate::procfs::MappingKind;

        let tree = ProcTree::new();
        let server = tree.process(60, 0, 5);
        fs::write(
            server.join("maps"),
            "1000-2000 r-xp 00000000 08:01 10 /bin/server\n\
             3000-4000 r-xp 00000000 00:01 99 /memfd:x (deleted)\n\
             5000-6000 rw-p 00000000 00:00 0 [heap]\n",
        )
        .unwrap();
        fs::create_dir_all(server.join("fd")).unwrap();
        let fd = server.join("fd");
        tree.link(&fd, "3", Path::new("socket:[777]"));
        tree.link(&fd, "4", Path::new("/dev/null"));
        tree.link(&fd, "5", Path::new("socket:[888]"));
        tree.link(&fd, "6", Path::new("socket:[777]"));
        // A child that inherited the listening socket.
        let child = tree.process(61, 60, 6);
        fs::create_dir_all(child.join("fd")).unwrap();
        tree.link(&child.join("fd"), "0", Path::new("socket:[777]"));
        fs::create_dir_all(tree.root.join("net")).unwrap();
        let listen = "127.0.0.1:8080".parse().unwrap();
        fs::write(
            tree.root.join("net/tcp"),
            format!(
                "  sl  local_address rem_address   st\n   0: {} 00000000:0000 0A 0:0 0:0 0 0 0 777 1\n",
                crate::procfs::net::tests::addr_field(listen)
            ),
        )
        .unwrap();

        let snapshot = walk(&tree.root).unwrap();
        let server = record(&snapshot, 60);
        let kinds: Vec<_> = server.mappings.iter().map(|m| m.kind).collect();
        assert_eq!(kinds, [MappingKind::File, MappingKind::Memfd]);
        assert!(!server.mappings_truncated);
        let owners: Vec<_> = snapshot.sockets.iter().map(|s| s.owner.pid()).collect();
        assert_eq!(owners, [60, 61]);
        let socket = &snapshot.sockets[0];
        assert_eq!(socket.inode, 777);
        assert_eq!(socket.connection.local, Some(listen));
        assert!(socket.listening);
        let c = snapshot.counters;
        assert_eq!((c.sockets_unmatched, c.net_lines_skipped), (1, 0), "{c:?}");
    }

    fn stdio(stdin: StdioKind, stdout: StdioKind, stderr: StdioKind) -> Option<Stdio> {
        Some(Stdio {
            stdin,
            stdout,
            stderr,
        })
    }

    /// A process with `fd/<n>` pointing at each `(n, target)`.
    fn with_fds(tree: &ProcTree, pid: u32, fds: &[(&str, &Path)]) -> PathBuf {
        let dir = tree.process(pid, 0, 5);
        fs::create_dir_all(dir.join("fd")).unwrap();
        for (fd, target) in fds {
            tree.link(&dir.join("fd"), fd, target);
        }
        dir
    }

    #[test]
    fn standard_streams_are_classified() {
        use StdioKind::{Closed, File, Other, Pipe, Socket, Tty};

        let tree = ProcTree::new();
        let shell = [
            ("0", Path::new("socket:[41]")),
            ("1", Path::new("socket:[41]")),
            ("2", Path::new("socket:[41]")),
        ];
        with_fds(&tree, 70, &shell);
        // A real file named like a socket: its link text is a path.
        let fake = tree.root.join("socket:[41]");
        fs::write(&fake, b"x").unwrap();
        with_fds(
            &tree,
            71,
            &[
                ("0", Path::new("pipe:[5]")),
                ("1", &fake),
                ("2", Path::new("/dev/null")),
                ("3", Path::new("anon_inode:[eventpoll]")),
            ],
        );
        // Stderr closed; stdout an anonymous inode; stdin a terminal.
        with_fds(
            &tree,
            72,
            &[
                ("0", Path::new("/dev/tty")),
                ("1", Path::new("anon_inode:[eventfd]")),
                ("5", Path::new("socket:[9]")),
            ],
        );
        // A path whose file is gone when stated: closed since its link
        // was read.
        with_fds(
            &tree,
            73,
            &[
                ("0", Path::new("/nonexistent/x")),
                ("1", Path::new("pipe:[1]")),
                ("2", Path::new("pipe:[1]")),
            ],
        );
        // Kernel threads have none.
        let kthread = with_fds(&tree, 74, &shell);
        fs::write(
            kthread.join("stat"),
            String::from_utf8(stat_line(74, b"kworker", 2, 5))
                .unwrap()
                .replace(" 4194560 ", " 2129984 "),
        )
        .unwrap();

        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(
            record(&snapshot, 70).exec.stdio,
            stdio(Socket, Socket, Socket)
        );
        assert_eq!(record(&snapshot, 71).exec.stdio, stdio(Pipe, File, Other));
        assert_eq!(record(&snapshot, 72).exec.stdio, stdio(Tty, Other, Closed));
        assert_eq!(record(&snapshot, 73).exec.stdio, stdio(Closed, Pipe, Pipe));
        let kthread = record(&snapshot, 74);
        assert!(kthread.kernel_thread);
        assert_eq!(kthread.exec.stdio, None);
        let c = snapshot.counters;
        assert_eq!(
            (c.stdio_closed, c.stdio_denied, c.stdio_unknown),
            (2, 0, 0),
            "{c:?}"
        );
        // No `/proc/net` tables in this tree: the family is unknown.
        assert_eq!(c.stdio_sockets_unknown, 3, "{c:?}");
        assert_eq!(
            c.files_denied + c.files_failed + c.files_malformed,
            0,
            "{c:?}"
        );
    }

    /// A `/proc/net/unix` row for `inode`, as the kernel writes it.
    fn unix_row(inode: u64, path: &str) -> String {
        format!("0000000000000000: 00000002 00000000 00000000 0001 03 {inode} {path}\n")
    }

    #[test]
    fn standard_socket_families_come_from_the_net_tables() {
        use StdioKind::{NetSocket, Pipe, Socket, UnixSocket};

        let tree = ProcTree::new();
        // A network socket, a unix socket and one in no table.
        with_fds(
            &tree,
            140,
            &[
                ("0", Path::new("socket:[41]")),
                ("1", Path::new("socket:[42]")),
                ("2", Path::new("socket:[43]")),
            ],
        );
        // In both a UDP table and the unix table (a forged unix row): the
        // UDP table wins.
        with_fds(
            &tree,
            141,
            &[
                ("0", Path::new("socket:[44]")),
                ("1", Path::new("socket:[42]")),
                ("2", Path::new("pipe:[1]")),
            ],
        );
        // A listening TCP socket that is not a standard stream.
        with_fds(
            &tree,
            142,
            &[
                ("0", Path::new("pipe:[2]")),
                ("1", Path::new("pipe:[2]")),
                ("2", Path::new("pipe:[2]")),
                ("3", Path::new("socket:[45]")),
            ],
        );
        let net = tree.root.join("net");
        fs::create_dir_all(&net).unwrap();
        let addr = |a: &str| crate::procfs::net::tests::addr_field(a.parse().unwrap());
        let tcp_row = |local: &str, remote: &str, st: &str, inode: u64| {
            format!(
                "   0: {} {} {st} 0:0 0:0 0 0 0 {inode} 1\n",
                addr(local),
                addr(remote)
            )
        };
        fs::write(
            net.join("tcp"),
            format!(
                "  sl  local_address\n{}{}",
                tcp_row("192.0.2.1:40000", "198.51.100.7:4444", "01", 41),
                tcp_row("127.0.0.1:8080", "0.0.0.0:0", "0A", 45),
            ),
        )
        .unwrap();
        fs::write(
            net.join("udp6"),
            format!(
                "  sl  local_address\n   0: {} {} 07 0:0 0:0 0 0 0 44 1\n",
                addr("[2001:db8::1]:53"),
                addr("[::]:0")
            ),
        )
        .unwrap();
        fs::write(
            net.join("unix"),
            format!(
                "Num       RefCount Protocol Flags    Type St Inode Path\n{}{}{}",
                unix_row(42, "/run/a b.sock"),
                unix_row(44, "@forged"),
                unix_row(46, ""),
            ),
        )
        .unwrap();

        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(
            record(&snapshot, 140).exec.stdio,
            stdio(NetSocket, UnixSocket, Socket)
        );
        assert_eq!(
            record(&snapshot, 141).exec.stdio,
            stdio(NetSocket, UnixSocket, Pipe)
        );
        assert_eq!(record(&snapshot, 142).exec.stdio, stdio(Pipe, Pipe, Pipe));
        // Socket records stay TCP and UDP only.
        let mut inodes: Vec<_> = snapshot.sockets.iter().map(|s| s.inode).collect();
        inodes.sort_unstable();
        assert_eq!(inodes, [41, 44, 45]);
        let c = snapshot.counters;
        assert_eq!(c.stdio_sockets_unknown, 1, "{c:?}");
        assert_eq!((c.sockets_unmatched, c.net_lines_skipped), (3, 0), "{c:?}");
        assert_eq!(c.files_failed + c.net_tables_cut, 0, "{c:?}");
    }

    #[test]
    fn the_unix_table_is_read_only_for_sockets_the_net_tables_miss() {
        let tree = ProcTree::new();
        let fds = [
            ("0", Path::new("socket:[41]")),
            ("1", Path::new("socket:[41]")),
            ("2", Path::new("socket:[41]")),
        ];
        with_fds(&tree, 150, &fds);
        let net = tree.root.join("net");
        fs::create_dir_all(&net).unwrap();
        let local = crate::procfs::net::tests::addr_field("127.0.0.1:1".parse().unwrap());
        fs::write(
            net.join("tcp"),
            format!("  sl\n   0: {local} 00000000:0000 01 0:0 0:0 0 0 0 41 1\n"),
        )
        .unwrap();
        // A `unix` table that cannot be read: a directory.
        fs::create_dir(net.join("unix")).unwrap();
        let snapshot = walk(&tree.root).unwrap();
        use StdioKind::NetSocket;
        assert_eq!(
            record(&snapshot, 150).exec.stdio,
            stdio(NetSocket, NetSocket, NetSocket)
        );
        let c = snapshot.counters;
        assert_eq!((c.net_tables_cut, c.stdio_sockets_unknown), (0, 0), "{c:?}");

        // A socket the TCP table misses: now the unix table is read, and
        // its failure is counted.
        with_fds(&tree, 151, &[("0", Path::new("socket:[50]"))]);
        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(
            record(&snapshot, 151).exec.stdio,
            stdio(StdioKind::Socket, StdioKind::Closed, StdioKind::Closed)
        );
        let c = snapshot.counters;
        assert_eq!((c.net_tables_cut, c.stdio_sockets_unknown), (1, 1), "{c:?}");
    }

    #[test]
    fn unclassified_standard_streams_leave_stdio_empty() {
        let tree = ProcTree::new();
        // No fd directory (the process exited, or a broken tree).
        tree.process(80, 0, 5);
        // Link text the kernel never writes.
        with_fds(
            &tree,
            81,
            &[
                ("0", Path::new("socket:[x]")),
                ("1", Path::new("pipe:[1]")),
                ("2", Path::new("pipe:[1]")),
            ],
        );
        // Exits during the read: its files may already be gone.
        with_fds(&tree, 82, &[]);
        let root = tree.root.clone();
        let snapshot = walk_with(&tree.root, &mut |pid| {
            if pid == 82 {
                let exiting = String::from_utf8(stat_line(82, b"tool", 0, 5))
                    .unwrap()
                    .replace(" 4194560 ", " 4194564 ");
                fs::write(root.join("82/stat"), exiting).unwrap();
            }
        })
        .unwrap();
        for pid in [80, 81, 82] {
            assert_eq!(record(&snapshot, pid).exec.stdio, None, "{pid}");
        }
        let c = snapshot.counters;
        assert_eq!(
            (c.stdio_closed, c.stdio_denied, c.stdio_unknown),
            (0, 0, 2),
            "{c:?}"
        );
        assert_eq!(c.files_malformed, 1, "{c:?}");
    }

    #[test]
    fn unreadable_standard_streams_are_counted() {
        if is_root() {
            return;
        }
        let tree = ProcTree::new();
        let locked = with_fds(&tree, 90, &[("0", Path::new("pipe:[1]"))]);
        fs::set_permissions(locked.join("fd"), fs::Permissions::from_mode(0o000)).unwrap();
        let snapshot = walk(&tree.root).unwrap();
        assert_eq!(record(&snapshot, 90).exec.stdio, None);
        let c = snapshot.counters;
        assert_eq!((c.stdio_denied, c.stdio_unknown), (1, 0), "{c:?}");
        assert_eq!(c.files_denied, 1, "{c:?}");
    }

    #[test]
    fn a_missing_proc_root_is_an_error() {
        assert!(walk(Path::new("/nonexistent/proc")).is_err());
    }

    #[test]
    fn bounded_reads_flag_only_longer_files() {
        let tree = ProcTree::new();
        let file = tree.root.join("bounded");
        for (len, cut) in [(0, false), (9, false), (10, false), (11, true), (100, true)] {
            fs::write(&file, vec![b'x'; len]).unwrap();
            let (bytes, was_cut) = read_bounded(&file, 10).unwrap();
            assert_eq!((bytes.len(), was_cut), (len.min(10), cut), "{len}");
        }
    }

    #[test]
    fn failures_are_classified_by_errno() {
        // ENOENT, ESRCH; EPERM, EACCES; EIO, ELOOP.
        for errno in [2, 3] {
            let e = io::Error::from_raw_os_error(errno);
            assert!(matches!(failure(&e), Failure::Gone), "{errno}");
        }
        for errno in [1, 13] {
            let e = io::Error::from_raw_os_error(errno);
            assert!(matches!(failure(&e), Failure::Denied), "{errno}");
        }
        for errno in [5, 40] {
            let e = io::Error::from_raw_os_error(errno);
            assert!(matches!(failure(&e), Failure::Other), "{errno}");
        }
    }

    #[test]
    fn content_at_the_read_limits_is_complete() {
        let tree = ProcTree::new();
        // A command line of exactly CMDLINE_MAX_BYTES: the most an Argv
        // keeps, each argument with its NUL.
        let full = tree.process(100, 0, 5);
        let mut cmdline = Vec::new();
        for _ in 0..ARGV_MAX_ARGS {
            cmdline.extend(std::iter::repeat_n(b'a', ARGV_MAX_BYTES / ARGV_MAX_ARGS));
            cmdline.push(0);
        }
        assert_eq!(cmdline.len(), CMDLINE_MAX_BYTES);
        fs::write(full.join("cmdline"), &cmdline).unwrap();
        // A hybrid host's cgroup file: v1 lines with long paths before the
        // v2 line, longer than one path in total.
        let hybrid = tree.process(101, 0, 5);
        let long = "a".repeat(PATH_MAX_BYTES - 1);
        let cgroup = format!("2:name=x:/{long}\n1:name=y:/{long}\n0::/\n");
        assert!(cgroup.len() > 2 * PATH_MAX_BYTES && cgroup.len() <= CGROUP_MAX_BYTES);
        fs::write(hybrid.join("cgroup"), cgroup).unwrap();

        let snapshot = walk(&tree.root).unwrap();
        let full = record(&snapshot, 100);
        assert_eq!(full.exec.argv.args().len(), ARGV_MAX_ARGS);
        assert!(!full.exec.argv.is_truncated());
        let root_ino = fs::metadata(tree.root.join("cgroup")).unwrap().ino();
        assert_eq!(record(&snapshot, 101).snapshot.cgroup_id, Some(root_ino));
        assert_eq!(snapshot.counters.files_malformed, 0);
    }

    #[test]
    fn other_failures_and_cut_mappings_are_counted() {
        let tree = ProcTree::new();
        // A `stat` that opens but cannot be read (a directory): neither
        // gone nor denied.
        let odd = tree.process(110, 0, 5);
        fs::remove_file(odd.join("stat")).unwrap();
        fs::create_dir(odd.join("stat")).unwrap();
        // An `exe` that is not a link: readlink fails with EINVAL.
        let plain = tree.process(111, 0, 5);
        fs::write(plain.join("exe"), b"x").unwrap();
        // A malformed `maps` line and more distinct executable mappings
        // than are kept.
        let mapped = tree.process(112, 0, 5);
        let mut maps = String::from("garbage\n");
        for i in 0..=MAPPINGS_MAX {
            maps.push_str(&format!("1000-2000 r-xp 00000000 08:01 {i} /lib/l{i}.so\n"));
        }
        fs::write(mapped.join("maps"), maps).unwrap();

        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!((c.seen, c.read, c.failed), (3, 2, 1), "{c:?}");
        assert_eq!((c.files_failed, c.files_denied), (1, 0), "{c:?}");
        assert_eq!(record(&snapshot, 111).snapshot.exe, None);
        let mapped = record(&snapshot, 112);
        assert_eq!(mapped.mappings.len(), MAPPINGS_MAX);
        assert!(mapped.mappings_truncated);
        assert!(!record(&snapshot, 111).mappings_truncated);
        assert_eq!((c.maps_lines_skipped, c.mappings_cut), (1, 1), "{c:?}");
    }

    #[test]
    fn net_table_problems_are_counted() {
        let tree = ProcTree::new();
        with_fds(&tree, 120, &[("3", Path::new("socket:[777]"))]);
        let net = tree.root.join("net");
        fs::create_dir_all(&net).unwrap();
        let listen = crate::procfs::net::tests::addr_field("127.0.0.1:8080".parse().unwrap());
        // tcp: a malformed row next to the socket's row.
        fs::write(
            net.join("tcp"),
            format!("  sl  local_address\n garbage\n   0: {listen} 00000000:0000 0A 0:0 0:0 0 0 0 777 1\n"),
        )
        .unwrap();
        // tcp6: a link loop, neither gone nor denied.
        symlink("tcp6", net.join("tcp6")).unwrap();
        // udp: a directory, which opens but cannot be read.
        fs::create_dir(net.join("udp")).unwrap();
        // udp6: not readable (unless root).
        fs::write(net.join("udp6"), b"  sl\n").unwrap();
        fs::set_permissions(net.join("udp6"), fs::Permissions::from_mode(0o000)).unwrap();

        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!(snapshot.sockets.len(), 1);
        assert_eq!(snapshot.sockets[0].inode, 777);
        assert_eq!(
            (c.net_lines_skipped, c.net_tables_cut, c.files_failed),
            (1, 1, 1),
            "{c:?}"
        );
        assert_eq!(c.files_denied, u64::from(!is_root()), "{c:?}");
    }

    #[test]
    fn descriptor_and_socket_caps_are_counted() {
        let tree = ProcTree::new();
        // More distinct sockets than are kept, and no descriptor 2: the
        // listing was cut, so a descriptor not seen is not known closed.
        let many = with_fds(
            &tree,
            130,
            &[("0", Path::new("pipe:[1]")), ("1", Path::new("pipe:[1]"))],
        );
        for i in 0..=SOCKETS_MAX {
            let target = format!("socket:[{}]", i + 1);
            tree.link(&many.join("fd"), &(i + 3).to_string(), Path::new(&target));
        }
        // More descriptors than are looked at, none of them 0, 1 or 2.
        let fds = with_fds(&tree, 131, &[]);
        for i in 0..=FDS_MAX {
            tree.link(&fds.join("fd"), &(i + 3).to_string(), Path::new("pipe:[2]"));
        }

        let snapshot = walk(&tree.root).unwrap();
        let c = snapshot.counters;
        assert_eq!((c.sockets_cut, c.fds_cut), (1, 1), "{c:?}");
        assert_eq!(record(&snapshot, 130).exec.stdio, None);
        assert_eq!(record(&snapshot, 131).exec.stdio, None);
        assert_eq!((c.stdio_unknown, c.stdio_closed), (2, 0), "{c:?}");
        assert_eq!(c.sockets_unmatched, u64::try_from(SOCKETS_MAX).unwrap());
    }
}
