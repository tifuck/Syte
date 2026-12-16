//! Startup process-tree facts only, with no boot-scan inventory.

use std::sync::Arc;

use antimalware_common::{EventPayload, MonoTime, ProcessRef, SensorEvent, WallTime};

use super::*;
use crate::procfs::limits::{
    SEED_MAX_BYTES, SEED_MAX_ENTRIES, SEED_MAX_PROCESSES, SEED_MOUNTINFO_MAX_BYTES,
};

/// One consistent process read. A zombie is not evidence of a live process.
#[derive(Debug, PartialEq, Eq)]
pub struct SeedRecord {
    pub key: ProcessKey,
    pub snapshot: ProcessSnapshot,
    /// Standard sockets have unknown family; the seed never reads `/proc/net`.
    pub exec: Exec,
    /// State `Z` at either identity check.
    pub zombie: bool,
}

/// Which bound stopped collection before the end of the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedLimit {
    Entries,
    Processes,
    Bytes,
}

/// The retained part of a startup walk, in pid order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedSnapshot {
    pub processes: Vec<SeedRecord>,
    /// Skips and partial reads, including unresolved parents.
    pub counters: Counters,
    /// When set, counters cover only the prefix examined.
    pub limit: Option<SeedLimit>,
}

/// Collects process images for lineage after sensor attachment, in the same
/// namespaces as [`walk`](super::walk). Never reads maps or enumerates fds.
/// Stops at the first excess entry, process or byte charge. Only retained
/// processes can supply parent keys.
///
/// Returns `Ok(None)` on cancellation (checked before opening the root,
/// between entries and during the join), or an error opening the proc root.
/// Cancellation cannot interrupt a filesystem call in progress.
pub fn walk_seed(
    proc_root: &Path,
    mut cancelled: impl FnMut() -> bool,
) -> io::Result<Option<SeedSnapshot>> {
    walk_seed_with(
        proc_root,
        SEED_MAX_PROCESSES,
        SEED_MAX_BYTES,
        SEED_MAX_ENTRIES,
        &mut cancelled,
        &mut |_| {},
    )
}

// Reserve scratch for one candidate (including its heap before admission),
// directory and line buffers, paths and link targets. The largest file read
// into memory is cgroup (64 KiB plus lookahead); status and mountinfo stream.
// Like SensorEvent::size_estimate, this excludes allocator overhead.
const SCRATCH: usize = 1 << 20;
const SLOT: usize = size_of::<SeedRecord>() + size_of::<Option<u32>>() + size_of::<ProcessKey>();

fn walk_seed_with(
    proc_root: &Path,
    max_processes: usize,
    max_bytes: usize,
    max_entries: usize,
    cancelled: &mut dyn FnMut() -> bool,
    between: &mut dyn FnMut(u32),
) -> io::Result<Option<SeedSnapshot>> {
    if cancelled() {
        return Ok(None);
    }
    let entries = fs::read_dir(proc_root)?;
    // Charge all three vector capacities before allocating. None grows;
    // sorting in place avoids a second image array or a hash-table resize.
    let fixed = SCRATCH.saturating_add(max_processes.saturating_mul(SLOT));
    let Some(mut left) = max_bytes.checked_sub(fixed) else {
        return Ok(Some(SeedSnapshot {
            limit: Some(SeedLimit::Bytes),
            ..SeedSnapshot::default()
        }));
    };
    let mut processes = Vec::with_capacity(max_processes);
    let mut ppids = Vec::with_capacity(max_processes);
    let mut starts = Vec::with_capacity(max_processes);
    let mut counters = Counters::default();
    let mut limit = None;
    let root = seed_cgroup_root(proc_root, &mut counters);
    for (i, entry) in entries.enumerate() {
        if cancelled() {
            return Ok(None);
        }
        if i == max_entries {
            limit = Some(SeedLimit::Entries);
            break;
        }
        let Some((entry, pid)) = process_entry(entry, &mut counters) else {
            continue;
        };
        // No pid zero or duplicate aliases such as 01 in a real proc root.
        if entry.file_name().as_bytes().starts_with(b"0") {
            counters.malformed += 1;
            continue;
        }
        if processes.len() == max_processes {
            counters.processes_cut += 1;
            limit = Some(SeedLimit::Processes);
            break;
        }
        // Publish file and stdio counts only for admitted records.
        let mut candidate = counters;
        let mut reader = Reader {
            dir: entry.path(),
            counters: &mut candidate,
        };
        let read = match reader.process(pid, root.as_deref(), between, Scope::Seed) {
            Ok(read) => read,
            Err(skip) => {
                skip.count(&mut counters);
                continue;
            }
        };
        let Some(record) = admit(read.record, &mut left) else {
            counters.processes_cut += 1;
            limit = Some(SeedLimit::Bytes);
            break;
        };
        counters = candidate;
        if let Some(stdio) = record.exec.stdio {
            for kind in [stdio.stdin, stdio.stdout, stdio.stderr] {
                counters.stdio_sockets_unknown += u64::from(kind == StdioKind::Socket);
            }
        }
        ppids.push(read.ppid);
        starts.push(record.key);
        processes.push(record);
        counters.read += 1;
    }
    if cancelled() {
        return Ok(None);
    }
    starts.sort_unstable_by_key(|key| key.pid());
    for (record, ppid) in processes.iter_mut().zip(ppids) {
        if cancelled() {
            return Ok(None);
        }
        record.snapshot.parent = parent_key(record.key, ppid, &mut counters, |pid| {
            let index = starts.binary_search_by_key(&pid, |key| key.pid()).ok()?;
            Some(starts[index].start_ns())
        });
    }
    processes.sort_unstable_by_key(|record| record.key.pid());
    Ok((!cancelled()).then_some(SeedSnapshot {
        processes,
        counters,
        limit,
    }))
}

// Move the image through common's exhaustive heap estimate (notably argv
// capacity). No event is stamped or sent. The snapshot itself is inline in
// the prepaid slot; charging the Arc header as well is conservative.
fn admit(record: ProcessRecord, left: &mut usize) -> Option<SeedRecord> {
    let event = SensorEvent {
        proc: Some(ProcessRef::with_snapshot(
            record.key,
            Arc::new(record.snapshot),
        )),
        payload: EventPayload::ProcessExec(record.exec),
        ts_mono_ns: MonoTime::from_nanos(0),
        ts_wall: WallTime::from_unix_nanos(0),
    };
    let heap = event.size_estimate() - size_of::<SensorEvent>() - size_of::<ProcessSnapshot>();
    *left = left.checked_sub(heap)?;
    let EventPayload::ProcessExec(exec) = event.payload else {
        return None;
    };
    Some(SeedRecord {
        key: record.key,
        snapshot: Arc::unwrap_or_clone(event.proc?.snapshot?),
        exec,
        zombie: record.zombie,
    })
}

fn seed_cgroup_root(proc_root: &Path, counters: &mut Counters) -> Option<PathBuf> {
    let file = File::open(proc_root.join("self/mountinfo")).ok()?;
    let mut input = BufReader::new(file.take(SEED_MOUNTINFO_MAX_BYTES + 1));
    let mount = parse::parse_cgroup2_mount(&mut input);
    if input.get_ref().limit() == 0 && input.buffer().is_empty() {
        counters.files_malformed += 1;
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(mount?)))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use antimalware_common::ArgText;
    use antimalware_common::limits::ARGV_MAX_ARGS;

    use super::*;
    use crate::procfs::NS_PER_TICK;
    use crate::procfs::fixture::{ProcTree, stat_line};

    fn limited(tree: &ProcTree, count: usize, bytes: usize, entries: usize) -> SeedSnapshot {
        walk_seed_with(
            &tree.root,
            count,
            bytes,
            entries,
            &mut || false,
            &mut |_| {},
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn seed_joins_only_retained_older_or_same_tick_parents() {
        let tree = ProcTree::new();
        let child = tree.process(3, 7, 8);
        tree.link(&child, "exe", &tree.root.join("bin/tool"));
        tree.link(&child, "cwd", &tree.root);
        tree.process(4, 7, 6);
        tree.process(5, 7, 7);
        tree.process(6, 99, 8);
        tree.process(7, 0, 7);
        let seed = walk_seed(&tree.root, || false).unwrap().unwrap();
        assert_eq!(seed.limit, None);
        assert_eq!(seed.counters.parents_unresolved, 2);
        let full = walk(&tree.root).unwrap();
        assert_eq!(seed.processes.len(), 5);
        for (record, full) in seed.processes.iter().zip(full.processes) {
            assert_eq!(record.key, full.key);
            assert_eq!(record.snapshot, full.snapshot);
            assert_eq!(record.exec, full.exec);
        }
        let parent = Some(ProcessKey::new(7, 7 * NS_PER_TICK));
        assert_eq!(seed.processes[0].snapshot.parent, parent);
        assert_eq!(seed.processes[1].snapshot.parent, None);
        assert_eq!(seed.processes[2].snapshot.parent, parent);
        assert_eq!(seed.processes[3].snapshot.parent, None);
    }

    #[test]
    fn seed_keeps_standard_streams_without_scanning_inventory() {
        let tree = ProcTree::new();
        let dir = tree.process(1, 0, 1);
        let fd = dir.join("fd");
        fs::create_dir(&fd).unwrap();
        tree.link(&fd, "0", Path::new("socket:[77]"));
        tree.link(&fd, "1", Path::new("pipe:[8]"));
        // Reading any of these as part of the seed would count a failure.
        fs::write(fd.join("3"), b"not a link").unwrap();
        fs::write(dir.join("maps"), b"garbage\n").unwrap();
        fs::create_dir_all(tree.root.join("net/tcp")).unwrap();
        let seed = walk_seed(&tree.root, || false).unwrap().unwrap();
        let stdio = seed.processes[0].exec.stdio.unwrap();
        assert_eq!(stdio.stdin, StdioKind::Socket);
        assert_eq!(stdio.stdout, StdioKind::Pipe);
        assert_eq!(stdio.stderr, StdioKind::Closed);
        let c = seed.counters;
        assert_eq!(c.stdio_sockets_unknown, 1);
        assert_eq!(c.files_failed + c.maps_lines_skipped + c.net_tables_cut, 0);
        let full = walk(&tree.root).unwrap().counters;
        assert_eq!(full.files_failed, 1);
        assert_eq!(full.maps_lines_skipped, 1);
        assert_eq!(full.net_tables_cut, 1);
    }

    #[test]
    fn seed_charges_read_scratch_indexes_and_argv_before_admission() {
        let tree = ProcTree::new();
        let dir = tree.process(1, 0, 3);
        fs::create_dir(dir.join("fd")).unwrap();
        fs::write(dir.join("cmdline"), vec![0; CMDLINE_MAX_BYTES + 1]).unwrap();
        let fixed = SCRATCH + SLOT;
        let short = limited(&tree, 1, fixed - 1, 10);
        assert_eq!(short.limit, Some(SeedLimit::Bytes));
        assert_eq!(short.processes.capacity(), 0);
        // Empty arguments still cost slots. Only comm and tty have text.
        let slots = ARGV_MAX_ARGS * size_of::<ArgText>();
        let heap = slots + 2 * size_of::<usize>() + b"tool".len() + b"pts/0".len();
        let exact = limited(&tree, 1, fixed + heap, 10);
        assert_eq!(exact.limit, None);
        assert_eq!(exact.counters.stdio_closed, 3);
        assert!(exact.processes[0].exec.argv.is_truncated());
        let short = limited(&tree, 1, fixed + heap - 1, 10);
        assert_eq!(short.limit, Some(SeedLimit::Bytes));
        assert_eq!(short.counters.processes_cut, 1);
        assert_eq!(short.counters.stdio_closed, 0);
        assert!(short.processes.is_empty());
        tree.process(2, 0, 3);
        fs::write(tree.root.join("2/cmdline"), vec![0; CMDLINE_MAX_BYTES + 1]).unwrap();
        let partial = limited(&tree, 2, fixed + SLOT + heap, 10);
        assert_eq!(partial.limit, Some(SeedLimit::Bytes));
        assert_eq!(partial.processes.len(), 1);
    }

    #[test]
    fn seed_stops_before_reading_an_excess_process_or_entry() {
        let tree = ProcTree::new();
        tree.process(1, 0, 3);
        tree.process(2, 0, 3);
        let entries = fs::read_dir(&tree.root).unwrap().count();
        let exact = limited(&tree, 2, SEED_MAX_BYTES, entries);
        assert_eq!(exact.limit, None);
        assert_eq!(exact.counters.read, 2);
        let cut = limited(&tree, 2, SEED_MAX_BYTES, entries - 1);
        assert_eq!(cut.limit, Some(SeedLimit::Entries));
        let mut reads = 0;
        let partial = walk_seed_with(
            &tree.root,
            1,
            SEED_MAX_BYTES,
            entries,
            &mut || false,
            &mut |_| reads += 1,
        )
        .unwrap()
        .unwrap();
        assert_eq!(partial.limit, Some(SeedLimit::Processes));
        assert_eq!(partial.counters.processes_cut, 1);
        assert_eq!((partial.processes.len(), reads), (1, 1));
    }

    #[test]
    fn seed_rechecks_identity_and_zombie_state() {
        let tree = ProcTree::new();
        for pid in 1..=5 {
            tree.process(pid, 0, 5);
        }
        let zombie = |pid| {
            String::from_utf8(stat_line(pid, b"old", 0, 5))
                .unwrap()
                .replace(") S ", ") Z ")
        };
        fs::write(tree.root.join("4/stat"), zombie(4)).unwrap();
        let seed = walk_seed_with(
            &tree.root,
            5,
            SEED_MAX_BYTES,
            SEED_MAX_ENTRIES,
            &mut || false,
            &mut |pid| {
                let stat = tree.root.join(pid.to_string()).join("stat");
                match pid {
                    1 => fs::remove_file(stat).unwrap(),
                    2 => fs::write(stat, stat_line(2, b"new", 0, 6)).unwrap(),
                    3 => fs::write(stat, stat_line(9, b"other", 0, 5)).unwrap(),
                    5 => fs::write(stat, zombie(5)).unwrap(),
                    _ => {}
                }
            },
        )
        .unwrap()
        .unwrap();
        let c = seed.counters;
        assert_eq!((c.exited, c.reused, c.malformed), (1, 1, 1));
        assert_eq!(seed.processes.len(), 2);
        assert!(seed.processes.iter().all(|record| record.zombie));
    }

    #[test]
    fn seed_bounds_mountinfo_and_rejects_invalid_identities() {
        let tree = ProcTree::new();
        tree.process(1, 0, 1);
        tree.process(2, 0, u64::MAX);
        let alias = tree.root.join("01");
        fs::create_dir(&alias).unwrap();
        fs::write(alias.join("stat"), stat_line(1, b"alias", 0, 2)).unwrap();
        let file = tree.root.join("self/mountinfo");
        let mut bytes = vec![b'x'; usize::try_from(SEED_MOUNTINFO_MAX_BYTES).unwrap()];
        bytes.push(b'\n');
        bytes.extend(fs::read(&file).unwrap());
        fs::write(file, bytes).unwrap();
        let seed = walk_seed(&tree.root, || false).unwrap().unwrap();
        assert_eq!(seed.counters.malformed, 2);
        assert_eq!(seed.counters.files_malformed, 1);
        assert_eq!(seed.processes.len(), 1);
        assert_eq!(seed.processes[0].snapshot.cgroup_id, None);
    }

    #[test]
    fn seed_discards_partial_work_on_stop() {
        let tree = ProcTree::new();
        let absent = tree.root.join("absent");
        assert!(walk_seed(&absent, || true).unwrap().is_none());
        assert!(walk_seed(&absent, || false).is_err());
        tree.process(1, 0, 1);
        tree.process(2, 0, 2);
        let reads = Cell::new(0);
        let seed = walk_seed_with(
            &tree.root,
            2,
            SEED_MAX_BYTES,
            SEED_MAX_ENTRIES,
            &mut || reads.get() != 0,
            &mut |_| reads.set(reads.get() + 1),
        )
        .unwrap();
        assert!(seed.is_none());
        assert_eq!(reads.get(), 1);
    }
}
