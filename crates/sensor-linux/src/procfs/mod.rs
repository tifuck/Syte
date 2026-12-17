//! The startup snapshot from `/proc` (P1.3.3): the processes, loaded shared
//! libraries and open sockets that were running before the agent started, so
//! the process tree (P1.3.4) and the boot scan (P3.3.5) can be seeded.
//!
//! - [`walk`]: one pass over `/proc`, giving a [`Snapshot`] of
//!   [`ProcessRecord`]s and [`Counters`].
//! - [`walk_seed`]: bounded process images only, for startup lineage.
//! - [`observe`]: bounded current measurements for supplied process keys.
//! - [`parse`]: pure parsers, bytes in and typed values out.
//! - [`parse_fd_link`], [`path_kind`] and [`socket_kind`]: the
//!   standard-stream rule.
//! - [`limits`]: every read limit.
//!
//! The process-key start time follows one rule for `/proc` and eBPF
//! (LINUX-SENSORS.md, process-key start time): [`start_ns_from_ticks`] here,
//! [`start_ns_from_boottime`] for the live sensors.

#[cfg(test)]
pub(crate) mod fixture;
pub mod limits;
mod maps;
mod net;
mod observations;
pub mod parse;
mod stdio;
mod walk;

pub use maps::{Mapping, MappingKind, Maps, parse_maps, parse_maps_line};
pub use net::{NetEntry, SocketRecord, parse_net_line, parse_socket_link, parse_unix_line};
pub use observations::{
    ExecutableMetadata, ObservationGaps, Observations, ProcessObservation, observe,
};
pub use stdio::{FdLink, parse_fd_link, path_kind, socket_kind};
pub(crate) use walk::read_bounded;
pub use walk::{
    Counters, ProcessRecord, SeedLimit, SeedRecord, SeedSnapshot, Snapshot, walk, walk_seed,
};

/// The kernel's `USER_HZ`: the clock ticks per second of every `/proc` time
/// field and the value of `sysconf(_SC_CLK_TCK)`. A fixed ABI value of 100
/// on every Linux architecture Rust supports (Alpha, with 1024, is not one);
/// a test checks it against `AT_CLKTCK` on the test host.
pub const USER_HZ: u64 = 100;

/// Nanoseconds per clock tick (10 ms).
pub const NS_PER_TICK: u64 = 1_000_000_000 / USER_HZ;

/// The process-key start time from the `starttime` field of
/// `/proc/<pid>/stat` (clock ticks since boot on `CLOCK_BOOTTIME`), or
/// `None` if it does not fit in a `u64` (only for hostile input).
pub const fn start_ns_from_ticks(ticks: u64) -> Option<u64> {
    ticks.checked_mul(NS_PER_TICK)
}

/// The process-key start time from a `CLOCK_BOOTTIME` reading in
/// nanoseconds (`task->group_leader->start_boottime`): truncated to whole
/// ticks, exactly as the kernel does for `/proc`, so both give the same key.
pub const fn start_ns_from_boottime(boottime_ns: u64) -> u64 {
    boottime_ns / NS_PER_TICK * NS_PER_TICK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_give_the_same_start_time() {
        // A process started 12.345678901 s after boot: /proc shows 1234
        // ticks, eBPF reads the nanoseconds.
        let boottime_ns = 12_345_678_901;
        let ticks = boottime_ns / 10_000_000;
        assert_eq!(ticks, 1234);
        assert_eq!(start_ns_from_ticks(ticks), Some(12_340_000_000));
        assert_eq!(start_ns_from_boottime(boottime_ns), 12_340_000_000);
        assert_eq!(start_ns_from_boottime(9_999_999), 0);
        assert_eq!(
            start_ns_from_boottime(u64::MAX),
            u64::MAX / NS_PER_TICK * NS_PER_TICK
        );
        assert_eq!(start_ns_from_ticks(u64::MAX), None);
        assert_eq!(
            start_ns_from_ticks(u64::MAX / NS_PER_TICK),
            Some(u64::MAX / NS_PER_TICK * NS_PER_TICK)
        );
    }
}
