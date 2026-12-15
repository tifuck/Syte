//! P1.1.1 spike: checks one live exec record from the `exec-spike` eBPF
//! program against what `/proc` says about the same process. Pure; the
//! loader and ring buffer reader is `examples/exec_spike.rs`, which runs
//! only in a disposable VM (tests/README.md).

use antimalware_sensor_linux_ebpf::ExecEvent;

use crate::procfs::parse::Status;
use crate::procfs::{start_ns_from_boottime, start_ns_from_ticks};

/// The uid and gid the spike's child runs under (`nobody` and `nogroup` or
/// `nobody` on every matrix distribution): nonzero, so a record that reads
/// uid 0 cannot pass by accident.
pub const CHILD_ID: u32 = 65_534;

/// What the spike knows about the process it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    /// The child's pid.
    pub tgid: u32,
    /// The spike's own pid, the child's parent.
    pub ppid: u32,
    /// The child's real uid, from [`expected_uid`].
    pub uid: u32,
    /// Field 22 of the child's `/proc/<pid>/stat`.
    pub start_ticks: u64,
}

/// The child's real uid from its `/proc/<pid>/status`. Errors unless the
/// `Uid:` and `Gid:` lines are there and the real and effective uid and gid
/// are all [`CHILD_ID`]: no inherited privilege, and the record's uid is
/// compared with the real uid, which is what `bpf_get_current_uid_gid`
/// reports.
pub fn expected_uid(status: &Status) -> Result<u32, &'static str> {
    let creds = status.creds.ok_or("no Uid and Gid lines")?;
    let ids = [
        creds.uid.uid(),
        creds.euid.uid(),
        creds.gid.gid(),
        creds.egid.gid(),
    ];
    if ids != [Some(CHILD_ID); 4] {
        return Err("real and effective uid and gid are not all 65534");
    }
    Ok(CHILD_ID)
}

/// The names of the record fields that do not match `expected`; empty when
/// the record is right. The start time is compared as the process key
/// (10 ms ticks, LINUX-SENSORS.md), which proves the CO-RE read of
/// `group_leader->start_boottime` on the running kernel.
pub fn mismatches(event: &ExecEvent, expected: &Expected) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if event.read_status != 0 {
        bad.push("read_status");
    }
    if event.tgid != expected.tgid {
        bad.push("tgid");
    }
    if event.ppid != expected.ppid {
        bad.push("ppid");
    }
    if expected.uid == 0 || event.uid != expected.uid {
        bad.push("uid");
    }
    if start_ns_from_ticks(expected.start_ticks)
        != Some(start_ns_from_boottime(event.start_boottime_ns))
    {
        bad.push("start_boottime_ns");
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: Expected = Expected {
        tgid: 4242,
        ppid: 4000,
        uid: CHILD_ID,
        start_ticks: 1234,
    };

    fn event() -> ExecEvent {
        ExecEvent {
            // 12.345678901 s after boot: 1234 ticks.
            start_boottime_ns: 12_345_678_901,
            tgid: 4242,
            pid: 4242,
            ppid: 4000,
            uid: CHILD_ID,
            read_status: 0,
            pad: 0,
            comm: *b"sleep\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    #[test]
    fn a_matching_record_has_no_mismatch() {
        assert_eq!(mismatches(&event(), &EXPECTED), Vec::<&str>::new());
    }

    #[test]
    fn each_wrong_field_is_named() {
        let mut e = event();
        e.read_status = -14;
        e.tgid = 1;
        e.ppid = 2;
        e.uid = 3;
        e.start_boottime_ns = 12_350_000_000;
        assert_eq!(
            mismatches(&e, &EXPECTED),
            ["read_status", "tgid", "ppid", "uid", "start_boottime_ns"]
        );
    }

    fn status(text: &str) -> Status {
        crate::procfs::parse::parse_status(text.as_bytes()).expect("fixture parses")
    }

    #[test]
    fn expected_uid_is_the_real_uid_of_an_unprivileged_child() {
        let s = status("Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\n");
        assert_eq!(expected_uid(&s), Ok(CHILD_ID));
    }

    #[test]
    fn expected_uid_rejects_privilege_and_missing_lines() {
        for text in [
            // Effective root with an unprivileged real uid (set-user-id).
            "Uid:\t65534\t0\t0\t0\nGid:\t65534\t65534\t65534\t65534\n",
            // Real root with an unprivileged effective uid.
            "Uid:\t0\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\n",
            // Inherited root group.
            "Uid:\t65534\t65534\t65534\t65534\nGid:\t0\t0\t0\t0\n",
            "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
            "Uid:\t65534\t65534\t65534\t65534\n",
            "",
        ] {
            assert!(expected_uid(&status(text)).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_zero_uid_never_matches() {
        let mut e = event();
        e.uid = 0;
        assert_eq!(mismatches(&e, &EXPECTED), ["uid"]);
        let zero = Expected { uid: 0, ..EXPECTED };
        assert_eq!(mismatches(&e, &zero), ["uid"]);
    }

    #[test]
    fn start_time_compares_whole_ticks() {
        let mut e = event();
        e.start_boottime_ns = 12_340_000_000;
        assert!(mismatches(&e, &EXPECTED).is_empty());
        e.start_boottime_ns = 12_339_999_999;
        assert_eq!(mismatches(&e, &EXPECTED), ["start_boottime_ns"]);
    }
}
