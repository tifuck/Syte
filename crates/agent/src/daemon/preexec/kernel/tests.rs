use super::*;

// Synthetic descriptor numbers only. No kernel group or OS handles.
fn record(mask: u64, fd: i32, pid: i32, pidfd: i32) -> Vec<u8> {
    let mut bytes = 32_u32.to_ne_bytes().to_vec();
    bytes.extend([libc::FANOTIFY_METADATA_VERSION, 0]);
    bytes.extend(24_u16.to_ne_bytes());
    bytes.extend(mask.to_ne_bytes());
    bytes.extend(fd.to_ne_bytes());
    bytes.extend(pid.to_ne_bytes());
    bytes.extend([libc::FAN_EVENT_INFO_TYPE_PIDFD, 0]);
    bytes.extend(8_u16.to_ne_bytes());
    bytes.extend(pidfd.to_ne_bytes());
    bytes
}

fn rejected(bytes: &[u8], expected: &[i32]) {
    let mut received = Vec::new();
    assert!(parse(bytes, |fd| received.push(fd)).is_none());
    assert_eq!(received, expected);
}

#[test]
fn one_exec_with_both_handles_including_descriptor_zero() {
    let mask = libc::FAN_OPEN_EXEC_PERM;
    for mask in [mask, mask | libc::FAN_EVENT_ON_CHILD] {
        let bytes = record(mask, 0, 42, 7);
        assert_eq!(parse(&bytes, |fd| fd), Some((0, 42, 7)));
    }
}

#[test]
fn rejected_events_still_collect_every_distinct_handle() {
    let exec = libc::FAN_OPEN_EXEC_PERM;
    for mask in [libc::FAN_OPEN, libc::FAN_Q_OVERFLOW, exec | libc::FAN_ONDIR] {
        rejected(&record(mask, 3, 42, 4), &[3, 4]);
    }
    rejected(&record(libc::FAN_Q_OVERFLOW, -1, 0, -1), &[]);
    rejected(&record(exec, -1, 42, 4), &[4]);
    rejected(&record(exec, 3, 0, 4), &[3, 4]);
    rejected(&record(exec, 3, -1, 4), &[3, 4]);
    for pidfd in [-1, -2, 3] {
        rejected(&record(exec, 3, 42, pidfd), &[3]);
    }
}

#[test]
fn no_partial_frames_or_ownership_from_unknown_layouts() {
    let bytes = record(libc::FAN_OPEN_EXEC_PERM, 3, 42, 4);
    for n in 0..24 {
        rejected(&bytes[..n], &[]);
    }
    for n in 24..32 {
        rejected(&bytes[..n], &[3]);
    }
    let mut changed = bytes.clone();
    changed[..4].copy_from_slice(&24_u32.to_ne_bytes());
    rejected(&changed, &[3, 4]);
    for offset in [6, 24, 26] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        rejected(&changed, &[3]);
    }
    let mut changed = bytes;
    changed[4] ^= 1;
    rejected(&changed, &[]);
}
