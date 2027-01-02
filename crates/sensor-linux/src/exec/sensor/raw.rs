//! Optional, host-netns-only raw socket and device hooks. The daemon's
//! Sensor has a single coverage state: never report it live on half a pair.

use std::ffi::CStr;

use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::FExit;
use aya::programs::fexit::FExitLink;
use aya::{Btf, Ebpf};
use syte_common::{
    EventPayload, MonoTime, NetworkGaps, ProcessKey, ProcessRef, Promisc, RawSocket, SensorError,
    SensorEvent, SocketFamily,
};
use syte_sensor_linux_ebpf::{
    connect::{AF_INET, AF_INET6},
    raw::{AF_PACKET, OPEN, PROMISC_OFF, PROMISC_ON, RawRecord, counts},
};

use super::{Clock, failed, sum};
use crate::procfs::start_ns_from_boottime;

/// Refuse a stale backlog instead of presenting old activity as live.
const MAX_AGE_NS: u64 = 5_000_000_000;

fn event(r: RawRecord, clock: &Clock, agent: u32) -> Option<SensorEvent> {
    if clock.boot_ns?.checked_sub(r.at_ns)? > MAX_AGE_NS {
        return None;
    }
    let (proc, payload) = match r.operation {
        OPEN if r.tgid != agent => {
            let family = match r.family {
                AF_INET => SocketFamily::Inet,
                AF_INET6 => SocketFamily::Inet6,
                AF_PACKET => SocketFamily::Packet,
                _ => return None,
            };
            let key = ProcessKey::new(r.tgid, start_ns_from_boottime(r.start_boottime_ns));
            (
                Some(ProcessRef::new(key)),
                EventPayload::NetRawSocket(RawSocket {
                    family,
                    protocol: r.protocol,
                }),
            )
        }
        PROMISC_ON | PROMISC_OFF => {
            let name = CStr::from_bytes_until_nul(&r.interface)
                .ok()?
                .to_str()
                .ok()?;
            if matches!(name, "" | "." | "..")
                || name.contains(['/', ':'])
                || name.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return None;
            }
            (
                None,
                EventPayload::NetPromisc(Promisc {
                    interface: name.into(),
                    enabled: r.operation == PROMISC_ON,
                }),
            )
        }
        _ => return None,
    };
    Some(SensorEvent {
        ts_mono_ns: MonoTime::from_nanos(r.at_ns),
        ts_wall: clock.network_wall(r.at_ns)?,
        proc,
        payload,
    })
}

fn link(ebpf: &mut Ebpf, btf: &Btf, name: &str, target: &str) -> Option<FExitLink> {
    let probe: &mut FExit = ebpf.program_mut(name)?.try_into().ok()?;
    probe.load(target, btf).ok()?;
    let link = probe.attach().ok()?;
    probe.take_link(link).ok()
}

/// Owns only these two links and their private maps, independent of exec.
/// Dropping it detaches and discards the ring, including unread records.
pub struct Reader {
    _links: [FExitLink; 2],
    policy: Array<MapData, u32>,
    ring: RingBuf<MapData>,
    counts: PerCpuArray<MapData, u64>,
    previous: [u64; 2],
}

impl Reader {
    /// Prepare against the build-verified object with collection still off.
    pub fn prepare(object: &[u8]) -> Result<Self, SensorError> {
        let mut ebpf = Ebpf::load(object).map_err(|_| failed("raw network object unavailable"))?;
        let mut take = |name| {
            ebpf.take_map(name)
                .ok_or_else(|| failed("raw network maps missing"))
        };
        let ring = RingBuf::try_from(take("RAW_EVENTS")?)
            .map_err(|_| failed("raw network ring unavailable"))?;
        let counts = PerCpuArray::try_from(take("RAW_COUNTS")?)
            .map_err(|_| failed("raw network counters unavailable"))?;
        let mut policy = Array::try_from(take("RAW_POLICY")?)
            .map_err(|_| failed("raw network policy unavailable"))?;
        if counts.len() != counts::LEN || policy.len() != 2 {
            return Err(failed("raw network map layout mismatch"));
        }
        policy
            .set(1, &std::process::id(), 0)
            .map_err(|_| failed("raw network self exclusion unavailable"))?;
        let btf = Btf::from_sys_fs().map_err(|_| failed("raw network BTF unavailable"))?;
        let open = link(&mut ebpf, &btf, "raw_open", "__sys_socket")
            .ok_or_else(|| failed("raw network pair unavailable: socket hook"))?;
        let promisc = link(&mut ebpf, &btf, "raw_promisc", "__dev_set_promiscuity")
            .ok_or_else(|| failed("raw network pair unavailable: promiscuity hook"))?;
        Ok(Self {
            _links: [open, promisc],
            ring,
            counts,
            policy,
            previous: [0; 2],
        })
    }

    /// Start collection only under current consent, scoped to a verified host namespace.
    pub fn enable(&mut self, netns: u32) -> Result<(), SensorError> {
        if netns == 0 || self.policy.set(0, &netns, 0).is_err() {
            return Err(failed("raw network scope unavailable"));
        }
        Ok(())
    }

    /// Nonblocking: an empty ring, a rejected record, or an event.
    pub fn read(&mut self) -> Option<Option<SensorEvent>> {
        let bytes = self.ring.next()?;
        Some(RawRecord::decode(&bytes).and_then(|r| event(r, &Clock::now(), std::process::id())))
    }

    /// Kernel losses since the last sample, never zeros for failed reads.
    pub fn losses(&mut self) -> Result<NetworkGaps, SensorError> {
        let get = |index| {
            sum(&self.counts, index).ok_or_else(|| failed("raw network counters unreadable"))
        };
        let now = [get(counts::OUTPUT)?, get(counts::UNREADABLE)?];
        let gaps = increments(self.previous, now)
            .ok_or_else(|| failed("raw network counter regression"))?;
        self.previous = now;
        Ok(gaps)
    }
}

fn increments(before: [u64; 2], now: [u64; 2]) -> Option<NetworkGaps> {
    Some(NetworkGaps {
        ring: Some(now[0].checked_sub(before[0])?),
        invalid: Some(now[1].checked_sub(before[1])?),
        ..NetworkGaps::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::NS_PER_TICK;

    const CLOCK: Clock = Clock {
        boot_ns: Some(10_000_000_000),
        wall_ns: 15_000_000_000,
    };

    #[test]
    fn callers_are_tick_normalized_self_excluded_and_never_guessed() {
        let r = RawRecord {
            operation: OPEN,
            family: AF_PACKET,
            protocol: 3,
            tgid: 42,
            start_boottime_ns: NS_PER_TICK + 17,
            at_ns: 9_000_000_000,
            ..RawRecord::default()
        };
        assert!(event(r, &CLOCK, 42).is_none());
        let e = event(r, &CLOCK, 1).unwrap();
        assert_eq!(
            e.proc,
            Some(ProcessRef::new(ProcessKey::new(42, NS_PER_TICK)))
        );
        assert_eq!(e.ts_mono_ns.as_nanos(), r.at_ns);
        assert_eq!(
            e.ts_wall,
            syte_common::WallTime::from_unix_nanos(14_000_000_000)
        );
        assert_eq!(
            e.payload,
            EventPayload::NetRawSocket(RawSocket {
                family: SocketFamily::Packet,
                protocol: 3
            })
        );
        for at_ns in [4_999_999_999, 10_000_000_001] {
            assert!(event(RawRecord { at_ns, ..r }, &CLOCK, 1).is_none());
        }
    }

    #[test]
    fn device_edges_have_no_actor_and_no_lossy_or_control_names() {
        let mut r = RawRecord {
            at_ns: 9_000_000_000,
            ..RawRecord::default()
        };
        r.interface[..4].copy_from_slice(b"eth0");
        for operation in [PROMISC_ON, PROMISC_OFF] {
            r.operation = operation;
            let e = event(r, &CLOCK, 1).unwrap();
            assert_eq!(e.proc, None);
            assert_eq!(
                e.payload,
                EventPayload::NetPromisc(Promisc {
                    interface: "eth0".into(),
                    enabled: operation == PROMISC_ON,
                })
            );
        }
        for invalid in [0, 0xff, b'\n', b'/'] {
            r.interface[0] = invalid;
            assert!(event(r, &CLOCK, 1).is_none());
        }
    }

    #[test]
    fn report_deltas_only_and_never_wrap() {
        let gaps = increments([1, 2], [3, 7]).unwrap();
        assert_eq!(
            (gaps.ring, gaps.invalid, gaps.tracking),
            (Some(2), Some(5), None)
        );
        assert!(increments([3, 2], [2, 7]).is_none());
    }
}
