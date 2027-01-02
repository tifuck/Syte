//! Raw socket opens and device transitions use the event pipeline, not
//! packet or socket history. Both hooks require the packet opt-in.

use std::path::Path;
use std::time::{Duration, Instant};

use syte_common::{
    Event, EventKind, EventStamper, Ident, MessageText, NetworkGaps, SendError, Sensor,
    SensorContext, SensorError, SensorEvent,
};
use syte_engine::process_tree::ProcessTree;
use syte_sensor_linux::exec::sensor::raw::Reader;

use crate::alerts::HealthFlags;
use crate::network::Network;
use crate::probe::{NsFile, read_ns_file};
use crate::runner::MAX_POLL_TIMEOUT;
use crate::stage::Consumer;

// The same build-verified object as the process sensor. Never accept a
// substitute path at runtime or treat an inventory entry as a creation.
#[cfg(exec_sensor_object)]
const OBJECT: Option<&[u8]> = Some(include_bytes!(concat!(env!("OUT_DIR"), "/exec-sensor.o")));
#[cfg(not(exec_sensor_object))]
const OBJECT: Option<&[u8]> = None;

const BATCH: usize = 64;

pub(super) fn sensor(network: Network) -> Box<dyn Sensor> {
    Box::new(RawNetwork {
        name: Ident::new("raw_network").unwrap_or_else(|_| unreachable!("literal sensor name")),
        network,
    })
}

pub(super) fn guard(network: Network, next: Box<dyn Consumer>) -> Box<dyn Consumer> {
    Box::new(Guard { network, next })
}

struct Guard {
    network: Network,
    next: Box<dyn Consumer>,
}

impl Guard {
    fn deliver(&mut self, event: Event, send: impl FnOnce(&mut dyn Consumer, Event)) {
        if matches!(
            event.kind(),
            EventKind::NetRawSocket | EventKind::NetPromisc
        ) {
            self.network
                .deliver_raw(event.ts_mono_ns, || send(&mut *self.next, event));
        } else {
            send(&mut *self.next, event);
        }
    }
}

impl Consumer for Guard {
    fn consume(&mut self, event: Event) {
        self.deliver(event, |next, event| next.consume(event));
    }

    fn consume_stamped(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        flags: &HealthFlags,
        stamper: &mut EventStamper,
    ) {
        self.deliver(event, |next, event| {
            next.consume_stamped(event, tree, flags, stamper)
        });
    }

    fn batch_consumed(&mut self) {
        self.next.batch_consumed();
    }
    fn idle(&mut self) {
        self.next.idle();
    }
    fn health(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) -> Option<Duration> {
        self.next.health(flags, stamper)
    }
    fn finish(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) {
        self.next.finish(flags, stamper);
    }
}

struct RawNetwork {
    name: Ident,
    network: Network,
}

fn prepare() -> Result<(Reader, u32), SensorError> {
    let object = OBJECT
        .ok_or_else(|| SensorError::Failed(MessageText::from("raw network object not built in")))?;
    let ours = read_ns_file(Path::new("/proc/thread-self/ns/net"));
    if let NsFile::Nsfs { ino } = ours
        && let Ok(netns) = u32::try_from(ino)
        && netns != 0
        && ours == read_ns_file(Path::new("/proc/1/ns/net"))
    {
        return Ok((Reader::prepare(object)?, netns));
    }
    Err(SensorError::Failed(MessageText::from(
        "raw network host namespace unverified",
    )))
}

impl Sensor for RawNetwork {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &[EventKind::NetRawSocket, EventKind::NetPromisc]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        while !ctx.stop_requested() {
            let Some((generation, _)) = self.network.packet_scope() else {
                std::thread::sleep(MAX_POLL_TIMEOUT);
                continue;
            };
            let (mut reader, netns) = prepare()?;
            if ctx.stop_requested() {
                break;
            }
            let Some(activation) = self
                .network
                .while_packets(generation, || reader.enable(netns))
            else {
                continue;
            };
            activation?;
            let mut sample = Instant::now();
            while !ctx.stop_requested() {
                let losses = if Instant::now() >= sample {
                    sample = Instant::now() + Duration::from_secs(1);
                    reader.losses()?
                } else {
                    NetworkGaps::default()
                };
                // Hold the revocation barrier only over a bounded, nonblocking
                // drain. A fast pause/resume also discards the entire old ring.
                let Some(batch) = self
                    .network
                    .while_packets(generation, || drain(&ctx, losses, || reader.read()))
                else {
                    break;
                };
                let Some(gaps) = batch else { return Ok(()) };
                if gaps != NetworkGaps::default() {
                    self.network.raw_gaps(generation, gaps);
                }
                std::thread::sleep(MAX_POLL_TIMEOUT);
            }
        }
        Ok(())
    }
}

fn drain(
    ctx: &SensorContext<'_>,
    mut gaps: NetworkGaps,
    mut read: impl FnMut() -> Option<Option<SensorEvent>>,
) -> Option<NetworkGaps> {
    // A clean sample here does not establish coverage for the other rings.
    gaps.ring = gaps.ring.filter(|&n| n > 0);
    gaps.invalid = gaps.invalid.filter(|&n| n > 0);
    for _ in 0..BATCH {
        if ctx.stop_requested() {
            return None;
        }
        let Some(record) = read() else { break };
        ctx.seen(1);
        let Some(event) = record else {
            ctx.filtered(1);
            gaps.invalid = Some(gaps.invalid.unwrap_or(0).saturating_add(1));
            continue;
        };
        match ctx.try_emit(event) {
            Ok(()) => {}
            Err(SendError::Full) => gaps.queue = Some(gaps.queue.unwrap_or(0).saturating_add(1)),
            Err(SendError::Closed) => return None,
        }
    }
    Some(gaps)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::network::Hooks;
    use syte_common::{
        BootId, Config, EventPayload, EventSink, MonoTime, Promisc, SensorCounters, StopSignal,
        WallTime,
    };

    #[derive(Default)]
    struct Sink(Mutex<Vec<SensorEvent>>);

    impl EventSink for Sink {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            let mut events = self.0.lock().unwrap();
            if !events.is_empty() {
                return Err(SendError::Full);
            }
            events.push(event);
            Ok(())
        }
    }

    fn event() -> SensorEvent {
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(1),
            ts_wall: WallTime::from_unix_nanos(2),
            proc: None,
            payload: EventPayload::NetPromisc(Promisc {
                interface: "eth0".into(),
                enabled: true,
            }),
        }
    }

    #[test]
    fn bounded_even_on_bad_records_and_full_queue() {
        let sink = Sink::default();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let sampled = NetworkGaps {
            ring: Some(9),
            invalid: Some(2),
            ..Default::default()
        };
        let mut records = [Some(event()), Some(event())]
            .into_iter()
            .chain(std::iter::repeat(None));
        let gaps = drain(&ctx, sampled, || records.next()).unwrap();
        let c = counters.status(Ident::new("raw_network").unwrap());
        assert_eq!((c.seen, c.filtered, c.sent, c.dropped), (64, 62, 1, 1));
        assert_eq!(
            (gaps.ring, gaps.invalid, gaps.queue),
            (Some(9), Some(64), Some(1))
        );
        assert_eq!(*sink.0.lock().unwrap(), [event()]);
        stop.request();
        assert!(drain(&ctx, sampled, || panic!("read after stop")).is_none());
    }

    #[test]
    fn queued_events_do_not_cross_resume_or_opt_out() {
        use syte_common::{HostId, RawSocket, SocketFamily};
        let on =
            Config::from_toml_str("[agent]\nnetwork_monitor=true\nnetwork_packets=true").unwrap();
        let off = Config::from_toml_str("agent.network_monitor=true").unwrap();
        let boot = BootId::from_bytes([1; 16]);
        let (network, worker) = Network::start(boot, &on, Hooks::default()).unwrap();
        let mut stamps = EventStamper::new(boot, HostId::from_bytes([2; 16]));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut consumer = guard(
            network.clone(),
            Box::new(move |e: Event| tx.send(e.key()).unwrap()),
        );
        let sink = Sink::default();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let mut enqueue = |payload| {
            let mut record = Some(Some(SensorEvent {
                ts_mono_ns: crate::alerts::health_clock().0,
                payload,
                ..event()
            }));
            let generation = network.packet_scope().unwrap().0;
            network
                .while_packets(generation, || {
                    drain(&ctx, NetworkGaps::default(), || record.take())
                })
                .unwrap()
                .unwrap();
            stamps.stamp(sink.0.lock().unwrap().pop().unwrap()).unwrap()
        };
        let raw = EventPayload::NetRawSocket(RawSocket {
            family: SocketFamily::Packet,
            protocol: 3,
        });
        let first = enqueue(raw.clone());
        consumer.consume(first.clone());
        assert_eq!(rx.try_recv().unwrap(), first.key());
        let queued = [enqueue(raw), enqueue(event().payload)];
        assert!(network.pause(true));
        assert!(network.pause(false));
        for old in queued {
            consumer.consume(old);
        }
        assert!(rx.try_recv().is_err());
        let fresh = enqueue(event().payload);
        consumer.consume(fresh.clone());
        assert_eq!(rx.try_recv().unwrap(), fresh.key());
        let queued = enqueue(event().payload);
        assert!(network.restrict(&off));
        consumer.consume_stamped(queued, None, &HealthFlags::default(), &mut stamps);
        assert!(rx.try_recv().is_err());
        assert!(worker.shutdown(Instant::now() + Duration::from_secs(1)));
    }

    #[test]
    fn paused_revoked_and_previous_generations_cannot_drain() {
        let on =
            Config::from_toml_str("[agent]\nnetwork_monitor=true\nnetwork_packets=true").unwrap();
        let off = Config::from_toml_str("agent.network_monitor=true").unwrap();
        let (network, worker) =
            Network::start(BootId::from_bytes([1; 16]), &on, Hooks::default()).unwrap();
        let sensor = sensor(network.clone());
        assert_eq!(
            sensor.kinds(),
            [EventKind::NetRawSocket, EventKind::NetPromisc]
        );
        let sink = Sink::default();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let context = || SensorContext::new(&sink, &counters, &stop);
        #[cfg(not(exec_sensor_object))]
        {
            let mut sensor = sensor;
            assert!(sensor.run(context()).is_err());
        }
        let check = |generation| {
            network.while_packets(generation, || {
                drain(&context(), NetworkGaps::default(), || None)
            })
        };
        let first = network.generation();
        assert!(check(first).is_some());
        assert!(network.pause(true));
        assert!(check(network.generation()).is_none());
        assert!(network.pause(false));
        assert!(check(first).is_none());
        assert!(check(network.generation()).is_some());
        assert!(network.restrict(&off));
        assert!(check(network.generation()).is_none());
        assert!(worker.shutdown(Instant::now() + Duration::from_secs(1)));
    }
}
