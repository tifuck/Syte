//! Offline peer labels, for display only. Loaded away from the event path and
//! joined to a page when it is read. Never stored, scored, put on a record or
//! passed to a hook. The file contract is in `NETWORK-SOURCES.md`.

use std::net::IpAddr;

use syte_common::{List, NameText, NetworkPage, PeerContext};
use syte_engine::network_context;

use super::health::Health;
use super::{Network, Permit, lock};
use crate::alerts::health_clock;
use crate::network_sources::{NetworkSources, Scope, SourceError};

#[derive(Default)]
enum State {
    #[default]
    Absent,
    Loaded,
    Refused,
}

/// At most one approved snapshot, usable only in the scope generation it was
/// loaded for.
#[derive(Default)]
pub(super) struct Context {
    sources: NetworkSources,
    state: State,
    generation: u64,
    epoch: u64,
}

impl Context {
    /// Changes on every replacement or withdrawal, unlike the scope.
    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(super) fn revoke(&mut self) {
        self.withdraw(State::Absent);
    }

    // Keep the sources themselves: they hold the clock's high-water mark.
    fn withdraw(&mut self, state: State) {
        self.sources.revoke();
        self.state = state;
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn loaded(&self, generation: u64) -> bool {
        matches!(self.state, State::Loaded) && self.generation == generation
    }

    /// Label the peers of `page`. Unknown peers stay unlabelled.
    pub(super) fn attach(&mut self, generation: u64, page: &mut NetworkPage, permit: &mut Permit) {
        if !self.loaded(generation) {
            return;
        }
        let sources = &mut self.sources;
        let joined = join(page, permit, |peer| {
            let label = sources.context(peer, Some(health_clock().1))?;
            Ok::<_, SourceError>(label.and_then(|l| describe(peer, &l)))
        });
        if joined.is_ok() {
            permit.context = Some(self.epoch);
        } else {
            // Expired, or the clock went back. Neither recovers here.
            self.withdraw(State::Refused);
        }
    }

    pub(super) fn health(&self, generation: u64) -> Health {
        let state = match self.state {
            State::Loaded if self.generation == generation => ("live", "approved_snapshot"),
            State::Refused => ("unavailable", "source_refused"),
            _ => ("off", "no_approved_source"),
        };
        Health {
            name: "peer_context",
            state,
            source: None,
        }
    }
}

/// All or nothing: a source that fails midway labels no peer.
fn join<E>(
    page: &mut NetworkPage,
    permit: &mut Permit,
    mut lookup: impl FnMut(IpAddr) -> Result<Option<PeerContext>, E>,
) -> Result<(), E> {
    let mut found: Vec<PeerContext> = Vec::new();
    for row in page.records.items() {
        let Some(peer) = row.fact.connection.remote else {
            continue;
        };
        let peer = peer.ip().to_canonical();
        if found.iter().all(|c| c.peer != peer) {
            found.extend(lookup(peer)?);
        }
    }
    found.retain(|c| c.valid_at(page.wall));
    for label in &found {
        let end = label.expires.as_unix_nanos();
        permit.wall_expires = Some(permit.wall_expires.map_or(end, |old| old.min(end)));
    }
    page.context = Some(List::from_items(found));
    Ok(())
}

fn describe(peer: IpAddr, label: &network_context::PeerContext<'_>) -> Option<PeerContext> {
    let (prefix, len) = label.prefix.split_once('/')?;
    Some(PeerContext {
        peer,
        prefix: prefix.parse().ok()?,
        prefix_len: len.parse().ok()?,
        source: NameText::from(label.source),
        generation: label.edition.into(),
        published: label.pin.published,
        expires: label.pin.expires,
        country: Some(NameText::from(label.country_name)),
        country_code: Some(NameText::from(label.country_code)),
        asn: Some(label.asn),
        organization: Some(NameText::from(label.organization)),
    })
}

impl Network {
    /// Blocking file reads. Never call on the event, feed or control thread.
    /// A scope change meanwhile discards the result.
    pub(super) fn load_context(&self, generation: u64) {
        let mut sources = {
            let mut context = lock(&self.0.context);
            context.withdraw(State::Absent);
            std::mem::take(&mut context.sources)
        };
        let scope = Scope {
            context: true,
            ..Scope::default()
        };
        let report = sources.reload(scope, Some(health_clock().1));
        self.publish_context(generation, sources, report.context);
    }

    fn publish_context<E: std::fmt::Debug>(
        &self,
        generation: u64,
        sources: NetworkSources,
        report: Result<bool, E>,
    ) {
        let state = match report {
            Ok(true) => State::Loaded,
            Ok(false) => State::Absent,
            Err(e) => {
                log::warn!("offline peer context refused: {e:?}");
                State::Refused
            }
        };
        let Ok(scope) = self.0.scope.read() else {
            return;
        };
        let mut context = lock(&self.0.context);
        context.sources = sources;
        if scope.active() && scope.generation == generation {
            context.generation = generation;
            context.state = state;
            context.epoch = context.epoch.wrapping_add(1);
        } else {
            context.revoke();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syte_common::{
        Config, Connection, Direction, NetActor, NetPhase, NetworkFact, Protocol, Sha256, WallTime,
    };
    use syte_engine::network_context::{ContextPin, PeerContext as Label};

    use crate::network::Hooks;

    fn label(prefix: &str) -> Label<'_> {
        Label {
            prefix,
            country_code: "EX",
            country_name: "Example Land",
            asn: 64496,
            organization: "Example Network",
            source: "operator-authored",
            terms: "local-display-only",
            edition: 3,
            pin: ContextPin {
                digest: Sha256::from_bytes([1; 32]),
                published: WallTime::from_unix_nanos(10),
                expires: WallTime::from_unix_nanos(90),
            },
            age_ns: 1,
            uncertainty: "Approximate prefix association",
        }
    }

    #[test]
    fn labels_keep_their_edition_and_validity_and_only_describe_the_peer() {
        let peer = "192.0.2.7".parse().unwrap();
        let c = describe(peer, &label("192.0.2.0/24")).unwrap();
        assert!(c.valid_at(WallTime::from_unix_nanos(20)));
        assert!(!c.valid_at(WallTime::from_unix_nanos(90)));
        assert_eq!((c.peer, c.prefix_len, c.generation), (peer, 24, 3));
        assert_eq!((c.asn, c.country_code), (Some(64496), Some("EX".into())));
        assert!(describe(peer, &label("192.0.2.0")).is_none());
    }

    #[test]
    fn a_page_labels_each_peer_once_and_only_until_the_label_expires() {
        let config = Config::from_toml_str("[agent]\nnetwork_monitor = true").unwrap();
        let boot = syte_common::BootId::from_bytes([7; 16]);
        let (network, _worker) = Network::start(boot, &config, Hooks::default()).unwrap();
        for remote in ["192.0.2.7:443", "192.0.2.7:80", "198.51.100.1:80"] {
            let (at, wall) = health_clock();
            assert!(network.try_send(NetworkFact {
                at,
                wall,
                phase: NetPhase::Attempt,
                socket: None,
                connection: Connection {
                    protocol: Protocol::Tcp,
                    direction: Some(Direction::Outbound),
                    local: None,
                    remote: Some(remote.parse().unwrap()),
                },
                peer_source: None,
                process: None,
                actor: NetActor::Unknown,
                cgroup: None,
                ifindex: None,
                started: None,
                errno: None,
                traffic: None,
            }));
        }
        let end = std::time::Instant::now() + crate::test_support::WAIT;
        let (mut page, mut permit) = loop {
            let found = network.snapshot(Default::default(), None).unwrap();
            if found.0.records.items().len() == 3 {
                break found;
            }
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        let mut source = label("192.0.2.0/24");
        source.pin.expires = WallTime::from_unix_nanos(page.wall.as_unix_nanos() + 1);
        let mut asked = Vec::new();
        let lookup = |peer: IpAddr| {
            asked.push(peer);
            Ok::<_, SourceError>(match peer.to_string().as_str() {
                "192.0.2.7" => describe(peer, &source),
                _ => None,
            })
        };
        join(&mut page, &mut permit, lookup).unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(page.context.as_ref().unwrap().items().len(), 1);
        assert!(page.valid());
        assert!(permit.while_current(|| ()).is_none(), "expired label");
        let failed = join(&mut page, &mut permit, |_| Err(SourceError::Expired));
        assert_eq!(failed, Err(SourceError::Expired));
    }
}
