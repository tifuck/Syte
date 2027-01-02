//! Correlate a measured pattern with independent, still attributable evidence.
//! No list entries or profile data are carried forward to the next operation.

use syte_common::{
    Confidence, EventKind, Fileless, MonoTime, NetActor, PeerSource, Protocol, Severity,
};

use super::{ListEvidence, NetworkEvidence, NetworkFinding, PriorProfile, Signal};

/// The live observation underlying a corroborated audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pattern {
    /// Repeated outbound operations, not proof of a successful connection.
    Beacon {
        /// First operation of this run.
        start: MonoTime,
        /// Observed reference interval in nanoseconds.
        interval_ns: u64,
        /// Operations in the run so far.
        samples: u32,
    },
    /// Eight first-seen addresses in under one minute.
    FanOut {
        /// First operation of this burst.
        start: MonoTime,
    },
    /// A change in outbound service after a stable baseline.
    UnexpectedService {
        /// First observation of the baseline.
        start: MonoTime,
        /// Prior observations.
        count: u32,
    },
    /// Successful caller operations to or from one endpoint in a minute.
    Movement {
        /// First measured operation in the sum.
        start: MonoTime,
        /// Sent bytes if true; received otherwise.
        upload: bool,
        /// Sum when the floor and corroboration requirements are both met.
        bytes: u64,
    },
    /// Ten distinct long mixed labels under a common parent in a minute.
    DnsTunnel {
        /// First observed question.
        start: MonoTime,
    },
    /// Ten distinct mixed prefixes directly below one suffix in a minute.
    GeneratedDomains {
        /// First observed question.
        start: MonoTime,
    },
}

/// Why this pattern warrants review. Novelty and volume comparisons share a
/// single source and never count as multiple independent witnesses.
#[derive(Debug, PartialEq, Eq)]
pub struct Corroboration {
    /// Approved match on this operation, not a remembered association.
    pub listed: Option<ListEvidence>,
    /// A cited exec with both image identity and observed fileless mechanism.
    pub fileless: Option<Fileless>,
    /// A cited sensitive open preceding the trigger (all bytes for a send).
    pub sensitive: bool,
    /// Samples behind any comparison below; zero when none contributed.
    pub samples: u32,
    /// Peer absent from the supplied profile, not necessarily a first visit.
    pub new_peer: bool,
    /// Service absent from the supplied profile.
    pub new_service: bool,
    /// Prior measured peak exceeded at least eightfold, in this direction.
    pub peak: Option<u64>,
}

impl Corroboration {
    pub(super) fn assess(
        pattern: Pattern,
        ev: &NetworkEvidence,
        findings: &[NetworkFinding],
        prior: Option<PriorProfile>,
    ) -> Option<Self> {
        if ev.actor != NetActor::Caller || ev.process.is_none() || ev.netns.is_none() {
            return None;
        }
        if let Some(c) = &ev.connection
            && (c.remote?.ip().to_canonical().is_loopback()
                || (c.protocol == Protocol::Udp && ev.peer_source != Some(PeerSource::Message)))
        {
            return None;
        }
        let listed = findings.iter().find_map(|f| match f.signal() {
            Signal::ListedPeer(list) | Signal::ListedDomain(list) => Some(list.clone()),
            _ => None,
        });
        let fileless = ev.citations.iter().find_map(|c| c.fileless);
        let sensitive = ev.citations.iter().any(|c| {
            c.kind == EventKind::FileSensitiveRead
                && c.file.is_some_and(|id| id.object() != 0)
                && match pattern {
                    Pattern::Movement { upload, start, .. } => upload && c.at < start,
                    _ => true,
                }
        });
        let new_peer = prior.is_some_and(|p| !p.peer_seen);
        let new_service = prior.is_some_and(|p| !p.service_seen);
        let peak = prior.and_then(|p| {
            let Pattern::Movement { upload, bytes, .. } = pattern else {
                return None;
            };
            let peak = if upload {
                p.typical_sent
            } else {
                p.typical_received
            }?;
            (peak > 0 && bytes / 8 >= peak).then_some(peak)
        });
        // A busy client can contact many new peers or poll on a new port.
        // Only measured bulk traffic to a new peer at >=8x its image's peak
        // can qualify on the profile comparison without a second live source.
        let profile_spike = new_peer && peak.is_some();
        if listed.is_none() && fileless.is_none() && !sensitive && !profile_spike {
            return None;
        }
        let samples = prior
            .filter(|_| new_peer || new_service || peak.is_some())
            .map_or(0, |p| p.samples);
        Some(Self {
            listed,
            fileless,
            sensitive,
            samples,
            new_peer,
            new_service,
            peak,
        })
    }

    fn live_sources(&self) -> u8 {
        u8::from(self.listed.is_some())
            + u8::from(self.fileless.is_some())
            + u8::from(self.sensitive)
    }

    pub(super) fn severity(&self) -> Severity {
        // The pattern is mandatory. A current approved indicator carries two
        // points, each other live source one, all profile differences one.
        if self.listed.is_some() || self.live_sources() + u8::from(self.samples != 0) >= 2 {
            Severity::High
        } else {
            Severity::Medium
        }
    }

    pub(super) fn confidence(&self) -> Confidence {
        if self.live_sources() >= 2 {
            Confidence::High
        } else {
            Confidence::Medium
        }
    }
}
