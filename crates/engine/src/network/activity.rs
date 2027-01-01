//! Informational activity for display: first contacts and regular intervals.
//! In memory only, for the current scope. Never an alert or a detector input.

use std::collections::VecDeque;

use syte_common::{
    ActivityKind, FileId, List, MonoTime, NETWORK_ACTIVITY_NS, NETWORK_PAGE_SIZE, NetworkActivity,
    ProcessKey, WallTime,
};

use super::windows::PERIODIC_MIN;
use super::{NetworkFinding, Signal, bump, canonical};

/// Rows kept for one process and kind.
const ROWS: usize = 8;

struct Group {
    process: ProcessKey,
    kind: ActivityKind,
    /// Newest first, never empty.
    rows: VecDeque<NetworkActivity>,
    omitted: u64,
    incomplete: bool,
}

/// At most 64 process and kind pairs of up to 8 rows each. A process with
/// many peers only displaces its own rows, counted in their `omitted`.
#[derive(Default)]
pub struct ActivityLog {
    // Most recently updated first.
    groups: VecDeque<Group>,
    losses: u64,
}

impl ActivityLog {
    /// Keep a transient finding. `false` means that it is not activity and
    /// belongs to the alert path. `executable` is the verified image of the
    /// observed record, never a later one.
    pub fn push(
        &mut self,
        finding: &NetworkFinding,
        executable: Option<FileId>,
        now: MonoTime,
        wall: WallTime,
    ) -> bool {
        if !finding.transient() {
            return false;
        }
        self.expire(now);
        let kept = finding.current(now, wall) && self.keep(finding, executable, now);
        if !kept {
            bump(&mut self.losses);
        }
        true
    }

    fn keep(
        &mut self,
        finding: &NetworkFinding,
        executable: Option<FileId>,
        now: MonoTime,
    ) -> bool {
        let ev = finding.evidence();
        let Some(process) = ev.process else {
            return false;
        };
        let periodic = match finding.signal() {
            Signal::PeerLimit => {
                let group = self.group(process, ActivityKind::FirstPeer);
                return group.is_some_and(|i| {
                    self.groups[i].incomplete = true;
                    true
                });
            }
            Signal::Periodic {
                start,
                interval_ns,
                samples,
            } => Some((*start, *interval_ns, *samples)),
            _ => None,
        };
        let (Some(netns), Some(connection)) = (ev.netns, &ev.connection) else {
            return false;
        };
        let Some(peer) = connection.remote.map(canonical) else {
            return false;
        };
        let row = NetworkActivity {
            kind: if periodic.is_some() {
                ActivityKind::Periodic
            } else {
                ActivityKind::FirstPeer
            },
            at: ev.at,
            wall: ev.wall,
            process,
            executable,
            netns,
            protocol: connection.protocol.clone(),
            peer,
            peer_source: ev.peer_source,
            started: periodic.map(|p| p.0),
            interval_ns: periodic.map(|p| p.1),
            samples: periodic.map(|p| p.2),
            omitted: 0,
            incomplete: false,
        };
        if !row.valid_at(now) {
            return false;
        }
        self.insert(row);
        true
    }

    fn group(&self, process: ProcessKey, kind: ActivityKind) -> Option<usize> {
        self.groups
            .iter()
            .position(|g| (g.process, g.kind) == (process, kind))
    }

    fn insert(&mut self, row: NetworkActivity) {
        let existing = self
            .group(row.process, row.kind)
            .and_then(|i| self.groups.remove(i));
        let mut group = existing.unwrap_or_else(|| Group {
            process: row.process,
            kind: row.kind,
            rows: VecDeque::new(),
            omitted: 0,
            incomplete: false,
        });
        let first = row.kind == ActivityKind::FirstPeer;
        let same = |old: &NetworkActivity| {
            (old.netns, old.executable, &old.protocol) == (row.netns, row.executable, &row.protocol)
                && if first {
                    old.peer.ip() == row.peer.ip()
                } else {
                    old.peer == row.peer
                }
        };
        // A run is counted when it is displaced, not again on each operation.
        let continued = row.samples.is_some_and(|n| n > PERIODIC_MIN);
        if let Some(i) = group.rows.iter().position(same) {
            // The detector forgot this peer, but the earlier contact is here.
            if !first {
                group.rows.remove(i);
                group.rows.push_front(row);
            }
        } else if !continued || group.rows.len() < ROWS {
            if continued {
                group.omitted = group.omitted.saturating_sub(1);
            }
            group.rows.push_front(row);
            if group.rows.len() > ROWS {
                group.rows.pop_back();
                bump(&mut group.omitted);
            }
        }
        self.groups.push_front(group);
        if self.groups.len() > NETWORK_PAGE_SIZE {
            self.evict();
        }
    }

    fn evict(&mut self) {
        if let Some(group) = self.groups.pop_back() {
            let rows = u64::try_from(group.rows.len()).unwrap_or(u64::MAX);
            self.losses = self
                .losses
                .saturating_add(rows)
                .saturating_add(group.omitted);
        }
    }

    fn expire(&mut self, now: MonoTime) {
        for group in &mut self.groups {
            group.rows.retain(|row| live(row, now));
        }
        self.groups.retain(|group| !group.rows.is_empty());
    }

    /// Newest first. Every process keeps at least its newest row, and what
    /// does not fit is part of its `omitted`.
    pub fn snapshot(&self, now: MonoTime) -> List<NetworkActivity, NETWORK_PAGE_SIZE> {
        let groups: Vec<Vec<_>> = self
            .groups
            .iter()
            .map(|g| g.rows.iter().filter(|row| live(row, now)).collect())
            .collect();
        let mut taken = vec![0; groups.len()];
        let mut left = NETWORK_PAGE_SIZE;
        for depth in 0..ROWS {
            for (rows, taken) in groups.iter().zip(&mut taken) {
                if left != 0 && depth < rows.len() {
                    *taken += 1;
                    left -= 1;
                }
            }
        }
        let mut shown = Vec::with_capacity(NETWORK_PAGE_SIZE - left);
        for ((group, rows), taken) in self.groups.iter().zip(&groups).zip(taken) {
            let hidden = u64::try_from(rows.len() - taken).unwrap_or(u64::MAX);
            shown.extend(rows.iter().take(taken).map(|row| NetworkActivity {
                omitted: group.omitted.saturating_add(hidden),
                incomplete: group.incomplete,
                ..(*row).clone()
            }));
        }
        shown.sort_by_key(|row| std::cmp::Reverse(row.at));
        List::from_items(shown)
    }

    /// Forget everything, including the losses, on any change of scope.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Entries lost to other processes or refused, in this scope.
    pub fn losses(&self) -> u64 {
        self.losses
    }
}

fn live(row: &NetworkActivity, now: MonoTime) -> bool {
    now.as_nanos()
        .checked_sub(row.at.as_nanos())
        .is_some_and(|age| age < NETWORK_ACTIVITY_NS)
}
