# Incidents

Code: `crates/engine/src/incident/`
(grouping, lifecycle, severity, limits), `crates/store/src/incidents.rs`
(storage, alert links, catch-up). Earlier context: DETECTION.md (alert
model), ALLOWLISTS.md (section 5), OVERVIEW.md (local storage).

## 1. What an incident is

An incident is a group of alerts that belong to one activity: the same
process tree, or the same login session. It has its own id, a severity
that follows its alerts, a time span (first and last seen) and a state
(open or closed with a reason). Grouping does not change member alerts.
Use `syte-ctl incidents list` for one page in change order and
`syte-ctl incidents show <id>` for the member alert ids in store order.
Use `syte-ctl alerts show <alert-id>` for evidence and retained cited events.

- Id: the key of the `alert.raise` event of the alert that opened the
  incident (`IncidentId`). It is unique across agent restarts, as alert
  keys are, and needs no counter of its own.
- The tracker assigns each stored non-health alert to one incident,
  including alerts the desktop displays as Activity. Health alerts belong
  to none (section 7).
- The agent commits the alert and attempts publication before grouping it.
  A stream loss need not mean storage failed. The incident link may be
  missing until a retry or startup recovery (section 6).

## 2. Grouping keys

Both keys come from the alert itself, not from a live process tree: the
process chain in `evidence.processes` (oldest first, ending with the
alert's process) and the process snapshots in it. If the chain does not
end with the `alert.raise` event's `proc`, the tracker appends that process
when present.

- **Process tree**: an incident holds the processes of its alerts (the
  last entry of each alert's chain). A new alert's tree matches an open
  incident when its chain contains one of those processes: the alert's
  process is one of them or a descendant of one. Processes are compared
  by process key (pid and start time), never by pid, so a reused pid never
  joins the old process's incident.
- **Login session**: the session leader of the alert's process, by process
  key. The alert process's snapshot names the kernel session id; the
  leader is the chain entry whose pid is that id and whose own snapshot
  has the same session id. The key exists only for a login session: the
  leader's snapshot has a tty or a login address. Daemons and services
  (each in a session without either, or in init's session) have no
  session key, so unrelated services never group by session.

Precedence: process tree first, then session.

1. Tree: walk the chain from the alert's process up; the first process
   held by an open incident decides. So an alert joins the incident of
   its nearest alerted ancestor.
2. Session: otherwise the open incident that holds the alert's session
   key.
3. Otherwise the alert opens a new incident.

A joining alert adds its process and its session key to the incident;
a key already held by another open incident stays with that one.
Incidents never merge: an alert that matches two incidents joins one by
the order above.

Consequences, stated so they are not surprises:

- A parent's alert after its child's does not join the child's incident
  by tree (the child is not in the parent's chain); it joins by session
  when both are in one login session.
- An alert on a process makes its whole subtree part of the incident while
  the incident is open. An alert on a process near the root (`sshd` for
  a login) therefore groups that login's activity, which is intended; the
  idle time, the span and the alert cap (section 5) bound how much one
  incident can collect.

### 2.1 Missing and truncated evidence

Evidence is hostile input: it comes from the monitored system and can be
cut.

| Evidence | Effect |
|---|---|
| Chain truncated (more than 16 processes, including the actor) | only the newest 16 remain in evidence; a cut ancestor cannot match, but a retained process or session still can |
| Chain empty, `proc` present | the chain is that one process |
| No process at all (a scan without an event) | no tree key and no session key: the alert opens an incident of its own that no other alert can join by tree or session |
| No snapshot, no session id, leader not in the chain, leader without tty and login address | no session key |

If neither key matches, the alert starts a new incident. A shared session
can group alerts without a known ancestor in common.

## 3. Lifecycle

- **Open**: an alert that matches no open incident opens one. Its first
  and last seen are the alert's; its root is the alert's process; its
  session key the alert's.
- **Grow**: an alert that joins, or a repeat of a member alert (a dedupe
  update), moves the incident's last seen to the newest of the alert's
  times and its activity time forward. A repeat retains the first match's
  evidence and severity. It adds no member, grouping key or distinct rule.
  A join can raise the severity (section 4).
- **Close**: an open incident closes, and nothing joins it afterwards,
  when
  - `idle`: no member alert was raised or repeated for
    `INCIDENT_IDLE` (30 minutes);
  - `span`: it was opened `INCIDENT_SPAN_MAX` (24 hours) ago, active or
    not;
  - `full`: it holds `INCIDENT_ALERTS_MAX` (64) alerts and another alert
    would join; that alert opens a new incident in its place;
  - `overflow`: it was opened while `INCIDENTS_OPEN_MAX` incidents were
    open (section 5); it is closed at once;
  - `restart`: the agent restarted. The tracker is in memory; on start the
    agent closes every incident the store still has open
    (`Store::close_open_incidents`), since nothing can join them any more.
  - `recovered`: an incident the agent made on start for an alert that
    had lost its incident (section 6); closed at once.

Times: idle and span are measured on the monotonic clock of the alert
events (`ts_mono_ns`, and a repeat's newest match), like the dedupe
window, so a wall clock step neither keeps an incident open nor closes it.
First and last seen are wall clock, for display. The tracker reads no
clock: it closes expired incidents when the next alert or repeat arrives,
or when the agent calls `Incidents::expire` with its own clock (for
example once a minute). The close time is the wall time of that call. A
repeat of an alert whose incident is closed changes no incident.

## 4. Severity

- An incident's severity is never below the highest severity of its
  alerts.
- Escalation: when its alerts come from `INCIDENT_ESCALATION_RULES` (3)
  distinct rules of at least `low` severity, the incident is one level
  above its highest alert, but never above `high` by escalation alone. A
  `critical` alert makes it `critical`. Activity is a display distinction:
  a `low` first-seen `LNX-EXEC-0009` counts toward the three rules; an
  `info` alert such as `fim:content-changed` can join but does not count.
- Severity never goes down while the incident exists, and alerts keep
  their own severity.

The store holds the incident's severity and updates it when it rises
(section 6); this is the severity update the alert model does not have.

## 5. Limits

| Limit | Value | At the limit |
|---|---|---|
| Open incidents tracked | `INCIDENTS_OPEN_MAX` 256 | expired incidents are closed first; if all are live, the alert opens an incident that is closed at once with reason `overflow` and counted |
| Alerts per incident | `INCIDENT_ALERTS_MAX` 64 | the next alert that would join closes the incident (`full`) and opens a new one |
| Idle time | `INCIDENT_IDLE` 30 min | closed (`idle`) |
| Span | `INCIDENT_SPAN_MAX` 24 h | closed (`span`) |
| Rules counted for escalation | `INCIDENT_ESCALATION_RULES` 3 per incident | further rules are not stored |

Each open incident holds at most 64 alert keys, 64 process keys and 64
session keys, so the tracker holds at most 16384 of each, about 4 MiB
with the maps. Every map is bounded by those numbers; nothing grows with
the input.

At every limit the alert still opens an incident of its own: an attacker
who floods distinct trees or sessions fills the table and makes new
activity group less (each alert its own incident) until the flood's
incidents go idle, but cannot hide an alert, lower a severity or move an
alert into another activity's incident. The counters show it: opened,
joined, closed and overflow.

## 6. Storage and catch-up

Tables `incidents` and `incident_alerts` (`crates/store/SCHEMA.md`),
created by migration 4. API in `crates/store/src/incidents.rs`:

- `record_incident(&IncidentRecord, alert)`: one transaction that inserts
  the incident if the store lacks it, merges the state (severity and last
  seen only rise, first seen only falls, root and session stay as first
  written, a close is final) and links `alert` to it. It takes the next
  change position only if something changed, so a retried call is
  harmless. Each change carries the whole incident state but only its
  own alert link, if any.
- `recover_unlinked_alerts(at, max)`: one transaction that gives up to
  `max` stored non-health alerts without a link, oldest first, an
  incident: the one the alert opened (same id) if it is stored, else
  one of its own (its severity, first and last seen and process, no
  session) closed at `at` with reason `recovered`. Which incident an
  alert joined is not stored anywhere but in the lost link, so like
  every other gap (section 2.1) it splits, never merges.
- `close_open_incidents(at)`: closes every open incident with reason
  `restart`.
- `get_incident(id)` and `list_incident_changes(after, limit)`: the
  incident with its member alert keys in store order.

Catch-up: alert and incident writes share `alert_change_counter`. Page the
lists separately from the same starting `ChangeSeq`. Each returns the latest
state of retained records changed after it. Linking a new alert advances
the incident's position; removing a link does not report a deletion or take
a position. Read the incident again for current membership.

The agent's [retention policy](../../crates/store/README.md#retention)
protects unacknowledged alerts, including reopened ones. Age pruning also
spares members of open incidents. Size pressure can remove acknowledged
members even from an open incident, leaving it empty. Removing the last
member of a closed incident also removes the incident. Removals to admit
an alert or repeat commit with that write or roll back with it.

The agent's `alerts` thread, the store's only owner, drives it (P1.6.5,
`crates/agent/src/alerts.rs` module docs):

- On start, before it takes a request: `recover_unlinked_alerts` with
  the wall time, at most 4096 alerts per start
  (relinks are logged; `alerts.incidents_restart_split` counts separate
  recovered incidents and `alerts.incidents_restart_unlinked` counts
  alerts left for another start), then `close_open_incidents`
  (`alerts.incidents_restart_closed`). A failure of either is counted
  (`alerts.incidents_restart_failed`) and logged, and alerts are stored
  all the same. An alert committed right before a crash, without its
  incident write, is recovered this way.
- After `store_alert_bounded` commits a raised alert:
  `Incidents::raised(&stamped_event)`, then `record_incident` for each
  change it returns, with the linked alert where it names one.
- After `update_alert_bounded` applies an `AlertUpdate` (an `Update`
  outcome or the update `bind` returned): `Incidents::repeated(&update)`,
  then the same.
- `Suppressed` and `Merged` outcomes reach no incident: an allowlisted
  match is not stored, and a merged repeat arrives later as an update.
  Neither does a failed or refused write, or a stale update.
- While an incident is open: `Incidents::expire` on the health clock
  (`CLOCK_BOOTTIME`, the clock of `ts_mono_ns`) every minute
  (`INCIDENT_CHECK`), idle or busy: a due check runs before the next
  queued request is taken. With no open incident or pending incident write
  there is no incident timer. The wait stops during suspend but the health
  clock does not. After resume, overdue incidents close at the next check
  with that check's wall time.
- A failed `record_incident` does not undo the alert. The worker counts
  failed attempts (`alerts.incidents_record_failed`) and retries in order
  on the next change or minute check, even with no open incidents. The
  first retryable failure stops writes for that batch. Before appending
  to a full queue (256 changes), the worker drains it in order unless
  already blocked. Only a full, blocked queue forces the worker to
  evict the oldest change. Each change gets at most 256
  retries and expires after 300 s on `CLOCK_BOOTTIME`. A missing alert is
  final. Discarded changes, including those left after a final shutdown
  attempt, count in `alerts.incidents_record_lost` and delivery `losses`.
  A successful incident retry does not verify alert delivery. Startup can
  repair links only for retained alerts; a lost close can become `restart`,
  losing the original reason and time.
- `syte-ctl status` shows the tracker's counters
  (`alerts.incidents_opened`, `_joined`, `_closed`, `_overflow`), the
  open incidents (`alerts.incidents_open`), writes
  (`alerts.incidents_recorded`) and the start's recovery counters
  above.

## 7. Health alerts

Alerts with a rule id starting with `agent:` (RULES.md 8.5) join no
incident and open none. They are about the agent, not about activity on
the host: grouping a queue loss with the process that happened to alert
next would be wrong, and an agent alert must not raise an incident's
severity. They stay visible as alerts.

## 8. Relation to later tasks

- Risk score per process tree (P6.6.1) can read an incident's alerts and
  root; nothing here scores.
- The planned desktop incident timeline would show member alerts and
  their cited events. `syte-session` uses unacknowledged `high` and
  `critical` **alerts** for notifications.
  Incident escalation alone does not trigger a notification.

## 9. Current grouping defaults

- `INCIDENT_IDLE` 30 minutes, `INCIDENT_SPAN_MAX` 24 hours: how long a
  quiet incident stays open, and the longest one.
- `INCIDENTS_OPEN_MAX` 256 and `INCIDENT_ALERTS_MAX` 64.
- Escalation: one level at 3 distinct rules of at least `low`, capped at
  `high`.
- Health alerts in no incident (section 7).
- A login session needs a tty or a login address; graphical sessions
  without either group by process tree only.
