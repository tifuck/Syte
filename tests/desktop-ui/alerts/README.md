# Isolated alert detail cases

For browser QA only, append this extension to the [shared fixture](../README.md)
before the shell starts. Notifications here mean the in-window bell, not the
login helper or tray. Keep all extra assets and output outside the worktree.
From the repository root:

```sh
out=$(mktemp -d)
mkdir -p "$out/tests/desktop-ui" "$out/crates/desktop"
cp -R crates/desktop/ui "$out/crates/desktop/"
cp tests/desktop-ui/assemble.sh "$out/tests/desktop-ui/"
cat tests/desktop-ui/fixture.js tests/desktop-ui/alerts/fixture.js > "$out/tests/desktop-ui/fixture.js"
sh "$out/tests/desktop-ui/assemble.sh" --fixture > "$out/alerts.html"
```

## Alert delivery and exact IDs

Open `alerts.html?case=alert-delivery` in a fresh, visible tab. Wait for the
first Overview process read, then run `await window.checkActivity()` once.
It drives the Alerts screen and Ctrl+K with synthetic replies. Repeat at
1280×800, 900×600 and 450×300. This does not test real writes or pruning.

- Start with 401 Activity records followed by 257 alerts. Four full passive
  pages create no badge. Reject a repeated cursor and an interrupted page;
  reconnect on the same run from the last accepted cursor. The loaded window
  ends with 200 alerts, a truncation notice and no Record 402.
- Ctrl+K must look up Record 402 by its exact canonical ID: the previous
  boot's full lowercase hyphenated UUID, `/` and `18446744073709551615`
  (maximum unsigned 64-bit decimal). Reject uppercase, leading zeroes,
  overflow, whitespace and extra components before sending a lookup. Never
  use a cursor as an ID. Show the outside-list warning, no acknowledgement
  control and no change to the list or range. Escape returns focus to a row.
- **Not found** may mean pruning only after confirming the same agent run.
  A refusal is **Read unavailable**; oversized detail is **Response too large**
  without a retry. Reject mismatched IDs, late replies, a different host or
  a restart during lookup. A retained alert can predate the current boot.
- On oversized list replies retry at the same cursor with limits 100, 25, 6, 1.
  Keep a full reduced page partial. Report an unreadable single record without
  skipping or automatically retrying it. Explicit refresh retries the blocked
  record. When config is denied, accept a page only if a second status read
  confirms the same run. Reset the window on host or boot change or uptime
  rollback.
- After cursor refusal, Ctrl+K **Read alerts from start** must request the
  earliest retained changes without a cursor. A five-page loop must stall
  even after repeated cursors leave the recent window and on manual retry.
- Check exact delivery counters and scan totals, rejection of malformed or
  oversized coverage replies and a stale configuration generation.

## First-seen activity regression

Open each local file below in a fresh page, wait for Overview to finish its
first process read, then run `await window.checkActivity()` once in browser
automation or the console. It throws on failure. Repeat at 1280×800, 900×600
and 450×300. The check ends back on Activity; run `await window.checkPagination()`
there to exercise keyboard paging. Reload before other checks.

- `alerts.html?case=activity`: 31 distinct, open first-seen executable paths.
  No badge, attention, notifications or review rows. All, Open and Acknowledged
  show zero; Activity shows all 31.
- `alerts.html?case=activity-mixed`: 31 activity records (one acknowledged,
  one informational) plus 10 alerts, 9 open or reopened. The latter include
  severity overrides, a different rule with the same ID prefix, wrong category
  or confidence, unknown severity and truncated fields. Check Overview and
  All show 10 alerts, Open and notifications 9, Acknowledged 1.

In both cases Last hour leaves 30 activity records and zero alerts. Back on
Last 24 hours, tab to Activity and open the newest row. Check Process lineage,
Raw event (ID 41, `/opt/example/worker-41`) and focus return to that record.

For `alerts.html?case=activity-retention`, run the same `await window.checkActivity()`
from a fresh Overview. Two older alerts (open and acknowledged) precede 205
first-seen paths. The first read stops on the mixed page. One click on
**Load newer alerts** reads the full activity page and the short final page.
Both alerts must survive alongside the newest 198 paths, with a truncation
notice and a badge of 1. Last hour shows only 60 paths and no badge.

## Activity backlog and outbound indicator

Open each case on a fresh Overview, wait for the first process read, then run
`await window.checkActivity()` once. The check makes any required clicks and
checks the 100-row requests and their cursors. Each full passive page mixes
first-seen paths and informational file changes.

- `alerts.html?case=activity-backlog`: the initial load reads two passive
  pages and one urgent alert. Overview shows the alert and a badge of 1.
- `alerts.html?case=activity-cap`: stop after four passive pages, retaining
  200 records. Only **Load newer alerts** brings in the urgent alert.
- `alerts.html?case=activity-error`: the second read fails once with Agent
  busy. Check the partial-history notice and 100 retained records. **Load
  newer alerts** retries from the same cursor and clears the warning.
- `alerts.html?case=activity-cycle`: page three repeats page one's cursor.
  Reject the whole page and retry from page two's cursor on the next click.
- `alerts.html?case=activity-refresh`: keep this tab visible. After two
  activity records load, the first read on refresh fails with Agent busy.
  The check advances the next scheduled refresh without waiting a minute.
  Only that refresh retries the last cursor and finds the urgent alert.
- `alerts.html?case=indicator-outbound`: the same high-severity alert alone.

Each check opens the `LNX-C2-0001` alert. The queue, Summary and Timeline
must show an outbound TCP attempt to `203.0.113.24:443`, not a successful
connection. The cited `net.connect` does not show whether the peer answered.

Repeat with `alerts.html?case=indicator-mismatch`. The cited peer differs
from the alert. Detail must say **IP indicator match** without labeling an
attempted destination or a connection attempt.

## Network findings

Run `await window.checkActivity()` from a fresh Overview in each case. The
checks use the Alerts supplement alone. Neither listing nor opening an
alert should read Network. **Open Network** requests one synthetic, empty
page and opens History for socket findings or DNS for questions. Neither
view implies that the triggering record is still available.

- `alerts.html?case=network-findings`: a listed DNS question with unknown
  requester, listed UDP send using a connected socket, unusual sent bytes
  with two cited events returned in reverse order, unattributed TCP counter
  changes and a burst of outbound attempts. Verify the peer, not the matched
  prefix; the resolver is not the listed domain. The file open does not
  establish theft and a TCP attempt does not establish contact.
- `alerts.html?case=network-gaps`: truncated resolver, UDP receive, missing
  execution citation (wrong host), missing connection despite a match key
  and unusual DNS labels. Check unavailable evidence, original citation IDs,
  remaining file context and no inferred peer, tunnel or visit.

## File evidence

From a fresh Overview at `alerts.html?case=activity-files`, run
`await window.checkActivity()`. Only the informational integrity change is
Activity. The higher severity change, truncated rule ID, IOC and YARA matches
stay in review. The check compares the previous and current digests, current
file ID, and cited file actor with an exact start time. A missing actor or
PID alone must read as unknown.

## Two-event rules

From a fresh Overview at `alerts.html?case=chain-rules`, run
`await window.checkActivity()`. The check opens a shared-memory execution and
outbound TCP attempt, a temporary executable and systemd rename, a cron file
close with missing execution, a reused PID and a legacy alert. Replies return
sources in reverse order. Check the cited order, 1250 ms monotonic interval
(despite a one-second wall interval), literal markup and escaped direction
control, exact process lifetime, and each available Raw event. Neither the
missing event nor PID reuse should produce a same-process conclusion.
The interval is between observations. A delayed file report can cross an
exec; it identifies neither the writer nor when the change occurred. Events
can be missed on exit, and an unpaired rename can appear as `file.create`.
A destination outside the excluded ranges can still be on this host, and a
connection attempt does not establish contact.

Repeat with `alerts.html?case=chain-identities`. Only the complete pair of
absolute hex paths should show the interval. A mismatched alert process key,
wrong-host citation, truncated executable or missing file ID must not. The
wrong-host event must also be absent from Raw event.
At 450×300, check the long executable and target wrap without horizontal
scrolling. Repeat `activity` and `activity-files` above on fresh pages.

From a fresh Overview with `chain-fileless`, run `await window.checkActivity()`.
These synthetic citations test display, not live detection. The corresponding
[VM scenario](../../scenarios/README.md#lnx-c2-0003-t1071) is a negative control.
The queue does not infer a chain. Detail links a memfd and a deleted image
without a path to their respective TCP attempts at exactly 60 seconds. A
memfd-like name without the marker does not qualify. Check guidance for a
system profile rename and a user SSH authorization file creation without a
known actor. Repeat with `chain-fileless-gaps`: no link for a missing ID,
truncated marker, different peer, reused PID or one nanosecond over 60 seconds.

## Alert detail and acknowledgement

Open `alerts.html?case=chain` locally, choose Alerts and open the first row.
On short windows expand **ID & review** for the full identifier, time, copy
action and unavailable-helper explanation. Check the **Fixture**
label. These are synthetic browser cases, not installed-window evidence.

- `chain`: the first alert is high and reopened. Check the five lineage nodes,
  separate target, TCP peer and two files. Inspect each, including the first file's
  hash. Check the same details without the graph via Process tree. Timeline
  should show three cited events, first and last match, and truncated audit
  history in store order (acknowledge before reopen despite the clock change).
  Raw event offers four JSON documents. Copy ID should copy the full boot ID
  and `/15`, or select that text with manual instructions if copying is denied.
- `chain-long`: truncated lineage, long path with literal markup, Unicode,
  hex argument and many related nodes. Check graph scroll, keyboard reach,
  full inspector wrapping and truncation notes. In the title, file inspector,
  Timeline path and Raw event JSON, check for visible `\u0000`, `\u001b`,
  `\u007f`, `\u0085`, `\u061c`, `\u200e`, `\u200f`, `\u2028` through
  `\u202e` and `\u2066` through `\u2069`, not invisible controls.
- `chain-gap`: no lineage, target, files or connections. The three cited events
  are unavailable; only the alert itself can be inspected in Raw event.
- `chain-change`: the detail read is newer than the list and acknowledged.
  Check the warning and operator identity. Reloading repeats the simulated race.
- `chain-refresh`: open Alerts once. Timeline reports #10 unavailable (wrong
  host). Neither #10 nor uncited #19 is offered in Raw event. Select #11,
  then use the shell refresh button, not a page reload. #11 must stay selected
  despite swapped citation order. Refresh again: a different boot now supplies
  #11. Expect a missing-event notice and no JSON until choosing a record.
  Confirm selecting the new #11 shows its new boot ID. Switching alerts resets
  the selection to the new alert itself.
- `chain-midnight`: use Last 24 hours. The header shows 2026-01-10 00:00:09.000 UTC.
  Summary must date all three citations and First match **2026-01-09**.
  Timeline shows both dates explicitly.

Acknowledgement cases stand in for the native `ack` channel with fixed state
sequences (no bus, polkit or agent write; select Alerts, first alert):
`ack` (checking, confirming, authorizing, committing, acknowledged; list and
detail then show it acknowledged at a new cursor), `ack-cancelled`,
`ack-denied`, `ack-stale`, `ack-unknown`, `ack-unavailable` (probe reports
no helper: disabled and explained) and `ack-pending` (stays authorizing;
select another alert and check `window.ackLog` holds a `cancel` and the new
detail shows no late state). Without these cases the button explains that the
installed client is needed. Check repeated clicks send one `start`, Cancel
disappears at committing, and the status text names every state.

Also run the shared cases for filtering, paging, missing records and failed reads.
At 1280×800, 900×600 and 450×300 check keyboard row browsing, Enter, Tab,
Left/Right, Home/End, narrow Back to alerts, Ctrl+K selection and refresh.
