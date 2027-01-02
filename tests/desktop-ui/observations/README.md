# Isolated Network and Files fixtures

Use the [shared fixture](../README.md) with the following test-only extension
included in its script hash. Assemble from the worktree root. Open the local
file without a server. The **Fixture** label must stay visible. Only `obs-`
cases answer the `observations` channel request with `ctl observations
--json` bodies ([contract](../../../crates/ctl/README.md#process-observations)):
sockets carry one `connection` with combined `local` and optional `remote`
addresses. This exercises `Agent.observations` validation and both screens,
not the native bridge or a live agent.

```sh
out=$(mktemp -d)
(cd tests/desktop-ui && sed 's|"$here/fixture.js"|"$here/fixture.js" "$here/observations/fixture.js"|' assemble.sh | sh -s -- --fixture) > "$out/observations.html"
```

Append `?case=obs-full`, open Network or Files and wait for the results.
Run `window.checkObservations()` once on each fresh view via browser automation.
It throws on failure and changes filters. Repeat on both routes for `obs-key`,
`obs-expire`, `obs-stale`, `obs-boot`, `obs-socket-gap`, `obs-file-gap`,
`obs-partial`, `obs-incomplete`, `obs-aggregate`, `obs-empty`, `obs-gap-empty`, `obs-long`,
`obs-context` and `obs-context-missing`;
run `obs-reused`, `obs-tcp-states`, the recent activity, monitor coverage and
destination cases below on Network. Reload for manual captures.

## Traffic & history

Test the native argument vector and decoder separately from the browser:

```sh
cargo test --offline --locked -p syte-desktop bridge::tests::network_
```

The IPC name is `network.list`. The CLI command is `syte-ctl network
[--before <cursor>] --limit <1..64> --json`. Expect one bare NetworkPage
line, not an envelope. The browser fixture replaces the bridge, so it
cannot detect an incorrect CLI invocation. An older agent's `unknown_request`
uses the generic refusal exit 1 (**Read unavailable**); an unsupported CLI
command exits 2 (**Incompatible response**). Both should offer sampled holders.

```sh
out=$(mktemp -d)
sh tests/desktop-ui/assemble.sh --network > "$out/network.html"
```

Use an offline browser with UTC and en-US. For `?case=obs-dashboard`,
choose **Network** and run `await window.checkDashboard()` once the sample
appears. Repeat at 1280×800, 900×600 and 450×300. It checks source states
independently of a partial sample, open and reopened alert IDs, shared
sockets, distinct peer endpoints, measured interval rates, shortcuts, grouped
and raw pagination, keyboard focus and clearing hidden results. The holder
view must issue no `network.list` request before an explicit shortcut.

Open the file with
`?case=obs-network`, choose **Network**, wait for the sampled holders,
then run `await window.checkNetwork()` on a fresh document at 1280×800,
900×600 and 450×300. This supplement includes the older observation cases
above. The new case checks interval rates, missing directions, zero bytes,
exact large counts, unattributed counters, unknown UDP peers, binds, informational
activity with its three empty states, filters, earlier runs, opaque pagination, coverage, stale replies, DNS expiry, policy changes, disabled,
paused, refused and unsupported reads. It also checks sampled names against
boot, PID@start and image ID; skips nonmatching history pages; checks the
graph count; and follows exact references across alert and incident pages.
The simulated clock advances past a minute during Follow. The test checks
focus, renewal, individual record and peer expiry, hiding, late responses
and loss of access. It checks shortcut and manual tab selection across
refresh and reset on leaving the view. Host packet cases cover UDP off
with empty and populated groups, expiry and rejection of duplicate groups,
inconsistent loss state, disabled UDP, mismatched ICMP families and stale
windows. The local address context is synthetic, not a data
source. No bridge request contacts a real CLI or agent.

The same automated case checks scope totals, absent and empty lists,
large decimal IDs and counts, unassigned sources, process reuse and
filtering without combining totals across pages. For manual checks use
`?case=obs-network-totals`. Expand **Show 3 more groups** with Enter.
The next **History for caller** must select the earlier process lifetime
without linking the later one. Changing the traffic window must not
change the totals; selecting a direction must omit them.

For the separate interaction check, reload and tab to **Traffic & history**.
Press Enter. Check the paired bars and exact interval counts. Start **Follow
traffic**, wait for the next five-second foreground read, then stop. Tab from
Applications to Activity. Use the kind filter and **View process** with the
keyboard. Tab to History. Press Enter, tab to a record and expand with Enter.
The failed record initially links only to `TEST-5` via its cited event.
Check retained incidents twice: only the second batch confirms membership
in incident 7. Check retained alerts twice for an additional citation with
the largest unsigned 64-bit ID. On Older records there must be no current
process or loaded alert link. Check focus returns
to History. Open DNS and follow **View requester**. In Settings use **Check
network scope**. Only policy, gaps, check state, reason and age should appear,
not the name. Check scroll reach, focus and wrapping, including after a
resize, and watch for CSP errors or external requests. Installed WebKit,
assistive technology and live opt-in behavior still need guest verification.

## Recent activity

Run `window.checkObservations()` on Network for each case. At 450×300 and
1280×800, check that **IP checks** and **Recent activity** are visible
outside the sample details. Tab to **Recent activity**, open it with Enter and switch between
**TCP outcomes** and **UDP / DNS** with the keyboard. Tab to the records,
scroll to the end and press Escape. Check focus returns to the opener and
the holder selection is unchanged.

- `obs-activity`: check exact TCP connector lifetimes, times and close counters
  above 2^53, including a different start for holder PID 501. Only one failure
  is explicit. Compare the outgoing DNS question with the incoming zero-byte
  datagram. Filter changes must not read another sample. The check also sends
  truncated and oversized lists, malformed counts, hostile DNS text and raw
  payload fields to `Agent.observations`, then refreshes with only 64 new UDP
  observations. No old activity should remain.
- `obs-activity-missing`: no lists or counters. Missing activity and sensor
  availability are unknown, not zero or disabled.
- `obs-activity-off`: empty TCP list, inactive UDP and disabled DNS questions.
  Distinguish a reported empty list from an absent one.
- `obs-activity-truncated`: no socket holders; the independent lists still
  appear. Expect stale and partial sample notices. Truncated status counters
  cannot establish tracking availability or loss counts.

## UDP drop sources

On a fresh Network view for each case, wait for the socket rows and run
`await window.checkObservations()`. The helper opens **Recent activity**
and selects **UDP / DNS**. These three cases check the status report and
return before the TCP panel, clipping and clock checks:

- `obs-udp-generation`: matching generations show **UDP: degraded**, three
  drops (one kernel, two address recheck discards, zero other discards)
  and four failed statistics reads.
- `obs-udp-generation-conflict`: expect **Stale status**. UDP state, drop
  total, sources and failed reads are unknown.
- `obs-udp-generation-duplicate`: a repeated `config.reloads` keeps
  **UDP: degraded** and **dropped: 3** without a stale warning. Sources
  and failed reads are unknown.

The following cases check that TCP shows no UDP diagnostics and that the
UDP panel fits without horizontal clipping:

- `obs-udp-split`: three drops (one kernel, two address recheck discards,
  zero other discards). Four failed statistics reads are not packets.
- `obs-udp-saturated`: the sum saturates at `u64::MAX`. `obs-udp-legacy`:
  show the total alone, without inventing sources or failed reads.
- `obs-udp-duplicate` and `obs-udp-mismatch`: unknown sources, known total
  and failed reads. `obs-udp-stats`: only failed reads are unknown.
  `obs-udp-cut`: all three are unknown.

For this second group except `obs-udp-legacy`, the helper advances the
clock one minute. Expect stale status, unknown sources and unknown failed
reads.

## Monitor coverage

On a fresh Network view for each case, wait for the 42 socket rows and run
`await window.checkObservations()`. The check opens **Recent activity**.
Seven failed TCP connections are outcomes, not gaps: missed, lost and invalid
are all zero. Opening and switching views must not reread or replace holders.

- `obs-dns-live` and `obs-dns-disabled`: UDP active in both, DNS questions
  enabled and disabled respectively. `obs-dns-restart`: UDP active, DNS
  requested on but running off; expect **restart required**.
- `obs-dns-paused`: both paused, DNS requested and running on. One pause
  despite zero drops is not the same as disabling DNS.
- `obs-dns-legacy`: UDP inactive, DNS unknown, no inferred preferences.
  `obs-dns-duplicate`: UDP active but conflicting DNS checks mean unknown.
  `obs-dns-cut`: truncated checks leave UDP, DNS and TCP tracking unknown.
- `obs-flows-degraded` and `obs-flows-unavailable`: show degraded and
  unavailable TCP tracking respectively despite a positive gauge.
  `obs-flows-missing`, `obs-flows-duplicate` and `obs-flows-cut`: tracking
  stays unknown without a unique check in a complete list.

In each DNS case the helper advances the clock one minute. Expect **Stale
status**, unknown UDP and DNS states and no current requested settings.

## Sampled TCP states

- `obs-tcp-states`: check all thirteen `tcp_state` values in rows and details,
  including sockets with a peer. Search for `FIN wait 1` and `new_syn_recv`.
  Expect one established socket, three pending (SYN) sockets and two TCP
  listeners, one from an older sample. PID 515 has a peer but unknown TCP
  state. PID 516 is UDP, not a TCP state. The check also sends invalid
  state names, listener mismatches and a UDP socket with a TCP state.
- `obs-full`: no state field, so neither Established nor Pending (SYN)
  matches any holder. A holder does not establish traffic direction, bytes
  transferred, history or the outcome of a connection attempt.

## Process context

- `obs-context`: inspect PID 501 on both routes. Check the exact session
  leader key and network namespace ID beyond JavaScript's safe integer range.
  A host dpkg path match establishes neither file integrity nor ownership of
  the running executable or files in a container. No login or socket origin
  is implied. PIDs 502 and 503 show truncated text and hex without marking
  socket coverage partial. The dpkg checksum is unknown for PID 501, matches
  for 504 and differs for 505. Neither result is a trust verdict. The check
  also sends malformed replies to `Agent.observations` to test field bounds,
  non-boolean checksums, checksums without a package and unknown fields.
- `obs-context-missing`: PID 501 omits all new fields, like an older sample.
  PID 502 has only a namespace; PID 503 only a session leader. Missing fields
  must read **Not reported** or **Unknown** for the checksum. Network `obs-reused` must not borrow any
  of these facts from the other lifetime.

## Destination IP coverage

Run `window.checkObservations()` for each case. The same socket sample must
remain visible regardless of the rule content and sensor counters. Check that
**Check details** stays visible at 450×300 for loss, date, skipped-list and
truncation warnings.

- `obs-ip-zero`: no IP indicators, attached TCP hook. Open the summary for
  local list and reload instructions. A nonzero hash count does not help.
- `obs-ip-missing`: no content or hook counter. `obs-ip-incomplete`: other
  content but no IP count. Neither means zero.
- `obs-ip-loaded`: seven IP indicators with an attached hook. Check that the
  dialog distinguishes outbound attempts and reported inbound accepts
  from sampled sockets and listeners alone. It directs users to
  check the rule's effective mode. Manually try View rules; the shared
  fixture has no rules, so a loaded IP count alone cannot imply coverage.
  All date and loss counters here explicitly report zero.
- `obs-ip-loss`: check advisory generation dates on seven loaded local IP
  lists (three older than 30 UTC days, two future, one undated). Check
  separate TCP ring, unreadable and malformed counts, including a count
  above 2^53. Shared queue evictions and refusals cover all event types,
  not just TCP attempts. All loss counts are since agent startup.
- `obs-ip-dates`: the date concerns alone warrant a warning. `obs-ip-impossible`:
  six date concerns across five lists make the date breakdown unknown.
- `obs-ip-duplicate`: duplicate IP count, date, attachment and ring counters
  and missing undated and refusal counts. They are unknown; the unique
  malformed count remains visible. `obs-ip-truncated`: truncated content,
  quality and pipeline counters must not imply complete coverage or zero loss.
- `obs-ip-detached` and `obs-ip-absent`: a detached hook or missing sensor
  with zero recorded losses is not evidence that attempts were observed.
  `obs-ip-detached-loss` retains a historical ring loss after detachment.
- `obs-ip-conflict`, `obs-ip-invalid-built` and `obs-ip-duplicate-built`:
  an attached flag with a missing sensor, invalid build flag or repeated
  build flag must show **not reported**, not **attached**.
- `obs-ip-off`: attached hook and seven indicators but the global mode is off. A local override
  can still change a rule's effective mode.
- `obs-ip-limited`: no process sensor in this build, unreadable configuration
  and two skipped local lists of unspecified type. The check advances the clock
  one minute before opening the dialog. Expect stale status, unlike `obs-stale`
  where only the socket sample is old.

## Process selection contract

Both routes call `Desktop.go('processes', { pid, start_ns, boot_id })`. The
receiver gets `ctx.selected`: a numeric PID, an exact decimal string in ns
(never a JS number) and the observation sample's boot UUID. Check the UUID
against both `ctx.status.boot_id` and the new process snapshot before matching
PID and start together. Repeat across refreshes. A changed boot or missing
key means the selection is unavailable, not permission to show another row.
Same-tick reuse remains possible. The isolated fixture checks the sender;
repeat with the actual Processes receiver and a reboot between reads.

- `obs-key`: `501@9007199254740993` must match only the intended lifetime,
  not a longer PID, longer start or a service containing that string. Check
  the navigation payload and that a detached button cannot navigate.
- `obs-expire`: advance the fixture clock one minute before activating View
  process. Expect a stale warning, detail focus and Refresh, not navigation.
- `obs-incomplete`: only the overall incomplete flag is set. Expect **Partial
  sample** on both routes, not a claim of missing holders or executables.
  Trimming recent network activity alone can set this flag.
- `obs-socket-gap` and `obs-file-gap`: only the affected list is partial and
  empty. The other retains 42 records and shows unrelated limits
  separately. Process or optional-field counters are shared: they
  cannot distinguish a lost process from a missing field.

## Capture plan, not test results

Capture both routes at 1280×800, 900×600 and 450×300 CSS pixels (200% zoom).
Check page width, scroll reach, focus, contrast, wrapping, CSP and no network
activity. Keep captures outside this tree. Repeat native acceptance separately
using the [desktop design](../../../docs/design/DESKTOP-APP.md).

- `obs-full`: capture both lists and details, collapsed and expanded sample
  coverage, each sort option and filter, grouped and ungrouped results, a
  search by PID and service, no matches and Clear filters. Check search and
  sort survive Refresh. Tab to the selected row; arrows, Home and End switch
  rows. Enter or Space focuses details. Escape and Back to list return focus.
  View process should select the exact boot, PID and start on the Processes route.
- Network: expect eight application groups and 41 distinct sampled sockets.
  Expand a group, move to a holder with Down and return with Escape. In
  **All holders**, expect 42 records, 21 TCP, 21 UDP, 11 TCP listeners and 12 with
  a peer. Two holders share `192.0.2.5:8080` with one inode. Check UDP with
  and without peer (listening only without), IPv6 peer port zero on PID 508
  and non-listening TCP without a peer on PID 503.
- Files: 42 process records, eight distinct file IDs. Group writable matches
  six, Other writable five, Set-ID fifteen. Compare octal and
  symbolic modes. Check PID 501's signed timestamp and largest-first order
  with adjacent decimal byte counts above JavaScript safe integer precision.
- `obs-reused`: PID 501 start differs by one nanosecond above 2^53. No
  executable, service or resource join on Network; the process link must not
  select PID 501 with another start. `obs-boot`: no rows or cross-boot links.
- `obs-partial`: expand both groups of gap counters. Expect 41 file records,
  42 sockets. `obs-aggregate`: 42 offered of 512 eligible, partial on both
  routes. `obs-truncated`: cut lists, which ctl refuses; expect Invalid
  response, never a shorter list. `obs-stale`: old data flagged, no
  process link. `obs-long`: search PID 501 and 502; verify literal text,
  Unicode, truncation, hex, long IDs and out-of-range modification time.
- `obs-empty` vs `obs-gap-empty`: successful empty sample vs missing coverage
  with denied reads. `obs-malformed`, `obs-denied`, `obs-retry`: invalid data,
  access denied, busy then recovery on Retry. `obs-slow`: switch routes while
  reading; a late result must not overwrite the new screen. Also use shared
  connection and timeout cases and a build without the observations method.
