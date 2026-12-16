# Isolated Network and Files fixtures

Use the [shared fixture](../README.md) with the following test-only extension
included in its script hash. Assemble from the worktree root. Open the local
file without a server. The **Fixture** label must stay visible. Only `obs-`
cases replace `Desktop.observations()`; this exercises the presentation
contract, not the native bridge, its validation or the live agent.

```sh
out=$(mktemp -d)
(cd tests/desktop-ui && sed 's|"$here/fixture.js"|"$here/fixture.js" "$here/observations/fixture.js"|' assemble.sh | sh -s -- --fixture) > "$out/observations.html"
```

Append `?case=obs-full`, open Network or Files and wait for the results.
Run `window.checkObservations()` once on each fresh view via browser automation.
It throws on failure and changes filters. Repeat on both routes for `obs-key`,
`obs-expire`, `obs-stale`, `obs-boot`, `obs-socket-gap` and `obs-file-gap`;
run `obs-reused` on Network. Reload for manual captures.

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
- `obs-socket-gap` and `obs-file-gap`: only the affected list is partial and
  empty. The other retains 16 records and shows unrelated limits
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
- Network: expect 16 records, 8 TCP, 8 UDP, 4 TCP listeners and 7 peers. Two
  holders share `192.0.2.5:8080`. Check UDP with and without peer, IPv6 peer
  port zero on PID 508 and non-listening TCP without a peer on PID 515.
- Files: 16 process records, eight distinct file IDs. Group writable and
  Other writable each match two; Set-ID matches six. Compare octal and
  symbolic modes. Check PID 501's signed timestamp and largest-first order
  with adjacent decimal byte counts above JavaScript safe integer precision.
- `obs-reused`: PID 501 start differs by one nanosecond above 2^53. No
  executable, service or resource join on Network; the process link must not
  select PID 501 with another start. `obs-boot`: no rows or cross-boot links.
- `obs-partial`: expand both groups of gap counters. Expect 15 file records,
  16 sockets. `obs-truncated`: both lists cut, five files and six sockets,
  one holder without process details. `obs-stale`: old data flagged, no
  process link. `obs-long`: search PID 501 and 502; verify literal text,
  Unicode, truncation, hex, long IDs and out-of-range modification time.
- `obs-empty` vs `obs-gap-empty`: successful empty sample vs missing coverage
  with denied reads. `obs-malformed`, `obs-denied`, `obs-retry`: invalid data,
  access denied, busy then recovery on Retry. `obs-slow`: switch routes while
  reading; a late result must not overwrite the new screen. Also use shared
  connection and timeout cases and a build without the observations method.
