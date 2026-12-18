# Processes fixture and manual checks

Synthetic input only. Extend the [isolated assembler](../README.md) in memory
so the fixture remains outside the product and is included in the script hash.
Run from the worktree root. Open the resulting local file without a server.

```sh
out=$(mktemp -d)
(cd tests/desktop-ui && sed 's|"$here/fixture.js"|"$here/fixture.js" "$here/processes/fixture.js"|' assemble.sh | sh -s -- --fixture) > "$out/processes.html"
```

## Fixture assertions

For each case below and `hive`, `reuse`, `boot-change`, load a fresh file,
let Overview finish any process read, then select Processes. Wait for the
first inspector (boot warning for `boot-change`). Run
`await window.checkProcesses()` once from browser
automation. It throws on a mismatch. These checks interact with the screen;
reload before manual captures. For `evidence` choose **Last hour** on
Overview before opening Processes.

- `?case=boot-links`: a racing reboot must show the same stale state as
  `boot-change`. Refresh to a consistent boot. Both the retained request
  and an explicit old-boot link must be rejected while the shell stays
  Connected. A current-boot link selects PID 502.
- `?case=filtered`: switch to List, select Alerts, search `relay` and expect
  a hidden selection, not a substitute. Clear filters restores PID 501.
  With Alerts and `worker`, select PID 502. Refresh reverses rows, then
  omits 502, then returns it. Keep the mode, filters and 502 on reorder;
  after the gap show no pressed row or inspector actions until reselection.
- `?case=same-tick`: only `observed_ns` changes for PID 501. Clear the
  selection before showing details again. An exec may also cause this.
  Matching boot, PID and start tick alone cannot prove lifetime continuity;
  even identical observations can conceal reuse. Verify the warning and
  treat alert and relative links as possible matches, not action targets.
- `?case=alerts-loss`: a failed alerts read keeps the active Alerts filter
  unavailable, not silently broadened to All. Recovery restores the matches.
- `?case=evidence`: Processes hides the time control and considers all loaded
  alerts on this host and boot, including the older alert 3. Check truncation
  in both the chart and the inspector for alert 4, even without files or
  connections on that alert. Its last detection is 1 ns after alert 5's,
  even though 5 changed last. Click **Open latest alert** after the assertion
  and confirm it opens alert 4 (Repeated process observation).

## Manual capture matrix

Capture the following at 1280×800, 900×600 and 450×300 CSS pixels (200%
zoom on 900×600). Keep the Fixture label visible. Check for CSP errors,
page overflow, clipped focus, truncated identifiers without a readable
alternative, reading order and inspector scroll reach.

- `?case=hive`: select Processes. Expect 317 observed records in the paged
  List. Switch to Map to see six binary groups. No service, CPU, memory or active network state is provided.
  Capture Binary, UID and Parent; search `relay`, `pts/1`, `502@502`,
  an unmatched string and Clear filters. Check each chip, including six
  terminals, six parents and three process keys matching loaded alerts.
- In Map and List, Tab into the processes, use arrows, Home and End to
  browse; Enter or Space selects. Check pointer hover, click, selection,
  inspector and Find in map/list. Expand additional children. Follow a child
  then its parent. Check current selection, scroll and disclosures after
  refresh. With the query focused and part selected, call `Desktop.refresh()`
  from browser automation and check focus and both ends of the selection.
- For PID 501 expect three possible alert matches. Neither the other boot nor
  the different start tick should appear. Expand the evidence for Review local
  activity; file and connection text is historical, not live. Open that alert.
  `Desktop.go('processes', {pid: 502, start_ns: '502'})` should select the
  target; PID 603 is in the chain. Select another row, refresh and check
  that the original navigation request does not override the later selection.
- `?case=reuse`: on the first Processes read PID 501 is selected. Refresh.
  Expect a missing-process message. Select `new-lifetime`; the start changed
  by one nanosecond beyond JS safe integer precision. No old children or
  alerts belong to this process. PID 502's original parent is not listed.
- `?case=boot-change`: the process snapshot belongs to another boot. No
  inventory or links should be shown. With Overview's `Desktop.markStale`
  hook, expect a Stale snapshot notice and no connected indicators. Check
  Refresh. The standalone shell without the hook only checks the route.
- Retain the shared cases: `long`, `empty`, `seeding`, `partial`, `truncated`,
  `alerts-denied`, `unsupported`, `processes-drop`, `processes-timeout`,
  `slow` (switch routes during the read) and `drop` (recovery). Check
  unavailable vs empty, omission notices, and Retry/Refresh behavior.

These are expected results, not acceptance evidence. Repeat installed desktop
checks separately as specified in the [design](../../../docs/design/DESKTOP-APP.md).
