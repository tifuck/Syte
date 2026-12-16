# Processes fixture and manual checks

Synthetic input only. Extend the [isolated assembler](../README.md) in memory
so the fixture remains outside the product and is included in the script hash.
Run from the worktree root. Open the resulting local file without a server.

```sh
out=$(mktemp -d)
(cd tests/desktop-ui && sed 's|"$here/fixture.js"|"$here/fixture.js" "$here/processes/fixture.js"|' assemble.sh | sh -s -- --fixture) > "$out/processes.html"
```

Capture the following at 1280×800, 900×600 and 450×300 CSS pixels (200%
zoom on 900×600). Keep the Fixture label visible. Check for CSP errors,
page overflow, clipped focus, truncated identifiers without a readable
alternative, reading order and inspector scroll reach.

- `?case=hive`: select Processes. Expect 317 observed records, six binary
  groups. No service, CPU, memory or active network state is provided.
  Capture Binary, UID and Parent; search `relay`, `pts/1`, `502@502`,
  an unmatched string and Clear filters. Check each chip, including six
  terminals, six parents and three processes linked to loaded alerts.
- In Map and List, Tab into the processes, use arrows, Home and End to
  browse; Enter or Space selects. Check pointer hover, click, selection,
  inspector and Find in map/list. Expand additional children. Follow a child
  then its parent. Check current selection, scroll and disclosures after
  refresh. With the query focused and part selected, call `Desktop.refresh()`
  from browser automation and check focus and both ends of the selection.
- For PID 501 expect three linked alerts. Neither the other boot nor the
  earlier lifetime should appear. Expand the evidence for Review local
  activity; file and connection text is historical, not live. Open that alert.
  `Desktop.go('processes', {pid: 502, start_ns: '502'})` should select the
  target; PID 603 is in the chain. Select another row, refresh and check
  that the original navigation request does not override the later selection.
- `?case=reuse`: on the first Processes read PID 501 is selected. Refresh.
  Expect a missing-process message. Select `new-lifetime`; the start changed
  by one nanosecond beyond JS safe integer precision. No old children or
  alerts belong to this process. PID 502's original parent is not listed.
- `?case=boot-change`: the process snapshot belongs to another boot. No
  inventory or links should be shown. Check Refresh.
- Retain the shared cases: `long`, `empty`, `seeding`, `partial`, `truncated`,
  `alerts-denied`, `unsupported`, `processes-drop`, `processes-timeout`,
  `slow` (switch routes during the read) and `drop` (recovery). Check
  unavailable vs empty, omission notices, and Retry/Refresh behavior.

These are expected results, not acceptance evidence. Repeat installed desktop
checks separately as specified in the [design](../../../docs/design/DESKTOP-APP.md).
