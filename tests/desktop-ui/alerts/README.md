# Isolated alert detail cases

For browser QA only, append this extension to the [shared fixture](../README.md)
before the shell starts. Keep all extra assets and output outside the worktree.
From the repository root:

```sh
out=$(mktemp -d)
mkdir -p "$out/tests/desktop-ui" "$out/crates/desktop"
cp -R crates/desktop/ui "$out/crates/desktop/"
cp tests/desktop-ui/assemble.sh "$out/tests/desktop-ui/"
cat tests/desktop-ui/fixture.js tests/desktop-ui/alerts/fixture.js > "$out/tests/desktop-ui/fixture.js"
sh "$out/tests/desktop-ui/assemble.sh" --fixture > "$out/alerts.html"
```

Open `alerts.html?case=chain` locally and choose Alerts. Check the **Fixture**
label. These are synthetic browser cases, not installed-window evidence.

- `chain`: the first alert is high and reopened. Check the five lineage nodes,
  separate target, TCP peer and two files. Inspect each, including the first file's
  hash. Check the same details without the graph via Process tree. Timeline
  should show three cited events, first and last match, and truncated audit
  history in store order (acknowledge before reopen despite the clock change).
  Raw event offers four JSON documents. Copy ID should copy the full boot ID
  and `/15`, or select that text with manual instructions if copying is denied.
- `chain-long`: truncated lineage, long path with literal markup, Unicode,
  direction override, hex argument and many related nodes. Check graph scroll,
  keyboard reach, full inspector wrapping, truncation notes and escaped JSON.
- `chain-gap`: no lineage, target, files or connections. The three cited events
  are unavailable; only the alert itself can be inspected in Raw event.
- `chain-change`: the detail read is newer than the list and acknowledged.
  Check the warning and operator identity. Reloading repeats the simulated race.

Also run the shared cases for filtering, paging, missing records and failed reads.
At 1280×800, 900×600 and 450×300 check keyboard row browsing, Enter, Tab,
Left/Right, Home/End, narrow Back to alerts, Ctrl+K selection and refresh.
